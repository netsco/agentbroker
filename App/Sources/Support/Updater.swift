import AppKit
import Security

/// Updates from the GitHub releases page. Off by default: "Check for new versions" asks
/// GitHub at most once a day and offers a new version; "Install updates automatically" also
/// downloads and installs it (with a prompt to relaunch). A download is only installed if
/// it is AgentBroker, signed by the same team as this copy and notarised by Apple.
@MainActor
enum Updater {
    static let repo = "netsco/agentbroker"
    static var checkEnabled: Bool { AppPrefs.shared.bool("CheckForUpdates") }
    static var autoInstall: Bool { checkEnabled && AppPrefs.shared.bool("AutoInstallUpdates") }

    struct Release { let version: String; let zip: URL; let page: URL; let notes: String }

    private static var scheduled = false
    private static var observer: NSObjectProtocol?

    /// At launch and then daily, when enabled; also as soon as the option is turned on.
    static func startIfEnabled() {
        if observer == nil {
            observer = NotificationCenter.default.addObserver(forName: .appPrefsChanged, object: nil, queue: .main) { _ in
                MainActor.assumeIsolated { startIfEnabled() }
            }
        }
        guard checkEnabled, !scheduled else { return }
        scheduled = true
        let last = UserDefaults.standard.object(forKey: "LastUpdateCheck") as? Date ?? .distantPast
        let wait = max(0, 86_400 - Date().timeIntervalSince(last))
        DispatchQueue.main.asyncAfter(deadline: .now() + max(wait, 20)) {
            MainActor.assumeIsolated {
                scheduled = false
                guard checkEnabled else { return }
                check(userInitiated: false)
                startIfEnabled()
            }
        }
    }

    /// App menu › Check for Updates…
    static func check(userInitiated: Bool) {
        UserDefaults.standard.set(Date(), forKey: "LastUpdateCheck")
        Task { @MainActor in
            do {
                guard let r = try await latest(), isNewer(r.version, than: current) else {
                    if userInitiated { Alerts.info(String(format: L("AgentBroker %@ is the latest version."), current), info: "") }
                    return
                }
                if !userInitiated, UserDefaults.standard.string(forKey: "SkippedUpdateVersion") == r.version { return }
                if autoInstall && !userInitiated { install(r, ask: false) } else { offer(r) }
            } catch {
                if userInitiated { Alerts.error(L("Couldn't check for updates"), info: error.localizedDescription) }
            }
        }
    }

    static var current: String { Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0" }

    static func isNewer(_ a: String, than b: String) -> Bool {
        let x = a.split(separator: ".").map { Int($0) ?? 0 }, y = b.split(separator: ".").map { Int($0) ?? 0 }
        for i in 0..<max(x.count, y.count) {
            let p = i < x.count ? x[i] : 0, q = i < y.count ? y[i] : 0
            if p != q { return p > q }
        }
        return false
    }

    static func latest() async throws -> Release? {
        var req = URLRequest(url: URL(string: "https://api.github.com/repos/\(repo)/releases/latest")!)
        req.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        req.setValue("AgentBroker", forHTTPHeaderField: "User-Agent")
        let (d, resp) = try await URLSession(configuration: .ephemeral).data(for: req)
        guard (resp as? HTTPURLResponse)?.statusCode == 200,
              let j = try JSONSerialization.jsonObject(with: d) as? [String: Any],
              let tag = j["tag_name"] as? String, let page = (j["html_url"] as? String).flatMap(URL.init(string:)),
              let assets = j["assets"] as? [[String: Any]],
              let zip = assets.first(where: { ($0["name"] as? String)?.hasSuffix(".zip") == true })?["browser_download_url"] as? String,
              let zipURL = URL(string: zip), zipURL.scheme == "https", zipURL.host == "github.com" else { return nil }
        let version = tag.hasPrefix("v") ? String(tag.dropFirst()) : tag
        return Release(version: version, zip: zipURL, page: page, notes: (j["body"] as? String) ?? "")
    }

    /// Offered as a sheet on the database window when there is one (never blocking quit).
    static func offer(_ r: Release) {
        let a = NSAlert()
        a.messageText = String(format: L("AgentBroker %@ is available"), r.version)
        a.informativeText = String(format: L("You have %@. The new version is signed and notarised; installing it relaunches AgentBroker."), current)
        a.addButton(withTitle: L("Install and Relaunch"))
        a.addButton(withTitle: L("Release Notes"))
        a.addButton(withTitle: L("Later"))
        a.showsSuppressionButton = true
        a.suppressionButton?.title = L("Skip this version")
        let handle: (NSApplication.ModalResponse) -> Void = { resp in
            MainActor.assumeIsolated {
                if a.suppressionButton?.state == .on { UserDefaults.standard.set(r.version, forKey: "SkippedUpdateVersion") }
                switch resp {
                case .alertFirstButtonReturn: install(r, ask: false)
                case .alertSecondButtonReturn: NSWorkspace.shared.open(r.page)
                default: break
                }
            }
        }
        if let w = NSApp.keyWindow ?? AppController.shared.windows.first?.window, w.attachedSheet == nil {
            a.beginSheetModal(for: w, completionHandler: handle)
        } else {
            NSApp.activate(ignoringOtherApps: true)
            handle(a.runModal())
        }
    }

    // MARK: Installing

    static func install(_ r: Release, ask: Bool) {
        Task { @MainActor in
            do {
                let app = try await download(r)
                try verify(app, version: r.version)
                let a = NSAlert()
                a.messageText = String(format: L("AgentBroker %@ is ready to install"), r.version)
                a.informativeText = L("AgentBroker will quit, update and reopen. Unlock your databases again afterwards.")
                a.addButton(withTitle: L("Relaunch Now")); a.addButton(withTitle: L("Later"))
                let go: (NSApplication.ModalResponse) -> Void = { resp in
                    MainActor.assumeIsolated { if resp == .alertFirstButtonReturn { replaceAndRelaunch(with: app, version: r.version) } }
                }
                if let w = NSApp.keyWindow ?? AppController.shared.windows.first?.window, w.attachedSheet == nil {
                    a.beginSheetModal(for: w, completionHandler: go)
                } else { NSApp.activate(ignoringOtherApps: true); go(a.runModal()) }
            } catch {
                Alerts.error(L("Couldn't install the update"), info: error.localizedDescription)
            }
        }
    }

    static func download(_ r: Release) async throws -> URL {
        let (file, resp) = try await URLSession(configuration: .ephemeral).download(from: r.zip)
        guard (resp as? HTTPURLResponse)?.statusCode == 200 else { throw err(L("The download failed.")) }
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("AgentBroker/Updates", isDirectory: true)
        try? FileManager.default.removeItem(at: base)   // earlier, unused downloads
        let dir = base.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: base.path)
        let zip = dir.appendingPathComponent("update.zip")
        try FileManager.default.moveItem(at: file, to: zip)
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/ditto")
        p.arguments = ["-x", "-k", zip.path, dir.path]
        try p.run(); p.waitUntilExit()
        let app = dir.appendingPathComponent("AgentBroker.app")
        guard p.terminationStatus == 0, FileManager.default.fileExists(atPath: app.path) else { throw err(L("The download isn't a valid update.")) }
        return app
    }

    /// Same app, same signing team as this copy, valid signature, notarised, newer version.
    static func verify(_ app: URL, version: String) throws {
        guard let b = Bundle(url: app), b.bundleIdentifier == Bundle.main.bundleIdentifier,
              (b.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String) == version else {
            throw err(L("The download isn't AgentBroker or has the wrong version."))
        }
        guard let mine = teamID(Bundle.main.bundleURL), let theirs = teamID(app), mine == theirs else {
            throw err(L("The download isn't signed by the same developer as this copy."))
        }
        // Valid, complete signature, notarised (Gatekeeper's own check).
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(app as CFURL, [], &code) == errSecSuccess, let code,
              SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSStrictValidate | kSecCSCheckNestedCode), nil) == errSecSuccess else {
            throw err(L("The download's signature isn't valid."))
        }
        let spctl = Process()
        spctl.executableURL = URL(fileURLWithPath: "/usr/sbin/spctl")
        spctl.arguments = ["--assess", "--type", "execute", app.path]
        try spctl.run(); spctl.waitUntilExit()
        guard spctl.terminationStatus == 0 else { throw err(L("The download isn't notarised by Apple.")) }
    }

    static func teamID(_ url: URL) -> String? {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code else { return nil }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let d = info as? [String: Any] else { return nil }
        return d[kSecCodeInfoTeamIdentifier as String] as? String
    }

    /// The verified update waiting to replace this app once quitting is under way.
    static var pending: (app: URL, version: String)?

    /// Checks the update once more (it waited while you decided), then quits. The swap is
    /// only armed once quitting is actually going ahead (installPendingOnQuit); if you cancel
    /// quitting (e.g. unsaved changes), nothing is left waiting.
    static func replaceAndRelaunch(with app: URL, version: String) {
        guard pending == nil else { return }
        do { try verify(app, version: version) } catch {
            Alerts.error(L("Couldn't install the update"), info: error.localizedDescription); return
        }
        guard isNewer(version, than: current) else { return }
        pending = (app, version)
        NSApp.terminate(nil)
    }

    /// From applicationWillTerminate: verify a final time and start the swap, which waits for
    /// this process to end, moves the new app into place and reopens it (restoring the old one
    /// if the move fails).
    static func installPendingOnQuit() {
        guard let p = pending else { return }
        pending = nil
        guard (try? verify(p.app, version: p.version)) != nil, isNewer(p.version, than: current) else { return }
        let target = Bundle.main.bundleURL.path
        let script = """
        while kill -0 \(getpid()) 2>/dev/null; do sleep 0.3; done
        rm -rf "$1.old" && mv "$1" "$1.old" && mv "$2" "$1" && rm -rf "$1.old" && open "$1" || { [ -d "$1.old" ] && [ ! -d "$1" ] && mv "$1.old" "$1"; open "$1"; }
        """
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/bin/sh")
        task.arguments = ["-c", script, "sh", target, p.app.path]
        try? task.run()
    }

    private static func err(_ m: String) -> NSError { NSError(domain: "AgentBroker.Update", code: 1, userInfo: [NSLocalizedDescriptionKey: m]) }
}

extension AppController {
    @objc func checkForUpdates(_ sender: Any?) { Updater.check(userInitiated: true) }
}
