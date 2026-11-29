import AppKit
import PasswordSafeCore

/// Manage › Browser Extension…: turns the Chrome/Edge/Brave extension on or off. On, it
/// registers the native messaging host with each installed browser and copies the
/// extension to a fixed folder for "Load unpacked"; off, it removes the registrations.
@MainActor
enum BrowserExtensionSetup {
    static let hostName = "org.pwsafe.mac.browser"
    static let extensionID = "emfggpamhdjhopcbmjgpcfgmlgglakao"

    struct Browser { let name: String; let appBundleID: String; let supportDir: String }
    static let browsers: [Browser] = [
        .init(name: "Chrome", appBundleID: "com.google.Chrome", supportDir: "Google/Chrome"),
        .init(name: "Edge", appBundleID: "com.microsoft.edgemac", supportDir: "Microsoft Edge"),
        .init(name: "Brave", appBundleID: "com.brave.Browser", supportDir: "BraveSoftware/Brave-Browser"),
    ]

    private static var appSupport: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
    }
    /// Where the unpacked extension lives (stable, so the browser keeps loading it).
    static var extensionFolder: URL {
        appSupport.appendingPathComponent("Password Safe/Browser Extension", isDirectory: true)
    }
    static func installed(_ b: Browser) -> Bool {
        NSWorkspace.shared.urlForApplication(withBundleIdentifier: b.appBundleID) != nil
    }
    private static func manifestURL(_ b: Browser) -> URL {
        appSupport.appendingPathComponent(b.supportDir).appendingPathComponent("NativeMessagingHosts/\(hostName).json")
    }

    @discardableResult
    static func enable(log: Bool = true) throws -> [String] {
        let hostPath = Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/pwsafe-browser-host").path
        let manifest: [String: Any] = [
            "name": hostName,
            "description": "Password Safe",
            "path": hostPath,
            "type": "stdio",
            "allowed_origins": ["chrome-extension://\(extensionID)/"],
        ]
        let data = try JSONSerialization.data(withJSONObject: manifest, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        var done: [String] = []
        for b in browsers where installed(b) {
            let url = manifestURL(b)
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            try data.write(to: url, options: .atomic)
            done.append(b.name)
        }
        try copyExtension()
        AgentBridge.browserExtensionEnabled = true
        if log { AuditLog.append(AuditRecord(source: "browser", event: "browser-extension-enabled", detail: done.joined(separator: ", "))) }
        return done
    }

    /// At launch: keep the host path and the extension copy in step with this app version.
    static func refreshIfEnabled() {
        guard AgentBridge.browserExtensionEnabled else { return }
        try? enable(log: false)
    }

    static func disable() {
        for b in browsers { try? FileManager.default.removeItem(at: manifestURL(b)) }
        AgentBridge.browserExtensionEnabled = false
        AuditLog.append(AuditRecord(source: "browser", event: "browser-extension-disabled"))
    }

    /// Replaces the folder's contents with the copy bundled in this app (so an app update
    /// updates the extension; the browser picks it up on its next reload).
    private static func copyExtension() throws {
        guard let src = Bundle.main.url(forResource: "extension", withExtension: nil) else {
            throw NSError(domain: "PasswordSafe", code: 1, userInfo: [NSLocalizedDescriptionKey: L("The extension is missing from the app.")])
        }
        let fm = FileManager.default
        let dst = extensionFolder
        try fm.createDirectory(at: dst.deletingLastPathComponent(), withIntermediateDirectories: true)
        let tmp = dst.deletingLastPathComponent().appendingPathComponent(".Browser Extension.new")
        try? fm.removeItem(at: tmp)
        try fm.copyItem(at: src, to: tmp)
        if fm.fileExists(atPath: dst.path) { _ = try fm.replaceItemAt(dst, withItemAt: tmp) }
        else { try fm.moveItem(at: tmp, to: dst) }
    }

    static func show() {
        let on = AgentBridge.browserExtensionEnabled
        let found = browsers.filter(installed).map(\.name)
        let a = NSAlert()
        a.messageText = L("Browser Extension for Chrome, Edge and Brave")
        a.informativeText = (on ? L("The browser extension is on.") : L("The browser extension is off."))
            + "\n\n"
            + L("It fills logins from your open, unlocked databases. Every fill is approved here and recorded in the access log; the extension never sees a password you haven't approved.")
            + "\n\n"
            + String(format: L("Browsers found: %@"), found.isEmpty ? L("none") : found.joined(separator: ", "))
            + "\n\n"
            + L("To install it: turn it on, then in your browser open the Extensions page, switch on Developer mode, choose “Load unpacked” and pick the folder Password Safe shows you.")
        a.addButton(withTitle: on ? L("Show Extension Folder") : L("Turn On"))
        a.addButton(withTitle: on ? L("Turn Off") : L("Cancel"))
        if on { a.addButton(withTitle: L("Close")) }
        let r = a.runModal()
        switch (on, r) {
        case (false, .alertFirstButtonReturn), (true, .alertFirstButtonReturn):
            do {
                let done = try enable()
                NSWorkspace.shared.activateFileViewerSelecting([extensionFolder])
                if !on {
                    Alerts.info(L("Browser extension turned on."),
                                info: String(format: L("Registered with: %@. Now load the selected folder as an unpacked extension in your browser (Extensions › Developer mode › Load unpacked)."),
                                             done.isEmpty ? L("no browsers found") : done.joined(separator: ", ")))
                }
            } catch {
                Alerts.error(L("Couldn't set up the browser extension"), info: error.localizedDescription)
            }
        case (true, .alertSecondButtonReturn):
            disable()
        default: break
        }
    }
}

extension AppController {
    @objc func showBrowserExtension(_ sender: Any?) { BrowserExtensionSetup.show() }
}
