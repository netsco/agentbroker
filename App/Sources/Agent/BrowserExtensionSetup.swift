import AppKit
import PasswordSafeCore

/// Manage › Browser Extension…: turns the Chrome/Edge/Brave extension on or off. On, it
/// registers the native messaging host with each installed browser and copies the
/// extension to a fixed folder for "Load unpacked"; off, it removes the registrations.
@MainActor
enum BrowserExtensionSetup {
    static let hostName = "org.pwsafe.mac.browser"
    static let extensionID = "emfggpamhdjhopcbmjgpcfgmlgglakao"

    static let firefoxID = "pwsafe-mac@pwsafe.org"

    struct Browser {
        let name: String; let appBundleIDs: [String]; let supportDir: String
        var isFirefox: Bool { name == "Firefox" }
    }
    static let browsers: [Browser] = [
        .init(name: "Chrome", appBundleIDs: ["com.google.Chrome"], supportDir: "Google/Chrome"),
        .init(name: "Edge", appBundleIDs: ["com.microsoft.edgemac"], supportDir: "Microsoft Edge"),
        .init(name: "Brave", appBundleIDs: ["com.brave.Browser"], supportDir: "BraveSoftware/Brave-Browser"),
        .init(name: "Firefox", appBundleIDs: ["org.mozilla.firefox", "org.mozilla.firefoxdeveloperedition", "org.mozilla.nightly"],
              supportDir: "Mozilla"),
    ]

    private static var appSupport: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
    }
    /// Where the unpacked extension lives (stable, so the browser keeps loading it).
    static var extensionFolder: URL {
        appSupport.appendingPathComponent("Password Safe/Browser Extension", isDirectory: true)
    }
    /// The Firefox build (same scripts, Firefox manifest).
    static var firefoxFolder: URL {
        appSupport.appendingPathComponent("Password Safe/Browser Extension (Firefox)", isDirectory: true)
    }
    static func installed(_ b: Browser) -> Bool {
        b.appBundleIDs.contains { NSWorkspace.shared.urlForApplication(withBundleIdentifier: $0) != nil }
    }
    private static func manifestURL(_ b: Browser) -> URL {
        appSupport.appendingPathComponent(b.supportDir).appendingPathComponent("NativeMessagingHosts/\(hostName).json")
    }

    @discardableResult
    static func enable(log: Bool = true) throws -> [String] {
        let hostPath = Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/pwsafe-browser-host").path
        func manifest(firefox: Bool) throws -> Data {
            var m: [String: Any] = ["name": hostName, "description": "Password Safe", "path": hostPath, "type": "stdio"]
            if firefox { m["allowed_extensions"] = [firefoxID] }
            else { m["allowed_origins"] = ["chrome-extension://\(extensionID)/"] }
            return try JSONSerialization.data(withJSONObject: m, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        }
        var done: [String] = []
        for b in browsers where installed(b) {
            let url = manifestURL(b)
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            try manifest(firefox: b.isFirefox).write(to: url, options: .atomic)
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
        try install(src, to: extensionFolder) { dir in
            try? FileManager.default.removeItem(at: dir.appendingPathComponent("manifest.firefox.json"))
        }
        try install(src, to: firefoxFolder) { dir in
            let fm = FileManager.default
            try fm.removeItem(at: dir.appendingPathComponent("manifest.json"))
            try fm.moveItem(at: dir.appendingPathComponent("manifest.firefox.json"), to: dir.appendingPathComponent("manifest.json"))
        }
    }

    private static func install(_ src: URL, to dst: URL, adjust: (URL) throws -> Void) throws {
        let fm = FileManager.default
        try fm.createDirectory(at: dst.deletingLastPathComponent(), withIntermediateDirectories: true)
        let tmp = dst.deletingLastPathComponent().appendingPathComponent("." + dst.lastPathComponent + ".new")
        try? fm.removeItem(at: tmp)
        try fm.copyItem(at: src, to: tmp)
        try adjust(tmp)
        if fm.fileExists(atPath: dst.path) { _ = try fm.replaceItemAt(dst, withItemAt: tmp) }
        else { try fm.moveItem(at: tmp, to: dst) }
    }

    static func show() { BrowserExtensionWindow.show() }
}

extension AppController {
    @objc func showBrowserExtension(_ sender: Any?) { BrowserExtensionSetup.show() }
}
