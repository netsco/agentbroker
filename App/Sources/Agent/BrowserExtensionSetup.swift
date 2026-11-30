import AppKit
import AgentBrokerCore

/// Manage › Browser Extension…: turns the Chrome/Edge/Brave extension on or off. On, it
/// registers the native messaging host with each installed browser and copies the
/// extension to a fixed folder for "Load unpacked"; off, it removes the registrations.
@MainActor
enum BrowserExtensionSetup {
    static let hostName = "app.agentbroker.browser"
    static let extensionID = "emfggpamhdjhopcbmjgpcfgmlgglakao"

    static let firefoxID = "agentbroker@agentbroker.app"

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
    /// The unpacked extension is loaded straight from inside the signed app. macOS protects
    /// signed apps from being modified by other programs (App Management), so its scripts
    /// can't be swapped the way a copy in a user-writable folder could; app updates update it.
    static var extensionFolder: URL {
        Bundle.main.resourceURL!.appendingPathComponent("extension", isDirectory: true)
    }
    /// The Firefox build (same scripts, Firefox manifest), made at build time.
    static var firefoxFolder: URL {
        Bundle.main.resourceURL!.appendingPathComponent("extension-firefox", isDirectory: true)
    }
    /// Earlier versions copied the extension here; that copy was writable by any program.
    private static var oldFolders: [URL] {
        ["Browser Extension", "Browser Extension (Firefox)"].map {
            appSupport.appendingPathComponent("AgentBroker/\($0)", isDirectory: true)
        }
    }
    /// Browsers the last setup couldn't register, with why (shown in the Browser Extension window).
    static var lastFailures: [String] = []

    static func installed(_ b: Browser) -> Bool {
        b.appBundleIDs.contains { NSWorkspace.shared.urlForApplication(withBundleIdentifier: $0) != nil }
    }
    private static func manifestURL(_ b: Browser) -> URL {
        appSupport.appendingPathComponent(b.supportDir).appendingPathComponent("NativeMessagingHosts/\(hostName).json")
    }

    @discardableResult
    static func enable(log: Bool = true) throws -> [String] {
        let hostPath = Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/agentbroker-browser-host").path
        func manifest(firefox: Bool) throws -> Data {
            var m: [String: Any] = ["name": hostName, "description": "AgentBroker", "path": hostPath, "type": "stdio"]
            if firefox { m["allowed_extensions"] = [firefoxID] }
            else { m["allowed_origins"] = ["chrome-extension://\(extensionID)/"] }
            return try JSONSerialization.data(withJSONObject: m, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
        }
        var done: [String] = [], failed: [String] = []
        // Each browser on its own: one that can't be set up doesn't stop the others.
        for b in browsers where installed(b) {
            let url = manifestURL(b)
            do {
                try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
                try manifest(firefox: b.isFirefox).write(to: url, options: .atomic)
                done.append(b.name)
            } catch {
                failed.append("\(b.name): \(error.localizedDescription)")
            }
        }
        lastFailures = failed
        if !failed.isEmpty {
            AuditLog.append(AuditRecord(source: "browser", event: "browser-extension-setup-failed", detail: failed.joined(separator: "; ")))
        }
        try removeOldCopies()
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

    /// Removes the old, user-writable copies (the browser must load the in-app folder instead).
    private static func removeOldCopies() throws {
        for u in oldFolders { try? FileManager.default.removeItem(at: u) }
    }

    static func show() { BrowserExtensionWindow.show() }
}

extension AppController {
    @objc func showBrowserExtension(_ sender: Any?) { BrowserExtensionSetup.show() }
}
