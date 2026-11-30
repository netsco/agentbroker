import Foundation

/// The app used to be called Password Safe (bundle id org.pwsafe.mac.PasswordSafe). On the
/// first launch as AgentBroker, carry over what can be carried: settings, the Safety Archive
/// and other files in Application Support, and remove the old browser-host registrations.
/// Keychain items (remembered master passwords, AutoFill Touch ID) belong to the old app's
/// access group and can't be read; they are turned on again from the app.
enum LegacyMigration {
    static var oldDefaultsDomain: CFString { "org.pwsafe.mac.PasswordSafe" as CFString }
    private static let doneKey = "MigratedFromPasswordSafe"

    static func run() {
        let d = UserDefaults.standard
        guard !d.bool(forKey: doneKey) else { return }
        defer { d.set(true, forKey: doneKey) }

        // Settings (including window frames and the split position): every key the old app
        // stored, unless already set here.
        if let keys = CFPreferencesCopyKeyList(oldDefaultsDomain, kCFPreferencesCurrentUser, kCFPreferencesAnyHost) as? [String] {
            for k in keys where d.object(forKey: k) == nil {
                if let v = CFPreferencesCopyAppValue(k as CFString, oldDefaultsDomain) { d.set(v, forKey: k) }
            }
        }

        // Application Support: the Safety Archive, browser-host copies, the agent socket link.
        let fm = FileManager.default
        let support = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        let old = support.appendingPathComponent("Password Safe", isDirectory: true)
        let new = support.appendingPathComponent("AgentBroker", isDirectory: true)
        if fm.fileExists(atPath: old.path), !fm.fileExists(atPath: new.path) {
            try? fm.moveItem(at: old, to: new)
            // The socket link pointed into the old app's container; the bridge makes a new one.
            try? fm.removeItem(at: new.appendingPathComponent("agent.sock"))
        }

        // Old native-messaging host registrations (the new ones are written when the
        // browser extension is turned on).
        for dir in ["Google/Chrome", "Microsoft Edge", "BraveSoftware/Brave-Browser", "Mozilla"] {
            let base = support.appendingPathComponent(dir)
            try? fm.removeItem(at: base.appendingPathComponent("NativeMessagingHosts/org.pwsafe.mac.browser.json"))
        }
    }
}
