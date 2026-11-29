import AppKit
import AuthenticationServices
import PasswordSafeCore

/// App side of AutoFill: keeps the encrypted mirror in the app-group container
/// current, and publishes credential *identities* (site + username, never
/// passwords) to the system so Safari/Chrome can offer them.
@MainActor
final class AutoFillManager {
    static let shared = AutoFillManager()

    var isAvailable: Bool { AutoFillShared.container != nil }

    /// Path of the database chosen for AutoFill.
    var databasePath: String? {
        get { AutoFillShared.defaults?.string(forKey: "AutoFillDatabasePath") }
        set { AutoFillShared.defaults?.set(newValue, forKey: "AutoFillDatabasePath") }
    }

    func isAutoFillDatabase(_ s: DatabaseSession) -> Bool {
        guard let p = databasePath, let u = s.url else { return false }
        return URL(fileURLWithPath: p).standardizedFileURL.path == u.standardizedFileURL.path
    }

    /// Called after open and after every successful save.
    func sessionUpdated(_ s: DatabaseSession) {
        guard isAvailable, isAutoFillDatabase(s), !s.isLocked, let url = s.url, let mirror = AutoFillShared.mirrorURL else { return }
        do {
            let data = try Data(contentsOf: url)
            try data.write(to: mirror, options: [.atomic, .completeFileProtection])
            AutoFillShared.defaults?.set(s.db.fileUUID?.hex32 ?? url.path, forKey: "AutoFillFileUUID")
        } catch {
            NSLog("AutoFill mirror update failed: %@", error.localizedDescription)
        }
        publishIdentities(s.db)
    }

    func publishIdentities(_ db: PasswordDatabase) {
        let identities: [ASPasswordCredentialIdentity] = db.entries.compactMap { e in
            let src: Entry = { if case .shortcut = e.kind, let b = db.base(of: e) { return b }; return e }()
            guard let host = AutoFillShared.host(src.url), !src.username.isEmpty else { return nil }
            return ASPasswordCredentialIdentity(serviceIdentifier: ASCredentialServiceIdentifier(identifier: host, type: .domain),
                                                user: src.username, recordIdentifier: e.uuid.uuidString)
        }
        let store = ASCredentialIdentityStore.shared
        store.getState { state in
            guard state.isEnabled else { return }
            store.replaceCredentialIdentities(with: identities) { ok, err in
                if let err { NSLog("AutoFill identities: %@", err.localizedDescription) }
            }
        }
    }

    /// Manage › AutoFill: choose this database, optionally store the master password for Touch ID.
    func configure(for s: DatabaseSession, window: NSWindow) {
        guard isAvailable else {
            Alerts.info(L("AutoFill needs the app to be signed with your Apple Developer Team."),
                        info: L("Set your Team ID in App/project.yml (DEVELOPMENT_TEAM), regenerate the project and build again."))
            return
        }
        let a = NSAlert()
        a.messageText = L("Use this database for AutoFill?")
        a.informativeText = L("Safari, Chrome and other apps will be able to offer logins from this database. An encrypted copy is kept for the AutoFill extension; usernames and websites (not passwords) are shared with macOS so it can suggest them. Then turn on Password Safe in System Settings › General › AutoFill & Passwords.")
        a.addButton(withTitle: L("Use for AutoFill"))
        a.addButton(withTitle: L("Turn Off AutoFill"))
        a.addButton(withTitle: L("Cancel"))
        a.showsSuppressionButton = true
        a.suppressionButton?.title = L("Unlock AutoFill with Touch ID")
        switch a.runModal() {
        case .alertFirstButtonReturn:
            databasePath = s.url?.path
            AgentBridge.shared.startIfEnabled()   // AutoFill requests go through the app's approval flow
            AuditLog.append(AuditRecord(source: "autofill", event: "autofill-enabled", entries: [s.displayName],
                                        detail: a.suppressionButton?.state == .on ? "Touch ID unlock requested" : nil))
            sessionUpdated(s)
            if a.suppressionButton?.state == .on {
                MasterPasswordPanel.present(on: window, mode: .confirm(title: L("Confirm master password for Touch ID"))) { r in
                    guard case .ok(let p, _) = r, s.verify(passphrase: p), let id = s.db.fileUUID?.hex32 else { return }
                    do { try AutoFillShared.storePassphrase(p, for: id) }
                    catch { Alerts.error(L("Couldn't enable Touch ID unlock"), info: error.localizedDescription) }
                }
            }
            NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.Passwords-Settings.extension")!)
        case .alertSecondButtonReturn:
            turnOff()
        default: break
        }
    }

    func turnOff() {
        AuditLog.append(AuditRecord(source: "autofill", event: "autofill-disabled"))
        if let id = AutoFillShared.defaults?.string(forKey: "AutoFillFileUUID") { AutoFillShared.deletePassphrase(for: id) }
        databasePath = nil
        if !AgentBridge.shared.isEnabled { AgentBridge.shared.stop() }
        if let m = AutoFillShared.mirrorURL { try? FileManager.default.removeItem(at: m) }
        ASCredentialIdentityStore.shared.removeAllCredentialIdentities(nil)
    }
}

extension MainWindowController {
    @objc func configureAutoFill(_ sender: Any?) {
        if let w = window { AutoFillManager.shared.configure(for: session, window: w) }
    }
}
