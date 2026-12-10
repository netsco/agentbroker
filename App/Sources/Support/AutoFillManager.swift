import AppKit
import AuthenticationServices
import OSLog
import AgentBrokerCore

/// App side of AutoFill: keeps the encrypted mirror in the app-group container
/// current, and publishes credential *identities* (site + username, never
/// passwords) to the system so Safari and apps can offer them.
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
        var identities: [any ASCredentialIdentity] = []
        for e in db.entries where AutoFillShared.fillable(e, in: db) {
            let src: Entry = { if case .shortcut = e.kind, let b = db.base(of: e) { return b }; return e }()
            guard let host = AutoFillShared.host(src.url) else { continue }
            let service = ASCredentialServiceIdentifier(identifier: host, type: .domain)
            if !src.username.isEmpty {
                identities.append(ASPasswordCredentialIdentity(serviceIdentifier: service, user: src.username, recordIdentifier: e.uuid.uuidString))
            }
            // One-time codes (macOS 15+): offered in Safari's verification-code fields.
            if #available(macOS 15.0, *), TOTPSupport.parameters(for: e, in: db) != nil {
                // Safari offers every code for the registrable domain (all of netsco.co.uk's
                // subdomains), so the label names the site it's for.
                let label = (src.username.isEmpty ? e.title : src.username) + " · " + host
                identities.append(ASOneTimeCodeCredentialIdentity(serviceIdentifier: service, label: label, recordIdentifier: e.uuid.uuidString))
            }
        }
        let store = ASCredentialIdentityStore.shared
        nonisolated(unsafe) let all = identities
        store.getState { state in
            guard state.isEnabled else { return }
            store.replaceCredentialIdentities(all) { ok, err in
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
        a.informativeText = L("Safari and other apps will be able to offer logins from this database. An encrypted copy is kept for the AutoFill extension; usernames and websites (not passwords) are shared with macOS so it can suggest them. Then turn on AgentBroker in System Settings › General › AutoFill & Passwords.")
        a.addButton(withTitle: L("Use for AutoFill"))
        a.addButton(withTitle: L("Turn Off AutoFill"))
        a.addButton(withTitle: L("Cancel"))
        a.addButton(withTitle: L("Show Access Log"))
        a.showsSuppressionButton = true
        a.suppressionButton?.title = AutoFillShared.biometricsAvailable ? L("Unlock AutoFill with Touch ID") : L("Unlock AutoFill with your login password (no Touch ID found)")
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
            requestProviderEnabled()
        case .alertSecondButtonReturn:
            turnOff()
        case NSApplication.ModalResponse(rawValue: NSApplication.ModalResponse.alertThirdButtonReturn.rawValue + 1):
            AccessLogWindow.show(source: "autofill")
        default: break
        }
    }

    /// Asks macOS to turn AgentBroker on as an AutoFill provider (macOS 15+ shows its own
    /// prompt) and tells the user where things stand.
    func requestProviderEnabled() {
        ASCredentialIdentityStore.shared.getState { state in
            let enabled = state.isEnabled
            Task { @MainActor in
                Self.log.notice("AutoFill provider state: \(enabled ? "enabled" : "disabled", privacy: .public)")
                if enabled {
                    Alerts.info(L("AutoFill is on."), info: L("Safari and other apps can now offer logins from this database."))
                    return
                }
                if #available(macOS 15.0, *) {
                    ASSettingsHelper.requestToTurnOnCredentialProviderExtension { ok in
                        Task { @MainActor in
                            Self.log.notice("AutoFill enable request result: \(ok ? "enabled" : "not enabled", privacy: .public)")
                            if ok { self.republish() } else { self.explainSettings() }
                        }
                    }
                } else {
                    self.explainSettings()
                }
            }
        }
    }

    private static let log = Logger(subsystem: "app.agentbroker", category: "autofill")

    private func explainSettings() {
        let a = NSAlert()
        a.messageText = L("Turn on AgentBroker in AutoFill settings")
        a.informativeText = L("macOS hasn't enabled AgentBroker for AutoFill yet. In System Settings › General › AutoFill & Passwords, switch on AgentBroker under “AutoFill from”.")
        a.addButton(withTitle: L("Open System Settings")); a.addButton(withTitle: L("Later"))
        if a.runModal() == .alertFirstButtonReturn {
            NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.Passwords-Settings.extension")!)
        }
    }

    private func republish() {
        for w in AppController.shared.windows where isAutoFillDatabase(w.session) { sessionUpdated(w.session) }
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
