import AuthenticationServices
import SwiftUI
import PasswordSafeCore

/// AutoFill credential provider: Safari, Chrome (with "AutoFill passwords and
/// passkeys" set to use macOS) and apps ask this extension for logins.
/// The extension never caches secrets: each request unlocks the encrypted mirror
/// of the database (master password, or Touch ID if the user enabled it).
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private var model = PickerModel()

    override func loadView() {
        model.cancel = { [weak self] in
            self?.model.log("autofill", decision: "cancelled")
            self?.extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.userCanceled.rawValue))
        }
        model.complete = { [weak self] user, password in
            self?.extensionContext.completeRequest(withSelectedCredential: ASPasswordCredential(user: user, password: password), completionHandler: nil)
        }
        let host = NSHostingView(rootView: PickerView(model: model))
        host.frame = NSRect(x: 0, y: 0, width: 460, height: 420)
        view = host
    }

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        model.hosts = serviceIdentifiers.compactMap { id in
            id.type == .URL ? AutoFillShared.host(id.identifier) : id.identifier.lowercased()
        }
        model.start()
    }

    /// Called when the user picks one of our suggestions in the QuickType bar.
    override func prepareInterfaceToProvideCredential(for credentialIdentity: ASPasswordCredentialIdentity) {
        model.preselect = credentialIdentity.recordIdentifier.flatMap(UUID.init(uuidString:))
        model.hosts = [AutoFillShared.host(credentialIdentity.serviceIdentifier.identifier) ?? credentialIdentity.serviceIdentifier.identifier]
        model.start()
    }

    override func provideCredentialWithoutUserInteraction(for credentialIdentity: ASPasswordCredentialIdentity) {
        // Secrets are never available without unlocking.
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.userInteractionRequired.rawValue))
    }
}

@MainActor
final class PickerModel: ObservableObject {
    @Published var db: PasswordDatabase?
    @Published var error = ""
    @Published var search = ""
    var hosts: [String] = []
    var preselect: UUID?
    var cancel: () -> Void = {}
    /// How the database was unlocked for this request (for the access log).
    var unlockMethod = ""

    func log(_ event: String, decision: String, entry: String? = nil, detail: String? = nil) {
        var r = AuditRecord(source: "autofill", event: event)
        r.client = hosts.isEmpty ? "AutoFill" : "AutoFill: " + hosts.joined(separator: ", ")
        r.process = "AutoFill extension (pid \(getpid()))"
        r.decision = decision
        r.method = unlockMethod.isEmpty ? nil : unlockMethod
        r.entries = entry.map { [$0] }
        r.refs = hosts
        r.detail = detail
        AuditLog.append(r)
    }
    var complete: (String, String) -> Void = { _, _ in }

    var fileUUID: String? {
        guard let u = AutoFillShared.mirrorURL, let d = try? Data(contentsOf: u), d.count > 200 else { return nil }
        return AutoFillShared.defaults?.string(forKey: "AutoFillFileUUID")
    }

    /// Entries offered by the running app (no secrets); non-nil means "use the app's approval flow".
    @Published var remote: [AgentProtocol.ServiceInfo]?
    @Published var waiting = false

    /// Prefer the app: same per-request approval and access log as AI agents.
    /// Falls back to unlocking here if the app isn't running or the database is locked.
    func start() {
        let req = AgentProtocol.Request(op: .autofillList, client: "AutoFill", hosts: hosts)
        DispatchQueue.global().async {
            let r = BridgeClient.send(req, timeout: 10)
            DispatchQueue.main.async {
                if let r, r.status == .ok, let list = r.services, !list.isEmpty {
                    self.remote = list
                    if let p = self.preselect, let s = list.first(where: { $0.id == p.uuidString }) { self.pickRemote(s) }
                } else {
                    self.tryBiometricUnlock()
                }
            }
        }
    }

    func pickRemote(_ s: AgentProtocol.ServiceInfo) {
        waiting = true
        let req = AgentProtocol.Request(op: .autofill, mode: .autofill, client: "AutoFill", hosts: hosts, entryID: s.id)
        DispatchQueue.global().async {
            let r = BridgeClient.send(req)
            DispatchQueue.main.async {
                self.waiting = false
                if let r, r.status == .ok, let u = r.values?["username"], let p = r.values?["password"] {
                    self.complete(u, p)          // the app logged it
                } else if let r, r.status == .denied {
                    self.error = r.message ?? "Denied"
                } else {
                    self.remote = nil            // app went away / locked: unlock here instead
                    self.tryBiometricUnlock()
                }
            }
        }
    }

    func tryBiometricUnlock() {
        guard db == nil, let id = fileUUID,
              let p = AutoFillShared.loadPassphrase(for: id, reason: NSLocalizedString("unlock Password Safe to fill a password", comment: "")) else { return }
        unlockMethod = "touch-id"
        unlock(p)
    }

    func unlock(_ pass: String) {
        guard let u = AutoFillShared.mirrorURL, let data = try? Data(contentsOf: u) else {
            error = NSLocalizedString("AutoFill isn't set up. Open Password Safe › Options › System and enable AutoFill for a database.", comment: "")
            return
        }
        do {
            db = try PasswordDatabase.read(data, passphrase: pass)   // V3 or V4 mirror
            error = ""
            if unlockMethod.isEmpty { unlockMethod = "master-password" }
            if let p = preselect, let e = db?.entry(p) { pick(e) }
        } catch {
            self.error = error.localizedDescription
            log("autofill-unlock", decision: "failed", detail: error.localizedDescription)
            unlockMethod = ""
        }
    }

    var candidates: [Entry] {
        guard let db else { return [] }
        let matched = AutoFillShared.matches(db, serviceHosts: hosts)
        let pool = search.isEmpty ? (matched.isEmpty ? db.entries : matched) : db.entries
        let q = search.lowercased()
        return pool.filter { e in q.isEmpty || e.title.lowercased().contains(q) || e.username.lowercased().contains(q) || e.url.lowercased().contains(q) }
            .sorted { $0.title.localizedStandardCompare($1.title) == .orderedAscending }
    }

    func pick(_ e: Entry) {
        guard let db else { return }
        let src: Entry = { if case .shortcut = e.kind, let b = db.base(of: e) { return b }; return e }()
        log("autofill", decision: "approved", entry: e.group.isEmpty ? e.title : e.group + "." + e.title,
            detail: AutoFillShared.matches(db, serviceHosts: hosts).contains(where: { $0.uuid == e.uuid }) ? nil : "picked an entry not matching the site")
        complete(src.username, db.resolvedPassword(e))
    }
}

struct PickerView: View {
    @ObservedObject var model: PickerModel
    @State private var pass = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Image(systemName: "lock.shield").font(.title2).foregroundStyle(.tint)
                Text("Password Safe").font(.headline)
                Spacer()
                if !model.hosts.isEmpty { Text(model.hosts.joined(separator: ", ")).font(.caption).foregroundStyle(.secondary) }
            }
            if let list = model.remote {
                Text(model.waiting ? NSLocalizedString("Approve the request in Password Safe…", comment: "")
                                   : NSLocalizedString("Choose a login. Password Safe will ask you to approve it.", comment: ""))
                    .font(.caption).foregroundStyle(.secondary)
                if !model.error.isEmpty { Text(model.error).foregroundStyle(.red).font(.caption) }
                List(list, id: \.self) { s in
                    Button { model.pickRemote(s) } label: {
                        VStack(alignment: .leading) {
                            Text(s.name).font(.body)
                            Text([s.username, AutoFillShared.host(s.url) ?? ""].filter { !$0.isEmpty }.joined(separator: " · ")).font(.caption).foregroundStyle(.secondary)
                        }
                    }.buttonStyle(.plain).disabled(model.waiting)
                }
                HStack { Spacer(); Button(NSLocalizedString("Cancel", comment: "")) { model.cancel() }.keyboardShortcut(.cancelAction) }
            } else if model.db == nil {
                SecureField(NSLocalizedString("Master password", comment: ""), text: $pass).onSubmit { model.unlock(pass) }
                if !model.error.isEmpty { Text(model.error).foregroundStyle(.red).font(.caption) }
                HStack {
                    Spacer()
                    Button(NSLocalizedString("Cancel", comment: "")) { model.cancel() }.keyboardShortcut(.cancelAction)
                    Button(NSLocalizedString("Unlock", comment: "")) { model.unlock(pass) }.keyboardShortcut(.defaultAction).disabled(pass.isEmpty)
                }
            } else {
                TextField(NSLocalizedString("Search", comment: ""), text: $model.search)
                List(model.candidates) { e in
                    Button { model.pick(e) } label: {
                        VStack(alignment: .leading) {
                            Text(e.title).font(.body)
                            Text([e.username, AutoFillShared.host(e.url) ?? ""].filter { !$0.isEmpty }.joined(separator: " · ")).font(.caption).foregroundStyle(.secondary)
                        }
                    }.buttonStyle(.plain)
                }
                HStack { Spacer(); Button(NSLocalizedString("Cancel", comment: "")) { model.cancel() }.keyboardShortcut(.cancelAction) }
            }
        }
        .padding(16)
        .frame(width: 460, height: 420)
    }
}
