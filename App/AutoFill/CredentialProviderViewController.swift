import AuthenticationServices
import SwiftUI
import PasswordSafeCore

/// AutoFill credential provider: Safari and native apps ask this extension for
/// logins (Chrome and Edge on macOS use their own password managers instead).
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
        host.frame = NSRect(origin: .zero, size: Self.listSize)
        view = host
    }

    private static let listSize = NSSize(width: 460, height: 420)
    private static let compactSize = NSSize(width: 380, height: 120)

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        preferredContentSize = Self.listSize
        model.hosts = serviceIdentifiers.compactMap { id in
            id.type == .URL ? AutoFillShared.host(id.identifier) : id.identifier.lowercased()
        }
        model.start()
    }

    /// Called when the user picks one of our suggestions in the QuickType bar.
    override func prepareInterfaceToProvideCredential(for credentialIdentity: ASPasswordCredentialIdentity) {
        // A login was already chosen in Safari's list: show a small "waiting for approval"
        // panel rather than the full picker.
        model.compact = true
        preferredContentSize = Self.compactSize
        (view as? NSHostingView<PickerView>)?.setFrameSize(Self.compactSize)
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
    /// Showing the compact panel for a login picked in Safari's list.
    @Published var compact = false
    /// Name of the login being approved, for the compact panel.
    @Published var pendingName = ""

    /// Prefer the app: same per-request approval and access log as AI agents.
    /// Falls back to unlocking here if the app isn't running or the database is locked.
    func start() {
        let req = AgentProtocol.Request(op: .autofillList, client: "AutoFill", hosts: hosts)
        DispatchQueue.global().async {
            let r = BridgeClient.send(req, timeout: 10)
            DispatchQueue.main.async {
                // The app answered: use its approval flow even with no match for this site,
                // so the user can search the database from here.
                if let r, r.status == .ok, let list = r.services {
                    self.remote = list
                    if let p = self.preselect, let s = list.first(where: { $0.id == p.uuidString }) { self.pickRemote(s) }
                } else {
                    self.tryBiometricUnlock()
                }
            }
        }
    }

    /// Results of searching the whole database through the app (names only, no secrets).
    @Published var searchResults: [AgentProtocol.ServiceInfo] = []
    private var searchSeq = 0

    func searchRemote(_ text: String) {
        searchSeq += 1
        let seq = searchSeq
        let q = text.trimmingCharacters(in: .whitespaces)
        guard q.count >= 2 else { searchResults = []; return }
        let req = AgentProtocol.Request(op: .autofillSearch, client: "AutoFill", hosts: hosts, query: q)
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.3) {
            let r = BridgeClient.send(req, timeout: 10)
            DispatchQueue.main.async {
                guard seq == self.searchSeq else { return }   // a newer search superseded this one
                self.searchResults = r?.services ?? []
            }
        }
    }

    /// "New login for <site>": the app asks the user to confirm (and edit) a new entry with a
    /// generated password, saves it, and returns it to fill.
    func createRemote() {
        waiting = true
        pendingName = hosts.first ?? ""
        let req = AgentProtocol.Request(op: .autofillCreate, mode: .autofill, client: "AutoFill", hosts: hosts)
        DispatchQueue.global().async {
            let r = BridgeClient.send(req)
            DispatchQueue.main.async {
                self.waiting = false
                if let r, r.status == .ok, let u = r.values?["username"], let p = r.values?["password"] {
                    self.complete(u, p)
                } else if let r, r.status != .denied {
                    self.error = r.message ?? NSLocalizedString("Couldn't create the login.", comment: "")
                }
            }
        }
    }

    func pickRemote(_ s: AgentProtocol.ServiceInfo) {
        waiting = true
        pendingName = [s.name, s.username].filter { !$0.isEmpty }.joined(separator: " — ")
        let req = AgentProtocol.Request(op: .autofill, mode: .autofill, client: "AutoFill", hosts: hosts, entryID: s.id, database: s.database)
        DispatchQueue.global().async {
            let r = BridgeClient.send(req)
            DispatchQueue.main.async {
                self.waiting = false
                if let r, r.status == .ok, let u = r.values?["username"], let p = r.values?["password"] {
                    self.complete(u, p)          // the app logged it
                } else if let r, r.status == .denied {
                    self.compact = false
                    self.error = r.message ?? "Denied"
                } else {
                    self.compact = false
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
        if model.compact && model.error.isEmpty { waitingPanel } else { fullPanel }
    }

    /// The containing app's icon (the extension has none of its own).
    private static let appIcon: NSImage = NSWorkspace.shared.icon(forFile:
        Bundle.main.bundleURL.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().path)

    private var waitingPanel: some View {
        HStack(alignment: .center, spacing: 14) {
            Image(nsImage: Self.appIcon).resizable().frame(width: 48, height: 48)
            VStack(alignment: .leading, spacing: 4) {
                Text(NSLocalizedString("Approve in Password Safe", comment: "")).font(.headline)
                Text(model.pendingName.isEmpty ? model.hosts.joined(separator: ", ") : model.pendingName)
                    .font(.callout).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                HStack(spacing: 6) {
                    ProgressView().controlSize(.small)
                    Text(NSLocalizedString("Waiting for your approval…", comment: "")).font(.caption).foregroundStyle(.secondary)
                }
            }
            Spacer(minLength: 0)
            Button(NSLocalizedString("Cancel", comment: "")) { model.cancel() }.keyboardShortcut(.cancelAction)
        }
        .padding(18)
        .frame(width: 380, height: 120)
    }

    private var fullPanel: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Image(nsImage: Self.appIcon).resizable().frame(width: 22, height: 22)
                Text("Password Safe").font(.headline)
                Spacer()
                if !model.hosts.isEmpty { Text(model.hosts.joined(separator: ", ")).font(.caption).foregroundStyle(.secondary) }
            }
            if let list = model.remote {
                Text(model.waiting ? NSLocalizedString("Approve the request in Password Safe…", comment: "")
                                   : NSLocalizedString("Choose a login. Password Safe will ask you to approve it.", comment: ""))
                    .font(.caption).foregroundStyle(.secondary)
                TextField(NSLocalizedString("Search all entries", comment: ""), text: $model.search)
                    .textFieldStyle(.roundedBorder)
                    .onChange(of: model.search) { _, q in model.searchRemote(q) }
                if !model.error.isEmpty { Text(model.error).foregroundStyle(.red).font(.caption) }
                let searching = model.search.trimmingCharacters(in: .whitespaces).count >= 2
                let shown = searching ? model.searchResults : list
                if shown.isEmpty {
                    Text(searching ? NSLocalizedString("No matching entries.", comment: "")
                                   : NSLocalizedString("No saved login for this website. Search to use another entry.", comment: ""))
                        .font(.callout).foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    List(shown, id: \.self) { s in
                        Button { model.pickRemote(s) } label: {
                            VStack(alignment: .leading) {
                                Text(s.group.isEmpty ? s.name : s.group + " › " + s.name).font(.body)
                                Text([s.username, AutoFillShared.host(s.url) ?? "", s.database.map { URL(fileURLWithPath: $0).lastPathComponent } ?? ""]
                                        .filter { !$0.isEmpty }.joined(separator: " · ")).font(.caption).foregroundStyle(.secondary)
                            }
                        }.buttonStyle(.plain).disabled(model.waiting)
                    }
                }
                if let site = model.hosts.first {
                    Button { model.createRemote() } label: {
                        Label(String(format: NSLocalizedString("New login for %@…", comment: ""), site), systemImage: "person.badge.plus")
                    }
                    .buttonStyle(.link).disabled(model.waiting)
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
