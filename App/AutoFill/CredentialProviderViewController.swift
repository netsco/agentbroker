import AuthenticationServices
import SwiftUI
import AgentBrokerCore

/// AutoFill credential provider: Safari and native apps ask this extension for
/// logins (Chrome and Edge on macOS use their own password managers instead).
/// The extension never caches secrets: each request unlocks the encrypted mirror
/// of the database (master password, or Touch ID if the user enabled it).
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private var model = PickerModel()

    override func loadView() {
        model.cancel = { [weak self] in
            self?.model.cancelled = true
            BridgeClient.cancelAll()     // the app closes its approval prompt
            self?.model.log("autofill", decision: "cancelled")
            self?.extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.userCanceled.rawValue))
        }
        model.onExpand = { [weak self] in
            guard let self else { return }
            self.preferredContentSize = Self.listSize
            (self.view as? NSHostingView<PickerView>)?.setFrameSize(Self.listSize)
        }
        model.complete = { [weak self] user, password in
            self?.extensionContext.completeRequest(withSelectedCredential: ASPasswordCredential(user: user, password: password), completionHandler: nil)
        }
        model.completeCode = { [weak self] code in
            if #available(macOS 15.0, *) {
                self?.extensionContext.completeOneTimeCodeRequest(using: ASOneTimeCodeCredential(code: code), completionHandler: nil)
            }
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

    /// Safari's verification-code field (macOS 15+): our entries with one-time codes.
    @available(macOS 15.0, *)
    override func prepareOneTimeCodeCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        model.codeMode = true
        prepareCredentialList(for: serviceIdentifiers)
    }

    /// A suggestion picked in Safari's list: a login or (macOS 15+) a one-time code.
    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        if #available(macOS 15.0, *), credentialRequest.type == .oneTimeCode { model.codeMode = true }
        let identity = credentialRequest.credentialIdentity
        model.compact = true
        preferredContentSize = Self.compactSize
        (view as? NSHostingView<PickerView>)?.setFrameSize(Self.compactSize)
        model.preselect = identity.recordIdentifier.flatMap(UUID.init(uuidString:))
        model.hosts = [AutoFillShared.host(identity.serviceIdentifier.identifier) ?? identity.serviceIdentifier.identifier]
        model.start()
    }

    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: ASExtensionError.userInteractionRequired.rawValue))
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
    /// Set once the user cancels: late answers are ignored.
    var cancelled = false
    /// A code was picked for the user once (the only matching entry): never again after a denial.
    private var autoPicked = false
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
    /// Filling a verification-code field rather than a login.
    var codeMode = false
    var completeCode: (String) -> Void = { _ in }

    var fileUUID: String? {
        guard let u = AutoFillShared.mirrorURL, let d = try? Data(contentsOf: u), d.count > 200 else { return nil }
        return AutoFillShared.defaults?.string(forKey: "AutoFillFileUUID")
    }

    /// Entries offered by the running app (no secrets); non-nil means "use the app's approval flow".
    @Published var remote: [AgentProtocol.ServiceInfo]?
    @Published var waiting = false
    /// Showing the compact panel for a login picked in Safari's list. Leaving it resizes the
    /// panel back to the full picker (password field, list, search).
    @Published var compact = false { didSet { if oldValue && !compact { onExpand() } } }
    var onExpand: () -> Void = {}
    /// Name of the login being approved, for the compact panel.
    @Published var pendingName = ""

    /// Prefer the app: same per-request approval and access log as AI agents.
    /// Falls back to unlocking here if the app isn't running or the database is locked.
    func start() {
        let req = AgentProtocol.Request(op: .autofillList, client: "AutoFill", hosts: hosts)
        DispatchQueue.global().async {
            let r = BridgeClient.send(req, timeout: 150)   // may wait while you unlock a database
            DispatchQueue.main.async {
                guard !self.cancelled else { return }
                // The app answered: use its approval flow even with no match for this site,
                // so the user can search the database from here.
                if let r, r.status == .ok, let list = r.services {
                    let shown = self.codeMode ? list.filter { $0.fields.contains("totp") } : list
                    self.remote = shown
                    if let p = self.preselect, let s = list.first(where: { $0.id == p.uuidString }) { self.pickRemote(s) }
                    else if self.codeMode, shown.count == 1, !self.autoPicked {
                        // A code field and only one entry with a code for this site: ask for it straight away.
                        self.autoPicked = true
                        self.pickRemote(shown[0])
                    }
                    else { self.compact = false }   // the picked login isn't available: show the list
                } else {
                    // The app can't serve it: unlock here, with the full panel (master password
                    // field) in case Touch ID / the login password isn't available or is cancelled.
                    self.compact = false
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
            let r = BridgeClient.send(req, timeout: 150)
            DispatchQueue.main.async {
                guard seq == self.searchSeq else { return }   // a newer search superseded this one
                let found = r?.services ?? []
                self.searchResults = self.codeMode ? found.filter { $0.fields.contains("totp") } : found
            }
        }
    }

    /// "New login for <site>": the app asks the user to confirm (and edit) a new entry with a
    /// generated password, saves it, and returns it to fill.
    func createRemote() {
        guard !waiting else { return }
        waiting = true
        error = ""
        pendingName = hosts.first ?? ""
        let req = AgentProtocol.Request(op: .autofillCreate, mode: .autofill, client: "AutoFill", hosts: hosts)
        DispatchQueue.global().async {
            // The Add Entry window may stay open a while; wait up to 15 minutes.
            let r = BridgeClient.send(req, timeout: 900)
            DispatchQueue.main.async {
                self.waiting = false
                guard !self.cancelled else { return }
                if let r, r.status == .ok, let u = r.values?["username"], let p = r.values?["password"] {
                    self.complete(u, p)
                } else if let r, r.status != .denied {
                    self.error = r.message ?? NSLocalizedString("Couldn't create the login.", comment: "")
                }
            }
        }
    }

    func pickRemote(_ s: AgentProtocol.ServiceInfo) {
        guard !waiting else { return }   // one approval at a time
        waiting = true
        error = ""
        pendingName = [s.name, s.username].filter { !$0.isEmpty }.joined(separator: " — ")
        let req = AgentProtocol.Request(op: codeMode ? .autofillCode : .autofill, mode: .autofill, client: "AutoFill",
                                        hosts: hosts, entryID: s.id, database: s.database)
        DispatchQueue.global().async {
            let r = BridgeClient.send(req)
            DispatchQueue.main.async {
                self.waiting = false
                guard !self.cancelled else { return }
                if let r, r.status == .ok, let code = r.values?["code"], self.codeMode {
                    self.completeCode(code)      // the app logged it
                } else if let r, r.status == .ok, let u = r.values?["username"], let p = r.values?["password"] {
                    self.complete(u, p)          // the app logged it
                } else if let r, r.status != .locked {
                    // Denied, busy, not found…: say so and stay on the list.
                    self.compact = false
                    self.error = r.message ?? NSLocalizedString("AgentBroker couldn't fill this.", comment: "")
                } else {
                    self.compact = false
                    self.remote = nil            // app went away / locked: unlock here instead
                    self.tryBiometricUnlock()
                }
            }
        }
    }

    /// Touch ID runs off the main thread, so the panel (and its Cancel button) stays responsive.
    func tryBiometricUnlock() {
        guard db == nil, let id = fileUUID else { return }
        let reason = NSLocalizedString("unlock AgentBroker to fill a password", comment: "")
        DispatchQueue.global().async {
            let p = AutoFillShared.loadPassphrase(for: id, reason: reason)
            DispatchQueue.main.async {
                guard let p, !self.cancelled, self.db == nil else { return }
                self.unlockMethod = "touch-id"
                self.unlock(p)
            }
        }
    }

    func unlock(_ pass: String) {
        guard let u = AutoFillShared.mirrorURL, let data = try? Data(contentsOf: u) else {
            error = NSLocalizedString("AutoFill isn’t set up. In AgentBroker, open your database and choose Manage › AutoFill…", comment: "")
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
        let fillable = db.entries.filter { AutoFillShared.fillable($0, in: db) }
        let all = codeMode ? fillable.filter { Self.totp(for: $0, in: db) != nil } : fillable
        let pool = search.isEmpty ? (matched.isEmpty ? all : matched.filter { all.contains($0) }) : all
        let q = search.lowercased()
        return pool.filter { e in q.isEmpty || e.title.lowercased().contains(q) || e.username.lowercased().contains(q) || e.url.lowercased().contains(q) }
            .sorted { $0.title.localizedStandardCompare($1.title) == .orderedAscending }
    }

    /// Aliases without their own key, and shortcuts, use the base entry's (upstream UseBaseTotp).
    static func totp(for e: Entry, in db: PasswordDatabase) -> TOTPParameters? {
        switch e.kind {
        case .shortcut: db.base(of: e)?.totp
        case .alias: e.totp ?? db.base(of: e)?.totp
        case .normal: e.totp
        }
    }

    func pick(_ e: Entry) {
        guard let db, AutoFillShared.fillable(e, in: db) else { return }
        if codeMode {
            guard let code = try? Self.totp(for: e, in: db)?.codeString(at: Date()) else {
                error = NSLocalizedString("That entry has no valid one-time code.", comment: ""); return
            }
            log("autofill-code", decision: "approved", entry: e.group.isEmpty ? e.title : e.group + "." + e.title)
            completeCode(code)
            return
        }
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
                Text(NSLocalizedString("Approve in AgentBroker", comment: "")).font(.headline)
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
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Image(nsImage: Self.appIcon).resizable().frame(width: 32, height: 32)
                VStack(alignment: .leading, spacing: 1) {
                    Text("AgentBroker").font(.headline)
                    if !model.hosts.isEmpty {
                        Text(model.hosts.joined(separator: ", ")).font(.caption).foregroundStyle(.secondary)
                    }
                }
                Spacer()
                if model.waiting { ProgressView().controlSize(.small) }
            }
            if let list = model.remote {
                searchField
                if !model.error.isEmpty { Text(model.error).foregroundStyle(.red).font(.caption) }
                else if model.waiting {
                    Text(NSLocalizedString("Approve the request in AgentBroker…", comment: "")).font(.caption).foregroundStyle(.secondary)
                }
                let searching = model.search.trimmingCharacters(in: .whitespaces).count >= 2
                let shown = searching ? model.searchResults : list
                if shown.isEmpty {
                    VStack(spacing: 6) {
                        Image(systemName: searching ? "magnifyingglass" : "key.slash").font(.system(size: 26)).foregroundStyle(.tertiary)
                        Text(searching ? NSLocalizedString("No matching entries", comment: "")
                                       : model.codeMode ? NSLocalizedString("No one-time code saved for this website", comment: "")
                                       : NSLocalizedString("No saved login for this website", comment: "")).font(.callout)
                        if !searching {
                            Text(NSLocalizedString("Search above to use another entry, or create a new login.", comment: ""))
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    ScrollView {
                        LazyVStack(spacing: 2) {
                            ForEach(shown, id: \.self) { s in
                                LoginRow(title: s.group.isEmpty ? s.name : s.group + " › " + s.name,
                                         detail: [s.username, AutoFillShared.host(s.url) ?? ""].filter { !$0.isEmpty }.joined(separator: " · "),
                                         tag: Set(shown.map(\.database)).count > 1 ? (s.databaseName ?? s.database.map { URL(fileURLWithPath: $0).deletingPathExtension().lastPathComponent }) : nil,
                                         tint: s.databaseColour.flatMap(Color.init(hex:))) { model.pickRemote(s) }
                                    .disabled(model.waiting)
                            }
                        }
                    }
                    .frame(maxHeight: .infinity)
                }
                Divider()
                HStack {
                    if let site = model.hosts.first {
                        Button { model.createRemote() } label: {
                            Label(String(format: NSLocalizedString("New Login for %@…", comment: ""), site), systemImage: "plus.circle.fill")
                                .lineLimit(1).truncationMode(.middle)
                        }
                        .buttonStyle(.borderless)
                        .foregroundStyle(.tint)
                        .disabled(model.waiting)
                    }
                    Spacer()
                    Button(NSLocalizedString("Cancel", comment: "")) { model.cancel() }.keyboardShortcut(.cancelAction)
                }
            } else if model.db == nil {
                SecureField(NSLocalizedString("Master password", comment: ""), text: $pass)
                    .textFieldStyle(.roundedBorder).onSubmit { model.unlock(pass) }
                if !model.error.isEmpty { Text(model.error).foregroundStyle(.red).font(.caption) }
                Spacer()
                HStack {
                    Spacer()
                    Button(NSLocalizedString("Cancel", comment: "")) { model.cancel() }.keyboardShortcut(.cancelAction)
                    Button(NSLocalizedString("Unlock", comment: "")) { model.unlock(pass) }.keyboardShortcut(.defaultAction).disabled(pass.isEmpty)
                }
            } else {
                searchField
                ScrollView {
                    LazyVStack(spacing: 2) {
                        ForEach(model.candidates) { e in
                            LoginRow(title: e.group.isEmpty ? e.title : e.group + " › " + e.title,
                                     detail: [e.username, AutoFillShared.host(e.url) ?? ""].filter { !$0.isEmpty }.joined(separator: " · ")) { model.pick(e) }
                        }
                    }
                }
                .frame(maxHeight: .infinity)
                Divider()
                HStack { Spacer(); Button(NSLocalizedString("Cancel", comment: "")) { model.cancel() }.keyboardShortcut(.cancelAction) }
            }
        }
        .padding(16)
        .frame(width: 460, height: 420)
    }

    private var searchField: some View {
        HStack(spacing: 6) {
            Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
            TextField(NSLocalizedString("Search all entries", comment: ""), text: $model.search)
                .textFieldStyle(.plain)
                .onChange(of: model.search) { _, q in if model.remote != nil { model.searchRemote(q) } }
            if !model.search.isEmpty {
                Button { model.search = "" } label: { Image(systemName: "xmark.circle.fill").foregroundStyle(.tertiary) }
                    .buttonStyle(.plain)
            }
        }
        .padding(.horizontal, 8).padding(.vertical, 6)
        .background(RoundedRectangle(cornerRadius: 7).fill(Color.primary.opacity(0.06)))
    }
}

/// One login in the panel: key icon, title, and username · site · database underneath.
private struct LoginRow: View {
    let title: String
    let detail: String
    var tag: String? = nil
    var tint: Color? = nil
    let action: () -> Void
    @State private var hover = false
    @Environment(\.isEnabled) private var enabled

    var body: some View {
        Button(action: action) {
            HStack(spacing: 10) {
                Image(systemName: "key.fill").font(.system(size: 12)).foregroundStyle(.white)
                    .frame(width: 26, height: 26)
                    .background(Circle().fill((tint ?? Color.accentColor).gradient))
                VStack(alignment: .leading, spacing: 1) {
                    Text(title).font(.system(size: 13, weight: .medium)).lineLimit(1).truncationMode(.middle)
                    if !detail.isEmpty {
                        Text(detail).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                    }
                }
                Spacer(minLength: 0)
                if let tag {
                    Text(tag).font(.caption.weight(.semibold)).lineLimit(1)
                        .padding(.horizontal, 6).padding(.vertical, 1)
                        .overlay(Capsule().strokeBorder((tint ?? .secondary).opacity(0.8)))
                        .foregroundStyle(tint ?? .secondary)
                }
            }
            .padding(.horizontal, 8).padding(.vertical, 6)
            .background(RoundedRectangle(cornerRadius: 7).fill(hover && enabled ? Color.primary.opacity(0.07) : .clear))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .opacity(enabled ? 1 : 0.5)
        .onHover { hover = $0 }
    }
}

extension Color {
    /// From "#RRGGBB".
    init?(hex: String) {
        guard hex.hasPrefix("#"), hex.count == 7, let v = Int(hex.dropFirst(), radix: 16) else { return nil }
        self.init(red: Double((v >> 16) & 0xff) / 255, green: Double((v >> 8) & 0xff) / 255, blue: Double(v & 0xff) / 255)
    }
}
