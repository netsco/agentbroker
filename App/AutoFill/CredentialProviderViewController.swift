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
        model.tryBiometricUnlock()
    }

    /// Called when the user picks one of our suggestions in the QuickType bar.
    override func prepareInterfaceToProvideCredential(for credentialIdentity: ASPasswordCredentialIdentity) {
        model.preselect = credentialIdentity.recordIdentifier.flatMap(UUID.init(uuidString:))
        model.hosts = [AutoFillShared.host(credentialIdentity.serviceIdentifier.identifier) ?? credentialIdentity.serviceIdentifier.identifier]
        model.tryBiometricUnlock()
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
            db = PasswordDatabase(file: try PWSV3File.read(data, passphrase: pass))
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
            if model.db == nil {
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
