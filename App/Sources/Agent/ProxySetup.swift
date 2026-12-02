import AppKit
import SwiftUI
import AgentBrokerCore

// MARK: - New or edited proxy entry (guided)

/// An HTTP API that agents use through AgentBroker's proxy: where it is, how the credential is
/// sent, and what agents may do. Checked before saving; Test calls the API once.
struct ProxySetupView: View {
    @State var draft: ProxyDraft
    var editing = false
    /// Whether another entry with the same Group, Title and Username already exists.
    let exists: (ProxyDraft) -> Bool
    let save: (ProxyDraft) -> Void
    let cancel: () -> Void
    var allFields: (() -> Void)?

    @State private var testPath = "/"
    @State private var testing = false
    @State private var testResult: (ok: Bool, text: String)?
    @State private var showProblems = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(editing ? L("Edit Proxy Entry") : L("New Proxy Entry")).font(.headline)
            Text(L("Agents get a local URL for this API and call it without any credential; AgentBroker adds it to each request, within the methods and paths below. The credential never reaches the agent."))
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Form {
                Section {
                    TextField(L("Name"), text: $draft.title)
                    TextField(L("Group"), text: $draft.group)
                } header: { Text(L("Name agents ask for")) } footer: {
                    Text(String(format: L("Agents ask for it by this name, e.g. --proxy API=\"%@\", and call $API/…"), draft.title))
                        .font(.callout).fixedSize(horizontal: false, vertical: true)
                }
                Section {
                    TextField(L("API address"), text: $draft.proxyURL, prompt: Text("https://api.example.com"))
                    Picker(L("Send the credential as"), selection: $draft.auth) {
                        Text(L("Bearer token")).tag(ProxyDraft.Auth.bearer)
                        Text(L("Username and password (Basic)")).tag(ProxyDraft.Auth.basic)
                        Text(L("API key header")).tag(ProxyDraft.Auth.apiKey)
                        Text(L("Custom header")).tag(ProxyDraft.Auth.custom)
                    }
                    switch draft.auth {
                    case .basic: TextField(L("Username"), text: $draft.username)
                    case .apiKey: TextField(L("Header name"), text: $draft.keyHeader, prompt: Text("X-API-Key"))
                    case .custom: TextField(L("Header"), text: $draft.customHeader, prompt: Text("Authorization: token {password}")).font(.callout.monospaced())
                    case .bearer: EmptyView()
                    }
                    SecureField(draft.auth == .basic ? L("Password") : L("API token or key"), text: $draft.secret)
                } header: { Text(L("The API")) } footer: {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(String(format: L("Each request gets: %@"), draft.header.replacingOccurrences(of: "{password}", with: "•••").replacingOccurrences(of: "{basic}", with: "•••")))
                            .font(.callout.monospaced())
                        Text(L("https only (plain http only to this Mac). Requests can't leave this address: redirects are passed back, not followed."))
                            .font(.callout).fixedSize(horizontal: false, vertical: true)
                    }
                }
                Section {
                    HStack(spacing: 14) {
                        ForEach(ProxyDraft.allMethods, id: \.self) { m in
                            Toggle(m, isOn: Binding(get: { draft.methods.contains(m) },
                                                    set: { on in if on { draft.methods.insert(m) } else { draft.methods.remove(m) } }))
                                .toggleStyle(.checkbox)
                        }
                    }
                    TextField(L("Allowed paths"), text: $draft.paths, prompt: Text(L("everything, or e.g. /repos/acme/**, /user")))
                } header: { Text(L("What agents may do")) } footer: {
                    Text(L("GET and HEAD only read. Paths: * matches within one part of the path, ** any number of parts; empty allows every path under the address. Anything else gets 403 and is logged."))
                        .font(.callout).fixedSize(horizontal: false, vertical: true)
                }
            }
            .formStyle(.grouped)
            .frame(minHeight: 420)
            if let r = testResult {
                Label(r.text, systemImage: r.ok ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                    .font(.callout).foregroundStyle(r.ok ? .green : .orange)
                    .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            }
            if showProblems, !allProblems.isEmpty {
                VStack(alignment: .leading, spacing: 2) { ForEach(allProblems, id: \.self) { Text("• " + $0) } }
                    .font(.callout).foregroundStyle(.red)
            }
            HStack {
                Button(L("Test")) { runTest() }.disabled(testing)
                    .help(L("Calls the API once with the credential (GET on the path beside it) and shows whether it was accepted."))
                TextField("", text: $testPath, prompt: Text("/user")).frame(width: 140).font(.callout.monospaced())
                if testing { ProgressView().controlSize(.small) }
                if let allFields { Button(L("Edit All Fields…"), action: allFields) }
                Spacer()
                Button(L("Cancel"), action: cancel).keyboardShortcut(.cancelAction)
                Button(L("Save")) { if allProblems.isEmpty { save(draft) } else { showProblems = true } }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(20).frame(width: 620)
        .onChange(of: draft) { testResult = nil }
    }

    private var allProblems: [String] {
        draft.problems + (exists(draft) ? [L("An entry with this Group and Name already exists; change the name.")] : [])
    }

    private func runTest() {
        guard draft.problems.isEmpty else { showProblems = true; return }
        testing = true; testResult = nil
        let d = draft, path = testPath
        Task {
            let r: (Bool, String)
            do { let t = try await d.test(path: path); r = (t.ok, t.message) } catch { r = (false, error.localizedDescription) }
            if draft == d { testResult = r }
            testing = false
        }
    }
}

extension MainWindowController {
    /// Manage › New Proxy Entry… (in the frontmost database).
    @objc func newProxyEntry(_ sender: Any?) { addProxyEntry() }

    /// The guided New Proxy Entry sheet; once saved the entry is allowed for AI agents.
    func addProxyEntry() {
        guard let w = window, !session.isLocked else { return }
        var sheet: EditorSheet?
        sheet = EditorSheet.present(on: w, title: L("New Proxy Entry")) { s in
            ProxySetupView(draft: ProxyDraft(), exists: { [weak self] d in
                let e = d.entry()
                return self?.session.db.entries.contains { $0.group == e.group && $0.title == e.title && $0.username == e.username } ?? false
            }, save: { [weak self] d in
                s.close()
                guard let self, !self.session.isLocked else { return }
                let e = d.entry()
                self.session.perform(L("Add Entry"), touched: [e.uuid]) { $0.update(e) }
                AgentAccess.set(e.uuid, allowed: true, in: self.session)
                self.reveal(e.uuid)
            }, cancel: { s.close() })
        }
        sheet?.closeOnLock(session) { sheet?.close() }
    }

    /// The same sheet for an existing proxy entry; false if it can't show it.
    func editProxyEntry(_ old: Entry, allFields: @escaping () -> Void) -> Bool {
        guard let w = window, !session.isLocked, let draft = ProxyDraft(entry: old) else { return false }
        let uuid = old.uuid
        var sheet: EditorSheet?
        sheet = EditorSheet.present(on: w, title: L("Edit Proxy Entry")) { s in
            ProxySetupView(draft: draft, editing: true, exists: { [weak self] d in
                let e = d.entry(updating: old)
                return self?.session.db.entries.contains { $0.uuid != uuid && $0.group == e.group && $0.title == e.title && $0.username == e.username } ?? false
            }, save: { [weak self] d in
                s.close()
                guard let self, !self.session.isLocked, let current = self.session.db.entries.first(where: { $0.uuid == uuid }) else { return }
                let e = d.entry(updating: current)
                guard e != current else { return }
                self.session.perform(L("Edit Entry"), touched: [uuid]) { $0.update(e) }
            }, cancel: { s.close() }, allFields: { s.close(); allFields() })
        }
        sheet?.closeOnLock(session) { sheet?.close() }
        return true
    }
}
