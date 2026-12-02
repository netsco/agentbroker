import AppKit
import SwiftUI
import AgentBrokerCore

// MARK: - New or edited token source (guided)

/// Asks only for what the provider needs, checks it, can try it for real, and saves an entry
/// with the reserved field names. Used to add a source and to edit one; Edit All Fields…
/// opens the ordinary entry editor instead.
struct TokenSourceSetupView: View {
    @State var draft: TokenSourceDraft
    /// Editing an existing entry (its name is then never renamed for you).
    var editing = false
    /// Whether another entry with the same Group, Title and Username already exists.
    let exists: (TokenSourceDraft) -> Bool
    let save: (TokenSourceDraft) -> Void
    let cancel: () -> Void
    /// Editing only: close and open the ordinary entry editor.
    var allFields: (() -> Void)?

    @State private var testing = false
    @State private var testResult: (ok: Bool, text: String)?
    @State private var showProblems = false
    @State private var showPermissions = false
    @State private var showZones = false
    @State private var nameEdited = false

    private var suggestedName: String {
        let scope = draft.provider == .cloudflare
            ? draft.zones.map { $0.name.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
            : draft.repositories.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        guard !scope.isEmpty else { return draft.provider.displayName }
        let shown = scope.prefix(2).joined(separator: ", ") + (scope.count > 2 ? " +\(scope.count - 2)" : "")
        return "\(draft.provider.displayName) (\(shown))"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(String(format: editing ? L("Edit %@ Token Source") : L("New %@ Token Source"), draft.provider.displayName)).font(.headline)
            Text(L("Agents never see this credential. AgentBroker uses it to make a short-lived, narrower token for each approved command, and revokes it afterwards."))
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Form {
                Section {
                    TextField(L("Name"), text: Binding(get: { draft.title }, set: { draft.title = $0; nameEdited = true }))
                    TextField(L("Group"), text: $draft.group)
                } header: { Text(L("Name agents ask for")) } footer: {
                    Text(String(format: L("Agents request tokens by this name, e.g. --token %@=\"%@\". Make one source per scope if you like (e.g. one per zone) and give each its own name."),
                                draft.provider.defaultEnv, draft.title))
                        .font(.callout).fixedSize(horizontal: false, vertical: true)
                }
                credentialSection
                limitsSection
            }
            .formStyle(.grouped)
            .frame(minHeight: 380)
            if let r = testResult {
                Label(r.text, systemImage: r.ok ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                    .font(.callout).foregroundStyle(r.ok ? .green : .orange)
                    .fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            }
            if showProblems, !allProblems.isEmpty {
                VStack(alignment: .leading, spacing: 2) {
                    ForEach(allProblems, id: \.self) { Text("• " + $0) }
                }.font(.callout).foregroundStyle(.red)
            }
            HStack {
                Button(L("Test")) { runTest() }
                    .disabled(testing)
                    .help(L("Makes a short-lived token with every allowed permission, then revokes it (GitHub tokens are made for an hour; OAuth 2 needs a Revoke URL to be revoked)."))
                if testing { ProgressView().controlSize(.small) }
                if let allFields {
                    Button(L("Edit All Fields…"), action: allFields)
                        .help(L("Closes this sheet without saving and opens the full entry editor (username, notes, other fields)."))
                }
                Spacer()
                Button(L("Cancel"), action: cancel).keyboardShortcut(.cancelAction)
                Button(L("Save")) {
                    if allProblems.isEmpty { save(draft) } else { showProblems = true }
                }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(20).frame(width: 620)
        .onChange(of: draft) { testResult = nil }
        .onAppear { if editing { nameEdited = true } }
        // Until you type a name, it follows the zones or repositories chosen.
        .onChange(of: draft.zones.map(\.name)) { if !nameEdited { draft.title = suggestedName } }
        .onChange(of: draft.repositories) { if !nameEdited { draft.title = suggestedName } }
    }

    // MARK: Requirements on the parent credential

    enum Need { case required, optional, avoid }

    private var requirements: (intro: String, items: [(Need, String)]) {
        switch draft.provider {
        case .cloudflare where draft.accountOwned:
            return (L("Create it at Manage Account › Account API Tokens."), [
                (.required, L("Account › Account API Tokens › Edit: lets it create the short-lived tokens.")),
                (.optional, L("Zone › Zone › Read (all zones of the account): only for Look Up Zones.")),
                (.avoid, L("Anything else. It can already give new tokens any permission the account has; Allowed Permissions below is what limits them.")),
            ])
        case .cloudflare:
            return (L("Create it at My Profile › API Tokens, from the \"Create additional tokens\" template. Most people want this kind."), [
                (.required, L("User › API Tokens › Edit (the template's API Tokens Write): lets it create the short-lived tokens and list permission names.")),
                (.optional, L("Zone › Zone › Read (all zones): only for Look Up Zones. Without it, paste each Zone ID.")),
                (.avoid, L("Anything else. It can already give new tokens any permission your user has; Allowed Permissions below is what limits them.")),
                (.avoid, L("An Account ID: user tokens can't use the account endpoints (that gives HTTP 403).")),
            ])
        case .linode:
            return (L("Create it at Profile › API Tokens."), [
                (.required, L("Account: Read/Write: needed to create tokens.")),
                (.required, L("Every scope agents may ask for (e.g. Domains: Read/Write): new tokens never get more than it has.")),
                (.optional, L("A long expiry: when it expires, minting stops until you replace it.")),
            ])
        case .githubApp:
            return (L("Create a GitHub App (Settings › Developer settings › GitHub Apps), generate a private key, and install the app on the account or organisation."), [
                (.required, L("The app's own permissions must include every permission agents may ask for; tokens can only narrow them.")),
                (.required, L("Installed on the repositories agents may use. The App ID is on the app's page; the Installation ID ends the installation's settings URL (or give the Owner).")),
                (.avoid, L("Write access to Administration, Members or other organisation-admin permissions on the app: tokens are never given it (read access is allowed).")),
            ])
        case .oauth2:
            return (L("A client registered with the provider for the client credentials grant."), [
                (.required, L("Allowed to request every scope agents may ask for.")),
                (.optional, L("A revocation endpoint (Revoke URL), so tokens end when the command finishes; otherwise they last until they expire.")),
                (.required, L("Tokens must state their lifetime (expires_in); longer than Max Lifetime is refused.")),
            ])
        }
    }

    private var requirementsView: some View {
        let r = requirements
        return VStack(alignment: .leading, spacing: 4) {
            Text(r.intro).fixedSize(horizontal: false, vertical: true)
            ForEach(Array(r.items.enumerated()), id: \.offset) { _, item in
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    switch item.0 {
                    case .required: Text(L("Needs")).bold().foregroundStyle(.primary)
                    case .optional: Text(L("Optional")).bold().foregroundStyle(.secondary)
                    case .avoid: Text(L("Avoid")).bold().foregroundStyle(.orange)
                    }
                    Text(item.1).fixedSize(horizontal: false, vertical: true)
                }
            }
            if !draft.providerURL.isEmpty, let u = URL(string: draft.providerURL) { Link(draft.providerURL, destination: u) }
        }.font(.callout)
    }

    private var allProblems: [String] {
        draft.problems + (exists(draft) ? [L("An entry with this Group and Title already exists; change the title.")] : [])
    }

    // MARK: Credential

    @ViewBuilder private var credentialSection: some View {
        switch draft.provider {
        case .cloudflare:
            Section {
                Picker(L("Token type"), selection: $draft.accountOwned) {
                    Text(L("User token")).tag(false)
                    Text(L("Account-owned token")).tag(true)
                }
                .pickerStyle(.segmented)
                if draft.accountOwned {
                    TextField(L("Account ID"), text: $draft.accountID, prompt: Text(L("32 characters, on the account's Overview page")))
                }
                SecureField(L("API token"), text: $draft.secret)
            } header: { Text(L("Parent token")) } footer: { requirementsView }
        case .linode:
            Section {
                SecureField(L("Personal access token"), text: $draft.secret)
            } header: { Text(L("Parent token")) } footer: { requirementsView }
        case .githubApp:
            Section {
                TextField(L("App ID"), text: $draft.appID)
                TextField(L("Installation ID"), text: $draft.installationID, prompt: Text(L("or give the Owner")))
                TextField(L("Owner"), text: $draft.owner, prompt: Text(L("user or organisation")))
                VStack(alignment: .leading, spacing: 4) {
                    Text(L("Private key (.pem)"))
                    TextEditor(text: $draft.secret).font(.callout.monospaced()).frame(height: 70)
                    Button(L("Choose .pem File…")) { choosePEM() }
                }
            } header: { Text(L("GitHub App")) } footer: { requirementsView }
        case .oauth2:
            Section {
                TextField(L("Token URL"), text: $draft.tokenURL)
                TextField(L("Client ID"), text: $draft.clientID)
                SecureField(L("Client secret"), text: $draft.secret)
                TextField(L("Revoke URL"), text: $draft.revokeURL, prompt: Text(L("optional (RFC 7009)")))
            } header: { Text(L("Client credentials")) } footer: { requirementsView }
        }
    }

    // MARK: Limits

    @ViewBuilder private var limitsSection: some View {
        Section {
            HStack {
                TextField(L("Allowed Permissions"), text: $draft.permissions, prompt: Text(permissionsPrompt))
                if TokenPermissionCatalog.hasList(draft.provider) {
                    Button(L("Choose…")) { showPermissions = true }
                        .popover(isPresented: $showPermissions, arrowEdge: .trailing) {
                            TokenPermissionPicker(draft: $draft)
                        }
                }
            }
            switch draft.provider {
            case .cloudflare:
                // Rows find their zone by id, never by index: removing one (or the lookup
                // replacing the list) must not leave a field bound to a vanished index.
                ForEach(draft.zones.map(\.id), id: \.self) { id in
                    HStack {
                        TextField(L("Zone"), text: zoneField(id, \.name), prompt: Text("example.com")).labelsHidden()
                        TextField(L("Zone ID"), text: zoneField(id, \.zoneID), prompt: Text(L("Zone ID"))).labelsHidden()
                            .font(.callout.monospaced())
                        Button { draft.zones.removeAll { $0.id == id } } label: { Image(systemName: "minus.circle") }
                            .buttonStyle(.borderless)
                    }
                }
                HStack {
                    Button(L("Look Up Zones…")) { showZones = true }
                        .popover(isPresented: $showZones, arrowEdge: .trailing) { CloudflareZonePicker(draft: $draft) }
                    Button(L("Add Zone by Hand")) { draft.zones.append(.init()) }
                }
            case .githubApp:
                TextField(L("Repositories"), text: $draft.repositories, prompt: Text(L("owner/repo, … (empty: all of the installation's)")))
            case .linode, .oauth2: EmptyView()
            }
            if draft.provider != .githubApp {
                Stepper(value: $draft.maxLifetime, in: 1...1440, step: 5) {
                    Text(String(format: L("Max Lifetime: %d minutes"), draft.maxLifetime))
                }
            }
        } header: { Text(L("What agents may ask for")) } footer: { help(limitsHelp, link: nil) }
    }

    private func zoneField(_ id: UUID, _ kp: WritableKeyPath<TokenSourceDraft.Zone, String>) -> Binding<String> {
        Binding(get: { draft.zones.first { $0.id == id }?[keyPath: kp] ?? "" },
                set: { v in if let i = draft.zones.firstIndex(where: { $0.id == id }) { draft.zones[i][keyPath: kp] = v } })
    }

    private var permissionsPrompt: String {
        switch draft.provider {
        case .cloudflare: "DNS Write, Zone Read"
        case .linode: "linodes:read_only, domains:read_write"
        case .githubApp: "contents:read, pull_requests:write"
        case .oauth2: "read write"
        }
    }

    private var limitsHelp: String {
        switch draft.provider {
        case .cloudflare:
            L("Permission names as Cloudflare shows them. Zones: tokens only cover these, and an agent can only name (--resource) a zone listed here with its Zone ID, from the zone's Overview page. No zones: tokens cover every zone the parent token reaches. Account permissions (Workers, Pages…) need an account-owned token and no zones.")
        case .linode: L("Linode scopes. Account read/write and * are never given to new tokens.")
        case .githubApp: L("name:level pairs. Tokens last one hour.")
        case .oauth2: L("Scopes are case-sensitive. The server decides how long tokens last; longer than Max Lifetime is refused.")
        }
    }

    private func help(_ text: String, link: String?) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(text).fixedSize(horizontal: false, vertical: true)
            if let link, let u = URL(string: link), !link.isEmpty { Link(link, destination: u) }
        }.font(.callout)
    }

    // MARK: Actions

    private func runTest() {
        guard draft.problems.isEmpty else { showProblems = true; return }
        testing = true; testResult = nil
        let d = draft
        Task {
            // Only show the result if the form still holds what was tested.
            let r: (Bool, String)
            do {
                let t = try await d.test()
                r = (t.ok, t.message)
                // Still alive: retried in the background and at quit like minted tokens.
                if let left = t.leftover { MintedTokens.shared.track(left, entry: d.title, summary: "setup test") }
            }
            catch { r = (false, error.localizedDescription) }
            if draft == d { testResult = r }
            testing = false
        }
    }

    private func choosePEM() {
        let p = NSOpenPanel()
        p.allowedContentTypes = [.init(filenameExtension: "pem") ?? .data, .data]
        guard p.runModal() == .OK, let u = p.url, let s = try? String(contentsOf: u, encoding: .utf8) else { return }
        draft.secret = s
    }
}

extension MainWindowController {
    /// The guided New Token Source sheet; once saved the entry is allowed for AI agents.
    func addTokenSource(_ p: TokenProvider) {
        guard let w = window, !session.isLocked else { return }
        var sheet: EditorSheet?
        sheet = EditorSheet.present(on: w, title: L("New Token Source")) { s in
            TokenSourceSetupView(draft: TokenSourceDraft(provider: p), exists: { [weak self] d in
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

    /// The same sheet for an existing token source. False if the entry isn't one it can show
    /// (the caller then uses the ordinary editor).
    func editTokenSource(_ old: Entry, allFields: @escaping () -> Void) -> Bool {
        guard let w = window, !session.isLocked, let draft = TokenSourceDraft(entry: old) else { return false }
        let uuid = old.uuid
        var sheet: EditorSheet?
        sheet = EditorSheet.present(on: w, title: L("Edit Token Source")) { s in
            TokenSourceSetupView(draft: draft, editing: true, exists: { [weak self] d in
                let e = d.entry(updating: old)
                return self?.session.db.entries.contains { $0.uuid != uuid && $0.group == e.group && $0.title == e.title && $0.username == e.username } ?? false
            }, save: { [weak self] d in
                s.close()
                guard let self, !self.session.isLocked,
                      let current = self.session.db.entries.first(where: { $0.uuid == uuid }) else { return }
                // Built on the entry as it is now, in case it changed while the sheet was open.
                let e = d.entry(updating: current)
                guard e != current else { return }
                self.session.perform(L("Edit Entry"), touched: [uuid]) { $0.update(e) }
            }, cancel: { s.close() }, allFields: { s.close(); allFields() })
        }
        sheet?.closeOnLock(session) { sheet?.close() }
        return true
    }
}

/// A checklist of the provider's permissions; ticking edits the Allowed Permissions text.
struct TokenPermissionPicker: View {
    @Binding var draft: TokenSourceDraft
    @State private var options: [TokenPermissionOption] = []
    @State private var error: String?
    @State private var loading = true
    @State private var query = ""

    private var chosen: [String] {
        draft.permissions.split(whereSeparator: { $0 == "," || $0.isNewline })
            .map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }
    private func isOn(_ n: String) -> Bool { chosen.contains { $0.caseInsensitiveCompare(n) == .orderedSame } }
    private func set(_ n: String, _ on: Bool) {
        var list = chosen.filter { $0.caseInsensitiveCompare(n) != .orderedSame }
        if on { list.append(n) }
        draft.permissions = list.joined(separator: ", ")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            TextField("", text: $query, prompt: Text(L("Filter")))
                .textFieldStyle(.roundedBorder)
            if loading {
                HStack { ProgressView().controlSize(.small); Text(draft.provider == .cloudflare ? L("Asking Cloudflare…") : "") }
                    .frame(maxWidth: .infinity, minHeight: 80)
            } else if let error {
                Text(error).foregroundStyle(.orange).font(.callout).fixedSize(horizontal: false, vertical: true)
            } else {
                let q = query.lowercased()
                let shown = options.filter { q.isEmpty || $0.name.lowercased().contains(q) }
                List {
                    ForEach(Array(Set(shown.map(\.group))).sorted(), id: \.self) { g in
                        Section(g) {
                            ForEach(shown.filter { $0.group == g }) { o in
                                Toggle(isOn: Binding(get: { isOn(o.name) }, set: { set(o.name, $0) })) {
                                    Text(o.name).foregroundStyle(o.unavailable == nil ? .primary : .secondary)
                                }
                                .disabled(o.unavailable != nil && !isOn(o.name))
                                .help(o.unavailable ?? "")
                            }
                        }
                    }
                }
                .frame(height: 320)
            }
            Text(String(format: L("%d chosen"), chosen.count)).font(.callout).foregroundStyle(.secondary)
        }
        .padding(12).frame(width: 340)
        .task {
            do { options = try await TokenPermissionCatalog.options(for: draft) }
            catch { self.error = error.localizedDescription }
            loading = false
        }
    }
}

/// The parent token's zones (needs Zone Read on it); ticking adds the zone with its ID.
struct CloudflareZonePicker: View {
    @Binding var draft: TokenSourceDraft
    @State private var zones: [TokenSourceDraft.Zone] = []
    @State private var error: String?
    @State private var loading = true
    @State private var query = ""

    private func isOn(_ z: TokenSourceDraft.Zone) -> Bool {
        draft.zones.contains { $0.zoneID.lowercased() == z.zoneID.lowercased() || $0.name.lowercased() == z.name.lowercased() }
    }
    private func set(_ z: TokenSourceDraft.Zone, _ on: Bool) {
        draft.zones.removeAll { $0.zoneID.lowercased() == z.zoneID.lowercased() || $0.name.lowercased() == z.name.lowercased()
            || ($0.name.trimmingCharacters(in: .whitespaces).isEmpty && $0.zoneID.trimmingCharacters(in: .whitespaces).isEmpty) }
        if on { draft.zones.append(.init(name: z.name, zoneID: z.zoneID)) }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            TextField("", text: $query, prompt: Text(L("Filter"))).textFieldStyle(.roundedBorder)
            if loading {
                HStack { ProgressView().controlSize(.small); Text(L("Asking Cloudflare…")) }.frame(maxWidth: .infinity, minHeight: 80)
            } else if let error {
                Text(error).foregroundStyle(.orange).font(.callout).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            } else if zones.isEmpty {
                Text(L("The token can't see any zones.")).foregroundStyle(.secondary)
            } else {
                let q = query.lowercased()
                List(zones.filter { q.isEmpty || $0.name.lowercased().contains(q) }) { z in
                    Toggle(isOn: Binding(get: { isOn(z) }, set: { set(z, $0) })) {
                        VStack(alignment: .leading, spacing: 0) {
                            Text(z.name)
                            Text(z.zoneID).font(.callout.monospaced()).foregroundStyle(.secondary)
                        }
                    }
                }
                .frame(height: 300)
                Text(L("No zones ticked: tokens cover every zone the parent token reaches.")).font(.callout).foregroundStyle(.secondary)
            }
        }
        .padding(12).frame(width: 360)
        .task {
            do { zones = try await TokenPermissionCatalog.zones(for: draft) }
            catch { self.error = error.localizedDescription }
            loading = false
        }
    }
}
