// The guided "New Token Source" form: only the fields a provider needs, checked before saving,
// and written to an entry with the reserved field names TokenSource reads. Fields a provider
// (or a Cloudflare user token) doesn't use are never written, so they can't be filled in by
// mistake.

import Foundation

public struct TokenSourceDraft: Sendable, Equatable {
    /// A Cloudflare zone and its id (the parent token has no Zone Read to look names up).
    public struct Zone: Sendable, Equatable, Identifiable {
        public var id = UUID()
        public var name: String
        public var zoneID: String
        public init(name: String = "", zoneID: String = "") { self.name = name; self.zoneID = zoneID }
    }

    public var provider: TokenProvider
    public var title: String
    public var group = "Token Sources"
    /// The parent credential: API token, personal access token, client secret or (GitHub App)
    /// the private key PEM.
    public var secret = ""
    public var permissions: String
    public var maxLifetime = 60

    // Cloudflare
    /// An account-owned parent token (Account ID set) rather than a user token.
    public var accountOwned = false
    public var accountID = ""
    public var zones: [Zone] = []
    // GitHub App
    public var appID = ""
    public var installationID = ""
    public var owner = ""
    public var repositories = ""
    // OAuth 2
    public var tokenURL = "https://"
    public var clientID = ""
    public var revokeURL = ""

    public init(provider: TokenProvider) {
        self.provider = provider
        title = provider.displayName
        switch provider {
        case .cloudflare: permissions = "DNS Write, Zone Read"
        case .linode: permissions = "linodes:read_only"
        case .githubApp: permissions = "contents:read"
        case .oauth2: permissions = ""
        }
    }

    /// The form for an existing token-source entry, or nil if it isn't one this form can show
    /// (not a token source, an alias or shortcut, or an unknown provider).
    public init?(entry e: Entry) {
        guard case .normal = e.kind, let p = TokenSource.provider(of: e) else { return nil }
        self.init(provider: p)
        func v(_ n: String) -> String {
            e.customFields.first { $0.name.caseInsensitiveCompare(n) == .orderedSame }?.value.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        }
        title = e.title
        group = e.group
        permissions = TokenSource.list(v("Allowed Permissions")).joined(separator: ", ")
        maxLifetime = Int(v("Max Lifetime")) ?? 60
        let resources = TokenSource.list(v("Allowed Resources"))
        switch p {
        case .cloudflare:
            secret = e.password
            accountID = v("Account ID")
            accountOwned = !accountID.isEmpty
            zones = resources.map { r in
                let parts = r.split(separator: "=", maxSplits: 1).map { String($0).trimmingCharacters(in: .whitespaces) }
                return Zone(name: parts[0], zoneID: parts.count > 1 ? parts[1] : "")
            }
        case .linode:
            secret = e.password
        case .githubApp:
            secret = [v("Private Key"), e.password, e.notes].first { $0.contains("PRIVATE KEY-----") }.map(Self.trim) ?? ""
            appID = v("App ID"); installationID = v("Installation ID"); owner = v("Owner")
            repositories = resources.joined(separator: ", ")
        case .oauth2:
            secret = e.password
            tokenURL = v("Token URL"); clientID = v("Client ID"); revokeURL = v("Revoke URL")
        }
    }

    /// `old` with this form's settings: its UUID, username, notes, history and any fields the
    /// form doesn't manage (including Default Permissions) are kept; the token-source fields
    /// are replaced, so one the form leaves out (an Account ID on a user token) is removed.
    public func entry(updating old: Entry, now: Date = Date()) -> Entry {
        let new = entry()
        var e = old
        if e.title != new.title { e.title = new.title }
        if e.group != new.group { e.group = new.group }
        if e.url.isEmpty { e.url = new.url }
        // GitHub keeps the key in Private Key, so a PEM left in the password moves there.
        if e.password != new.password { e.changePassword(new.password, now: now) }
        let managed = TokenSource.reservedFields.subtracting(["default permissions"])
        // Fields stay where they were; new ones go at the end.
        var added = new.customFields
        var fields: [CustomField] = []
        for f in old.customFields {
            guard managed.contains(f.name.lowercased()) else { fields.append(f); continue }
            if let i = added.firstIndex(where: { $0.name.caseInsensitiveCompare(f.name) == .orderedSame }) { fields.append(added.remove(at: i)) }
        }
        fields += added
        if e.customFields != fields { e.customFields = fields }
        if e != old { e.modified = now }
        return e
    }

    /// Where the parent credential is created.
    public var providerURL: String {
        switch provider {
        case .cloudflare: "https://dash.cloudflare.com/profile/api-tokens"
        case .linode: "https://cloud.linode.com/profile/tokens"
        case .githubApp: "https://github.com/settings/apps"
        case .oauth2: ""
        }
    }

    static func trim(_ s: String) -> String { s.trimmingCharacters(in: .whitespacesAndNewlines) }
    static func isHex32(_ s: String) -> Bool { s.count == 32 && s.allSatisfy(\.isHexDigit) }
    var permissionList: [String] { TokenSource.list(permissions) }
    var repositoryList: [String] { TokenSource.list(repositories) }
    /// Rows the user left completely empty are ignored.
    var filledZones: [Zone] { zones.filter { !Self.trim($0.name).isEmpty || !Self.trim($0.zoneID).isEmpty } }

    /// What must be fixed before saving (empty: ready).
    public var problems: [String] {
        var out: [String] = []
        if Self.trim(title).isEmpty { out.append("Give the entry a title.") }
        let secret = Self.trim(self.secret)
        switch provider {
        case .cloudflare:
            if secret.isEmpty { out.append("Paste the Cloudflare API token.") }
            else if Self.isHex32(secret) { out.append("That looks like an account or zone ID, not an API token.") }
            if accountOwned, !Self.isHex32(Self.trim(accountID)) {
                out.append("Account ID is 32 hexadecimal characters (on the account's Overview page).")
            }
            for z in filledZones {
                let n = Self.trim(z.name)
                if n.isEmpty || n.range(of: #"^[A-Za-z0-9][A-Za-z0-9.-]*$"#, options: .regularExpression) == nil {
                    out.append("\"\(n)\" isn't a zone name like example.com.")
                }
                if !Self.isHex32(Self.trim(z.zoneID)) { out.append("Give \(n.isEmpty ? "each zone" : n) its 32-character Zone ID (on the zone's Overview page).") }
            }
        case .linode:
            if secret.isEmpty { out.append("Paste the Linode personal access token.") }
        case .githubApp:
            if !secret.contains("PRIVATE KEY-----") { out.append("Paste the app's private key (the whole .pem file).") }
            if Self.trim(appID).isEmpty { out.append("Give the App ID (on the app's settings page).") }
            if Self.trim(installationID).isEmpty, Self.trim(owner).isEmpty { out.append("Give the Installation ID or the Owner.") }
            if !Self.trim(installationID).isEmpty, !Self.trim(installationID).allSatisfy(\.isNumber) { out.append("Installation ID is a number.") }
            let repos = repositoryList
            if repos.contains(where: { $0.split(separator: "/").count != 2 }) { out.append("Name repositories as owner/repo.") }
            else if Set(repos.map { $0.split(separator: "/")[0].lowercased() }).count > 1 { out.append("List one owner's repositories only.") }
        case .oauth2:
            if secret.isEmpty { out.append("Paste the client secret.") }
            if URL(string: Self.trim(tokenURL))?.scheme != "https" || Self.trim(tokenURL) == "https://" { out.append("Token URL must be an https URL.") }
            if Self.trim(clientID).isEmpty { out.append("Give the Client ID.") }
            if !Self.trim(revokeURL).isEmpty, URL(string: Self.trim(revokeURL))?.scheme != "https" { out.append("Revoke URL must be an https URL.") }
        }
        // Required for every provider: an empty list would let a request name anything.
        if permissionList.isEmpty { out.append(provider == .oauth2 ? "List the scopes agents may ask for." : "List at least one allowed permission.") }
        if provider != .githubApp, !(1...1440).contains(maxLifetime) { out.append("Max Lifetime is 1 to 1440 minutes.") }
        // Checked against a TokenSource of the same provider (the rule only needs that).
        let probe = (try? TokenSource(entry: TokenPermissionCatalog.probeEntry(provider), password: "x"))
        if let p = probe, let bad = permissionList.first(where: p.canMintTokens) {
            out.append("\"\(bad)\" would let new tokens create more tokens; leave it out.")
        }
        return out
    }

    /// The entry to save. Only the fields this provider (and token kind) uses are written.
    public func entry() -> Entry {
        var e = Entry(title: Self.trim(title))
        e.group = Self.trim(group)
        e.url = providerURL
        func f(_ n: String, _ v: String, sensitive: Bool = false) -> CustomField { CustomField(name: n, value: v, sensitive: sensitive) }
        var fields = [f(TokenSource.fieldName, provider.rawValue)]
        let perms = permissionList.joined(separator: ", ")
        switch provider {
        case .cloudflare:
            e.password = Self.trim(secret)
            if accountOwned { fields.append(f("Account ID", Self.trim(accountID).lowercased())) }
            fields.append(f("Allowed Permissions", perms))
            let zones = filledZones.map { "\(Self.trim($0.name).lowercased())=\(Self.trim($0.zoneID).lowercased())" }
            if !zones.isEmpty { fields.append(f("Allowed Resources", zones.joined(separator: ", "))) }
            fields.append(f("Max Lifetime", String(maxLifetime)))
            e.notes = accountOwned
                ? "Password: an account-owned Cloudflare API token with Account API Tokens Edit, and nothing else."
                : "Password: a Cloudflare user API token from the \"Create additional tokens\" template (API Tokens Write), and nothing else."
        case .linode:
            e.password = Self.trim(secret)
            fields += [f("Allowed Permissions", perms), f("Max Lifetime", String(maxLifetime))]
            e.notes = "Password: a Linode personal access token with Account read/write. New tokens never get more scopes than it has."
        case .githubApp:
            fields.append(f("App ID", Self.trim(appID)))
            if !Self.trim(installationID).isEmpty { fields.append(f("Installation ID", Self.trim(installationID))) }
            if !Self.trim(owner).isEmpty { fields.append(f("Owner", Self.trim(owner))) }
            fields.append(f("Private Key", Self.trim(secret) + "\n", sensitive: true))
            fields.append(f("Allowed Permissions", perms))
            if !repositoryList.isEmpty { fields.append(f("Allowed Resources", repositoryList.joined(separator: ", "))) }
            e.notes = "Installation tokens last one hour."
        case .oauth2:
            e.password = Self.trim(secret)
            fields += [f("Token URL", Self.trim(tokenURL)), f("Client ID", Self.trim(clientID))]
            if !Self.trim(revokeURL).isEmpty { fields.append(f("Revoke URL", Self.trim(revokeURL))) }
            fields.append(f("Allowed Permissions", perms))
            fields.append(f("Max Lifetime", String(maxLifetime)))
            e.notes = "Client credentials grant. Password: the client secret."
        }
        e.customFields = fields
        return e
    }

    public struct TestResult: Sendable {
        /// The token was made and is gone (revoked, or the provider can't revoke and it's short).
        public var ok: Bool
        public var message: String
        /// A test token whose revocation failed: still alive, so the caller should keep trying
        /// (the app tracks it with the tokens it revokes at quit).
        public var leftover: MintedToken?
    }

    /// Tries the draft for real: makes the shortest token the provider allows (GitHub: one
    /// hour; OAuth 2: whatever the server gives, within Max Lifetime), with every allowed
    /// permission, and revokes it at once, retrying a failed revocation twice.
    /// Throws if the token couldn't be made.
    public func test(now: Date = Date(), http: TokenHTTP = URLSessionTokenHTTP()) async throws -> TestResult {
        let e = entry()
        let source = try TokenSource(entry: e, password: e.password)
        let r = try source.resolve(TokenSpec(service: e.title, ttlMinutes: 1))
        let t = try await TokenMinter.mint(source, r, label: "AgentBroker setup test", now: now, http: http)
        let made = "Made a test token (\(r.summary))"
        let until = TokenMinter.iso.string(from: t.expires)
        guard t.revoke != nil else {
            return .init(ok: false, message: made + ". \(provider.displayName) can't revoke it early: it lasts until \(until). Set a Revoke URL to revoke tokens when commands finish.")
        }
        for _ in 0..<3 {
            if await TokenMinter.revoke(t, http: http) { return .init(ok: true, message: made + " and revoked it.") }
        }
        return .init(ok: false, message: made + ", but revoking it failed. AgentBroker keeps trying until it expires at \(until), including at quit" + (t.id.map { " (id \($0))" } ?? "") + ".", leftover: t)
    }
}
