// Token sources: entries whose stored credential is never handed out. Instead the app uses it
// to mint a short-lived, narrower token (Cloudflare, Linode, GitHub App, OAuth 2 client
// credentials) for one approved request, and revokes it when the command finishes.
//
// Configuration lives in the entry's custom fields (reserved names, so the file still works in
// Password Safe on Windows):
//   Token Source          cloudflare | linode | github-app | oauth2
//   Max Lifetime          minutes (default 60)
//   Allowed Permissions   what a request may ask for (comma or newline separated)
//   Default Permissions   used when a request names none (else Allowed Permissions)
//   Allowed Resources     zones / repositories a request may name (empty: any the parent can reach)
//   Account ID            Cloudflare: account-owned tokens and account-wide resources
//   App ID, Installation ID, Owner, Private Key   GitHub App
//   Token URL, Client ID, Revoke URL              OAuth 2 (client credentials)
// The parent secret is the entry's password (GitHub App: the Private Key field, or the
// password / notes if they hold the PEM).

import CryptoKit
import Foundation
import Security

public enum TokenProvider: String, Codable, Sendable, CaseIterable {
    case cloudflare, linode
    case githubApp = "github-app"
    case oauth2

    public var displayName: String {
        switch self {
        case .cloudflare: "Cloudflare"
        case .linode: "Linode"
        case .githubApp: "GitHub App"
        case .oauth2: "OAuth 2"
        }
    }
    /// The variable the provider's own CLI reads, used when the request doesn't name one.
    public var defaultEnv: String {
        switch self {
        case .cloudflare: "CLOUDFLARE_API_TOKEN"
        case .linode: "LINODE_CLI_TOKEN"
        case .githubApp: "GH_TOKEN"
        case .oauth2: "ACCESS_TOKEN"
        }
    }
    /// Lifetime the provider fixes, if it doesn't let us choose.
    var fixedLifetimeMinutes: Int? { self == .githubApp ? 60 : nil }
}

/// What an agent asks for: a token from one token-source entry, optionally narrowed.
public struct TokenSpec: Codable, Hashable, Sendable {
    /// The token-source entry: title, Group.Title or host (as for secrets).
    public var service: String
    public var permissions: [String]?
    public var resources: [String]?
    public var ttlMinutes: Int?
    public init(service: String, permissions: [String]? = nil, resources: [String]? = nil, ttlMinutes: Int? = nil) {
        self.service = service; self.permissions = permissions; self.resources = resources; self.ttlMinutes = ttlMinutes
    }
}

public struct TokenSourceError: Error, LocalizedError, Sendable {
    public let message: String
    public init(_ m: String) { message = m }
    public var errorDescription: String? { message }
}

/// A request checked against the entry's limits: exactly what will be minted.
public struct ResolvedToken: Hashable, Sendable {
    public var provider: TokenProvider
    public var permissions: [String]
    public var resources: [String]
    public var ttlMinutes: Int
    /// For the approval prompt and the log, e.g. "Cloudflare token · DNS Write · example.com · 15 min".
    public var summary: String {
        var parts = [provider.displayName + " token"]
        parts.append(permissions.joined(separator: ", "))
        if !resources.isEmpty { parts.append(resources.joined(separator: ", ")) }
        else if provider == .cloudflare { parts.append("all zones") }
        else if provider == .githubApp { parts.append("all repositories of the installation") }
        parts.append(provider == .oauth2 ? "up to \(ttlMinutes) min (set by the server)" : "\(ttlMinutes) min")
        return parts.joined(separator: " · ")
    }
}

/// The configuration of one token-source entry.
public struct TokenSource: Sendable {
    public static let fieldName = "Token Source"
    public static let reservedFields: Set<String> = ["token source", "max lifetime", "allowed permissions", "default permissions",
                                                     "allowed resources", "account id", "app id", "installation id", "owner",
                                                     "private key", "token url", "client id", "revoke url"]
    public let provider: TokenProvider
    let fields: [String: String]
    let secret: String
    let username: String

    /// The entry's token-source configuration, or nil if it isn't one.
    public static func provider(of e: Entry) -> TokenProvider? {
        guard let v = e.customFields.first(where: { $0.name.caseInsensitiveCompare(fieldName) == .orderedSame })?.value else { return nil }
        return TokenProvider(rawValue: v.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())
    }
    public static func isTokenSource(_ e: Entry) -> Bool {
        e.customFields.contains { $0.name.caseInsensitiveCompare(fieldName) == .orderedSame }
    }

    /// `password` is the entry's resolved password.
    public init(entry e: Entry, password: String) throws {
        guard let p = Self.provider(of: e) else {
            throw TokenSourceError("\"\(e.title)\" has an unknown Token Source (use cloudflare, linode, github-app or oauth2).")
        }
        provider = p
        var f: [String: String] = [:]
        for c in e.customFields { f[c.name.lowercased()] = c.value }
        fields = f
        username = e.username
        if p == .githubApp {
            let pem = [f["private key"], password, e.notes].compactMap { $0 }.first { $0.contains("PRIVATE KEY-----") }
            guard let pem else { throw TokenSourceError("\"\(e.title)\": put the GitHub App's private key (PEM) in a Private Key field.") }
            secret = pem
        } else {
            guard !password.isEmpty else { throw TokenSourceError("\"\(e.title)\" has no stored credential in its password.") }
            secret = password
        }
    }

    /// Everything that decides what a mint does (provider, configuration, credential), so an
    /// approval can be bound to it: any change between prompt and mint is detected.
    public var fingerprint: String {
        var h = SHA256()
        h.update(data: Data(provider.rawValue.utf8))
        for (k, v) in fields.sorted(by: { $0.key < $1.key }) { h.update(data: Data("\u{1}\(k)\u{2}\(v)".utf8)) }
        h.update(data: Data("\u{3}\(username)\u{4}\(secret)".utf8))
        return h.finalize().map { String(format: "%02x", $0) }.joined()
    }

    func field(_ name: String) -> String? {
        guard let v = fields[name.lowercased()]?.trimmingCharacters(in: .whitespacesAndNewlines), !v.isEmpty else { return nil }
        return v
    }
    static func list(_ s: String?) -> [String] {
        (s ?? "").split(whereSeparator: { $0 == "," || $0.isNewline }).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }
    /// The entry's limit, in minutes (default 60).
    public var maxLifetime: Int { max(1, Int(field("Max Lifetime") ?? "") ?? 60) }
    public var allowedPermissions: [String] { Self.list(field("Allowed Permissions")) }
    public var allowedResources: [String] { Self.list(field("Allowed Resources")) }

    /// Checks the request against the entry's limits. A request can only narrow them.
    public func resolve(_ spec: TokenSpec) throws -> ResolvedToken {
        let allowed = allowedPermissions
        var perms = (spec.permissions ?? []).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        if perms.isEmpty { perms = Self.list(field("Default Permissions")) }
        if perms.isEmpty { perms = allowed }
        // Providers whose scopes are space-separated: one item is one scope, so a single
        // "a b" can't smuggle a second scope past the checks below.
        if provider == .linode || provider == .oauth2 || provider == .githubApp {
            perms = perms.flatMap { $0.split(whereSeparator: { $0.isWhitespace || $0 == "," }).map(String.init) }
        }
        if !allowed.isEmpty {
            // OAuth scopes are case-sensitive (RFC 6749 §3.3); the others aren't.
            let fold: (String) -> String = provider == .oauth2 ? { $0 } : { $0.lowercased() }
            let ok = Set(allowed.flatMap { provider == .oauth2 ? $0.split(whereSeparator: \.isWhitespace).map(String.init) : [$0] }.map(fold))
            if let bad = perms.first(where: { !ok.contains(fold($0)) }) {
                throw TokenSourceError("\"\(bad)\" isn't in the entry's Allowed Permissions (\(allowed.joined(separator: ", "))).")
            }
        }
        if perms.isEmpty {
            throw TokenSourceError("Name the permissions, or set Allowed Permissions on the entry.")
        }
        // A minted token must never be able to make tokens itself: it would outlive revocation.
        if let bad = perms.first(where: canMintTokens) {
            throw TokenSourceError("\"\(bad)\" would let the new token create more tokens or other lasting credentials, which is never allowed.")
        }
        var res = (spec.resources ?? []).map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        // Plain names only (a zone, a 32-hex zone id, or owner/repo): never "name=id" or anything
        // that could change a lookup URL.
        if let bad = res.first(where: { $0.range(of: #"^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9._-]+)?$"#, options: .regularExpression) == nil }) {
            throw TokenSourceError("\"\(bad)\" isn't a valid resource name.")
        }
        if provider == .linode || provider == .oauth2, !res.isEmpty {
            throw TokenSourceError("\(provider.displayName) tokens can't be limited to resources; narrow the permissions instead.")
        }
        let allowedRes = allowedResources
        if !allowedRes.isEmpty {
            let names = Set(allowedRes.map { Self.resourceName($0).lowercased() })
            if let bad = res.first(where: { !names.contains($0.lowercased()) }) {
                throw TokenSourceError("\"\(bad)\" isn't in the entry's Allowed Resources.")
            }
            // Use the entry's own spelling (and so its zone ids), never the request's.
            res = res.map { r in allowedRes.map(Self.resourceName).first { $0.caseInsensitiveCompare(r) == .orderedSame } ?? r }
        }
        // With an allow list and nothing named, the token covers the allowed resources only.
        let finalRes = res.isEmpty ? allowedRes.map(Self.resourceName) : res
        if provider == .githubApp {
            // Repositories keep their owner, and one token covers one owner's installation.
            guard finalRes.allSatisfy({ $0.split(separator: "/").count == 2 }) else {
                throw TokenSourceError("Name GitHub repositories as owner/repo.")
            }
            if Set(finalRes.map { $0.split(separator: "/")[0].lowercased() }).count > 1 {
                throw TokenSourceError("A GitHub token covers one owner's repositories; ask for separate tokens.")
            }
        }
        if let t = spec.ttlMinutes, t > maxLifetime {
            throw TokenSourceError("A lifetime of \(t) minutes is longer than the entry's Max Lifetime (\(maxLifetime)).")
        }
        let ttl: Int
        if let fixed = provider.fixedLifetimeMinutes {
            // The provider decides; refuse rather than exceed the entry's limit.
            guard fixed <= maxLifetime else {
                throw TokenSourceError("\(provider.displayName) tokens always last \(fixed) minutes, longer than the entry's Max Lifetime (\(maxLifetime)).")
            }
            ttl = fixed
        } else if provider == .oauth2 {
            ttl = maxLifetime   // the server sets it; anything longer is refused after minting
        } else {
            ttl = min(max(spec.ttlMinutes ?? 15, 1), maxLifetime)
        }
        return ResolvedToken(provider: provider, permissions: perms, resources: finalRes, ttlMinutes: ttl)
    }

    /// Permissions that would let a token create (or manage) tokens or members.
    func canMintTokens(_ p: String) -> Bool {
        let l = p.lowercased().trimmingCharacters(in: .whitespaces)
        switch provider {
        case .cloudflare:
            // Access service tokens live on their own (possibly for ever), outside revocation.
            let writes = l.contains("write") || l.contains("edit")
            return l.contains("api tokens") || l.contains("memberships") || l.contains("account settings write")
                || (l.contains("service token") && writes) || (l.contains("zero trust") && writes)
        case .linode: return l.contains("*") || l.hasPrefix("account:read_write")
        case .githubApp:
            // Installation tokens can't make tokens, but these let them create lasting
            // credentials (deploy keys, runners, members, fine-grained token approvals).
            let name = l.split(separator: ":").first.map(String.init) ?? l
            let level = l.split(separator: ":").dropFirst().first.map(String.init) ?? ""
            let dangerous: Set<String> = ["administration", "organization_administration", "organization_self_hosted_runners",
                                          "organization_personal_access_tokens", "organization_personal_access_token_requests",
                                          "members", "organization_user_blocking", "organization_custom_roles", "organization_custom_org_roles"]
            return dangerous.contains(name) && level != "read"
        case .oauth2: return false
        }
    }

    /// "example.com=ZONEID" → "example.com".
    static func resourceName(_ s: String) -> String { String(s.split(separator: "=", maxSplits: 1).first ?? Substring(s)).trimmingCharacters(in: .whitespaces) }
    /// A zone ID given in Allowed Resources as "name=id".
    func knownID(for resource: String) -> String? {
        for r in allowedResources {
            let parts = r.split(separator: "=", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            if parts.count == 2, parts[0].caseInsensitiveCompare(resource) == .orderedSame { return parts[1] }
        }
        return nil
    }
}

// MARK: - Minting

public struct MintedToken: Sendable {
    public var value: String
    /// The provider's id for it (logged; used to revoke).
    public var id: String?
    public var expires: Date
    public var provider: TokenProvider
    /// How to revoke it early (nil: it only expires).
    public var revoke: URLRequest?
}

/// HTTP, injectable for tests.
public protocol TokenHTTP: Sendable {
    func send(_ r: URLRequest) async throws -> (Data, Int)
}

public struct URLSessionTokenHTTP: TokenHTTP {
    public init() {}
    public func send(_ r: URLRequest) async throws -> (Data, Int) {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 20
        config.urlCache = nil
        config.httpCookieStorage = nil
        let (d, resp) = try await URLSession(configuration: config).data(for: r)
        return (d, (resp as? HTTPURLResponse)?.statusCode ?? 0)
    }
}

public enum TokenMinter {
    /// Mints one token. `label` names it at the provider (e.g. "agentbroker-cli: wrangler deploy").
    public static func mint(_ source: TokenSource, _ r: ResolvedToken, label: String, now: Date = Date(),
                            http: TokenHTTP = URLSessionTokenHTTP()) async throws -> MintedToken {
        do {
            switch source.provider {
            case .cloudflare: return try await Cloudflare.mint(source, r, label: label, now: now, http: http)
            case .linode: return try await Linode.mint(source, r, label: label, now: now, http: http)
            case .githubApp: return try await GitHubApp.mint(source, r, now: now, http: http)
            case .oauth2: return try await OAuth2.mint(source, r, now: now, http: http)
            }
        } catch {
            // Provider messages go to the log and the agent: never with a credential in them.
            throw TokenSourceError(sanitise(error.localizedDescription, source))
        }
    }

    static func sanitise(_ msg: String, _ s: TokenSource) -> String {
        var secrets = [s.secret, Data(s.secret.utf8).base64EncodedString()]
        if let c = s.field("Client ID") ?? (s.username.isEmpty ? nil : s.username) {
            secrets.append(Data("\(OAuth2.form(c)):\(OAuth2.form(s.secret))".utf8).base64EncodedString())
        }
        // Each line of a PEM key too.
        secrets += s.secret.split(whereSeparator: \.isNewline).map(String.init).filter { $0.count >= 16 }
        var out = msg
        for v in secrets where v.count >= 4 { out = out.replacingOccurrences(of: v, with: "[REDACTED]") }
        return out
    }

    /// Best-effort early revocation. Returns whether the provider confirmed it.
    @discardableResult
    public static func revoke(_ t: MintedToken, http: TokenHTTP = URLSessionTokenHTTP()) async -> Bool {
        guard let r = t.revoke, let (_, status) = try? await http.send(r) else { return false }
        return (200..<300).contains(status) || status == 404
    }

    static func json(_ d: Data) -> [String: Any]? { (try? JSONSerialization.jsonObject(with: d)) as? [String: Any] }

    static func request(_ url: String, method: String = "GET", bearer: String? = nil, json body: Any? = nil) throws -> URLRequest {
        guard let u = URL(string: url), u.scheme == "https" else { throw TokenSourceError("Not an https URL: \(url)") }
        var r = URLRequest(url: u)
        r.httpMethod = method
        r.setValue("application/json", forHTTPHeaderField: "Accept")
        r.setValue("Password-Safe-macOS", forHTTPHeaderField: "User-Agent")
        if let bearer { r.setValue("Bearer " + bearer, forHTTPHeaderField: "Authorization") }
        if let body {
            r.httpBody = try JSONSerialization.data(withJSONObject: body, options: [.sortedKeys])
            r.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        return r
    }

    /// The provider's error text, never the response body wholesale (it could echo secrets).
    static func failure(_ what: String, status: Int, _ d: Data) -> TokenSourceError {
        var msg = ""
        if let j = json(d) {
            if let errs = j["errors"] as? [[String: Any]] {
                msg = errs.compactMap { ($0["message"] as? String) ?? ($0["reason"] as? String) }.joined(separator: "; ")
            }
            if msg.isEmpty, let m = j["message"] as? String { msg = m }
            if msg.isEmpty, let m = j["error_description"] as? String ?? j["error"] as? String { msg = m }
        }
        return TokenSourceError("\(what) failed (HTTP \(status))" + (msg.isEmpty ? "." : ": " + String(msg.prefix(300))))
    }

    nonisolated(unsafe) static let iso: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter(); f.formatOptions = [.withInternetDateTime]; return f
    }()
}

// MARK: Cloudflare

enum Cloudflare {
    static let api = "https://api.cloudflare.com/client/v4"

    static func mint(_ s: TokenSource, _ r: ResolvedToken, label: String, now: Date, http: TokenHTTP) async throws -> MintedToken {
        let account = s.field("Account ID")
        let base = account.map { "\(api)/accounts/\($0)/tokens" } ?? "\(api)/user/tokens"
        // Permission names → ids and scopes.
        var zoneGroups: [[String: String]] = [], accountGroups: [[String: String]] = []
        for name in r.permissions {
            let q = OAuth2.form(name)
            let (d, status) = try await http.send(try TokenMinter.request("\(base)/permission_groups?name=\(q)", bearer: s.secret))
            guard status == 200, let list = TokenMinter.json(d)?["result"] as? [[String: Any]] else {
                let e = TokenMinter.failure("Looking up the Cloudflare permission \"\(name)\"", status: status, d)
                guard status == 401 || status == 403 else { throw e }
                // The usual cause: a user token with an Account ID set, or the reverse.
                throw TokenSourceError(e.message + (account != nil
                    ? " The entry has an Account ID, so its password must be an account-owned token with Account API Tokens Edit. For a user token, remove the Account ID field."
                    : " The entry's password must be a user API token with API Tokens Write. For an account-owned token, add the Account ID field."))
            }
            guard let g = list.first(where: { ($0["name"] as? String)?.caseInsensitiveCompare(name) == .orderedSame }),
                  let id = g["id"] as? String else {
                throw TokenSourceError("Cloudflare has no permission called \"\(name)\".")
            }
            let scopes = g["scopes"] as? [String] ?? []
            if scopes.contains("com.cloudflare.api.account.zone") { zoneGroups.append(["id": id]) }
            else if scopes.contains("com.cloudflare.api.account") { accountGroups.append(["id": id]) }
            else { throw TokenSourceError("The Cloudflare permission \"\(name)\" isn't an account or zone permission, which aren't supported yet.") }
        }
        if !accountGroups.isEmpty {
            // Account permissions can't be narrowed to zones, and without an Account ID they
            // would cover every account the credential reaches.
            guard account != nil else {
                throw TokenSourceError("Account permissions need the entry's Account ID (they would otherwise cover every account).")
            }
            guard r.resources.isEmpty else {
                throw TokenSourceError("Account permissions can't be limited to zones; ask for them in a separate token without --resource, or set no Allowed Resources.")
            }
        }
        var policies: [[String: Any]] = []
        if !zoneGroups.isEmpty {
            var resources: [String: Any] = [:]
            if r.resources.isEmpty {
                if let account { resources["com.cloudflare.api.account.\(account)"] = ["com.cloudflare.api.account.zone.*": "*"] }
                else { resources["com.cloudflare.api.account.zone.*"] = "*" }
            } else {
                for z in r.resources { resources["com.cloudflare.api.account.zone.\(try await zoneID(z, s, http: http))"] = "*" }
            }
            policies.append(["effect": "allow", "permission_groups": zoneGroups, "resources": resources])
        }
        if !accountGroups.isEmpty, let account {
            let key = "com.cloudflare.api.account.\(account)"
            policies.append(["effect": "allow", "permission_groups": accountGroups, "resources": [key: "*"]])
        }
        let expires = now.addingTimeInterval(TimeInterval(r.ttlMinutes * 60))
        let body: [String: Any] = ["name": String(label.prefix(120)), "policies": policies,
                                   "expires_on": TokenMinter.iso.string(from: expires)]
        let (d, status) = try await http.send(try TokenMinter.request(base, method: "POST", bearer: s.secret, json: body))
        guard (200..<300).contains(status), let res = TokenMinter.json(d)?["result"] as? [String: Any],
              let value = res["value"] as? String, let id = res["id"] as? String else {
            throw TokenMinter.failure("Creating the Cloudflare token", status: status, d)
        }
        return MintedToken(value: value, id: id, expires: expires, provider: .cloudflare,
                           revoke: try TokenMinter.request("\(base)/\(id)", method: "DELETE", bearer: s.secret))
    }

    /// Every permission group the stored token can see, as (name, isAccount). Only zone and
    /// account permissions (the ones mint supports).
    /// `selectable`: Cloudflare's is_selectable (whether this caller may put it in a token;
    /// true when absent).
    static func permissionGroups(_ s: TokenSource, http: TokenHTTP) async throws -> [(name: String, account: Bool, selectable: Bool)] {
        let base = s.field("Account ID").map { "\(api)/accounts/\($0)/tokens" } ?? "\(api)/user/tokens"
        let (d, status) = try await http.send(try TokenMinter.request("\(base)/permission_groups", bearer: s.secret))
        guard status == 200, let list = TokenMinter.json(d)?["result"] as? [[String: Any]] else {
            throw TokenMinter.failure("Listing Cloudflare permissions", status: status, d)
        }
        return list.compactMap { g in
            guard let name = g["name"] as? String else { return nil }
            let scopes = g["scopes"] as? [String] ?? []
            let selectable = g["is_selectable"] as? Bool ?? true
            if scopes.contains("com.cloudflare.api.account.zone") { return (name, false, selectable) }
            if scopes.contains("com.cloudflare.api.account") { return (name, true, selectable) }
            return nil
        }
    }

    /// The zones the stored token can read (needs Zone Read on it), by name.
    static func zones(_ s: TokenSource, http: TokenHTTP) async throws -> [(name: String, id: String)] {
        var out: [(name: String, id: String)] = []
        var page = 1
        while true {
            var url = "\(api)/zones?per_page=50&page=\(page)"
            if let a = s.field("Account ID") { url += "&account.id=\(OAuth2.form(a))" }
            let (d, status) = try await http.send(try TokenMinter.request(url, bearer: s.secret))
            guard status == 200, let j = TokenMinter.json(d), let list = j["result"] as? [[String: Any]] else {
                let e = TokenMinter.failure("Listing Cloudflare zones", status: status, d)
                guard status == 401 || status == 403 else { throw e }
                throw TokenSourceError(e.message + " To look zones up, edit the parent token in Cloudflare and add Zone › Zone › Read (All zones), or paste each Zone ID from the zone's Overview page.")
            }
            out += list.compactMap { z in (z["name"] as? String).flatMap { n in (z["id"] as? String).map { (n, $0) } } }
            let info = j["result_info"] as? [String: Any]
            let pages = info?["total_pages"] as? Int ?? 1
            if page >= pages || list.isEmpty { break }
            page += 1
            guard page <= 1000 else { throw TokenSourceError("More than 50,000 Cloudflare zones: add the zones by hand.") }
        }
        return out.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    /// A zone id: given directly (32 hex), from Allowed Resources ("name=id"), or looked up
    /// (needs Zone Read on the stored token).
    static func zoneID(_ z: String, _ s: TokenSource, http: TokenHTTP) async throws -> String {
        if z.count == 32, z.allSatisfy(\.isHexDigit) { return z.lowercased() }
        if let id = s.knownID(for: z) { return id }
        let q = OAuth2.form(z)
        let (d, status) = try await http.send(try TokenMinter.request("\(api)/zones?name=\(q)", bearer: s.secret))
        guard status == 200, let list = TokenMinter.json(d)?["result"] as? [[String: Any]],
              let id = list.first?["id"] as? String else {
            throw TokenSourceError("Couldn't find the Cloudflare zone \"\(z)\". Add it to Allowed Resources as \(z)=ZONE_ID.")
        }
        return id
    }
}

// MARK: Linode

enum Linode {
    static func mint(_ s: TokenSource, _ r: ResolvedToken, label: String, now: Date, http: TokenHTTP) async throws -> MintedToken {
        let expires = now.addingTimeInterval(TimeInterval(r.ttlMinutes * 60))
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX"); f.timeZone = TimeZone(identifier: "UTC"); f.dateFormat = "yyyy-MM-dd'T'HH:mm:ss"
        let body: [String: Any] = ["label": String(label.prefix(100)), "expiry": f.string(from: expires),
                                   "scopes": r.permissions.joined(separator: " ")]
        let (d, status) = try await http.send(try TokenMinter.request("https://api.linode.com/v4/profile/tokens", method: "POST", bearer: s.secret, json: body))
        guard (200..<300).contains(status), let j = TokenMinter.json(d), let value = j["token"] as? String else {
            throw TokenMinter.failure("Creating the Linode token", status: status, d)
        }
        let id = (j["id"] as? Int).map(String.init) ?? (j["id"] as? String)
        return MintedToken(value: value, id: id, expires: expires, provider: .linode,
                           revoke: try id.map { try TokenMinter.request("https://api.linode.com/v4/profile/tokens/\($0)", method: "DELETE", bearer: s.secret) })
    }
}

// MARK: GitHub App

enum GitHubApp {
    static let api = "https://api.github.com"

    static func mint(_ s: TokenSource, _ r: ResolvedToken, now: Date, http: TokenHTTP) async throws -> MintedToken {
        guard let appID = s.field("App ID") ?? s.field("Client ID") else { throw TokenSourceError("Set the GitHub App's App ID (or Client ID) on the entry.") }
        let jwt = try JWT.rs256(claims: ["iat": Int(now.timeIntervalSince1970) - 60, "exp": Int(now.timeIntervalSince1970) + 540, "iss": appID],
                                pem: s.secret)
        let installation = try await installationID(s, r, jwt: jwt, http: http)
        var perms: [String: String] = [:]
        for p in r.permissions {
            let kv = p.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces).lowercased() }
            guard kv.count == 2, !kv[0].isEmpty, ["read", "write", "admin"].contains(kv[1]) else {
                throw TokenSourceError("GitHub permissions look like contents:read or issues:write (got \"\(p)\").")
            }
            perms[kv[0]] = kv[1]
        }
        var body: [String: Any] = ["permissions": perms]
        // resolve() made every resource owner/repo with one owner, and installationID checked
        // that the installation belongs to that owner, so the bare names are unambiguous.
        let repos = r.resources.map { String($0.split(separator: "/")[1]) }
        if !repos.isEmpty { body["repositories"] = repos }
        var req = try TokenMinter.request("\(api)/app/installations/\(installation)/access_tokens", method: "POST", bearer: jwt, json: body)
        req.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        let (d, status) = try await http.send(req)
        guard (200..<300).contains(status), let j = TokenMinter.json(d), let value = j["token"] as? String else {
            throw TokenMinter.failure("Creating the GitHub installation token", status: status, d)
        }
        let expires = (j["expires_at"] as? String).flatMap(TokenMinter.iso.date(from:)) ?? now.addingTimeInterval(3600)
        var revoke = try TokenMinter.request("\(api)/installation/token", method: "DELETE", bearer: value)
        revoke.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        return MintedToken(value: value, id: "installation \(installation)", expires: expires, provider: .githubApp, revoke: revoke)
    }

    /// The installation to use, checked to belong to the owner of the requested repositories.
    static func installationID(_ s: TokenSource, _ r: ResolvedToken, jwt: String, http: TokenHTTP) async throws -> String {
        let owner = r.resources.first.map { String($0.split(separator: "/")[0]) } ?? s.field("Owner")
        func get(_ path: String) async throws -> (id: Int, login: String)? {
            var req = try TokenMinter.request(api + path, bearer: jwt)
            req.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
            let (d, status) = try await http.send(req)
            if status == 404 { return nil }
            guard status == 200, let j = TokenMinter.json(d), let id = j["id"] as? Int else {
                throw TokenMinter.failure("Finding the GitHub App installation", status: status, d)
            }
            return (id, ((j["account"] as? [String: Any])?["login"] as? String) ?? "")
        }
        let found: (id: Int, login: String)?
        if let id = s.field("Installation ID") { found = try await get("/app/installations/\(id)") }
        else if let repo = r.resources.first { found = try await get("/repos/\(repo)/installation") }
        else if let owner {
            // Organisations and users have separate endpoints.
            if let o = try await get("/orgs/\(owner)/installation") { found = o } else { found = try await get("/users/\(owner)/installation") }
        } else { throw TokenSourceError("Set Installation ID or Owner on the GitHub App entry, or name a repository as owner/repo.") }
        guard let found else { throw TokenSourceError("The GitHub App isn't installed for \(owner ?? "that owner").") }
        if let owner, found.login.caseInsensitiveCompare(owner) != .orderedSame {
            throw TokenSourceError("The GitHub App installation belongs to \(found.login), not \(owner).")
        }
        return String(found.id)
    }
}

// MARK: OAuth 2 (client credentials)

enum OAuth2 {
    static func mint(_ s: TokenSource, _ r: ResolvedToken, now: Date, http: TokenHTTP) async throws -> MintedToken {
        guard let url = s.field("Token URL") else { throw TokenSourceError("Set Token URL on the OAuth 2 entry.") }
        guard let client = s.field("Client ID") ?? (s.username.isEmpty ? nil : s.username) else {
            throw TokenSourceError("Set Client ID (or the username) on the OAuth 2 entry.")
        }
        var req = try TokenMinter.request(url, method: "POST")
        req.setValue("Basic " + Data("\(form(client)):\(form(s.secret))".utf8).base64EncodedString(), forHTTPHeaderField: "Authorization")
        req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        var params = ["grant_type=client_credentials"]
        if !r.permissions.isEmpty { params.append("scope=" + form(r.permissions.joined(separator: " "))) }
        req.httpBody = Data(params.joined(separator: "&").utf8)
        let (d, status) = try await http.send(req)
        guard (200..<300).contains(status), let j = TokenMinter.json(d), let value = j["access_token"] as? String else {
            throw TokenMinter.failure("Getting the OAuth 2 access token", status: status, d)
        }
        let lifetime = (j["expires_in"] as? Int) ?? (j["expires_in"] as? String).flatMap(Int.init)
        var revoke: URLRequest?
        if let ru = s.field("Revoke URL") {
            var rr = try TokenMinter.request(ru, method: "POST")
            rr.setValue(req.value(forHTTPHeaderField: "Authorization"), forHTTPHeaderField: "Authorization")
            rr.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
            rr.httpBody = Data("token=\(form(value))&token_type_hint=access_token".utf8)
            revoke = rr
        }
        // Hand out only what was approved: a known lifetime within the limit, and no scopes
        // beyond those asked for (an omitted scope means exactly the requested ones).
        var problem: String?
        if let lifetime {
            if lifetime > r.ttlMinutes * 60 + 60 { problem = "The server issued a token for \(lifetime / 60) minutes, longer than the entry's Max Lifetime (\(r.ttlMinutes))." }
        } else { problem = "The server didn't say how long the token lasts, so it wasn't handed out." }
        if problem == nil, let granted = (j["scope"] as? String)?.split(whereSeparator: \.isWhitespace).map(String.init),
           let extra = granted.first(where: { !r.permissions.contains($0) }) {
            problem = "The server granted the scope \"\(extra)\", which wasn't asked for."
        }
        let t = MintedToken(value: value, id: nil, expires: now.addingTimeInterval(TimeInterval(lifetime ?? 0)), provider: .oauth2, revoke: revoke)
        if let problem {
            // Never leave a refused token alive quietly: retry, and say if it couldn't be revoked.
            var revoked = false
            for _ in 0..<3 where !revoked { revoked = await TokenMinter.revoke(t, http: http) }
            throw TokenSourceError(problem + (revoked ? "" : t.revoke == nil
                ? " It can't be revoked early (no Revoke URL) and lasts until it expires."
                : " Revoking it failed too; it lasts until it expires."))
        }
        return t
    }

    /// application/x-www-form-urlencoded component.
    static func form(_ s: String) -> String {
        var allowed = CharacterSet.alphanumerics; allowed.insert(charactersIn: "-._~")
        return s.addingPercentEncoding(withAllowedCharacters: allowed) ?? s
    }
}

// MARK: - JWT (RS256)

public enum JWT {
    static func b64url(_ d: Data) -> String {
        d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    public static func rs256(claims: [String: Any], pem: String) throws -> String {
        let header = b64url(try JSONSerialization.data(withJSONObject: ["alg": "RS256", "typ": "JWT"], options: [.sortedKeys]))
        let payload = b64url(try JSONSerialization.data(withJSONObject: claims, options: [.sortedKeys]))
        let input = Data("\(header).\(payload)".utf8)
        let key = try rsaPrivateKey(pem: pem)
        var err: Unmanaged<CFError>?
        guard let sig = SecKeyCreateSignature(key, .rsaSignatureMessagePKCS1v15SHA256, input as CFData, &err) as Data? else {
            throw TokenSourceError("Couldn't sign with the private key.")
        }
        return "\(header).\(payload).\(b64url(sig))"
    }

    /// PKCS#1 ("RSA PRIVATE KEY", what GitHub issues) or PKCS#8 ("PRIVATE KEY").
    public static func rsaPrivateKey(pem: String) throws -> SecKey {
        let lines = pem.split(whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }
        guard let start = lines.firstIndex(where: { $0.hasPrefix("-----BEGIN") && $0.contains("PRIVATE KEY") }),
              let end = lines[start...].firstIndex(where: { $0.hasPrefix("-----END") }),
              var der = Data(base64Encoded: lines[(start + 1)..<end].joined()) else {
            throw TokenSourceError("The private key isn't a PEM RSA key.")
        }
        if !lines[start].contains("RSA PRIVATE KEY") {
            guard let inner = pkcs8Inner(der) else { throw TokenSourceError("The private key isn't an RSA key.") }
            der = inner
        }
        let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeyClass as String: kSecAttrKeyClassPrivate]
        var err: Unmanaged<CFError>?
        guard let key = SecKeyCreateWithData(der as CFData, attrs as CFDictionary, &err) else {
            throw TokenSourceError("The private key couldn't be read.")
        }
        return key
    }

    /// PrivateKeyInfo ::= SEQUENCE { INTEGER, AlgorithmIdentifier, OCTET STRING privateKey } → privateKey.
    static func pkcs8Inner(_ d: Data) -> Data? {
        let b = [UInt8](d)
        var i = 0
        func header(_ tag: UInt8) -> Int? {
            guard i < b.count, b[i] == tag else { return nil }
            i += 1
            guard i < b.count else { return nil }
            var len = Int(b[i]); i += 1
            if len & 0x80 != 0 {
                let n = len & 0x7f
                guard n <= 4, i + n <= b.count else { return nil }
                len = 0
                for _ in 0..<n { len = len << 8 | Int(b[i]); i += 1 }
            }
            return i + len <= b.count ? len : nil
        }
        guard header(0x30) != nil, let vlen = header(0x02) else { return nil }
        i += vlen
        guard let alen = header(0x30) else { return nil }
        // rsaEncryption OID 1.2.840.113549.1.1.1
        let rsaOID: [UInt8] = [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]
        guard Array(b[i..<min(i + rsaOID.count, b.count)]) == rsaOID else { return nil }
        i += alen
        guard let klen = header(0x04) else { return nil }
        return Data(b[i..<(i + klen)])
    }
}
