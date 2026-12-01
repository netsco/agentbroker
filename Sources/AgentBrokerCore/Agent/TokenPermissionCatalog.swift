// The permissions a token source can allow, for the setup sheet's checklist. Cloudflare's come
// live from the API (with the parent token); Linode's and GitHub's are fixed lists. Anything
// that would let a minted token make more tokens is left out.

import Foundation

public struct TokenPermissionOption: Sendable, Hashable, Identifiable {
    public var id: String { name }
    public let name: String
    /// Heading in the list (e.g. "Zone", "Account", "Repository").
    public let group: String
    /// Why it can't be chosen as things stand (nil: it can).
    public let unavailable: String?
}

public enum TokenPermissionCatalog {
    /// Whether the provider has a list (OAuth 2 scopes are server-specific: free text only).
    public static func hasList(_ p: TokenProvider) -> Bool { p != .oauth2 }

    public static func options(for d: TokenSourceDraft, http: TokenHTTP = URLSessionTokenHTTP()) async throws -> [TokenPermissionOption] {
        let probe = try TokenSource(entry: probeEntry(d.provider), password: "x")
        func allowed(_ n: String) -> Bool { !probe.canMintTokens(n) }
        switch d.provider {
        case .cloudflare:
            guard !TokenSourceDraft.trim(d.secret).isEmpty else {
                throw TokenSourceError("Paste the API token first: the list comes from Cloudflare.")
            }
            let e = d.entry()
            let s = try TokenSource(entry: e, password: e.password)
            let groups = try await Cloudflare.permissionGroups(s, http: http)
            var seen = Set<String>()
            return groups.filter { allowed($0.name) && seen.insert($0.name.lowercased()).inserted }
                .sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
                .map { g in
                    var why: String?
                    if !g.selectable { why = "Cloudflare says your token can't grant this one." }
                    else if g.account {
                        if !d.accountOwned { why = "Account permissions need an account-owned token." }
                        else if !d.filledZones.isEmpty { why = "Account permissions can't be used with zones listed." }
                    }
                    return .init(name: g.name, group: g.account ? "Account" : "Zone", unavailable: why)
                }
        case .linode:
            return linodeScopes.flatMap { s in ["read_only", "read_write"].map { "\(s):\($0)" } }
                .filter(allowed).map { .init(name: $0, group: "Scopes", unavailable: nil) }
        case .githubApp:
            var out: [TokenPermissionOption] = []
            for (group, names) in [("Repository", githubRepository), ("Organisation", githubOrganisation)] {
                for n in names {
                    let levels = n == "metadata" ? ["read"] : ["read", "write"]
                    out += levels.map { "\(n):\($0)" }.filter(allowed).map { .init(name: $0, group: group, unavailable: nil) }
                }
            }
            return out
        case .oauth2:
            return []
        }
    }

    /// Cloudflare zones the draft's parent token can read, as (name, zone id).
    public static func zones(for d: TokenSourceDraft, http: TokenHTTP = URLSessionTokenHTTP()) async throws -> [TokenSourceDraft.Zone] {
        guard d.provider == .cloudflare else { return [] }
        guard !TokenSourceDraft.trim(d.secret).isEmpty else {
            throw TokenSourceError("Paste the API token first: zones are looked up with it.")
        }
        let e = d.entry()
        let s = try TokenSource(entry: e, password: e.password)
        return try await Cloudflare.zones(s, http: http).map { .init(name: $0.name, zoneID: $0.id) }
    }

    static func probeEntry(_ p: TokenProvider) -> Entry {
        var e = Entry(title: "probe")
        e.customFields = [CustomField(name: TokenSource.fieldName, value: p.rawValue, sensitive: false)]
        if p == .githubApp { e.notes = "-----BEGIN PRIVATE KEY-----" }
        return e
    }

    // Linode OAuth scopes (account is never given to minted tokens).
    static let linodeScopes = ["databases", "domains", "events", "firewall", "images", "ips", "linodes", "lke",
                               "longview", "nodebalancers", "object_storage", "stackscripts", "volumes", "vpc"]
    // GitHub App installation-token permissions.
    static let githubRepository = ["actions", "checks", "contents", "deployments", "environments", "issues", "metadata",
                                   "packages", "pages", "pull_requests", "repository_hooks", "repository_projects",
                                   "secret_scanning_alerts", "secrets", "security_events", "statuses",
                                   "vulnerability_alerts", "workflows"]
    static let githubOrganisation = ["organization_hooks", "organization_packages", "organization_projects",
                                     "organization_secrets", "organization_plan"]
}
