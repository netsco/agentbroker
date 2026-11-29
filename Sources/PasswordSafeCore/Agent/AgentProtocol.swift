// Wire protocol between AI-agent clients (pwsafe-agent CLI / MCP server) and the
// Password Safe app: one JSON object per line over a user-only Unix socket.
// The app authorises every secret request with the user (Touch ID / password).

import Foundation

public enum AgentProtocol {
    public static let version = 1

    /// ~/Library/Application Support/Password Safe/agent.sock
    public static var socketURL: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Password Safe", isDirectory: true)
            .appendingPathComponent("agent.sock")
    }

    public enum Mode: String, Codable, Sendable {
        /// Values go into a child process's environment; the agent never sees them.
        case inject
        /// Values are returned to the agent (separate, stronger approval).
        case reveal
        /// Browser/app AutoFill via the credential provider extension: username + password
        /// of one entry, approved per fill like agent requests.
        case autofill
    }

    /// A reference to one secret: an entry ("service") and a field.
    public struct SecretRef: Codable, Hashable, Sendable {
        /// Entry title, "Group.Title", or a host/URL matched against entry URLs.
        public var service: String
        /// password (default), username, totp, url, email, notes, or a custom field name.
        public var field: String
        public init(service: String, field: String = "password") { self.service = service; self.field = field }

        /// Parses "service" or "service:field" (the last ':' splits, so URLs with ports need an explicit field).
        public init(parsing s: String) {
            if let i = s.lastIndex(of: ":"), !s[s.index(after: i)...].contains("/"),
               ["password", "username", "user", "totp", "url", "email", "notes"].contains(s[s.index(after: i)...].lowercased())
                || s[s.index(after: i)...].hasPrefix("field=") {
                service = String(s[..<i])
                let f = String(s[s.index(after: i)...])
                field = f.hasPrefix("field=") ? String(f.dropFirst(6)) : f.lowercased()
            } else { service = s; field = "password" }
        }
    }

    public struct Request: Codable, Sendable {
        public enum Op: String, Codable, Sendable { case hello, list, secrets, autofillList, autofill }
        public var v = AgentProtocol.version
        public var op: Op
        public var mode: Mode?
        /// Named references, e.g. ["GITHUB_TOKEN": github.com].
        public var refs: [String: SecretRef]?
        /// Why the agent wants it — shown to the user verbatim.
        public var reason: String?
        /// What will run with the secrets (inject mode), shown to the user.
        public var command: [String]?
        /// Client label, e.g. "pwsafe-agent" or "pwsafe-agent mcp (Claude Code)".
        public var client: String?
        /// Working directory the command will run in (inject mode), shown and bound to grants.
        public var cwd: String?
        /// AutoFill: the sites asking (domains) and the chosen entry.
        public var hosts: [String]?
        public var entryID: String?

        public init(op: Op, mode: Mode? = nil, refs: [String: SecretRef]? = nil, reason: String? = nil, command: [String]? = nil,
                    client: String? = nil, hosts: [String]? = nil, entryID: String? = nil, cwd: String? = nil) {
            self.op = op; self.mode = mode; self.refs = refs; self.reason = reason; self.command = command; self.client = client
            self.hosts = hosts; self.entryID = entryID; self.cwd = cwd
        }
    }

    public struct ServiceInfo: Codable, Sendable, Hashable {
        public var id: String?
        public var name: String
        public var group: String
        public var url: String
        public var username: String
        public var fields: [String]
        public init(id: String? = nil, name: String, group: String, url: String, username: String, fields: [String]) {
            self.id = id; self.name = name; self.group = group; self.url = url; self.username = username; self.fields = fields
        }
    }

    public struct Response: Codable, Sendable {
        public enum Status: String, Codable, Sendable { case ok, denied, locked, notFound, error }
        public var status: Status
        public var message: String?
        public var values: [String: String]?
        public var services: [ServiceInfo]?
        public init(status: Status, message: String? = nil, values: [String: String]? = nil, services: [ServiceInfo]? = nil) {
            self.status = status; self.message = message; self.values = values; self.services = services
        }
    }

    // MARK: Line framing

    public static func encode<T: Encodable>(_ v: T) throws -> Data {
        var d = try JSONEncoder().encode(v); d.append(0x0a); return d
    }

    /// Replaces every occurrence of the (non-empty) secret values in `text` with [REDACTED:NAME].
    public static func redact(_ text: String, secrets: [String: String]) -> String {
        var t = text
        for (name, v) in secrets.sorted(by: { $0.value.count > $1.value.count }) where !v.isEmpty {
            t = t.replacingOccurrences(of: v, with: "[REDACTED:\(name)]")
        }
        return t
    }
}

/// Matching a SecretRef's service against entries (used by the app; testable here).
public enum AgentMatcher {
    public static func host(_ url: String) -> String? {
        var s = url.trimmingCharacters(in: .whitespaces)
        if s.lowercased().hasPrefix("[alt]") { s = String(s.dropFirst(5)).trimmingCharacters(in: .whitespaces) }
        if !s.contains("://") { s = "https://" + s }
        return URL(string: s)?.host?.lowercased()
    }

    /// Candidates among `entries` for `service`: exact "Group.Title" or title (case-insensitive),
    /// else URL-host match (including parent/child domains).
    public static func candidates(_ service: String, in entries: [Entry]) -> [Entry] {
        let s = service.trimmingCharacters(in: .whitespaces)
        let lower = s.lowercased()
        let byPath = entries.filter { ($0.group.isEmpty ? $0.title : $0.group + "." + $0.title).lowercased() == lower }
        if !byPath.isEmpty { return byPath }
        let byTitle = entries.filter { $0.title.lowercased() == lower }
        if !byTitle.isEmpty { return byTitle }
        guard let want = host(s) else { return [] }
        return entries.filter { e in
            guard let h = host(e.url) else { return false }
            return h == want || want.hasSuffix("." + h) || h.hasSuffix("." + want)
        }
    }

    /// Value of a field for an entry (after alias/shortcut resolution by the caller).
    public static func value(_ field: String, of e: Entry, password: String, now: Date = Date()) -> String? {
        switch field.lowercased() {
        case "password": return password.isEmpty ? nil : password
        case "username", "user": return e.username.isEmpty ? nil : e.username
        case "url": return e.url.isEmpty ? nil : e.url
        case "email": return e.email.isEmpty ? nil : e.email
        case "notes": return e.notes.isEmpty ? nil : e.notes
        case "totp": return try? e.totp?.codeString(at: now)
        default: return e.customFields.first { $0.name.caseInsensitiveCompare(field) == .orderedSame }?.value
        }
    }
}


/// Redacts secrets from a stream of output chunks, holding back just enough text that
/// a secret split across chunks is still caught.
public struct StreamingRedactor: Sendable {
    private let secrets: [String: String]
    private let keep: Int
    private var pending = ""

    public init(secrets: [String: String]) {
        self.secrets = secrets
        keep = max((secrets.values.map(\.count).max() ?? 1) - 1, 0)
    }

    /// Returns the text that is safe to emit now.
    public mutating func feed(_ chunk: String) -> String {
        pending += chunk
        let red = AgentProtocol.redact(pending, secrets: secrets)
        // Hold back the tail that could be the start of a secret.
        guard red.count > keep else { pending = red; return "" }
        let cut = red.index(red.endIndex, offsetBy: -keep)
        pending = String(red[cut...])
        return String(red[..<cut])
    }

    public mutating func finish() -> String {
        let out = AgentProtocol.redact(pending, secrets: secrets)
        pending = ""
        return out
    }
}
