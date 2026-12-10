// Wire protocol between AI-agent clients (agentbroker-cli CLI / MCP server) and the
// AgentBroker app: one JSON object per line over a user-only Unix socket.
// The app authorises every secret request with the user (Touch ID / password).

import Foundation

public enum AgentProtocol {
    public static let version = 1

    /// ~/Library/Application Support/AgentBroker/agent.sock
    public static var socketURL: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("AgentBroker", isDirectory: true)
            .appendingPathComponent("agent.sock")
    }

    /// ~/Library/Application Support/AgentBroker/ssh-agent.sock: AgentBroker's SSH agent
    /// (SSH_AUTH_SOCK), when turned on.
    public static var sshAgentSocketURL: URL { socketURL.deletingLastPathComponent().appendingPathComponent("ssh-agent.sock") }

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
        public enum Op: String, Codable, Sendable { case hello, list, secrets, revokeTokens, activity, autofillList, autofill, autofillSearch, autofillCreate, autofillCode, gitCredential,
            /// AutoFill: save a two-factor setup key (otpauth link or key) to the chosen login.
            autofillSaveTOTP,
            /// Internal: an SSH signature waiting for approval (never accepted from the socket).
            sshSign }
        public var v = AgentProtocol.version
        public var op: Op
        public var mode: Mode?
        /// Named references, e.g. ["GITHUB_TOKEN": github.com].
        public var refs: [String: SecretRef]?
        /// Why the agent wants it — shown to the user verbatim.
        public var reason: String?
        /// What will run with the secrets (inject mode), shown to the user.
        public var command: [String]?
        /// Client label, e.g. "agentbroker-cli" or "agentbroker-cli mcp (Claude Code)".
        public var client: String?
        /// Working directory the command will run in (inject mode), shown and bound to grants.
        public var cwd: String?
        /// Which open database to use (name or file name); nil = the user's default for agents.
        public var database: String?
        /// Environment the command will run with that affects what runs (PATH). Bound to grants.
        public var env: [String: String]?
        /// AutoFill: the sites asking (domains) and the chosen entry.
        public var hosts: [String]?
        public var entryID: String?
        /// AutoFill search: text to look for in titles, usernames, URLs and groups.
        public var query: String?
        /// AutoFill create: a username suggested by the form (the user can change it).
        public var username: String?
        /// autofillSaveTOTP: the setup key or otpauth link, as found on the page or clipboard.
        public var setupKey: String?
        /// Browser extension: the page's full origin (scheme, host, port) as the browser reported it.
        public var origin: String?
        /// Short-lived tokens to mint from token-source entries, by variable name (approved
        /// together with `refs` in one prompt; inject only).
        public var tokens: [String: TokenSpec]?
        /// Local proxy URLs to an entry's API, by variable name → entry (inject only): the
        /// command calls the URL and AgentBroker adds the credential. Ended with the handle.
        public var proxies: [String: String]?
        /// gitCredential: what git asked for.
        public var git: GitCredential.Query?
        /// revokeTokens: the handle a secrets reply gave.
        public var handle: String?
        /// activity: which records.
        public var filter: ActivityFilter?

        public init(op: Op, mode: Mode? = nil, refs: [String: SecretRef]? = nil, reason: String? = nil, command: [String]? = nil,
                    client: String? = nil, hosts: [String]? = nil, entryID: String? = nil, cwd: String? = nil, database: String? = nil,
                    query: String? = nil) {
            self.op = op; self.mode = mode; self.refs = refs; self.reason = reason; self.command = command; self.client = client
            self.hosts = hosts; self.entryID = entryID; self.cwd = cwd; self.database = database
            self.query = query
        }
    }

    public struct ServiceInfo: Codable, Sendable, Hashable {
        public var id: String?
        /// The database the entry is in.
        public var database: String?
        /// The database's name and colour (#RRGGBB), for showing which database a login is from.
        public var databaseName: String?
        public var databaseColour: String?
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
        /// Minted tokens: pass back in a revokeTokens request when the command has finished.
        public var handle: String?
        /// activity: matching access-log records, newest first.
        public var records: [ActivityRecord]?
        public init(status: Status, message: String? = nil, values: [String: String]? = nil, services: [ServiceInfo]? = nil) {
            self.status = status; self.message = message; self.values = values; self.services = services
        }
    }

    // MARK: Line framing

    public static func encode<T: Encodable>(_ v: T) throws -> Data {
        var d = try JSONEncoder().encode(v); d.append(0x0a); return d
    }

    /// Replaces every occurrence of the (non-empty) secret values in `text` with [REDACTED:NAME].
    /// Scans left to right and, at each position, prefers the longest secret that matches,
    /// so overlapping secrets (a username that prefixes a password) never leak a tail.
    public static func redact(_ text: String, secrets: [String: String]) -> String {
        var r = Redactor(secrets: secrets)
        return r.scan(Array(text), final: true).out
    }

    struct Redactor {
        let sorted: [(name: String, value: [Character])]
        let maxLen: Int
        init(secrets: [String: String]) {
            sorted = secrets.filter { !$0.value.isEmpty }.map { ($0.key, Array($0.value)) }.sorted { $0.value.count > $1.value.count }
            maxLen = sorted.first?.value.count ?? 0
        }
        /// Returns redacted output for the decided part, and the undecided raw tail.
        func scan(_ raw: [Character], final: Bool) -> (out: String, rest: [Character]) {
            var out = "", i = 0
            while i < raw.count {
                // Not final: a secret starting here might still extend past what we have.
                if !final && raw.count - i < maxLen {
                    let tail = raw[i...]
                    if sorted.contains(where: { $0.value.starts(with: tail) || tail.starts(with: $0.value) }) { break }
                }
                if let m = sorted.first(where: { i + $0.value.count <= raw.count && Array(raw[i..<(i + $0.value.count)]) == $0.value }) {
                    out += "[REDACTED:\(m.name)]"; i += m.value.count
                } else {
                    out.append(raw[i]); i += 1
                }
            }
            return (out, Array(raw[i...]))
        }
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


/// Redacts secrets from a stream of output chunks. Undecided *raw* input is held back
/// (never already-redacted text), so secrets split across chunks or overlapping each other
/// are always caught.
public struct StreamingRedactor: Sendable {
    private let secrets: [String: String]
    private var pending: [Character] = []

    public init(secrets: [String: String]) { self.secrets = secrets }

    public mutating func feed(_ chunk: String) -> String {
        pending += Array(chunk)
        let (out, rest) = AgentProtocol.Redactor(secrets: secrets).scan(pending, final: false)
        pending = rest
        return out
    }

    public mutating func finish() -> String {
        let (out, _) = AgentProtocol.Redactor(secrets: secrets).scan(pending, final: true)
        pending = []
        return out
    }
}
