// HTTP auth proxy: an approved command gets a local URL; AgentBroker forwards each request to
// the entry's API with the credential added, so the command never holds the credential.
// This file is the configuration read from the entry and the checks on each request.
//
// An entry opts in with a "Proxy URL" field. Optional fields:
//   Proxy Header   the header to add (default "Authorization: Bearer {password}"); {password},
//                  {username} and {basic} (base64 of username:password) are filled in
//   Proxy Methods  allowed methods (default GET, HEAD)
//   Proxy Paths    allowed paths, * matching within one segment and ** across segments
//                  (default: everything under the Proxy URL)

import Foundation

public struct ProxyConfig: Sendable, Equatable {
    public static let urlField = "Proxy URL"
    public static let reservedFields: Set<String> = ["proxy url", "proxy header", "proxy methods", "proxy paths"]

    /// Upstream base, e.g. https://api.github.com (no query or fragment).
    public let base: URL
    public let headerName: String
    let headerTemplate: String
    public let methods: [String]
    public let paths: [String]

    public static func isProxy(_ e: Entry) -> Bool {
        e.customFields.contains { $0.name.caseInsensitiveCompare(urlField) == .orderedSame }
    }

    public init(entry e: Entry) throws {
        func f(_ n: String) -> String? {
            let v = e.customFields.first { $0.name.caseInsensitiveCompare(n) == .orderedSame }?.value.trimmingCharacters(in: .whitespacesAndNewlines)
            return v?.isEmpty == false ? v : nil
        }
        guard let raw = f(Self.urlField), var c = URLComponents(string: raw), let scheme = c.scheme?.lowercased(), let host = c.host, !host.isEmpty else {
            throw ProxyError("\"\(e.title)\": Proxy URL must be a full URL such as https://api.example.com.")
        }
        guard scheme == "https" || (scheme == "http" && GitCredential.isLoopback(host)) else {
            throw ProxyError("\"\(e.title)\": Proxy URL must be https (plain http only to this Mac).")
        }
        guard c.user == nil, c.password == nil, c.query == nil, c.fragment == nil else {
            throw ProxyError("\"\(e.title)\": Proxy URL can't contain a username, query or fragment.")
        }
        if c.path.hasSuffix("/") { c.path.removeLast() }
        guard let u = c.url else { throw ProxyError("\"\(e.title)\": Proxy URL isn't valid.") }
        base = u
        let header = f("Proxy Header") ?? "Authorization: Bearer {password}"
        guard let colon = header.firstIndex(of: ":") else { throw ProxyError("\"\(e.title)\": Proxy Header must look like \"Name: value\".") }
        headerName = header[..<colon].trimmingCharacters(in: .whitespaces)
        headerTemplate = header[header.index(after: colon)...].trimmingCharacters(in: .whitespaces)
        guard headerName.range(of: #"^[A-Za-z0-9-]+$"#, options: .regularExpression) != nil, !Self.hopByHop.contains(headerName.lowercased()), headerName.lowercased() != "host" else {
            throw ProxyError("\"\(e.title)\": \"\(headerName)\" can't be used as the Proxy Header.")
        }
        methods = TokenSource.list(f("Proxy Methods") ?? "GET, HEAD").map { $0.uppercased() }
        guard methods.allSatisfy({ $0.range(of: #"^[A-Z]+$"#, options: .regularExpression) != nil }) else {
            throw ProxyError("\"\(e.title)\": Proxy Methods lists HTTP methods such as GET, POST.")
        }
        paths = TokenSource.list(f("Proxy Paths") ?? "/**").map { $0.hasPrefix("/") ? $0 : "/" + $0 }
    }

    /// The header value for this credential.
    public func headerValue(username: String, password: String) -> String {
        headerTemplate
            .replacingOccurrences(of: "{basic}", with: Data("\(username):\(password)".utf8).base64EncodedString())
            .replacingOccurrences(of: "{username}", with: username)
            .replacingOccurrences(of: "{password}", with: password)
    }

    /// For the approval prompt and the log, e.g. "api.github.com · GET, HEAD · /repos/**".
    public var summary: String {
        let p = paths == ["/**"] ? "all paths" : paths.joined(separator: ", ")
        return "\(base.host ?? "")\(base.path) · \(methods.joined(separator: ", ")) · \(p)"
    }

    static let hopByHop: Set<String> = ["connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer",
                                        "transfer-encoding", "upgrade", "content-length", "proxy-connection"]

    // MARK: Checking a request

    /// The request target after the session prefix, checked: a normalised path (and query)
    /// that the rules allow, or an error saying why not.
    public func check(method: String, target: String) -> Result<(path: String, query: String?), ProxyError> {
        let m = method.uppercased()
        guard methods.contains(m) else { return .failure(ProxyError("\(m) isn't allowed (Proxy Methods: \(methods.joined(separator: ", "))).")) }
        guard let n = Self.normalise(target) else { return .failure(ProxyError("That path isn't allowed.")) }
        guard paths.contains(where: { Self.glob($0, matches: n.path) }) else {
            return .failure(ProxyError("\(n.path) isn't in Proxy Paths (\(paths.joined(separator: ", "))).")) }
        return .success(n)
    }

    /// The upstream URL for a checked path.
    public func upstream(path: String, query: String?) -> URL? {
        // Path and query were checked to hold only RFC 3986 characters (see normalise).
        URL(string: base.absoluteString + path + (query.map { "?" + $0 } ?? ""))
    }

    /// RFC 3986 characters allowed in a path (pchar and "/") and a query (plus "?").
    static let pathChars = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,;=:/%")
    static let queryChars = pathChars.union(["?", "@"])

    /// Only allowed characters, and every "%" starts a valid escape.
    static func wellFormed(_ s: String, _ allowed: Set<Character>) -> Bool {
        let c = Array(s)
        var i = 0
        while i < c.count {
            guard allowed.contains(c[i]) else { return false }
            if c[i] == "%" {
                guard i + 2 < c.count, c[i + 1].isHexDigit, c[i + 2].isHexDigit else { return false }
                i += 3
            } else { i += 1 }
        }
        return true
    }

    /// A path relative to the session: must start with "/", no absolute form, no "//", no
    /// dot segments (raw or percent-encoded), no "@", backslash or control characters. Kept
    /// percent-encoded as sent (decoding would change what upstream sees).
    static func normalise(_ target: String) -> (path: String, query: String?)? {
        guard target.hasPrefix("/"), target.count <= 8192 else { return nil }
        let parts = target.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
        let path = String(parts[0]), query = parts.count > 1 ? String(parts[1]) : nil
        guard wellFormed(path, pathChars), query.map({ wellFormed($0, queryChars) }) ?? true else { return nil }
        guard !path.contains("//"), !path.contains("@"), !path.contains("\\"), !path.contains("#"),
              !target.unicodeScalars.contains(where: { $0.value < 0x21 || $0.value == 0x7f }) else { return nil }
        // Decode once to catch %2e%2e, %2f and friends; any such trick is refused.
        guard let decoded = path.removingPercentEncoding, !decoded.contains("\\"), !decoded.contains("//") else { return nil }
        let segs = decoded.split(separator: "/", omittingEmptySubsequences: false)
        // Also "..;x": some servers drop what follows ";" in a segment (path parameters).
        if segs.contains(where: { seg in
            let name = seg.split(separator: ";", maxSplits: 1, omittingEmptySubsequences: false).first ?? ""
            return name == "." || name == ".."
        }) { return nil }
        if path.range(of: "%2f", options: .caseInsensitive) != nil || path.range(of: "%5c", options: .caseInsensitive) != nil { return nil }
        if let q = query, q.contains("#") { return nil }
        return (path, query)
    }

    /// "*" matches within a segment, "**" any number of segments (including none, at the end).
    static func glob(_ pattern: String, matches path: String) -> Bool {
        let p = pattern.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
        let s = path.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
        func seg(_ pat: String, _ str: String) -> Bool {
            // Simple wildcard match within one segment.
            let pc = Array(pat), sc = Array(str)
            var i = 0, j = 0, star = -1, mark = 0
            while j < sc.count {
                if i < pc.count, pc[i] == "*" { star = i; mark = j; i += 1 }
                else if i < pc.count, pc[i] == sc[j] { i += 1; j += 1 }
                else if star >= 0 { i = star + 1; mark += 1; j = mark }
                else { return false }
            }
            while i < pc.count, pc[i] == "*" { i += 1 }
            return i == pc.count
        }
        func go(_ i: Int, _ j: Int) -> Bool {
            if i == p.count { return j == s.count }
            if p[i] == "**" { return (j...s.count).contains { go(i + 1, $0) } }
            guard j < s.count, seg(p[i], s[j]) else { return false }
            return go(i + 1, j + 1)
        }
        return go(0, 0)
    }
}

public struct ProxyError: Error, LocalizedError, Sendable {
    public let message: String
    public init(_ m: String) { message = m }
    public var errorDescription: String? { message }
}
