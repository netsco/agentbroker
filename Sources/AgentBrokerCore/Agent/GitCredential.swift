// The git credential helper protocol (git-credential(1)): git writes "key=value" lines and a
// blank line to the helper's stdin; for `get` the helper answers with the same format.
// AgentBroker answers `get` only, and only for an entry whose URL is the exact host git asks
// about. `store` and `erase` are ignored: AgentBroker never takes credentials from git.

import Foundation

public enum GitCredential {
    /// What git asked for.
    public struct Query: Codable, Sendable, Equatable {
        public var proto: String
        public var host: String
        public var path: String?
        public var username: String?
        public init(proto: String, host: String, path: String? = nil, username: String? = nil) {
            self.proto = proto; self.host = host; self.path = path; self.username = username
        }

        /// "https://github.com/owner/repo.git" (for showing; never used to pick the entry).
        public var display: String { "\(proto)://\(host)" + (path.map { "/" + $0 } ?? "") }
    }

    /// Parses git's input. Nil unless it names a protocol and host. Lines are capped so a
    /// hostile stream can't grow memory.
    public static func parse(_ text: String) -> Query? {
        var kv: [String: String] = [:]
        for line in text.split(separator: "\n", omittingEmptySubsequences: false).prefix(64) {
            let l = line.hasSuffix("\r") ? line.dropLast() : line
            if l.isEmpty { break }
            guard let eq = l.firstIndex(of: "="), l.count <= 4096 else { continue }
            kv[String(l[..<eq])] = String(l[l.index(after: eq)...])
        }
        // git may send url= instead of protocol/host (credential.useHttpPath, newer versions).
        if kv["host"] == nil, let u = kv["url"], let c = URLComponents(string: u), let h = c.host {
            kv["protocol"] = c.scheme
            kv["host"] = h + (c.port.map { ":\($0)" } ?? "")
            let p = c.path.hasPrefix("/") ? String(c.path.dropFirst()) : c.path
            if !p.isEmpty { kv["path"] = p }
        }
        guard let proto = kv["protocol"]?.lowercased(), let host = kv["host"]?.lowercased(), !host.isEmpty,
              ["https", "http"].contains(proto) else { return nil }
        return Query(proto: proto, host: host, path: kv["path"], username: kv["username"].flatMap { $0.isEmpty ? nil : $0 })
    }

    /// git's answer. Values with a newline or NUL would break the protocol: refused.
    public static func format(username: String, password: String) -> String? {
        guard !(username + password).contains(where: { $0 == "\n" || $0 == "\0" }) else { return nil }
        return "username=\(username)\npassword=\(password)\n"
    }

    /// Hosts plain http is allowed to (nothing leaves the Mac).
    public static func isLoopback(_ host: String) -> Bool {
        let h = host.split(separator: ":").first.map(String.init) ?? host
        return ["127.0.0.1", "localhost", "[::1]", "::1"].contains(h.lowercased())
    }

    /// True if the entry's URL names exactly this protocol's host (and port, if either has
    /// one). Never parent or child domains, never titles: the credential only goes where the
    /// entry says it belongs.
    public static func entry(url: String, matches q: Query) -> Bool {
        var s = url.trimmingCharacters(in: .whitespaces)
        if s.lowercased().hasPrefix("[alt]") { s = String(s.dropFirst(5)).trimmingCharacters(in: .whitespaces) }
        guard !s.isEmpty else { return false }
        if !s.contains("://") { s = "https://" + s }
        guard let c = URLComponents(string: s), let h = c.host?.lowercased(), let scheme = c.scheme?.lowercased() else { return false }
        let entryHost = h + (c.port.map { ":\($0)" } ?? "")
        guard entryHost == q.host else { return false }
        // Plain http only to this Mac, and only if both sides say http.
        if q.proto == "http" { return scheme == "http" && isLoopback(q.host) }
        return scheme == "https"
    }

    /// Of the candidates, the entries for this query: with a username from git, only that
    /// username's entries.
    public static func choose(_ candidates: [Entry], for q: Query) -> [Entry] {
        let m = candidates.filter { entry(url: $0.url, matches: q) }
        guard let u = q.username else { return m }
        let byUser = m.filter { $0.username.caseInsensitiveCompare(u) == .orderedSame }
        return byUser
    }
}

// MARK: - Checking how git is set up before answering

extension GitCredential {
    /// Why git, as configured, could pass the credential on or let it be read in transit
    /// (empty: safe to answer). `config` is git's `config --get-regexp` output for
    /// credential.* and http.* in git's own order (files, then -c); `env` is git's environment.
    public static func setupProblems(config: [(key: String, value: String)], env: [String: String], query q: Query,
                                     isOurs: (String) -> Bool) -> [String] {
        var out: [String] = []
        // 1. Every helper git will call. After a sign-in git hands the login to *all* of them
        //    to store; any other helper would keep a copy outside AgentBroker.
        var helpers: [String] = []
        for (k, v) in config {
            let key = k.lowercased()
            guard key.hasPrefix("credential."), key.hasSuffix(".helper") else { continue }
            let mid = String(k.dropFirst("credential.".count).dropLast(".helper".count))
            guard mid.isEmpty || urlMatches(mid, q) else { continue }
            if v.trimmingCharacters(in: .whitespaces).isEmpty { helpers = [] } else { helpers.append(v) }
        }
        let others = helpers.filter { !isOurs($0) }
        if !others.isEmpty {
            out.append("git would also give the login to other credential helpers, which would keep a copy: \(others.joined(separator: "; ")). Clear them first (credential.helper= before AgentBroker's).")
        }
        // 2. Settings that let something else read the request: certificate checks off, a
        //    different certificate authority, or tracing with redaction turned off.
        for (k, v) in config {
            let key = k.lowercased()
            guard key.hasPrefix("http.") else { continue }
            let name = key.split(separator: ".").last.map(String.init) ?? ""
            let mid = String(key.dropFirst(5).dropLast(name.count)).trimmingCharacters(in: CharacterSet(charactersIn: "."))
            guard mid.isEmpty || urlMatches(mid, q) else { continue }
            switch name {
            case "sslverify" where ["false", "no", "off", "0"].contains(v.lowercased()): out.append("git has \(k)=\(v) (certificate checks off).")
            case "sslcainfo", "sslcapath": out.append("git uses its own certificate authority (\(k)).")
            default: break
            }
        }
        func on(_ k: String) -> Bool { env[k].map { !$0.isEmpty && !["0", "false", "no", "off"].contains($0.lowercased()) } ?? false }
        if let r = env["GIT_TRACE_REDACT"], ["0", "false", "no", "off"].contains(r.lowercased()) { out.append("GIT_TRACE_REDACT=\(r) would print the login in traces.") }
        if on("GIT_SSL_NO_VERIFY") { out.append("GIT_SSL_NO_VERIFY turns certificate checks off.") }
        for k in ["GIT_SSL_CAINFO", "GIT_SSL_CAPATH"] where on(k) { out.append("\(k) gives git its own certificate authority.") }
        return out
    }

    /// git's URL matching for credential.<url>.* and http.<url>.*: scheme, host (a "*" label
    /// matches any one label) and port (default 443 / 80) must match; a path in the pattern
    /// must prefix the request's path. Fails closed: a pattern that can't be read applies.
    static func urlMatches(_ pattern: String, _ q: Query) -> Bool {
        var p = pattern
        if !p.contains("://") { p = q.proto + "://" + p }
        guard let c = URLComponents(string: p), let host = c.host?.lowercased(), !host.isEmpty else { return true }
        if let s = c.scheme?.lowercased(), s != q.proto { return false }
        let qHostPort = q.host.split(separator: ":", maxSplits: 1)
        let qHost = String(qHostPort[0])
        let defaultPort = q.proto == "https" ? 443 : 80
        let qPort = qHostPort.count > 1 ? (Int(qHostPort[1]) ?? -1) : defaultPort
        let pl = host.split(separator: ".", omittingEmptySubsequences: false), ql = qHost.split(separator: ".", omittingEmptySubsequences: false)
        let hostOK = pl.count == ql.count && zip(pl, ql).allSatisfy { $0 == "*" || $0 == $1 }
        guard hostOK, (c.port ?? defaultPort) == qPort else { return false }
        let path = c.path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        return path.isEmpty || (q.path ?? "").hasPrefix(path)
    }
}

extension GitCredential {
    /// True only for AgentBroker's own helper: "!" then exactly `cli` (quoted or not), an
    /// optional "--db NAME", and "git-credential", with nothing a shell would run besides.
    public static func isOurHelper(_ value: String, cli: String) -> Bool {
        let v = value.trimmingCharacters(in: .whitespaces)
        guard v.hasPrefix("!"), let words = shellWords(String(v.dropFirst())) else { return false }
        guard words.first == cli, words.last == "git-credential" else { return false }
        let mid = words.dropFirst().dropLast()
        return mid.isEmpty || (mid.count == 2 && mid.first == "--db")
    }

    /// POSIX-style words with '…' and "…" quoting; nil if anything could expand or run more
    /// ($, `, \, ;, |, &, <, >, (, ), {, }, #, newline, glob characters) or quotes don't close.
    static func shellWords(_ s: String) -> [String]? {
        var words: [String] = [], cur = "", inWord = false
        var i = s.startIndex
        let unsafe: Set<Character> = ["$", "`", "\\", ";", "|", "&", "<", ">", "(", ")", "{", "}", "#", "\n", "*", "?", "[", "]", "~", "!"]
        while i < s.endIndex {
            let c = s[i]
            if c == "'" || c == "\"" {
                guard let end = s[s.index(after: i)...].firstIndex(of: c) else { return nil }
                let inner = s[s.index(after: i)..<end]
                if c == "\"", inner.contains(where: { ["$", "`", "\\", "!"].contains($0) }) { return nil }
                cur += inner; inWord = true; i = s.index(after: end); continue
            }
            if c == " " || c == "\t" {
                if inWord { words.append(cur); cur = ""; inWord = false }
            } else {
                if unsafe.contains(c) { return nil }
                cur.append(c); inWord = true
            }
            i = s.index(after: i)
        }
        if inWord { words.append(cur) }
        return words
    }
}
