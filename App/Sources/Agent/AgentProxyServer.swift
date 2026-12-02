import Foundation
import Network
import Security
import AgentBrokerCore

/// Local HTTP proxies for approved commands (agentbroker-cli exec --proxy). One listener on
/// 127.0.0.1; each approval gets an unguessable path prefix, so http://127.0.0.1:PORT/<id>/x
/// is forwarded to the entry's Proxy URL + /x with the credential header added, within the
/// entry's methods and paths. The prefix stops working when its handle ends (the command
/// finished, the requester exited, the database locked or closed, quit).
nonisolated final class AgentProxyServer: @unchecked Sendable {
    static let shared = AgentProxyServer()

    struct Session {
        let config: ProxyConfig
        let header: String
        let mask: [String]
        let entry: String
        let database: String
        let handle: String
    }

    private let lock = NSLock()
    private var sessions: [String: Session] = [:]
    /// Upstream requests in flight, by session: cancelled when it ends.
    private var tasks: [String: [URLSessionTask]] = [:]
    private var connections = 0
    static let maxConnections = 32
    private var listener: NWListener?
    private var port: UInt16 = 0
    private let queue = DispatchQueue(label: "agentbroker.proxy", attributes: .concurrent)
    private let http: URLSession = {
        let c = URLSessionConfiguration.ephemeral
        c.httpCookieStorage = nil; c.urlCache = nil; c.httpShouldSetCookies = false
        c.connectionProxyDictionary = [:]   // straight to the API, never via a system proxy
        c.timeoutIntervalForRequest = 120
        return URLSession(configuration: c, delegate: NoRedirects(), delegateQueue: nil)
    }()

    static let maxBody = 50 << 20
    static let maxHeader = 64 << 10

    // MARK: Sessions

    /// Opens a session and returns its base URL.
    func open(config: ProxyConfig, header: String, mask: [String], entry: String, database: String, handle: String) throws -> String {
        let p = try startIfNeeded()
        var bytes = [UInt8](repeating: 0, count: 24)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else { throw ProxyError("No randomness.") }
        let id = bytes.map { String(format: "%02x", $0) }.joined()
        lock.lock(); sessions[id] = Session(config: config, header: header, mask: mask, entry: entry, database: database, handle: handle); lock.unlock()
        return "http://127.0.0.1:\(p)/\(id)"
    }

    func close(handle: String, why: String) {
        lock.lock()
        let gone = sessions.filter { $0.value.handle == handle }
        var cancel: [URLSessionTask] = []
        for k in gone.keys { sessions[k] = nil; cancel += tasks.removeValue(forKey: k) ?? [] }
        lock.unlock()
        cancel.forEach { $0.cancel() }
        for s in gone.values {
            Self.audit("proxy-closed", "closed", entry: s.entry, detail: "\(s.config.summary) · \(why)", database: s.database)
        }
    }

    func hasOpen(handle: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        return sessions.values.contains { $0.handle == handle }
    }

    private func session(_ id: String) -> Session? { lock.lock(); defer { lock.unlock() }; return sessions[id] }

    private func startIfNeeded() throws -> UInt16 {
        lock.lock(); defer { lock.unlock() }
        if listener != nil, port != 0 { return port }
        let params = NWParameters.tcp
        params.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        params.acceptLocalOnly = true
        let l = try NWListener(using: params)
        let ready = DispatchSemaphore(value: 0)
        l.stateUpdateHandler = { st in if case .ready = st { ready.signal() }; if case .failed = st { ready.signal() } }
        l.newConnectionHandler = { [weak self] c in self?.accept(c) }
        l.start(queue: queue)
        _ = ready.wait(timeout: .now() + 3)
        guard let p = l.port?.rawValue, p != 0 else { l.cancel(); throw ProxyError("The local proxy couldn't start.") }
        listener = l; port = p
        return p
    }

    // MARK: Connections (one request each; Connection: close)

    private func accept(_ c: NWConnection) {
        lock.lock()
        let full = connections >= Self.maxConnections
        if !full { connections += 1 }
        lock.unlock()
        guard !full else { c.cancel(); return }
        c.stateUpdateHandler = { [weak self] st in
            switch st {
            case .cancelled, .failed: self?.lock.lock(); self?.connections -= 1; self?.lock.unlock()
            default: break
            }
        }
        c.start(queue: queue)
        // Nobody holds a connection open: two minutes at most, answered or not.
        queue.asyncAfter(deadline: .now() + 120) { c.cancel() }
        read(c, Data(), continued: false)
    }

    private func read(_ c: NWConnection, _ buf: Data, continued: Bool) {
        c.receive(minimumIncompleteLength: 1, maximumLength: 256 << 10) { [weak self] data, _, done, err in
            guard let self else { c.cancel(); return }
            var b = buf
            if let data { b.append(data) }
            switch HTTPRequest.parse(b) {
            case .need where err == nil && !done && b.count <= Self.maxHeader + Self.maxBody + (64 << 10):
                // curl waits for this before sending a large body; sent once.
                var sent = continued
                if !sent, let h = HTTPRequest.headerBlock(b), h.lowercased().contains("expect: 100-continue") {
                    c.send(content: Data("HTTP/1.1 100 Continue\r\n\r\n".utf8), completion: .contentProcessed { _ in })
                    sent = true
                }
                self.read(c, b, continued: sent)
            case .request(let r): self.serve(r, on: c)
            case .need, .bad: self.respond(c, 400, ["error": "bad request"])
            }
        }
    }

    private func serve(_ r: HTTPRequest, on c: NWConnection) {
        // "/<id>/rest": the id picks the session; everything else is refused before any lookup.
        let parts = r.target.dropFirst().split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
        guard r.target.hasPrefix("/"), let id = parts.first.map(String.init), id.count == 48, let s = session(id) else {
            respond(c, 404, ["error": "unknown or ended proxy session"]); return
        }
        let rest = "/" + (parts.count > 1 ? String(parts[1]) : "")
        let checked: (path: String, query: String?)
        switch s.config.check(method: r.method, target: rest) {
        case .failure(let e):
            Self.audit("proxy-request", "refused", entry: s.entry, detail: "\(r.method) \(rest.prefix(300)) · \(e.message)", database: s.database)
            respond(c, 403, ["error": e.message]); return
        case .success(let ok): checked = ok
        }
        guard let url = s.config.upstream(path: checked.path, query: checked.query) else { respond(c, 400, ["error": "bad path"]); return }
        var req = URLRequest(url: url)
        req.httpMethod = r.method.uppercased()
        // Never forwarded: hop-by-hop headers (and any the client names in Connection), its own
        // credentials, and headers some servers read as a different method or path, which would
        // get round Proxy Methods and Proxy Paths.
        let named = r.headers.filter { $0.0.lowercased() == "connection" }
            .flatMap { $0.1.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces).lowercased() } }
        let drop = ProxyConfig.hopByHopNames.union(["host", "authorization", "cookie", "accept-encoding", "expect", s.config.headerName.lowercased(),
                                                    "x-http-method-override", "x-http-method", "x-method-override", "x-original-url",
                                                    "x-rewrite-url", "x-original-method", "forwarded", "x-forwarded-for", "x-forwarded-host",
                                                    "x-forwarded-proto", "x-forwarded-prefix", "x-forwarded-path", "x-real-ip"]).union(named)
        for (k, v) in r.headers where !drop.contains(k.lowercased()) { req.addValue(v, forHTTPHeaderField: k) }
        req.setValue(s.header, forHTTPHeaderField: s.config.headerName)
        if !r.body.isEmpty { req.httpBody = r.body }
        let started = Date()
        let task = http.dataTask(with: req) { [weak self] data, resp, err in
            guard let self else { return }
            // The session may have ended while the request was out: nothing goes back.
            guard self.session(id) != nil else { self.respond(c, 410, ["error": "proxy session ended"]); return }
            guard let h = resp as? HTTPURLResponse else {
                Self.audit("proxy-request", "error", entry: s.entry, detail: "\(r.method) \(checked.path) · \(err?.localizedDescription ?? "no response")", database: s.database)
                self.respond(c, 502, ["error": "upstream: \(err?.localizedDescription ?? "no response")"]); return
            }
            var body = data ?? Data()
            for m in s.mask where !m.isEmpty { body = Self.replace(body, Data(m.utf8), with: Data("[REDACTED]".utf8)) }
            var headers: [(String, String)] = []
            for (k, v) in h.allHeaderFields {
                guard let k = k as? String, let v = v as? String else { continue }
                let lk = k.lowercased()
                if ProxyConfig.hopByHopNames.contains(lk) || lk == "content-encoding" || lk == "set-cookie" { continue }
                var value = v
                // A redirect within the API points back through the proxy; others go as they are.
                if lk == "location", value.hasPrefix(s.config.base.absoluteString) {
                    value = "http://127.0.0.1:\(self.port)/\(id)" + value.dropFirst(s.config.base.absoluteString.count)
                }
                for m in s.mask where !m.isEmpty { value = value.replacingOccurrences(of: m, with: "[REDACTED]") }
                headers.append((k, value))
            }
            let ms = Int(Date().timeIntervalSince(started) * 1000)
            Self.audit("proxy-request", "\(h.statusCode)", entry: s.entry, detail: "\(r.method) \(checked.path) · \(ms) ms", database: s.database)
            self.write(c, status: h.statusCode, headers: headers, body: r.method.uppercased() == "HEAD" ? Data() : body)
        }
        // Registered under the lock only while the session still exists; otherwise never sent.
        lock.lock()
        let live = sessions[id] != nil
        if live { tasks[id, default: []].append(task) }
        lock.unlock()
        guard live else { respond(c, 410, ["error": "proxy session ended"]); return }
        task.resume()
    }

    private func respond(_ c: NWConnection, _ status: Int, _ json: [String: String]) {
        let body = (try? JSONSerialization.data(withJSONObject: json)) ?? Data()
        write(c, status: status, headers: [("Content-Type", "application/json")], body: body)
    }

    private func write(_ c: NWConnection, status: Int, headers: [(String, String)], body: Data) {
        var head = "HTTP/1.1 \(status) \(HTTPURLResponse.localizedString(forStatusCode: status).capitalized)\r\n"
        for (k, v) in headers where !v.contains("\r") && !v.contains("\n") { head += "\(k): \(v)\r\n" }
        head += "Content-Length: \(body.count)\r\nConnection: close\r\n\r\n"
        var out = Data(head.utf8); out.append(body)
        c.send(content: out, completion: .contentProcessed { _ in c.cancel() })
    }

    static func replace(_ d: Data, _ find: Data, with rep: Data) -> Data {
        guard !find.isEmpty, d.count >= find.count else { return d }
        var out = Data(), i = d.startIndex
        while let r = d.range(of: find, in: i..<d.endIndex) {
            out.append(d[i..<r.lowerBound]); out.append(rep); i = r.upperBound
        }
        out.append(d[i..<d.endIndex])
        return out
    }

    private static func audit(_ event: String, _ decision: String, entry: String, detail: String, database: String) {
        DispatchQueue.main.async {
            MainActor.assumeIsolated {
                var r = AuditRecord(event: event, decision: decision, entries: [entry], detail: detail)
                r.database = database
                AgentAudit.shared.record(r)
            }
        }
    }

    private final class NoRedirects: NSObject, URLSessionTaskDelegate {
        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
            completionHandler(nil)   // the client sees the redirect; the credential never follows it
        }
    }
}

extension ProxyConfig {
    nonisolated static var hopByHopNames: Set<String> {
        ["connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade", "content-length", "proxy-connection"]
    }
}

/// A minimal HTTP/1.1 request reader: request line, headers, and a Content-Length or chunked body.
nonisolated struct HTTPRequest {
    var method: String
    var target: String
    var headers: [(String, String)]
    var body: Data

    enum Parse { case need, bad, request(HTTPRequest) }

    static func headerBlock(_ d: Data) -> String? {
        guard let r = d.range(of: Data("\r\n\r\n".utf8)) else { return nil }
        return String(data: d[d.startIndex..<r.lowerBound], encoding: .utf8)
    }

    static func parse(_ d: Data) -> Parse {
        guard let end = d.range(of: Data("\r\n\r\n".utf8)) else { return d.count > AgentProxyServer.maxHeader ? .bad : .need }
        guard let head = String(data: d[d.startIndex..<end.lowerBound], encoding: .utf8) else { return .bad }
        var lines = head.components(separatedBy: "\r\n")
        let first = lines.removeFirst().split(separator: " ", omittingEmptySubsequences: false)
        guard first.count == 3, first[2].hasPrefix("HTTP/1."), !first[0].isEmpty else { return .bad }
        var headers: [(String, String)] = []
        for l in lines {
            guard let c = l.firstIndex(of: ":") else { return .bad }
            headers.append((l[..<c].trimmingCharacters(in: .whitespaces), l[l.index(after: c)...].trimmingCharacters(in: .whitespaces)))
        }
        func h(_ n: String) -> String? { headers.first { $0.0.caseInsensitiveCompare(n) == .orderedSame }?.1 }
        let rest = d[end.upperBound...]
        var body = Data()
        if h("Transfer-Encoding")?.lowercased().contains("chunked") == true {
            var i = rest.startIndex
            while true {
                guard let le = rest.range(of: Data("\r\n".utf8), in: i..<rest.endIndex) else {
                    // A chunk-size line is short; a long one without its end is refused.
                    return rest.distance(from: i, to: rest.endIndex) > 1024 ? .bad : .need
                }
                let sizeText = String(decoding: rest[i..<le.lowerBound], as: UTF8.self).split(separator: ";").first.map(String.init) ?? ""
                let hex = sizeText.trimmingCharacters(in: .whitespaces)
                guard hex.count <= 8, let n = Int(hex, radix: 16), n >= 0, n <= AgentProxyServer.maxBody - body.count else { return .bad }
                let start = le.upperBound
                if n == 0 { break }
                guard rest.distance(from: start, to: rest.endIndex) >= n + 2 else { return .need }
                body.append(rest[start..<rest.index(start, offsetBy: n)])
                i = rest.index(start, offsetBy: n + 2)
            }
        } else if let cl = h("Content-Length") {
            guard let n = Int(cl), n >= 0, n <= AgentProxyServer.maxBody else { return .bad }
            guard rest.count >= n else { return .need }
            body = Data(rest.prefix(n))
        }
        return .request(.init(method: String(first[0]), target: String(first[1]),
                              headers: headers.filter { $0.0.lowercased() != "transfer-encoding" }, body: body))
    }
}
