// The guided "New Proxy Entry" form: the API's address, how the credential is sent, and what
// agents may do through the proxy, checked before saving and written to the custom fields
// ProxyConfig reads (Proxy URL, Proxy Header, Proxy Methods, Proxy Paths).

import Foundation

public struct ProxyDraft: Sendable, Equatable {
    /// How the credential goes in each request.
    public enum Auth: String, CaseIterable, Sendable {
        /// Authorization: Bearer <password>
        case bearer
        /// Authorization: Basic base64(username:password)
        case basic
        /// <Header-Name>: <password>, e.g. X-API-Key
        case apiKey
        /// Any "Name: value" with {password}, {username} or {basic}
        case custom
    }

    public static let allMethods = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]

    public var title = "API"
    public var group = "APIs"
    public var proxyURL = "https://"
    public var username = ""
    /// The credential: API token, key or password.
    public var secret = ""
    public var auth: Auth = .bearer
    public var keyHeader = "X-API-Key"
    public var customHeader = "Authorization: token {password}"
    public var methods: Set<String> = ["GET", "HEAD"]
    /// Allowed paths, comma or newline separated; empty means everything under the URL.
    public var paths = ""

    public init() {}

    static func trim(_ s: String) -> String { s.trimmingCharacters(in: .whitespacesAndNewlines) }

    /// The Proxy Header field for this choice.
    public var header: String {
        switch auth {
        case .bearer: "Authorization: Bearer {password}"
        case .basic: "Authorization: Basic {basic}"
        case .apiKey: "\(Self.trim(keyHeader)): {password}"
        case .custom: Self.trim(customHeader)
        }
    }

    var pathList: [String] { TokenSource.list(paths).map { $0.hasPrefix("/") ? $0 : "/" + $0 } }
    var methodList: [String] { Self.allMethods.filter(methods.contains) }

    /// What must be fixed before saving (empty: ready).
    public var problems: [String] {
        var out: [String] = []
        if Self.trim(title).isEmpty { out.append("Give the entry a name.") }
        if Self.trim(secret).isEmpty { out.append(auth == .basic ? "Give the password." : "Paste the API token or key.") }
        if auth == .basic, Self.trim(username).isEmpty { out.append("Basic sign-in needs a username.") }
        if auth == .custom, !header.contains("{password}"), !header.contains("{basic}") {
            out.append("The header must contain {password} or {basic}, where the credential goes.")
        }
        if methods.isEmpty { out.append("Tick at least one method.") }
        if pathList.contains(where: { $0.contains(" ") || $0.contains("?") || $0.contains("#") }) {
            out.append("Paths are like /repos/acme/** (no spaces, ? or #).")
        }
        do { _ = try ProxyConfig(entry: entry()) } catch { out.append((error as? ProxyError)?.message ?? error.localizedDescription) }
        return out
    }

    /// The entry to save.
    public func entry() -> Entry {
        var e = Entry(title: Self.trim(title))
        e.group = Self.trim(group)
        e.url = Self.trim(proxyURL)
        e.username = Self.trim(username)
        e.password = Self.trim(secret)
        func f(_ n: String, _ v: String) -> CustomField { CustomField(name: n, value: v) }
        var fields = [f(ProxyConfig.urlField, Self.trim(proxyURL)), f("Proxy Header", header), f("Proxy Methods", methodList.joined(separator: ", "))]
        if !pathList.isEmpty { fields.append(f("Proxy Paths", pathList.joined(separator: ", "))) }
        e.customFields = fields
        e.notes = "Used through AgentBroker's HTTP proxy (agentbroker-cli exec --proxy): agents get a local URL, never the password."
        return e
    }

    /// The form for an existing proxy entry, or nil if it isn't one (or is an alias or shortcut).
    public init?(entry e: Entry) {
        guard case .normal = e.kind, ProxyConfig.isProxy(e) else { return nil }
        func v(_ n: String) -> String? {
            e.customFields.first { $0.name.caseInsensitiveCompare(n) == .orderedSame }.map { Self.trim($0.value) }
        }
        title = e.title; group = e.group; username = e.username; secret = e.password
        proxyURL = v(ProxyConfig.urlField) ?? "https://"
        let h = v("Proxy Header") ?? "Authorization: Bearer {password}"
        switch h {
        case "Authorization: Bearer {password}": auth = .bearer
        case "Authorization: Basic {basic}": auth = .basic
        default:
            if let c = h.firstIndex(of: ":"), h[h.index(after: c)...].trimmingCharacters(in: .whitespaces) == "{password}",
               h[..<c].lowercased() != "authorization" {
                auth = .apiKey; keyHeader = String(h[..<c]).trimmingCharacters(in: .whitespaces)
            } else { auth = .custom; customHeader = h }
        }
        if let m = v("Proxy Methods") { methods = Set(TokenSource.list(m).map { $0.uppercased() }) }
        let p = TokenSource.list(v("Proxy Paths") ?? "")
        paths = p == ["/**"] ? "" : p.joined(separator: ", ")
    }

    /// `old` with this form's settings: other fields, notes and history are kept; the proxy
    /// fields are replaced.
    public func entry(updating old: Entry, now: Date = Date()) -> Entry {
        let new = entry()
        var e = old
        if e.title != new.title { e.title = new.title }
        if e.group != new.group { e.group = new.group }
        if e.username != new.username { e.username = new.username }
        if e.url.isEmpty { e.url = new.url }
        if e.password != new.password { e.changePassword(new.password, now: now) }
        var added = new.customFields
        var fields: [CustomField] = []
        for f in old.customFields {
            guard ProxyConfig.reservedFields.contains(f.name.lowercased()) else { fields.append(f); continue }
            if let i = added.firstIndex(where: { $0.name.caseInsensitiveCompare(f.name) == .orderedSame }) { fields.append(added.remove(at: i)) }
        }
        fields += added
        if e.customFields != fields { e.customFields = fields }
        if e != old { e.modified = now }
        return e
    }

    public struct TestResult: Sendable, Equatable {
        public var ok: Bool
        public var message: String
    }

    /// Calls the API once, GET on `path` (relative to the URL), with the credential added,
    /// and says whether the API accepted it. The path must be one agents may use.
    public func test(path: String = "/", http: TokenHTTP = NoRedirectHTTP()) async throws -> TestResult {
        let e = entry()
        let cfg = try ProxyConfig(entry: e)
        let target = path.hasPrefix("/") ? path : "/" + path
        let checked: (path: String, query: String?)
        switch cfg.check(method: methods.contains("GET") ? "GET" : (methods.contains("HEAD") ? "HEAD" : "GET"), target: target) {
        case .success(let ok): checked = ok
        case .failure(let err): throw err
        }
        guard let url = cfg.upstream(path: checked.path, query: checked.query) else { throw ProxyError("That test path isn't valid.") }
        var r = URLRequest(url: url)
        r.httpMethod = methods.contains("GET") ? "GET" : "HEAD"
        r.setValue(cfg.headerValue(username: e.username, password: e.password), forHTTPHeaderField: cfg.headerName)
        let (_, status) = try await http.send(r)
        switch status {
        case 200..<300: return .init(ok: true, message: "HTTP \(status): the API accepted the credential.")
        case 401, 403: return .init(ok: false, message: "HTTP \(status): the API refused the credential (or this path needs more access).")
        case 404: return .init(ok: false, message: "HTTP 404: the credential may be fine, but nothing is at \(checked.path). Try a path the API has, such as /user.")
        case 300..<400: return .init(ok: false, message: "HTTP \(status): the API redirects; check the URL.")
        default: return .init(ok: false, message: "HTTP \(status) from the API.")
        }
    }
}

/// HTTP that never follows a redirect, so a credential is only ever sent to the URL asked for.
public struct NoRedirectHTTP: TokenHTTP {
    public init() {}
    private final class Stop: NSObject, URLSessionTaskDelegate {
        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) { completionHandler(nil) }
    }
    public func send(_ r: URLRequest) async throws -> (Data, Int) {
        let c = URLSessionConfiguration.ephemeral
        c.connectionProxyDictionary = [:]; c.httpCookieStorage = nil; c.urlCache = nil; c.timeoutIntervalForRequest = 30
        let session = URLSession(configuration: c, delegate: Stop(), delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        let (d, resp) = try await session.data(for: r)
        return (d, (resp as? HTTPURLResponse)?.statusCode ?? 0)
    }
}
