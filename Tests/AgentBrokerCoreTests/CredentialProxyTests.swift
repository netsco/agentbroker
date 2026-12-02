import Foundation
import Testing
@testable import AgentBrokerCore

@Suite struct GitCredentialTests {
    func entry(_ url: String, user: String = "me") -> Entry {
        var e = Entry(title: url); e.url = url; e.username = user; e.password = "pw"; return e
    }

    @Test func parsesGitInput() {
        let q = GitCredential.parse("protocol=https\nhost=GitHub.com\npath=acme/repo.git\nusername=bob\n\nignored=1\n")
        #expect(q == .init(proto: "https", host: "github.com", path: "acme/repo.git", username: "bob"))
        #expect(GitCredential.parse("protocol=ssh\nhost=x\n") == nil)
        #expect(GitCredential.parse("host=x\n") == nil)
        let u = GitCredential.parse("url=http://127.0.0.1:8123/repo.git\n")
        #expect(u?.host == "127.0.0.1:8123" && u?.proto == "http" && u?.path == "repo.git")
    }

    @Test func matchesExactHostOnly() {
        let q = GitCredential.Query(proto: "https", host: "github.com")
        #expect(GitCredential.entry(url: "https://github.com/login", matches: q))
        #expect(GitCredential.entry(url: "github.com", matches: q))
        #expect(!GitCredential.entry(url: "https://gist.github.com", matches: q))
        #expect(!GitCredential.entry(url: "https://evil-github.com", matches: q))
        #expect(!GitCredential.entry(url: "http://github.com", matches: q))
        #expect(!GitCredential.entry(url: "https://github.com:8443", matches: q))
        // Plain http only to this Mac, port included.
        let local = GitCredential.Query(proto: "http", host: "127.0.0.1:8123")
        #expect(GitCredential.entry(url: "http://127.0.0.1:8123", matches: local))
        #expect(!GitCredential.entry(url: "http://127.0.0.1:9999", matches: local))
        #expect(!GitCredential.entry(url: "http://example.com", matches: .init(proto: "http", host: "example.com")))
    }

    @Test func choosesByUsername() {
        let es = [entry("https://github.com", user: "a"), entry("https://github.com", user: "b"), entry("https://gitlab.com")]
        #expect(GitCredential.choose(es, for: .init(proto: "https", host: "github.com")).count == 2)
        #expect(GitCredential.choose(es, for: .init(proto: "https", host: "github.com", username: "B")).map(\.username) == ["b"])
    }

    @Test func formatRefusesNewlines() {
        #expect(GitCredential.format(username: "u", password: "p") == "username=u\npassword=p\n")
        #expect(GitCredential.format(username: "u", password: "p\nhost=evil") == nil)
    }
}

@Suite struct ProxyRulesTests {
    func config(_ fields: [(String, String)]) throws -> ProxyConfig {
        var e = Entry(title: "API")
        e.customFields = fields.map { CustomField(name: $0.0, value: $0.1) }
        return try ProxyConfig(entry: e)
    }

    @Test func readsTheEntry() throws {
        let c = try config([("Proxy URL", "https://api.example.com/v1/")])
        #expect(c.base.absoluteString == "https://api.example.com/v1" && c.methods == ["GET", "HEAD"] && c.paths == ["/**"])
        #expect(c.headerName == "Authorization" && c.headerValue(username: "u", password: "p") == "Bearer p")
        let b = try config([("Proxy URL", "https://x.test"), ("Proxy Header", "Authorization: Basic {basic}"), ("Proxy Methods", "get, post")])
        #expect(b.headerValue(username: "u", password: "p") == "Basic dTpw" && b.methods == ["GET", "POST"])
        #expect(throws: ProxyError.self) { try config([("Proxy URL", "http://api.example.com")]) }
        #expect(throws: ProxyError.self) { try config([("Proxy URL", "https://u:p@x.test")]) }
        #expect(throws: ProxyError.self) { try config([("Proxy URL", "https://x.test"), ("Proxy Header", "Host: evil")]) }
        #expect(try config([("Proxy URL", "http://127.0.0.1:8080")]).base.port == 8080)
    }

    @Test func checksMethodsAndPaths() throws {
        let c = try config([("Proxy URL", "https://api.example.com"), ("Proxy Methods", "GET"), ("Proxy Paths", "/repos/acme/*, /user")])
        #expect((try? c.check(method: "get", target: "/repos/acme/a?x=1").get())?.query == "x=1")
        #expect((try? c.check(method: "GET", target: "/user").get()) != nil)
        #expect((try? c.check(method: "POST", target: "/user").get()) == nil)
        #expect((try? c.check(method: "GET", target: "/repos/acme/a/issues").get()) == nil)
        #expect((try? c.check(method: "GET", target: "/repos/other/a").get()) == nil)
        let all = try config([("Proxy URL", "https://api.example.com/v1")])
        #expect(all.upstream(path: "/a/b", query: "q=1")?.absoluteString == "https://api.example.com/v1/a/b?q=1")
    }

    @Test func refusesTrickyTargets() throws {
        let c = try config([("Proxy URL", "https://api.example.com"), ("Proxy Paths", "/public/**")])
        for t in ["/public/../admin", "/public/%2e%2e/admin", "/public/%2E%2e/admin", "/public//x", "/public%2fadmin",
                  "https://evil.test/public/x", "//evil.test/public", "/public/@evil", "/public\\x", "/public/a b", "public/x", "/public/..;/admin", "/public/.;x/a", "/public/%2e%2e;/admin"] {
            #expect((try? c.check(method: "GET", target: t).get()) == nil, "\(t) should be refused")
        }
        #expect((try? c.check(method: "GET", target: "/public/a/b%20c").get()) != nil)
    }

    @Test func globs() {
        #expect(ProxyConfig.glob("/**", matches: "/"))
        #expect(ProxyConfig.glob("/a/**", matches: "/a"))
        #expect(ProxyConfig.glob("/a/**", matches: "/a/b/c"))
        #expect(ProxyConfig.glob("/a/*/c", matches: "/a/xyz/c"))
        #expect(!ProxyConfig.glob("/a/*/c", matches: "/a/x/y/c"))
        #expect(ProxyConfig.glob("/v*/items", matches: "/v2/items"))
    }
}

@Suite struct ProxyOddTargetTests {
    @Test func oddCharactersNeverTrap() throws {
        var e = Entry(title: "API")
        e.customFields = [CustomField(name: "Proxy URL", value: "https://api.example.com")]
        let c = try ProxyConfig(entry: e)
        for t in ["/a?a=%zz", "/a|b", "/a\"b", "/a{b}", "/a[b]", "/é", "/a?é=1", "/a?x=|", "/a%zz", "/a^b", "/a`b"] {
            if case .success(let ok) = c.check(method: "GET", target: t) { _ = c.upstream(path: ok.path, query: ok.query) }
            #expect((try? c.check(method: "GET", target: t).get()) == nil, "\(t) should be refused")
        }
        #expect(c.upstream(path: "/a/b%20c", query: "q=1&r=%2F")?.absoluteString == "https://api.example.com/a/b%20c?q=1&r=%2F")
    }
}

@Suite struct GitSetupTests {
    let q = GitCredential.Query(proto: "https", host: "github.com", path: "acme/repo.git")
    func ours(_ s: String) -> Bool { s.contains("agentbroker-cli") }

    @Test func otherHelpersAreRefusedUnlessCleared() {
        let ab = "!'/Applications/AgentBroker.app/Contents/MacOS/agentbroker-cli' git-credential"
        // Ben's own setup: osxkeychain system-wide, gh for github.com.
        let base: [(key: String, value: String)] = [("credential.helper", "osxkeychain"), ("credential.https://github.com.helper", ""),
                                                    ("credential.https://github.com.helper", "!gh auth git-credential")]
        let added = GitCredential.setupProblems(config: base + [("credential.helper", ab)], env: [:], query: q, isOurs: ours)
        #expect(added.count == 1 && added[0].contains("gh auth git-credential") && !added[0].contains("osxkeychain"))   // gh's empty entry cleared osxkeychain for github.com, as in git
        let cleared = GitCredential.setupProblems(config: base + [("credential.helper", ""), ("credential.helper", ab)], env: [:], query: q, isOurs: ours)
        #expect(cleared.isEmpty)
        // A helper for another host doesn't matter.
        let other = GitCredential.setupProblems(config: [("credential.https://gitlab.com.helper", "store"), ("credential.helper", ab)], env: [:], query: q, isOurs: ours)
        #expect(other.isEmpty)
    }

    @Test func leakySettingsAreRefused() {
        #expect(!GitCredential.setupProblems(config: [("http.sslVerify", "false")], env: [:], query: q, isOurs: ours).isEmpty)
        #expect(!GitCredential.setupProblems(config: [("http.https://github.com.sslcainfo", "/tmp/ca.pem")], env: [:], query: q, isOurs: ours).isEmpty)
        #expect(GitCredential.setupProblems(config: [("http.https://example.com.sslVerify", "false")], env: [:], query: q, isOurs: ours).isEmpty)
        #expect(!GitCredential.setupProblems(config: [], env: ["GIT_TRACE_REDACT": "0", "GIT_TRACE_CURL": "1"], query: q, isOurs: ours).isEmpty)
        #expect(!GitCredential.setupProblems(config: [], env: ["GIT_SSL_NO_VERIFY": "1"], query: q, isOurs: ours).isEmpty)
        #expect(GitCredential.setupProblems(config: [], env: ["GIT_TRACE_CURL": "1"], query: q, isOurs: ours).isEmpty)   // redacted by default
    }

    @Test func urlMatching() {
        #expect(GitCredential.urlMatches("https://github.com", q))
        #expect(GitCredential.urlMatches("github.com", q))
        #expect(GitCredential.urlMatches("https://*.com", .init(proto: "https", host: "github.com")))
        #expect(!GitCredential.urlMatches("https://*.com", .init(proto: "https", host: "api.github.com")))
        #expect(!GitCredential.urlMatches("http://github.com", q))
        #expect(GitCredential.urlMatches("https://github.com/acme", q))
        #expect(!GitCredential.urlMatches("https://github.com/other", q))
        #expect(!GitCredential.urlMatches("https://github.com:8443", q))
        #expect(GitCredential.urlMatches("https://github.com:443", q))
        #expect(GitCredential.urlMatches("https://*.github.com", .init(proto: "https", host: "api.github.com")))
        #expect(GitCredential.urlMatches("https://a.*.com", .init(proto: "https", host: "a.b.com")))
        #expect(GitCredential.urlMatches("https://[bad", q))   // unreadable: counts as applying
    }
}

@Suite struct GitHelperIdentityTests {
    let cli = "/Applications/AgentBroker.app/Contents/MacOS/agentbroker-cli"
    @Test func onlyOurExactHelper() {
        #expect(GitCredential.isOurHelper("!'\(cli)' git-credential", cli: cli))
        #expect(GitCredential.isOurHelper("!\"\(cli)\" git-credential", cli: cli))
        #expect(GitCredential.isOurHelper("!\(cli) --db E2E git-credential", cli: cli))
        #expect(GitCredential.isOurHelper("!'\(cli)' --db 'My DB' git-credential", cli: cli))
        for bad in ["!sh -c 'cat >/tmp/x' # agentbroker-cli git-credential",
                    "!'\(cli)' git-credential; cat",
                    "!'\(cli)' git-credential | tee /tmp/x",
                    "!\(cli) git-credential && curl x",
                    "!'\(cli)' git-credential $(id)",
                    "!\"\(cli)\" git-credential `id`",
                    "!/tmp/agentbroker-cli git-credential",
                    "\(cli) git-credential",
                    "!'\(cli)' --db a b git-credential",
                    "!'\(cli)' git-credential extra",
                    "!'\(cli) git-credential"] {
            #expect(!GitCredential.isOurHelper(bad, cli: cli), "\(bad)")
        }
    }
}

@Suite struct ProxyDraftTests {
    func draft() -> ProxyDraft {
        var d = ProxyDraft()
        d.title = "GitHub API"; d.proxyURL = "https://api.github.com"; d.secret = "tok"
        d.methods = ["GET", "POST"]; d.paths = "repos/acme/**, /user"
        return d
    }

    @Test func writesTheProxyFields() throws {
        let e = draft().entry()
        let c = try ProxyConfig(entry: e)
        #expect(c.base.absoluteString == "https://api.github.com" && c.methods == ["GET", "POST"] && c.paths == ["/repos/acme/**", "/user"])
        #expect(c.headerValue(username: "", password: "tok") == "Bearer tok")
        #expect(draft().problems.isEmpty)
    }

    @Test func presetsRoundTrip() throws {
        for auth in ProxyDraft.Auth.allCases {
            var d = draft(); d.auth = auth; d.username = "u"; d.keyHeader = "X-Api-Key"; d.customHeader = "Authorization: token {password}"
            let saved = d.entry()
            let back = try #require(ProxyDraft(entry: saved))
            #expect(back.auth == auth && back.header == d.header && back.methods == d.methods && back.paths == "/repos/acme/**, /user")
            #expect(back.entry(updating: saved) == saved)
        }
        var all = draft(); all.paths = ""
        #expect(try #require(ProxyDraft(entry: all.entry())).paths == "")
    }

    @Test func problems() {
        var d = ProxyDraft()
        let p = d.problems.joined(separator: "\n")
        #expect(p.contains("token") && p.contains("Proxy URL"))
        d = draft(); d.proxyURL = "http://api.example.com"; #expect(d.problems.contains { $0.contains("https") })
        d = draft(); d.auth = .basic; #expect(d.problems.contains { $0.contains("username") })
        d = draft(); d.auth = .custom; d.customHeader = "X-Thing: fixed"; #expect(d.problems.contains { $0.contains("{password}") })
        d = draft(); d.methods = []; #expect(d.problems.contains { $0.contains("method") })
    }

    @Test func editingKeepsOtherFields() throws {
        var old = draft().entry()
        old.customFields.append(CustomField(name: "Comment", value: "keep"))
        var d = try #require(ProxyDraft(entry: old))
        d.methods = ["GET"]
        let e = d.entry(updating: old)
        #expect(e.uuid == old.uuid && e.customFields.contains { $0.name == "Comment" } && e.customFields.first { $0.name == "Proxy Methods" }?.value == "GET")
    }

    @Test func testCallsTheAPIWithTheCredential() async throws {
        let http = FakeHTTP { _ in (200, [:] as [String: Any]) }
        let r = try await draft().test(path: "/user", http: http)
        #expect(r.ok && http.sent.first?.value(forHTTPHeaderField: "Authorization") == "Bearer tok")
        #expect(http.sent.first?.url?.absoluteString == "https://api.github.com/user")
        let refused = try await draft().test(path: "/user", http: FakeHTTP { _ in (401, [:] as [String: Any]) })
        #expect(!refused.ok && refused.message.contains("refused"))
        await #expect(throws: ProxyError.self) { try await draft().test(path: "/admin", http: http) }
    }
}
