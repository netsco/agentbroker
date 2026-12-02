import Foundation
import Testing
@testable import AgentBrokerCore

@Suite struct TokenSourceDraftTests {
    let zoneID = "0123456789abcdef0123456789abcdef"

    func field(_ e: Entry, _ n: String) -> String? { e.customFields.first { $0.name == n }?.value }

    @Test func cloudflareUserTokenWritesNoAccountID() throws {
        var d = TokenSourceDraft(provider: .cloudflare)
        d.secret = "  cf-token-value\n"
        d.accountID = "ffffffffffffffffffffffffffffffff"   // typed, then switched back to a user token
        d.zones = [.init(name: "Example.com", zoneID: zoneID.uppercased()), .init()]
        #expect(d.problems.isEmpty)
        let e = d.entry()
        #expect(e.password == "cf-token-value" && e.group == "Token Sources")
        #expect(field(e, "Account ID") == nil)
        #expect(field(e, "Allowed Resources") == "example.com=\(zoneID)")
        #expect(field(e, "Allowed Permissions") == "DNS Write, Zone Read")
        let s = try TokenSource(entry: e, password: e.password)
        #expect(s.provider == .cloudflare && s.knownID(for: "example.com") == zoneID)
    }

    @Test func cloudflareProblems() {
        var d = TokenSourceDraft(provider: .cloudflare)
        d.secret = zoneID   // an ID pasted as the token
        d.accountOwned = true
        d.accountID = "nope"
        d.zones = [.init(name: "example.com", zoneID: "")]
        d.permissions = "DNS Write, API Tokens Write"
        let p = d.problems.joined(separator: "\n")
        #expect(p.contains("not an API token") && p.contains("Account ID") && p.contains("Zone ID") && p.contains("API Tokens Write"))
        d.accountID = "ffffffffffffffffffffffffffffffff"
        d.secret = "tok"; d.zones = []; d.permissions = "DNS Write"
        #expect(d.problems.isEmpty)
        #expect(field(d.entry(), "Account ID") == "ffffffffffffffffffffffffffffffff")
    }

    @Test func githubAndOAuth() throws {
        var g = TokenSourceDraft(provider: .githubApp)
        g.secret = "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----"
        g.appID = "123"; g.owner = "acme"; g.repositories = "acme/a, other/b"
        #expect(g.problems.contains { $0.contains("one owner") })
        g.repositories = "acme/a"
        #expect(g.problems.isEmpty)
        let e = g.entry()
        #expect(e.password.isEmpty && field(e, "Installation ID") == nil && field(e, "Owner") == "acme")
        #expect(e.customFields.first { $0.name == "Private Key" }?.sensitive == true)
        #expect(try TokenSource(entry: e, password: e.password).provider == .githubApp)

        var o = TokenSourceDraft(provider: .oauth2)
        #expect(o.problems.contains { $0.contains("Token URL") })
        o.secret = "s"; o.tokenURL = "https://auth.example/token"; o.clientID = "c"
        #expect(o.problems.contains { $0.contains("scopes") })
        o.permissions = "read write"
        #expect(o.problems.isEmpty)
        #expect(field(o.entry(), "Revoke URL") == nil && field(o.entry(), "Allowed Permissions") == "read write")
    }

    @Test func editingRoundTripsAndKeepsOtherFields() throws {
        var d = TokenSourceDraft(provider: .cloudflare)
        d.secret = "tok"; d.title = "Cloudflare (Netsco)"
        d.zones = [.init(name: "example.com", zoneID: zoneID)]
        var old = d.entry()
        old.username = "me"; old.notes = "mine"
        old.customFields.append(CustomField(name: "Default Permissions", value: "DNS Write"))
        old.customFields.append(CustomField(name: "Comment", value: "keep"))
        // Opening and saving without changes leaves the entry as it was.
        let loaded = try #require(TokenSourceDraft(entry: old))
        #expect(loaded.title == "Cloudflare (Netsco)" && loaded.secret == "tok" && !loaded.accountOwned)
        #expect(loaded.zones.map(\.name) == ["example.com"] && loaded.zones.map(\.zoneID) == [zoneID])
        #expect(loaded.permissions == "DNS Write, Zone Read" && loaded.problems.isEmpty)
        #expect(loaded.entry(updating: old) == old)

        // Changes replace the token-source fields only.
        var edited = loaded
        edited.zones = []; edited.permissions = "DNS Read"; edited.secret = "tok2"
        let e = edited.entry(updating: old)
        #expect(e.uuid == old.uuid && e.username == "me" && e.notes == "mine" && e.password == "tok2")
        #expect(field(e, "Allowed Resources") == nil && field(e, "Allowed Permissions") == "DNS Read")
        #expect(field(e, "Default Permissions") == "DNS Write" && field(e, "Comment") == "keep")
    }

    @Test func editingDropsAnAccountIDFromAUserToken() throws {
        var old = Entry(title: "Cloudflare")
        old.password = "tok"
        old.customFields = [CustomField(name: "Token Source", value: "cloudflare"),
                            CustomField(name: "Account ID", value: "ffffffffffffffffffffffffffffffff"),
                            CustomField(name: "Allowed Permissions", value: "DNS Write")]
        var d = try #require(TokenSourceDraft(entry: old))
        #expect(d.accountOwned)
        d.accountOwned = false
        #expect(field(d.entry(updating: old), "Account ID") == nil)
        var alias = old; alias.password = "[[" + String(repeating: "a", count: 32) + "]]"
        #expect(TokenSourceDraft(entry: alias) == nil)
        #expect(TokenSourceDraft(entry: Entry(title: "plain")) == nil)
    }

    @Test func githubKeyLoadsFromPrivateKeyField() throws {
        var g = TokenSourceDraft(provider: .githubApp)
        g.secret = "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----"
        g.appID = "123"; g.installationID = "9"; g.repositories = "acme/a"
        let old = g.entry()
        let d = try #require(TokenSourceDraft(entry: old))
        #expect(d.secret == g.secret && d.appID == "123" && d.installationID == "9" && d.repositories == "acme/a")
        #expect(d.entry(updating: old) == old)
    }

    @Test func testMintsAndRevokes() async throws {
        var d = TokenSourceDraft(provider: .cloudflare)
        d.secret = "tok"; d.permissions = "DNS Write"
        d.zones = [.init(name: "example.com", zoneID: zoneID)]
        let http = FakeHTTP { req in
            let u = req.url!.absoluteString
            if u.contains("permission_groups") { return (200, ["result": [["id": "dnsw", "name": "DNS Write", "scopes": ["com.cloudflare.api.account.zone"]]]]) }
            if req.httpMethod == "POST" { return (200, ["result": ["id": "t1", "value": "v"]]) }
            return (200, ["success": true])
        }
        let res = try await d.test(http: http)
        #expect(res.ok && res.message.contains("revoked it"))
        #expect(http.sent.map(\.httpMethod) == ["GET", "POST", "DELETE"])
        #expect(http.sent[0].url!.absoluteString.contains("/user/tokens/"))
        #expect(!http.sent.contains { $0.url!.absoluteString.contains("/zones") })
    }

    @Test func failedRevokeIsNotOK() async throws {
        var d = TokenSourceDraft(provider: .cloudflare)
        d.secret = "tok"; d.permissions = "DNS Write"
        let http = FakeHTTP { req in
            if req.url!.absoluteString.contains("permission_groups") { return (200, ["result": [["id": "dnsw", "name": "DNS Write", "scopes": ["com.cloudflare.api.account.zone"]]]]) }
            if req.httpMethod == "POST" { return (200, ["result": ["id": "t1", "value": "v"]]) }
            return (500, [:])
        }
        let res = try await d.test(http: http)
        #expect(!res.ok && res.message.contains("t1") && res.leftover?.id == "t1")
        #expect(http.sent.filter { $0.httpMethod == "DELETE" }.count == 3)
    }

    @Test func forbiddenLookupNamesTheAccountID() async throws {
        var d = TokenSourceDraft(provider: .cloudflare)
        d.secret = "tok"; d.permissions = "Zone Read"
        d.accountOwned = true; d.accountID = "ffffffffffffffffffffffffffffffff"
        let http = FakeHTTP { _ in (403, ["errors": [["message": "Unauthorized to access requested resource"]]]) }
        await #expect { try await d.test(http: http) } throws: { e in
            (e as? TokenSourceError)?.message.contains("remove the Account ID field") == true
        }
    }

    @Test func cloudflarePermissionList() async throws {
        var d = TokenSourceDraft(provider: .cloudflare)
        d.secret = "tok"
        let http = FakeHTTP { _ in (200, ["result": [
            ["id": "1", "name": "DNS Write", "scopes": ["com.cloudflare.api.account.zone"]],
            ["id": "2", "name": "Workers Scripts Write", "scopes": ["com.cloudflare.api.account"]],
            ["id": "3", "name": "API Tokens Write", "scopes": ["com.cloudflare.api.user"]],
            ["id": "4", "name": "Account API Tokens Write", "scopes": ["com.cloudflare.api.account"]],
            ["id": "5", "name": "Workers R2 Storage Bucket Item Write", "scopes": ["com.cloudflare.edge.r2.bucket"]]]]) }
        let o = try await TokenPermissionCatalog.options(for: d, http: http)
        #expect(o.map(\.name) == ["DNS Write", "Workers Scripts Write"])
        #expect(http.sent[0].url!.absoluteString.hasSuffix("/user/tokens/permission_groups"))
        // A user token can't use account permissions.
        #expect(o.first { $0.name == "Workers Scripts Write" }?.unavailable != nil)
        #expect(o.first { $0.name == "DNS Write" }?.unavailable == nil)
        d.secret = ""
        await #expect(throws: TokenSourceError.self) { try await TokenPermissionCatalog.options(for: d, http: http) }
    }

    @Test func fixedPermissionListsLeaveOutDangerousOnes() async throws {
        let l = try await TokenPermissionCatalog.options(for: TokenSourceDraft(provider: .linode)).map(\.name)
        #expect(l.contains("domains:read_write") && !l.contains { $0.hasPrefix("account") })
        let g = try await TokenPermissionCatalog.options(for: TokenSourceDraft(provider: .githubApp)).map(\.name)
        #expect(g.contains("contents:write") && g.contains("metadata:read") && !g.contains("metadata:write"))
        #expect(!g.contains { $0.hasPrefix("administration") || $0.hasPrefix("members") })
    }

    @Test func zoneLookup() async throws {
        var d = TokenSourceDraft(provider: .cloudflare)
        d.secret = "tok"
        let http = FakeHTTP { req in
            let page = req.url!.absoluteString.contains("page=2") ? 2 : 1
            return (200, ["result": [["id": page == 1 ? "id-b" : "id-a", "name": page == 1 ? "b.com" : "a.com"]],
                          "result_info": ["total_pages": 2]])
        }
        let z = try await TokenPermissionCatalog.zones(for: d, http: http)
        #expect(z.map(\.name) == ["a.com", "b.com"] && z.map(\.zoneID) == ["id-a", "id-b"])
        let denied = FakeHTTP { _ in (403, ["errors": [["message": "Unauthorized"]]]) }
        await #expect { try await TokenPermissionCatalog.zones(for: d, http: denied) } throws: { e in
            (e as? TokenSourceError)?.message.contains("Zone › Zone › Read") == true
        }
    }

    @Test func cloudflareLastingCredentialsBlocked() async throws {
        var d = TokenSourceDraft(provider: .cloudflare)
        d.secret = "tok"
        d.permissions = "Access: Service Tokens Write"
        #expect(d.problems.contains { $0.contains("Service Tokens Write") })
        d.permissions = "Zero Trust Write"
        #expect(d.problems.contains { $0.contains("Zero Trust Write") })
        d.permissions = "Zero Trust Read, Access: Service Tokens Read"
        #expect(d.problems.isEmpty)
        let http = FakeHTTP { _ in (200, ["result": [
            ["id": "1", "name": "Access: Service Tokens Write", "scopes": ["com.cloudflare.api.account"]],
            ["id": "2", "name": "DNS Write", "scopes": ["com.cloudflare.api.account.zone"], "is_selectable": false],
            ["id": "3", "name": "Zone Read", "scopes": ["com.cloudflare.api.account.zone"], "is_selectable": true]]]) }
        let o = try await TokenPermissionCatalog.options(for: d, http: http)
        #expect(o.map(\.name) == ["DNS Write", "Zone Read"])
        #expect(o[0].unavailable != nil && o[1].unavailable == nil)
    }

    @Test func refusedOAuthTokenRevokeIsRetried() async throws {
        var d = TokenSourceDraft(provider: .oauth2)
        d.secret = "s"; d.tokenURL = "https://auth.example/token"; d.clientID = "c"; d.permissions = "read"
        d.revokeURL = "https://auth.example/revoke"
        let http = FakeHTTP { req in
            if req.url!.absoluteString.hasSuffix("/token") { return (200, ["access_token": "v", "expires_in": 99999]) }
            return (500, [:])
        }
        await #expect { try await d.test(http: http) } throws: { e in
            (e as? TokenSourceError)?.message.contains("Revoking it failed") == true
        }
        #expect(http.sent.filter { $0.url!.absoluteString.hasSuffix("/revoke") }.count == 3)
    }
}
