import Foundation
import Security
import Testing
@testable import PasswordSafeCore

/// Records requests and answers from a script, so providers are tested without the network.
final class FakeHTTP: TokenHTTP, @unchecked Sendable {
    var sent: [URLRequest] = []
    let answer: (URLRequest) -> (Int, Any)
    init(_ answer: @escaping (URLRequest) -> (Int, Any)) { self.answer = answer }
    func send(_ r: URLRequest) async throws -> (Data, Int) {
        sent.append(r)
        let (status, body) = answer(r)
        return (try JSONSerialization.data(withJSONObject: body), status)
    }
}

private func source(_ provider: String, password: String = "parent-secret", _ fields: [String: String]) throws -> TokenSource {
    var e = Entry(title: "Src"); e.password = password
    e.customFields = [CustomField(name: "Token Source", value: provider, sensitive: false)]
        + fields.sorted { $0.key < $1.key }.map { CustomField(name: $0.key, value: $0.value, sensitive: false) }
    return try TokenSource(entry: e, password: password)
}

private func body(_ r: URLRequest) -> [String: Any] {
    (try? JSONSerialization.jsonObject(with: r.httpBody ?? Data())) as? [String: Any] ?? [:]
}

@Suite struct TokenSourceTests {
    @Test func limitsOnlyNarrow() throws {
        let s = try source("cloudflare", ["Allowed Permissions": "DNS Write, Zone Read", "Max Lifetime": "30",
                                          "Allowed Resources": "example.com=0123456789abcdef0123456789abcdef"])
        let r = try s.resolve(TokenSpec(service: "x", permissions: ["dns write"], ttlMinutes: 10))
        #expect(r.permissions == ["dns write"] && r.ttlMinutes == 10 && r.resources == ["example.com"])
        #expect(throws: TokenSourceError.self) { try s.resolve(TokenSpec(service: "x", permissions: ["Workers Scripts Write"])) }
        #expect(throws: TokenSourceError.self) { try s.resolve(TokenSpec(service: "x", ttlMinutes: 31)) }
        #expect(throws: TokenSourceError.self) { try s.resolve(TokenSpec(service: "x", resources: ["other.com"])) }
        #expect(throws: TokenSourceError.self) { try s.resolve(TokenSpec(service: "x", resources: ["example.com=ffffffffffffffffffffffffffffffff"])) }
        #expect(throws: TokenSourceError.self) { try s.resolve(TokenSpec(service: "x", resources: ["example.com&account.id=x"])) }
        #expect(try s.resolve(TokenSpec(service: "x", resources: ["EXAMPLE.com"])).resources == ["example.com"])
        // Nothing named: the allowed permissions, 15 minutes.
        let d = try s.resolve(TokenSpec(service: "x"))
        #expect(d.permissions == ["DNS Write", "Zone Read"] && d.ttlMinutes == 15)
    }

    @Test func recognisesTokenSources() {
        var e = Entry(title: "CF"); e.customFields = [CustomField(name: "token source", value: "Cloudflare", sensitive: false)]
        #expect(TokenSource.isTokenSource(e) && TokenSource.provider(of: e) == .cloudflare)
        e.customFields = [CustomField(name: "Token Source", value: "bogus", sensitive: false)]
        #expect(TokenSource.isTokenSource(e))   // still refused as a plain secret
        #expect(throws: TokenSourceError.self) { try TokenSource(entry: e, password: "p") }
    }

    @Test func cloudflareMintAndRevoke() async throws {
        let s = try source("cloudflare", ["Account ID": "acct1", "Allowed Permissions": "DNS Write, Workers Scripts Write"])
        let r = try s.resolve(TokenSpec(service: "x", ttlMinutes: 15))
        let http = FakeHTTP { req in
            let u = req.url!.absoluteString
            if u.contains("permission_groups?name=DNS%20Write") {
                return (200, ["result": [["id": "dnsw", "name": "DNS Write", "scopes": ["com.cloudflare.api.account.zone"]]]])
            }
            if u.contains("permission_groups") {
                return (200, ["result": [["id": "wsw", "name": "Workers Scripts Write", "scopes": ["com.cloudflare.api.account"]]]])
            }
            if req.httpMethod == "POST" { return (200, ["success": true, "result": ["id": "tok1", "value": "minted-value"]]) }
            return (200, ["success": true])
        }
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let t = try await TokenMinter.mint(s, r, label: "test", now: now, http: http)
        #expect(t.value == "minted-value" && t.id == "tok1")
        let post = http.sent.first { $0.httpMethod == "POST" }!
        #expect(post.url!.absoluteString == "https://api.cloudflare.com/client/v4/accounts/acct1/tokens")
        #expect(post.value(forHTTPHeaderField: "Authorization") == "Bearer parent-secret")
        let b = body(post)
        #expect(b["expires_on"] as? String == "2027-01-15T08:15:00Z")
        let policies = b["policies"] as! [[String: Any]]
        #expect(policies.count == 2)
        let zone = policies.first { (($0["permission_groups"] as? [[String: String]])?.first?["id"]) == "dnsw" }!
        #expect((zone["resources"] as? [String: [String: String]]) == ["com.cloudflare.api.account.acct1": ["com.cloudflare.api.account.zone.*": "*"]])
        let acct = policies.first { (($0["permission_groups"] as? [[String: String]])?.first?["id"]) == "wsw" }!
        #expect((acct["resources"] as? [String: String]) == ["com.cloudflare.api.account.acct1": "*"])
        #expect(t.revoke?.httpMethod == "DELETE" && t.revoke?.url?.absoluteString == "https://api.cloudflare.com/client/v4/accounts/acct1/tokens/tok1")
        #expect(await TokenMinter.revoke(t, http: http))
    }

    @Test func cloudflareZonesAndAccountScope() async throws {
        let http = FakeHTTP { req in
            let u = req.url!.absoluteString
            if u.contains("Workers") { return (200, ["result": [["id": "wsw", "name": "Workers Scripts Write", "scopes": ["com.cloudflare.api.account"]]]]) }
            if u.contains("permission_groups") { return (200, ["result": [["id": "dnsw", "name": "DNS Write", "scopes": ["com.cloudflare.api.account.zone"]]]]) }
            return (200, ["result": ["id": "t", "value": "v"]])
        }
        // A zone-limited token: only that zone.
        let z = try source("cloudflare", ["Allowed Permissions": "DNS Write", "Allowed Resources": "example.com=0123456789abcdef0123456789abcdef"])
        _ = try await TokenMinter.mint(z, try z.resolve(TokenSpec(service: "x")), label: "t", http: http)
        let policy = (body(http.sent.last!)["policies"] as! [[String: Any]])[0]
        #expect((policy["resources"] as? [String: String]) == ["com.cloudflare.api.account.zone.0123456789abcdef0123456789abcdef": "*"])
        // Account permissions can't be zone-limited, and need an Account ID.
        let za = try source("cloudflare", ["Account ID": "a", "Allowed Permissions": "Workers Scripts Write", "Allowed Resources": "example.com=0123456789abcdef0123456789abcdef"])
        await #expect(throws: TokenSourceError.self) { try await TokenMinter.mint(za, try za.resolve(TokenSpec(service: "x")), label: "t", http: http) }
        let noAcct = try source("cloudflare", ["Allowed Permissions": "Workers Scripts Write"])
        await #expect(throws: TokenSourceError.self) { try await TokenMinter.mint(noAcct, try noAcct.resolve(TokenSpec(service: "x")), label: "t", http: http) }
    }

    @Test func errorsAreSanitised() async throws {
        let s = try source("linode", password: "SUPERSECRETPARENT", ["Allowed Permissions": "linodes:read_only"])
        let http = FakeHTTP { _ in (400, ["errors": [["reason": "bad token SUPERSECRETPARENT"]]]) }
        do { _ = try await TokenMinter.mint(s, try s.resolve(TokenSpec(service: "x")), label: "t", http: http); Issue.record("should fail") }
        catch { #expect(!error.localizedDescription.contains("SUPERSECRETPARENT") && error.localizedDescription.contains("[REDACTED]")) }
    }

    @Test func cloudflareErrorsDontEchoBodies() async throws {
        let s = try source("cloudflare", ["Allowed Permissions": "DNS Write"])
        let http = FakeHTTP { _ in (403, ["success": false, "errors": [["code": 9109, "message": "Unauthorized to access requested resource"]]]) }
        await #expect(throws: TokenSourceError.self) { try await TokenMinter.mint(s, try s.resolve(TokenSpec(service: "x")), label: "t", http: http) }
    }

    @Test func linodeMint() async throws {
        let s = try source("linode", ["Allowed Permissions": "linodes:read_only, domains:read_write"])
        let http = FakeHTTP { req in req.httpMethod == "POST" ? (200, ["id": 42, "token": "lin-value"]) : (200, [:]) }
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let t = try await TokenMinter.mint(s, try s.resolve(TokenSpec(service: "x", ttlMinutes: 5)), label: "t", now: now, http: http)
        let b = body(http.sent[0])
        #expect(b["scopes"] as? String == "linodes:read_only domains:read_write")
        #expect(b["expiry"] as? String == "2027-01-15T08:05:00")
        #expect(t.value == "lin-value" && t.id == "42")
        #expect(t.revoke?.url?.absoluteString == "https://api.linode.com/v4/profile/tokens/42")
    }

    @Test func githubAppMint() async throws {
        // A throwaway key, exported as PKCS#1 PEM (the format GitHub issues).
        let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits as String: 2048]
        let key = SecKeyCreateRandomKey(attrs as CFDictionary, nil)!
        let der = SecKeyCopyExternalRepresentation(key, nil)! as Data
        let pem = "-----BEGIN RSA PRIVATE KEY-----\n" + der.base64EncodedString(options: .lineLength64Characters) + "\n-----END RSA PRIVATE KEY-----\n"
        var e = Entry(title: "GH"); e.password = ""
        e.customFields = [CustomField(name: "Token Source", value: "github-app", sensitive: false),
                          CustomField(name: "App ID", value: "123", sensitive: false),
                          CustomField(name: "Installation ID", value: "999", sensitive: false),
                          CustomField(name: "Private Key", value: pem, sensitive: true),
                          CustomField(name: "Allowed Permissions", value: "contents:read, issues:write", sensitive: false)]
        let s = try TokenSource(entry: e, password: "")
        let http = FakeHTTP { req in
            req.httpMethod == "GET" ? (200, ["id": 999, "account": ["login": "me"]]) : (201, ["token": "ghs_x", "expires_at": "2027-01-15T09:00:00Z"])
        }
        let t = try await TokenMinter.mint(s, try s.resolve(TokenSpec(service: "GH", permissions: ["contents:read"], resources: ["me/repo"])), label: "t", http: http)
        #expect(t.value == "ghs_x")
        #expect(http.sent[0].url!.absoluteString == "https://api.github.com/app/installations/999")
        let post = http.sent[1]
        #expect(post.url!.absoluteString == "https://api.github.com/app/installations/999/access_tokens")
        #expect((body(post)["permissions"] as? [String: String]) == ["contents": "read"])
        #expect((body(post)["repositories"] as? [String]) == ["repo"])
        // The JWT verifies with the key's public half.
        let jwt = String(post.value(forHTTPHeaderField: "Authorization")!.dropFirst(7))
        let parts = jwt.split(separator: ".").map(String.init)
        func unb64(_ s: String) -> Data {
            var t = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
            while t.count % 4 != 0 { t += "=" }
            return Data(base64Encoded: t)!
        }
        #expect(SecKeyVerifySignature(SecKeyCopyPublicKey(key)!, .rsaSignatureMessagePKCS1v15SHA256,
                                      Data("\(parts[0]).\(parts[1])".utf8) as CFData, unb64(parts[2]) as CFData, nil))
        let claims = try JSONSerialization.jsonObject(with: unb64(parts[1])) as! [String: Any]
        #expect(claims["iss"] as? String == "123")
        #expect(t.revoke?.value(forHTTPHeaderField: "Authorization") == "Bearer ghs_x")
        // Another owner's repository is refused, even with the same name.
        await #expect(throws: TokenSourceError.self) {
            try await TokenMinter.mint(s, try s.resolve(TokenSpec(service: "GH", permissions: ["contents:read"], resources: ["other/repo"])), label: "t", http: http)
        }
        #expect(throws: TokenSourceError.self) { try s.resolve(TokenSpec(service: "GH", permissions: ["contents:read"], resources: ["repo"])) }
        #expect(throws: TokenSourceError.self) { try s.resolve(TokenSpec(service: "GH", permissions: ["administration:write"])) }
    }

    @Test func oauthClientCredentials() async throws {
        var e = Entry(title: "O"); e.password = "s3cret"; e.username = "client"
        e.customFields = [CustomField(name: "Token Source", value: "oauth2", sensitive: false),
                          CustomField(name: "Token URL", value: "https://auth.example.com/token", sensitive: false)]
        let s = try TokenSource(entry: e, password: "s3cret")
        let http = FakeHTTP { _ in (200, ["access_token": "at", "expires_in": 600]) }
        let t = try await TokenMinter.mint(s, try s.resolve(TokenSpec(service: "O", permissions: ["read write"])), label: "t", http: http)
        #expect(t.value == "at")
        let req = http.sent[0]
        #expect(req.value(forHTTPHeaderField: "Authorization") == "Basic " + Data("client:s3cret".utf8).base64EncodedString())
        #expect(String(data: req.httpBody!, encoding: .utf8) == "grant_type=client_credentials&scope=read%20write")
        // Longer than allowed, or extra scopes: revoked and refused.
        let long = FakeHTTP { _ in (200, ["access_token": "at", "expires_in": 7200]) }
        await #expect(throws: TokenSourceError.self) { try await TokenMinter.mint(s, try s.resolve(TokenSpec(service: "O", permissions: ["read"])), label: "t", http: long) }
        let extra = FakeHTTP { _ in (200, ["access_token": "at", "expires_in": 60, "scope": "read admin"]) }
        await #expect(throws: TokenSourceError.self) { try await TokenMinter.mint(s, try s.resolve(TokenSpec(service: "O", permissions: ["read"])), label: "t", http: extra) }
        let unknown = FakeHTTP { _ in (200, ["access_token": "at"]) }
        await #expect(throws: TokenSourceError.self) { try await TokenMinter.mint(s, try s.resolve(TokenSpec(service: "O", permissions: ["read"])), label: "t", http: unknown) }
        // http token endpoints are refused.
        e.customFields[1] = CustomField(name: "Token URL", value: "http://auth.example.com/token", sensitive: false)
        let insecure = try TokenSource(entry: e, password: "s3cret")
        await #expect(throws: TokenSourceError.self) { try await TokenMinter.mint(insecure, try insecure.resolve(TokenSpec(service: "O", permissions: ["a"])), label: "t", http: http) }
    }
}

@Suite struct TokenEscalationTests {
    @Test func tokensCantMakeTokens() throws {
        let cf = try source("cloudflare", [:])
        #expect(throws: TokenSourceError.self) { try cf.resolve(TokenSpec(service: "x")) }   // no permissions at all
        #expect(throws: TokenSourceError.self) { try cf.resolve(TokenSpec(service: "x", permissions: ["API Tokens Write"])) }
        #expect(throws: TokenSourceError.self) { try cf.resolve(TokenSpec(service: "x", permissions: ["Account API Tokens Write"])) }
        let lin = try source("linode", [:])
        #expect(throws: TokenSourceError.self) { try lin.resolve(TokenSpec(service: "x")) }
        #expect(throws: TokenSourceError.self) { try lin.resolve(TokenSpec(service: "x", permissions: ["*"])) }
        #expect(throws: TokenSourceError.self) { try lin.resolve(TokenSpec(service: "x", permissions: ["account:read_write"])) }
        #expect(throws: TokenSourceError.self) { try lin.resolve(TokenSpec(service: "x", permissions: ["linodes:read_only account:read_write"])) }
        #expect(throws: TokenSourceError.self) { try lin.resolve(TokenSpec(service: "x", permissions: ["*:read_write"])) }
        #expect(try lin.resolve(TokenSpec(service: "x", permissions: ["linodes:read_only"])).permissions == ["linodes:read_only"])
        // Even when the entry's allow list includes it.
        let loose = try source("cloudflare", ["Allowed Permissions": "API Tokens Write, DNS Write"])
        #expect(throws: TokenSourceError.self) { try loose.resolve(TokenSpec(service: "x")) }
    }

    @Test func summarySaysAllZones() throws {
        let cf = try source("cloudflare", ["Allowed Permissions": "DNS Write"])
        #expect(try cf.resolve(TokenSpec(service: "x")).summary.contains("all zones"))
    }
}

@Suite struct TokenLifetimeTests {
    @Test func githubRespectsMaxLifetime() throws {
        var e = Entry(title: "GH")
        e.customFields = [CustomField(name: "Token Source", value: "github-app", sensitive: false),
                          CustomField(name: "Private Key", value: "-----BEGIN RSA PRIVATE KEY-----\nx\n-----END RSA PRIVATE KEY-----", sensitive: true),
                          CustomField(name: "Max Lifetime", value: "10", sensitive: false)]
        let s = try TokenSource(entry: e, password: "")
        #expect(throws: TokenSourceError.self) { try s.resolve(TokenSpec(service: "GH", permissions: ["contents:read"], resources: ["me/r"])) }
    }

    @Test func oauthScopesAreCaseSensitive() throws {
        let s = try source("oauth2", ["Token URL": "https://a/t", "Allowed Permissions": "read"])
        #expect(throws: TokenSourceError.self) { try s.resolve(TokenSpec(service: "O", permissions: ["READ"])) }
        #expect(try s.resolve(TokenSpec(service: "O", permissions: ["read"])).permissions == ["read"])
    }
}
