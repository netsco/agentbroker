import Foundation
import Testing
@testable import PasswordSafeCore

@Suite struct AgentProtocolTests {
    @Test func secretRefParsing() {
        #expect(AgentProtocol.SecretRef(parsing: "github.com") == .init(service: "github.com", field: "password"))
        #expect(AgentProtocol.SecretRef(parsing: "github.com:username") == .init(service: "github.com", field: "username"))
        #expect(AgentProtocol.SecretRef(parsing: "Work.API:totp") == .init(service: "Work.API", field: "totp"))
        #expect(AgentProtocol.SecretRef(parsing: "AWS:field=Access Key") == .init(service: "AWS", field: "Access Key"))
        // A port isn't a field name
        #expect(AgentProtocol.SecretRef(parsing: "https://host:8443") == .init(service: "https://host:8443", field: "password"))
    }

    @Test func redaction() {
        let out = AgentProtocol.redact("token=abcd1234 and abcd1234 again; short=ab", secrets: ["T": "abcd1234", "S": "ab"])
        #expect(out == "token=[REDACTED:T] and [REDACTED:T] again; short=[REDACTED:S]") // short secrets too
    }

    @Test func matching() {
        var a = Entry(title: "GitHub"); a.group = "Dev"; a.url = "https://github.com/login"; a.password = "p1"
        var b = Entry(title: "Gist"); b.url = "gist.github.com"; b.password = "p2"
        var c = Entry(title: "Mail"); c.group = "Personal"; c.url = "mail.example.com"
        let all = [a, b, c]
        #expect(AgentMatcher.candidates("Dev.GitHub", in: all).map(\.title) == ["GitHub"])
        #expect(AgentMatcher.candidates("github", in: all).map(\.title) == ["GitHub"])              // title, case-insensitive
        #expect(AgentMatcher.candidates("github.com", in: all).map(\.title).sorted() == ["Gist", "GitHub"]) // host + subdomain: ambiguous
        #expect(AgentMatcher.candidates("https://mail.example.com/x", in: all).map(\.title) == ["Mail"])
        #expect(AgentMatcher.candidates("nothing.example", in: all).isEmpty)
    }

    @Test func fieldValues() {
        var e = Entry(title: "T"); e.username = "u"; e.twoFactorKey = "JBSWY3DPEHPK3PXP"
        e.customFields = [CustomField(name: "API Key", value: "k123", sensitive: true)]
        #expect(AgentMatcher.value("password", of: e, password: "pw") == "pw")
        #expect(AgentMatcher.value("user", of: e, password: "pw") == "u")
        #expect(AgentMatcher.value("api key", of: e, password: "pw") == "k123")
        #expect(AgentMatcher.value("totp", of: e, password: "pw")?.count == 6)
        #expect(AgentMatcher.value("email", of: e, password: "pw") == nil)
    }
}

@Suite struct PolicyEncodingOrderTests {
    /// Upstream PWPolicy.cpp writes length, digits, lowercase, symbols, uppercase.
    @Test func upstreamFieldOrder() throws {
        let p = try #require(PasswordPolicy(encoded: "f000" + "010" + "002" + "003" + "004" + "005"))
        #expect(p.length == 16)
        #expect(p.minDigits == 2 && p.minLowercase == 3 && p.minSymbols == 4 && p.minUppercase == 5)
        #expect(p.encoded == "f000010002003004005")
    }
}


@Suite struct StreamingRedactionTests {
    @Test func secretSplitAcrossChunksIsRedacted() {
        var r = StreamingRedactor(secrets: ["T": "s3cr3tvalue"])
        var out = r.feed("prefix s3cr")
        out += r.feed("3tval")
        out += r.feed("ue suffix")
        out += r.finish()
        #expect(out == "prefix [REDACTED:T] suffix")
        #expect(!out.contains("s3cr"))
    }
}
