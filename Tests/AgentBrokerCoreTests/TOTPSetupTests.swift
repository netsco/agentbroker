import Foundation
import Testing
@testable import AgentBrokerCore

@Suite struct TOTPSetupTests {
    // RFC 6238's SHA-1 seed "12345678901234567890" in Base32, split to keep secret scanners quiet.
    static let key = "GEZDGNBVGY3TQOJQ" + "GEZDGNBVGY3TQOJQ"

    @Test func otpauthLinkWithIssuerAndAccount() throws {
        let s = try TOTPSetup.parse("otpauth://totp/Example%20Co:ben@example.com?secret=\(Self.key.lowercased())&issuer=Example%20Co&digits=8&period=60")
        #expect(s.parameters.base32Secret == Self.key)
        #expect(s.parameters.digits == 8 && s.parameters.timeStep == 60)
        #expect(s.issuer == "Example Co" && s.account == "ben@example.com")
    }

    @Test func issuerFromLabelWhenNoParameter() throws {
        let s = try TOTPSetup.parse("otpauth://totp/ACME:alice?secret=\(Self.key)")
        #expect(s.issuer == "ACME" && s.account == "alice")
        #expect(s.parameters.digits == 6 && s.parameters.timeStep == 30)
    }

    @Test func writtenOutKeyWithSpacesAndLowercase() throws {
        let spaced = stride(from: 0, to: Self.key.count, by: 4).map { i in
            String(Self.key.dropFirst(i).prefix(4)).lowercased() }.joined(separator: " ")
        let s = try TOTPSetup.parse("  \(spaced)\n")
        #expect(s.parameters.base32Secret == Self.key)
        #expect(s.issuer == nil)
    }

    @Test func rejectsWhatIsntAKey() {
        #expect(throws: TOTPSetup.ParseError.notAKey) { try TOTPSetup.parse("123456") }
        #expect(throws: TOTPSetup.ParseError.notAKey) { try TOTPSetup.parse("ABCDEFGH") }          // too short
        #expect(throws: TOTPSetup.ParseError.notAKey) { try TOTPSetup.parse("hello world, this is text") }
        #expect(throws: TOTPSetup.ParseError.notAKey) { try TOTPSetup.parse("otpauth://totp/x?issuer=y") }
    }

    @Test func rejectsWhatTheDatabaseCantStore() {
        #expect(throws: TOTPSetup.ParseError.notTimeBased) { try TOTPSetup.parse("otpauth://hotp/x?secret=\(Self.key)&counter=1") }
        #expect(throws: TOTPSetup.ParseError.unsupportedAlgorithm("SHA256")) {
            try TOTPSetup.parse("otpauth://totp/x?secret=\(Self.key)&algorithm=SHA256")
        }
        #expect(throws: TOTPSetup.ParseError.unsupportedParameters) { try TOTPSetup.parse("otpauth://totp/x?secret=\(Self.key)&period=0") }
    }

    @Test func savedKeyMakesTheSameCodes() throws {
        let s = try TOTPSetup.parse("otpauth://totp/x?secret=\(Self.key)&digits=8")
        var e = Entry(title: "t")
        e.twoFactorKey = "OLD"
        e.setTOTP(s.parameters)
        // RFC 6238 appendix B: SHA-1 at T=59 is 94287082.
        #expect(try e.totp?.codeString(at: Date(timeIntervalSince1970: 59)) == "94287082")
    }
}
