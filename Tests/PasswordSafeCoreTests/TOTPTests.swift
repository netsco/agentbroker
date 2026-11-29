// Ported from upstream src/test/TOTPTest.cpp.
//
// Not ported: key_decoder_copy_move_cleanup, which tests C++ copy/move
// semantics of RFC4648_Base32Decoder; Base32.decode returns a value array,
// so there's nothing equivalent to test.
import Foundation
import Testing
@testable import PasswordSafeCore

@Suite struct TOTPTests {
    // (verifier, base32 key, digits, interval, start time, now, expected code).
    // Strings split as upstream does, to keep secret scanners quiet.
    static let cases: [(String, String, Int, Int, Int64, TimeInterval, UInt32)] = [
        ("Goo" + "gle", "y7p2mq33tdqbddp3" + "3cbvgquclcihdq27", 6, 30, 0, 1696145833, 643493),
        ("Goo" + "gle", "y7p2mq33tdqbddp3" + "3cbvgquclcihdq27", 6, 30, 0, 1696145913, 802888),
        ("Twit" + "ter", "ODAVH3CH" + "B2ZBAVON", 6, 30, 0, 1696146173, 77912),
        ("Twit" + "ter", "ODAVH3CH" + "B2ZBAVON", 6, 30, 0, 1696146302, 988442),
        ("Face" + "book", "YRUTW6JLVKRXEC7Z" + "A7QMPXCGBSOO6HHT", 6, 30, 0, 1696145984, 174075),
        ("Face" + "book", "YRUTW6JLVKRXEC7Z" + "A7QMPXCGBSOO6HHT", 6, 30, 0, 1696146044, 597507),
    ]

    @Test func totp_basic_test() throws {
        for (i, c) in Self.cases.enumerated() {
            #expect(Base32.decode(c.1).map { !$0.isEmpty } == true, "Test vector \(i): the base32 key must be decoded")
            let p = TOTPParameters(base32Secret: c.1, digits: c.2, timeStep: c.3, startTime: c.4)
            #expect(try p.code(at: Date(timeIntervalSince1970: c.5)) == c.6, "Test vector \(i) (\(c.0))")
        }
    }

    @Test func codeStringIsZeroPadded() throws {
        // Twitter case 0 gives 77912, which displays as "077912".
        let c = Self.cases[2]
        let p = TOTPParameters(base32Secret: c.1, digits: c.2, timeStep: c.3, startTime: c.4)
        #expect(try p.codeString(at: Date(timeIntervalSince1970: c.5)) == "077912")
    }

    @Test func key_decoder_failure() {
        let invalid = "y7p2mq33tdqbddp$3cbvgquclcihdq27"
        #expect(Base32.decode(invalid) == nil, "An invalid base32 key should not decode")
        #expect(throws: TOTPParameters.TOTPError.invalidKey) {
            try TOTPParameters(base32Secret: invalid).code(at: Date(timeIntervalSince1970: 1696145833))
        }
        #expect(throws: TOTPParameters.TOTPError.invalidKey) {
            try TOTPParameters(base32Secret: "").code(at: Date())
        }
    }
}
