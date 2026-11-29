// Ported from upstream src/test/SHA256Test.cpp.
//
// Upstream tests its own SHA256 class; the Swift core uses CryptoKit, exposed
// through KeyStretch.sha256, and builds the V3 key stretch on it.
import CryptoKit
import Testing
@testable import PasswordSafeCore

private func hexBytes(_ s: String) -> [UInt8] {
    var out = [UInt8](); var it = s.filter { !$0.isWhitespace }.makeIterator()
    while let a = it.next(), let b = it.next() { out.append(UInt8(String([a, b]), radix: 16)!) }
    return out
}

private let sha256Vectors: [(msg: String, hash: String)] = [
    ("abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    ("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
     "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
]

@Suite struct SHA256Tests {
    @Test func sha256_test() {
        for (i, t) in sha256Vectors.enumerated() {
            #expect(Array(SHA256.hash(data: Array(t.msg.utf8))) == hexBytes(t.hash), "CryptoKit, test vector \(i)")
            #expect(KeyStretch.sha256(Array(t.msg.utf8)) == hexBytes(t.hash), "KeyStretch.sha256, test vector \(i)")
        }
    }

    // Not upstream: the V3 key stretch, P' = SHA256^N(SHA256(passphrase || salt))
    // (formatV3.txt section 2.3), checked against a direct computation.
    @Test func keyStretchMatchesSpec() {
        let pass = Array("enchilada-sonol".utf8)
        let salt = (0..<32).map { UInt8($0) }
        var expected = KeyStretch.sha256(pass + salt)
        #expect(KeyStretch.stretch(passphrase: pass, salt: salt, iterations: 0) == expected)
        for n in 1...2048 {
            expected = KeyStretch.sha256(expected)
            if [1, 2, 3, 100, 2048].contains(n) {
                #expect(KeyStretch.stretch(passphrase: pass, salt: salt, iterations: UInt32(n)) == expected, "N=\(n)")
            }
        }
    }

    @Test func keyStretchDependsOnEveryInput() {
        let pass = Array("pass".utf8), salt = [UInt8](repeating: 7, count: 32)
        let base = KeyStretch.stretch(passphrase: pass, salt: salt, iterations: 10)
        #expect(base.count == 32)
        #expect(KeyStretch.stretch(passphrase: Array("pasS".utf8), salt: salt, iterations: 10) != base)
        #expect(KeyStretch.stretch(passphrase: pass, salt: [UInt8](repeating: 8, count: 32), iterations: 10) != base)
        #expect(KeyStretch.stretch(passphrase: pass, salt: salt, iterations: 11) != base)
        // Empty passphrase is allowed and well defined.
        #expect(KeyStretch.stretch(passphrase: [], salt: salt, iterations: 0) == KeyStretch.sha256(salt))
    }
}
