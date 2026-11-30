// Ported from upstream src/test/SHA1Test.cpp.
//
// The Swift core has no SHA-1 of its own; it uses CryptoKit's Insecure.SHA1
// (via HMAC) for TOTP, so the vectors are checked against that.
import CryptoKit
import Testing

private func hexBytes(_ s: String) -> [UInt8] {
    var out = [UInt8](); var it = s.filter { !$0.isWhitespace }.makeIterator()
    while let a = it.next(), let b = it.next() { out.append(UInt8(String([a, b]), radix: 16)!) }
    return out
}

@Suite struct SHA1Tests {
    @Test func sha1_test() {
        let tests: [(String, String)] = [
            ("abc", "a9993e364706816aba3e25717850c26c9cd0d89d"),
            ("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "84983e441c3bd26ebaae4aa1f95129e5e54670f1"),
        ]
        for (i, t) in tests.enumerated() {
            #expect(Array(Insecure.SHA1.hash(data: Array(t.0.utf8))) == hexBytes(t.1), "test vector \(i)")
        }
    }
}
