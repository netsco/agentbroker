// Ported from upstream src/test/HMAC_SHA1Test.cpp (RFC 2202 vectors).
//
// The Swift core's TOTP uses CryptoKit's HMAC<Insecure.SHA1>, so the vectors
// are checked against that.
import CryptoKit
import Testing

private func hexBytes(_ s: String) -> [UInt8] {
    var out = [UInt8](); var it = s.filter { !$0.isWhitespace }.makeIterator()
    while let a = it.next(), let b = it.next() { out.append(UInt8(String([a, b]), radix: 16)!) }
    return out
}

@Suite struct HMAC_SHA1Tests {
    @Test func hmac_sha1_test() {
        let tests: [(num: Int, key: [UInt8], data: [UInt8], mac: String)] = [
            (1, [UInt8](repeating: 0x0b, count: 20), Array("Hi There".utf8), "b617318655057264e28bc0b6fb378c8ef146be00"),
            (2, Array("Jefe".utf8), Array("what do ya want for nothing?".utf8), "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"),
            (3, [UInt8](repeating: 0xaa, count: 20), [UInt8](repeating: 0xdd, count: 50), "125d7342b9ac11cd91a39af48aa17b4f63f175d3"),
            (4, (1...25).map { UInt8($0) }, [UInt8](repeating: 0xcd, count: 50), "4c9007f4026250c6bc8414f9bf50c86c2d7235da"),
            (6, [UInt8](repeating: 0xaa, count: 80), Array("Test Using Larger Than Block-Size Key - Hash Key First".utf8),
             "aa4ae5e15272d00e95705637ce8a3b55ed402112"),
            (7, [UInt8](repeating: 0xaa, count: 80),
             Array("Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data".utf8),
             "e8e99d0f45237d786d6bbaa7965c7808bbff1a91"),
        ]
        for t in tests {
            let mac = HMAC<Insecure.SHA1>.authenticationCode(for: t.data, using: SymmetricKey(data: t.key))
            #expect(Array(mac).count == 20)
            #expect(Array(mac) == hexBytes(t.mac), "RFC 2202 test case \(t.num)")
        }
    }
}
