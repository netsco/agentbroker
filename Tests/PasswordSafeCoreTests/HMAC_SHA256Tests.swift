// Ported from upstream src/test/HMAC_SHA256Test.cpp (RFC 4231 vectors).
//
// The Swift core uses CryptoKit's HMAC<SHA256> for the V3 file HMAC, so the
// vectors are checked against that.
import CryptoKit
import Testing

private func hexBytes(_ s: String) -> [UInt8] {
    var out = [UInt8](); var it = s.filter { !$0.isWhitespace }.makeIterator()
    while let a = it.next(), let b = it.next() { out.append(UInt8(String([a, b]), radix: 16)!) }
    return out
}

@Suite struct HMAC_SHA256Tests {
    @Test func hmac_sha256_test() {
        let tests: [(key: [UInt8], data: [UInt8], mac: String)] = [
            ([UInt8](repeating: 0x0b, count: 20), Array("Hi There".utf8),
             "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
            (Array("Jefe".utf8), Array("what do ya want for nothing?".utf8),
             "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
            ([UInt8](repeating: 0xaa, count: 20), [UInt8](repeating: 0xdd, count: 50),
             "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
            ((1...25).map { UInt8($0) }, [UInt8](repeating: 0xcd, count: 50),
             "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"),
            ([UInt8](repeating: 0xaa, count: 131), Array("Test Using Larger Than Block-Size Key - Hash Key First".utf8),
             "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
            ([UInt8](repeating: 0xaa, count: 131),
             Array("This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.".utf8),
             "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"),
        ]
        for (i, t) in tests.enumerated() {
            let mac = HMAC<SHA256>.authenticationCode(for: t.data, using: SymmetricKey(data: t.key))
            #expect(Array(mac) == hexBytes(t.mac), "Test vector \(i)")
            // Incremental update, as the V3 reader feeds field data piecewise.
            var h = HMAC<SHA256>(key: SymmetricKey(data: t.key))
            for chunk in stride(from: 0, to: t.data.count, by: 7) {
                h.update(data: Array(t.data[chunk..<min(chunk + 7, t.data.count)]))
            }
            #expect(Array(h.finalize()) == hexBytes(t.mac), "Test vector \(i), incremental")
        }
    }
}
