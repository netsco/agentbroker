// Ported from upstream src/test/KeyWrapTest.cpp (the RFC 3394 AES vectors),
// plus the Twofish key wrap the V4 format uses and PBKDF2-SHA256 vectors.
import Foundation
import Testing
@testable import PasswordSafeCore

private func hex(_ s: String) -> [UInt8] {
    var out = [UInt8](), c = Array(s)
    var i = 0
    while i + 1 < c.count { out.append(UInt8(String(c[i...i + 1]), radix: 16)!); i += 2 }
    return out
}

@Suite struct KeyWrapTests {
    let kek = Array(UInt8(0x00)...UInt8(0x1f))
    let key = hex("00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f")

    func wrapUnwrap(kekBits: Int, expected: String, keyLength: Int) throws {
        let kw = KeyWrap(try AESBlock(key: Array(kek.prefix(kekBits / 8))))
        let k = Array(key.prefix(keyLength))
        let wrapped = kw.wrap(k)
        #expect(wrapped == hex(expected))
        #expect(kw.unwrap(wrapped) == k)
    }

    @Test func aesKeyWrap() throws {
        try wrapUnwrap(kekBits: 128, expected: "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5", keyLength: 16)
        try wrapUnwrap(kekBits: 192, expected: "96778b25ae6ca435f92b5b97c050aed2468ab8a17ad84e5d", keyLength: 16)
        try wrapUnwrap(kekBits: 256, expected: "64e8c3f9ce0f5ba263e9777905818a2a93c8191e7d6e8ae7", keyLength: 16)
        try wrapUnwrap(kekBits: 192, expected: "031d33264e15d33268f24ec260743edce1c6c7ddee725a936ba814915c6762d2", keyLength: 24)
        try wrapUnwrap(kekBits: 256, expected: "a8f9bc1612c68b3ff6e6f4fbe30e71e4769c8b80a32cb8958cd5d17d6b254da1", keyLength: 24)
        try wrapUnwrap(kekBits: 256, expected: "28c9f404c4b810f4cbccb35cfb87f8263f5786e2d80ed326cbc7f0e71a99f43bfb988b9b7a02dd21", keyLength: 32)
    }

    @Test func wrongKeyAndBadLengthFailUnwrap() throws {
        let kw = KeyWrap(try AESBlock(key: kek))
        var w = kw.wrap(key)
        #expect(KeyWrap(try AESBlock(key: Array(kek.reversed()))).unwrap(w) == nil)
        w[3] ^= 1
        #expect(kw.unwrap(w) == nil)
        #expect(kw.unwrap(Array(w.prefix(12))) == nil)
        #expect(kw.unwrap([]) == nil)
    }

    @Test func twofishKeyWrapRoundTrip() throws {
        let kw = KeyWrap(try Twofish(key: kek))
        let w = kw.wrap(key)
        #expect(w.count == 40)
        #expect(kw.unwrap(w) == key)
        #expect(KeyWrap(try Twofish(key: key)).unwrap(w) == nil)
    }

    // RFC 7914 section 11 (PBKDF2-HMAC-SHA256) and a common 1-iteration vector.
    @Test func pbkdf2SHA256() {
        #expect(PBKDF2.sha256(password: Array("passwd".utf8), salt: Array("salt".utf8), iterations: 1, length: 64)
                == hex("55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"))
        #expect(PBKDF2.sha256(password: Array("password".utf8), salt: Array("salt".utf8), iterations: 2, length: 32)
                == hex("ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"))
    }
}
