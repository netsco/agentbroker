// PBKDF2-SHA256 (upstream crypto/pbkdf2.cpp) and the RFC 3394 key wrap
// (upstream crypto/KeyWrap.cpp), as used by the V4 file format. Upstream's key
// wrap works with any 128-bit block cipher; V4 files use Twofish.

import CommonCrypto
import Foundation

/// A 128-bit block cipher usable by `KeyWrap`.
public protocol BlockCipher128: Sendable {
    func encrypt(block: [UInt8]) -> [UInt8]
    func decrypt(block: [UInt8]) -> [UInt8]
}

extension Twofish: BlockCipher128 {}

/// AES in ECB mode on single blocks (CommonCrypto). Used by the key-wrap test
/// vectors; the V4 format itself only uses Twofish.
public struct AESBlock: BlockCipher128 {
    private let key: [UInt8]

    public init(key: [UInt8]) throws {
        guard [16, 24, 32].contains(key.count) else { throw CryptoError.invalidKeyLength }
        self.key = key
    }

    private func run(_ op: CCOperation, _ block: [UInt8]) -> [UInt8] {
        precondition(block.count == 16)
        var out = [UInt8](repeating: 0, count: 16)
        var moved = 0
        let rc = CCCrypt(op, CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionECBMode), key, key.count, nil,
                         block, 16, &out, 16, &moved)
        precondition(rc == kCCSuccess && moved == 16, "AES block operation failed")
        return out
    }

    public func encrypt(block: [UInt8]) -> [UInt8] { run(CCOperation(kCCEncrypt), block) }
    public func decrypt(block: [UInt8]) -> [UInt8] { run(CCOperation(kCCDecrypt), block) }
}

public enum PBKDF2 {
    /// PBKDF2 with HMAC-SHA256 (RFC 2898 section 5.2). An iteration count of 0
    /// behaves as 1, as upstream's loop does.
    public static func sha256(password: [UInt8], salt: [UInt8], iterations: UInt32, length: Int = 32) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: length)
        let rc = password.withUnsafeBytes { pw in
            CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2),
                                 pw.baseAddress?.assumingMemoryBound(to: CChar.self), password.count,
                                 salt, salt.count, CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                                 max(iterations, 1), &out, length)
        }
        precondition(rc == kCCSuccess, "PBKDF2 failed")
        return out
    }
}

/// RFC 3394 key wrap over any 128-bit block cipher, step for step as upstream's
/// KeyWrap (including the counter XOR into the high bytes when t > 255).
public struct KeyWrap: Sendable {
    public let cipher: any BlockCipher128
    static let defaultIV: [UInt8] = [0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6]

    public init(_ cipher: any BlockCipher128) { self.cipher = cipher }

    static func xorCounter(_ a: inout [UInt8], _ t: Int) {
        a[7] ^= UInt8(t & 0xff)
        if t > 0xff {
            a[6] ^= UInt8((t >> 8) & 0xff)
            a[5] ^= UInt8((t >> 16) & 0xff)
            a[4] ^= UInt8((t >> 24) & 0xff)
        }
    }

    /// Wraps `key` (a multiple of 8 bytes, at least 8); the result is 8 bytes longer.
    public func wrap(_ key: [UInt8]) -> [UInt8] {
        precondition(key.count >= 8 && key.count % 8 == 0)
        var a = Self.defaultIV
        var r = key
        let n = key.count / 8
        var t = 1
        for _ in 0..<6 {
            for i in 0..<n {
                var b = cipher.encrypt(block: a + r[(i * 8)..<(i * 8 + 8)])
                a = Array(b[0..<8])
                Self.xorCounter(&a, t)
                r.replaceSubrange((i * 8)..<(i * 8 + 8), with: b[8..<16])
                b.wipe()
                t += 1
            }
        }
        defer { r.wipe() }
        return a + r
    }

    /// Unwraps; nil if the integrity check value doesn't match (wrong key).
    public func unwrap(_ wrapped: [UInt8]) -> [UInt8]? {
        let len = wrapped.count - 8
        guard len >= 8, len % 8 == 0 else { return nil }
        var a = Array(wrapped[0..<8])
        var r = Array(wrapped[8...])
        let n = len / 8
        var t = 6 * n
        for _ in 0..<6 {
            for i in stride(from: n - 1, through: 0, by: -1) {
                Self.xorCounter(&a, t)
                var b = cipher.decrypt(block: a + r[(i * 8)..<(i * 8 + 8)])
                a = Array(b[0..<8])
                r.replaceSubrange((i * 8)..<(i * 8 + 8), with: b[8..<16])
                b.wipe()
                t -= 1
            }
        }
        guard a == Self.defaultIV else { r.wipe(); return nil }
        return r
    }
}
