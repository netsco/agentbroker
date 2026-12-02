// OpenBSD's bcrypt_pbkdf (lib/libutil/bcrypt_pbkdf.c), the KDF OpenSSH uses
// to turn a passphrase into the key and IV that encrypt an openssh-key-v1
// private key.
//
// This needs its own Blowfish state rather than the `Blowfish` type: OpenBSD's
// eksblowfish reads key and salt bytes as big-endian words (stream2word) and
// has an "expandstate" step that mixes the salt in, neither of which the
// Password Safe Blowfish (little-endian blocks) does. Only the initial P-array
// and S-boxes are shared.

import CryptoKit
import Foundation

enum BcryptPBKDF {
    /// Largest key OpenBSD allows: 32 blocks of 32 bytes.
    static let maxKeyLength = 32 * 32

    enum Failure: Error { case invalidParameters }

    /// bcrypt_pbkdf(pass, salt, rounds) → `keyLength` bytes.
    static func derive(password: [UInt8], salt: [UInt8], rounds: Int, keyLength: Int) throws -> [UInt8] {
        guard rounds >= 1, !password.isEmpty, !salt.isEmpty, keyLength > 0,
              keyLength <= maxKeyLength, salt.count <= 1 << 20 else { throw Failure.invalidParameters }

        let blockLength = 32
        let stride = (keyLength + blockLength - 1) / blockLength
        var amount = (keyLength + stride - 1) / stride
        var key = [UInt8](repeating: 0, count: keyLength)
        var remaining = keyLength

        var sha2pass = Array(SHA512.hash(data: password))
        defer { sha2pass.wipe() }

        var count: UInt32 = 1
        while remaining > 0 {
            var countSalt = salt
            countSalt += [UInt8(count >> 24), UInt8((count >> 16) & 0xff), UInt8((count >> 8) & 0xff), UInt8(count & 0xff)]

            var sha2salt = Array(SHA512.hash(data: countSalt))
            var tmp = hash(sha2pass: sha2pass, sha2salt: sha2salt)
            var out = tmp
            for _ in 1..<rounds {
                sha2salt = Array(SHA512.hash(data: tmp))
                tmp = hash(sha2pass: sha2pass, sha2salt: sha2salt)
                for i in 0..<out.count { out[i] ^= tmp[i] }
            }

            // Spread the block's bytes across the key, interleaved by `stride`.
            amount = min(amount, remaining)
            var written = 0
            while written < amount {
                let dest = written * stride + Int(count - 1)
                if dest >= keyLength { break }
                key[dest] = out[written]
                written += 1
            }
            remaining -= written
            out.wipe(); tmp.wipe(); sha2salt.wipe()
            count += 1
        }
        return key
    }

    /// bcrypt_hash: 64 rounds of eksblowfish keyed by the hashed password and
    /// salt, then 64 encryptions of a fixed 32-byte string. Output words are
    /// written little-endian, as OpenBSD does.
    static func hash(sha2pass: [UInt8], sha2salt: [UInt8]) -> [UInt8] {
        var state = EksBlowfish()
        state.expandState(data: sha2salt, key: sha2pass)
        for _ in 0..<64 {
            state.expand0State(key: sha2salt)
            state.expand0State(key: sha2pass)
        }

        let magic = Array("OxychromaticBlowfishSwatDynamite".utf8)
        var cdata = [UInt32](repeating: 0, count: 8)
        var j = 0
        for i in 0..<8 { cdata[i] = EksBlowfish.streamToWord(magic, &j) }
        for _ in 0..<64 {
            for b in Swift.stride(from: 0, to: 8, by: 2) {
                var l = cdata[b], r = cdata[b + 1]
                state.encipher(&l, &r)
                cdata[b] = l; cdata[b + 1] = r
            }
        }

        var out = [UInt8](repeating: 0, count: 32)
        for i in 0..<8 {
            out[4 * i + 3] = UInt8(cdata[i] >> 24)
            out[4 * i + 2] = UInt8((cdata[i] >> 16) & 0xff)
            out[4 * i + 1] = UInt8((cdata[i] >> 8) & 0xff)
            out[4 * i + 0] = UInt8(cdata[i] & 0xff)
        }
        state.wipe()
        return out
    }
}

/// Blowfish state as OpenBSD's blf.c keeps it: P-array then four S-boxes,
/// held in one flat buffer (18 + 4 × 256 words) for speed.
private struct EksBlowfish {
    private var words: [UInt32]
    private static let sBase = 18

    init() {
        words = Blowfish.initialP + Blowfish.initialS.flatMap { $0 }
    }

    mutating func wipe() { words.wipe() }

    /// Next big-endian 32-bit word from `data`, wrapping round at the end.
    static func streamToWord(_ data: [UInt8], _ j: inout Int) -> UInt32 {
        var word: UInt32 = 0
        for _ in 0..<4 {
            if j >= data.count { j = 0 }
            word = word << 8 | UInt32(data[j])
            j += 1
        }
        return word
    }

    mutating func encipher(_ xl: inout UInt32, _ xr: inout UInt32) {
        words.withUnsafeBufferPointer { w in Self.encipher(w, &xl, &xr) }
    }

    @inline(__always)
    private static func encipher(_ w: UnsafeBufferPointer<UInt32>, _ xl: inout UInt32, _ xr: inout UInt32) {
        @inline(__always) func f(_ x: UInt32) -> UInt32 {
            ((w[sBase + Int(x >> 24)] &+ w[sBase + 256 + Int((x >> 16) & 0xff)])
                ^ w[sBase + 512 + Int((x >> 8) & 0xff)]) &+ w[sBase + 768 + Int(x & 0xff)]
        }
        var l = xl, r = xr
        l ^= w[0]
        var i = 1
        while i <= 16 {
            r ^= f(l) ^ w[i]
            l ^= f(r) ^ w[i + 1]
            i += 2
        }
        r ^= w[17]
        xl = r; xr = l
    }

    /// Blowfish_expandstate: key the P-array, then re-encrypt the whole state
    /// with the salt (`data`) mixed into each block.
    mutating func expandState(data: [UInt8], key: [UInt8]) {
        expand(data: data, key: key)
    }

    /// Blowfish_expand0state: as `expandState` but without the salt.
    mutating func expand0State(key: [UInt8]) {
        expand(data: nil, key: key)
    }

    private mutating func expand(data: [UInt8]?, key: [UInt8]) {
        words.withUnsafeMutableBufferPointer { w in
            var j = 0
            for i in 0..<18 { w[i] ^= Self.streamToWord(key, &j) }
            j = 0
            var l: UInt32 = 0, r: UInt32 = 0
            var i = 0
            // P-array and S-boxes are contiguous, so one loop refills all 1042 words.
            while i < w.count {
                if let data {
                    l ^= Self.streamToWord(data, &j)
                    r ^= Self.streamToWord(data, &j)
                }
                Self.encipher(UnsafeBufferPointer(w), &l, &r)
                w[i] = l; w[i + 1] = r
                i += 2
            }
        }
    }
}
