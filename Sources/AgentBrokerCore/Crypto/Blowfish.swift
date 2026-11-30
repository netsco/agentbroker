// Blowfish as upstream implements it (crypto/BlowFish.cpp), for the V1/V2
// formats. The key schedule is standard; the 8-byte block is loaded as two
// little-endian words (upstream casts the bytes to uint32 on a little-endian
// CPU), which is why upstream's test vectors are byte-swapped per word
// relative to Eric Young's.

public struct Blowfish: Sendable {
    public static let blockSize = 8
    private var p: [UInt32]
    private var s: [[UInt32]]

    public init(key: [UInt8]) throws {
        guard !key.isEmpty else { throw CryptoError.invalidKeyLength }
        p = Self.initialP
        s = Self.initialS
        var j = 0
        for i in 0..<18 {
            var data: UInt32 = 0
            for k in 0..<4 { data = data << 8 | UInt32(key[(j + k) % key.count]) }
            p[i] ^= data
            j = (j + 4) % key.count
        }
        var l: UInt32 = 0, r: UInt32 = 0
        for i in stride(from: 0, to: 18, by: 2) {
            encipher(&l, &r); p[i] = l; p[i + 1] = r
        }
        for i in 0..<4 {
            for k in stride(from: 0, to: 256, by: 2) {
                encipher(&l, &r); s[i][k] = l; s[i][k + 1] = r
            }
        }
    }

    @inline(__always) private func f(_ x: UInt32) -> UInt32 {
        ((s[0][Int(x >> 24)] &+ s[1][Int((x >> 16) & 0xff)]) ^ s[2][Int((x >> 8) & 0xff)]) &+ s[3][Int(x & 0xff)]
    }

    private func encipher(_ xl: inout UInt32, _ xr: inout UInt32) {
        var l = xl, r = xr
        l ^= p[0]
        for i in stride(from: 1, through: 16, by: 2) {
            r ^= f(l) ^ p[i]
            l ^= f(r) ^ p[i + 1]
        }
        r ^= p[17]
        xl = r; xr = l
    }

    private func decipher(_ xl: inout UInt32, _ xr: inout UInt32) {
        var l = xl, r = xr
        l ^= p[17]
        for i in stride(from: 16, through: 1, by: -2) {
            r ^= f(l) ^ p[i]
            l ^= f(r) ^ p[i - 1]
        }
        r ^= p[0]
        xl = r; xr = l
    }

    private static func words(_ b: [UInt8]) -> (UInt32, UInt32) {
        precondition(b.count == 8)
        return (UInt32(b[0]) | UInt32(b[1]) << 8 | UInt32(b[2]) << 16 | UInt32(b[3]) << 24,
                UInt32(b[4]) | UInt32(b[5]) << 8 | UInt32(b[6]) << 16 | UInt32(b[7]) << 24)
    }

    private static func bytes(_ l: UInt32, _ r: UInt32) -> [UInt8] {
        [UInt8(truncatingIfNeeded: l), UInt8(truncatingIfNeeded: l >> 8), UInt8(truncatingIfNeeded: l >> 16), UInt8(truncatingIfNeeded: l >> 24),
         UInt8(truncatingIfNeeded: r), UInt8(truncatingIfNeeded: r >> 8), UInt8(truncatingIfNeeded: r >> 16), UInt8(truncatingIfNeeded: r >> 24)]
    }

    public func encrypt(block: [UInt8]) -> [UInt8] {
        var (l, r) = Self.words(block)
        encipher(&l, &r)
        return Self.bytes(l, r)
    }

    public func decrypt(block: [UInt8]) -> [UInt8] {
        var (l, r) = Self.words(block)
        decipher(&l, &r)
        return Self.bytes(l, r)
    }
}
