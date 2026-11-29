// Twofish block cipher (Schneier et al., 1998), implemented from the
// specification. Key-dependent S-boxes are fully precomputed at key setup,
// so each block costs 16 rounds of table lookups.
//
// The password store uses Twofish-256 in ECB mode (for the K and L key
// blocks) and CBC mode (for the field stream); see PWSV3.swift.

import Foundation

public struct Twofish: Sendable {
    public static let blockSize = 16

    private var subkeys = [UInt32](repeating: 0, count: 40)
    private var s0 = [UInt32](repeating: 0, count: 256)
    private var s1 = [UInt32](repeating: 0, count: 256)
    private var s2 = [UInt32](repeating: 0, count: 256)
    private var s3 = [UInt32](repeating: 0, count: 256)

    /// - Parameter key: 1...32 bytes. Keys shorter than 16, 24 or 32 bytes are
    ///   zero-padded to the next size, per the specification.
    public init(key: some Collection<UInt8>) throws {
        let raw = Array(key)
        guard !raw.isEmpty, raw.count <= 32 else { throw CryptoError.invalidKeyLength }
        let n = raw.count <= 16 ? 16 : (raw.count <= 24 ? 24 : 32)
        var m = raw + [UInt8](repeating: 0, count: n - raw.count)
        defer { m.wipe() }
        let k = n / 8

        // Me (even words), Mo (odd words), S (RS-coded, reversed).
        var me = [UInt32](), mo = [UInt32](), sv = [UInt32](repeating: 0, count: k)
        for i in 0..<(2 * k) {
            let w = UInt32(m[4*i]) | UInt32(m[4*i+1]) << 8 | UInt32(m[4*i+2]) << 16 | UInt32(m[4*i+3]) << 24
            if i % 2 == 0 { me.append(w) } else { mo.append(w) }
        }
        for i in 0..<k {
            sv[k - 1 - i] = Twofish.rsMultiply(Array(m[(8*i)..<(8*i+8)]))
        }

        let rho: UInt32 = 0x0101_0101
        for i in 0..<20 {
            let a = Twofish.h(UInt32(2 * i) &* rho, me)
            let b = Twofish.rotl(Twofish.h(UInt32(2 * i + 1) &* rho, mo), 8)
            subkeys[2*i] = a &+ b
            subkeys[2*i+1] = Twofish.rotl(a &+ (b &* 2), 9)
        }

        // Precompute g() as four tables: g(X) = s0[x0] ^ s1[x1] ^ s2[x2] ^ s3[x3]
        for x in 0..<256 {
            let b = UInt8(x)
            s0[x] = Twofish.mdsColumn(0, Twofish.hByte(0, b, sv))
            s1[x] = Twofish.mdsColumn(1, Twofish.hByte(1, b, sv))
            s2[x] = Twofish.mdsColumn(2, Twofish.hByte(2, b, sv))
            s3[x] = Twofish.mdsColumn(3, Twofish.hByte(3, b, sv))
        }
        me.wipe(); mo.wipe(); sv.wipe()
    }

    @inline(__always)
    private func g0(_ x: UInt32) -> UInt32 {
        s0[Int(x & 0xff)] ^ s1[Int((x >> 8) & 0xff)] ^ s2[Int((x >> 16) & 0xff)] ^ s3[Int(x >> 24)]
    }

    @inline(__always)
    private func g1(_ x: UInt32) -> UInt32 {
        // g(ROL(x, 8))
        s0[Int(x >> 24)] ^ s1[Int(x & 0xff)] ^ s2[Int((x >> 8) & 0xff)] ^ s3[Int((x >> 16) & 0xff)]
    }

    public func encryptBlock(_ input: UnsafePointer<UInt8>, _ output: UnsafeMutablePointer<UInt8>) {
        var r0 = Twofish.load(input, 0) ^ subkeys[0]
        var r1 = Twofish.load(input, 4) ^ subkeys[1]
        var r2 = Twofish.load(input, 8) ^ subkeys[2]
        var r3 = Twofish.load(input, 12) ^ subkeys[3]
        var round = 0
        while round < 16 {
            var t0 = g0(r0), t1 = g1(r1)
            r2 = Twofish.rotr(r2 ^ (t0 &+ t1 &+ subkeys[2*round+8]), 1)
            r3 = Twofish.rotl(r3, 1) ^ (t0 &+ (t1 &* 2) &+ subkeys[2*round+9])
            t0 = g0(r2); t1 = g1(r3)
            r0 = Twofish.rotr(r0 ^ (t0 &+ t1 &+ subkeys[2*round+10]), 1)
            r1 = Twofish.rotl(r1, 1) ^ (t0 &+ (t1 &* 2) &+ subkeys[2*round+11])
            round += 2
        }
        Twofish.store(r2 ^ subkeys[4], output, 0)
        Twofish.store(r3 ^ subkeys[5], output, 4)
        Twofish.store(r0 ^ subkeys[6], output, 8)
        Twofish.store(r1 ^ subkeys[7], output, 12)
    }

    public func decryptBlock(_ input: UnsafePointer<UInt8>, _ output: UnsafeMutablePointer<UInt8>) {
        var r2 = Twofish.load(input, 0) ^ subkeys[4]
        var r3 = Twofish.load(input, 4) ^ subkeys[5]
        var r0 = Twofish.load(input, 8) ^ subkeys[6]
        var r1 = Twofish.load(input, 12) ^ subkeys[7]
        var round = 14
        while round >= 0 {
            var t0 = g0(r2), t1 = g1(r3)
            r0 = Twofish.rotl(r0, 1) ^ (t0 &+ t1 &+ subkeys[2*round+10])
            r1 = Twofish.rotr(r1 ^ (t0 &+ (t1 &* 2) &+ subkeys[2*round+11]), 1)
            t0 = g0(r0); t1 = g1(r1)
            r2 = Twofish.rotl(r2, 1) ^ (t0 &+ t1 &+ subkeys[2*round+8])
            r3 = Twofish.rotr(r3 ^ (t0 &+ (t1 &* 2) &+ subkeys[2*round+9]), 1)
            round -= 2
        }
        Twofish.store(r0 ^ subkeys[0], output, 0)
        Twofish.store(r1 ^ subkeys[1], output, 4)
        Twofish.store(r2 ^ subkeys[2], output, 8)
        Twofish.store(r3 ^ subkeys[3], output, 12)
    }

    public func encrypt(block: [UInt8]) -> [UInt8] {
        precondition(block.count == 16)
        var out = [UInt8](repeating: 0, count: 16)
        block.withUnsafeBufferPointer { i in out.withUnsafeMutableBufferPointer { o in
            encryptBlock(i.baseAddress!, o.baseAddress!) } }
        return out
    }

    public func decrypt(block: [UInt8]) -> [UInt8] {
        precondition(block.count == 16)
        var out = [UInt8](repeating: 0, count: 16)
        block.withUnsafeBufferPointer { i in out.withUnsafeMutableBufferPointer { o in
            decryptBlock(i.baseAddress!, o.baseAddress!) } }
        return out
    }

    // MARK: - Primitives

    @inline(__always) static func rotl(_ x: UInt32, _ n: UInt32) -> UInt32 { (x << n) | (x >> (32 - n)) }
    @inline(__always) static func rotr(_ x: UInt32, _ n: UInt32) -> UInt32 { (x >> n) | (x << (32 - n)) }

    @inline(__always) static func load(_ p: UnsafePointer<UInt8>, _ o: Int) -> UInt32 {
        UInt32(p[o]) | UInt32(p[o+1]) << 8 | UInt32(p[o+2]) << 16 | UInt32(p[o+3]) << 24
    }

    @inline(__always) static func store(_ v: UInt32, _ p: UnsafeMutablePointer<UInt8>, _ o: Int) {
        p[o] = UInt8(truncatingIfNeeded: v); p[o+1] = UInt8(truncatingIfNeeded: v >> 8)
        p[o+2] = UInt8(truncatingIfNeeded: v >> 16); p[o+3] = UInt8(truncatingIfNeeded: v >> 24)
    }

    private static let q0t: [[UInt8]] = [
        [0x8,0x1,0x7,0xD,0x6,0xF,0x3,0x2,0x0,0xB,0x5,0x9,0xE,0xC,0xA,0x4],
        [0xE,0xC,0xB,0x8,0x1,0x2,0x3,0x5,0xF,0x4,0xA,0x6,0x7,0x0,0x9,0xD],
        [0xB,0xA,0x5,0xE,0x6,0xD,0x9,0x0,0xC,0x8,0xF,0x3,0x2,0x4,0x7,0x1],
        [0xD,0x7,0xF,0x4,0x1,0x2,0x6,0xE,0x9,0xB,0x3,0x0,0x8,0x5,0xC,0xA],
    ]
    private static let q1t: [[UInt8]] = [
        [0x2,0x8,0xB,0xD,0xF,0x7,0x6,0xE,0x3,0x1,0x9,0x4,0x0,0xA,0xC,0x5],
        [0x1,0xE,0x2,0xB,0x4,0xC,0x3,0x7,0x6,0xD,0xA,0x5,0xF,0x9,0x0,0x8],
        [0x4,0xC,0x7,0x5,0x1,0x6,0x9,0xA,0x0,0xE,0xD,0x8,0x2,0xB,0x3,0xF],
        [0xB,0x9,0x5,0x1,0xC,0x3,0xD,0xE,0x6,0x4,0x7,0xF,0x2,0x0,0x8,0xA],
    ]

    private static func makeQ(_ t: [[UInt8]]) -> [UInt8] {
        func ror4(_ x: UInt8) -> UInt8 { ((x >> 1) | (x << 3)) & 0xF }
        return (0..<256).map { x in
            let a0 = UInt8(x >> 4), b0 = UInt8(x & 0xF)
            let a1 = a0 ^ b0, b1 = (a0 ^ ror4(b0) ^ (a0 << 3)) & 0xF
            let a2 = t[0][Int(a1)], b2 = t[1][Int(b1)]
            let a3 = a2 ^ b2, b3 = (a2 ^ ror4(b2) ^ (a2 << 3)) & 0xF
            let a4 = t[2][Int(a3)], b4 = t[3][Int(b3)]
            return (b4 << 4) | a4
        }
    }

    private static let q0 = makeQ(q0t)
    private static let q1 = makeQ(q1t)

    /// Multiply in GF(2^8) modulo the given primitive polynomial.
    private static func gfMul(_ a: UInt8, _ b: UInt8, _ poly: UInt16) -> UInt8 {
        var a = UInt16(a), b = b, r: UInt16 = 0
        while b != 0 {
            if b & 1 != 0 { r ^= a }
            a <<= 1
            if a & 0x100 != 0 { a ^= poly }
            b >>= 1
        }
        return UInt8(r)
    }

    private static let mds: [[UInt8]] = [
        [0x01, 0xEF, 0x5B, 0x5B],
        [0x5B, 0xEF, 0xEF, 0x01],
        [0xEF, 0x5B, 0x01, 0xEF],
        [0xEF, 0x01, 0xEF, 0x5B],
    ]

    private static let rs: [[UInt8]] = [
        [0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E],
        [0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5],
        [0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19],
        [0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03],
    ]

    /// MDS column `col` times byte `y`, as a little-endian word.
    private static func mdsColumn(_ col: Int, _ y: UInt8) -> UInt32 {
        var w: UInt32 = 0
        for row in 0..<4 { w |= UInt32(gfMul(mds[row][col], y, 0x169)) << (8 * row) }
        return w
    }

    private static func rsMultiply(_ m: [UInt8]) -> UInt32 {
        var w: UInt32 = 0
        for row in 0..<4 {
            var acc: UInt8 = 0
            for c in 0..<8 { acc ^= gfMul(rs[row][c], m[c], 0x14D) }
            w |= UInt32(acc) << (8 * row)
        }
        return w
    }

    @inline(__always) private static func byte(_ w: UInt32, _ i: Int) -> UInt8 { UInt8(truncatingIfNeeded: w >> (8 * i)) }

    /// The q-box chain of h() for byte position `j`, before the MDS step.
    private static func hByte(_ j: Int, _ x: UInt8, _ l: [UInt32]) -> UInt8 {
        var y = x
        let k = l.count
        if k == 4 {
            switch j { case 0: y = q1[Int(y)]; case 1: y = q0[Int(y)]; case 2: y = q0[Int(y)]; default: y = q1[Int(y)] }
            y ^= byte(l[3], j)
        }
        if k >= 3 {
            switch j { case 0: y = q1[Int(y)]; case 1: y = q1[Int(y)]; case 2: y = q0[Int(y)]; default: y = q0[Int(y)] }
            y ^= byte(l[2], j)
        }
        switch j {
        case 0: y = q1[Int(q0[Int(q0[Int(y)] ^ byte(l[1], 0))] ^ byte(l[0], 0))]
        case 1: y = q0[Int(q0[Int(q1[Int(y)] ^ byte(l[1], 1))] ^ byte(l[0], 1))]
        case 2: y = q1[Int(q1[Int(q0[Int(y)] ^ byte(l[1], 2))] ^ byte(l[0], 2))]
        default: y = q0[Int(q1[Int(q1[Int(y)] ^ byte(l[1], 3))] ^ byte(l[0], 3))]
        }
        return y
    }

    private static func h(_ x: UInt32, _ l: [UInt32]) -> UInt32 {
        var w: UInt32 = 0
        for j in 0..<4 { w ^= mdsColumn(j, hByte(j, byte(x, j), l)) }
        return w
    }
}
