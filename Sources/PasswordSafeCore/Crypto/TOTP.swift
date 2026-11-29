import CryptoKit
import Foundation

/// RFC 4648 Base32, tolerant of lowercase, spaces and missing padding
/// (matching upstream's RFC4648_Base32Decoder use for TOTP keys).
public enum Base32 {
    private static let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")

    public static func decode(_ s: String) -> [UInt8]? {
        var bits: UInt32 = 0, nbits = 0, out = [UInt8]()
        var sawPad = false
        for u in s.unicodeScalars {
            guard u.isASCII else { return nil }   // e.g. "ß" uppercases to two characters
            let ch = Character(u)
            if ch == " " || ch == "-" { continue }
            if ch == "=" { sawPad = true; continue }
            if sawPad { return nil }
            let up = Character(Unicode.Scalar(UInt8(u.value >= 97 && u.value <= 122 ? u.value - 32 : u.value)))
            guard let v = alphabet.firstIndex(of: up) else { return nil }
            bits = (bits << 5) | UInt32(v); nbits += 5
            if nbits >= 8 { nbits -= 8; out.append(UInt8(truncatingIfNeeded: bits >> UInt32(nbits))) }
            bits &= (1 << UInt32(nbits)) - 1
        }
        return out
    }

    public static func encode(_ bytes: [UInt8], padding: Bool = true) -> String {
        var out = "", bits: UInt32 = 0, nbits = 0
        for b in bytes {
            bits = (bits << 8) | UInt32(b); nbits += 8
            while nbits >= 5 { nbits -= 5; out.append(alphabet[Int((bits >> UInt32(nbits)) & 31)]) }
            bits &= (1 << UInt32(nbits)) - 1
        }
        if nbits > 0 { out.append(alphabet[Int((bits << UInt32(5 - nbits)) & 31)]) }
        if padding { while out.count % 8 != 0 { out.append("=") } }
        return out
    }
}

public struct TOTPParameters: Equatable, Hashable, Sendable {
    public var base32Secret: String
    public var digits: Int
    public var timeStep: Int
    public var startTime: Int64
    /// 0 = SHA1 (the only value the format currently defines).
    public var algorithm: UInt8

    public init(base32Secret: String, digits: Int = 6, timeStep: Int = 30, startTime: Int64 = 0, algorithm: UInt8 = 0) {
        self.base32Secret = base32Secret; self.digits = digits; self.timeStep = timeStep
        self.startTime = startTime; self.algorithm = algorithm
    }

    public enum TOTPError: Error { case invalidKey, invalidParameters }

    /// RFC 6238 code at `time`.
    public func code(at time: Date) throws -> UInt32 {
        guard let key = Base32.decode(base32Secret), !key.isEmpty else { throw TOTPError.invalidKey }
        guard (1...10).contains(digits), timeStep > 0, algorithm == 0 else { throw TOTPError.invalidParameters }
        let t = Int64(time.timeIntervalSince1970.rounded(.down))
        let (delta, overflow) = t.subtractingReportingOverflow(startTime)
        guard startTime >= 0, !overflow, delta >= 0 else { throw TOTPError.invalidParameters }
        let counter = UInt64(delta / Int64(timeStep))
        var msg = [UInt8](repeating: 0, count: 8)
        for i in 0..<8 { msg[i] = UInt8(truncatingIfNeeded: counter >> (8 * UInt64(7 - i))) }
        let mac = Array(HMAC<Insecure.SHA1>.authenticationCode(for: msg, using: SymmetricKey(data: key)))
        let off = Int(mac[19] & 0x0f)
        let bin = (UInt32(mac[off] & 0x7f) << 24) | (UInt32(mac[off+1]) << 16) | (UInt32(mac[off+2]) << 8) | UInt32(mac[off+3])
        var mod: UInt64 = 1
        for _ in 0..<digits { mod *= 10 }
        return UInt32(UInt64(bin) % mod)
    }

    public func codeString(at time: Date) throws -> String {
        let c = try code(at: time)
        let s = String(c)
        return String(repeating: "0", count: max(0, digits - s.count)) + s
    }

    /// Seconds remaining in the current step.
    public func secondsRemaining(at time: Date) -> Int {
        guard timeStep > 0, startTime >= 0 else { return 0 }
        let (t, overflow) = Int64(time.timeIntervalSince1970.rounded(.down)).subtractingReportingOverflow(startTime)
        guard !overflow else { return 0 }
        return timeStep - Int(((t % Int64(timeStep)) + Int64(timeStep)) % Int64(timeStep))
    }
}
