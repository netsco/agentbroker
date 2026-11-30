// YubiKey passkey derivation, byte-for-byte as upstream Password Safe.
//
// Upstream (src/ui/Windows/YubiMixin.cpp yubiRequestHMACSha1 + PKBaseDlg.cpp
// yubiProcessCompleted; wx: src/ui/wxWidgets/YubiMixin.cpp
// PerformChallengeResponse):
//
//   1. The challenge is the master password as typed (possibly empty), as
//      UTF-16LE code units (Windows wchar_t), copied into a zeroed 64-byte
//      buffer. Its length is computed as BYTE(length * 2) and only then
//      clamped to 64, so it wraps modulo 256: a password of 128 UTF-16 units
//      gives a 0-byte challenge, 130 units gives 4 bytes, and so on.
//   2. The buffer is sent to slot 2 (SLOT_CHAL_HMAC2). The frame payload is
//      always the full zero-padded 64 bytes; there is no length field.
//   3. The 20-byte HMAC-SHA1 response is hex-encoded in lower case (Bin2Hex),
//      and those 40 ASCII characters *are* the passkey. They replace the
//      password; nothing is appended.
//
// How the key computes the HMAC: upstream programs slot 2 with HMAC_LT64
// ("HMAC message is less than 64 bytes"). The firmware then finds the
// message length by dropping every trailing byte equal to the payload's
// last byte (yubikit pads with a byte that differs from the last one for
// this reason, and its device test shows that "Hi There" zero-padded hashes
// as the 8-byte "Hi There"). With upstream's zero padding, the key therefore
// hashes the UTF-16LE challenge with all trailing 0x00 bytes removed (for
// ASCII, that includes the high byte of the last character).
//
// The wx (Linux) build copies the low two bytes of each 32-bit wchar_t, so it
// differs from Windows for characters outside the BMP. This follows Windows.

import CryptoKit
import Foundation

public enum YubiPasskey {
    /// SHA1_MAX_BLOCK_SIZE: size of the HMAC challenge buffer.
    public static let challengeBlockSize = 64
    /// SHA1_DIGEST_SIZE: size of the response.
    public static let responseLength = 20

    /// The challenge bytes upstream sends (chalBuf[0..<chalLength]).
    public static func challenge(for password: String) -> [UInt8] {
        let units = Array(password.utf16)
        // BYTE(challenge.GetLength() * sizeof(wchar_t)), then clamp to 64.
        let length = min(Int(UInt8(truncatingIfNeeded: units.count &* 2)), challengeBlockSize)
        var bytes: [UInt8] = []
        bytes.reserveCapacity(units.count * 2)
        for u in units { bytes.append(UInt8(u & 0xff)); bytes.append(UInt8(u >> 8)) }
        defer { bytes.wipe() }
        return Array(bytes.prefix(length))
    }

    /// The 64-byte frame payload: the challenge in a zeroed buffer.
    public static func payload(for password: String) -> [UInt8] {
        var c = challenge(for: password)
        defer { c.wipe() }
        return c + [UInt8](repeating: 0, count: challengeBlockSize - c.count)
    }

    /// The message a key programmed as upstream does (HMAC_LT64) hashes for
    /// a given payload: trailing bytes equal to the last byte are dropped.
    public static func deviceMessage(payload: [UInt8], lt64: Bool = true) -> [UInt8] {
        var p = Array(payload.prefix(challengeBlockSize))
        p += [UInt8](repeating: 0, count: challengeBlockSize - p.count)
        guard lt64, let last = p.last else { return p }
        var n = p.count
        while n > 0 && p[n - 1] == last { n -= 1 }
        return Array(p[0..<n])
    }

    public static func hmacSHA1(key: [UInt8], message: [UInt8]) -> [UInt8] {
        Array(HMAC<Insecure.SHA1>.authenticationCode(for: message, using: SymmetricKey(data: key)))
    }

    /// The response a key holding `secret` in slot 2 gives for `password`.
    public static func response(secret: [UInt8], password: String) -> [UInt8] {
        var p = payload(for: password)
        var m = deviceMessage(payload: p)
        defer { p.wipe(); m.wipe() }
        return hmacSHA1(key: secret, message: m)
    }

    /// Bin2Hex: the passkey used to open the database.
    public static func passkey(fromResponse r: [UInt8]) -> String {
        let digits = Array("0123456789abcdef".utf8)
        var out = [UInt8](); out.reserveCapacity(r.count * 2)
        for b in r { out.append(digits[Int(b >> 4)]); out.append(digits[Int(b & 0xf)]) }
        return String(decoding: out, as: UTF8.self)
    }

    /// The passkey upstream derives for `password` with a key holding `secret`.
    public static func passkey(secret: [UInt8], password: String) -> String {
        var r = response(secret: secret, password: password)
        defer { r.wipe() }
        return passkey(fromResponse: r)
    }

    // MARK: Secret-key text, as the YubiKey dialog shows it

    /// BinSK2HexStr: lower-case hex bytes separated by spaces.
    public static func secretKeyText(_ sk: [UInt8]) -> String {
        sk.map { b -> String in
            let s = String(b, radix: 16); return s.count == 1 ? "0" + s : s
        }.joined(separator: " ")
    }

    /// Parses the secret-key text. Accepts upstream's spaced form or 40
    /// contiguous hex digits. Returns nil unless exactly 20 bytes.
    public static func parseSecretKey(_ text: String) -> [UInt8]? {
        let tokens = text.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "\n" || $0 == ":" || $0 == "-" })
        var hex: [String]
        if tokens.count == 1, tokens[0].count == responseLength * 2 {
            let s = Array(tokens[0]); hex = stride(from: 0, to: s.count, by: 2).map { String(s[$0..<($0 + 2)]) }
        } else {
            hex = tokens.map(String.init)
        }
        guard hex.count == responseLength else { return nil }
        var out: [UInt8] = []
        for h in hex {
            guard h.count <= 2, let b = UInt8(h, radix: 16) else { return nil }
            out.append(b)
        }
        return out
    }
}
