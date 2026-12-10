import Foundation

/// A two-factor setup key as a site shows it: the `otpauth://totp/…` link inside its QR
/// code, or the key written out for typing ("JBSW Y3DP EHPK 3PXP").
public struct TOTPSetup: Equatable, Sendable {
    public var parameters: TOTPParameters
    /// From an otpauth link: the issuer ("Example") and the account ("ben@example.com").
    public var issuer: String?
    public var account: String?

    public enum ParseError: Error, Equatable {
        /// Not a key or an otpauth link.
        case notAKey
        /// An otpauth link for something other than time-based codes (HOTP).
        case notTimeBased
        /// SHA-256 / SHA-512 codes: the database format only has SHA-1.
        case unsupportedAlgorithm(String)
        /// Digits or period outside what the database can store.
        case unsupportedParameters
    }

    /// Shortest key accepted written out: 80 bits (16 Base32 characters), as RFC 4226 requires
    /// at least 128 bits but real sites use 80. Anything shorter is more likely a code or a word.
    static let minimumKeyBytes = 10

    public static func parse(_ text: String) throws -> TOTPSetup {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if t.lowercased().hasPrefix("otpauth://") { return try parseURI(t) }
        guard let key = normalisedKey(t) else { throw ParseError.notAKey }
        return TOTPSetup(parameters: TOTPParameters(base32Secret: key))
    }

    /// Upper-case Base32 without spaces, dashes or padding; nil if it isn't a plausible key.
    static func normalisedKey(_ s: String) -> String? {
        let k = s.uppercased().filter { !" -\t".contains($0) }.trimmingCharacters(in: CharacterSet(charactersIn: "="))
        guard !k.isEmpty, k.allSatisfy({ ("A"..."Z").contains($0) || ("2"..."7").contains($0) }),
              let bytes = Base32.decode(k), bytes.count >= minimumKeyBytes else { return nil }
        return k
    }

    static func parseURI(_ s: String) throws -> TOTPSetup {
        guard let c = URLComponents(string: s), c.scheme?.lowercased() == "otpauth" else { throw ParseError.notAKey }
        guard c.host?.lowercased() == "totp" else { throw ParseError.notTimeBased }
        var q: [String: String] = [:]
        for item in c.queryItems ?? [] { if let v = item.value { q[item.name.lowercased()] = v } }
        guard let secret = q["secret"].flatMap(normalisedKey) else { throw ParseError.notAKey }
        if let a = q["algorithm"], a.uppercased() != "SHA1" { throw ParseError.unsupportedAlgorithm(a.uppercased()) }
        let digits = try q["digits"].map { guard let d = Int($0), (6...10).contains(d) else { throw ParseError.unsupportedParameters }; return d } ?? 6
        let period = try q["period"].map { guard let p = Int($0), (1...255).contains(p) else { throw ParseError.unsupportedParameters }; return p } ?? 30
        // The label is "Issuer:account" or just "account" (percent-encoded in the path).
        var label = c.path.hasPrefix("/") ? String(c.path.dropFirst()) : c.path
        label = label.removingPercentEncoding ?? label
        var issuer = q["issuer"], account: String? = label.isEmpty ? nil : label
        if let i = label.firstIndex(of: ":") {
            if issuer == nil { issuer = String(label[..<i]).trimmingCharacters(in: .whitespaces) }
            account = String(label[label.index(after: i)...]).trimmingCharacters(in: .whitespaces)
        }
        return TOTPSetup(parameters: TOTPParameters(base32Secret: secret, digits: digits, timeStep: period),
                         issuer: issuer?.isEmpty == true ? nil : issuer, account: account?.isEmpty == true ? nil : account)
    }
}

extension Entry {
    /// Stores a setup key: the key, code length and time step (start time and algorithm
    /// back to their defaults).
    public mutating func setTOTP(_ p: TOTPParameters) {
        twoFactorKey = p.base32Secret
        totpDigits = p.digits
        totpTimeStep = p.timeStep
        setRaw(FieldType.totpStartTime, nil)
        setRaw(FieldType.totpConfig, nil)
    }
}
