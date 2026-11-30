// Port of upstream CPasswordCharPool (src/core/PWCharPool.cpp).
import Foundation

public enum PasswordGenerator {
    public static let stdLowercase = "abcdefghijklmnopqrstuvwxyz"
    public static let stdUppercase = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    public static let stdDigits = "0123456789"
    public static let stdHexDigits = "0123456789abcdef"
    public static let stdSymbols = "+-=_@#$%^&;:,.<>/~\\[](){}?!|*"
    public static let easyLowercase = "abcdefghijkmnopqrstuvwxyz"
    public static let easyUppercase = "ABCDEFGHJKLMNPQRTUVWXY"
    public static let easyDigits = "346789"
    public static let easySymbols = "+-=_@#$%^&<>/~\\?*"
    public static let pronounceableSymbols = "@&(#!|$+"

    public enum GenError: Error, Equatable { case noCharacterClasses, invalidLength }

    /// - Parameter databaseSymbols: the database's DefaultSymbols preference,
    ///   used when the policy has no symbol set of its own.
    public static func generate(_ policy: PasswordPolicy, databaseSymbols: String = "") throws -> String {
        let f = policy.flags
        let length = policy.length
        guard length > 0 else { throw GenError.invalidLength }
        let lower = f.contains(.lowercase), upper = f.contains(.uppercase)
        let digits = f.contains(.digits), symbols = f.contains(.symbols)
        let hex = f.contains(.hexDigits), pron = f.contains(.pronounceable)
        guard lower || upper || digits || symbols || hex || pron else { throw GenError.noCharacterClasses }

        if pron { return pronounceable(length: length, lower: lower, upper: upper, digits: digits, symbols: symbols) }

        let easy = f.contains(.easyVision)
        if hex { return String((0..<length).map { _ in Array(stdHexDigits)[SecureRandom.uniform(16)] }) }

        let symSet: String
        if easy { symSet = policy.symbols.isEmpty ? easySymbols : policy.symbols }
        else { symSet = !policy.symbols.isEmpty ? policy.symbols : (databaseSymbols.isEmpty ? stdSymbols : databaseSymbols) }

        var pools: [(chars: [Character], min: Int)] = []
        if lower { pools.append((Array(easy ? easyLowercase : stdLowercase), policy.minLowercase)) }
        if upper { pools.append((Array(easy ? easyUppercase : stdUppercase), policy.minUppercase)) }
        if digits { pools.append((Array(easy ? easyDigits : stdDigits), policy.minDigits)) }
        if symbols, !symSet.isEmpty { pools.append((Array(symSet), policy.minSymbols)) }
        guard !pools.isEmpty else { throw GenError.noCharacterClasses }

        // Satisfy minimums (largest first, as upstream), then fill from the union.
        var out = [Character]()
        for p in pools.sorted(by: { $0.min > $1.min }) {
            for _ in 0..<p.min where out.count < length { out.append(p.chars[SecureRandom.uniform(p.chars.count)]) }
        }
        let all = pools.flatMap(\.chars)
        while out.count < length { out.append(all[SecureRandom.uniform(all.count)]) }
        // Fisher–Yates with a CSPRNG
        for i in stride(from: out.count - 1, to: 0, by: -1) { out.swapAt(i, SecureRandom.uniform(i + 1)) }
        return String(out)
    }

    private static let leets: [(num: Character?, sym: Character?)] = [
        ("4", "@"), ("8", "&"), (nil, "("), (nil, nil), ("3", nil), (nil, nil), ("6", nil), (nil, "#"),
        ("1", "!"), (nil, nil), (nil, nil), ("1", "|"), (nil, nil), (nil, nil), ("0", nil), (nil, nil),
        (nil, nil), (nil, nil), ("5", "$"), ("7", "+"), (nil, nil), (nil, nil), (nil, nil), (nil, nil),
        (nil, nil), ("2", nil),
    ]

    /// gpw-style random walk over trigram frequencies, then "leet" substitution and case.
    static func pronounceable(length: Int, lower: Bool, upper: Bool, digits: Bool, symbols: Bool) -> String {
        var pw = [Int]() // letters 0...25
        // Random walk; a dead end (no continuation in the table) restarts the walk so the
        // requested length is always met.
        for _ in 0..<1000 {
            pw = []
            var ranno = SecureRandom.uniform(Trigrams.sigma + 1), sum = 0
            outer: for a in 0..<26 { for b in 0..<26 { for c in 0..<26 {
                sum += Trigrams.freq(a, b, c)
                if sum > ranno { pw = [a, b, c]; break outer }
            } } }
            if pw.isEmpty { continue }
            var dead = false
            while pw.count < length {
                let a = pw[pw.count - 2], b = pw[pw.count - 1]
                var total = 0
                for c in 0..<26 { total += Trigrams.freq(a, b, c) }
                if total == 0 { dead = true; break }
                ranno = SecureRandom.uniform(total); sum = 0
                for c in 0..<26 {
                    sum += Trigrams.freq(a, b, c)
                    if sum > ranno { pw.append(c); break }
                }
            }
            if !dead { break }
        }
        while pw.count < length { pw.append(SecureRandom.uniform(26)) } // unreachable in practice
        var chars = pw.prefix(length).map { Character(Unicode.Scalar(UInt8(97 + $0))) }
        if digits || symbols {
            var sc = chars.indices.filter { i in
                let l = leets[Int(chars[i].asciiValue! - 97)]
                return (digits && l.num != nil) || (symbols && l.sym != nil)
            }
            if !sc.isEmpty {
                let rn = SecureRandom.uniform(max(sc.count - 1, 1)) / 2 + 1
                for i in stride(from: sc.count - 1, to: 0, by: -1) { sc.swapAt(i, SecureRandom.uniform(i + 1)) }
                for i in sc.prefix(rn) {
                    let l = leets[Int(chars[i].asciiValue! - 97)]
                    var d = digits ? l.num : nil
                    let s = symbols ? l.sym : nil
                    if d != nil && s != nil && SecureRandom.uniform(2) == 1 { d = nil }
                    chars[i] = d ?? s!
                }
            }
        }
        if !lower && upper {
            chars = chars.map { $0.isLetter ? Character($0.uppercased()) : $0 }
        } else if lower && upper {
            chars = chars.map { $0.isLetter && SecureRandom.uniform(2) == 1 ? Character($0.uppercased()) : $0 }
        }
        return String(chars)
    }

    /// Upstream CheckMasterPassword: >= 12 chars, or >= 8 with upper, lower and digit/other.
    public static func isAcceptableMasterPassword(_ p: String) -> Bool {
        if p.count >= 12 { return true }
        if p.count < 8 { return false }
        var uc = false, lc = false, other = false
        for c in p { if c.isLowercase { lc = true } else if c.isUppercase { uc = true } else { other = true } }
        return uc && lc && other
    }

    /// Upstream CalculatePasswordStrength: entropy bits capped at 100.
    public static func strength(_ p: String) -> Double {
        guard !p.isEmpty else { return 0 }
        var lo = false, up = false, dg = false, sp = false
        for c in p { if c.isLowercase { lo = true } else if c.isUppercase { up = true } else if c.isNumber { dg = true } else { sp = true } }
        let pool = (lo ? 26 : 0) + (up ? 26 : 0) + (dg ? 10 : 0) + (sp ? 32 : 0)
        return min(100, Double(p.count) * log2(Double(pool)))
    }
}
