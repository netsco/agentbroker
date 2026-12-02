// "Enter characters 2, 5 and 9 of your password": picks characters by position (1-based, as
// banks ask) without showing the rest.

import Foundation

public enum PasswordCharacters {
    /// Positions from what the site asked, in the order given: "2 5 9", "2, 5 and 9",
    /// "2nd, 5th & 9th", "#3 #7". Anything that isn't a whole number from 1 to 999 is ignored.
    public static func positions(_ text: String) -> [Int] {
        var out: [Int] = [], digits = ""
        func flush() {
            if let n = Int(digits), (1...999).contains(n) { out.append(n) }
            digits = ""
        }
        for c in text {
            if c.isASCII, c.isNumber { digits.append(c) } else { flush() }
        }
        flush()
        return out
    }

    /// The character at each position, or nil where the password is too short. Positions count
    /// user-perceived characters (an accented letter or emoji is one).
    public static func pick(_ password: String, at positions: [Int]) -> [(position: Int, character: String?)] {
        let chars = Array(password)
        return positions.map { p in (p, p <= chars.count ? String(chars[p - 1]) : nil) }
    }

    /// Spoken-style name for a character that's hard to read on its own (space, O/0, l/1/I).
    public static func describe(_ c: String) -> String? {
        switch c {
        case " ": return "space"
        case "0": return "zero"
        case "O": return "capital O"
        case "o": return "small o"
        case "1": return "one"
        case "l": return "small L"
        case "I": return "capital I"
        case "|": return "vertical bar"
        default:
            guard let s = c.unicodeScalars.first, c.unicodeScalars.count == 1 else { return nil }
            if CharacterSet.letters.contains(s) { return c == c.uppercased() ? "capital \(c)" : "small \(c)" }
            return nil
        }
    }
}
