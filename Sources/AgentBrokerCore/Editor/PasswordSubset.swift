// Port of upstream CPasswordSubsetDlg::GetSubsetInfo (src/ui/Windows/PasswordSubsetDlg.cpp).
import Foundation

/// "Show a subset of the Password": positions separated by spaces, commas or
/// semicolons; negative positions count from the end (-1 is the last
/// character); "*" inserts the whole password.
public enum PasswordSubset {
    public enum Problem: Equatable, Sendable {
        /// Upstream IDS_SUBSETINDEXTOOBIG ("Index points after the end of the password").
        case indexTooBig
        /// Upstream IDS_SUBSETINDEXTOOSMALL ("Index points before the start of the password").
        case indexTooSmall
        /// A token that isn't a non-zero integer or "*". Upstream's key filter
        /// stops these being typed; a pasted or edited field can still contain them.
        case invalid
    }

    public struct Result: Equatable, Sendable {
        /// The selected characters, in the order given.
        public var characters: [Character]
        /// Set when parsing stopped early (an error, or a trailing token that
        /// was skipped because no separator followed it).
        public var incomplete: Bool
        public var problem: Problem?
        /// Character offsets (in `positions`) of the offending token.
        public var problemRange: Range<Int>?

        public var subset: String { String(characters) }
        /// Upstream's display form: each character followed by a space.
        public var spaced: String { characters.map { "\($0) " }.joined() }
    }

    public static let separators: Set<Character> = [" ", ",", ";"]

    /// - Parameter requireTrailingSeparator: upstream ignores the last token
    ///   until a separator follows it (it evaluates on each separator key).
    ///   Pass false to evaluate the last token as typed.
    public static func evaluate(_ positions: String, password: String, requireTrailingSeparator: Bool = false) -> Result {
        let pw = Array(password)
        let chars = Array(positions)
        var out = Result(characters: [], incomplete: false, problem: nil, problemRange: nil)
        var i = 0
        while i < chars.count {
            if separators.contains(chars[i]) { i += 1; continue }
            let start = i
            while i < chars.count, !separators.contains(chars[i]) { i += 1 }
            let token = String(chars[start..<i])
            let isLast = i == chars.count
            if token == "*" { out.characters += pw; continue }
            if token == "-" && isLast { out.incomplete = true; break } // still typing a negative position
            guard let n = Int(token), n != 0 else {
                out.problem = .invalid; out.problemRange = start..<i; out.incomplete = true
                return out
            }
            if abs(n) > pw.count {
                out.problem = n > 0 ? .indexTooBig : .indexTooSmall
                out.problemRange = start..<i; out.incomplete = true
                return out
            }
            if isLast && requireTrailingSeparator { out.incomplete = true; break }
            out.characters.append(pw[n > 0 ? n - 1 : pw.count + n])
        }
        return out
    }
}
