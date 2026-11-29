// Port of upstream PWScore::ParseAliasPassword / CheckAliasValidity
// (src/core/CoreAlias.cpp) and GetUniqueBase (src/core/PWScore.cpp).
//
// In the Add/Edit dialog, a password of the form [title], [group:title] /
// [title:user], or [group:title:user] makes the entry an alias of the entry
// it names. The file stores aliases as "[[uuid]]" (Entry.makeAlias).
import Foundation

public enum AliasSyntax {
    public struct Parsed: Equatable, Sendable {
        /// Number of colon-separated elements (1, 2 or 3).
        public var elements: Int
        public var group: String
        public var title: String
        public var user: String
        /// The matched entry, if exactly one was found.
        public var target: UUID?
        /// Several entries matched [x] or [x:y].
        public var multiple: Bool
    }

    public enum Problem: Equatable, Sendable {
        /// IDSC_ALIASCANTREFERTOITSELF
        case selfReference
        /// IDSC_BASEISALIAS: the target is an alias, a shortcut or a shortcut base.
        case targetNotNormal(group: String, title: String, user: String)
        /// IDSC_ALIASNOTFOUND0A / 0B: [t] matched several / no entries.
        case titleNotFound(title: String, multiple: Bool)
        /// IDSC_ALIASNOTFOUND1A / 1B: [x:y] matched several / no entries.
        case twoNotFound(first: String, second: String, multiple: Bool)
        /// IDSC_ALIASNOTFOUND2A / 2B / 2C / 0B: [g:t:u] variants not found.
        case threeNotFound(group: String, title: String, user: String)

        /// Upstream offers Yes ("continue with this password") / No for not-found problems.
        public var allowsLiteral: Bool {
            switch self {
            case .selfReference, .targetNotNormal: false
            default: true
            }
        }
    }

    /// The "[g:t:u]" text upstream shows in place of an alias's password.
    public static func reference(to e: Entry) -> String { "[\(e.group):\(e.title):\(e.username)]" }

    /// Returns nil when `password` is not in alias format.
    public static func parse(_ password: String, in entries: [Entry]) -> Parsed? {
        guard password.count >= 2, password.first == "[", password.last == "]" else { return nil }
        let colons = password.filter { $0 == ":" }.count
        guard colons <= 2 else { return nil }
        let inner = String(password.dropFirst().dropLast())
        var p = Parsed(elements: colons + 1, group: "", title: "", user: "", target: nil, multiple: false)
        switch colons {
        case 0:
            p.title = inner
            let m = entries.filter { $0.title == inner }
            p.multiple = m.count > 1
            if m.count == 1 { p.target = m[0].uuid; p.group = m[0].group; p.user = m[0].username }
        case 1:
            let parts = inner.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
            p.group = parts[0]; p.title = parts[1]
            let m = entries.filter { ($0.group == parts[0] && $0.title == parts[1]) || ($0.title == parts[0] && $0.username == parts[1]) }
            p.multiple = m.count > 1
            if m.count == 1 { p.target = m[0].uuid; p.group = m[0].group; p.title = m[0].title; p.user = m[0].username }
        default:
            let parts = inner.split(separator: ":", maxSplits: 2, omittingEmptySubsequences: false).map(String.init)
            p.group = parts[0]; p.title = parts[1]; p.user = parts[2]
            p.target = entries.first { $0.group == parts[0] && $0.title == parts[1] && $0.username == parts[2] }?.uuid
        }
        return p
    }

    /// CheckAliasValidity. `self*` are the edited entry's group, title and user.
    /// Returns nil when the alias is acceptable. A parse with no target and no
    /// problem (upstream's "[g::u]" case) means: treat the password literally.
    public static func check(_ p: Parsed, in db: PasswordDatabase, selfGroup: String, selfTitle: String, selfUser: String) -> Problem? {
        if p.group == selfGroup && p.title == selfTitle && p.user == selfUser { return .selfReference }
        if let t = p.target, let target = db.entry(t) {
            let normal: Bool
            switch target.kind {
            case .normal:
                // ET_SHORTCUTBASE is not an acceptable alias target.
                normal = !db.dependents(of: t).contains { if case .shortcut = $0.kind { true } else { false } }
            case .alias, .shortcut: normal = false
            }
            return normal ? nil : .targetNotNormal(group: p.group, title: p.title, user: p.user)
        }
        switch p.elements {
        case 1: return .titleNotFound(title: p.title, multiple: p.multiple)
        case 2: return .twoNotFound(first: p.group, second: p.title, multiple: p.multiple)
        default:
            if p.title.isEmpty { return nil } // upstream sets IDSC_BASEHASNOTITLE but still returns "valid"
            return .threeNotFound(group: p.group, title: p.title, user: p.user)
        }
    }
}
