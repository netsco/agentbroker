import Foundation

/// Port of upstream core/Match.{h,cpp} (namespace PWSMatch).
public enum PWSMatchRule: Int, CaseIterable, Sendable, Hashable {
    case invalid = 0
    case equals, notEqual, active, inactive, present, notPresent, set, notSet, `is`, isNot
    case begins, notBegin, ends, notEnd, contains, notContain, containsAny, notContainsAny, containsAll, notContainsAll
    case between, lessThan, lessOrEqual, greaterThan, greaterOrEqual, before, after, expired, willExpire

    /// XML mnemonic (PWSMatch::GetRuleString).
    public var mnemonic: String {
        switch self {
        case .invalid: "  "
        case .equals: "EQ"; case .notEqual: "NE"; case .active: "AC"; case .inactive: "IA"
        case .present: "PR"; case .notPresent: "NP"; case .set: "SE"; case .notSet: "NS"
        case .is: "IS"; case .isNot: "NI"; case .begins: "BE"; case .notBegin: "NB"
        case .ends: "EN"; case .notEnd: "ND"; case .contains: "CO"; case .notContain: "NC"
        case .containsAny: "CY"; case .notContainsAny: "NY"; case .containsAll: "CA"; case .notContainsAll: "NA"
        case .between: "BT"; case .lessThan: "LT"; case .lessOrEqual: "LE"; case .greaterThan: "GT"
        case .greaterOrEqual: "GE"; case .before: "BF"; case .after: "AF"; case .expired: "EX"; case .willExpire: "WX"
        }
    }

    public init?(mnemonic: String) {
        guard let r = PWSMatchRule.allCases.first(where: { $0.mnemonic == mnemonic }) else { return nil }
        self = r
    }

    /// Upstream English label (core.rc2 IDSC_EQUALS etc.).
    public var label: String {
        switch self {
        case .invalid: "Invalid"
        case .equals: "equals"; case .notEqual: "does not equal"; case .active: "is active"; case .inactive: "is inactive"
        case .present: "is present"; case .notPresent: "is not present"; case .set: "is set"; case .notSet: "is not set"
        case .is: "is"; case .isNot: "is not"; case .begins: "begins with"; case .notBegin: "does not begin with"
        case .ends: "ends with"; case .notEnd: "does not end with"; case .contains: "contains"; case .notContain: "does not contain"
        case .containsAny: "contains any of"; case .notContainsAny: "does not contain any of"
        case .containsAll: "contains all of"; case .notContainsAll: "does not contain all of"
        case .between: "between"; case .lessThan: "less than"; case .lessOrEqual: "less than or equal to"
        case .greaterThan: "greater than"; case .greaterOrEqual: "greater than or equal to"
        case .before: "before"; case .after: "after"; case .expired: "has expired"; case .willExpire: "will expire"
        }
    }

    /// Rules offered for string fields (FilterStringDlg / Advanced subset).
    public static let stringRules: [PWSMatchRule] = [.equals, .notEqual, .begins, .notBegin, .ends, .notEnd,
                                                  .contains, .notContain, .containsAny, .notContainsAny, .containsAll, .notContainsAll]
}

public enum PWSMatchType: Int, Sendable, Hashable {
    case invalid = 0, string, password, integer, date, bool, pwHistory, policy, entryType, dca, shiftDCA
    case entryStatus, entrySize, attachment, mediaType
}

public enum PWSMatch {
    /// String match. `caseSensitive` is upstream's negative function value.
    public static func match(_ value: String, _ object: String, _ rule: PWSMatchRule, caseSensitive: Bool) -> Bool {
        let v = Array(value.unicodeScalars), o = Array(object.unicodeScalars)
        let vl = Array(value.lowercased().unicodeScalars), ol = Array(object.lowercased().unicodeScalars)
        let a = caseSensitive ? v : vl, b = caseSensitive ? o : ol
        func eqNoCase(_ x: [Unicode.Scalar], _ y: [Unicode.Scalar]) -> Bool {
            caseSensitive ? x == y : String(String.UnicodeScalarView(x)).caseInsensitiveCompare(String(String.UnicodeScalarView(y))) == .orderedSame
        }
        func has(_ c: Unicode.Scalar) -> Bool { b.contains(c) }
        func find(_ needle: [Unicode.Scalar], in hay: [Unicode.Scalar]) -> Bool {
            if needle.isEmpty { return true }
            guard needle.count <= hay.count else { return false }
            for i in 0...(hay.count - needle.count) where Array(hay[i..<(i + needle.count)]) == needle { return true }
            return false
        }
        switch rule {
        case .equals: return o.count == v.count && eqNoCase(o, v)
        case .notEqual: return !eqNoCase(o, v)
        case .begins: return o.count >= v.count ? eqNoCase(v, Array(o[0..<v.count])) : false
        case .notBegin: return o.count >= v.count ? !eqNoCase(v, Array(o[0..<v.count])) : true
        // Upstream requires the object to be strictly longer than the value.
        case .ends: return o.count > v.count ? eqNoCase(v, Array(o[(o.count - v.count)...])) : false
        case .notEnd: return o.count > v.count ? !eqNoCase(v, Array(o[(o.count - v.count)...])) : true
        case .contains: return find(a, in: b)
        case .notContain: return !find(a, in: b)
        case .containsAny: return a.contains(where: has)
        case .notContainsAny: return !a.contains(where: has)
        case .containsAll: return a.allSatisfy(has)
        // Upstream implements "does not contain all of" exactly as "does not contain any of".
        case .notContainsAll: return !a.contains(where: has)
        default: return true
        }
    }

    /// PWSMatch::Match(bool, function).
    public static func match(_ value: Bool, _ rule: PWSMatchRule) -> Bool {
        value ? [.equals, .active, .present, .is].contains(rule)
              : [.notEqual, .inactive, .notPresent, .isNot].contains(rule)
    }

    /// PWSMatch::Match<T>(v1, v2, value, function).
    public static func match<T: Comparable>(_ v1: T, _ v2: T, _ value: T, _ rule: PWSMatchRule) -> Bool {
        switch rule {
        case .equals: value == v1
        case .notEqual: value != v1
        case .between: value >= v1 && value <= v2
        case .lessThan, .before: value < v1
        case .lessOrEqual: value <= v1
        case .greaterThan, .after: value > v1
        case .greaterOrEqual: value >= v1
        default: false
        }
    }
}
