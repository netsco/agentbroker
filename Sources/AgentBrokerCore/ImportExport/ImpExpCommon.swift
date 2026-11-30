// Shared pieces of upstream's import/export (CoreImpExp.cpp, ItemData.cpp,
// VerifyFormat.cpp, PWHistory.cpp, Match.cpp, Util.cpp): field names, field
// selection, subset rules, upstream time formats, history strings, keyboard
// shortcuts and the report text. Everything works on Unicode scalars, which
// is what upstream's wchar_t strings are on macOS.

import Foundation

// MARK: - Field codes and names

/// Upstream CItemData::FieldType codes used by import/export, in addition to `FieldType`.
public enum ImpExpField {
    public static let groupTitle: UInt8 = 0x00
    public static let uuid: UInt8 = 0x01
    public static let reserved: UInt8 = 0x0b
    /// Sentinel for unrecognised import columns (upstream CItem::UNKNOWNFIELDS).
    static let unknown: UInt8 = 0xfe

    /// Upstream CItemData::FieldName (the English UI strings in core.rc2).
    public static func fieldName(_ ft: UInt8) -> String {
        switch ft {
        case groupTitle: "Group/Title"
        case uuid: "UUID"
        case FieldType.group: "Group"
        case FieldType.title: "Title"
        case FieldType.user: "Username"
        case FieldType.notes: "Notes"
        case FieldType.password: "Password"
        case FieldType.twoFactorKey: "Two Factor Key"
        case FieldType.totpConfig: "Authentication Code Config"
        case FieldType.totpStartTime: "Authentication Code Start Time"
        case FieldType.totpTimeStep: "Authentication Code Time Step"
        case FieldType.totpLength: "Authentication Code Length"
        case FieldType.ctime: "Created Time"
        case FieldType.pmtime: "Password Modified Time"
        case FieldType.atime: "Last Access Time"
        case FieldType.xtime: "Password Expiry Date"
        case FieldType.rmtime: "Record Modified Time"
        case FieldType.url: "URL"
        case FieldType.autotype: "AutoType"
        case FieldType.pwHistory: "History"
        case FieldType.policy: "Password Policy"
        case FieldType.xtimeInterval: "Password Expiry Interval"
        case FieldType.runCommand: "Run Command"
        case FieldType.dca: "DCA"
        case FieldType.shiftDCA: "Shift+DCA"
        case FieldType.email: "e-mail"
        case FieldType.protected: "Protected"
        case FieldType.symbols: "Symbols"
        case FieldType.policyName: "Password Policy Name"
        case FieldType.kbShortcut: "Keyboard Shortcut"
        case FieldType.customText: "Custom Fields"
        default: ""
        }
    }

    /// Upstream CItemData::EngFieldName (untranslated names).
    public static func engFieldName(_ ft: UInt8) -> String {
        switch ft {
        case FieldType.totpConfig: "TOTP Config"
        case FieldType.totpStartTime: "TOTP Start Time"
        case FieldType.totpTimeStep: "TOTP Time Step"
        case FieldType.totpLength: "TOTP Length"
        case unknown: "Unknown"
        default: fieldName(ft)
        }
    }

    /// Upstream GetXmlFieldName: English name, lower case, without spaces.
    static func xmlName(_ ft: UInt8) -> String {
        String(engFieldName(ft).filter { !$0.isWhitespace }).lowercased()
    }

    /// Every field upstream's FieldBits can carry that export knows about.
    public static let exportable: [UInt8] = [
        groupTitle, uuid, FieldType.group, FieldType.title, FieldType.user, FieldType.notes, FieldType.password,
        FieldType.ctime, FieldType.pmtime, FieldType.atime, FieldType.xtime, reserved, FieldType.rmtime,
        FieldType.url, FieldType.autotype, FieldType.pwHistory, FieldType.policy, FieldType.xtimeInterval,
        FieldType.runCommand, FieldType.dca, FieldType.email, FieldType.protected, FieldType.symbols,
        FieldType.shiftDCA, FieldType.policyName, FieldType.kbShortcut, FieldType.twoFactorKey,
        FieldType.totpConfig, FieldType.totpLength, FieldType.totpTimeStep, FieldType.totpStartTime,
        FieldType.customText,
    ]
}

/// The fields to export (upstream CItemData::FieldBits). `all` is upstream's
/// "every bit set", which selects the fixed full header and full records.
public struct ExportFields: Equatable, Sendable {
    public private(set) var isAll: Bool
    public private(set) var selected: Set<UInt8>

    public static let all = ExportFields(isAll: true, selected: [])

    private init(isAll: Bool, selected: Set<UInt8>) { self.isAll = isAll; self.selected = selected }

    /// A subset. As upstream's Advanced dialog does, Group/Title, UUID and
    /// the reserved bit are always added.
    public init(_ fields: Set<UInt8>) {
        isAll = false
        selected = fields.union([ImpExpField.groupTitle, ImpExpField.uuid, ImpExpField.reserved])
    }

    public func has(_ ft: UInt8) -> Bool { isAll || selected.contains(ft) }
    public var isEmpty: Bool { !isAll && selected.subtracting([ImpExpField.groupTitle, ImpExpField.uuid, ImpExpField.reserved]).isEmpty }
}

// MARK: - Subset rule (WritePlaintextFile / WriteXMLFile "subgroup")

/// String match rules of PWSMatch, with upstream's raw values.
public enum MatchRule: Int, CaseIterable, Sendable {
    case equals = 1, notEqual = 2, begins = 11, notBegin = 12, ends = 13, notEnd = 14
    case contains = 15, notContain = 16, containsAny = 17, notContainsAny = 18, containsAll = 19, notContainsAll = 20

    /// Upstream IDSC_* text, in the order the Advanced dialog lists them.
    public var englishName: String {
        switch self {
        case .equals: "equals"
        case .notEqual: "does not equal"
        case .begins: "begins with"
        case .notBegin: "does not begin with"
        case .ends: "ends with"
        case .notEnd: "does not end with"
        case .contains: "contains"
        case .notContain: "does not contain"
        case .containsAny: "contains any of"
        case .notContainsAny: "does not contain any of"
        case .containsAll: "contains all of"
        case .notContainsAll: "does not contain all of"
        }
    }
}

/// "Restrict to a subset of entries: where <field> <rule> <text>".
public struct EntrySubset: Equatable, Sendable {
    /// GROUP, GROUPTITLE (0), TITLE, USER, URL or NOTES (the Advanced dialog's choices).
    public var field: UInt8
    public var rule: MatchRule
    public var text: String
    public var caseSensitive: Bool

    public init(field: UInt8, rule: MatchRule, text: String, caseSensitive: Bool) {
        self.field = field; self.rule = rule; self.text = text; self.caseSensitive = caseSensitive
    }

    /// Upstream's signed function code (negative = case sensitive).
    public var function: Int { caseSensitive ? -rule.rawValue : rule.rawValue }

    /// The fields the dialog offers, in its (unsorted) order.
    public static let fields: [UInt8] = [FieldType.group, ImpExpField.groupTitle, FieldType.title,
                                         FieldType.user, FieldType.url, FieldType.notes]

    /// CItemData::Matches(string, object, function).
    public func matches(_ e: Entry) -> Bool {
        let obj: String
        switch field {
        case ImpExpField.groupTitle: obj = e.group + "." + e.title
        case FieldType.customText:
            return e.customFields.contains { Self.match(text, $0.name, rule, caseSensitive) || Self.match(text, $0.value, rule, caseSensitive) }
        default: obj = e.text(field)
        }
        return Self.match(text, obj, rule, caseSensitive)
    }

    /// PWSMatch::Match(value, object, function).
    static func match(_ value: String, _ object: String, _ rule: MatchRule, _ cs: Bool) -> Bool {
        let v = Array(value.unicodeScalars), o = Array(object.unicodeScalars)
        let vl = v.map(lowerScalar), ol = o.map(lowerScalar)
        let V = cs ? v : vl, O = cs ? o : ol
        func find(_ hay: [Unicode.Scalar], _ needle: [Unicode.Scalar]) -> Bool {
            if needle.isEmpty { return true }
            guard hay.count >= needle.count else { return false }
            for i in 0...(hay.count - needle.count) where Array(hay[i..<(i + needle.count)]) == needle { return true }
            return false
        }
        switch rule {
        case .equals: return o.count == v.count && O == V
        case .notEqual: return O != V
        case .begins: return o.count >= v.count && Array(O.prefix(v.count)) == V
        case .notBegin: return o.count >= v.count ? Array(O.prefix(v.count)) != V : true
        case .ends: return o.count > v.count && Array(O.suffix(v.count)) == V
        case .notEnd: return o.count > v.count ? Array(O.suffix(v.count)) != V : true
        case .contains: return find(O, V)
        case .notContain: return !find(O, V)
        case .containsAny: return V.contains { O.contains($0) }
        case .notContainsAny: return !V.contains { O.contains($0) }
        case .containsAll: return V.allSatisfy { O.contains($0) }
        case .notContainsAll: return !V.allSatisfy { O.contains($0) }
        }
    }

    static func lowerScalar(_ s: Unicode.Scalar) -> Unicode.Scalar {
        let m = s.properties.lowercaseMapping.unicodeScalars
        return m.count == 1 ? m.first! : s
    }
}

// MARK: - Upstream time formats (PWSUtil::ConvertToDateTimeString, VerifyFormat.cpp)

public enum PWSTime {
    enum Format { case exportImport, xml, asc }

    static func tm(_ t: Int64, utc: Bool) -> tm? {
        var tt = time_t(t), out = Darwin.tm()
        let r = utc ? gmtime_r(&tt, &out) : localtime_r(&tt, &out)
        return r == nil ? nil : out
    }

    /// ConvertToDateTimeString. t == 0 (unless convertEpoch) gives "" (XML: the 1970 marker; ASC: "Unknown").
    static func format(_ t: Int64, _ f: Format, utc: Bool = false, convertEpoch: Bool = false) -> String {
        guard t != 0 || convertEpoch, var st = tm(t, utc: utc) else {
            switch f { case .xml: return "1970-01-01T00:00:00"; case .asc: return "Unknown"; case .exportImport: return "" }
        }
        var buf = [CChar](repeating: 0, count: 80)
        switch f {
        case .exportImport: strftime(&buf, 80, "%Y/%m/%d %H:%M:%S", &st)
        case .xml: strftime(&buf, 80, "%Y-%m-%dT%H:%M:%S", &st)
        case .asc: _ = asctime_r(&st, &buf)
        }
        return String(decoding: buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    static func verifyDT(_ y: Int, _ mon: Int, _ d: Int, _ h: Int, _ mi: Int, _ s: Int) -> Bool {
        let ml = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
        guard (1970...2038).contains(y), (1...12).contains(mon), d >= 1 else { return false }
        if mon == 2 && y % 4 == 0 { if d > 29 { return false } } else if d > ml[mon - 1] { return false }
        return (0...23).contains(h) && (0...59).contains(mi) && (0...59).contains(s)
    }

    static func make(_ y: Int, _ mon: Int, _ d: Int, _ h: Int, _ mi: Int, _ s: Int, utc: Bool) -> (Int64, Int) {
        var st = Darwin.tm()
        st.tm_year = Int32(y - 1900); st.tm_mon = Int32(mon - 1); st.tm_mday = Int32(d)
        st.tm_hour = Int32(h); st.tm_min = Int32(mi); st.tm_sec = Int32(s); st.tm_isdst = -1
        let t = utc ? timegm(&st) : mktime(&st)
        return (Int64(t), Int(st.tm_wday) + 1)
    }

    private static func digits(_ c: [Unicode.Scalar], _ idx: [Int]) -> Bool {
        idx.allSatisfy { $0 < c.count && ("0"..."9").contains(c[$0]) }
    }
    private static func num(_ c: [Unicode.Scalar], _ a: Int, _ n: Int) -> Int {
        Int(String(String.UnicodeScalarView(c[a..<(a + n)]))) ?? 0
    }

    /// VerifyImportDateTimeString: "yyyy/mm/dd hh:mm:ss" (or 'T' at 10).
    static func parseImport(_ s: String, utc: Bool = false) -> Int64? {
        let c = Array(s.unicodeScalars)
        guard c.count == 19, c[4] == "/", c[7] == "/", c[10] == " " || c[10] == "T", c[13] == ":", c[16] == ":",
              digits(c, [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18]) else { return nil }
        let y = num(c, 0, 4), mo = num(c, 5, 2), d = num(c, 8, 2), h = num(c, 11, 2), mi = num(c, 14, 2), se = num(c, 17, 2)
        guard verifyDT(y, mo, d, h, mi, se) else { return nil }
        if y == 1970 && mo == 1 && d == 1 { return 0 }
        return make(y, mo, d, h, mi, se, utc: utc).0
    }

    /// VerifyXMLDateTimeString: "yyyy-mm-ddThh:mm:ss" with optional "Z" or "±hh:mm".
    static func parseXML(_ s: String, utc: Bool = false) -> Int64? {
        let c = Array(s.unicodeScalars)
        guard c.count >= 19, c[4] == "-", c[7] == "-", c[10] == "T", c[13] == ":", c[16] == ":" else { return nil }
        var nd = 14
        switch c.count {
        case 19: break
        case 20: guard c[19] == "Z" else { return nil }
        case 25:
            guard c[22] == ":" || c[19] == "+" || c[19] == "-" else { return nil }
            nd = 18
        default: return nil
        }
        let idx = [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18, 20, 21, 23, 24]
        guard digits(c, Array(idx.prefix(nd))) else { return nil }
        let y = num(c, 0, 4), mo = num(c, 5, 2), d = num(c, 8, 2), h = num(c, 11, 2), mi = num(c, 14, 2), se = num(c, 17, 2)
        var tzh = 0, tzm = 0
        if c.count == 25 {
            tzh = num(c, 20, 2) * (c[19] == "-" ? -1 : 1); tzm = num(c, 23, 2)
            if tzm > 59 || abs(tzh) > 14 || (abs(tzh) == 14 && tzm != 0) { tzh = 0; tzm = 0 }
        }
        guard verifyDT(y, mo, d, h, mi, se) else { return nil }
        if y == 1970 && mo == 1 && d == 1 { return 0 }
        var t = make(y, mo, d, h, mi, se, utc: utc).0
        if !utc && (tzh != 0 || tzm != 0) { t -= Int64((tzh * 60 + tzm) * 60) }
        return t
    }

    /// VerifyASCDateTimeString: "ddd MMM dd hh:mm:ss yyyy" (asctime).
    static func parseASC(_ s: String, utc: Bool = false) -> Int64? {
        let c = Array(s.unicodeScalars)
        guard c.count == 24, c[13] == ":", c[16] == ":" else { return nil }
        for i in [8, 9, 11, 12, 14, 15, 17, 18, 20, 21, 22, 23] {
            if i == 8 && c[i] == " " { continue }
            guard ("0"..."9").contains(c[i]) else { return nil }
        }
        let parts = s.split(separator: " ", omittingEmptySubsequences: true).map(String.init)
        guard parts.count == 5 else { return nil }
        let months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
        let days = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"]
        guard let mi = months.firstIndex(of: parts[1]), let dd = Int(parts[2]), let y = Int(parts[4]) else { return nil }
        let hms = parts[3].split(separator: ":").compactMap { Int($0) }
        guard hms.count == 3 else { return nil }
        let mo = mi + 1
        guard verifyDT(y, mo, dd, hms[0], hms[1], hms[2]) else { return nil }
        if y == 1970 && mo == 1 && dd == 1 { return 0 }
        let (t, dow) = make(y, mo, dd, hms[0], hms[1], hms[2], utc: utc)
        guard let di = days.firstIndex(of: parts[0]), di + 1 == dow else { return nil }
        return t
    }

    /// CItemData::SetTime(string): "" is 0, "now" is now, else import/XML/asctime forms. nil = invalid.
    static func parseAny(_ s: String, utc: Bool = false, now: Date = Date()) -> Int64? {
        if s.isEmpty { return 0 }
        if s == "now" { return Int64(now.timeIntervalSince1970) }
        let t = parseImport(s, utc: utc) ?? parseXML(s, utc: utc) ?? parseASC(s, utc: utc)
        guard let t, t != -1 else { return nil }
        return t
    }

    /// PWSUtil::GetTimeStamp(true): "yyyy/mm/dd hh:mm:ss" local.
    static func stamp(_ d: Date) -> String { format(Int64(d.timeIntervalSince1970), .exportImport, convertEpoch: true) }
}

// MARK: - Raw field helpers on Entry

extension Entry {
    func timeT(_ ft: UInt8) -> Int64 { raw(ft).flatMap(decodeTime) ?? 0 }
    mutating func setTimeT(_ ft: UInt8, _ t: Int64) {
        if t == 0 { setRaw(ft, nil) } else {
            var b = [UInt8](); appendUInt32(&b, UInt32(truncatingIfNeeded: t)); setRaw(ft, Data(b))
        }
    }
    /// The stored interval, unclamped (CItemData::GetXTimeInt).
    var rawExpiryInterval: Int {
        guard let d = raw(FieldType.xtimeInterval), d.count >= 4 else { return 0 }
        return Int(Int32(bitPattern: readUInt32(Array(d), 0)))
    }
    func byteField(_ ft: UInt8, _ def: UInt8) -> UInt8 { raw(ft)?.first ?? def }

    /// DCA / shift-DCA, -1 when absent (CItemData::GetDCA).
    func dcaValue(_ ft: UInt8) -> Int {
        guard let d = raw(ft), d.count >= 2 else { return -1 }
        return Int(Int16(bitPattern: UInt16(d[d.startIndex]) | UInt16(d[d.startIndex + 1]) << 8))
    }
    mutating func setDCAValue(_ ft: UInt8, _ v: Int) {
        if v < 0 { setRaw(ft, nil) } else { setRaw(ft, Data([UInt8(v & 0xff), UInt8((v >> 8) & 0xff)])) }
    }

    var kbShortcutValue: Int32 {
        guard let d = raw(FieldType.kbShortcut), d.count >= 4 else { return 0 }
        return Int32(bitPattern: readUInt32(Array(d), 0))
    }
    mutating func setKBShortcutValue(_ v: Int32) {
        if v == 0 { setRaw(FieldType.kbShortcut, nil) } else {
            var b = [UInt8](); appendUInt32(&b, UInt32(bitPattern: v)); setRaw(FieldType.kbShortcut, Data(b))
        }
    }
}

// MARK: - Keyboard shortcut text (CItemData::GetKBShortcut / SetKBShortcut)

enum KBShortcutText {
    static let mods: [(UInt16, String)] = [(0x01, "A"), (0x02, "C"), (0x04, "S"), (0x08, "E"), (0x10, "M"), (0x20, "W"), (0x40, "D")]

    static func string(_ v: Int32) -> String {
        guard v != 0 else { return "" }
        let vk = UInt16(UInt32(bitPattern: v) & 0xff), m = UInt16((UInt32(bitPattern: v) >> 16) & 0xffff)
        return mods.filter { m & $0.0 != 0 }.map(\.1).joined() + ":" + String(format: "%04x", vk)
    }

    static func value(_ s: String) -> Int32 {
        var m: UInt16 = 0, vk: UInt16 = 0
        let c = Array(s.unicodeScalars)
        for (i, ch) in c.enumerated() {
            if ch == ":" {
                let hex = String(String.UnicodeScalarView(c[(i + 1)..<min(i + 5, c.count)]))
                vk = UInt16(hexPrefix(hex)); break
            }
            if let mm = mods.first(where: { $0.1 == String(ch) }) { m |= mm.0 }
        }
        guard m != 0 && vk != 0 else { return 0 }
        return Int32(bitPattern: (UInt32(m) << 16) + UInt32(vk))
    }
}

/// Leading hex digits as istringstream >> hex reads them (0 if none).
func hexPrefix(_ s: String) -> Int {
    var v = 0, any = false
    for ch in s.unicodeScalars {
        guard let d = Int(String(ch), radix: 16) else { break }
        v = v * 16 + d; any = true
    }
    return any ? v : 0
}

// MARK: - Password policy string (PWPolicy, upstream field order)

/// A V3 policy as upstream's PWPolicy reads and writes it. Note the order in
/// the 19-character string: flags, length, then the minimum numbers of
/// digits, lowercase, symbols and uppercase (PWPolicy.cpp; formatV3.txt lists
/// a different order, but upstream's code is what writes files).
struct UpstreamPolicy: Equatable {
    var flags: UInt16 = 0
    var length = 0, digitMin = 0, lowerMin = 0, symbolMin = 0, upperMin = 0
    var symbols = ""

    static let lower: UInt16 = 0x8000, upper: UInt16 = 0x4000, digits: UInt16 = 0x2000, symbol: UInt16 = 0x1000
    static let hex: UInt16 = 0x0800, easy: UInt16 = 0x0400, pron: UInt16 = 0x0200

    init() {}

    /// PWPolicy(const StringX&); nil where upstream yields the empty policy.
    init?(string s: String) {
        let c = Array(s.unicodeScalars)
        guard c.count == 19 else { return nil }
        func h(_ a: Int, _ n: Int) -> Int? { Int(String(String.UnicodeScalarView(c[a..<(a + n)])), radix: 16) }
        guard let f = h(0, 4), let l = h(4, 3), let d = h(7, 3), let lo = h(10, 3), let sy = h(13, 3), let up = h(16, 3) else { return nil }
        flags = UInt16(f); length = l; digitMin = d; lowerMin = lo; symbolMin = sy; upperMin = up
        let hexOnly = flags & Self.hex != 0, other = flags & ~Self.hex != 0
        let total = (flags & Self.lower != 0 ? lowerMin : 0) + (flags & Self.upper != 0 ? upperMin : 0)
            + (flags & Self.digits != 0 ? digitMin : 0) + (flags & Self.symbol != 0 ? symbolMin : 0)
        if flags == 0 || (hexOnly && other) || length > 1024 || total > length
            || digitMin > 1024 || lowerMin > 1024 || symbolMin > 1024 || upperMin > 1024 { return nil }
    }

    init(prefs p: DatabasePreferences) {
        if p.bool("PWUseLowercase") { flags |= Self.lower }
        if p.bool("PWUseUppercase") { flags |= Self.upper }
        if p.bool("PWUseDigits") { flags |= Self.digits }
        if p.bool("PWUseSymbols") { flags |= Self.symbol }
        if p.bool("PWUseHexDigits") { flags |= Self.hex }
        if p.bool("PWUseEasyVision") { flags |= Self.easy }
        if p.bool("PWMakePronounceable") { flags |= Self.pron }
        length = p.int("PWDefaultLength"); digitMin = p.int("PWDigitMinLength"); lowerMin = p.int("PWLowercaseMinLength")
        symbolMin = p.int("PWSymbolMinLength"); upperMin = p.int("PWUppercaseMinLength"); symbols = p.string("DefaultSymbols")
    }

    var string: String {
        flags == 0 ? "" : String(format: "%04x%03x%03x%03x%03x%03x", flags, length, digitMin, lowerMin, symbolMin, upperMin)
    }

    /// PWPolicy::operator== (minimums only count for enabled classes).
    static func == (a: Self, b: Self) -> Bool {
        a.flags == b.flags && a.length == b.length
            && (a.flags & digits == 0 || a.digitMin == b.digitMin) && (a.flags & lower == 0 || a.lowerMin == b.lowerMin)
            && (a.flags & symbol == 0 || a.symbolMin == b.symbolMin) && (a.flags & upper == 0 || a.upperMin == b.upperMin)
            && a.symbols == b.symbols
    }
}

/// Named policies from the header (HDR_PSWDPOLICIES), decoded in upstream's order.
enum UpstreamNamedPolicies {
    static func decode(_ db: PasswordDatabase) -> [(String, UpstreamPolicy)] {
        guard let d = db.headerRaw(HeaderFieldType.passwordPolicies) else { return [] }
        let c = Array(String(decoding: d, as: UTF8.self).unicodeScalars)
        func str(_ a: Int, _ n: Int) -> String? { a + n <= c.count ? String(String.UnicodeScalarView(c[a..<(a + n)])) : nil }
        func hex(_ a: Int, _ n: Int) -> Int? { str(a, n).flatMap { Int($0, radix: 16) } }
        guard let num = hex(0, 2) else { return [] }
        var out = [(String, UpstreamPolicy)](), j = 2
        for _ in 0..<num {
            guard let nl = hex(j, 2), let name = str(j + 2, nl) else { break }
            j += 2 + nl
            guard let ps = str(j, 19) else { break }
            var p = UpstreamPolicy(string: ps) ?? UpstreamPolicy()
            if p.flags == 0, let f = hex(j, 4) { p.flags = UInt16(f) } // keep whatever was stored
            j += 19
            guard let sl = hex(j, 2) else { break }
            j += 2
            if sl > 0 { guard let sy = str(j, sl) else { break }; p.symbols = sy; j += sl }
            out.append((name, p))
        }
        return out.sorted { $0.0 < $1.0 }
    }

    static func encode(_ m: [(String, UpstreamPolicy)]) -> String {
        let items = m.sorted { $0.0 < $1.0 }
        var s = String(format: "%02x", items.count)
        for (name, p) in items {
            s += String(format: "%02x", name.unicodeScalars.count) + name + String(format: "%04x%03x%03x%03x%03x%03x", p.flags, p.length, p.digitMin, p.lowerMin, p.symbolMin, p.upperMin)
            s += String(format: "%02x", p.symbols.unicodeScalars.count) + p.symbols
        }
        return s
    }
}

// MARK: - Password history (PWHistList)

struct HistEntry { var time: Int64; var password: String }

/// PWHistList(pwh_str): status, max and the entries sorted by time
/// (zero-length passwords are dropped, as upstream does).
struct HistList {
    var saving = false
    var max = 0
    var entries: [HistEntry] = []

    init(_ s: String) {
        let c = Array(s.unicodeScalars)
        guard c.count >= 5 else { return }
        func hx(_ a: Int, _ n: Int) -> Int? {
            guard a < c.count else { return nil }
            let e = min(a + n, c.count)
            let v = hexPrefix(String(String.UnicodeScalarView(c[a..<e])))
            return Int(String(c[a]), radix: 16) == nil ? nil : v
        }
        saving = c[0] != "0"
        guard let m = hx(1, 2), let n = hx(3, 2) else { return }
        max = m
        var off = 5
        for _ in 0..<n {
            guard off < c.count, let t = hx(off, 8) else { break }
            off += 8
            guard off < c.count else { break }
            let len = hx(off, 4) ?? 0
            if off + 4 + len > c.count { break }
            off += 4
            if len == 0 { continue }
            entries.append(HistEntry(time: Int64(t), password: String(String.UnicodeScalarView(c[off..<(off + len)]))))
            off += len
        }
        entries.sort { $0.time < $1.time }
    }

    var header: String { String(format: "%x%02x%02x", saving ? 1 : 0, max, entries.count) }

    /// The "History" column of a text export.
    var textExport: String {
        var s = header
        for e in entries {
            var d = PWSTime.format(e.time, .exportImport)
            if d.isEmpty { d = "1970-01-01 00:00:00" }
            s += " " + d + String(format: " %04x ", e.password.unicodeScalars.count) + e.password
        }
        return s
    }
}

/// GetPWHistory(): "0" and "00000" read as empty.
func storedHistory(_ e: Entry) -> String {
    let h = e.text(FieldType.pwHistory)
    return (h == "0" || h == "00000") ? "" : h
}

enum PWHResult { case ok(String), ignore, error(String) }

enum PWHVerify {
    /// VerifyTextImportPWHistoryString.
    static func text(_ s: String) -> PWHResult {
        if s.isEmpty { return .ok("") }
        let c = Array(s.unicodeScalars)
        var p = 5
        func err(_ m: String) -> PWHResult { .error("Error in a Password History sub-field starting at position \(p + 1) (within the History field): :" + m) }
        guard c.count >= 5 else { return err("  Invalid header: '\(s)' (must be 5 hexadecimal characters).") }
        guard c[0] == "0" || c[0] == "1" else { return err("  Invalid status value: \(c[0] == "0" ? 0 : -1) (must be either 0 or 1).") }
        guard c[0..<4].allSatisfy({ Int(String($0), radix: 16) != nil }) else { return err("  Invalid header: '\(s)' (must be 5 hexadecimal characters).") }
        let st = c[0] == "1" ? 1 : 0
        let m = hexPrefix(String(String.UnicodeScalarView(c[1..<3])))
        let n = hexPrefix(String(String.UnicodeScalarView(c[3..<min(7, c.count)])))
        guard n <= m else { return err("  Invalid number of saved old passwords \(n).") }
        if c.count == 5 && st == 0 && m == 0 && n == 0 { return .ignore }
        var out = String(format: "%01d%02x%02x", st, m, n)
        for _ in 0..<n {
            guard c.count - p >= 26 else { return err("  Field is too short.") }
            guard c[p] == " " else { return err("  Invalid field separator character found - only a single blank is allowed between fields.") }
            p += 1
            let ds = String(String.UnicodeScalarView(c[p..<(p + 19)]))
            var t: Int64 = 0
            if !ds.hasPrefix("1970-01-01") {
                guard let tt = PWSTime.parseImport(ds), tt != -1 else { return err("  Invalid date/time value.") }
                t = tt
            }
            p += 19
            guard c[p] == " " else { return err("  Invalid field separator character found - only a single blank is allowed between fields.") }
            p += 1
            let len = hexPrefix(String(String.UnicodeScalarView(c[p..<(p + 4)])))
            p += 4
            guard p < c.count, c[p] == " " else { return err("  Invalid field separator character found - only a single blank is allowed between fields.") }
            p += 1
            guard c.count - p >= len else { return err("  Invalid password length found (not a hexadecimal number).") }
            out += String(format: "%08lx%04lx", UInt(UInt32(truncatingIfNeeded: t)), len) + String(String.UnicodeScalarView(c[p..<(p + len)]))
            p += len
        }
        if p < c.count { return err("  Field is too long.") }
        return .ok(out)
    }

    /// VerifyXMLImportPWHistoryString, on the "\u{ff}"-separated string the XML reader builds.
    static func xml(_ s: String) -> PWHResult {
        if s.isEmpty { return .ok("") }
        let c = Array(s.unicodeScalars)
        func xerr(_ m: String) -> PWHResult { .error("Error in a Password History :" + m) }
        guard c.count >= 5, c[0..<4].allSatisfy({ Int(String($0), radix: 16) != nil }) else { return xerr("  Invalid header: '\(String(s.unicodeScalars.prefix(5)))' (must be 5 hexadecimal characters).") }
        guard c[0] == "0" || c[0] == "1" else { return xerr("  Invalid status value: -1 (must be either 0 or 1).") }
        guard c[1..<min(5, c.count)].allSatisfy({ Int(String($0), radix: 16) != nil }) else { return xerr("  Invalid password length found (differs from length of following password).") }
        let st = c[0] == "1" ? 1 : 0
        let m = hexPrefix(String(String.UnicodeScalarView(c[1..<3])))
        var n = hexPrefix(String(String.UnicodeScalarView(c[3..<min(7, c.count)])))
        guard n <= m else { return xerr("  Invalid number of saved old passwords \(n).") }
        if c.count == 5 && st == 0 && m == 0 && n == 0 { return .ignore }
        if c.count <= 6 { return .ok(String(format: "%01d%02x00", st, m)) }
        let rest = String(String.UnicodeScalarView(c[6...]))
        var tokens = rest.split(separator: "\u{ff}", omittingEmptySubsequences: false).map(String.init)
        if rest.hasSuffix("\u{ff}") { tokens.removeLast() } // getline semantics
        if tokens.count != n * 3 { n = tokens.count / 3 }
        var out = [String](), err: String? = nil, errAt = 0
        var it = 0
        for ie in 0..<n {
            errAt = ie
            let dt = tokens[it], pl = tokens[it + 1]
            let dl = dt.unicodeScalars.count
            guard [19, 20, 25].contains(dl), pl.unicodeScalars.count == 4 else { err = "  Field length is incorrect."; break }
            let pw = pl != "0000" ? tokens[it + 2] : ""
            guard pl.unicodeScalars.allSatisfy({ Int(String($0), radix: 16) != nil }) else { err = "  Invalid password length found (differs from length of following password)."; break }
            let len = Int(pl, radix: 16) ?? 0
            guard pw.unicodeScalars.count == len else { err = "  Invalid password length found (not a hexadecimal number)."; break }
            guard let t = PWSTime.parseXML(dt), t != -1 else { err = "  Invalid date/time value."; break }
            out.append(String(format: "%08lx%04x", UInt(UInt32(truncatingIfNeeded: t)), len) + pw)
            it += 3
        }
        if let err { return .error("Error in a Password History entry \(errAt):" + err) }
        return .ok(String(format: "%01d%02x%02x", st, m, out.count) + out.joined())
    }
}

// MARK: - Custom fields (raw 0x30 string)

enum CustomFieldText {
    /// EscapeCustomFieldsForTextExport.
    static func escape(_ s: String) -> String {
        var o = ""
        for ch in s.unicodeScalars {
            switch ch {
            case "\\": o += "\\\\"
            case "\t": o += "\\t"
            case "\r": o += "\\r"
            case "\n": o += "\\n"
            default: o.unicodeScalars.append(ch)
            }
        }
        return o
    }

    /// UnescapeCustomFieldsFromTextImport.
    static func unescape(_ s: String) -> String {
        let c = Array(s.unicodeScalars)
        var o = String.UnicodeScalarView(), i = 0
        while i < c.count {
            if c[i] != "\\" || i + 1 >= c.count { o.append(c[i]); i += 1; continue }
            i += 1
            switch c[i] {
            case "\\": o.append("\\")
            case "t": o.append("\t")
            case "r": o.append("\r")
            case "n": o.append("\n")
            default: o.append("\\"); o.append(c[i])
            }
            i += 1
        }
        return String(o)
    }

    struct Prop { var id: UInt8; var value: String }

    /// CustomFieldList(data): fields as ordered property lists (UTF-8 lengths).
    static func parse(_ s: String) -> [[Prop]] {
        let b = Array(s.utf8)
        var out = [[Prop]](), cur = [Prop](), pos = 0
        func hex(_ a: Int, _ n: Int) -> Int? { Int(String(decoding: b[a..<(a + n)], as: UTF8.self), radix: 16) }
        while pos < b.count {
            if b.count - pos >= 6, b[pos..<(pos + 6)].allSatisfy({ $0 == 0x30 }) {
                if !cur.isEmpty { out.append(cur); cur = [] }
                pos += 6; continue
            }
            guard b.count - pos >= 6, let id = hex(pos, 2), let len = hex(pos + 2, 4), id != 0 else { break }
            pos += 6
            guard pos + len <= b.count else { break }
            var v = String(decoding: b[pos..<(pos + len)], as: UTF8.self)
            if id == 3 && len == 1 { v = (b[pos] == 0 || b[pos] == 0x30) ? "0" : "1" }
            pos += len
            if cur.contains(where: { $0.id == UInt8(id) }) { continue }
            cur.append(Prop(id: UInt8(id), value: v))
        }
        if !cur.isEmpty { out.append(cur) }
        return out.map { f in f.contains { $0.id == 2 } ? f : f + [Prop(id: 2, value: "")] }
    }

    static func encode(_ fields: [[Prop]]) -> String {
        fields.filter { !$0.isEmpty }.map { f in
            f.map { String(format: "%02x%04x", $0.id, $0.value.utf8.count) + $0.value }.joined()
        }.joined(separator: "000000")
    }
}

// MARK: - XML text helpers

enum XMLText {
    /// ValidateXMLCharacters: 1-based positions of characters XML can't carry.
    static func invalidPositions(_ s: String) -> [Int] {
        var out = [Int]()
        for (i, ch) in s.unicodeScalars.enumerated() {
            let v = ch.value
            if !(v == 9 || v == 10 || v == 13 || (0x20...0xD7FF).contains(v) || (0xE000...0xFFFD).contains(v) || (0x10000...0x10FFFF).contains(v)) {
                out.append(i + 1)
            }
        }
        return out
    }

    /// PWSUtil::GetSafeXMLString: CDATA, splitting any "]]>".
    static func cdata(_ value: String) -> String {
        guard value.contains("]]>") else { return "<![CDATA[" + value + "]]>" }
        // Each "]]>" splits into one section ending "]]" and one starting ">".
        var out = "", rest = Substring(value)
        while let r = rest.range(of: "]]>") {
            let cut = rest.index(r.lowerBound, offsetBy: 2)
            out += "<![CDATA[" + rest[rest.startIndex..<cut] + "]]>"
            rest = rest[cut...]
        }
        return out + "<![CDATA[" + rest + "]]>"
    }

    /// PWSUtil::WriteXMLField. Returns false (and writes a comment) on invalid characters.
    static func field(_ out: inout String, _ name: String, _ value: String, tabs: String = "\t\t") -> Bool {
        let bad = invalidPositions(value)
        if !bad.isEmpty {
            out += tabs + "<!-- Field '<\(name)>' contains invalid XML character(s)\n"
            out += tabs + "   at position(s): " + bad.map(String.init).joined(separator: ", ") + "\n"
            out += tabs + "   and has been skipped -->\n"
            return false
        }
        out += tabs + "<\(name)>" + cdata(value) + "</\(name)>\n"
        return true
    }
}

// MARK: - Report (CReport)

/// Upstream CReport text: lines end in "\n".
public struct ImpExpReport: Sendable, Equatable {
    public private(set) var text = ""
    public init() {}
    public mutating func line(_ s: String = "") { text += s + "\n" }
    public mutating func write(_ s: String) { text += s }

    /// StartReport: blank, title, database, blank, "Start Report", blank.
    public mutating func start(_ action: String, database: String, now: Date = Date()) {
        line()
        line("Report of \(action) function started at \(PWSTime.stamp(now))")
        line("on database \(database)")
        line()
        line("Start Report")
        line()
    }

    public mutating func end() {
        line()
        line("End Report")
        line(String(repeating: "-", count: 80))
    }

    public mutating func append(_ other: ImpExpReport) { text += other.text }
}

/// «group» «title» «user» (PWScore::GROUPTITLEUSERINCHEVRONS).
func chevrons(_ g: String, _ t: String, _ u: String) -> String { "«\(g)» «\(t)» «\(u)»" }

// MARK: - Group/title/user uniqueness (PWScore::MakeEntryUnique)

struct GTU: Hashable { var g: String; var t: String; var u: String }

struct GTUSet {
    var set: Set<GTU>
    init(_ db: PasswordDatabase) { set = Set(db.entries.map { GTU(g: $0.group, t: $0.title, u: $0.username) }) }

    /// Inserts; on a clash appends " Import # n" to the title. Returns (title, conflict).
    mutating func makeUnique(_ g: String, _ t: String, _ u: String) -> (String, Bool) {
        if set.insert(GTU(g: g, t: t, u: u)).inserted { return (t, false) }
        var i = 0
        while true {
            i += 1
            let nt = t + " Import # \(i)"
            if set.insert(GTU(g: g, t: nt, u: u)).inserted { return (nt, true) }
        }
    }
}

extension PasswordDatabase {
    /// PWScore::Find(group, title, user): exact match.
    func findGTU(_ g: String, _ t: String, _ u: String) -> Int? {
        entries.firstIndex { $0.group == g && $0.title == t && $0.username == u }
    }

    var hasDuplicateGTU: Bool {
        Set(entries.map { GTU(g: $0.group, t: $0.title, u: $0.username) }).count != entries.count
    }
}

// MARK: - Aliases and shortcuts (PWScore::DoAddDependentEntries, iVia = PASSWORD)

enum DependentKind { case alias, shortcut }

/// A password that looks like "[[g:t:u]]" or "[~g:t:u~]" (at most two ':').
func possibleDependent(_ pw: String) -> DependentKind? {
    let c = Array(pw.unicodeScalars)
    guard c.filter({ $0 == ":" }).count <= 2, c.count >= 2 else { return nil }
    let head = String(String.UnicodeScalarView(c.prefix(2))), tail = String(String.UnicodeScalarView(c.suffix(2)))
    if head == "[[" && tail == "]]" { return .alias }
    if head == "[~" && tail == "~]" { return .shortcut }
    return nil
}

/// Resolves imported entries whose password names a base by group:title:user.
/// Returns the number of warnings. A dependent whose base doesn't exist stays
/// a normal entry with its literal password; one whose base isn't allowed
/// (not normal, or already the other kind of base) is not imported.
func resolveDependents(_ db: inout PasswordDatabase, _ ids: [UUID], _ kind: DependentKind, _ rpt: inout ImpExpReport) -> Int {
    var warnings = 0, header = false
    func warn(_ s: String) {
        if !header { header = true; rpt.line("Entry import warnings") }
        rpt.line(s)
    }
    for id in ids {
        guard let i = db.entries.firstIndex(where: { $0.uuid == id }) else { continue }
        let e = db.entries[i]
        let c = Array(e.password.unicodeScalars)
        let inner = String(String.UnicodeScalarView(c.dropFirst(2).dropLast(2)))
        var base: Int? = nil
        let parts = inner.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
        if parts.count == 3 { base = db.findGTU(parts[0], parts[1], parts[2]) }
        guard let b = base else {
            warn("Entry \"\(e.group), \(e.title), \(e.username)\" has a password in the correct form for an alias, but the base entry does not exist.")
            warn("\tThis entry remains a normal entry and the password has not been changed.")
            warnings += 1
            continue
        }
        let be = db.entries[b]
        let bid = be.uuid
        let isNormalKind: Bool = { if case .normal = be.kind { return true }; return false }()
        let hasAliases = db.entries.contains { if case .alias(let x) = $0.kind { return x == bid }; return false }
        let hasShortcuts = db.entries.contains { if case .shortcut(let x) = $0.kind { return x == bid }; return false }
        let ok: Bool = switch kind {
        case .alias: isNormalKind && !hasShortcuts
        case .shortcut: isNormalKind && !hasAliases
        }
        if !ok || bid == id {
            let t = kind == .alias ? "alias" : "shortcut"
            warn("The \(t) entry \"\(e.group), \(e.title), \(e.username)\" doesn't point to a normal or existing \(t) base entry. It cannot be imported.")
            db.entries.remove(at: i)
            continue
        }
        if kind == .alias { db.entries[i].makeAlias(of: bid) } else { db.entries[i].makeShortcut(of: bid) }
    }
    return warnings
}

/// Removes empty-group markers that now hold entries (upstream drops an
/// empty group when an entry is added to it).
func pruneEmptyGroups(_ db: inout PasswordDatabase) {
    let eg = db.emptyGroups
    guard !eg.isEmpty else { return }
    let used = Set(db.entries.map(\.group))
    let kept = eg.filter { g in !used.contains { $0 == g || $0.hasPrefix(g + ".") } }
    if kept != eg { db.emptyGroups = kept }
}
