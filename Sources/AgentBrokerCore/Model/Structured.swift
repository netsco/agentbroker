import Foundation

// MARK: - Password history (formatV3 3.3 note [12])

public struct PasswordHistory: Equatable, Hashable, Sendable {
    public struct Item: Equatable, Hashable, Sendable {
        public var changed: Date
        public var password: String
        public init(changed: Date, password: String) { self.changed = changed; self.password = password }
    }

    public var enabled: Bool
    public var maxEntries: Int
    /// Oldest first.
    public var entries: [Item]

    public init(enabled: Bool = false, maxEntries: Int = 0, entries: [Item] = []) {
        self.enabled = enabled; self.maxEntries = maxEntries; self.entries = entries
    }

    var isEmptyAndOff: Bool { !enabled && entries.isEmpty }

    /// Parses "fmmnnTLPTLP...". Lengths are character counts. Upstream counts
    /// wchar_t units (UTF-32 on macOS/Linux, UTF-16 on Windows), so both are
    /// tried when a password contains non-BMP characters.
    public init?(encoded s: String) {
        let sc = Array(s.unicodeScalars)
        guard sc.count >= 5 else { return nil }
        func hexInt(_ from: Int, _ len: Int) -> Int? {
            guard from + len <= sc.count else { return nil }
            return strictHex(String(String.UnicodeScalarView(sc[from..<(from + len)])))
        }
        guard let f = hexInt(0, 1), let mm = hexInt(1, 2), let nn = hexInt(3, 2) else { return nil }
        enabled = f != 0
        maxEntries = mm
        entries = []
        var pos = 5
        for _ in 0..<nn {
            guard let t = hexInt(pos, 8), let len = hexInt(pos + 8, 4) else { break }
            pos += 12
            // Try UTF-32 (scalar) count first, then UTF-16 units.
            var end = pos + len
            if end > sc.count { break }
            var utf16 = 0, j = pos
            while j < sc.count && utf16 < len { utf16 += sc[j].utf16.count; j += 1 }
            if utf16 == len && j != end, j <= sc.count {
                // Ambiguous only when non-BMP characters are present: prefer whichever
                // makes the next entry parse (or reaches the end exactly).
                let nextOK: (Int) -> Bool = { e in e == sc.count || hexInt(e, 12) != nil }
                if !nextOK(end) && nextOK(j) { end = j }
            }
            let pw = String(String.UnicodeScalarView(sc[pos..<end]))
            entries.append(Item(changed: Date(timeIntervalSince1970: TimeInterval(t)), password: pw))
            pos = end
        }
    }

    public var encoded: String {
        var s = String(format: "%1x%02x%02x", enabled ? 1 : 0, min(maxEntries, 255), min(entries.count, 255))
        for e in entries.sorted(by: { $0.changed < $1.changed }).suffix(255) {
            let t = UInt32(truncatingIfNeeded: Int64(e.changed.timeIntervalSince1970))
            s += String(format: "%08x%04x", t, e.password.unicodeScalars.count) + e.password
        }
        return s
    }

    public mutating func trim() {
        entries.sort { $0.changed < $1.changed }
        if entries.count > maxEntries { entries.removeFirst(entries.count - maxEntries) }
    }
}

// MARK: - Password policy (formatV3 3.3 note [13], header note [15])

public struct PasswordPolicy: Equatable, Hashable, Sendable, Codable {
    public struct Flags: OptionSet, Hashable, Sendable, Codable {
        public let rawValue: UInt16
        public init(rawValue: UInt16) { self.rawValue = rawValue }
        public static let lowercase = Flags(rawValue: 0x8000)
        public static let uppercase = Flags(rawValue: 0x4000)
        public static let digits = Flags(rawValue: 0x2000)
        public static let symbols = Flags(rawValue: 0x1000)
        public static let hexDigits = Flags(rawValue: 0x0800)
        public static let easyVision = Flags(rawValue: 0x0400)
        public static let pronounceable = Flags(rawValue: 0x0200)
    }

    public var flags: Flags
    public var length: Int
    public var minLowercase: Int
    public var minUppercase: Int
    public var minDigits: Int
    public var minSymbols: Int
    /// Empty means "use the default symbol set".
    public var symbols: String

    public init(flags: Flags = [.lowercase, .uppercase, .digits, .symbols], length: Int = 12,
                minLowercase: Int = 1, minUppercase: Int = 1, minDigits: Int = 1, minSymbols: Int = 1, symbols: String = "") {
        self.flags = flags; self.length = length; self.minLowercase = minLowercase
        self.minUppercase = minUppercase; self.minDigits = minDigits; self.minSymbols = minSymbols; self.symbols = symbols
    }

    public static let `default` = PasswordPolicy()

    /// "ffffnnnDDDLLLSSSUUU" (upstream order)
    public init?(encoded s: String) {
        guard s.count == 19, s.allSatisfy(\.isHexDigit) else { return nil }
        let c = Array(s)
        func h(_ a: Int, _ n: Int) -> Int { strictHex(String(c[a..<(a + n)]))! }
        flags = Flags(rawValue: UInt16(h(0, 4)))
        // Field order as upstream PWPolicy.cpp actually writes it (formatV3.txt's
        // description differs): length, digits, lowercase, symbols, uppercase.
        length = h(4, 3); minDigits = h(7, 3); minLowercase = h(10, 3); minSymbols = h(13, 3); minUppercase = h(16, 3)
        symbols = ""
    }

    public var encoded: String {
        String(format: "%04x%03x%03x%03x%03x%03x", flags.rawValue, length, minDigits, minLowercase, minSymbols, minUppercase)
    }
}

/// Named policies stored in the header (HDR_PSWDPOLICIES, 0x10).
public enum NamedPolicies {
    public static func decode(_ s: String) -> [String: PasswordPolicy] {
        let c = Array(s)
        func hex(_ a: Int, _ n: Int) -> Int? { a >= 0 && a + n <= c.count ? strictHex(String(c[a..<(a + n)])) : nil }
        guard let num = hex(0, 2) else { return [:] }
        var out = [String: PasswordPolicy](), j = 2
        for _ in 0..<num {
            guard let nl = hex(j, 2) else { break }; j += 2
            guard j + nl <= c.count else { break }
            let name = String(c[j..<(j + nl)]); j += nl
            guard j + 19 <= c.count, var p = PasswordPolicy(encoded: String(c[j..<(j + 19)])) else { break }; j += 19
            guard let sl = hex(j, 2) else { break }; j += 2
            if sl > 0 { guard j + sl <= c.count else { break }; p.symbols = String(c[j..<(j + sl)]); j += sl }
            out[name] = p
        }
        return out
    }

    public static func encode(_ m: [String: PasswordPolicy]) -> String {
        let items = m.sorted { $0.key < $1.key }.filter { $0.key.count <= 255 }.prefix(255)
        var s = String(format: "%02x", items.count)
        for (name, p) in items {
            s += String(format: "%02x", name.count) + name + p.encoded
            s += p.symbols.isEmpty ? "00" : String(format: "%02x", p.symbols.count) + p.symbols
        }
        return s
    }
}

// MARK: - Custom text fields (formatV3 3.3 note [32])

public struct CustomField: Equatable, Hashable, Sendable, Identifiable {
    public var id = UUID()
    public var name: String
    public var value: String
    public var sensitive: Bool
    /// Unknown property IDs, preserved verbatim.
    public var extra: [(UInt8, String)] = []
    /// Property IDs in the order they were read (for byte-stable re-encoding),
    /// and whether the sensitivity flag was stored explicitly.
    var order: [UInt8] = []

    public init(name: String, value: String, sensitive: Bool = false) {
        self.name = name; self.value = value; self.sensitive = sensitive
    }

    public static func == (a: CustomField, b: CustomField) -> Bool {
        a.name == b.name && a.value == b.value && a.sensitive == b.sensitive
            && a.extra.map(\.0) == b.extra.map(\.0) && a.extra.map(\.1) == b.extra.map(\.1)
    }

    public func hash(into h: inout Hasher) { h.combine(name); h.combine(value); h.combine(sensitive) }

    /// Lengths are UTF-8 byte counts.
    public static func decode(_ s: String) -> [CustomField] {
        let b = Array(s.utf8)
        var out = [CustomField](), pos = 0
        var cur: CustomField? = nil
        func hex(_ a: Int, _ n: Int) -> Int? {
            a >= 0 && a + n <= b.count ? strictHex(String(decoding: b[a..<(a + n)], as: UTF8.self)) : nil
        }
        while pos < b.count {
            guard let pid = hex(pos, 2), let len = hex(pos + 2, 4) else { break }
            pos += 6
            if pid == 0 { // separator (length field is 0000)
                if let c = cur { out.append(c) }
                cur = nil
                continue
            }
            guard pos + len <= b.count else { break }
            let v = String(decoding: b[pos..<(pos + len)], as: UTF8.self)
            pos += len
            if cur == nil { cur = CustomField(name: "", value: "") }
            cur!.order.append(UInt8(pid))
            switch pid {
            case 1: cur!.name = v
            case 2: cur!.value = v
            case 3: cur!.sensitive = !(v == "0" || v == "\u{0}") // upstream: anything else is sensitive
            default: cur!.extra.append((UInt8(pid), v))
            }
        }
        if let c = cur { out.append(c) }
        return out
    }

    public static func encode(_ fields: [CustomField]) -> String {
        func prop(_ id: Int, _ v: String) -> String { String(format: "%02x%04x", id, v.utf8.count) + v }
        return fields.map { f in
            // Re-emit in the original property order; new fields use 01, 02, 03.
            var ids = f.order.isEmpty ? [1, 2] + (f.sensitive ? [3] : []) : f.order.map(Int.init)
            if f.sensitive && !ids.contains(3) { ids.append(3) }
            var extras = f.extra[...]
            var s = ""
            for id in ids {
                switch id {
                case 1: s += prop(1, f.name)
                case 2: s += prop(2, f.value)
                case 3: s += prop(3, f.sensitive ? "1" : "0")
                default:
                    if let i = extras.firstIndex(where: { Int($0.0) == id }) { s += prop(id, extras[i].1); extras.remove(at: i) }
                }
            }
            for (id, v) in extras { s += prop(Int(id), v) }
            return s
        }.joined(separator: "000000")
    }
}


/// Hex digits only (no sign, no spaces): `Int(_:radix:)` alone accepts "-1", which turns
/// attacker-controlled lengths negative.
func strictHex(_ s: String) -> Int? {
    guard !s.isEmpty, s.utf8.allSatisfy({ ($0 >= 48 && $0 <= 57) || ($0 >= 65 && $0 <= 70) || ($0 >= 97 && $0 <= 102) }) else { return nil }
    return Int(s, radix: 16)
}
