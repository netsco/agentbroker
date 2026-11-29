import Foundation

/// Upstream CItemData::EntryType.
public enum EntryType: Int, CaseIterable, Sendable, Hashable {
    case normal = 0, aliasBase, alias, shortcutBase, shortcut

    /// Filter XML value (PWSFilters.cpp szentry).
    public var xmlName: String { ["normal", "aliasbase", "alias", "shortcutbase", "shortcut"][rawValue] }
    public init?(xmlName: String) {
        guard let i = ["normal", "aliasbase", "alias", "shortcutbase", "shortcut"].firstIndex(of: xmlName) else { return nil }
        self.init(rawValue: i)
    }
    /// Upstream label (IDSC_FNORMAL etc.).
    public var label: String {
        switch self {
        case .normal: "a normal entry"
        case .aliasBase: "a base entry of an alias"
        case .alias: "an alias entry"
        case .shortcutBase: "a base entry of a shortcut"
        case .shortcut: "a shortcut entry"
        }
    }
}

/// Upstream CItemData::EntryStatus.
public enum EntryStatus: Int, CaseIterable, Sendable, Hashable {
    case clean = 0, added, modified, deleted
    public var xmlName: String { ["clean", "added", "modified", "deleted"][rawValue] }
    public init?(xmlName: String) {
        guard let i = ["clean", "added", "modified", "deleted"].firstIndex(of: xmlName) else { return nil }
        self.init(rawValue: i)
    }
    public var label: String {
        switch self {
        case .clean: "in the database"
        case .added: "added but not yet saved to database"
        case .modified: "changed but not yet saved to database"
        case .deleted: "deleted"
        }
    }
}

extension Entry {
    /// Record field types upstream V3 knows; anything else is an unknown field.
    static let knownFieldTypes: Set<UInt8> = Set((0x01...0x30).map { UInt8($0) }).subtracting([0x0b])

    public var unknownFieldCount: Int { fields.filter { !Entry.knownFieldTypes.contains($0.type) && $0.type != FieldType.end }.count }

    /// Double-click action, or -1 if not set (CItemData::GetDCA).
    public func dcaValue(shift: Bool) -> Int {
        guard let d = raw(shift ? FieldType.shiftDCA : FieldType.dca), d.count == 2 else { return -1 }
        let v = Int16(bitPattern: UInt16(d[d.startIndex]) | UInt16(d[d.startIndex + 1]) << 8)
        return Int(v)
    }

    public func isDCASet(shift: Bool) -> Bool { dcaValue(shift: shift) != -1 }

    /// The entry's type within its database (bases are determined by their dependents).
    public func entryType(in db: PasswordDatabase) -> EntryType {
        switch kind {
        case .alias: return .alias
        case .shortcut: return .shortcut
        case .normal:
            var alias = false, shortcut = false
            for e in db.entries {
                switch e.kind {
                case .alias(let b) where b == uuid: alias = true
                case .shortcut(let b) where b == uuid: shortcut = true
                default: break
                }
            }
            return alias ? .aliasBase : shortcut ? .shortcutBase : .normal
        }
    }

    var isDependent: Bool { if case .normal = kind { return false }; return true }

    /// Base UUID of an alias or shortcut.
    var baseUUID: UUID? {
        switch kind { case .alias(let b), .shortcut(let b): b; case .normal: nil }
    }

    /// Expiry time as time_t (0 if none).
    var xtimeT: Int64 { raw(FieldType.xtime).flatMap(decodeTime) ?? 0 }
}

extension PasswordDatabase {
    /// Upstream PWScore::Find(group, title, user): exact, case-sensitive.
    public func find(group: String, title: String, user: String) -> Entry? {
        entries.first { $0.group == group && $0.title == title && $0.username == user }
    }

    /// Dependents per base, for entry-type lookups over many entries.
    func entryTypes() -> [UUID: EntryType] {
        var bases = [UUID: (alias: Bool, shortcut: Bool)]()
        for e in entries {
            switch e.kind {
            case .alias(let b): bases[b, default: (false, false)].alias = true
            case .shortcut(let b): bases[b, default: (false, false)].shortcut = true
            case .normal: break
            }
        }
        var out = [UUID: EntryType]()
        for e in entries {
            switch e.kind {
            case .alias: out[e.uuid] = .alias
            case .shortcut: out[e.uuid] = .shortcut
            case .normal:
                let b = bases[e.uuid]
                out[e.uuid] = b?.alias == true ? .aliasBase : b?.shortcut == true ? .shortcutBase : .normal
            }
        }
        return out
    }
}

/// Upstream PWPolicy::operator== (minimums only compared for enabled classes).
public func policiesEqual(_ a: PasswordPolicy, _ b: PasswordPolicy) -> Bool {
    if a.flags != b.flags || a.length != b.length || a.symbols != b.symbols { return false }
    if a.flags.contains(.digits) && a.minDigits != b.minDigits { return false }
    if a.flags.contains(.lowercase) && a.minLowercase != b.minLowercase { return false }
    if a.flags.contains(.symbols) && a.minSymbols != b.minSymbols { return false }
    if a.flags.contains(.uppercase) && a.minUppercase != b.minUppercase { return false }
    return true
}
