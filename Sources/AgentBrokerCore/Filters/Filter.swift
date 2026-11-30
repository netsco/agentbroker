import Foundation

/// Port of upstream core/PWSFilters.h: display filters.
public enum FilterFieldType: Int, Sendable, Hashable, CaseIterable {
    // Main (values are upstream CItemData field numbers)
    case groupTitle = 0x00, group = 0x02, title = 0x03, user = 0x04, notes = 0x05, password = 0x06
    case ctime = 0x07, pmtime = 0x08, atime = 0x09, xtime = 0x0a, rmtime = 0x0c, url = 0x0d, autotype = 0x0e
    case pwHistory = 0x0f, policy = 0x10, xtimeInterval = 0x11, runCommand = 0x12, dca = 0x13, email = 0x14
    case protected = 0x15, symbols = 0x16, shiftDCA = 0x17, policyName = 0x18, kbShortcut = 0x19
    case twoFactorKey = 0x1b, customText = 0x30
    case entrySize = 0x100, entryType = 0x101, entryStatus = 0x102, unknownFields = 0x103, passwordLength = 0x104
    // Password history sub-filter
    case historyPresent = 0x200, historyActive, historyNumber, historyMaximum, historyChangeDate, historyPasswords
    // Password policy sub-filter
    case policyPresent = 0x300, policyLength, policyLowercase, policyUppercase, policyDigits, policySymbols
    case policyEasyVision, policyPronounceable, policyHexadecimal
    // Attachment sub-filter (upstream CItemAtt values)
    case attPresent = 0x400, attTitle, attCTime, attMediaType, attFileName, attFilePath, attFileCTime, attFileMTime, attFileATime
    case attachment = 0x409
    case invalid = 0xffff

    /// Filter XML element name, and the filter part it belongs to.
    public var xmlName: String {
        switch self {
        case .groupTitle: "grouptitle"; case .group: "group"; case .title: "title"; case .user: "user"
        case .notes: "notes"; case .customText: "custom_fields"; case .password: "password"; case .twoFactorKey: "twofactorkey"
        case .url: "url"; case .autotype: "autotype"; case .runCommand: "runcommand"; case .dca: "DCA"; case .shiftDCA: "ShiftDCA"
        case .email: "email"; case .protected: "protected"; case .symbols: "symbols"; case .policyName: "policy_name"
        case .kbShortcut: "kbshortcut"; case .ctime: "create_time"; case .pmtime: "password_modified_time"
        case .atime: "last_access_time"; case .xtime: "expiry_time"; case .rmtime: "record_modified_time"
        case .xtimeInterval: "password_expiry_interval"; case .pwHistory: "password_history"; case .policy: "password_policy"
        case .attachment: "attachment"; case .passwordLength: "password_length"; case .unknownFields: "unknownfields"
        case .entrySize: "entrysize"; case .entryType: "entrytype"; case .entryStatus: "entrystatus"
        case .historyPresent: "history_present"; case .historyActive: "history_active"; case .historyNumber: "history_number"
        case .historyMaximum: "history_maximum"; case .historyChangeDate: "history_changedate"; case .historyPasswords: "history_passwords"
        case .policyPresent: "policy_present"; case .policyLength: "policy_length"; case .policyLowercase: "policy_number_lowercase"
        case .policyUppercase: "policy_number_uppercase"; case .policyDigits: "policy_number_digits"; case .policySymbols: "policy_number_symbols"
        case .policyEasyVision: "policy_easyvision"; case .policyPronounceable: "policy_pronounceable"; case .policyHexadecimal: "policy_hexadecimal"
        case .attPresent: "attachment_present"; case .attTitle: "attachment_title"; case .attMediaType: "attachment_mediatype"
        case .attFileName: "attachment_filename"; case .attFilePath: "attachment_filepath"; case .attCTime: "attachment_ctime"
        case .attFileCTime: "attachment_filectime"; case .attFileMTime: "attachment_filemtime"; case .attFileATime: "attachment_fileatime"
        case .invalid: ""
        }
    }

    public enum Part: Sendable { case main, history, policy, attachment }

    public var part: Part {
        switch rawValue {
        case 0x200..<0x300: .history
        case 0x300..<0x400: .policy
        case 0x400..<0x409: .attachment
        default: .main
        }
    }

    /// Match type used for this field (as PFilterXMLProcessor / PWFilterLC assign them).
    public var matchType: PWSMatchType {
        switch self {
        case .groupTitle, .group, .title, .user, .notes, .customText, .url, .autotype, .runCommand, .email, .symbols, .policyName, .twoFactorKey: .string
        case .password: .password
        case .dca: .dca
        case .shiftDCA: .shiftDCA
        case .ctime, .pmtime, .atime, .xtime, .rmtime: .date
        case .pwHistory: .pwHistory
        case .policy: .policy
        case .xtimeInterval, .passwordLength: .integer
        case .protected, .kbShortcut, .unknownFields: .bool
        case .entryType: .entryType
        case .entryStatus: .entryStatus
        case .entrySize: .entrySize
        case .attachment: .attachment
        case .historyPresent, .historyActive: .bool
        case .historyNumber, .historyMaximum: .integer
        case .historyChangeDate: .date
        case .historyPasswords: .password
        case .policyPresent, .policyEasyVision, .policyPronounceable, .policyHexadecimal: .bool
        case .policyLength, .policyLowercase, .policyUppercase, .policyDigits, .policySymbols: .integer
        case .attPresent: .bool
        case .attTitle, .attFileName, .attFilePath: .string
        case .attMediaType: .mediaType
        case .attCTime, .attFileCTime, .attFileMTime, .attFileATime: .date
        case .invalid: .invalid
        }
    }

    static let byXMLName: [String: FilterFieldType] = {
        var m = [String: FilterFieldType]()
        for f in FilterFieldType.allCases where f != .invalid { m[f.xmlName] = f }
        m["dca"] = .dca; m["shiftdca"] = .shiftDCA; m["policyname"] = .policyName
        return m
    }()
}

public enum LogicConnect: Int, Sendable, Hashable { case invalid = 0, and = 1, or = 2 }

/// One filter row (upstream st_FilterRow).
public struct FilterRow: Equatable, Hashable, Sendable {
    public var active = true
    public var complete = false
    public var field: FilterFieldType = .invalid
    public var matchType: PWSMatchType = .invalid
    public var rule: PWSMatchRule = .invalid
    /// Relative-date days, integer values, size or "will expire in" days.
    public var num1 = 0, num2 = 0
    /// Absolute dates (time_t).
    public var date1: Int64 = 0, date2: Int64 = 0
    /// 0 = absolute, 1 = relative.
    public var dateType = 0
    public var string = ""
    public var caseSensitive = false
    /// -2 = unset, -1 = current default, else a DCA value.
    public var dca = -2
    public var entryType: EntryType? = nil
    public var entryStatus: EntryStatus? = nil
    /// 0 = bytes, 1 = KB, 2 = MB (-1 unset).
    public var unit = -1
    public var logic: LogicConnect = .invalid

    public init() {}
    public init(field: FilterFieldType, rule: PWSMatchRule, logic: LogicConnect = .and) {
        self.field = field; self.matchType = field.matchType; self.rule = rule; self.logic = logic; self.complete = true
    }
}

/// A named filter (upstream st_filters).
public struct DisplayFilter: Equatable, Hashable, Sendable, Identifiable {
    public var name: String
    public var main: [FilterRow] = []
    public var history: [FilterRow] = []
    public var policy: [FilterRow] = []
    public var attachment: [FilterRow] = []
    public var numMainActive = 0, numHistoryActive = 0, numPolicyActive = 0, numAttachmentActive = 0

    public var id: String { name }
    public init(name: String) { self.name = name }

    public var isActive: Bool { numMainActive + numHistoryActive + numPolicyActive + numAttachmentActive != 0 }

    /// Recounts the active rows (as the Set Filters dialog does before saving).
    public mutating func recount() {
        numMainActive = main.filter { $0.active && $0.complete }.count
        numHistoryActive = history.filter { $0.active && $0.complete }.count
        numPolicyActive = policy.filter { $0.active && $0.complete }.count
        numAttachmentActive = attachment.filter { $0.active && $0.complete }.count
    }
}

/// Where a filter came from (upstream FilterPool).
public enum FilterPool: Int, Sendable, Hashable, Comparable {
    case database = 1, autoload, imported, session
    public static func < (a: FilterPool, b: FilterPool) -> Bool { a.rawValue < b.rawValue }
    public var label: String {
        switch self { case .database: "Database"; case .autoload: "Autoload"; case .imported: "Imported"; case .session: "Session" }
    }
}

public struct FilterKey: Hashable, Sendable, Comparable {
    public var pool: FilterPool
    public var name: String
    public init(pool: FilterPool, name: String) { self.pool = pool; self.name = name }
    /// Upstream ltfk: by pool, then name (wstring compare: by code point).
    public static func < (a: FilterKey, b: FilterKey) -> Bool {
        if a.pool != b.pool { return a.pool < b.pool }
        return Array(a.name.unicodeScalars).lexicographicallyPrecedes(Array(b.name.unicodeScalars)) { $0.value < $1.value }
    }
}

/// Upstream PWSFilters: filters keyed by (pool, name), kept sorted.
public struct FilterCollection: Equatable, Sendable {
    public private(set) var items: [(key: FilterKey, filter: DisplayFilter)] = []
    public init() {}

    public static func == (a: FilterCollection, b: FilterCollection) -> Bool {
        a.items.map(\.key) == b.items.map(\.key) && a.items.map(\.filter) == b.items.map(\.filter)
    }

    public var isEmpty: Bool { items.isEmpty }
    public var count: Int { items.count }
    public subscript(key: FilterKey) -> DisplayFilter? {
        get { items.first { $0.key == key }?.filter }
        set {
            items.removeAll { $0.key == key }
            if let newValue {
                let i = items.firstIndex { key < $0.key } ?? items.endIndex
                items.insert((key, newValue), at: i)
            }
        }
    }
    public func filters(in pool: FilterPool) -> [DisplayFilter] { items.filter { $0.key.pool == pool }.map(\.filter) }
    public mutating func removeAll(in pool: FilterPool) { items.removeAll { $0.key.pool == pool } }
}
