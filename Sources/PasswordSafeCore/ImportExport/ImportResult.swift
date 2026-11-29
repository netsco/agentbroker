// Result of an import: the new database plus upstream's counters, lists and report.

import Foundation

public struct ImportResult: Sendable {
    public enum Status: Equatable, Sendable {
        /// PWScore::SUCCESS
        case success
        /// PWScore::OK_WITH_ERRORS (entries were skipped, renamed, ...)
        case okWithErrors
        /// Nothing imported: XML_FAILED_VALIDATION, INVALID_FORMAT, FAILURE, ...
        case failed
    }

    public var status: Status
    /// The database after the import (unchanged when `status == .failed`).
    public var database: PasswordDatabase
    /// UUIDs of entries added or changed.
    public var touched: [UUID] = []
    /// What the core wrote to the report (entries, conflicts, warnings).
    public var report = ImpExpReport()
    /// The reason for a failure, as upstream reports it.
    public var error = ""

    public var numValidated = 0
    public var numImported = 0
    public var numSkipped = 0
    public var numRenamed = 0
    public var numPWHErrors = 0
    public var numNoPolicy = 0
    public var numRenamedPolicies = 0
    public var numShortcutsRemoved = 0
    public var numEmptyGroupsImported = 0
    /// Warnings from resolving aliases and shortcuts.
    public var numWarnings = 0

    /// XML import lists (upstream strXMLErrors, strSkippedList, strPWHErrorList, strRenameList).
    public var xmlErrors = ""
    public var skippedList = ""
    public var pwhErrorList = ""
    public var renameList = ""

    public init(status: Status, database: PasswordDatabase) { self.status = status; self.database = database }

    public var succeeded: Bool { status != .failed }
}

/// Import options common to text and XML (the Import dialogs).
public struct ImportOptions: Sendable {
    /// "Import under Group?" — empty for No.
    public var group: String
    /// "Import to change passwords of existing entries ONLY".
    public var passwordsOnly: Bool
    /// The application hot key (an entry shortcut equal to it is dropped), 0 for none.
    public var appHotKey: Int32
    public var now: Date

    public init(group: String = "", passwordsOnly: Bool = false, appHotKey: Int32 = 0, now: Date = Date()) {
        self.group = group; self.passwordsOnly = passwordsOnly; self.appHotKey = appHotKey; self.now = now
    }
}

extension Entry {
    /// UpdatePasswordCommand / CItemData::UpdatePassword with the database's history defaults.
    /// Unchanged passwords are left alone (UpdatePasswordCommand), and so are
    /// aliases and shortcuts: upstream would only record "[Alias]" in their
    /// history, as their password always comes from the base.
    mutating func importPassword(_ pw: String, prefs: DatabasePreferences, now: Date) {
        guard case .normal = kind, pw != password else { return }
        let h = storedHistory(self)
        var list = HistList(h)
        if h.isEmpty { list.saving = prefs.bool("SavePasswordHistory"); list.max = prefs.int("NumPWHistoryDefault") }
        if list.saving {
            var t = timeT(FieldType.pmtime)
            if t == 0 { t = timeT(FieldType.ctime) }
            list.entries.append(HistEntry(time: t, password: password))
            list.entries.sort { $0.time < $1.time }
            if list.entries.count > list.max { list.entries.removeFirst(list.entries.count - list.max) }
            var s = String(format: "%x%02x%02x", list.saving ? 1 : 0, list.max, list.entries.count)
            for e in list.entries { s += String(format: "%08lx%04lx", UInt(UInt32(truncatingIfNeeded: e.time)), e.password.unicodeScalars.count) + e.password }
            setText(FieldType.pwHistory, s)
        }
        password = pw
        let t = Int64(now.timeIntervalSince1970)
        setTimeT(FieldType.pmtime, t)
        let xi = rawExpiryInterval
        if xi != 0 { setTimeT(FieldType.xtime, t + Int64(xi) * 86_400) }
    }

    /// Upstream "Group/Title" string split at the last '.'.
    static func splitGroupTitle(_ s: String) -> (group: String, title: String)? {
        guard let r = s.range(of: ".", options: .backwards) else { return nil }
        return (String(s[s.startIndex..<r.lowerBound]), String(s[r.upperBound...]))
    }
}

/// EmptyIfOnlyWhiteSpace.
func emptyIfWhitespace(_ s: String) -> String {
    s.unicodeScalars.allSatisfy { [" ", "\t", "\r", "\n", "\u{0b}", "\u{0c}"].contains($0) } ? "" : s
}

/// KB shortcut clash checks shared by the text and XML importers.
func checkKBShortcut(_ e: inout Entry, in db: PasswordDatabase, imported: String, appHotKey: Int32, report: inout ImpExpReport) -> Int {
    let v = e.kbShortcutValue
    guard v != 0 else { return 0 }
    var removed = 0
    if let other = db.entries.first(where: { $0.kbShortcutValue == v }) {
        e.setKBShortcutValue(0)
        report.line("Entry keyboard shortcut imported entry \(imported) is already allocated to entry \(chevrons(other.group, other.title, other.username)). It has been removed from the imported entry.")
        removed += 1
    }
    if appHotKey != 0 && appHotKey == v {
        e.setKBShortcutValue(0)
        report.line("Entry keyboard shortcut imported entry \(imported) is already allocated to the PasswordSafe application. It has been removed from the entry.")
        removed += 1
    }
    return removed
}
