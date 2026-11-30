// Export of selected entries to a new V3 database (PWScore::WriteExportFile,
// DboxMain::DoExportDB), and the entry order and selection rules the app's
// text/XML exports share with it.

import Foundation

public enum DatabaseExport {
    public struct Result: Sendable {
        public var database: PasswordDatabase
        /// Bases added because a dependent was selected (reported by upstream).
        public var addedBases: [Entry]
        public var exported: [Entry]
        public init(database: PasswordDatabase, addedBases: [Entry], exported: [Entry]) {
            self.database = database; self.addedBases = addedBases; self.exported = exported
        }
    }

    /// A new database holding `entries` plus the bases of any aliases and
    /// shortcuts among them, the named policies they use, and the empty groups
    /// whose path starts with `emptyGroupPrefix` (nil for none).
    public static func subset(of db: PasswordDatabase, entries: [Entry], sourceFileName: String,
                              emptyGroupPrefix: String?, includeFilters: Bool, now: Date = Date()) -> Result {
        var out = PasswordDatabase(now: now)
        out.databaseDescription = "DB Export from database: '\(sourceFileName)'"
        var list = entries, ids = Set(entries.map(\.uuid)), added = [Entry]()
        for e in entries {
            if let b = db.base(of: e), !ids.contains(b.uuid) { ids.insert(b.uuid); list.append(b); added.append(b) }
        }
        out.entries = list
        if let p = emptyGroupPrefix {
            out.emptyGroups = db.emptyGroups.filter { $0.hasPrefix(p) }
        }
        let used = Set(list.map(\.policyName))
        let pol = UpstreamNamedPolicies.decode(db).filter { used.contains($0.0) }
        if !pol.isEmpty { out.setHeaderRaw(HeaderFieldType.passwordPolicies, Data(UpstreamNamedPolicies.encode(pol).utf8)) }
        if includeFilters, let f = db.headerRaw(HeaderFieldType.filters) { out.setHeaderRaw(HeaderFieldType.filters, f) }
        out.iterations = db.iterations
        return Result(database: out, addedBases: added, exported: list)
    }

    /// Entries in tree order: by group path, then title, then user name.
    public static func treeOrder(_ entries: [Entry]) -> [Entry] {
        entries.sorted { a, b in
            let ga = a.groupPath, gb = b.groupPath
            for (x, y) in zip(ga, gb) where x != y { return x.localizedStandardCompare(y) == .orderedAscending }
            if ga.count != gb.count { return ga.count < gb.count }
            if a.title != b.title { return a.title.localizedStandardCompare(b.title) == .orderedAscending }
            return a.username.localizedStandardCompare(b.username) == .orderedAscending
        }
    }

    /// Upstream export rules for a single selected entry: a shortcut exports its base.
    public static func singleEntry(_ e: Entry, in db: PasswordDatabase) -> Entry {
        if case .shortcut = e.kind, let b = db.base(of: e) { return b }
        return e
    }

    /// True when `db` has entries with the same group, title and user (upstream refuses to import then).
    public static func hasDuplicateEntries(_ db: PasswordDatabase) -> Bool { db.hasDuplicateGTU }

    /// Whether `db` stores database filters (for "Include filters stored in this database").
    public static func hasFilters(_ db: PasswordDatabase) -> Bool { !(db.headerRaw(HeaderFieldType.filters)?.isEmpty ?? true) }
}
