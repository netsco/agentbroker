import Foundation

/// Port of upstream core/CoreOtherDB.cpp: Compare, Merge and Synchronize
/// with another database, plus the Compare-results Copy/Synchronize actions
/// (DboxMain::CopyCompareResult / SynchCompareResult).
public enum DatabaseCompare {
    // MARK: Field names (core.rc2 IDSC_FLDNM*)

    public static func fieldName(_ ft: UInt8) -> String {
        switch ft {
        case 0x00: "Group/Title"; case FieldType.uuid: "UUID"; case FieldType.group: "Group"; case FieldType.title: "Title"
        case FieldType.user: "Username"; case FieldType.notes: "Notes"; case FieldType.password: "Password"
        case FieldType.ctime: "Created Time"; case FieldType.pmtime: "Password Modified Time"; case FieldType.atime: "Last Access Time"
        case FieldType.xtime: "Password Expiry Date"; case FieldType.rmtime: "Record Modified Time"; case FieldType.url: "URL"
        case FieldType.autotype: "AutoType"; case FieldType.pwHistory: "History"; case FieldType.policy: "Password Policy"
        case FieldType.xtimeInterval: "Password Expiry Interval"; case FieldType.runCommand: "Run Command"; case FieldType.dca: "DCA"
        case FieldType.email: "e-mail"; case FieldType.protected: "Protected"; case FieldType.symbols: "Symbols"
        case FieldType.shiftDCA: "Shift+DCA"; case FieldType.policyName: "Password Policy Name"; case FieldType.kbShortcut: "Keyboard Shortcut"
        case 0x1a: "Attachment Reference"; case FieldType.twoFactorKey: "Two Factor Key"; case FieldType.ccNumber: "Credit card number"
        case FieldType.ccExpiry: "Credit card expiration"; case FieldType.ccVerifValue: "Credit card CVV"; case FieldType.ccPIN: "Credit card PIN"
        case FieldType.totpConfig: "Authentication Code Config"; case FieldType.totpLength: "Authentication Code Length"
        case FieldType.totpTimeStep: "Authentication Code Time Step"; case FieldType.totpStartTime: "Authentication Code Start Time"
        case FieldType.attTitle: "Attachment Title"; case FieldType.attMediaType: "Attachment Media Type"
        case FieldType.attFileName: "Attachment File Name"; case FieldType.attMTime: "Attachment Modification Time"
        case FieldType.attContent: "Attachment Content"; case FieldType.customText: "Custom Fields"
        default: String(format: "Field 0x%02x", ft)
        }
    }

    static let timeFields: Set<UInt8> = [FieldType.ctime, FieldType.pmtime, FieldType.atime, FieldType.xtime, FieldType.rmtime, FieldType.attMTime]

    /// GetFieldValue equality: times and integers compared by value, text by content.
    static func sameValue(_ a: Entry, _ b: Entry, _ ft: UInt8) -> Bool {
        if timeFields.contains(ft) { return (a.raw(ft).flatMap(decodeTime) ?? 0) == (b.raw(ft).flatMap(decodeTime) ?? 0) }
        switch ft {
        case FieldType.dca: return a.dcaValue(shift: false) == b.dcaValue(shift: false)
        case FieldType.shiftDCA: return a.dcaValue(shift: true) == b.dcaValue(shift: true)
        case FieldType.xtimeInterval: return a.expiryIntervalDays == b.expiryIntervalDays
        case FieldType.kbShortcut: return a.keyboardShortcut == b.keyboardShortcut
        case FieldType.protected: return a.isProtected == b.isProtected
        default: return (a.raw(ft) ?? Data()) == (b.raw(ft) ?? Data())
        }
    }

    /// Copies one field (SetFieldValue / CopyTime).
    static func copyField(_ ft: UInt8, from src: Entry, to dst: inout Entry) {
        dst.setRaw(ft, src.raw(ft))
    }

    // MARK: Compare

    public enum Location: Sendable { case current, comparison, both }

    public struct Item: Identifiable, Equatable, Sendable {
        public var id: Int
        public var group: String, title: String, user: String
        public var uuid0: UUID?, uuid1: UUID?
        /// Fields that differ (field type codes).
        public var diffs: Set<UInt8>
        public var location: Location
        public var unknownFields0: Bool, unknownFields1: Bool
        public var isProtected0: Bool
    }

    public struct Result: Equatable, Sendable {
        public var onlyInCurrent: [Item] = []
        public var onlyInComparison: [Item] = []
        public var conflicts: [Item] = []
        public var identical: [Item] = []
        public init() {}
    }

    static func emptyIfWhitespace(_ s: String) -> String { s.allSatisfy { $0 == " " || $0 == "\t" || $0 == "\r" || $0 == "\n" } ? "" : s }

    /// PWScore::Compare. `fields` are the field codes selected in the Advanced dialog.
    public static func compare(current: PasswordDatabase, other: PasswordDatabase, fields: Set<UInt8>,
                               subset: EntrySubset? = nil, treatWhitespaceAsEmpty: Bool = false) -> Result {
        var r = Result()
        let curDefault = current.preferences.defaultPolicy, othDefault = other.preferences.defaultPolicy
        var nCur = 0, nComp = 0, nConf = 0, nIdent = 0
        for cur in sortedByUUID(current.entries) {
            if let s = subset, !s.matches(cur) { continue }
            guard let comp = other.find(group: cur.group, title: cur.title, user: cur.username) else {
                nCur += 1
                r.onlyInCurrent.append(Item(id: nCur, group: cur.group, title: cur.title, user: cur.username, uuid0: cur.uuid, uuid1: nil,
                                            diffs: [], location: .current, unknownFields0: cur.unknownFieldCount > 0, unknownFields1: false,
                                            isProtected0: cur.isProtected))
                continue
            }
            var d = Set<UInt8>()
            let curP = cur.isDependent ? (current.base(of: cur) ?? cur) : cur
            let cmpP = comp.isDependent ? (other.base(of: comp) ?? comp) : comp
            for ft in [FieldType.password, FieldType.twoFactorKey, FieldType.totpConfig, FieldType.totpStartTime, FieldType.totpTimeStep, FieldType.totpLength]
            where fields.contains(ft) && (curP.raw(ft) ?? Data()) != (cmpP.raw(ft) ?? Data()) { d.insert(ft) }
            func cf(_ ft: UInt8, ws: Bool = false) {
                guard fields.contains(ft) else { return }
                if ws && treatWhitespaceAsEmpty {
                    if emptyIfWhitespace(cur.text(ft)) != emptyIfWhitespace(comp.text(ft)) { d.insert(ft) }
                } else if !sameValue(cur, comp, ft) { d.insert(ft) }
            }
            cf(FieldType.notes, ws: true); cf(FieldType.customText)
            for ft in [FieldType.ctime, FieldType.pmtime, FieldType.atime, FieldType.xtime, FieldType.rmtime, FieldType.xtimeInterval] { cf(ft) }
            cf(FieldType.url, ws: true); cf(FieldType.autotype, ws: true); cf(FieldType.pwHistory); cf(FieldType.policyName)
            if cur.policyName.isEmpty && comp.policyName.isEmpty {
                if fields.contains(FieldType.policy) {
                    let a = cur.passwordPolicy ?? curDefault, b = comp.passwordPolicy ?? othDefault
                    if !policiesEqual(a, b) { d.insert(FieldType.policy) }
                }
                cf(FieldType.symbols)
            }
            for ft in [FieldType.runCommand, FieldType.dca, FieldType.shiftDCA, FieldType.email, FieldType.protected, FieldType.kbShortcut] { cf(ft) }
            var item = Item(id: 0, group: cur.group, title: cur.title, user: cur.username, uuid0: cur.uuid, uuid1: comp.uuid,
                            diffs: d, location: .both, unknownFields0: cur.unknownFieldCount > 0, unknownFields1: comp.unknownFieldCount > 0,
                            isProtected0: cur.isProtected)
            if d.isEmpty { nIdent += 1; item.id = nIdent; r.identical.append(item) }
            else { nConf += 1; item.id = nConf; r.conflicts.append(item) }
        }
        for comp in sortedByUUID(other.entries) {
            if let s = subset, !s.matches(comp) { continue }
            if current.find(group: comp.group, title: comp.title, user: comp.username) == nil {
                nComp += 1
                r.onlyInComparison.append(Item(id: nComp, group: comp.group, title: comp.title, user: comp.username, uuid0: nil, uuid1: comp.uuid,
                                               diffs: [], location: .comparison, unknownFields0: false, unknownFields1: comp.unknownFieldCount > 0,
                                               isProtected0: false))
            }
        }
        return r
    }

    /// Upstream iterates its std::map keyed by UUID.
    static func sortedByUUID(_ e: [Entry]) -> [Entry] {
        e.sorted { $0.uuid.bytes.lexicographicallyPrecedes($1.uuid.bytes) }
    }

    /// GROUPTITLEUSERINCHEVRONS
    public static func chevrons(_ g: String, _ t: String, _ u: String) -> String { "«\(g)» «\(t)» «\(u)»" }

    static func gtuLess(_ a: (String, String, String), _ b: (String, String, String)) -> Bool {
        func lt(_ x: String, _ y: String) -> Bool { Array(x.unicodeScalars).lexicographicallyPrecedes(Array(y.unicodeScalars)) { $0.value < $1.value } }
        if a.0 != b.0 { return lt(a.0, b.0) }
        if a.1 != b.1 { return lt(a.1, b.1) }
        return lt(a.2, b.2)
    }

    /// Compare report text (CCompareResultsDlg::WriteReportData).
    public static func report(_ r: Result, currentName: String, comparisonName: String) -> String {
        var lines = [String]()
        func sorted(_ items: [Item]) -> [Item] {
            items.sorted { $0.group.localizedCaseInsensitiveCompare($1.group) != .orderedSame ? $0.group.localizedCaseInsensitiveCompare($1.group) == .orderedAscending
                : $0.title.localizedCaseInsensitiveCompare($1.title) != .orderedSame ? $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending
                : $0.user.localizedCaseInsensitiveCompare($1.user) == .orderedAscending }
        }
        func stats(_ i: Item) -> String { "\tGroup:'\(i.group)'; Title:'\(i.title)'; User:'\(i.user)'" }
        if !r.onlyInCurrent.isEmpty {
            lines.append("Entries only in current database (\(currentName)):")
            lines += sorted(r.onlyInCurrent).map(stats); lines.append("")
        }
        if !r.onlyInComparison.isEmpty {
            lines.append("Entries only in comparison database (\(comparisonName)):")
            lines += sorted(r.onlyInComparison).map(stats); lines.append("")
        }
        if !r.conflicts.isEmpty {
            lines.append("Entries in both databases but with differences:")
            let order: [(UInt8, String)] = [
                (FieldType.password, " 'Password'"), (FieldType.notes, " 'Notes'"), (FieldType.customText, "Custom Fields"),
                (FieldType.url, " 'URL'"), (FieldType.autotype, " 'AutoType'"), (FieldType.pwHistory, " 'Password History'"),
                (FieldType.policy, " 'Password Policy'"), (FieldType.runCommand, " 'Run Command'"), (FieldType.dca, " 'DCA'"),
                (FieldType.shiftDCA, " 'Shift+DCA'"), (FieldType.email, " 'Email'"), (FieldType.protected, " 'protected'"),
                (FieldType.symbols, " 'symbols'"), (FieldType.policyName, " 'Policy Name'"), (FieldType.kbShortcut, "Keyboard Shortcut"),
                (FieldType.ctime, " 'Creation Time'"), (FieldType.pmtime, " 'Password Modification Time'"), (FieldType.atime, " 'Last Access Time'"),
                (FieldType.xtime, " 'Password Expiry Time'"), (FieldType.rmtime, " 'Record Modification Time'"),
                (FieldType.xtimeInterval, " 'Password Expiry Time Interval'"),
                (FieldType.twoFactorKey, " 'Two Factor Key'"),
            ]
            for i in sorted(r.conflicts) {
                lines.append("\tEntry - Group:\"\(i.group)\"; Title:\"\(i.title)\"; User:\"\(i.user)\"\n\t\thas differences in the following fields:")
                lines.append(order.filter { i.diffs.contains($0.0) }.map(\.1).joined())
            }
            lines.append("")
        }
        return lines.joined(separator: "\n")
    }

    // MARK: Policies (ProcessPolicyName / ReconcileNamedPolicy)

    public struct PolicyState {
        public var renamed: [String: String] = [:]
        public var added: [String] = []
        public init() {}
    }

    /// Returns true if the entry was updated. New named policies are added to `db`.
    @discardableResult
    static func processPolicyName(_ db: inout PasswordDatabase, original: PasswordDatabase, other: PasswordDatabase, entry: inout Entry,
                                  otherPolicyName: String, state: inout PolicyState, dateTime: String, format: String) -> Bool {
        if otherPolicyName.isEmpty {
            let to = original.preferences.defaultPolicy, from = other.preferences.defaultPolicy
            if !policiesEqual(to, from) {
                entry.passwordPolicy = from
                if !from.symbols.isEmpty { entry.symbols = from.symbols }
                return true
            }
            return false
        }
        guard let fromPolicy = other.namedPolicies[otherPolicyName] else { return false }
        var name = otherPolicyName
        let inThis = original.namedPolicies[name]
        if let p = inThis, policiesEqual(p, fromPolicy) { return false }
        if inThis != nil {
            if let r = state.renamed[name] { name = r } else {
                let n = String(format: format, name, dateTime)
                if !state.renamed.values.contains(n) { state.renamed[name] = n }
                name = n
            }
        }
        if !state.added.contains(name) {
            var m = db.namedPolicies; m[name] = fromPolicy; db.namedPolicies = m
            state.added.append(name)
        }
        entry.policyName = name
        return true
    }

    /// PWSUtil::GetTimeStamp(true): "YYYY/MM/DD HH:MM:SS" local time.
    public static func timeStamp(_ now: Date) -> String { PWSTime.format(Int64(now.timeIntervalSince1970), .exportImport) }

    // MARK: Merge

    public struct MergeOutcome: Sendable {
        public var report: [String] = []
        public var summary = ""
        public var touched: [UUID] = []
        public var added = 0, conflicts = 0, aliases = 0, shortcuts = 0, emptyGroups = 0
    }

    static func plural(_ n: Int, _ one: String, _ many: String) -> String { n == 1 ? one : many }

    /// PWScore::Merge. Lookups are made against the database as it was before
    /// the merge, since upstream only executes its commands at the end.
    public static func merge(into db: inout PasswordDatabase, from other: PasswordDatabase, subset: EntrySubset? = nil, now: Date = Date()) -> MergeOutcome {
        let original = db
        var out = MergeOutcome()
        let dateTime = timeStamp(now)
        let stamp = dateTime.replacingOccurrences(of: "/", with: "").replacingOccurrences(of: ":", with: "")
        var policies = PolicyState()
        var added = [(String, String, String)](), aliasesAdded = [(String, String, String)](), shortcutsAdded = [(String, String, String)]()
        let otherTypes = other.entryTypes()
        let curTypes = original.entryTypes()

        for oth in sortedByUUID(other.entries) {
            var item = oth
            var et = otherTypes[oth.uuid] ?? .normal
            let kb = oth.keyboardShortcut
            let kbOwner = kb != 0 ? original.entries.first { $0.keyboardShortcut == kb } : nil
            if oth.isDependent { continue }
            if let s = subset, !s.matches(oth) { continue }
            let g = oth.group, t = oth.title, u = oth.username
            let mergedEntry = chevrons(g, t, u)
            let baseUUID = oth.uuid
            var newBaseUUID = baseUUID

            func removeShortcutIfUsed() {
                guard let owner = kbOwner else { return }
                item.setRaw(FieldType.kbShortcut, nil)
                out.report.append("Entry keyboard shortcut merged entry \(mergedEntry) is already allocated to entry \(chevrons(owner.group, owner.title, owner.username)). It has been removed from the merged entry.")
            }

            if let cur = original.find(group: g, title: t, user: u) {
                var diffs = [String]()
                func pw(_ e: Entry) -> String { switch e.kind { case .alias: "[Alias]"; case .shortcut: "[Shortcut]"; case .normal: e.password } }
                func byte(_ e: Entry, _ ft: UInt8, _ def: UInt8) -> UInt8 { e.raw(ft)?.first ?? def }
                if pw(oth) != pw(cur) { diffs.append("Password") }
                if oth.twoFactorKey != cur.twoFactorKey { diffs.append("Two Factor Key") }
                if byte(oth, FieldType.totpConfig, 0) != byte(cur, FieldType.totpConfig, 0) { diffs.append("Authentication Code Config") }
                if (oth.raw(FieldType.totpStartTime).flatMap(decodeTime) ?? 0) != (cur.raw(FieldType.totpStartTime).flatMap(decodeTime) ?? 0) { diffs.append("Authentication Code Start Time") }
                if byte(oth, FieldType.totpTimeStep, 30) != byte(cur, FieldType.totpTimeStep, 30) { diffs.append("Authentication Code Time Step") }
                if byte(oth, FieldType.totpLength, 6) != byte(cur, FieldType.totpLength, 6) { diffs.append("Authentication Code Length") }
                if oth.notes != cur.notes { diffs.append("Notes") }
                if oth.text(FieldType.customText) != cur.text(FieldType.customText) { diffs.append("Custom Fields") }
                if oth.url != cur.url { diffs.append("URL") }
                if oth.autotype != cur.autotype { diffs.append("AutoType") }
                if oth.text(FieldType.pwHistory) != cur.text(FieldType.pwHistory) { diffs.append("History") }
                if oth.policyName.isEmpty && cur.policyName.isEmpty {
                    let a = cur.passwordPolicy ?? original.preferences.defaultPolicy
                    let b = oth.passwordPolicy ?? other.preferences.defaultPolicy
                    if !policiesEqual(a, b) { diffs.append("Password Policy") }
                }
                if oth.xtimeT != cur.xtimeT { diffs.append("Password Expiry Date") }
                if oth.expiryIntervalDays != cur.expiryIntervalDays { diffs.append("Password Expiry Interval") }
                if oth.runCommand != cur.runCommand { diffs.append("Run Command") }
                if oth.dcaValue(shift: false) != cur.dcaValue(shift: false) { diffs.append("DCA") }
                if oth.email != cur.email { diffs.append("e-mail") }
                if oth.symbols != cur.symbols { diffs.append("Symbols") }
                if oth.dcaValue(shift: true) != cur.dcaValue(shift: true) { diffs.append("Shift+DCA") }
                let curPN = cur.policyName, othPN = oth.policyName
                let curP = curPN.isEmpty ? nil : original.namedPolicies[curPN]
                let othP = othPN.isEmpty ? nil : other.namedPolicies[othPN]
                if (curP != nil) != (othP != nil) || curPN != othPN || (curP != nil && othP != nil && !policiesEqual(curP!, othP!)) {
                    diffs.append("Password Policy Name")
                }

                if !diffs.isEmpty {
                    let newTitle = "\(t)-merged-\(stamp)"
                    out.report.append("Conflicting entries for «\(g)» «\(t)» «\(u)».\n  Adding merged entry as «\(g)» «\(newTitle)» «\(u)».\n    Differing field(s): \(diffs.map { $0 + ", " }.joined())")
                    if original.entry(baseUUID) != nil { item.uuid = UUID(); newBaseUUID = item.uuid }
                    processPolicyName(&db, original: original, other: other, entry: &item, otherPolicyName: oth.policyName,
                                      state: &policies, dateTime: dateTime, format: "%@ - Merged %@")
                    removeShortcutIfUsed()
                    item.title = newTitle
                    db.entries.append(item); out.touched.append(item.uuid)
                    out.conflicts += 1
                } else {
                    // Identical entry already here: dependents attach to ours if it can be their base.
                    let curType = curTypes[cur.uuid] ?? .normal
                    if curType == .normal || curType == et { newBaseUUID = cur.uuid } else { et = .normal }
                }
            } else {
                if original.entry(baseUUID) != nil { item.uuid = UUID(); newBaseUUID = item.uuid }
                processPolicyName(&db, original: original, other: other, entry: &item, otherPolicyName: oth.policyName,
                                  state: &policies, dateTime: dateTime, format: "%@ - Merged %@")
                removeShortcutIfUsed()
                db.entries.append(item); out.touched.append(item.uuid)
                added.append((g, t, u))
                out.added += 1
            }

            if et == .aliasBase || et == .shortcutBase {
                let alias = et == .aliasBase
                for dep in other.entries {
                    guard dep.baseUUID == baseUUID, alias ? (dep.kind == .alias(base: baseUUID)) : (dep.kind == .shortcut(base: baseUUID)) else { continue }
                    var d = dep
                    if original.entry(dep.uuid) != nil { d.uuid = UUID() }
                    // Upstream never renames dependents (bTitleRenamed stays false), so a clash just skips it.
                    if original.find(group: d.group, title: d.title, user: d.username) != nil { continue }
                    if alias { d.makeAlias(of: newBaseUUID) } else { d.makeShortcut(of: newBaseUUID) }
                    db.entries.append(d); out.touched.append(d.uuid)
                    if alias { aliasesAdded.append((d.group, d.title, d.username)); out.aliases += 1 }
                    else { shortcutsAdded.append((d.group, d.title, d.username)); out.shortcuts += 1 }
                }
            }
        }

        func list(_ items: [(String, String, String)], _ one: String, _ many: String) {
            guard !items.isEmpty else { return }
            out.report.append("\nThe following new \(plural(items.count, one, many)) \(plural(items.count, "was", "were")) merged into this database:")
            for i in items.sorted(by: gtuLess) { out.report.append("\t" + chevrons(i.0, i.1, i.2)) }
        }
        list(added, "entry", "entries")
        list(aliasesAdded, "alias", "aliases")
        list(shortcutsAdded, "shortcut", "shortcuts")

        // Empty groups
        var groups = db.emptyGroups
        for eg in other.emptyGroups {
            if original.emptyGroups.contains(eg) { continue }
            if let s = subset, !PWSMatch.match(s.text, eg, PWSMatchRule(rawValue: s.rule.rawValue) ?? .equals, caseSensitive: s.caseSensitive) { continue }
            groups.append(eg)
            out.emptyGroups += 1
        }
        if out.emptyGroups > 0 { db.emptyGroups = groups }

        let total = out.added + out.conflicts + out.aliases + out.shortcuts + out.emptyGroups
        out.summary = "\nMerge completed: \(total) \(plural(total, "entry", "entries")) added (\(out.conflicts) \(plural(out.conflicts, "conflict", "conflicts")), \(out.aliases) \(plural(out.aliases, "alias", "aliases")), \(out.shortcuts) \(plural(out.shortcuts, "shortcut", "shortcuts")), \(out.emptyGroups) \(plural(out.emptyGroups, "empty group", "empty groups")))"
        out.report.append(out.summary)
        return out
    }

    // MARK: Synchronize

    /// Fields that make no sense to synchronise (GROUPTITLE, UUID, ATTREF and the internal base/alias UUIDs).
    static let inappropriateSyncFields: Set<UInt8> = [0x00, FieldType.uuid, 0x1a, 0x41, 0x42, 0x43]

    /// PWScore::SyncItem. Returns true if `dst` changed.
    @discardableResult
    static func syncItem(from src: Entry, to dst: inout Entry, fields: Set<UInt8>, db: inout PasswordDatabase, original: PasswordDatabase,
                         other: PasswordDatabase, policies: inout PolicyState, dateTime: String) -> Bool {
        var updated = false
        for ft in fields.subtracting(inappropriateSyncFields).sorted() where ft >= 2 {
            if ft == FieldType.policyName {
                if processPolicyName(&db, original: original, other: other, entry: &dst, otherPolicyName: src.policyName,
                                     state: &policies, dateTime: dateTime, format: "%@ - Sync'd %@") { updated = true }
            } else if !sameValue(src, dst, ft) {
                updated = true
                copyField(ft, from: src, to: &dst)
            }
        }
        return updated
    }

    public struct SyncOutcome: Sendable {
        public var report: [String] = []
        public var summary = ""
        public var updated = 0
        public var touched: [UUID] = []
    }

    /// PWScore::Synchronize: updates the selected fields of entries matching on group/title/user.
    public static func synchronize(into db: inout PasswordDatabase, from other: PasswordDatabase, fields: Set<UInt8>,
                                   subset: EntrySubset? = nil, now: Date = Date()) -> SyncOutcome {
        let original = db
        var out = SyncOutcome()
        var policies = PolicyState()
        let dateTime = timeStamp(now)
        var updated = [(String, String, String)]()
        for oth in sortedByUUID(other.entries) {
            if oth.isDependent { continue }
            if let s = subset, !s.matches(oth) { continue }
            guard let cur = original.find(group: oth.group, title: oth.title, user: oth.username), !cur.isProtected,
                  let idx = db.entries.firstIndex(where: { $0.uuid == cur.uuid }) else { continue }
            var upd = db.entries[idx]
            if syncItem(from: oth, to: &upd, fields: fields, db: &db, original: original, other: other, policies: &policies, dateTime: dateTime) {
                db.entries[idx] = upd
                out.touched.append(upd.uuid)
                updated.append((oth.group, oth.title, oth.username))
                out.updated += 1
            }
        }
        if out.updated > 0 {
            out.report.append("\nThe following \(plural(out.updated, "entry", "entries")) \(plural(out.updated, "was", "were")) updated:")
            for i in updated.sorted(by: gtuLess) { out.report.append("\t" + chevrons(i.0, i.1, i.2)) }
        }
        out.summary = "\nSynchronize completed: \(out.updated) \(plural(out.updated, "entry", "entries")) updated"
        out.report.append(out.summary)
        return out
    }

    // MARK: Compare-results actions

    /// DboxMain::CopyCompareResult (one entry, comparison -> current). Returns the UUID used.
    @discardableResult
    public static func copyEntry(_ fromUUID: UUID, toUUID: UUID?, into db: inout PasswordDatabase, from other: PasswordDatabase, now: Date = Date()) -> UUID? {
        guard let from = other.entry(fromUUID) else { return nil }
        let original = db
        var item = from
        if original.entry(fromUUID) == nil { item.uuid = fromUUID } else { item.uuid = toUUID ?? UUID() }
        if let b = from.baseUUID, original.entry(b) == nil, let base = other.entry(b) {
            if let match = original.find(group: base.group, title: base.title, user: base.username) {
                if case .alias = from.kind { item.makeAlias(of: match.uuid) } else { item.makeShortcut(of: match.uuid) }
            } else {
                db.entries.append(base)
            }
        }
        var policies = PolicyState()
        processPolicyName(&db, original: original, other: other, entry: &item, otherPolicyName: from.policyName,
                          state: &policies, dateTime: timeStamp(now), format: "%@ - Copied %@")
        if let existing = original.find(group: item.group, title: item.title, user: item.username),
           let i = db.entries.firstIndex(where: { $0.uuid == existing.uuid }) {
            item.uuid = existing.uuid
            db.entries[i] = item
        } else {
            let kb = item.keyboardShortcut
            if kb != 0, original.entries.contains(where: { $0.keyboardShortcut == kb }) { item.setRaw(FieldType.kbShortcut, nil) }
            db.entries.append(item)
        }
        return item.uuid
    }

    /// DboxMain::CopyAllCompareResult.
    public static func copyAll(_ pairs: [(from: UUID, to: UUID?)], into db: inout PasswordDatabase, from other: PasswordDatabase, now: Date = Date()) -> [UUID] {
        pairs.compactMap { copyEntry($0.from, toUUID: $0.to, into: &db, from: other, now: now) }
    }

    /// DboxMain::SynchCompareResult / SynchAllCompareResult.
    public static func syncEntries(_ pairs: [(from: UUID, to: UUID)], fields: Set<UInt8>, into db: inout PasswordDatabase,
                                   from other: PasswordDatabase, now: Date = Date()) -> [UUID] {
        let original = db
        var policies = PolicyState()
        var touched = [UUID]()
        for p in pairs {
            guard let src = other.entry(p.from), let i = db.entries.firstIndex(where: { $0.uuid == p.to }) else { continue }
            var dst = db.entries[i]
            if syncItem(from: src, to: &dst, fields: fields, db: &db, original: original, other: other, policies: &policies, dateTime: timeStamp(now)) {
                db.entries[i] = dst
                touched.append(dst.uuid)
            }
        }
        return touched
    }

    /// True if no two entries share group/title/user (PWScore::InitialiseGTU).
    public static func hasUniqueGTU(_ db: PasswordDatabase) -> Bool {
        var seen = Set<[String]>()
        for e in db.entries where !seen.insert([e.group, e.title, e.username]).inserted { return false }
        return true
    }
}
