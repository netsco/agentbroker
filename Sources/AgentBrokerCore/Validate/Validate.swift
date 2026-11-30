import Foundation

/// Port of upstream PWHistList parsing (core/PWHistory.cpp), used to detect
/// and rebuild damaged password histories.
public struct PWHistList: Equatable, Sendable {
    public var saving = false
    public var maxEntries = 0
    public var entries: [(time: Int64, password: String)] = []
    /// 0 = fine, -1 = unrecoverable, else number of bad entries.
    public var errors = 0

    public static func == (a: PWHistList, b: PWHistList) -> Bool {
        a.saving == b.saving && a.maxEntries == b.maxEntries && a.errors == b.errors &&
            a.entries.map(\.time) == b.entries.map(\.time) && a.entries.map(\.password) == b.entries.map(\.password)
    }

    /// istream >> hex: leading hex digits (after whitespace); nil if none.
    static func hex(_ s: ArraySlice<Unicode.Scalar>) -> Int? {
        var it = s.drop { $0 == " " || $0 == "\t" }
        var v = 0, any = false
        while let c = it.first, let d = Int(String(c), radix: 16) { v = v &* 16 &+ d; any = true; it = it.dropFirst() }
        return any ? v : nil
    }

    public init(_ pwh: String) {
        let s = Array(pwh.unicodeScalars)
        let len = s.count
        if len < 5 { errors = len != 0 ? 1 : 0; return }
        let status = s[0] != "0"
        guard let mx = Self.hex(s[1..<3]) else { errors = -1; return }
        maxEntries = mx
        guard let n = Self.hex(s[3..<5]) else { errors = -1; return }
        func sub(_ a: Int, _ l: Int) -> ArraySlice<Unicode.Scalar> { a >= len ? [] : s[a..<min(len, a + l)] }
        if len - 5 < 12 * n {
            var offset = 5, err = false
            while offset < len {
                offset += 8
                if offset + 4 >= len { err = true; break }
                guard let pl = Self.hex(sub(offset, 4)), pl > 0, offset + 4 + pl <= len else { err = true; break }
                offset += 4 + pl
            }
            if err || offset != len { errors = n; return }
        }
        if n == 0 && len != 5 { errors = -1; saving = status; return }
        var offset = 5
        for _ in 0..<n {
            if offset >= len { errors += 1; break }
            guard let t = Self.hex(sub(offset, 8)) else { errors += 1; continue }
            offset += 8
            if offset >= len { break }
            let pl = Self.hex(sub(offset, 4)) ?? 0
            if offset + 4 + pl > len { break }
            if pl == 0 { errors += 1; continue }
            offset += 4
            entries.append((Int64(t), AutoTypeParser.string(Array(s[offset..<(offset + pl)]))))
            offset += pl
        }
        entries.sort { $0.time < $1.time }
        errors += n - entries.count
        saving = status
    }

    /// operator StringX(): sorted, trimmed to max, re-encoded.
    public var encoded: String {
        var list = entries.sorted { $0.time < $1.time }
        if list.count > maxEntries { list.removeFirst(list.count - maxEntries) }
        var out = String(format: "%1x%02x%02x", saving ? 1 : 0, maxEntries, list.count)
        for e in list { out += String(format: "%08lx%04lx", UInt(truncatingIfNeeded: e.time), e.password.unicodeScalars.count) + e.password }
        return out
    }

    /// CItemData::ValidatePWHistory: returns the corrected field (nil = clear) if it needed fixing.
    public static func fix(_ pwh: String) -> String?? {
        guard !pwh.isEmpty else { return .none }
        if pwh.unicodeScalars.count < 5 { return .some(nil) }
        var l = PWHistList(pwh)
        if l.errors == 0 { return .none }
        if l.errors == -1 { return .some(nil) }
        if l.maxEntries == 0 && l.entries.isEmpty { return .some(nil) }
        if l.entries.count > l.maxEntries { l.maxEntries = l.entries.count }
        let rebuilt = l.encoded
        return rebuilt == pwh ? .none : .some(rebuilt)
    }
}

/// Port of upstream PWScore::Validate plus the read-time fixes
/// (TestAndFixNullUUID / TestAndFixDupUUID / ProcessPasswordPolicy) and the
/// dependent-entry checks of ParseDependants.
public enum DatabaseValidator {
    public struct Results: Equatable, Sendable {
        public var invalidUUIDs = 0, duplicateUUIDs = 0, emptyTitles = 0, emptyPasswords = 0
        public var duplicateGTU = 0, historiesFixed = 0, excessiveText = 0, policyNamesCleared = 0
        public var aliasesRepointed = 0, brokenAliases = 0, brokenShortcuts = 0, emptyGroupsRemoved = 0
        public var totalIssues: Int {
            invalidUUIDs + duplicateUUIDs + emptyTitles + emptyPasswords + duplicateGTU + historiesFixed + excessiveText
                + aliasesRepointed + brokenAliases + brokenShortcuts + policyNamesCleared + emptyGroupsRemoved
        }
        /// Number of problems that changed the database.
        public var totalFixed: Int {
            invalidUUIDs + duplicateUUIDs + emptyTitles + emptyPasswords + duplicateGTU + historiesFixed + policyNamesCleared
                + aliasesRepointed + emptyGroupsRemoved
        }
    }

    public struct Outcome: Sendable {
        public var results = Results()
        public var report: [String] = []
        public var touched: [UUID] = []
    }

    /// Upstream MAXTEXTCHARS (Windows UI text controls).
    public static let maxTextChars = 30000

    static let textFields: [UInt8] = [FieldType.group, FieldType.title, FieldType.user, FieldType.notes, FieldType.password,
                                      FieldType.url, FieldType.autotype, FieldType.pwHistory, FieldType.policy, FieldType.runCommand,
                                      FieldType.email, FieldType.symbols, FieldType.policyName, FieldType.twoFactorKey,
                                      FieldType.ccNumber, FieldType.ccExpiry, FieldType.ccVerifValue, FieldType.ccPIN, FieldType.customText]

    static func entryLine(_ g: String, _ t: String, _ u: String, _ extra: String = "") -> String {
        "\tGroup='\(g)', Title='\(t)', User='\(u)' \(extra)"
    }

    typealias GTU = (String, String, String)
    static func sorted(_ v: [GTU]) -> [GTU] { v.sorted(by: DatabaseCompare.gtuLess) }

    public static func validate(_ db: inout PasswordDatabase, maxChars: Int = maxTextChars, readOnly: Bool = false) -> Outcome {
        var out = Outcome()
        var r = Results()
        var touched = Set<UUID>()
        let zero = UUID(uuid: (0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0))

        // Read-time UUID fixes (by index: entries are UUID-keyed elsewhere).
        var badUUID = [GTU](), dupUUID = [GTU]()
        var seen = Set<UUID>()
        var clearedPolicy = [GTU]()
        for i in db.entries.indices {
            let e = db.entries[i]
            if e.raw(FieldType.uuid)?.count != 16 || e.uuid == zero {
                badUUID.append((e.group, e.title, e.username)); r.invalidUUIDs += 1
                db.entries[i].uuid = UUID()
            } else if seen.contains(e.uuid) {
                dupUUID.append((e.group, e.title, e.username)); r.duplicateUUIDs += 1
                db.entries[i].uuid = UUID()
            }
            seen.insert(db.entries[i].uuid)
            if db.entries[i].uuid != e.uuid { touched.insert(db.entries[i].uuid) }
            // A policy and a policy name can't both be set; unknown names are dropped.
            var x = db.entries[i]
            if x.passwordPolicy != nil && !x.policyName.isEmpty { x.policyName = "" }
            if !x.policyName.isEmpty && db.namedPolicies[x.policyName] == nil { x.policyName = "" }
            if x != db.entries[i] { db.entries[i] = x; touched.insert(x.uuid); r.policyNamesCleared += 1; clearedPolicy.append((x.group, x.title, x.username)) }
        }

        // Dependents: an alias of an alias is pointed at the original base;
        // a missing base is reported for manual review.
        var brokenAliases = [GTU](), brokenShortcuts = [GTU](), repointed = [GTU]()
        for i in db.entries.indices {
            let e = db.entries[i]
            switch e.kind {
            case .alias(let b):
                if let base = db.entry(b) {
                    if case .alias(let bb) = base.kind, bb != e.uuid, db.entry(bb) != nil {
                        db.entries[i].makeAlias(of: bb); touched.insert(e.uuid)
                        repointed.append((e.group, e.title, e.username)); r.aliasesRepointed += 1
                    }
                } else { brokenAliases.append((e.group, e.title, e.username)); r.brokenAliases += 1 }
            case .shortcut(let b):
                if db.entry(b) == nil { brokenShortcuts.append((e.group, e.title, e.username)); r.brokenShortcuts += 1 }
            case .normal: break
            }
        }

        // PWScore::Validate
        var setGTU = Set<[String]>()
        var emptyTitle = [(String, String, String, String)](), nonUnique = [(String, String, String, String)]()
        var emptyPassword = [GTU](), pwh = [GTU](), bigText = [GTU]()
        var maxSize = 0
        var emptyGroups = db.emptyGroups
        let originalEmptyGroups = emptyGroups
        for i in db.entries.indices {
            let ci = db.entries[i]
            var fixed = ci
            let g = ci.group, u = ci.username
            var t = ci.title
            if t.isEmpty {
                var n = 0, nt = ""
                repeat { n += 1; nt = "MISSING TITLE # \(n)" } while !setGTU.insert([g, nt, u]).inserted
                fixed.title = nt
                emptyTitle.append((g, t, u, nt)); r.emptyTitles += 1
                t = nt
            } else if !setGTU.insert([g, t, u]).inserted {
                var n = 0, nt = ""
                repeat { n += 1; nt = t + " Duplicate # \(n)" } while !setGTU.insert([g, nt, u]).inserted
                fixed.title = nt
                nonUnique.append((g, t, u, nt)); r.duplicateGTU += 1
                t = nt
            }
            if ci.password.isEmpty {
                fixed.password = "MISSING PASSWORD"
                emptyPassword.append((g, t, u)); r.emptyPasswords += 1
            }
            if case .some(let newValue) = PWHistList.fix(fixed.text(FieldType.pwHistory)) {
                fixed.setText(FieldType.pwHistory, newValue ?? "")
                pwh.append((g, t, u)); r.historiesFixed += 1
            }
            if maxChars > 0 && !readOnly && !ci.isProtected &&
                textFields.contains(where: { ci.text($0).unicodeScalars.count > maxChars }) {
                maxSize = max(maxSize, ci.size)
                bigText.append((g, t, u)); r.excessiveText += 1
            }
            // Empty groups can't contain entries.
            emptyGroups.removeAll { $0 == g || (g.count > $0.count + 1 && g.hasPrefix($0 + ".")) }
            if fixed != ci { db.entries[i] = fixed; touched.insert(fixed.uuid) }
        }
        // An empty group can't have an empty sub-group.
        let sortedGroups = emptyGroups.sorted()
        emptyGroups = sortedGroups.enumerated().filter { i, g in
            !(i + 1 < sortedGroups.count && sortedGroups[i + 1].hasPrefix(g + "."))
        }.map(\.element)
        let removedGroups = Set(originalEmptyGroups).subtracting(emptyGroups).sorted()
        if Set(emptyGroups) != Set(originalEmptyGroups) {
            r.emptyGroupsRemoved = originalEmptyGroups.count - emptyGroups.count
            db.emptyGroups = emptyGroups
        }

        // Report
        var rpt = [String]()
        if r.totalIssues > 0 {
            rpt.append(""); rpt.append("The following ERRORS were detected and were FIXED.")
            if !badUUID.isEmpty {
                rpt.append(""); rpt.append("The following entries had an invalid UUID field.  This has been corrected.")
                rpt += sorted(badUUID).map { entryLine($0.0, $0.1, $0.2) }
            }
            if !dupUUID.isEmpty {
                rpt.append(""); rpt.append("The following entries had a duplicate UUID field.  This has been corrected.")
                rpt += sorted(dupUUID).map { entryLine($0.0, $0.1, $0.2) }
            }
            func four(_ v: [(String, String, String, String)]) -> [String] {
                v.sorted { DatabaseCompare.gtuLess(($0.0, $0.1, $0.2), ($1.0, $1.1, $1.2)) || (($0.0, $0.1, $0.2) == ($1.0, $1.1, $1.2) && $0.3 < $1.3) }
                    .map { entryLine($0.0, $0.1, $0.2, "- Its title has been changed to:'\($0.3)'") }
            }
            if !emptyTitle.isEmpty {
                rpt.append(""); rpt.append("The following entries had an empty Title field, which is not permitted.")
                rpt += four(emptyTitle)
            }
            if !emptyPassword.isEmpty {
                rpt.append(""); rpt.append("The following entries had an empty Password field, which is not permitted. The password has been set to 'MISSING PASSWORD'")
                rpt += sorted(emptyPassword).map { entryLine($0.0, $0.1, $0.2) }
            }
            if !nonUnique.isEmpty {
                rpt.append(""); rpt.append("The following entries were duplicates of an existing entry.")
                rpt += four(nonUnique)
            }
            if !pwh.isEmpty {
                rpt.append(""); rpt.append("The following entries had an invalid Password History.  This has been rebuilt with available data.  There may be some loss of history.")
                rpt += sorted(pwh).map { entryLine($0.0, $0.1, $0.2) }
            }
            if !clearedPolicy.isEmpty {
                rpt.append(""); rpt.append("The following entries referred to a password policy name that is not in this database, or had both a policy and a policy name. The policy name has been removed.")
                rpt += sorted(clearedPolicy).map { entryLine($0.0, $0.1, $0.2) }
            }
            if !removedGroups.isEmpty {
                rpt.append(""); rpt.append("The following empty groups contained entries or other groups and are no longer marked as empty.")
                rpt += removedGroups.map { "\t" + $0 }
            }
            if !repointed.isEmpty {
                rpt.append("")
                for e in sorted(repointed) {
                    rpt.append("Entry \"\(e.0), \(e.1), \(e.2)\" has a password in the correct form for an alias, but the base entry is already an alias.")
                    rpt.append("\tThis entry has been made an alias of associated base entry.")
                }
            }
            if !brokenAliases.isEmpty || !brokenShortcuts.isEmpty || !bigText.isEmpty {
                rpt.append(""); rpt.append("The following WARNINGS were detected - you should review and fix them manually.")
            }
            if !brokenAliases.isEmpty {
                rpt.append(""); rpt.append("The following entries have passwords in the correct form for an alias entry, but the base entry does not exist.")
                rpt += sorted(brokenAliases).map { entryLine($0.0, $0.1, $0.2) }
            }
            if !brokenShortcuts.isEmpty {
                rpt.append(""); rpt.append("The following entries have passwords in the correct form for a shortcut entry, but the base entry does not exist.")
                rpt += sorted(brokenShortcuts).map { entryLine($0.0, $0.1, $0.2) }
            }
            if !bigText.isEmpty {
                rpt.append("")
                var size = maxSize >> 10, unit = "KB"
                if size > 999 { size >>= 10; unit = "MB" }
                rpt.append("The following entries have one or more text fields too long to display or edit (over \(maxChars) characters).  The largest entry size found was ~\(size) \(unit).")
                rpt += sorted(bigText).map { entryLine($0.0, $0.1, $0.2) }
            }
        }
        out.results = r
        out.report = rpt
        out.touched = Array(touched)
        return out
    }
}
