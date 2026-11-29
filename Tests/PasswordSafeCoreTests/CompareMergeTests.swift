// Compare / Merge / Synchronize (upstream core/CoreOtherDB.cpp), including
// ports of CommandsTest.cpp ProcessPolicyName and MergeDependentsOfIdenticalEntry.
import Foundation
import Testing
@testable import PasswordSafeCore

@Suite struct CompareMergeTests {
    func entry(_ g: String, _ t: String, _ u: String, _ p: String) -> Entry {
        var e = Entry(title: t); e.group = g; e.username = u; e.password = p; return e
    }

    @Test func compareBuckets() {
        var cur = PasswordDatabase(), oth = PasswordDatabase()
        let same = entry("G", "same", "u", "p")
        var same2 = same; same2.uuid = UUID()
        let diff = entry("G", "diff", "u", "p1")
        var diff2 = diff; diff2.password = "p2"; diff2.notes = "  "
        cur.entries = [same, diff, entry("G", "mine", "", "x")]
        oth.entries = [same2, diff2, entry("G", "theirs", "", "x")]
        let r = DatabaseCompare.compare(current: cur, other: oth, fields: [FieldType.password, FieldType.notes])
        #expect(r.onlyInCurrent.map(\.title) == ["mine"])
        #expect(r.onlyInComparison.map(\.title) == ["theirs"])
        #expect(r.conflicts.map(\.title) == ["diff"])
        #expect(r.conflicts.first?.diffs == [FieldType.password, FieldType.notes])
        #expect(r.identical.map(\.title) == ["same"])
        let ws = DatabaseCompare.compare(current: cur, other: oth, fields: [FieldType.notes], treatWhitespaceAsEmpty: true)
        #expect(ws.conflicts.isEmpty)
        // Matching is exact and case sensitive
        oth.entries = [entry("g", "same", "u", "p")]
        #expect(DatabaseCompare.compare(current: cur, other: oth, fields: [FieldType.password]).onlyInComparison.count == 1)
        let sub = EntrySubset(field: FieldType.title, rule: .begins, text: "mi", caseSensitive: true)
        #expect(DatabaseCompare.compare(current: cur, other: oth, fields: [], subset: sub).onlyInCurrent.map(\.title) == ["mine"])
    }

    @Test func mergeConflictSuffix() {
        var cur = PasswordDatabase(), oth = PasswordDatabase()
        let a = entry("G", "t", "u", "one")
        var b = a; b.password = "two"
        cur.entries = [a]; oth.entries = [b, entry("G", "new", "u", "x")]
        oth.emptyGroups = ["Empty"]
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let out = DatabaseCompare.merge(into: &cur, from: oth, now: now)
        let stamp = DatabaseCompare.timeStamp(now).replacingOccurrences(of: "/", with: "").replacingOccurrences(of: ":", with: "")
        #expect(cur.entries.count == 3)
        let renamed = cur.entries.first { $0.title.hasPrefix("t-merged-") }
        #expect(renamed?.title == "t-merged-\(stamp)")
        #expect(stamp.contains(" "))
        // Same UUID as ours, so the merged copy gets a new one
        #expect(renamed?.uuid != a.uuid)
        #expect(cur.emptyGroups == ["Empty"])
        #expect(out.conflicts == 1 && out.added == 1 && out.emptyGroups == 1)
        #expect(out.report.contains { $0.contains("Differing field(s): Password, ") })
        #expect(out.summary == "\nMerge completed: 3 entries added (1 conflict, 0 aliases, 0 shortcuts, 1 empty group)")
        // Merging again only adds nothing new except the previous conflict copy is identical now? (title differs)
        var again = cur
        let out2 = DatabaseCompare.merge(into: &again, from: oth, now: now)
        #expect(out2.added == 0 && out2.emptyGroups == 0)
    }

    /// CommandsTest.MergeDependentsOfIdenticalEntry
    @Test func mergeDependentsOfIdenticalEntry() {
        var core = PasswordDatabase(), other = PasswordDatabase()
        var ours = entry("G", "wifi", "guest", "s3cret")
        ours.passwordPolicy = PasswordPolicy(encoded: "f00000e001001001001")
        var theirs = ours; theirs.uuid = UUID()
        var al = entry("G", "wifi-lobby", "guest", "")
        al.makeAlias(of: theirs.uuid)
        core.entries = [ours]
        other.entries = [theirs, al]
        _ = DatabaseCompare.merge(into: &core, from: other)
        #expect(core.entries.count == 2)
        #expect(core.emptyGroups.isEmpty)
        #expect(core.entry(ours.uuid)?.entryType(in: core) == .aliasBase)
        let alias = core.find(group: "G", title: "wifi-lobby", user: "guest")
        #expect(alias?.kind == .alias(base: ours.uuid))
        #expect(core.dependents(of: ours.uuid).map(\.uuid) == [alias?.uuid])
    }

    /// CommandsTest.ProcessPolicyName
    @Test func processPolicyName() {
        var core = PasswordDatabase(), other = PasswordDatabase()
        let polSame = PasswordPolicy(flags: [.digits, .lowercase], length: 12)
        let polOurs = PasswordPolicy(flags: [.uppercase], length: 10)
        let polTheirs = PasswordPolicy(flags: [.uppercase, .symbols], length: 20)
        core.namedPolicies = ["Same": polSame, "Clash": polOurs]
        other.namedPolicies = ["Same": polSame, "Clash": polTheirs, "New": polTheirs]
        var state = DatabaseCompare.PolicyState()
        let dt = "2026/10/19 12:00:00"
        let original = core   // upstream executes the add commands later
        func process(_ e: inout Entry, _ name: String) -> Bool {
            return DatabaseCompare.processPolicyName(&core, original: original, other: other, entry: &e, otherPolicyName: name,
                                                     state: &state, dateTime: dt, format: "%@ - Merged %@")
        }
        var ci = Entry(title: "x"); ci.policyName = "Same"
        #expect(!process(&ci, "Same"))
        #expect(ci.policyName == "Same")

        var c1 = Entry(title: "1"), c2 = Entry(title: "2")
        #expect(process(&c1, "New")); #expect(c1.policyName == "New")
        #expect(process(&c2, "New")); #expect(c2.policyName == "New")
        #expect(core.namedPolicies["New"] == polTheirs)

        var c3 = Entry(title: "3"), c4 = Entry(title: "4")
        #expect(process(&c3, "Clash"))
        #expect(c3.policyName == "Clash - Merged 2026/10/19 12:00:00")
        #expect(process(&c4, "Clash"))
        #expect(c4.policyName == c3.policyName)
        #expect(core.namedPolicies[c3.policyName] == polTheirs)
        #expect(core.namedPolicies["Clash"] == polOurs)
    }

    @Test func synchronize() {
        var cur = PasswordDatabase(), oth = PasswordDatabase()
        var a = entry("G", "t", "u", "old"); a.notes = "keep"
        var p = entry("G", "prot", "u", "old"); p.isProtected = true
        var b = a; b.uuid = UUID(); b.password = "new"; b.notes = "theirs"
        var q = p; q.uuid = UUID(); q.password = "new"
        cur.entries = [a, p]; oth.entries = [b, q]
        let out = DatabaseCompare.synchronize(into: &cur, from: oth, fields: [FieldType.password])
        #expect(out.updated == 1)
        #expect(cur.entry(a.uuid)?.password == "new")
        #expect(cur.entry(a.uuid)?.notes == "keep")
        #expect(cur.entry(p.uuid)?.password == "old")
        #expect(out.summary == "\nSynchronize completed: 1 entry updated")
    }

    @Test func copyToOriginal() {
        var cur = PasswordDatabase(), oth = PasswordDatabase()
        let base = entry("G", "base", "", "bp")
        var sc = entry("G", "sc", "", ""); sc.makeShortcut(of: base.uuid)
        oth.entries = [base, sc]
        let id = DatabaseCompare.copyEntry(sc.uuid, toUUID: nil, into: &cur, from: oth)
        #expect(id == sc.uuid)
        #expect(cur.entries.count == 2)
        #expect(cur.resolvedPassword(cur.entry(sc.uuid)!) == "bp")
    }

    @Test func entryComparisonRows() {
        let db = PasswordDatabase()
        var a = entry("G", "t", "u", "p1"), b = entry("G", "t", "u", "p2")
        a.url = "x"; b.url = "x"
        let rows = EntryComparison.rows(a, in: db, b, in: db, formatDate: { _ in "d" }, dcaName: { _, _ in "" })
        #expect(rows.first { $0.field == "Password" }?.differs == true)
        #expect(rows.first { $0.field == "URL" }?.differs == false)
    }
}

/// Ported from upstream src/test/ValidateTest.cpp.
@Suite struct ValidateTests {
    func entry(_ t: String, _ p: String, _ u: String = "testuser") -> Entry {
        var e = Entry(title: t); e.group = "TestGroup"; e.username = u; e.password = p; return e
    }

    @Test func emptyTitle() {
        var db = PasswordDatabase()
        db.entries = [entry("", "password123"), entry("ValidTitle", "password123")]
        let out = DatabaseValidator.validate(&db, maxChars: 255)
        #expect(out.results.totalIssues == 1 && out.results.emptyTitles == 1)
        #expect(db.entries[0].title == "MISSING TITLE # 1")
    }

    @Test func emptyPassword() {
        var db = PasswordDatabase()
        db.entries = [entry("TestTitle", ""), entry("TestTitle2", "password123")]
        let out = DatabaseValidator.validate(&db, maxChars: 255)
        #expect(out.results.totalIssues == 1 && out.results.emptyPasswords == 1)
        #expect(db.entries[0].password == "MISSING PASSWORD")
    }

    @Test func duplicateGTU() {
        var db = PasswordDatabase()
        db.entries = [entry("TestTitle", "password123"), entry("TestTitle", "differentpassword")]
        let out = DatabaseValidator.validate(&db, maxChars: 255)
        #expect(out.results.totalIssues == 1 && out.results.duplicateGTU == 1)
        #expect(db.entries[1].title == "TestTitle Duplicate # 1")
    }

    @Test func textFieldSize() {
        var db = PasswordDatabase()
        db.entries = [entry(String(repeating: "A", count: 300), "password123")]
        let out = DatabaseValidator.validate(&db, maxChars: 255)
        #expect(out.results.totalIssues == 1 && out.results.excessiveText == 1)
    }

    @Test func passwordHistory() {
        var db = PasswordDatabase()
        var e = entry("TestTitle", "password123"); e.setText(FieldType.pwHistory, "InvalidHistory")
        db.entries = [e]
        let out = DatabaseValidator.validate(&db, maxChars: 255)
        #expect(out.results.totalIssues == 1 && out.results.historiesFixed == 1)
        #expect(db.entries[0].raw(FieldType.pwHistory) == nil)
    }

    @Test func duplicateUUIDsAndBrokenAlias() {
        var db = PasswordDatabase()
        let a = entry("A", "p")
        var b = entry("B", "p"); b.uuid = a.uuid
        var al = entry("C", ""); al.makeAlias(of: UUID())
        db.entries = [a, b, al]
        let out = DatabaseValidator.validate(&db)
        #expect(out.results.duplicateUUIDs == 1 && out.results.brokenAliases == 1)
        #expect(Set(db.entries.map(\.uuid)).count == 3)
        #expect(out.report.contains { $0.contains("duplicate UUID") })
    }

    @Test func historyRebuild() {
        // Claims three entries but holds two: rebuilt, max raised to the number held
        let h = "10103" + "00000001" + "0002" + "aa" + "00000002" + "0002" + "bb"
        #expect(PWHistList.fix(h) == .some("10202" + "00000001" + "0002" + "aa" + "00000002" + "0002" + "bb"))
        #expect(PWHistList.fix("10000") == .none)
    }

    @Test func emptyGroupsCleaned() {
        var db = PasswordDatabase()
        db.entries = [entry("T", "p")]
        db.emptyGroups = ["TestGroup", "X", "X.Y"]
        _ = DatabaseValidator.validate(&db)
        #expect(db.emptyGroups == ["X.Y"])
    }
}
