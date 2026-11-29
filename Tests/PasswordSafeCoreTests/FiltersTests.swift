// Filters: XML round trip with upstream src/test/data/filter_for_test.xml,
// PWSMatch quirks, and PWSFilterManager evaluation.
import Foundation
import Testing
@testable import PasswordSafeCore

@Suite struct FilterXMLTests {
    func vector() throws -> String {
        let url = try #require(Bundle.module.url(forResource: "filter_for_test", withExtension: "xml", subdirectory: "Vectors"))
        return try String(contentsOf: url, encoding: .utf8)
    }

    @Test func parsesUpstreamTestFile() throws {
        let filters = try FilterXML.parse(try vector()).get()
        #expect(filters.count == 1)
        let f = try #require(filters.first)
        #expect(f.name == "Filter 1")
        #expect(f.main.first?.field == .groupTitle)
        #expect(f.main.first?.rule == .equals)
        #expect(f.main.first?.string == "a")
        #expect(f.main[3].caseSensitive)
        #expect(!f.history.isEmpty && !f.policy.isEmpty && !f.attachment.isEmpty)
        #expect(f.main.allSatisfy { $0.complete })
        #expect(f.isActive)
    }

    @Test func roundTrip() throws {
        let filters = try FilterXML.parse(try vector()).get()
        for formatted in [true, false] {
            let xml = FilterXML.write(filters, formatted: formatted)
            let again = try FilterXML.parse(xml).get()
            #expect(again == filters)
            let rewritten = FilterXML.write(again, formatted: formatted); #expect(rewritten == xml)
        }
    }

    @Test func writerMatchesUpstreamLayout() {
        var f = DisplayFilter(name: "A \"q\"")
        var r = FilterRow(field: .title, rule: .contains, logic: .or)
        r.string = "x]]>y"
        f.main = [r, FilterRow(field: .protected, rule: .is, logic: .and), FilterRow(field: .pwHistory, rule: .invalid, logic: .and)]
        f.history = [FilterRow(field: .historyActive, rule: .active, logic: .or)]
        f.recount()
        let xml = FilterXML.write([f], formatted: true)
        #expect(xml.hasPrefix("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\n<filters version=\"1\"\nxmlns:xsi="))
        #expect(xml.contains("\t<filter filtername=\"A &quot;q&quot;\">\n"))
        #expect(xml.contains("\t\t\t\t\t<string><![CDATA[x]]]]><![CDATA[>y]]></string>\n"))
        #expect(xml.contains("\t\t\t<protected>\n\t\t\t\t<rule>IS</rule>\n\t\t\t\t<logic>and</logic>\n\t\t\t</protected>\n"))
        #expect(xml.contains("\t\t\t<password_history>\n\t\t\t\t<logic>and</logic>\n\t\t\t</password_history>\n"))
        #expect(xml.hasSuffix("\t</filter>\n\n</filters>"))
        let back = try? FilterXML.parse(xml).get()
        #expect(back?.first?.main.first?.string == "x]]>y")
    }

    @Test func badXMLRejected() {
        if case .success = FilterXML.parse("<?xml version=\"1.0\" encoding=\"UTF-8\"?><filters version=\"1\"><bogus/>") { Issue.record("accepted") }
        if case .success = FilterXML.parse("<filters><filter filtername=\"x\"/></filters>") { Issue.record("accepted no version") }
    }

    @Test func databaseStorage() throws {
        var db = PasswordDatabase()
        #expect(FilterXML.databaseFilters(db) == [])
        let fs = try FilterXML.parse(try vector()).get()
        FilterXML.setDatabaseFilters(fs, in: &db)
        #expect(FilterXML.databaseFilters(db) == fs)
        FilterXML.setDatabaseFilters([], in: &db)
        #expect(db.headerRaw(HeaderFieldType.filters) == nil)
        db.setHeaderRaw(HeaderFieldType.filters, Data("garbage".utf8))
        #expect(FilterXML.databaseFilters(db) == nil)
    }
}

@Suite struct MatchTests {
    @Test func stringRules() {
        #expect(PWSMatch.match("abc", "ABC", .equals, caseSensitive: false))
        #expect(!PWSMatch.match("abc", "ABC", .equals, caseSensitive: true))
        #expect(PWSMatch.match("ab", "abc", .begins, caseSensitive: true))
        #expect(PWSMatch.match("bc", "abc", .ends, caseSensitive: true))
        // Upstream needs the object strictly longer for "ends with"
        #expect(!PWSMatch.match("abc", "abc", .ends, caseSensitive: true))
        #expect(PWSMatch.match("abc", "abc", .notEnd, caseSensitive: true))
        #expect(PWSMatch.match("B", "abc", .contains, caseSensitive: false))
        #expect(PWSMatch.match("xa", "abc", .containsAny, caseSensitive: true))
        #expect(!PWSMatch.match("xa", "abc", .containsAll, caseSensitive: true))
        // "does not contain all of" behaves as "does not contain any of" upstream
        #expect(!PWSMatch.match("xa", "abc", .notContainsAll, caseSensitive: true))
        #expect(PWSMatch.match(true, .present) && PWSMatch.match(false, .notPresent) && !PWSMatch.match(true, .isNot))
        #expect(PWSMatch.match(2, 5, 3, .between) && !PWSMatch.match(2, 5, 6, .between))
    }
}

@Suite struct FilterEvaluatorTests {
    func db() -> PasswordDatabase {
        var db = PasswordDatabase()
        var a = Entry(title: "Alpha"); a.group = "Work"; a.username = "ann"; a.password = "secret1"
        var b = Entry(title: "Beta"); b.group = "Home"; b.username = "bob"; b.password = "pw"
        b.passwordHistory = PasswordHistory(enabled: true, maxEntries: 3, entries: [.init(changed: Date(timeIntervalSince1970: 1_000_000), password: "oldpw")])
        var s = Entry(title: "Short"); s.group = "Home"; s.makeShortcut(of: a.uuid)
        db.entries = [a, b, s]
        return db
    }

    func names(_ f: DisplayFilter, _ db: PasswordDatabase) -> [String] {
        let ev = FilterEvaluator(f)
        let ctx = FilterEvaluator.Context(db: db)
        return db.entries.filter { ev.passes($0, ctx) }.map(\.title)
    }

    @Test func andOr() {
        let d = db()
        var f = DisplayFilter(name: "f")
        var r1 = FilterRow(field: .group, rule: .equals, logic: .or); r1.string = "home"
        var r2 = FilterRow(field: .user, rule: .begins, logic: .and); r2.string = "b"
        var r3 = FilterRow(field: .title, rule: .equals, logic: .or); r3.string = "Alpha"
        f.main = [r1, r2]; f.recount()
        #expect(names(f, d) == ["Beta"])
        f.main = [r1, r2, r3]; f.recount()
        #expect(names(f, d) == ["Alpha", "Beta"])
        f.main = [r1]; f.recount()
        // Shortcuts match on group/title/user themselves
        #expect(names(f, d) == ["Beta", "Short"])
        var inactive = f; inactive.main[0].active = false; inactive.recount()
        #expect(!inactive.isActive)
        #expect(names(inactive, d).count == 3)
    }

    @Test func passwordAndShortcutBase() {
        let d = db()
        var f = DisplayFilter(name: "f")
        var r = FilterRow(field: .password, rule: .equals, logic: .or); r.string = "secret1"
        f.main = [r]; f.recount()
        #expect(names(f, d) == ["Alpha", "Short"])
    }

    @Test func historySubFilter() {
        let d = db()
        var f = DisplayFilter(name: "f")
        f.main = [FilterRow(field: .pwHistory, rule: .invalid, logic: .or)]
        var h = FilterRow(field: .historyPasswords, rule: .contains, logic: .or); h.string = "old"
        f.history = [h]; f.recount()
        #expect(names(f, d) == ["Beta"])
    }

    @Test func entryTypeAndStatus() {
        let d = db()
        var f = DisplayFilter(name: "f")
        var r = FilterRow(field: .entryType, rule: .is, logic: .or); r.entryType = .shortcutBase
        f.main = [r]; f.recount()
        #expect(names(f, d) == ["Alpha"])
        var s = FilterRow(field: .entryStatus, rule: .is, logic: .or); s.entryStatus = .modified
        f.main = [s]; f.recount()
        let ev = FilterEvaluator(f)
        let ctx = FilterEvaluator.Context(db: d, status: { $0.title == "Beta" ? .modified : .clean })
        #expect(d.entries.filter { ev.passes($0, ctx) }.map(\.title) == ["Beta"])
    }

    @Test func relativeDates() {
        var d = db()
        let now = Date()
        d.entries[0].expires = now.addingTimeInterval(5 * 86400)
        var f = DisplayFilter(name: "f")
        var r = FilterRow(field: .xtime, rule: .before, logic: .or); r.dateType = 1; r.num1 = 10
        f.main = [r]; f.recount()
        // The shortcut is tested against its base's expiry
        #expect(names(f, d) == ["Alpha", "Short"])
        var w = FilterRow(field: .password, rule: .willExpire, logic: .or); w.num1 = 7
        f.main = [w]; f.recount()
        #expect(names(f, d).contains("Alpha"))
    }

    @Test func emptyGroups() {
        var f = DisplayFilter(name: "f")
        var r = FilterRow(field: .group, rule: .contains, logic: .or); r.string = "arc"
        f.main = [r]; f.recount()
        let ev = FilterEvaluator(f)
        #expect(ev.passesEmptyGroup("Archive"))
        #expect(!ev.passesEmptyGroup("Work"))
    }
}
