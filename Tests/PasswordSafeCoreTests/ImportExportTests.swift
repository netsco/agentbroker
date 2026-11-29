// Ported from upstream src/test/ImportTextTest.cpp and src/test/ImportXmlTest.cpp,
// plus checks of the pieces they rely on. Upstream test data is in
// Vectors/ImportExport (copied from src/test/data).
//
// Differences from upstream's tests: they go through files on disk and
// PWScore commands; here the core works on Data and PasswordDatabase values,
// so "Execute(cmd)" is just using the returned database.
import Foundation
import Testing
@testable import PasswordSafeCore

private func vector(_ name: String) throws -> Data {
    let parts = name.split(separator: ".")
    let url = try #require(Bundle.module.url(forResource: String(parts[0]), withExtension: String(parts[1]),
                                             subdirectory: "Vectors/ImportExport"))
    return try Data(contentsOf: url)
}

private func find(_ db: PasswordDatabase, _ g: String, _ t: String, _ u: String) -> Entry? {
    db.findGTU(g, t, u).map { db.entries[$0] }
}

private func makeEntry(_ g: String, _ t: String, _ u: String, _ p: String) -> Entry {
    var e = Entry(fields: []); e.uuid = UUID(); e.group = g; e.title = t; e.username = u; e.password = p
    return e
}

private func rawCustomFields(_ fields: [(String, String, Bool?)]) -> String {
    CustomFieldText.encode(fields.map { f in
        var p = [CustomFieldText.Prop(id: 1, value: f.0), .init(id: 2, value: f.1)]
        if let s = f.2 { p.append(.init(id: 3, value: s ? "1" : "0")) }
        return p
    })
}

// MARK: - ImportTextTest.cpp

@Suite struct ImportTextTests {
    /// ImportTextTest::importText: imports into an empty DB and checks the counters.
    func importText(_ data: Data, _ sep: Character, _ expected: Int) -> PasswordDatabase {
        let r = PlainTextImport.importText(data, into: PasswordDatabase(), separator: sep, delimiter: "\u{bb}")
        #expect(r.status == .success)
        #expect(r.numImported == expected)
        #expect(r.numSkipped == 0)
        #expect(r.numPWHErrors == 0)
        #expect(r.numRenamed == 0)
        #expect(r.numNoPolicy == 0)
        #expect(r.error.isEmpty)
        return r.database
    }

    /// ImportTextTest::testImport, for test files 1, 2 and 3.
    func checkImport(_ db: PasswordDatabase) throws {
        let item1 = try #require(find(db, "a.b.c", "d-level-title", "d-user"))
        #expect(item1.password == "d-password")
        #expect(item1.notes == "line 1 of 3\r\nline 2 of 3\r\nline 3 of 3")
        let item2 = try #require(find(db, "", "toplevel-title1", "toplevel user"))
        #expect(item2.password == "toplevel-password")
        #expect(item2.url == "toplevelurl.com")
        #expect(item2.email == "tom@email.com")
        #expect(item2.notes == "simple one-line note")
    }

    @Test func test1() throws {
        // A file created directly via the text export function.
        try checkImport(importText(try vector("import-text-unit-test1.txt"), "\t", 2))
    }

    @Test func test2() throws {
        // Columns reordered, renamed to equivalent lowercase names or accepted synonyms.
        try checkImport(importText(try vector("import-text-unit-test2.csv"), ",", 2))
    }

    @Test func test3() throws {
        // Group/Title replaced with separate Group and Title columns.
        try checkImport(importText(try vector("import-text-unit-test3.csv"), ",", 2))
    }

    @Test func test4() throws {
        // CSV file created by LastPass export.
        let db = importText(try vector("import-text-unit-test4.csv"), ",", 1)
        let item = try #require(find(db, "folder", "jojo-name", "jojo-username"))
        #expect(item.password == "site-password")
        #expect(item.notes == "notes-field")
        #expect(item.url == "http://biteme.com")
    }

    @Test func test5() throws {
        // LastPass CSV with a multi-line note and '\' as subgroup separator.
        let db = importText(try vector("import-text-unit-test5.csv"), ",", 1)
        let item = try #require(find(db, "acme-folder.subfolder1", "acme-name", "acme-username"))
        #expect(item.group == "acme-folder.subfolder1")
        #expect(item.title == "acme-name")
        #expect(item.username == "acme-username")
        #expect(item.password == "acme-password")
        #expect(item.notes == "how are multiline notes exported?\r\nonly time will tell.\r\nmarked as favorite!")
        #expect(item.url == "http://acme.org")
    }

    @Test func keepass_v1_csv_without_web_site() throws {
        // "Web Site" is optional, like all columns except "Account" and "Password".
        let csv = "\"Account\",\"Login Name\",\"Password\"\n\"Mail\",\"bob\",\"secret1\"\n\"Wiki\",\"carol\",\"secret2\"\n"
        let r = KeePassImport.importCSV(Data(csv.utf8), into: PasswordDatabase())
        #expect(r.status == .success)
        #expect(r.numImported == 2)
        #expect(r.numSkipped == 0)
        let e = try #require(find(r.database, "ImportedKeePass", "Mail", "bob"))
        #expect(e.password == "secret1")
        #expect(e.url.isEmpty)
    }

    @Test func keepass_v1_csv_short_line() throws {
        // A column that isn't imported doesn't count towards the fields a line must have.
        let csv = "\"Account\",\"Unknown\",\"Password\",\"Login Name\"\n\"Mail\",\"x\",\"secret1\"\n\"Wiki\",\"y\",\"secret2\",\"carol\"\n"
        let r = KeePassImport.importCSV(Data(csv.utf8), into: PasswordDatabase())
        #expect(r.status == .success)
        #expect(r.numImported == 2)
        #expect(r.numSkipped == 0)
        #expect(try #require(find(r.database, "ImportedKeePass", "Mail", "")).password == "secret1")
        #expect(try #require(find(r.database, "ImportedKeePass", "Wiki", "carol")).password == "secret2")
    }

    static let optionalFields: [UInt8] = [FieldType.totpConfig, FieldType.totpStartTime, FieldType.totpTimeStep,
                                          FieldType.totpLength, FieldType.url, FieldType.autotype]

    /// SelectedTotpFieldsTest.export_import_roundtrip: every selection of the TOTP
    /// parameters, URL and AutoType.
    @Test(arguments: 0..<64)
    func selected_totp_fields_export_import_roundtrip(_ mask: Int) throws {
        var ci = makeEntry("accounts", "totp", "user", "password")
        ci.twoFactorKey = "JBSWY3DPEHPK3PXP"
        ci.setRaw(FieldType.totpConfig, Data([1]))
        ci.setTimeT(FieldType.totpStartTime, 946_684_800)
        ci.setRaw(FieldType.totpTimeStep, Data([60]))
        ci.setRaw(FieldType.totpLength, Data([8]))
        ci.url = "https://example.com"
        ci.autotype = "\\u\\t\\p\\n"
        ci.notes = "Notes after the TOTP fields"
        var db = PasswordDatabase(); db.entries = [ci]

        var sel: Set<UInt8> = [FieldType.group, FieldType.title, FieldType.user, FieldType.password, FieldType.twoFactorKey, FieldType.notes]
        for (i, f) in Self.optionalFields.enumerated() where mask & (1 << i) != 0 { sel.insert(f) }
        let x = PlainTextExport.export(db.entries, db: db, fields: ExportFields(sel), delimiter: "\u{bb}")
        #expect(x.numExported == 1)

        let item = try #require(find(importText(x.data, "\t", 1), ci.group, ci.title, ci.username))
        #expect(item.password == ci.password)
        #expect(item.twoFactorKey == ci.twoFactorKey)
        let defaults = Entry(fields: [])
        func value(_ e: Entry, _ f: UInt8) -> String {
            switch f {
            case FieldType.totpConfig: String(e.byteField(f, 0))
            case FieldType.totpTimeStep: String(e.byteField(f, 30))
            case FieldType.totpLength: String(e.byteField(f, 6))
            case FieldType.totpStartTime: String(e.timeT(f))
            default: e.text(f)
            }
        }
        for f in Self.optionalFields {
            #expect(value(item, f) == value(sel.contains(f) ? ci : defaults, f), "field \(f), mask \(mask)")
        }
        #expect(item.notes == ci.notes)
    }

    func customFieldsRoundTrip(title: String, raw: String) throws {
        var ci = makeEntry("network", title, "admin", "secret")
        ci.setText(FieldType.customText, raw)
        var db = PasswordDatabase(); db.entries = [ci]
        let x = PlainTextExport.export(db.entries, db: db, delimiter: "\u{bb}")
        #expect(x.numExported == 1)
        let item = try #require(find(importText(x.data, "\t", 1), "network", title, "admin"))
        #expect(item.text(FieldType.customText) == raw)
    }

    @Test func export_import_custom_fields_roundtrip() throws {
        try customFieldsRoundTrip(title: "router", raw: "010004Name020005Value0300012" + "000000" + "010004Wifi020004Test040003abc")
    }

    @Test func export_import_custom_fields_special_chars_roundtrip() throws {
        try customFieldsRoundTrip(title: "router-special",
                                  raw: rawCustomFields([("line\tname", "slash\\ quote\" semi; row1\r\nrow2", nil)]))
    }

    @Test func export_import_custom_fields_utf8_roundtrip() throws {
        try customFieldsRoundTrip(title: "router-utf8",
                                  raw: rawCustomFields([("cafe 名称", "paard café Ελληνικά Пример 日本語", nil)]))
    }
}

// MARK: - ImportXmlTest.cpp

@Suite struct ImportXmlTests {
    func exportXml(_ db: PasswordDatabase, _ expected: Int) -> Data {
        let x = XMLExport.export(db.entries, db: db, delimiter: "^")
        #expect(x.numExported == expected)
        #expect(x.numXMLErrors == 0)
        return x.data
    }

    func importXml(_ data: Data, _ expected: Int) -> PasswordDatabase {
        let r = XMLImport.importXML(data, into: PasswordDatabase())
        #expect(r.status == .success)
        #expect(r.numValidated == expected)
        #expect(r.numImported == expected)
        #expect(r.numSkipped == 0)
        #expect(r.numPWHErrors == 0)
        #expect(r.numRenamed == 0)
        #expect(r.numNoPolicy == 0)
        #expect(r.numRenamedPolicies == 0)
        #expect(r.numShortcutsRemoved == 0)
        #expect(r.numEmptyGroupsImported == 0)
        #expect(r.xmlErrors.isEmpty)
        #expect(r.skippedList.isEmpty)
        #expect(r.pwhErrorList.isEmpty)
        #expect(r.renameList.isEmpty)
        return r.database
    }

    func db(_ title: String, _ raw: String) -> PasswordDatabase {
        var ci = makeEntry("network", title, "admin", "secret")
        ci.setText(FieldType.customText, raw)
        var d = PasswordDatabase(); d.entries = [ci]
        return d
    }

    @Test func export_import_custom_fields_roundtrip() throws {
        let raw = rawCustomFields([("Name", "Value", true), ("Wifi", "Test", nil)])
        let item = try #require(find(importXml(exportXml(db("router", raw), 1), 1), "network", "router", "admin"))
        #expect(item.text(FieldType.customText) == raw)
        let f = item.customFields
        #expect(f.count == 2)
        #expect(f[0].sensitive)
        #expect(!f[1].sensitive)
    }

    @Test func export_import_custom_fields_special_chars_roundtrip() throws {
        let raw = rawCustomFields([("line\tname", "slash\\ quote\" semi; row1\r\nrow2", true)])
        let item = try #require(find(importXml(exportXml(db("router-special", raw), 1), 1), "network", "router-special", "admin"))
        #expect(item.text(FieldType.customText) == raw)
    }

    @Test func export_import_custom_fields_utf8_roundtrip() throws {
        let raw = rawCustomFields([("cafe 名称", "paard café Ελληνικά Пример 日本語", nil)])
        let item = try #require(find(importXml(exportXml(db("router-utf8", raw), 1), 1), "network", "router-utf8", "admin"))
        #expect(item.text(FieldType.customText) == raw)
    }

    @Test func import_custom_fields_with_sensitive_element() throws {
        let raw = rawCustomFields([("ApiKey", "abcdef", true)])
        let item = try #require(find(importXml(exportXml(db("router-sensitive", raw), 1), 1), "network", "router-sensitive", "admin"))
        #expect(item.customFields.count == 1)
        #expect(item.customFields[0].sensitive)
    }

    @Test func import_custom_fields_without_sensitive_element_defaults_false() throws {
        let raw = rawCustomFields([("ApiKey", "abcdef", true)])
        var xml = String(decoding: exportXml(db("router-no-sensitive", raw), 1), as: UTF8.self)
        let line = "\t\t\t\t<sensitive>1</sensitive>\n"
        #expect(xml.contains(line))
        xml = xml.replacingOccurrences(of: line, with: "")
        let item = try #require(find(importXml(Data(xml.utf8), 1), "network", "router-no-sensitive", "admin"))
        #expect(item.customFields.count == 1)
        #expect(!item.customFields[0].sensitive)
    }
}

// MARK: - Further checks

@Suite struct ImportExportDetailTests {
    @Test func policyStringUsesUpstreamFieldOrder() throws {
        // PWPolicy.cpp: flags, length, digits, lowercase, symbols, uppercase.
        let p = try #require(UpstreamPolicy(string: "f000020002003004005"))
        #expect(p.length == 32 && p.digitMin == 2 && p.lowerMin == 3 && p.symbolMin == 4 && p.upperMin == 5)
        #expect(p.string == "f000020002003004005")
        #expect(UpstreamPolicy(string: "0000000000000000000") == nil)          // no flags
        #expect(UpstreamPolicy(string: "f000004002003004005") == nil)          // minimums exceed the length
        #expect(UpstreamPolicy(string: "c800010000000000000") == nil)          // hex with other classes
    }

    @Test func historyTextRoundTrip() throws {
        let raw = "103026553f1000004old1655400000003日本🔑"
        let text = HistList(raw).textExport
        #expect(text.hasPrefix("10302 "))
        guard case .ok(let back) = PWHVerify.text(text) else { Issue.record("history rejected"); return }
        #expect(back == raw)
        guard case .ignore = PWHVerify.text("00000") else { Issue.record("00000 should be ignored"); return }
        guard case .error = PWHVerify.text("10301 2023/02/30 10:00:00 0004 abcd") else { Issue.record("bad date accepted"); return }
    }

    @Test func timesRoundTripThroughUpstreamFormats() {
        for t: Int64 in [1_700_000_000, 946_684_800, 86_400 * 400] {
            #expect(PWSTime.parseImport(PWSTime.format(t, .exportImport)) == t)
            #expect(PWSTime.parseXML(PWSTime.format(t, .xml)) == t)
            #expect(PWSTime.parseASC(PWSTime.format(t, .asc, utc: true), utc: true) == t)
        }
        #expect(PWSTime.parseXML("2000-01-01T00:00:00Z", utc: true) == 946_684_800)
        #expect(PWSTime.parseImport("2039/01/01 00:00:00") == nil)             // upstream's 2038 limit
        #expect(PWSTime.parseAny("") == 0)
        #expect(PWSTime.format(0, .xml) == "1970-01-01T00:00:00")
    }

    @Test func keyboardShortcutText() {
        #expect(KBShortcutText.string(Int32(bitPattern: 0x0003_0041)) == "AC:0041")
        #expect(KBShortcutText.value("AC:0041") == Int32(bitPattern: 0x0003_0041))
        #expect(KBShortcutText.value(":0041") == 0)
    }

    @Test func subsetRules() {
        var e = makeEntry("Work.Mail", "Inbox", "Ben", "x")
        e.notes = "Hello"
        func m(_ f: UInt8, _ r: MatchRule, _ t: String, _ cs: Bool = false) -> Bool {
            EntrySubset(field: f, rule: r, text: t, caseSensitive: cs).matches(e)
        }
        #expect(m(FieldType.group, .begins, "work"))
        #expect(!m(FieldType.group, .begins, "work", true))
        #expect(m(ImpExpField.groupTitle, .equals, "Work.Mail.Inbox"))
        #expect(!m(FieldType.title, .ends, "Inbox"))        // upstream needs the object to be longer
        #expect(m(FieldType.title, .ends, "box"))
        #expect(m(FieldType.notes, .containsAll, "leh"))
        #expect(m(FieldType.user, .notContainsAny, "xyz"))
    }

    @Test func aliasesAndShortcutsExportAsPlaceholdersAndImportBack() throws {
        var db = PasswordDatabase()
        let base = makeEntry("G", "Base", "u", "base-pw")
        var alias = makeEntry("", "Alias", "", ""); alias.makeAlias(of: base.uuid)
        var sc = makeEntry("", "Short", "", ""); sc.makeShortcut(of: base.uuid)
        let fake = makeEntry("", "Fake", "", "[a:b]")
        db.entries = [base, alias, fake]
        let xml = XMLExport.export(db.entries, db: db)
        let s = String(decoding: xml.data, as: UTF8.self)
        #expect(s.contains("<password><![CDATA[[[G:Base:u]]]]></password>"))
        #expect(s.contains("<entry id=\"3\" normal=\"true\">"))
        let r = XMLImport.importXML(xml.data, into: PasswordDatabase())
        let a = try #require(find(r.database, "", "Alias", ""))
        #expect(a.kind == .alias(base: base.uuid))
        #expect(try #require(find(r.database, "", "Fake", "")).password == "[a:b]")

        // A shortcut can't point at an alias base: not imported.
        db.entries = [base, alias, sc]
        let t = PlainTextExport.export(db.entries, db: db)
        let r2 = PlainTextImport.importText(t.data, into: PasswordDatabase())
        #expect(find(r2.database, "", "Short", "") == nil)
        #expect(r2.report.text.contains("It cannot be imported."))
    }

    @Test func xmlValidationRejectsUnknownAndMisplacedElements() {
        let head = "<?xml version=\"1.0\"?><passwordsafe delimiter=\"^\">"
        let r1 = XMLImport.importXML(Data((head + "<entry><title>t</title><password>p</password><bogus/></entry></passwordsafe>").utf8), into: PasswordDatabase())
        #expect(r1.status == .failed)
        #expect(r1.xmlErrors.contains("Unknown XML tag <bogus>"))
        let r2 = XMLImport.importXML(Data((head + "<entry><title>t</title><password>p</password><dca>12</dca></entry></passwordsafe>").utf8), into: PasswordDatabase())
        #expect(r2.xmlErrors.contains("Wrong XML value \"12\" for <dca>"))
        let r3 = XMLImport.importXML(Data("<?xml version=\"1.0\"?><passwordsafe><entry/></passwordsafe>".utf8), into: PasswordDatabase())
        #expect(r3.xmlErrors == "Missing delimiter attribute in <passwordsafe>")
        let r4 = XMLImport.importXML(Data((head + "<entry><title>t</title></entry></passwordsafe>").utf8), into: PasswordDatabase())
        #expect(r4.status == .okWithErrors)
        #expect(r4.numSkipped == 1)
        #expect(r4.skippedList.contains("has an empty Password."))
    }

    @Test func importUnderGroupAndRenames() throws {
        var db = PasswordDatabase()
        db.entries = [makeEntry("Imported.G", "T", "u", "old")]
        let text = "Group/Title\tUsername\tPassword\nG.T\tu\tnew\nG.T\tu\tnewer\n"
        let r = PlainTextImport.importText(Data(text.utf8), into: db, options: ImportOptions(group: "Imported"))
        #expect(r.status == .okWithErrors)
        #expect(r.numImported == 2 && r.numRenamed == 2)
        #expect(find(r.database, "Imported.G", "T Import # 1", "u")?.password == "new")
        #expect(find(r.database, "Imported.G", "T Import # 2", "u")?.password == "newer")

        let pw = PlainTextImport.importText(Data("Group/Title\tUsername\tPassword\nImported.G.T\tu\tchanged\nX.Y\tz\tq\n".utf8),
                                            into: db, options: ImportOptions(passwordsOnly: true))
        #expect(pw.numImported == 1 && pw.numSkipped == 1)
        #expect(find(pw.database, "Imported.G", "T", "u")?.password == "changed")
        #expect(pw.database.entries.count == 1)
    }

    @Test func keepassTXT() throws {
        let txt = "\u{feff}[Mail]\nGroup: Internet\nGroup Tree: Top\nUser Name: bob\nPassword: pw\nNotes: a\\r\\nb\n\n[Mail]\nUser Name: bob\nPassword: pw2\nGroup: Internet\nGroup Tree: Top\n\n"
        let r = KeePassImport.importTXT(Data(txt.utf8), into: PasswordDatabase())
        #expect(r.status == .success)
        #expect(r.numImported == 2 && r.numRenamed == 1)
        #expect(find(r.database, "ImportedKeePass.Top.Internet", "Mail", "bob")?.notes == "a\r\nb")
        #expect(find(r.database, "ImportedKeePass.Top.Internet", "Mail Import # 1", "bob")?.password == "pw2")
        let bad = KeePassImport.importTXT(Data("no title\n".utf8), into: PasswordDatabase())
        #expect(bad.status == .failed)
    }

    @Test func xmlExportHeaderAndEmptyGroups() {
        var db = PasswordDatabase(name: "n")
        db.emptyGroups = ["A.Empty", "B"]
        db.entries = [makeEntry("A", "t", "", "p")]
        let s = String(decoding: XMLExport.export(db.entries, db: db, databasePath: "/x&y.psafe3", exportGroup: "A.").data, as: UTF8.self)
        #expect(s.hasPrefix("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<?xml-stylesheet type=\"text/xsl\" href=\"pwsafe.xsl\"?>\n\n<passwordsafe\ndelimiter=\"»\"\nDatabase=\"/x&amp;y.psafe3\"\n"))
        #expect(s.contains("<EGName><![CDATA[A.Empty]]></EGName>"))
        #expect(!s.contains("<EGName><![CDATA[B]]></EGName>"))
        #expect(s.hasSuffix("</passwordsafe>\n"))
    }

    @Test func databaseSubsetAddsBasesPoliciesAndEmptyGroups() {
        var db = PasswordDatabase()
        var pol = UpstreamPolicy(); pol.flags = 0x2000; pol.length = 6; pol.digitMin = 6
        db.setHeaderRaw(HeaderFieldType.passwordPolicies, Data(UpstreamNamedPolicies.encode([("PIN", pol), ("Other", pol)]).utf8))
        db.emptyGroups = ["G.Empty", "H.Empty"]
        let base = makeEntry("Elsewhere", "Base", "", "pw")
        var alias = makeEntry("G", "Alias", "", ""); alias.makeAlias(of: base.uuid)
        var pin = makeEntry("G", "Pin", "", "1234"); pin.policyName = "PIN"
        db.entries = [base, alias, pin]
        let r = DatabaseExport.subset(of: db, entries: [alias, pin], sourceFileName: "x.psafe3", emptyGroupPrefix: "G.", includeFilters: false)
        #expect(r.addedBases.map(\.uuid) == [base.uuid])
        #expect(r.database.entries.count == 3)
        #expect(r.database.emptyGroups == ["G.Empty"])
        #expect(UpstreamNamedPolicies.decode(r.database).map(\.0) == ["PIN"])
        #expect(r.database.databaseDescription == "DB Export from database: 'x.psafe3'")
    }
}
