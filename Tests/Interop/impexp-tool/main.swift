// impexp-tool: the Swift side of the import/export cross-checks, with the
// same arguments as Oracle/bin/pwsoracle's exporttext/exportxml/importtext/
// importxml/importkpcsv/importkptxt (see Oracle/src/pwsoracle.cpp).
//
// Not a SwiftPM target: Tests/Interop/crosscheck.py compiles it with swiftc
// together with Sources/PasswordSafeCore into a temp directory.

import Foundation

func fail(_ msg: String, _ code: Int32 = 2) -> Never {
    FileHandle.standardError.write(Data((msg + "\n").utf8)); exit(code)
}

func printJSON(_ j: [String: Any]) {
    let d = try! JSONSerialization.data(withJSONObject: j, options: [.prettyPrinted, .sortedKeys])
    FileHandle.standardOutput.write(d); FileHandle.standardOutput.write(Data("\n".utf8))
}

func open(_ path: String, _ pass: String) -> PasswordDatabase {
    do { return PasswordDatabase(file: try PWSV3File.read(Data(contentsOf: URL(fileURLWithPath: path)), passphrase: pass)) }
    catch { fail("cannot open \(path): \(error)") }
}

func char(_ a: [String], _ i: Int, _ def: Character) -> Character {
    guard i < a.count, a[i] != "-", let c = a[i].first else { return def }
    return c
}

func fields(_ spec: String) -> ExportFields {
    if spec.isEmpty || spec == "all" || spec == "-" { return .all }
    return ExportFields(Set(spec.split(separator: ",").compactMap { UInt8($0, radix: 16) }))
}

/// Upstream's PWScore iterates entries in UUID (byte) order.
func uuidOrder(_ db: PasswordDatabase) -> [Entry] {
    db.entries.sorted { $0.uuid.bytes.lexicographicallyPrecedes($1.uuid.bytes) }
}

func export(_ xml: Bool, _ a: [String]) -> Never {
    let db = open(a[2], a[3])
    let delim = char(a, 5, "»")
    let f = fields(a.count > 6 ? a[6] : "all")
    var subset: EntrySubset? = nil
    if a.count > 9, let obj = UInt8(a[7]), let fn = Int(a[8]), let rule = MatchRule(rawValue: abs(fn)) {
        subset = EntrySubset(field: obj, rule: rule, text: a[9], caseSensitive: fn < 0)
    }
    let r = xml ? XMLExport.export(uuidOrder(db), db: db, databasePath: a[2], fields: f, subset: subset, delimiter: delim)
                : PlainTextExport.export(uuidOrder(db), db: db, fields: f, subset: subset, delimiter: delim)
    do { try r.data.write(to: URL(fileURLWithPath: a[4])) } catch { fail("write failed: \(error)") }
    printJSON(["status": 0, "numExported": r.numExported, "report": r.report.text])
    exit(0)
}

func base(_ a: [String], _ i: Int, _ pass: String) -> PasswordDatabase {
    i < a.count && a[i] != "-" ? open(a[i], pass) : PasswordDatabase()
}

func finish(_ r: ImportResult, _ out: String, _ pass: String, _ extra: [String: Any]) -> Never {
    var j = extra
    j["status"] = r.status == .success ? 0 : r.status == .okWithErrors ? 24 : 1
    j["numImported"] = r.numImported; j["numSkipped"] = r.numSkipped; j["numRenamed"] = r.numRenamed
    j["numPWHErrors"] = r.numPWHErrors; j["numNoPolicy"] = r.numNoPolicy; j["numWarnings"] = r.numWarnings
    j["report"] = r.report.text; j["error"] = r.error
    do {
        try? FileManager.default.removeItem(atPath: out)
        let doc = try DatabaseDocument.create(url: URL(fileURLWithPath: out), passphrase: pass, database: r.database,
                                              overwrite: true, backupPolicy: BackupPolicy(enabled: false, safetyArchive: nil))
        doc.close()
    } catch { fail("write failed: \(error)") }
    printJSON(j)
    exit(r.succeeded ? 0 : 1)
}

func read(_ p: String) -> Data {
    guard let d = FileManager.default.contents(atPath: p) else { fail("cannot read \(p)") }
    return d
}

/// A database exercising what import/export carry (raw fields, upstream encodings).
func mkfixture(_ path: String, _ pass: String) -> Never {
    var db = PasswordDatabase(name: "ImpExp fixture ✓")
    db.databaseDescription = "import/export cross-check"
    db.setHeaderRaw(HeaderFieldType.emptyGroup, nil)
    db.header.append(RawField(type: HeaderFieldType.emptyGroup, data: Data("Only.Empty".utf8)))
    db.header.append(RawField(type: HeaderFieldType.emptyGroup, data: Data("Z.Empty]]>Group".utf8)))
    var prefs = db.preferences
    prefs.set("ShowPasswordInTree", true); prefs.set("IdleTimeout", 17); prefs.set("DefaultUsername", "ben \"q\" ]]>")
    prefs.set("PWDefaultLength", 20); prefs.set("TreeDisplayStatusAtOpen", 1); prefs.set("SavePasswordHistory", true)
    db.preferences = prefs
    var strong = UpstreamPolicy(); strong.flags = 0xf000; strong.length = 32; strong.digitMin = 2; strong.lowerMin = 3
    strong.symbolMin = 4; strong.upperMin = 5; strong.symbols = "!@#$"
    var pin = UpstreamPolicy(); pin.flags = 0x2000; pin.length = 6; pin.digitMin = 6
    db.setHeaderRaw(HeaderFieldType.passwordPolicies, Data(UpstreamNamedPolicies.encode([("Strong", strong), ("PIN", pin)]).utf8))
    func ent(_ hex: String, _ g: String, _ t: String, _ u: String, _ p: String) -> Entry {
        var e = Entry(fields: []); e.uuid = UUID(hex32: hex)!; e.group = g; e.title = t; e.username = u; e.password = p; return e
    }
    var e = ent("0123456789abcdef0123456789abcdef", "A.B..C", "dotted.title.x", "u ü", "p\"w\\x")
    e.notes = "line1\r\nline2 ]]> end\r\n\"quoted\"\r\n"; e.url = "https://e.example/?a=1&b=<2>"; e.autotype = "\\u\\t\\p\\n"
    e.email = "a@b.c"; e.runCommand = "open \"$url\""; e.symbols = "%^"
    e.setTimeT(FieldType.ctime, 1_700_000_000); e.setTimeT(FieldType.pmtime, 1_700_000_100); e.setTimeT(FieldType.atime, 1_700_000_200)
    e.setTimeT(FieldType.xtime, 1_800_000_000); e.setTimeT(FieldType.rmtime, 1_700_000_300)
    var b = [UInt8](); appendUInt32(&b, 30); e.setRaw(FieldType.xtimeInterval, Data(b))
    e.setText(FieldType.policy, "f000020002003004005")
    e.setText(FieldType.pwHistory, "105026553f1000004old1" + "65540000" + "0003日本🔑")
    e.setText(FieldType.customText, "010004Name020005Value0300012" + "000000" + "010004Wifi020004Test040003abc" + "000000"
              + "010009line\tname02000erow1\r\nrow2 ]]>")
    e.twoFactorKey = "JBSWY3DPEHPK3PXP"
    e.setRaw(FieldType.totpConfig, Data([0])); e.setRaw(FieldType.totpLength, Data([8])); e.setRaw(FieldType.totpTimeStep, Data([60]))
    e.setTimeT(FieldType.totpStartTime, 946_684_800)
    e.setKBShortcutValue(Int32(bitPattern: 0x0002_0041))
    e.setDCAValue(FieldType.dca, 2); e.setDCAValue(FieldType.shiftDCA, 5)
    e.isProtected = true
    db.entries.append(e)
    var n = ent("11111111111111111111111111111111", "Policies", "Named", "", "named-pw"); n.policyName = "Strong"
    db.entries.append(n)
    var al = ent("22222222222222222222222222222222", "", "Alias of everything", "alias-user", ""); al.makeAlias(of: e.uuid)
    al.notes = "own notes"
    db.entries.append(al)
    db.entries.append(ent("33333333333333333333333333333333", "Base", "Shortcut base", "sb", "base-pw"))
    var sc = ent("44444444444444444444444444444444", "Base", "Shortcut", "", ""); sc.makeShortcut(of: UUID(hex32: "33333333333333333333333333333333")!)
    db.entries.append(sc)
    var fn = ent("55555555555555555555555555555555", "", "Looks like alias", "", "[not:an:alias]")
    fn.notes = "bad \u{1} char"
    db.entries.append(fn)
    var sp = ent("66666666666666666666666666666666", "Sp ace", "Tab\tin title", "t", "pw\twith tab")
    sp.setTimeT(FieldType.ctime, 0); sp.setText(FieldType.pwHistory, "00300")
    db.entries.append(sp)
    db.entries.append(ent("77777777777777777777777777777777", "Policies", "PIN user", "p", "1234"))
    db.entries[db.entries.count - 1].policyName = "PIN"
    do {
        let doc = try DatabaseDocument.create(url: URL(fileURLWithPath: path), passphrase: pass, database: db, overwrite: true,
                                              backupPolicy: BackupPolicy(enabled: false, safetyArchive: nil))
        doc.close()
    } catch { fail("mkfixture failed: \(error)") }
    exit(0)
}

let a = CommandLine.arguments
if a.count == 4 && a[1] == "mkfixture" { mkfixture(a[2], a[3]) }
guard a.count >= 5 else { fail("usage: impexp-tool exporttext|exportxml|importtext|importxml|importkpcsv|importkptxt …") }
switch a[1] {
case "exporttext": export(false, a)
case "exportxml": export(true, a)
case "importtext":
    let opts = ImportOptions(group: a.count > 7 && a[7] != "-" ? a[7] : "", passwordsOnly: a.count > 8 && a[8] == "1")
    let r = PlainTextImport.importText(read(a[4]), into: base(a, 9, a[3]), separator: char(a, 5, "\t"),
                                       delimiter: char(a, 6, "»"), options: opts)
    finish(r, a[2], a[3], [:])
case "importxml":
    let opts = ImportOptions(group: a.count > 5 && a[5] != "-" ? a[5] : "", passwordsOnly: a.count > 6 && a[6] == "1")
    let r = XMLImport.importXML(read(a[4]), into: base(a, 7, a[3]), options: opts, fileName: a[4])
    finish(r, a[2], a[3], ["numValidated": r.numValidated, "numRenamedPolicies": r.numRenamedPolicies,
                           "numShortcutsRemoved": r.numShortcutsRemoved, "numEmptyGroupsImported": r.numEmptyGroupsImported,
                           "xmlErrors": r.xmlErrors, "skippedList": r.skippedList, "pwhErrorList": r.pwhErrorList,
                           "renameList": r.renameList])
case "importkpcsv", "importkptxt":
    let d = read(a[4]), b = base(a, 5, a[3])
    finish(a[1] == "importkpcsv" ? KeePassImport.importCSV(d, into: b) : KeePassImport.importTXT(d, into: b), a[2], a[3], [:])
default: fail("unknown command \(a[1])")
}
