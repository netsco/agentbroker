// pwsafe-swift: command-line access to the Swift core, mirroring the
// C++ oracle's JSON contract (Oracle/README.md) so the two implementations
// can be cross-checked file for file.
//
//   pwsafe-swift dump   <file> <passphrase>
//   pwsafe-swift create <out>  <passphrase> <input.json>
//   pwsafe-swift resave <file> <passphrase>          (open + safe save, unchanged)
//   pwsafe-swift totp   <file> <passphrase> <uuid> <unix-time>
//   pwsafe-swift create <out>  <passphrase> <input.json> --v4
//   pwsafe-swift mkrich <out>  <passphrase> [--v4]
//   pwsafe-swift mkmulti <out.psafe4> <passphrase> <passphrase2> <passphrase3>
//   pwsafe-swift convert <in> <passphrase> <out> v3|v4
//   pwsafe-swift exportv12 <db> <passphrase> <out.dat> 1|2 [utf8|cp1252]
//   pwsafe-swift readv12 <file.dat> <passphrase> [utf8|cp1252]
//
// dump, resave, rawdump and totp read V3 or V4.

import CryptoKit
import Foundation
import AgentBrokerCore

func fail(_ msg: String, _ code: Int32 = 2) -> Never {
    FileHandle.standardError.write(Data((msg + "\n").utf8)); exit(code)
}

func statusName(_ e: PWSError) -> (Int, String) {
    switch e {
    case .wrongPassphrase: (5, "WRONG_PASSWORD")
    case .integrityCheckFailed: (6, "BAD_DIGEST")
    case .notPasswordSafe3: (7, "NOT_PWS3_FILE")
    case .truncated: (8, "TRUNCATED_FILE")
    case .unsupportedVersion: (9, "UNSUPPORTED_VERSION")
    default: (1, "FAILURE")
    }
}

func t(_ d: Date?) -> Int { d.map { Int($0.timeIntervalSince1970) } ?? 0 }

func entryJSON(_ e: Entry, _ db: PasswordDatabase) -> [String: Any] {
    let v4 = db.format == .v4
    var j: [String: Any] = [
        "uuid": e.uuid.hex32, "group": e.group, "title": e.title, "user": e.username,
        "password": e.password, "notes": e.notes, "url": e.url, "email": e.email,
        "autotype": e.autotype, "runCommand": e.runCommand, "symbols": e.symbols,
        "policyName": e.policyName, "pwHistory": e.text(FieldType.pwHistory), "pwPolicy": e.text(FieldType.policy),
        "ctime": t(e.created), "pmtime": t(e.passwordModified), "atime": t(e.lastAccessed),
        "xtime": t(e.expires), "rmtime": t(e.modified), "xtimeInt": e.expiryIntervalDays,
        "protected": e.isProtected, "twoFactorKey": e.twoFactorKey,
    ]
    func i16(_ type: UInt8) -> Int {
        guard let d = e.raw(type), d.count >= 2 else { return -1 }
        return Int(Int16(bitPattern: UInt16(d[d.startIndex]) | UInt16(d[d.startIndex + 1]) << 8))
    }
    j["dca"] = i16(FieldType.dca)
    j["shiftDca"] = i16(FieldType.shiftDCA)
    j["totpLength"] = e.raw(FieldType.totpLength)?.first.map(Int.init) ?? 6
    j["totpTimeStep"] = e.raw(FieldType.totpTimeStep)?.first.map(Int.init) ?? 30
    j["totpStartTime"] = Int(e.raw(FieldType.totpStartTime).map { d in d.enumerated().reduce(0) { $0 | (Int($1.element) << (8 * $1.offset)) } } ?? 0)
    let dependent = !db.dependents(of: e.uuid).isEmpty
    switch e.kind {
    case .alias(let b) where db.entry(b) != nil: j["entryType"] = "alias"; j["baseUUID"] = b.hex32; j["password"] = "[Alias]"
    case .shortcut(let b) where db.entry(b) != nil: j["entryType"] = "shortcut"; j["baseUUID"] = b.hex32; j["password"] = "[Shortcut]"
    default:
        if dependent {
            j["entryType"] = db.dependents(of: e.uuid).contains { if case .shortcut = $0.kind { true } else { false } } ? "shortcutbase" : "aliasbase"
        } else { j["entryType"] = "normal" }
    }
    let known: Set<UInt8> = Set((0x01...0x30).map(UInt8.init)).subtracting(v4 ? [0x0b, 0x20] : [0x0b, 0x1a, 0x20])
    j["unknownFieldCount"] = e.fields.filter { !known.contains($0.type) }.count
    if let r = e.attachmentRef { j["attRef"] = r.hex32 }
    return j
}

func sha256Hex(_ d: Data) -> String { hexs(Data(SHA256.hash(data: d))) }

func attachmentJSON(_ a: Attachment) -> [String: Any] {
    [
        "uuid": a.uuid.hex32, "title": a.title, "mediaType": a.mediaType, "fileName": a.fileName, "filePath": a.filePath,
        "ctime": t(a.created), "fileCTime": t(a.fileCreated), "fileMTime": t(a.fileModified), "fileATime": t(a.fileAccessed),
        "size": a.content.count, "sha256": sha256Hex(a.content),
    ]
}

func dump(_ path: String, _ pass: String) -> Never {
    let url = URL(fileURLWithPath: path)
    var out: [String: Any] = [:]
    do {
        let data = try Data(contentsOf: url)
        let db = try PasswordDatabase.read(data, passphrase: pass)
        out["status"] = 0; out["statusName"] = "SUCCESS"
        out["header"] = [
            "dbName": db.name, "dbDescription": db.databaseDescription,
            "versionMajor": Int(db.formatVersion?.major ?? 0), "versionMinor": Int(db.formatVersion?.minor ?? 0),
            "fileUUID": db.fileUUID?.hex32 ?? "", "emptyGroups": db.emptyGroups,
            "whatLastSaved": db.lastSavedWith, "hashIterations": Int(db.iterations),
            "whenLastSaved": db.lastSaved.map { Int($0.timeIntervalSince1970) } ?? 0, "lastSavedBy": db.lastSavedBy, "lastSavedOn": db.lastSavedOn,
        ] as [String: Any]
        out["entries"] = db.entries
            .sorted { ($0.title, $0.uuid.hex32) < ($1.title, $1.uuid.hex32) }
            .map { entryJSON($0, db) }
        if db.format == .v4 {
            // As the oracle: the attachments entries refer to, plus a count of all.
            let refs = Set(db.entries.compactMap(\.attachmentRef))
            out["format"] = "V4"
            out["attachments"] = db.attachments.filter { refs.contains($0.uuid) }.sorted { $0.uuid.hex32 < $1.uuid.hex32 }.map(attachmentJSON)
            out["attachmentCount"] = db.attachments.count
        }
    } catch let e as PWSError {
        let (c, n) = statusName(e); out["status"] = c; out["statusName"] = n
    } catch {
        out["status"] = 1; out["statusName"] = "FAILURE"
    }
    let json = try! JSONSerialization.data(withJSONObject: out, options: [.prettyPrinted, .sortedKeys])
    FileHandle.standardOutput.write(json); print()
    exit((out["status"] as? Int) == 0 ? 0 : 1)
}

func attachmentFrom(_ a: [String: Any]) -> Attachment {
    func d(_ k: String) -> Date? { (a[k] as? Int).flatMap { $0 == 0 ? nil : Date(timeIntervalSince1970: TimeInterval($0)) } }
    var content = Data((a["contentText"] as? String ?? "").utf8)
    if let n = a["contentLength"] as? Int { content = Data((0..<n).map { UInt8($0 % 251) }) }
    return Attachment(uuid: (a["uuid"] as? String).flatMap(UUID.init(hex32:)) ?? UUID(), title: a["title"] as? String ?? "",
                      mediaType: a["mediaType"] as? String ?? "", fileName: a["fileName"] as? String ?? "",
                      filePath: a["filePath"] as? String ?? "", content: content, created: d("ctime"),
                      fileCreated: d("fileCTime"), fileModified: d("fileMTime"), fileAccessed: d("fileATime"))
}

func create(_ path: String, _ pass: String, _ jsonPath: String, v4: Bool = false) -> Never {
    guard let data = FileManager.default.contents(atPath: jsonPath),
          let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { fail("bad JSON") }
    var db = PasswordDatabase()
    if v4 { db = db.converted(to: .v4) }
    if let h = obj["header"] as? [String: Any] {
        db.name = h["dbName"] as? String ?? ""
        db.databaseDescription = h["dbDescription"] as? String ?? ""
        db.emptyGroups = h["emptyGroups"] as? [String] ?? []
        if let u = (h["fileUUID"] as? String).flatMap(UUID.init(hex32:)) { db.setHeaderRaw(HeaderFieldType.uuid, Data(u.bytes)) }
        if let n = h["hashIterations"] as? Int { db.iterations = UInt32(n) }
    }
    var pending: [(Int, String, String)] = []
    for (idx, ej) in ((obj["entries"] as? [[String: Any]]) ?? []).enumerated() {
        // Like the oracle: no automatic timestamps, only what the JSON gives.
        var e = Entry(fields: [])
        e.uuid = (ej["uuid"] as? String).flatMap(UUID.init(hex32:)) ?? UUID()
        e.title = ej["title"] as? String ?? ""
        func i16(_ k: String, _ type: UInt8) {
            guard let v = ej[k] as? Int, v >= 0 else { return }
            e.setRaw(type, Data([UInt8(v & 0xff), UInt8((v >> 8) & 0xff)]))
        }
        i16("dca", FieldType.dca); i16("shiftDca", FieldType.shiftDCA)
        if let v = ej["totpStartTime"] as? Int, v > 0 {
            var b = [UInt8](); for i in 0..<4 { b.append(UInt8((v >> (8 * i)) & 0xff)) }
            e.setRaw(FieldType.totpStartTime, Data(b))
        }
        e.group = ej["group"] as? String ?? ""
        e.username = ej["user"] as? String ?? ""
        e.password = ej["password"] as? String ?? ""
        e.notes = ej["notes"] as? String ?? ""
        e.url = ej["url"] as? String ?? ""
        if let cf = ej["customFields"] as? [[String: Any]] {
            e.customFields = cf.map { CustomField(name: $0["name"] as? String ?? "", value: $0["value"] as? String ?? "", sensitive: $0["sensitive"] as? Bool ?? false) }
        }
        e.email = ej["email"] as? String ?? ""
        e.autotype = ej["autotype"] as? String ?? ""
        e.runCommand = ej["runCommand"] as? String ?? ""
        e.symbols = ej["symbols"] as? String ?? ""
        e.policyName = ej["policyName"] as? String ?? ""
        e.setText(FieldType.pwHistory, ej["pwHistory"] as? String ?? "")
        e.setText(FieldType.policy, ej["pwPolicy"] as? String ?? "")
        e.twoFactorKey = ej["twoFactorKey"] as? String ?? ""
        e.isProtected = ej["protected"] as? Bool ?? false
        func d(_ k: String) -> Date? { (ej[k] as? Int).flatMap { $0 == 0 ? nil : Date(timeIntervalSince1970: TimeInterval($0)) } }
        if ej["ctime"] != nil { e.created = d("ctime") }
        if ej["pmtime"] != nil { e.passwordModified = d("pmtime") }
        if ej["atime"] != nil { e.lastAccessed = d("atime") }
        if ej["xtime"] != nil { e.expires = d("xtime") }
        if ej["rmtime"] != nil { e.modified = d("rmtime") }
        e.expiryIntervalDays = ej["xtimeInt"] as? Int ?? 0
        if let v = ej["totpLength"] as? Int, v > 0, v != 6 { e.setRaw(FieldType.totpLength, Data([UInt8(v)])) }
        if let v = ej["totpTimeStep"] as? Int, v > 0, v != 30 { e.setRaw(FieldType.totpTimeStep, Data([UInt8(v)])) }
        if let ty = ej["entryType"] as? String, let b = ej["baseUUID"] as? String, ty == "alias" || ty == "shortcut" {
            pending.append((idx, ty, b))
        }
        if v4, let a = ej["attachment"] as? [String: Any] { e.pendingAttachmentChange = .set(attachmentFrom(a)); db.update(e) }
        else { db.entries.append(e) }
    }
    for (i, ty, b) in pending {
        guard let u = UUID(hex32: b) else { continue }
        if ty == "alias" { db.entries[i].makeAlias(of: u) } else { db.entries[i].makeShortcut(of: u) }
    }
    let url = URL(fileURLWithPath: path)
    do {
        let doc = try DatabaseDocument.create(url: url, passphrase: pass, database: db, overwrite: true,
                                              backupPolicy: BackupPolicy(enabled: false, safetyArchive: nil))
        doc.close()
    } catch { fail("create failed: \(error.localizedDescription)", 1) }
    exit(0)
}

func resave(_ path: String, _ pass: String) -> Never {
    do {
        let (doc, db) = try DatabaseDocument.open(url: URL(fileURLWithPath: path), passphrase: pass)
        doc.backupPolicy = BackupPolicy(enabled: false, safetyArchive: nil)
        try doc.save(db)
        doc.close()
    } catch { fail("resave failed: \(error.localizedDescription)", 1) }
    exit(0)
}

func totp(_ path: String, _ pass: String, _ uuid: String, _ time: String) -> Never {
    do {
        let db = try PasswordDatabase.read(Data(contentsOf: URL(fileURLWithPath: path)), passphrase: pass)
        guard let u = UUID(hex32: uuid), let e = db.entry(u), let p = e.totp, let ts = Double(time) else { fail("no such entry / no TOTP", 1) }
        print(try p.codeString(at: Date(timeIntervalSince1970: ts)))
    } catch { fail("totp failed: \(error)", 1) }
    exit(0)
}

func hexs(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }

/// Every raw field, for byte-level comparisons.
func rawdump(_ path: String, _ pass: String) -> Never {
    do {
        let data = try Data(contentsOf: URL(fileURLWithPath: path))
        var out: [String: Any]
        if DatabaseCodec.detect(data) == .v4 {
            let f = try PWSV4File.read(data, passphrase: pass)
            out = [
                "format": "V4",
                "header": f.header.map { [Int($0.type), hexs($0.data)] as [Any] },
                "records": f.records.map { r in r.map { [Int($0.type), hexs($0.data)] as [Any] } },
                "attachments": f.attachments.map { a in ["fields": a.fields.map { [Int($0.type), hexs($0.data)] as [Any] }, "content": hexs(a.content)] as [String: Any] },
                "keyBlocks": f.keyBlocks.count,
            ]
        } else {
            let f = try PWSV3File.read(data, passphrase: pass)
            out = [
                "header": f.header.map { [Int($0.type), hexs($0.data)] as [Any] },
                "records": f.records.map { r in r.map { [Int($0.type), hexs($0.data)] as [Any] } },
            ]
        }
        FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject: out, options: [.sortedKeys])); print()
    } catch { fail("rawdump failed: \(error)", 1) }
    exit(0)
}

/// A file exercising fields the JSON contract can't express. With `v4`, the
/// same database in V4 (its V3 attachment becomes an attachment record), plus
/// an alias, a shortcut and a second attachment with every time field.
func mkrich(_ path: String, _ pass: String, v4: Bool = false) -> Never {
    var db = PasswordDatabase(name: "Rich ✓")
    db.databaseDescription = "fields beyond the JSON contract"
    db.emptyGroups = ["Only.Empty"]
    var prefs = db.preferences
    prefs.set("SaveImmediately", false); prefs.set("IdleTimeout", 17); prefs.set("DefaultUsername", "ben \"q\"")
    prefs.set("PWDefaultLength", 20); prefs.set("ShowPasswordInTree", true)
    db.preferences = prefs
    db.namedPolicies = ["Strong": PasswordPolicy(length: 32, symbols: "!@#$"), "PIN": PasswordPolicy(flags: .digits, length: 6, minLowercase: 0, minUppercase: 0, minDigits: 6, minSymbols: 0)]
    db.setHeaderRaw(0x77, Data([1, 2, 3, 4, 5]))           // unknown header field
    var e = Entry(title: "Everything", now: Date(timeIntervalSince1970: 1_700_000_000))
    e.group = "A.B..C"; e.username = "u"; e.password = "pw"; e.notes = "n\r\nm"
    e.creditCardNumber = "4111 1111 1111 1111"; e.creditCardExpiry = "12/30"; e.creditCardCVV = "123"; e.creditCardPIN = "4321"
    e.customFields = [CustomField(name: "WiFi SSID", value: "Test"), CustomField(name: "WiFi Password", value: "bobsyouruncle", sensitive: true)]
    e.twoFactorKey = "JBSWY3DPEHPK3PXP"
    e.setRaw(FieldType.totpConfig, Data([0])); e.setRaw(FieldType.totpLength, Data([8])); e.setRaw(FieldType.totpTimeStep, Data([60]))
    e.setRaw(FieldType.kbShortcut, Data([0x41, 0, 0x03, 0]))
    e.setRaw(FieldType.attTitle, Data("Pic".utf8)); e.setRaw(FieldType.attMediaType, Data("image/png".utf8))
    e.setRaw(FieldType.attFileName, Data("p.png".utf8)); e.setRaw(FieldType.attContent, Data((0..<3000).map { UInt8($0 % 251) }))
    e.setRaw(FieldType.attMTime, Data([0x00, 0xf1, 0x53, 0x65]))
    e.setRaw(FieldType.passkeyCredentialID, Data([9, 8, 7])); e.setRaw(FieldType.passkeyRelyingParty, Data("example.com".utf8))
    e.setRaw(FieldType.passkeyUserHandle, Data([1, 1])); e.setRaw(FieldType.passkeyAlgorithm, Data([0xf9, 0xff, 0xff, 0xff]))
    e.setRaw(FieldType.passkeyPrivateKey, Data((0..<121).map { UInt8($0) })); e.setRaw(FieldType.passkeySignCount, Data([5, 0, 0, 0]))
    e.passwordHistory = PasswordHistory(enabled: true, maxEntries: 5, entries: [.init(changed: Date(timeIntervalSince1970: 1_600_000_000), password: "old1")])
    e.passwordPolicy = PasswordPolicy(length: 16)
    e.symbols = "#$"
    e.expiryIntervalDays = 30; e.expires = Date(timeIntervalSince1970: 1_900_000_000)
    e.isProtected = true
    e.setRaw(0xdf, Data("unknown-testing".utf8)); e.setRaw(0xe5, Data([0xde, 0xad]))   // unknown record fields
    db.entries.append(e)
    db.recentlyUsed = [e.uuid]
    if v4 {
        db = db.converted(to: .v4)
        var base = Entry(title: "Base", now: Date(timeIntervalSince1970: 1_650_000_000)); base.password = "base-pw"
        var alias = Entry(title: "Alias", now: Date(timeIntervalSince1970: 1_650_000_001)); alias.makeAlias(of: base.uuid)
        var sc = Entry(title: "Shortcut", now: Date(timeIntervalSince1970: 1_650_000_002)); sc.makeShortcut(of: e.uuid) // (upstream drops an entry that is both an alias base and a shortcut base)
        base.pendingAttachmentChange = .set(Attachment(title: "Doc ✓", mediaType: "application/pdf", fileName: "d.pdf", filePath: "/tmp/x/",
                                                       content: Data((0..<4097).map { UInt8($0 % 253) }), created: Date(timeIntervalSince1970: 1_650_000_100),
                                                       fileCreated: Date(timeIntervalSince1970: 1_600_000_000), fileModified: Date(timeIntervalSince1970: 1_600_000_500),
                                                       fileAccessed: Date(timeIntervalSince1970: 1_600_000_900)))
        db.update(base); db.update(alias); db.update(sc)
        db.recentlyUsed = [alias.uuid, e.uuid]
    }
    do {
        let doc = try DatabaseDocument.create(url: URL(fileURLWithPath: path), passphrase: pass, database: db, overwrite: true,
                                              backupPolicy: BackupPolicy(enabled: false, safetyArchive: nil))
        doc.close()
    } catch { fail("mkrich failed: \(error)", 1) }
    exit(0)
}

/// A V4 file with three master passwords.
func mkmulti(_ path: String, _ p1: String, _ p2: String, _ p3: String) -> Never {
    var kbs = PWSV4KeyBlocks()
    kbs.addKeyBlock(current: p1, new: p1); kbs.addKeyBlock(current: p1, new: p2); kbs.addKeyBlock(current: p1, new: p3)
    var db = PasswordDatabase(name: "Three keys").converted(to: .v4)
    var e = Entry(title: "Shared", now: Date(timeIntervalSince1970: 1_700_000_000)); e.password = "team secret"
    db.update(e)
    do { try db.v4FileForSaving(keyBlocks: kbs).write(passphrase: p2).write(to: URL(fileURLWithPath: path)) }
    catch { fail("mkmulti failed: \(error)", 1) }
    exit(0)
}

func convert(_ inPath: String, _ pass: String, _ outPath: String, _ to: String) -> Never {
    do {
        let db = try PasswordDatabase.read(Data(contentsOf: URL(fileURLWithPath: inPath)), passphrase: pass)
        let doc = try DatabaseDocument.create(url: URL(fileURLWithPath: outPath), passphrase: pass,
                                              database: db.converted(to: to == "v4" ? .v4 : .v3), overwrite: true,
                                              backupPolicy: BackupPolicy(enabled: false, safetyArchive: nil))
        doc.close()
    } catch { fail("convert failed: \(error)", 1) }
    exit(0)
}

func encodingArg(_ s: String?) -> PWSV1V2.Encoding { s == "cp1252" ? .windows1252 : .utf8 }

func exportv12(_ path: String, _ pass: String, _ out: String, _ which: String, _ enc: String?) -> Never {
    do {
        let db = try PasswordDatabase.read(Data(contentsOf: URL(fileURLWithPath: path)), passphrase: pass)
        try PWSV1V2.write(db, version: which == "1" ? .v1 : .v2, passphrase: pass, encoding: encodingArg(enc))
            .write(to: URL(fileURLWithPath: out))
    } catch { fail("exportv12 failed: \(error)", 1) }
    exit(0)
}

func readv12(_ path: String, _ pass: String, _ enc: String?) -> Never {
    do {
        let (v, prefs, recs) = try PWSV1V2.read(Data(contentsOf: URL(fileURLWithPath: path)), passphrase: pass, encoding: encodingArg(enc))
        let out: [String: Any] = [
            "format": v == .v1 ? "V1" : "V2", "preferences": prefs,
            "records": recs.map { ["uuid": $0.uuid?.hex32 ?? "", "group": $0.group, "title": $0.title, "user": $0.username,
                                   "password": $0.password, "notes": $0.notes] },
        ]
        FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject: out, options: [.sortedKeys, .prettyPrinted])); print()
    } catch let e as PWSError {
        let (c, n) = statusName(e)
        print("{\"status\": \(c), \"statusName\": \"\(n)\"}"); exit(1)
    } catch { fail("readv12 failed: \(error)", 1) }
    exit(0)
}

let a = CommandLine.arguments
switch (a.count > 1 ? a[1] : "", a.count) {
case ("dump", 4): dump(a[2], a[3])
case ("create", 5): create(a[2], a[3], a[4])
case ("create", 6) where a[5] == "--v4": create(a[2], a[3], a[4], v4: true)
case ("mkrich", 5) where a[4] == "--v4": mkrich(a[2], a[3], v4: true)
case ("mkmulti", 6): mkmulti(a[2], a[3], a[4], a[5])
case ("convert", 6): convert(a[2], a[3], a[4], a[5])
case ("exportv12", 6), ("exportv12", 7): exportv12(a[2], a[3], a[4], a[5], a.count > 6 ? a[6] : nil)
case ("readv12", 4), ("readv12", 5): readv12(a[2], a[3], a.count > 4 ? a[4] : nil)
case ("resave", 4): resave(a[2], a[3])
case ("rawdump", 4): rawdump(a[2], a[3])
case ("mkrich", 4): mkrich(a[2], a[3])
case ("totp", 6): totp(a[2], a[3], a[4], a[5])
default: fail("usage: pwsafe-swift dump|create|resave|totp …")
}
