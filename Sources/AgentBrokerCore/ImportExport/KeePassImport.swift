// KeePass V1 TXT and CSV import (PWScore::ImportKeePassV1TXTFile / ImportKeePassV1CSVFile).

import Foundation

public enum KeePassImport {
    static let prefix = "ImportedKeePass"
    /// Upstream KPEXPORTHEADER: the CSV columns understood, in field order.
    static let csvHeader = ["Password Groups", "Group Tree", "Account", "Login Name", "Password", "Web Site", "Comments",
                            "UUID", "Icon", "Creation Time", "Last Access", "Last Modification", "Expires",
                            "Attachment Description", "Attachment"]

    /// Lines that end in '\n' (upstream stops at EOF without processing an unterminated last line).
    static func lines(_ data: Data) -> [[UInt8]] {
        var b = [UInt8](data)
        if let z = b.firstIndex(of: 0) { b.removeSubrange(z...) }
        var ls = b.split(separator: 0x0a, omittingEmptySubsequences: false).map(Array.init)
        ls.removeLast() // the part after the last '\n' (or everything, if there is none)
        return ls
    }

    static func stripBOM(_ l: [UInt8]) -> [UInt8] {
        l.count > 3 && l[0] == 0xef && l[1] == 0xbb && l[2] == 0xbf ? Array(l.dropFirst(3)) : l
    }

    static func s(_ b: some Collection<UInt8>) -> String { String(decoding: Array(b), as: UTF8.self) }

    /// "yyyy-mm-dd hh:mm:ss" as local time (the space is replaced by 'T').
    static func kpTime(_ v: String) -> Int64? {
        var c = Array(v.unicodeScalars)
        guard c.count == 19 else { return nil }
        c[10] = "T"
        return PWSTime.parseXML(String(String.UnicodeScalarView(c)))
    }

    static func uuid(_ hex: String) -> UUID? {
        guard hex.unicodeScalars.count == 32 else { return nil }
        var b = [UInt8]()
        let c = Array(hex.unicodeScalars)
        for i in 0..<16 { b.append(UInt8(hexPrefix(String(String.UnicodeScalarView(c[(i * 2)..<(i * 2 + 2)]))) & 0xff)) }
        return UUID(bytes: b)
    }

    /// "a\\b" (KeePass group tree) -> "a.b." with '.' in names changed to '/'.
    static func parentGroups(_ v: String) -> String {
        var parts = v.replacingOccurrences(of: ".", with: "/").split(separator: "\\", omittingEmptySubsequences: false).map(String.init)
        if parts.last == "" { parts.removeLast() } // getline doesn't yield a trailing empty item
        return parts.map { $0 + "." }.joined()
    }

    struct KPEntry {
        var group = "", parents = "", title = "", user = "", password = "", url = "", notes = "", uuid: UUID? = nil
        var ctime: Int64 = 0, atime: Int64 = 0, mtime: Int64 = 0, xtime: Int64 = 0
    }

    static func add(_ k: KPEntry, to out: inout PasswordDatabase, gtu: inout GTUSet, uuids: inout Set<UUID>,
                    line: Int, r: inout ImportResult, rpt: inout ImpExpReport) {
        var group = k.parents.isEmpty ? k.group : k.parents + k.group
        group = group.isEmpty ? prefix : prefix + "." + group
        var e = Entry(fields: [])
        if let u = k.uuid, u.bytes.contains(where: { $0 != 0 }), uuids.insert(u).inserted { e.uuid = u } else { e.uuid = UUID() }
        e.group = group
        e.title = k.title.isEmpty ? "Unknown" : k.title
        if !k.user.isEmpty { e.username = k.user }
        e.password = k.password.isEmpty ? "Unknown" : k.password
        if !k.notes.isEmpty { e.notes = k.notes }
        if !k.url.isEmpty { e.url = k.url }
        if k.ctime > 0 { e.setTimeT(FieldType.ctime, k.ctime) }
        if k.atime > 0 { e.setTimeT(FieldType.atime, k.atime) }
        if k.mtime > 0 { e.setTimeT(FieldType.pmtime, k.mtime); e.setTimeT(FieldType.rmtime, k.mtime) }
        if k.xtime > 0 { e.setTimeT(FieldType.xtime, k.xtime) }
        var title = k.title
        let (nt, conflict) = gtu.makeUnique(group, title, k.user)
        if conflict {
            e.title = nt
            let head = group.isEmpty ? "Entry on line \(line) with no group" : "Entry on line \(line) with Group=\"\(group)\""
            rpt.line("\(head), Title=\"\(title)\", User=\"\(k.user)\" already exists in your database or in the Import file. Added imported entry with title=\"\(nt)\".\n")
            r.numRenamed += 1
            title = nt
        }
        out.entries.append(e)
        r.touched.append(e.uuid)
        r.numImported += 1
        rpt.line(chevrons(group, title, k.user))
    }

    /// KeePass V1 "Export to TXT" (with newlines encoded as "\n").
    public static func importTXT(_ data: Data, into db: PasswordDatabase) -> ImportResult {
        var r = ImportResult(status: .failed, database: db), rpt = ImpExpReport()
        var out = db, gtu = GTUSet(db), uuids = Set(db.entries.map(\.uuid))
        var ls = lines(data)
        if !ls.isEmpty { ls[0] = stripBOM(ls[0]) }
        func trimCR(_ b: [UInt8]) -> [UInt8] { b.last == 0x0d ? Array(b.dropLast()) : b }
        func isTitle(_ b: [UInt8]) -> Bool { b.first == 0x5b && b.last == 0x5d }
        var i = 0
        while i < ls.count {
            var l = ls[i]; i += 1
            if l.isEmpty { continue }
            l = trimCR(l)
            guard isTitle(l) else {
                rpt.line("Could not find the next entry's title field in the KeePass V1 TXT (should be within square brackets).")
                r.report = rpt; r.error = "Import aborted, see report for details."
                return r
            }
            var k = KPEntry()
            k.title = s(l.dropFirst().dropLast())
            while i < ls.count {
                let raw = ls[i]
                let x = trimCR(raw)
                if x.isEmpty { i += 1; continue }
                if isTitle(x) { break }
                i += 1
                let t = s(x)
                func after(_ p: String) -> String? { t.hasPrefix(p) ? String(t.dropFirst(p.count)) : nil }
                if let v = after("Group: ") { k.group = v.replacingOccurrences(of: ".", with: "/") }
                else if let v = after("Group Tree: ") {
                    k.parents = parentGroups(v)
                }
                else if let v = after("User Name: ") { k.user = v }
                else if let v = after("URL: ") { k.url = v }
                else if let v = after("Password: ") { k.password = v }
                else if let v = after("UUID: ") { k.uuid = uuid(v) }
                else if let v = after("Creation Time: ") { if let tt = kpTime(v) { k.ctime = tt } }
                else if let v = after("Last Access: ") { if let tt = kpTime(v) { k.atime = tt } }
                else if let v = after("Last Modification: ") { if let tt = kpTime(v) { k.mtime = tt } }
                else if let v = after("Expires: ") { if let tt = kpTime(v) { k.xtime = tt } }
                else if let v = after("Notes: ") { k.notes = v.replacingOccurrences(of: "\\r\\n", with: "\r\n") }
            }
            add(k, to: &out, gtu: &gtu, uuids: &uuids, line: 0, r: &r, rpt: &rpt)
        }
        r.report = rpt; r.database = out; r.status = .success
        return r
    }

    /// ProcessKeePassCSVLine: quoted fields; "\r" and "\n" escapes decode to CR and LF.
    static func csvTokens(_ l: [UInt8]) -> [String] {
        var out = [String](), item = [UInt8](), inField = false, i = 0
        func at(_ j: Int) -> UInt8 { j < l.count ? l[j] : 0 }
        while i < l.count {
            let ch = l[i]
            if ch == 0 { i += 1; continue }
            if ch == 0x5c && at(i + 1) != 0 {
                i += 1
                let n = l[i]
                item.append(n == 0x72 ? 0x0d : n == 0x6e ? 0x0a : n)
            } else if !inField && ch == 0x2c && (at(i + 1) == 0x2c || at(i + 1) == 0x0d || at(i + 1) == 0x0a) {
                out.append(s(item)); item = []
            } else if ch == 0x22 {
                if inField { out.append(s(item)); item = []; inField = false } else { inField = true }
            } else if inField {
                item.append(ch)
            }
            i += 1
        }
        return out
    }

    /// KeePass V1 "Export to CSV".
    public static func importCSV(_ data: Data, into db: PasswordDatabase) -> ImportResult {
        var r = ImportResult(status: .failed, database: db), rpt = ImpExpReport()
        var bytes = [UInt8](data)
        if let z = bytes.firstIndex(of: 0) { bytes.removeSubrange(z...) }
        var all = bytes.split(separator: 0x0a, omittingEmptySubsequences: false).map(Array.init)
        if all.count == 1 && all[0].isEmpty { all = [] }
        guard !all.isEmpty else {
            rpt.line("Column header row not recognised as first record. No records imported.")
            r.report = rpt; r.error = "Import aborted, see report for details."; return r
        }
        var hdr = stripBOM(all[0])
        if hdr.last == 0x0d { hdr.removeLast() }
        let ls = Array(lines(data).dropFirst())
        var offset = [Int](repeating: -1, count: csvHeader.count), found = 0
        for (i, t) in csvTokens(hdr).enumerated() {
            if let k = csvHeader.firstIndex(of: t) { offset[k] = i; found += 1 }
        }
        func abort(_ s: String) -> ImportResult { rpt.line(s); r.report = rpt; r.error = "Import aborted, see report for details."; return r }
        if found == 0 { return abort("Column header row not recognised as first record. No records imported.") }
        if offset[4] == -1 || offset[2] == -1 { return abort("Either or both of the Group/Title and Password columns are missing. No records imported.") }
        if found < csvHeader.count {
            rpt.line("Found \(found) known column headers:")
            rpt.line("The following columns will be processed: ")
            for (i, n) in csvHeader.enumerated() where offset[i] >= 0 { rpt.write(" \(n),") }
            rpt.line(); rpt.line()
        }
        var out = db, gtu = GTUSet(db), uuids = Set(db.entries.map(\.uuid))
        var numlines = 0
        for raw in ls {
            var l = raw
            if l.last == 0x0d { l.removeLast() }
            if l.isEmpty { rpt.line("Empty line \(numlines) skipped"); r.numSkipped += 1; continue }
            let tok = csvTokens(l)
            numlines += 1
            if tok.count < found || l.last != 0x22 {
                rpt.line("Line \(numlines) skipped - Only \(tok.count) fields found, whereas parsing the Header says there should be \(found).")
                rpt.line()
                rpt.line("The TXT or CSV file was not imported as required as entry records span multiple lines in the CSV file.\n\nImport aborted.")
                r.report = rpt; r.error = "Import aborted, see report for details."
                return r
            }
            func v(_ f: Int) -> String? { offset[f] >= 0 && offset[f] < tok.count && !tok[offset[f]].isEmpty ? tok[offset[f]] : nil }
            guard v(4) != nil else { rpt.line("Line \(numlines) skipped: Empty mandatory Password field."); r.numSkipped += 1; continue }
            guard v(2) != nil else { rpt.line("Line \(numlines) skipped: Empty mandatory Title field."); r.numSkipped += 1; continue }
            var k = KPEntry()
            if let g = v(0) { k.group = g.replacingOccurrences(of: ".", with: "/") } // upstream's '\' pass never runs
            if let t = v(2) { k.title = t.replacingOccurrences(of: ".", with: "/") }
            if let u = v(3) { k.user = u }
            if let p = v(1) {
                k.parents = parentGroups(p)
            }
            if let u = v(7) { k.uuid = uuid(u) }
            var skip = false
            for (f, kp) in [(9, \KPEntry.ctime), (10, \KPEntry.atime), (11, \KPEntry.mtime), (12, \KPEntry.xtime)] {
                guard let t = v(f) else { continue }
                guard t.unicodeScalars.count == 19 else { skip = true; break } // upstream silently drops the entry
                if let tt = kpTime(t) { k[keyPath: kp] = tt }
            }
            if skip { continue }
            if let n = v(6) { k.notes = n.replacingOccurrences(of: "\\r\\n", with: "\r\n") }
            if let u = v(5) { k.url = u }
            k.password = tok[offset[4]]
            add(k, to: &out, gtu: &gtu, uuids: &uuids, line: numlines, r: &r, rpt: &rpt)
        }
        r.report = rpt; r.database = out
        r.status = (r.numSkipped + r.numRenamed) == 0 ? .success : .okWithErrors
        return r
    }

    /// The report and summary upstream's OnImportKeePassV1CSV/TXT build.
    public static func finishReport(_ r: ImportResult, csv: Bool, filePath: String, database: String,
                                    now: Date = Date()) -> (title: String, message: String, report: String) {
        var rpt = ImpExpReport()
        rpt.start(csv ? "Import KeePassV1 CSV" : "Import KeePassV1 TXT", database: database, now: now)
        rpt.line("Text file being imported: \(filePath)")
        rpt.line()
        rpt.append(r.report)
        var title = "Import failed", msg = r.error.isEmpty ? "\(filePath)\n\nInvalid format" : r.error
        if r.status != .failed {
            rpt.line()
            msg = "Imported \(r.numImported) \(r.numImported == 1 ? "entry" : "entries")"
            rpt.line(msg)
            title = r.status == .success ? "Completed successfully" : "Completed but ...."
        }
        rpt.end()
        return (title, msg, rpt.text)
    }
}
