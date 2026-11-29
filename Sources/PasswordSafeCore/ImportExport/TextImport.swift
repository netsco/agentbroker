// Plain-text import (PWScore::ImportPlaintextFile).

import Foundation

public enum PlainTextImport {
    /// Column names accepted in the header, lower case (FieldName, EngFieldName and synonyms).
    static let columnMap: [String: UInt8] = {
        var m = [String: UInt8]()
        let std: [UInt8] = [ImpExpField.groupTitle, FieldType.group, FieldType.title, FieldType.user, FieldType.password,
                            FieldType.twoFactorKey, FieldType.totpConfig, FieldType.totpStartTime, FieldType.totpTimeStep,
                            FieldType.totpLength, FieldType.url, FieldType.autotype, FieldType.ctime, FieldType.pmtime,
                            FieldType.atime, FieldType.xtime, FieldType.xtimeInterval, FieldType.rmtime, FieldType.policy,
                            FieldType.policyName, FieldType.pwHistory, FieldType.runCommand, FieldType.dca,
                            FieldType.shiftDCA, FieldType.email, FieldType.protected, FieldType.symbols,
                            FieldType.kbShortcut, FieldType.customText, FieldType.notes]
        for ft in std {
            m[ImpExpField.fieldName(ft).lowercased()] = ft
            m[ImpExpField.engFieldName(ft).lowercased()] = ft
        }
        for (k, v) in [("folder", FieldType.group), ("grouping", FieldType.group), ("name", FieldType.title),
                       ("user", FieldType.user), ("passwd", FieldType.password), ("email", FieldType.email),
                       ("comments", FieldType.notes), ("extra", FieldType.notes)] { m[k] = v }
        return m
    }()

    /// - Parameters:
    ///   - separator: field separator (tab, comma or other; must be ASCII).
    ///   - delimiter: the notes line delimiter (also replaces '.' in titles).
    public static func importText(_ data: Data, into db: PasswordDatabase, separator: Character = "\t",
                                  delimiter: Character = "»", options: ImportOptions = ImportOptions()) -> ImportResult {
        var r = ImportResult(status: .failed, database: db)
        var rpt = ImpExpReport()
        func fail(_ s: String) -> ImportResult { r.error = s; rpt.line(s); r.report = rpt; return r }
        guard let sepScalar = separator.unicodeScalars.first, separator.unicodeScalars.count == 1, sepScalar.isASCII else {
            return fail("Invalid field delimiter: must be within ASCII range.")
        }
        let sepByte = UInt8(sepScalar.value)
        let delimScalars = Array(String(delimiter).unicodeScalars)
        let delimS = delimScalars.count == 1 ? delimScalars[0] : nil

        // Lines as bytes, split on '\n' (getline); the text stops at a NUL, as upstream's buffer does.
        var bytes = [UInt8](data)
        if let z = bytes.firstIndex(of: 0) { bytes.removeSubrange(z...) }
        var lines = bytes.split(separator: 0x0a, omittingEmptySubsequences: false).map(Array.init)
        if lines.last?.isEmpty == true { lines.removeLast() } // getline doesn't return the empty tail
        guard !lines.isEmpty else { return fail("No records in import file!") }

        // Header: ASCII-lowercased tokens; runs of separators collapse.
        var header = lines[0]
        if header.last == 0x0d { header.removeLast() } // CRLF files (upstream on Windows reads in text mode)
        var columns = [UInt8: Int](), unknown = [String](), itok = 0
        for tok in header.split(separator: sepByte, omittingEmptySubsequences: true) {
            let low = tok.map { (0x41...0x5a).contains($0) ? $0 + 32 : $0 }
            let name = String(decoding: low, as: UTF8.self)
            let ft = columnMap[name] ?? ImpExpField.unknown
            columns[ft] = itok
            itok += 1
            if ft == ImpExpField.unknown { unknown.append(name) }
        }
        guard !columns.isEmpty else { return fail("Column header row not recognised as first record. No records imported.") }
        let hasTitle = columns[ImpExpField.groupTitle] != nil || columns[FieldType.title] != nil
        if options.passwordsOnly && (columns[FieldType.user] == nil || columns[FieldType.password] == nil || !hasTitle) {
            return fail("To replace passwords of existing entries, all the following columns must be present: Group/Title, Username and Password.  One or more are missing and no entries have been updated.")
        } else if columns[FieldType.password] == nil || !hasTitle {
            return fail("Either or both of the Group/Title and Password columns are missing. No records imported.")
        }
        let known = columns.keys.filter { $0 != ImpExpField.unknown }.map { ImpExpField.engFieldName($0) }.sorted()
        rpt.line("Found \(known.count) known column headers:")
        rpt.line(options.passwordsOnly ? "The following columns were recognised but only Group/Title, Username and Password will be processed:"
                                       : "The following columns will be processed: ")
        for (i, n) in known.enumerated() {
            if i == known.count - 1 { rpt.line("\t\(n) ") } else { rpt.write("\t\(n) ") }
        }
        if !unknown.isEmpty {
            rpt.line()
            rpt.line("The following columns are unrecognized by PasswordSafe and will be ignored: ")
        }
        for u in unknown { rpt.line("\t\(u) ") }
        rpt.line(); rpt.line()

        let maintain = db.preferences.bool("MaintainDateTimeStamps")
        let now = Int64(options.now.timeIntervalSince1970)
        let policyNames = Set(UpstreamNamedPolicies.decode(db).map(\.0))
        let notesCol = columns[FieldType.notes]
        var out = db
        var gtu = GTUSet(db)
        var aliases = [UUID](), shortcuts = [UUID]()
        var numlines = 0, shortcutsRemoved = 0
        let ws: Set<Unicode.Scalar> = [" ", "\t", "\r", "\n", "\u{0c}", "\u{0b}"]
        func trimCR(_ b: [UInt8]) -> [UInt8] { b.last == 0x0d ? Array(b.dropLast()) : b }
        func utf8(_ b: [UInt8]) -> [Unicode.Scalar]? { String(bytes: b, encoding: .utf8).map { Array($0.unicodeScalars) } }
        func str(_ s: ArraySlice<Unicode.Scalar>) -> String { String(String.UnicodeScalarView(s)) }

        var li = 1
        lineLoop: while li < lines.count {
            let lb = trimCR(lines[li]); li += 1
            numlines += 1
            if lb.isEmpty {
                rpt.line("Empty line \(numlines) skipped"); r.numSkipped += 1; continue
            }
            guard var line = utf8(lb) else { r.numSkipped += 1; continue }

            // Tokenise; a Notes field with one '"' continues on the following lines.
            var tokens = [String](), tok = 0, start = 0
            while start < line.count {
                var next = line[start...].firstIndex(of: sepScalar) ?? line.count
                if tok != notesCol {
                    tokens.append(str(line[start..<next]))
                } else {
                    var note = str(line[start..<next])
                    let q = note.unicodeScalars.filter { $0 == "\"" }.count
                    if q == 1 {
                        var closed = false
                        repeat {
                            guard li < lines.count else {
                                rpt.line("File ends on line \(numlines) before ending double quote of last entry's note field.")
                                r.report = rpt
                                if r.numImported > 0 { r.status = .success; r.database = out; return r }
                                r.error = "Invalid format"; return r
                            }
                            let nb = trimCR(lines[li]); li += 1
                            numlines += 1
                            note += "\r\n"
                            guard let nl = utf8(nb) else { r.numSkipped += 1; continue }
                            line = nl
                            let qs = nl.indices.filter { nl[$0] == "\"" }
                            closed = qs.count == 1
                            if closed { note += str(nl[...qs[0]]); next = qs[0] + 1 } else { note += str(nl[...]) }
                        } while !closed
                    }
                    tokens.append(note)
                }
                start = next + 1
                tok += 1
            }
            if tokens.count < columns.count {
                rpt.line("Line \(numlines) skipped - Only \(tokens.count) fields found, whereas parsing the Header says there should be \(columns.count).")
                r.numSkipped += 1; continue
            }
            for i in tokens.indices {
                var t = tokens[i]
                let sc = Array(t.unicodeScalars)
                if sc.count > 1, sc.first == "\"", sc.last == "\"", !sc[1..<(sc.count - 1)].contains("\"") { t = str(sc[1..<(sc.count - 1)]) }
                if t.unicodeScalars.allSatisfy({ ws.contains($0) }) { t = "" }
                tokens[i] = t
            }
            func col(_ ft: UInt8) -> String? { columns[ft].flatMap { $0 < tokens.count ? tokens[$0] : nil } }

            guard let pw = col(FieldType.password), !pw.isEmpty else {
                rpt.line("Line \(numlines) skipped: Empty mandatory Password field."); r.numSkipped += 1; continue
            }

            if options.passwordsOnly {
                var g = "", t = ""
                if let gt = col(ImpExpField.groupTitle) {
                    if let s = Entry.splitGroupTitle(gt) { g = s.group; t = s.title } else { t = gt }
                } else {
                    g = col(FieldType.group) ?? ""
                    t = col(FieldType.title) ?? ""   // upstream assigns this to the group (a bug); see report
                }
                if t.isEmpty { rpt.line("Line \(numlines) skipped: Empty mandatory Title field."); r.numSkipped += 1; continue }
                let u = col(FieldType.user) ?? ""
                if let i = out.findGTU(g, t, u) {
                    out.entries[i].importPassword(pw, prefs: out.preferences, now: options.now)
                    if maintain { out.entries[i].setTimeT(FieldType.atime, now) }
                    r.touched.append(out.entries[i].uuid)
                    r.numImported += 1
                } else {
                    rpt.line("Entry on line \(numlines) with Group=\"\(g)\", Title=\"\(t)\", User=\"\(u)\" not found. Cannot update entry's password.\n")
                    r.numSkipped += 1
                }
                continue
            }

            var e = Entry(fields: [])
            e.uuid = UUID()
            func set(_ ft: UInt8, allowEmpty: Bool = true) {
                if let v = col(ft), allowEmpty || !v.isEmpty { e.setText(ft, v) }
            }
            set(FieldType.user)
            set(FieldType.password)
            if let k = col(FieldType.twoFactorKey), !k.isEmpty {
                e.twoFactorKey = k
                for ft in [FieldType.totpConfig, FieldType.totpTimeStep, FieldType.totpLength] {
                    if let v = col(ft), !v.isEmpty, v.unicodeScalars.allSatisfy({ ("0"..."9").contains($0) }), let n = Int(v), (0...255).contains(n) {
                        e.setRaw(ft, Data([UInt8(n)]))
                    }
                }
                if let v = col(FieldType.totpStartTime), !v.isEmpty, let t = PWSTime.parseAny(v, utc: true, now: options.now) {
                    e.setTimeT(FieldType.totpStartTime, t)
                }
            }
            if let gt = col(ImpExpField.groupTitle) {
                var title: String
                if let s = Entry.splitGroupTitle(gt) {
                    e.group = (options.group.isEmpty ? "" : options.group + ".") + s.group
                    title = s.title
                } else {
                    e.group = options.group
                    title = gt
                }
                if let d = delimS { title = String(String.UnicodeScalarView(title.unicodeScalars.map { $0 == d ? "." : $0 })) }
                if title.isEmpty { rpt.line("Line \(numlines) skipped: Empty mandatory Title field."); r.numSkipped += 1; continue }
                e.title = title
            }
            if let g = col(FieldType.group), !g.isEmpty {
                // LastPass marks subgroups with '\'.
                let gg = g.replacingOccurrences(of: "\\", with: ".")
                e.group = options.group.isEmpty ? gg : options.group + "." + gg
            } else if col(ImpExpField.groupTitle) == nil && !options.group.isEmpty {
                e.group = options.group
            }
            set(FieldType.title)

            let g0 = e.group, t0 = e.title, u0 = e.username
            let (nt, conflict) = gtu.makeUnique(g0, t0, u0)
            if conflict {
                e.title = nt
                let head = g0.isEmpty ? "Entry on line \(numlines) with no group" : "Entry on line \(numlines) with Group=\"\(g0)\""
                rpt.line("\(head), Title=\"\(t0)\", User=\"\(u0)\" already exists in your database or in the Import file. Added imported entry with title=\"\(nt)\".\n")
                r.numRenamed += 1
            }
            let imported = chevrons(g0, nt, u0)

            for ft in [FieldType.url, FieldType.autotype, FieldType.runCommand, FieldType.email, FieldType.symbols] { set(ft) }
            for ft in [FieldType.dca, FieldType.shiftDCA] {
                if let v = col(ft) {
                    if v.isEmpty { e.setDCAValue(ft, -1) }
                    else if v.unicodeScalars.allSatisfy({ ("0"..."9").contains($0) }), let n = Int(v), (0...9).contains(n) { e.setDCAValue(ft, n) }
                }
            }
            if let v = col(FieldType.customText) { e.setText(FieldType.customText, CustomFieldText.unescape(v)) }
            func invalid(_ ft: UInt8) { rpt.line("Entry of line \(numlines) has an invalid \"\(ImpExpField.fieldName(ft))\" field. It has been ignored.") }
            for ft in [FieldType.ctime, FieldType.pmtime, FieldType.atime, FieldType.xtime, FieldType.rmtime] {
                if let v = col(ft) {
                    if let t = PWSTime.parseAny(v, now: options.now) { e.setTimeT(ft, t) } else { invalid(ft) }
                }
            }
            if let v = col(FieldType.xtimeInterval) {
                if v.isEmpty { e.setRaw(FieldType.xtimeInterval, nil) }
                else if v.unicodeScalars.allSatisfy({ ("0"..."9").contains($0) }), let n = Int(v), (0...3650).contains(n) {
                    var bb = [UInt8](); appendUInt32(&bb, UInt32(n)); e.setRaw(FieldType.xtimeInterval, n == 0 ? nil : Data(bb))
                } else { invalid(FieldType.xtimeInterval) }
            }
            if let v = col(FieldType.policy) {
                if v.isEmpty { e.setText(FieldType.policy, "") }
                else if UpstreamPolicy(string: v) != nil { e.setText(FieldType.policy, v) } else { invalid(FieldType.policy) }
            }
            var missingPolicy = ""
            if let pn = col(FieldType.policyName), !pn.isEmpty {
                if policyNames.contains(pn) { e.policyName = pn } else { missingPolicy = pn; r.numNoPolicy += 1 }
            }
            if let v = col(FieldType.pwHistory) {
                switch PWHVerify.text(v) {
                case .ok(let h): e.setText(FieldType.pwHistory, h)
                case .ignore: break
                case .error(let msg):
                    rpt.line("Line \(numlines): ")
                    rpt.line(msg)
                    rpt.line("  All Password History ignored.")
                    r.numPWHErrors += 1
                }
            }
            if let v = col(FieldType.protected) {
                let c = v.unicodeScalars.first ?? "0"
                e.isProtected = c == "1" || c == "Y" || c == "y"
            }
            if let v = col(FieldType.kbShortcut) { e.setKBShortcutValue(KBShortcutText.value(v)) }
            if let v = col(FieldType.notes), !v.isEmpty {
                var q = Array(v.unicodeScalars)
                if q.first == "\"" && q.last == "\"" { q = Array(q.dropFirst().dropLast()) }
                var n = String.UnicodeScalarView()
                for ch in q { if ch == delimS { n.append(contentsOf: "\r\n".unicodeScalars) } else { n.append(ch) } }
                e.notes = String(n)
            }
            if let k = possibleDependent(e.password) { if k == .alias { aliases.append(e.uuid) } else { shortcuts.append(e.uuid) } }
            shortcutsRemoved += checkKBShortcut(&e, in: db, imported: imported, appHotKey: options.appHotKey, report: &rpt)
            out.entries.append(e)
            r.touched.append(e.uuid)
            r.numImported += 1
            rpt.line(imported)
            if !missingPolicy.isEmpty { rpt.line("\tPassword policy name '\(missingPolicy)' is not in the database.") }
        }
        if r.numNoPolicy != 0 {
            rpt.line()
            rpt.line("\tOne or more Password Policy Names were not found in the database. The affected entries have been changed to use the database's default policy.")
        }
        if shortcutsRemoved != 0 {
            rpt.line()
            rpt.line("\tOne or more entry keyboard shortcuts were already assigned to entries in this database. They have been removed from the imported entries.")
        }
        r.numShortcutsRemoved = shortcutsRemoved
        r.numWarnings += resolveDependents(&out, aliases, .alias, &rpt)
        r.numWarnings += resolveDependents(&out, shortcuts, .shortcut, &rpt)
        r.touched.removeAll { id in !out.entries.contains { $0.uuid == id } }
        pruneEmptyGroups(&out)
        r.report = rpt
        r.database = out
        r.status = (r.numSkipped + r.numRenamed + r.numPWHErrors + shortcutsRemoved) == 0 ? .success : .okWithErrors
        return r
    }

    /// The report and summary upstream's OnImportText builds around the core's output.
    public static func finishReport(_ r: ImportResult, passwordsOnly: Bool, filePath: String, database: String,
                                    now: Date = Date()) -> (title: String, message: String, report: String) {
        var rpt = ImpExpReport()
        rpt.start("Import Text", database: database, now: now)
        rpt.line("Text file being imported: \(filePath)")
        rpt.line()
        rpt.append(r.report)
        var title: String, msg: String
        if r.status == .failed {
            title = "Import Text failed"; msg = r.error
        } else {
            rpt.line()
            func n(_ k: Int) -> String { k == 1 ? "entry" : "entries" }
            msg = (passwordsOnly ? "Updated" : "Imported") + " \(r.numImported) \(n(r.numImported))"
            rpt.line(msg)
            if r.numSkipped != 0 { let s = "\nSkipped \(r.numSkipped) \(n(r.numSkipped))"; rpt.line(s); msg += s }
            if r.numPWHErrors != 0 { let s = "\nwith Password History errors \(r.numPWHErrors)"; rpt.line(s); msg += s }
            if r.numRenamed != 0 { let s = "\nRenamed \(r.numRenamed) \(n(r.numRenamed))"; rpt.line(s); msg += s }
            if r.numWarnings != 0 || r.numNoPolicy != 0 { msg += "\nwith warnings" }
            title = r.status == .success ? "Completed successfully" : "Completed but ...."
        }
        rpt.end()
        return (title, msg, rpt.text)
    }
}
