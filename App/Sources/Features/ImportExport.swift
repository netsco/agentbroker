import AppKit
import SwiftUI
import UniformTypeIdentifiers
import PasswordSafeCore

/// File › Export To / Import From, and the entry/group export commands
/// (upstream DboxMain::OnExport* / OnImport* in MainFile.cpp). The work is done
/// by PasswordSafeCore's ImportExport; this file runs the dialogs and reports.
@MainActor enum ImportExport {
    // MARK: Entry points

    static func exportText(session: DatabaseSession, window: NSWindow?, only: Set<UUID>?) {
        export(.text, session: session, window: window, only: only)
    }

    static func exportXML(session: DatabaseSession, window: NSWindow?, only: Set<UUID>?) {
        export(.xml, session: session, window: window, only: only)
    }

    static func exportDB(session: DatabaseSession, window: NSWindow?, only: Set<UUID>?) {
        export(.database, session: session, window: window, only: only)
    }

    static func importText(session: DatabaseSession, window: NSWindow?) {
        guard canImport(session, failedTitle: L("Import Text failed")) else { return }
        present(window) { close in
            ImportSettingsView(text: true) { s in
                close()
                guard let s else { return }
                openFile(window, title: L("Choose a Text File to Import"), types: [.plainText, .commaSeparatedText, .data], session: session) { url, data in
                    let r = PlainTextImport.importText(data, into: session.db, separator: s.separator, delimiter: s.delimiter,
                                                       options: options(s))
                    guard apply(r, session: session, action: L("Import Text")) else { return }
                    let f = PlainTextImport.finishReport(r, passwordsOnly: s.passwordsOnly, filePath: url.path, database: dbPath(session))
                    finish(f, key: "importtext", reportTitle: L("Import Text"), failed: r.status == .failed)
                }
            }
        }
    }

    static func importXML(session: DatabaseSession, window: NSWindow?) {
        guard canImport(session, failedTitle: L("Import XML failed")) else { return }
        present(window) { close in
            ImportSettingsView(text: false) { s in
                close()
                guard let s else { return }
                openFile(window, title: L("Choose an XML File to Import"), types: [.xml], session: session) { url, data in
                    let r = XMLImport.importXML(data, into: session.db, options: options(s), fileName: url.lastPathComponent)
                    guard apply(r, session: session, action: L("Import XML")) else { return }
                    let f = XMLImport.finishReport(r, fileName: url.lastPathComponent, filePath: url.path, database: dbPath(session))
                    finish(f, key: "importxml", reportTitle: L("Import XML"), failed: r.status == .failed)
                }
            }
        }
    }

    /// One menu item for both KeePass V1 formats; the file's extension picks CSV or TXT.
    static func importKeePass(session: DatabaseSession, window: NSWindow?) {
        guard !session.isReadOnly, !session.isLocked else { NSSound.beep(); return }
        openFile(window, title: L("Import a KeePass Text File"), types: [.commaSeparatedText, .plainText], session: session) { url, data in
            let csv = url.pathExtension.lowercased() == "csv"
            let r = csv ? KeePassImport.importCSV(data, into: session.db) : KeePassImport.importTXT(data, into: session.db)
            guard apply(r, session: session, action: L("Import KeePass")) else { return }
            let f = KeePassImport.finishReport(r, csv: csv, filePath: url.path, database: dbPath(session))
            finish(f, key: "importkeepass", reportTitle: csv ? L("Import KeePassV1 CSV") : L("Import KeePassV1 TXT"),
                   failed: r.status == .failed)
        }
    }

    // MARK: Import helpers

    private static func dbPath(_ s: DatabaseSession) -> String { s.url?.path ?? "" }

    private static func options(_ s: ImportSettings) -> ImportOptions {
        let hk = AppPrefs.shared.bool("HotKeyEnabled") ? Int32(truncatingIfNeeded: AppPrefs.shared.int("HotKey")) : 0
        return ImportOptions(group: s.group, passwordsOnly: s.passwordsOnly, appHotKey: hk)
    }

    private static func canImport(_ session: DatabaseSession, failedTitle: String) -> Bool {
        guard !session.isReadOnly, !session.isLocked else { NSSound.beep(); return false }
        if DatabaseExport.hasDuplicateEntries(session.db) {
            Alerts.error(failedTitle, info: String(format: L("The database:\n\n%@\n\nhas duplicate entries with the same group/title/user combination. You can fix this by validating the database."), dbPath(session)))
            return false
        }
        return true
    }

    private static func openFile(_ window: NSWindow?, title: String, types: [UTType], session: DatabaseSession,
                                 then: @escaping (URL, Data) -> Void) {
        let p = NSOpenPanel()
        p.title = title; p.message = title
        p.allowedContentTypes = types
        p.allowsMultipleSelection = false
        p.canChooseDirectories = false
        if let u = session.url { p.directoryURL = u.deletingLastPathComponent() }
        let handle: (NSApplication.ModalResponse) -> Void = { r in
            guard r == .OK, let url = p.url else { return }
            guard let data = FileManager.default.contents(atPath: url.path) else {
                Alerts.error(L("File Read Error"), info: String(format: L("%@\n\nCould not open file for reading!"), url.path)); return
            }
            then(url, data)
        }
        if let window { p.beginSheetModal(for: window, completionHandler: handle) } else { handle(p.runModal()) }
    }

    /// Applies a successful import as one undoable action.
    private static func apply(_ r: ImportResult, session: DatabaseSession, action: String) -> Bool {
        guard r.succeeded, r.database != session.db else { return true }
        guard !session.isLocked, !session.isReadOnly else {
            Alerts.error(L("Import failed"), info: L("The database is locked or read-only, so nothing was imported."))
            return false
        }
        let new = r.database
        session.perform(action, touched: r.touched) { $0 = new }
        return true
    }

    private static func finish(_ f: (title: String, message: String, report: String), key: String, reportTitle: String, failed: Bool) {
        ReportMenu.shared.record(key, f.report)
        ReportWindow.show(title: reportTitle, text: f.report)
        if failed { Alerts.error(L(f.title), info: f.message) }
    }

    // MARK: Sheets

    /// Shows a SwiftUI view as a sheet; `make` gets a closure that ends it.
    private static func present<V: View>(_ window: NSWindow?, _ make: (@escaping () -> Void) -> V) {
        let h = HostedSheet()
        var ended = false
        let close: () -> Void = {
            guard !ended, let w = h.window else { return }
            ended = true
            if let parent = w.sheetParent { parent.endSheet(w) } else { w.orderOut(nil) }
        }
        h.setView(make(close))
        guard let sheet = h.window else { return }
        if let window { window.beginSheet(sheet) { _ in _ = h } } else { sheet.center(); sheet.makeKeyAndOrderFront(nil) }
    }

    // MARK: Export

    /// Saved Advanced choices per export, as upstream's m_SaveWZAdvValues (for the session).
    private static var savedAdvanced: [String: AdvancedExportValues] = [:]
    private static var savedAdvancedOn: [String: Bool] = [:]

    private enum Scope { case all, entry, group(String), filtered }
    private static func isAll(_ s: Scope) -> Bool { if case .all = s { true } else { false } }

    private static func export(_ kind: ExportKind, session: DatabaseSession, window: NSWindow?, only: Set<UUID>?) {
        guard !session.isLocked else { NSSound.beep(); return }
        guard let dbURL = session.url else {
            Alerts.info(L("You must save this database before it can be exported.")); return
        }
        let mwc = window?.windowController as? MainWindowController
        let db = session.db
        var entries: [Entry], scope: Scope, filterActive = false
        if let only {
            let sel = db.entries.filter { only.contains($0.uuid) }
            let fromSelection = mwc.map { $0.selectionUUIDSet() == only } ?? true
            if fromSelection, let g = mwc?.selectedGroup { scope = .group(g) }
            else if sel.count == 1 && fromSelection { scope = .entry }
            else { scope = .filtered }
            if case .entry = scope, let e = sel.first { entries = [DatabaseExport.singleEntry(e, in: db)] }
            else { entries = DatabaseExport.treeOrder(sel) }
        } else {
            scope = .all
            let pred = kind == .database ? nil : mwc?.visiblePredicate()
            filterActive = pred != nil
            entries = DatabaseExport.treeOrder(pred.map { p in db.entries.filter(p) } ?? db.entries)
        }
        guard !entries.isEmpty else { Alerts.info(L("No entries satisfied your selection criteria, so none can be exported!")); return }

        let scopeText: String
        switch scope {
        case .all: scopeText = L("ALL of the passwords and data")
        case .entry: scopeText = L("this entry's password and data")
        case .group: scopeText = L("the passwords and data of all entries in this group")
        case .filtered: scopeText = L("the passwords and data of these filtered entries")
        }
        let base = dbURL.deletingPathExtension()
        let defaultURL: URL = switch kind {
        case .text: base.appendingPathExtension("txt")
        case .xml: base.appendingPathExtension("xml")
        case .database: base.deletingLastPathComponent().appendingPathComponent(base.lastPathComponent + ".export")
            .appendingPathExtension(db.format == .v4 && !isAll(scope) ? "psafe4" : "psafe3")
        }
        let advKind: AdvancedExportKind = kind == .xml ? .xml : .text
        let saveKey: String = {
            let k = kind == .xml ? "xml" : "text"
            switch scope { case .all, .filtered: return k; case .entry: return k + ".entry"; case .group: return k + ".group" }
        }()
        let showFilters: Bool = {
            switch scope { case .group, .filtered: return kind == .database && DatabaseExport.hasFilters(db); default: return false }
        }()

        // Export To › V3 from a V4 database is an export to a lower version:
        // upstream's IDS_EXPORTWARNING first (DboxMain::OnExportVx).
        if kind == .database, isAll(scope), db.format == .v4, !FormatExport.confirmLowerVersion() { return }
        present(window) { close in
            AnyView(ExportSheetView(kind: kind, scopeText: scopeText, defaultURL: defaultURL, showFilters: showFilters,
                                    initialAdvanced: savedAdvancedOn[saveKey] ?? false,
                                    verify: { session.verify(passphrase: $0) },
                                    fileExtension: kind == .database && db.format == .v4 && !isAll(scope) ? "psafe4" : "psafe3") { choice in
                close()
                guard let choice else { return }
                if kind == .database {
                    finishDBExport(session: session, db: db, entries: entries, scope: scope, choice: choice)
                    return
                }
                savedAdvancedOn[saveKey] = choice.advanced
                let run: (AdvancedExportValues?) -> Void = { adv in
                    finishExport(kind, session: session, db: db, entries: entries, scope: scope, choice: choice, advanced: adv,
                                 filterActive: filterActive)
                }
                guard choice.advanced else { run(nil); return }
                let showSubset: Bool = { if case .all = scope { return true }; return false }()
                let title: String = switch (kind, scope) {
                case (.xml, .entry): L("Advanced XML 'Single Entry' Export Options")
                case (.xml, .group): L("Advanced XML Group Export Options")
                case (.xml, _): L("Advanced XML Export Options")
                case (_, .entry): L("Advanced Text 'Single Entry' Export Options")
                case (_, .group): L("Advanced XML Group Export Options")
                default: L("Advanced Text Export Options")
                }
                present(window) { close2 in
                    AnyView(AdvancedExportView(title: title, kind: advKind, showSubset: showSubset,
                                               values: savedAdvanced[saveKey] ?? AdvancedFieldCatalog.defaults(advKind),
                                               validate: { v in
                        if v.fields.isEmpty { return L("No fields selected for export!") }
                        if v.subsetOn && v.subset != nil, !entries.contains(where: { v.subset!.matches($0) }) {
                            return L("No entries satisfied your selection criteria, so none can be exported!")
                        }
                        return nil
                    }) { v in
                        close2()
                        guard let v else { return }
                        savedAdvanced[saveKey] = v
                        run(v)
                    })
                }
            })
        }
    }

    private static func finishExport(_ kind: ExportKind, session: DatabaseSession, db: PasswordDatabase, entries: [Entry], scope: Scope,
                                     choice: ExportChoice, advanced: AdvancedExportValues?, filterActive: Bool) {
        let fields = advanced?.fields ?? .all
        let subset = advanced?.subset
        let action = kind == .xml ? "Export XML" : "Export Text"
        var rpt = ImpExpReport()
        rpt.start(action, database: dbPath(session))
        rpt.line(String(format: L("%@ file being exported: %@"), kind == .xml ? "XML" : L("Text"), choice.url.path))
        rpt.line()
        reportAdvancedOptions(&rpt, action: action, advanced: advanced, kind: kind == .xml ? .xml : .text)
        let r: ExportResult
        switch kind {
        case .xml:
            var group = ""
            if case .group(let g) = scope, !g.isEmpty { group = g + "." }
            r = XMLExport.export(entries, db: db, wholeDatabase: { if case .all = scope { return !filterActive }; return false }(),
                                 databasePath: dbPath(session), fields: fields, subset: subset, delimiter: choice.delimiter,
                                 exportGroup: group, filterActive: filterActive)
        default:
            r = PlainTextExport.export(entries, db: db, fields: fields, subset: subset, delimiter: choice.delimiter)
        }
        rpt.append(r.report)
        var failed = false
        if r.numExported == 0 {
            rpt.line(L("No entries satisfied your selection criteria, so none can be exported!")); failed = true
        } else {
            do { try SecureFile.write(r.data, to: choice.url) }
            catch {
                failed = true
                rpt.line(error.localizedDescription)
                Alerts.error(L("Export failed"), info: error.localizedDescription)
            }
        }
        rpt.line()
        rpt.line(String(format: L("%d entries exported"), failed ? 0 : r.numExported))
        rpt.end()
        ReportMenu.shared.record(kind == .xml ? "exportxml" : "exporttext", rpt.text)
        ReportWindow.show(title: L(action), text: rpt.text)
    }

    /// DboxMain::ReportAdvancedOptions.
    private static func reportAdvancedOptions(_ rpt: inout ImpExpReport, action: String, advanced: AdvancedExportValues?,
                                              kind: AdvancedExportKind) {
        guard let advanced else {
            rpt.line("\t" + L("The following restrictions were selected:") + "\n\t\t " + L("None")); rpt.line(); return
        }
        var sub = L("None")
        if let s = advanced.subset {
            let obj = AdvancedFieldCatalog.subsetObjects.first { $0.0 == s.field }.map { L($0.1) } ?? ""
            sub = String(format: L("subset: '%@' field '%@' '%@' %@"), obj, L(s.rule.englishName), s.text,
                         s.caseSensitive ? L("(case sensitive)") : L("(case insensitive)"))
        }
        rpt.line("\t" + L("The following restrictions were selected:") + "\n\t\t " + sub)
        rpt.line()
        rpt.line("\t" + String(format: L("%@ was restricted to the following fields:"), L(action)))
        let names = AdvancedFieldCatalog.fields(kind).filter { advanced.selected.contains($0.id) }.map(\.name)
        var line = "\t"
        for (i, n) in names.enumerated() {
            line += "\t" + n
            if (i + 1) % 5 == 0 { rpt.line(line); line = "\t" }
        }
        if line != "\t" { rpt.line(line) }
        rpt.line()
    }

    // MARK: Export to a database

    /// Export Entry/Group/Filtered entries To › DB (DboxMain::DoExportDB).
    private static func finishDBExport(session: DatabaseSession, db: PasswordDatabase, entries: [Entry], scope: Scope, choice: ExportChoice) {
        guard let doc = session.document else { return }
        var prefix: String? = nil
        if case .group(let g) = scope { prefix = g + "." }
        if case .filtered = scope { prefix = "" }
        let src = session.url?.lastPathComponent ?? ""
        // A V4 database's attachments are separate records; for the subset they
        // travel in the entries (as V3 stores them) and become records again.
        let v4 = db.format == .v4
        var r = DatabaseExport.subset(of: v4 ? db.converted(to: .v3) : db, entries: v4 ? entries.map(db.withEmbeddedAttachment) : entries,
                                      sourceFileName: src, emptyGroupPrefix: prefix, includeFilters: choice.includeFilters)
        if v4 { r.database = r.database.converted(to: .v4) }
        if case .all = scope {
            // Export To › V3: the whole database, under the new master password
            // (upstream's whole-database export keeps the current one), as V3.
            r = DatabaseExport.Result(database: db.converted(to: .v3), addedBases: [], exported: entries)
        }
        var rpt = ImpExpReport()
        rpt.start("Export DB", database: dbPath(session))
        rpt.line(String(format: L("%@ file being exported: %@"), L("DB"), choice.url.path))
        rpt.line()
        if choice.includeFilters {
            rpt.line(L("Database filters have been exported to the new database.")); rpt.line()
        }
        var failed = false
        do {
            if choice.url.standardizedFileURL == session.url?.standardizedFileURL { throw PWSError.io(L("Choose a different file from the open database.")) }
            try doc.writeCopy(r.database, to: choice.url, passphrase: choice.newPassphrase)
        } catch {
            failed = true
            rpt.line(error.localizedDescription)
            Alerts.error(L("Export failed"), info: error.localizedDescription)
        }
        for e in r.exported { rpt.line("«\(e.group)» «\(e.title)» «\(e.username)»") }
        if !r.addedBases.isEmpty {
            rpt.line()
            rpt.line(L("The following base entries have been exported because one or more of their dependents have been included."))
            for b in r.addedBases { rpt.line("«\(b.group)» «\(b.title)» «\(b.username)»") }
        }
        rpt.line()
        rpt.line(String(format: L("%d entries exported"), failed ? 0 : r.exported.count))
        rpt.end()
        ReportMenu.shared.record("exportdb", rpt.text)
        ReportWindow.show(title: L("Export DB"), text: rpt.text)
    }
}

/// Exported files are created 0600 from the start, written to a temp file and renamed into
/// place (atomic), and never over an open database or any Password Safe database file.
enum SecureFile {
    static func write(_ data: Data, to url: URL) throws {
        let target = url.resolvingSymlinksInPath().standardizedFileURL
        let openDBs = AppController.shared.windows.compactMap { $0.session.url?.resolvingSymlinksInPath().standardizedFileURL.path }
        if openDBs.contains(target.path) {
            throw PWSError.io(L("You can't export over a database that is open. Choose a different file name."))
        }
        // V4 detection needs the whole file (key blocks); databases are small.
        if let existing = try? Data(contentsOf: target), DatabaseCodec.detect(existing) != nil {
            throw PWSError.io(L("That file is a Password Safe database; exporting would overwrite it. Choose a different file name."))
        }
        let dir = target.deletingLastPathComponent()
        let tmp = dir.appendingPathComponent(".\(target.lastPathComponent).\(UUID().uuidString.prefix(8)).tmp")
        let fd = Darwin.open(tmp.path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { throw PWSError.io(String(format: L("Couldn't create %@: %@"), target.lastPathComponent, String(cString: strerror(errno)))) }
        var ok = false
        defer { Darwin.close(fd); if !ok { unlink(tmp.path) } }
        guard fchmod(fd, 0o600) == 0 else { throw PWSError.io(String(cString: strerror(errno))) }
        try data.withUnsafeBytes { buf in
            var off = 0
            while off < buf.count {
                let n = Darwin.write(fd, buf.baseAddress! + off, buf.count - off)
                if n < 0 { if errno == EINTR { continue }; throw PWSError.io(String(cString: strerror(errno))) }
                off += n
            }
        }
        guard fsync(fd) == 0 else { throw PWSError.io(String(cString: strerror(errno))) }
        guard rename(tmp.path, target.path) == 0 else { throw PWSError.io(String(cString: strerror(errno))) }
        ok = true
    }
}
