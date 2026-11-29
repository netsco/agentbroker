import AppKit
import SwiftUI
import PasswordSafeCore

/// File › Export To › Password Safe V4 (experimental) / V1.x / V2
/// (upstream DboxMain::OnExportVx). As the V3 export sheet: the current
/// master password, the export file and a new master password; upstream's
/// version warning first when the format is older than the database's; a
/// report at the end.
extension MainWindowController {
    @objc func exportV4(_ sender: Any?) { FormatExport.export(.v4, session: session, window: window) }
    @objc func exportV1(_ sender: Any?) { FormatExport.export(.v1, session: session, window: window) }
    @objc func exportV2(_ sender: Any?) { FormatExport.export(.v2, session: session, window: window) }
}

@MainActor enum FormatExport {
    enum Target {
        case v1, v2, v4
        var name: String { switch self { case .v1: "V1.x"; case .v2: "V2"; case .v4: "V4" } }
        /// Upstream's suffixes: "dat" for V1/V2, "psafe4" for V4.
        var fileExtension: String { self == .v4 ? "psafe4" : "dat" }
    }

    /// IDS_VERSIONWARNING / IDS_EXPORTWARNING, with Continue and Cancel.
    static func confirmLowerVersion() -> Bool {
        let a = NSAlert()
        a.alertStyle = .warning
        a.messageText = L("File version warning")
        a.informativeText = L("The selected output format does not support all features of the current database. If these features are used, information may be lost. Continue?")
        a.addButton(withTitle: L("Continue"))
        a.addButton(withTitle: L("Cancel"))
        return a.runModal() == .alertFirstButtonReturn
    }

    static func export(_ target: Target, session: DatabaseSession, window: NSWindow?) {
        guard !session.isLocked else { NSSound.beep(); return }
        guard let dbURL = session.url, session.document != nil else {
            Alerts.info(L("You must save this database before it can be exported.")); return
        }
        // Only an export to an older format needs the warning (V1/V2 always are).
        if target != .v4, !confirmLowerVersion() { return }
        let db = session.db
        let defaultURL = dbURL.deletingPathExtension().appendingPathExtension(target.fileExtension)
        let title: String = switch target {
        case .v4: L("Password Safe V4 (experimental)")
        case .v1: L("V1.x")
        case .v2: L("V2")
        }
        let h = HostedSheet()
        var ended = false
        let close: () -> Void = {
            guard !ended, let w = h.window else { return }
            ended = true
            if let parent = w.sheetParent { parent.endSheet(w) } else { w.orderOut(nil) }
        }
        h.setView(ExportSheetView(kind: .database, scopeText: L("ALL of the passwords and data"), defaultURL: defaultURL,
                                  showFilters: false, initialAdvanced: false, verify: { session.verify(passphrase: $0) },
                                  fileExtension: target.fileExtension, customTitle: L("Export To") + " " + title) { choice in
            close()
            guard let choice else { return }
            finish(target, session: session, db: db, choice: choice)
        })
        guard let sheet = h.window else { return }
        if let window { window.beginSheet(sheet) { _ in _ = h } } else { sheet.center(); sheet.makeKeyAndOrderFront(nil) }
    }

    private static func finish(_ target: Target, session: DatabaseSession, db: PasswordDatabase, choice: ExportChoice) {
        guard let doc = session.document else { return }
        var rpt = ImpExpReport()
        rpt.start("Export DB", database: session.url?.path ?? "")
        rpt.line(String(format: L("%@ file being exported: %@"), "Password Safe " + target.name, choice.url.path))
        rpt.line()
        var failed = false
        var exported: [Entry] = []
        do {
            if choice.url.standardizedFileURL == session.url?.standardizedFileURL {
                throw PWSError.io(L("Choose a different file from the open database."))
            }
            switch target {
            case .v4:
                // Through the same encrypt, decrypt-and-compare and durable write as a save.
                try doc.writeCopy(db.converted(to: .v4), to: choice.url, passphrase: choice.newPassphrase)
                exported = db.entries
            case .v1, .v2:
                let version: PWSV1V2.Version = target == .v1 ? .v1 : .v2
                exported = PWSV1V2.exportedEntries(db)
                let data = PWSV1V2.write(db, version: version, passphrase: choice.newPassphrase)
                // Read it back before it's written out.
                let back = try PWSV1V2.read(data, passphrase: choice.newPassphrase)
                guard back.version == version, back.records.count == exported.count,
                      zip(back.records, exported).allSatisfy({ $0.password == $1.password }) else {
                    throw PWSError.verificationFailed(L("the file didn't read back as written"))
                }
                try AttachmentSupport.write(data, to: choice.url)
            }
        } catch {
            failed = true
            rpt.line(error.localizedDescription)
            Alerts.error(L("Export failed"), info: error.localizedDescription)
        }
        for e in exported { rpt.line("«\(e.group)» «\(e.title)» «\(e.username)»") }
        if target != .v4 {
            let shortcuts = db.entries.filter { if case .shortcut = $0.kind { true } else { false } }
            let aliases = db.entries.filter { if case .alias = $0.kind { true } else { false } }
            if !aliases.isEmpty || !shortcuts.isEmpty { rpt.line() }
            if !aliases.isEmpty { rpt.line(L("Aliases were exported as normal entries with their base entry's password.")) }
            if !shortcuts.isEmpty { rpt.line(L("Shortcuts were not exported: this format doesn't support them.")) }
        }
        rpt.line()
        rpt.line(String(format: L("%d entries exported"), failed ? 0 : exported.count))
        rpt.end()
        ReportMenu.shared.record("exportdb", rpt.text)
        ReportWindow.show(title: L("Export DB"), text: rpt.text)
    }
}
