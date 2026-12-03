import AppKit
import SwiftUI
import AgentBrokerCore

/// Manage › Restore from Backup (Windows RestoreSafe), listing both backup
/// layers: intermediate backups (.ibak, Options › Backups) and the always-on
/// safety archive. Restoring asks for the backup's master password, checks it
/// by decrypting, then `DatabaseDocument.restore` replaces the database (after
/// backing up the current file) and the session is reloaded from disk.
@MainActor
enum BackupsPanel {
    static func present(on w: NSWindow, owner: MainWindowController) {
        let session = owner.session
        guard !session.isLocked, !session.isReadOnly, let doc = session.document else { NSSound.beep(); return }
        // Upstream SaveIfChanged: Save / Don't Save / Cancel.
        guard owner.confirmClose() else { return }
        let safety = Set(doc.safetyBackups().map(\.url))
        let manual = ManualBackups.list(for: doc.url)
        let manualURLs = Set(manual.map(\.url))
        let items = (doc.backups() + doc.safetyBackups() + manual)
            .sorted { ($0.date, $0.url.lastPathComponent) > ($1.date, $1.url.lastPathComponent) }
            .map { BackupRow(info: $0, isSafety: safety.contains($0.url), isManual: manualURLs.contains($0.url)) }
        let host = HostedSheet()
        let view = BackupListView(title: L("Restore from Backup"),
                                  message: String(format: L("Choose a backup of %@ to restore. The current database is backed up first."), doc.url.lastPathComponent),
                                  items: items, actionTitle: L("Restore…")) { choice in
            w.endSheet(host.window!)
            guard let choice else { return }
            let pick: URL?
            switch choice {
            case .backup(let u): pick = u
            case .other: pick = chooseFile(directory: doc.url.deletingLastPathComponent())
            }
            if let u = pick { askPasswordAndRestore(u, owner: owner) }
        }
        host.setView(view)
        w.beginSheet(host.window!)
    }

    private static func askPasswordAndRestore(_ backup: URL, owner: MainWindowController) {
        guard let w = owner.window else { return }
        MasterPasswordPanel.present(on: w, mode: .confirm(title: String(format: L("Master password for %@"), backup.lastPathComponent))) { r in
            guard case .ok(let pass, _) = r else { return }
            do {
                // Verify by decrypting before touching the database.
                _ = try PasswordDatabase.read(try Data(contentsOf: backup), passphrase: pass)
            } catch PWSError.wrongPassphrase {
                Alerts.error(L("Incorrect master password."))
                askPasswordAndRestore(backup, owner: owner)
                return
            } catch {
                Alerts.error(L("Couldn't read the backup"), info: error.localizedDescription)
                return
            }
            restore(backup, passphrase: pass, owner: owner)
        }
    }

    private static func restore(_ backup: URL, passphrase: String, owner: MainWindowController) {
        let session = owner.session
        // It may have locked while a dialog was up (the lock is released then).
        guard !session.isLocked, !session.isReadOnly else { NSSound.beep(); return }
        guard let doc = session.document else { return }
        do {
            _ = try doc.restore(backup, passphrase: passphrase)
            try session.replaceAfterRestore(passphrase: passphrase)
            owner.expandInitially()
            StatusItemController.shared.update()
            Alerts.info(L("The backup has been restored."), info: L("The previous version of the database was backed up first."))
        } catch {
            Alerts.error(L("Restore failed"), info: error.localizedDescription)
        }
    }

    private static func chooseFile(directory: URL?) -> URL? {
        let p = NSOpenPanel()
        p.allowsMultipleSelection = false
        p.canChooseDirectories = false
        p.message = L("Please Choose a Backup to Restore:")
        if let directory { p.directoryURL = directory }
        return p.runModal() == .OK ? p.url : nil
    }

    // MARK: Standalone (a database failed its integrity check at open)

    /// Lists `url`'s backups and lets the user open one instead: the backup is
    /// copied beside the original under a new name, which is then opened. The
    /// damaged file is left untouched.
    static func presentStandalone(for url: URL) {
        let policy = AppPrefs.shared.backupPolicy
        let safetyDir = DatabaseDocument.safetyFolder(for: url, archive: policy.safetyArchive)?.standardizedFileURL.path
        let items = DatabaseDocument.allBackups(for: url, policy: policy).map {
            BackupRow(info: $0, isSafety: $0.url.deletingLastPathComponent().standardizedFileURL.path == safetyDir)
        }
        let host = HostedSheet()
        var result: BackupListView.Choice?
        let view = BackupListView(title: L("Open a Backup"),
                                  message: String(format: L("%@ couldn't be opened. Choose a backup to open instead. It is copied next to the original, which is left as it is."), url.lastPathComponent),
                                  items: items, actionTitle: L("Open Backup")) { c in result = c; NSApp.stopModal() }
        host.setView(view)
        host.window!.title = "AgentBroker"
        host.window!.center()
        NSApp.activate(ignoringOtherApps: true)
        NSApp.runModal(for: host.window!)
        host.window!.orderOut(nil)
        guard let result else { if AppController.shared.windows.isEmpty { StartPanel.show() }; return }
        let source: URL?
        switch result {
        case .backup(let u): source = u
        case .other: source = chooseFile(directory: url.deletingLastPathComponent())
        }
        guard let source else { if AppController.shared.windows.isEmpty { StartPanel.show() }; return }
        let stem = url.deletingPathExtension().lastPathComponent
        var dest = url.deletingLastPathComponent()
            .appendingPathComponent("\(stem) (restored \(DatabaseDocument.timestampString()))")
            .appendingPathExtension(url.pathExtension.isEmpty ? "psafe3" : url.pathExtension)
        var n = 2
        while FileManager.default.fileExists(atPath: dest.path) {
            dest = dest.deletingLastPathComponent().appendingPathComponent("\(stem) (restored \(DatabaseDocument.timestampString()) \(n))")
                .appendingPathExtension(dest.pathExtension)
            n += 1
        }
        do {
            try DatabaseDocument.copyDurably(from: source, to: dest)
        } catch {
            Alerts.error(L("Couldn't copy the backup"), info: error.localizedDescription)
            return
        }
        AppController.shared.open(url: dest)
    }
}

extension DatabaseSession {
    /// Reloads the database from disk after `DatabaseDocument.restore`, using
    /// only public session API: re-opening read-only releases our lock, then
    /// re-opening read/write takes it again (a read/write → read/write reopen
    /// would find our own lock and fail). Clears undo and the dirty state.
    func replaceAfterRestore(passphrase: String) throws {
        try reopen(readOnly: true, passphrase: passphrase)
        try reopen(readOnly: false, passphrase: passphrase)
    }
}

struct BackupRow: Identifiable, Hashable {
    let info: BackupInfo
    let isSafety: Bool
    var isManual = false
    var id: URL { info.url }
    var name: String { info.url.lastPathComponent }
    var kind: String { isManual ? L("Manual backup") : (isSafety ? L("Safety archive") : L("Intermediate backup")) }
    var date: String { DateFormatter.localizedString(from: info.date, dateStyle: .medium, timeStyle: .medium) }
    var size: String { ByteCountFormatter.string(fromByteCount: Int64(info.size), countStyle: .file) }
}

struct BackupListView: View {
    enum Choice { case backup(URL), other }
    let title: String
    let message: String
    let items: [BackupRow]
    let actionTitle: String
    let done: (Choice?) -> Void
    @State private var selection: URL?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(title).font(.headline)
            Text(message).font(.callout).fixedSize(horizontal: false, vertical: true)
            Table(items, selection: $selection) {
                TableColumn(L("Date")) { r in Text(r.date).help(r.name) }.width(min: 150, ideal: 170)
                TableColumn(L("Size")) { r in Text(r.size).monospacedDigit() }.width(70)
                TableColumn(L("Type")) { r in Text(r.kind) }.width(min: 110, ideal: 130)
                TableColumn(L("Name")) { r in Text(r.name).lineLimit(1).truncationMode(.middle) }
            }
            .contextMenu(forSelectionType: URL.self) { urls in
                Button(L("Show in Finder")) { NSWorkspace.shared.activateFileViewerSelecting(Array(urls)) }
            } primaryAction: { urls in
                if let u = urls.first { done(.backup(u)) }
            }
            .frame(height: 240)
            .overlay {
                if items.isEmpty { Text(L("No backups found.")).foregroundStyle(.secondary) }
            }
            HStack {
                Button(L("Choose another file…")) { done(.other) }
                Button(L("Show in Finder")) { if let u = selection { NSWorkspace.shared.activateFileViewerSelecting([u]) } }
                    .disabled(selection == nil)
                Spacer()
                Button(L("Cancel")) { done(nil) }.keyboardShortcut(.cancelAction)
                Button(actionTitle) { if let u = selection { done(.backup(u)) } }
                    .keyboardShortcut(.defaultAction).disabled(selection == nil)
            }
        }
        .padding(20)
        .frame(width: 640)
        .onAppear { selection = items.first?.id }
    }
}


/// Backups made with Manage › Make Backup (saved anywhere the user chose), remembered per database.
@MainActor
enum ManualBackups {
    private static func key(_ db: URL) -> String { "ManualBackups." + db.standardizedFileURL.path }

    static func add(_ backup: URL, for db: URL) {
        var paths = UserDefaults.standard.stringArray(forKey: key(db)) ?? []
        paths.removeAll { $0 == backup.path }
        paths.insert(backup.path, at: 0)
        UserDefaults.standard.set(Array(paths.prefix(50)), forKey: key(db))
    }

    /// Existing ones only; vanished files are dropped from the list.
    static func list(for db: URL) -> [BackupInfo] {
        let paths = UserDefaults.standard.stringArray(forKey: key(db)) ?? []
        let infos = paths.compactMap { BackupInfo.of(URL(fileURLWithPath: $0)) }
        if infos.count != paths.count { UserDefaults.standard.set(infos.map(\.url.path), forKey: key(db)) }
        return infos
    }
}
