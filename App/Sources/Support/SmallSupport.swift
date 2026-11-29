import AppKit
import SwiftUI
import PasswordSafeCore

extension AppDelegate {
    // Toolbar items with a nil target reach the app delegate through the responder chain.
    @objc func newDocument(_ s: Any?) { AppController.shared.newDocument(s) }
    @objc func openDocument(_ s: Any?) { AppController.shared.openDocument(s) }
    @objc func generatePassword(_ s: Any?) { AppController.shared.generatePassword(s) }
    @objc func showOptionsNoDB(_ s: Any?) { AppController.shared.showOptionsNoDB(s) }
    @objc func showHelp(_ s: Any?) { AppController.shared.showHelp(s) }
}

extension MainWindowController {
    /// ⌘C in the entry list copies the password, like Ctrl+C on Windows.
    @objc func copy(_ sender: Any?) { copyPassword(sender) }
    @objc func delete(_ sender: Any?) { deleteSelection(sender) }
}

enum URLSupport {
    /// Windows: a "[alt]" prefix forces the alternate browser.
    static func stripAlt(_ u: String) -> String {
        u.lowercased().hasPrefix("[alt]") ? String(u.dropFirst(5)).trimmingCharacters(in: .whitespaces) : u
    }

    @MainActor static func open(_ raw: String, alternate: Bool) {
        let useAlt = alternate || raw.lowercased().hasPrefix("[alt]")
        var s = stripAlt(raw).trimmingCharacters(in: .whitespacesAndNewlines)
        if !s.contains("://") && !s.hasPrefix("mailto:") { s = "https://" + s }
        guard let url = URL(string: s) ?? URL(string: s.addingPercentEncoding(withAllowedCharacters: .urlFragmentAllowed) ?? "") else { NSSound.beep(); return }
        let alt = AppPrefs.shared.string("AltBrowser")
        if useAlt, !alt.isEmpty {
            let appURL = URL(fileURLWithPath: alt)
            let cfg = NSWorkspace.OpenConfiguration()
            let params = AppPrefs.shared.string("AltBrowserCmdLineParms")
            if !params.isEmpty { cfg.arguments = params.split(separator: " ").map(String.init) }
            NSWorkspace.shared.open([url], withApplicationAt: appURL, configuration: cfg)
        } else {
            NSWorkspace.shared.open(url)
        }
    }
}

enum TOTPSupport {
    /// Aliases without their own key, and shortcuts, use the base entry's TOTP (upstream UseBaseTotp).
    static func parameters(for e: Entry, in db: PasswordDatabase) -> TOTPParameters? {
        switch e.kind {
        case .shortcut: return db.base(of: e)?.totp
        case .alias: return e.totp ?? db.base(of: e)?.totp
        case .normal: return e.totp
        }
    }
}

extension DatabaseDocument {
    static func timestampString(_ d: Date = Date()) -> String {
        let f = DateFormatter(); f.locale = Locale(identifier: "en_US_POSIX"); f.dateFormat = "yyyyMMdd_HHmmss"; return f.string(from: d)
    }

    /// Copy with fsync, via a temp file and rename (Manage › Make Backup).
    static func copyDurably(from src: URL, to dest: URL) throws {
        try checkExportDestination(dest, allowOverwritingClosedDatabase: true)
        let data = try Data(contentsOf: src)
        let tmp = dest.deletingLastPathComponent().appendingPathComponent(".\(dest.lastPathComponent).tmp")
        try? FileManager.default.removeItem(at: tmp)
        try data.write(to: tmp, options: .atomic)
        let fd = Darwin.open(tmp.path, O_RDONLY); if fd >= 0 { _ = fcntl(fd, F_FULLFSYNC); Darwin.close(fd) }
        if FileManager.default.fileExists(atPath: dest.path) { try FileManager.default.removeItem(at: dest) }
        try FileManager.default.moveItem(at: tmp, to: dest)
    }
}

/// Windows "View Report" window: text with Save and Copy.
@MainActor
enum ReportWindow {
    private static var open: [NSWindowController] = []
    static func closeAll() { for wc in open { wc.window?.contentViewController = nil; wc.close() }; open.removeAll() }
    static func show(title: String, text: String) {
        let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 600, height: 440), styleMask: [.titled, .closable, .resizable, .miniaturizable], backing: .buffered, defer: false)
        w.title = String(format: L("%@ Report"), title)
        w.isReleasedWhenClosed = false
        w.sharingType = LaunchOptions.allowScreenCapture ? .readOnly : .none   // reports can include entry details
        w.contentViewController = NSHostingController(rootView: ReportView(text: text, title: title))
        let wc = NSWindowController(window: w)
        open.append(wc)
        w.center(); wc.showWindow(nil)
    }
}

struct ReportView: View {
    let text: String
    let title: String
    var body: some View {
        VStack(spacing: 0) {
            ScrollView([.vertical, .horizontal]) {
                Text(text).font(.body.monospaced()).textSelection(.enabled).fixedSize().frame(maxWidth: .infinity, alignment: .leading).padding()
            }
            Divider()
            HStack {
                Spacer()
                Button(L("Copy to Clipboard")) { NSPasteboard.general.clearContents(); NSPasteboard.general.setString(text, forType: .string) }
                Button(L("Save to Disk…")) {
                    let p = NSSavePanel(); p.nameFieldStringValue = "\(title) Report.txt"
                    if p.runModal() == .OK, let u = p.url {
                        do { try SecureFile.write(Data(text.utf8), to: u) }
                        catch { Alerts.error(L("Save failed"), info: error.localizedDescription) }
                    }
                }
            }.padding(10)
        }.frame(minWidth: 420, minHeight: 300)
    }
}

/// View › Reports: shows the last report of each kind (kept for the session).
@MainActor
final class ReportMenu: NSObject {
    static let shared = ReportMenu()
    var reports: [String: String] = [:]
    func record(_ kind: String, _ text: String) { reports[kind] = text }
    /// Called on lock: drop cached report text and close report windows.
    func clearAll() { reports = [:]; ReportWindow.closeAll() }
    @objc func showReport(_ sender: NSMenuItem) {
        guard let k = sender.representedObject as? String else { return }
        if let t = reports[k] { ReportWindow.show(title: sender.title, text: t) }
        else { Alerts.info(String(format: L("There is no %@ report yet."), sender.title)) }
    }
}

/// Expiring passwords dialog on open (Windows IDD_DISPLAY_EXPIRED_ENTRIES).
@MainActor
enum ExpiryWarning {
    static func checkOnOpen(session: DatabaseSession) {
        guard AppPrefs.shared.bool("PreExpiryWarn") else { return }
        let days = AppPrefs.shared.int("PreExpiryWarnDays")
        let limit = Date().addingTimeInterval(TimeInterval(days) * 86_400)
        let list = session.db.entries.filter { e in e.expires.map { $0 <= limit } ?? false }.sorted { ($0.expires ?? .distantPast) < ($1.expires ?? .distantPast) }
        guard !list.isEmpty else { return }
        let text = list.map { "\(Fmt.date($0.expires))   \($0.group.isEmpty ? "" : $0.group + " » ")\($0.title) [\($0.username)]" }.joined(separator: "\n")
        ReportWindow.show(title: L("Expiring Passwords"), text: text)
    }
}

@MainActor
enum HelpSupport {
    static func open() {
        // Upstream HTML help, bundled if present; otherwise the online manual.
        let lang = Bundle.main.preferredLocalizations.first ?? "en"
        if let u = Bundle.main.url(forResource: "index", withExtension: "html", subdirectory: "help/\(lang)")
            ?? Bundle.main.url(forResource: "index", withExtension: "html", subdirectory: "help") { NSWorkspace.shared.open(u) }
        else { NSWorkspace.shared.open(URL(string: "https://pwsafe.org/help/")!) }
    }
}

@MainActor
enum AboutPanel {
    static func show() {
        NSApp.orderFrontStandardAboutPanel(options: [
            .credits: NSAttributedString(string: L("A native macOS version of Password Safe, compatible with Password Safe V3 databases.\nBased on Password Safe by Rony Shapiro and contributors (pwsafe.org), licensed under the Artistic License 2.0.")),
        ])
    }
}

/// Shown when no database is open.
@MainActor
enum StartPanel {
    private static var wc: NSWindowController?
    static func show() {
        if wc == nil {
            let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 420, height: 300), styleMask: [.titled, .closable], backing: .buffered, defer: false)
            w.title = "Password Safe"; w.isReleasedWhenClosed = false
            w.contentViewController = NSHostingController(rootView: StartView())
            wc = NSWindowController(window: w)
            w.center()
        }
        wc?.showWindow(nil)
    }
    static func close() { wc?.close() }
}

struct StartView: View {
    var body: some View {
        VStack(spacing: 16) {
            Image(systemName: "lock.shield.fill").font(.system(size: 56)).foregroundStyle(.tint)
            Text("Password Safe").font(.title)
            HStack(spacing: 12) {
                Button(L("Open…")) { AppController.shared.openDocument(nil) }.keyboardShortcut("o")
                Button(L("New…")) { AppController.shared.newDocument(nil) }.keyboardShortcut("n")
            }.controlSize(.large)
            let recent = Array(RecentDatabases.shared.urls.prefix(6))
            if !recent.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text(L("Recent")).font(.caption).foregroundStyle(.secondary)
                    ForEach(recent, id: \.self) { u in
                        Button(u.lastPathComponent) { AppController.shared.open(url: u) }.buttonStyle(.link).help(u.path)
                    }
                }
            }
        }.padding(30).frame(minWidth: 420, minHeight: 300)
    }
}
