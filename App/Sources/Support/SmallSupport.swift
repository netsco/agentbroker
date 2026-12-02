import AppKit
import SwiftUI
import AgentBrokerCore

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
            .credits: NSAttributedString(string: L("A password manager for people and AI agents, compatible with Password Safe V3 databases.\nBased on Password Safe by Rony Shapiro and contributors (pwsafe.org), licensed under the Artistic License 2.0.")),
        ])
    }
}

/// Shown when no database is open: a welcome window in the style of Xcode's.
@MainActor
enum StartPanel {
    private static var wc: NSWindowController?
    static func show() {
        if wc == nil {
            let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 700, height: 420),
                             styleMask: [.titled, .closable, .fullSizeContentView], backing: .buffered, defer: false)
            w.title = "AgentBroker"; w.titleVisibility = .hidden; w.titlebarAppearsTransparent = true
            w.isMovableByWindowBackground = true; w.isReleasedWhenClosed = false
            w.standardWindowButton(.miniaturizeButton)?.isHidden = true
            w.standardWindowButton(.zoomButton)?.isHidden = true
            w.contentViewController = NSHostingController(rootView: StartView())
            w.setContentSize(NSSize(width: 700, height: 420))
            wc = NSWindowController(window: w)
            w.center()
        }
        wc?.showWindow(nil)
    }
    static func close() { wc?.close() }
}

struct StartView: View {
    @State private var recent: [URL] = RecentDatabases.shared.urls
    @State private var selection: URL?

    var body: some View {
        HStack(spacing: 0) {
            welcome.frame(width: 400)
            Divider().ignoresSafeArea()
            recentList.frame(maxWidth: .infinity)
        }
        .frame(width: 700, height: 420)
        .ignoresSafeArea()
        .onReceive(NotificationCenter.default.publisher(for: .recentChanged)) { _ in recent = RecentDatabases.shared.urls }
    }

    private var version: String {
        let v = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
        return String(format: L("Version %@"), v)
    }

    private var welcome: some View {
        VStack(spacing: 0) {
            Spacer(minLength: 36)
            Image(nsImage: AppIconImage.current).resizable().frame(width: 128, height: 128)
            Text("AgentBroker").font(.system(size: 30, weight: .semibold)).padding(.top, 6)
            Text(version).font(.callout).foregroundStyle(.secondary).padding(.top, 2)
            Spacer(minLength: 24)
            VStack(spacing: 6) {
                StartAction(symbol: "folder", title: L("Open Database…"), subtitle: L("Open an existing Password Safe database"), shortcut: "o") {
                    DispatchQueue.main.async { AppController.shared.openDocument(nil) }
                }
                StartAction(symbol: "plus.square", title: L("Create New Database…"), subtitle: L("Start a new, empty password database"), shortcut: "n") {
                    DispatchQueue.main.async { AppController.shared.newDocument(nil) }
                }
            }
            .padding(.horizontal, 44)
            Spacer(minLength: 36)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(.background)
    }

    private var recentList: some View {
        Group {
            if recent.isEmpty {
                VStack(spacing: 8) {
                    Image(systemName: "clock").font(.system(size: 28)).foregroundStyle(.tertiary)
                    Text(L("No Recent Databases")).font(.headline).foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                List(recent, id: \.self, selection: $selection) { u in
                    RecentRow(url: u)
                        .contextMenu {
                            Button(L("Open")) { AppController.shared.open(url: u) }
                            Button(L("Show in Finder")) { NSWorkspace.shared.activateFileViewerSelecting([u]) }
                        }
                }
                .listStyle(.sidebar)
                .scrollContentBackground(.hidden)
                .contextMenu(forSelectionType: URL.self) { _ in } primaryAction: { urls in
                    if let u = urls.first { AppController.shared.open(url: u) }
                }
                .onKeyPress(.return) {
                    if let u = selection { AppController.shared.open(url: u); return .handled }
                    return .ignored
                }
                .padding(.top, 28)
            }
        }
        .background(.regularMaterial)
    }
}

private struct StartAction: View {
    let symbol: String, title: String, subtitle: String, shortcut: KeyEquivalent
    let action: () -> Void
    @State private var hover = false

    var body: some View {
        Button(action: action) {
            HStack(spacing: 12) {
                Image(systemName: symbol).font(.system(size: 18)).frame(width: 26).foregroundStyle(.secondary)
                VStack(alignment: .leading, spacing: 1) {
                    Text(title).font(.system(size: 13, weight: .semibold))
                    Text(subtitle).font(.callout).foregroundStyle(.secondary)
                }
                Spacer()
            }
            .padding(.horizontal, 12).padding(.vertical, 8)
            .background(RoundedRectangle(cornerRadius: 8).fill(hover ? Color.primary.opacity(0.07) : Color.primary.opacity(0.035)))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .keyboardShortcut(shortcut)
        .onHover { hover = $0 }
    }
}

private struct RecentRow: View {
    let url: URL
    private var folder: String { (url.deletingLastPathComponent().path as NSString).abbreviatingWithTildeInPath }

    var body: some View {
        HStack(spacing: 10) {
            Image(nsImage: NSWorkspace.shared.icon(forFile: url.path)).resizable().frame(width: 32, height: 32)
            VStack(alignment: .leading, spacing: 1) {
                HStack(spacing: 5) {
                    if let c = DatabaseColours.colour(for: url).color { Circle().fill(c).frame(width: 8, height: 8) }
                    Text(DatabaseNames.name(for: url)).font(.system(size: 13, weight: .semibold)).lineLimit(1)
                }
                Text(folder).font(.callout).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
            }
        }
        .padding(.vertical, 3)
        .help(url.path)
    }
}

/// The app icon as shown inside the app: light and dark renders of the Icon Composer icon
/// (Assets: AppIconInApp, made with ictool; see tools/make-icon.swift). Not
/// NSApp.applicationIconImage, which is light-only and can be a stale cached copy from an earlier
/// version until macOS refreshes it.
@MainActor
enum AppIconImage {
    static var current: NSImage {
        NSImage(named: "AppIconInApp") ?? NSImage(named: "AppIcon") ?? NSApp.applicationIconImage
    }
}
