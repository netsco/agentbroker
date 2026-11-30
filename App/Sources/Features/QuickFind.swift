import AppKit
import SwiftUI
import AgentBrokerCore

/// Quick Find (⌃⌥Space by default): a Spotlight-style panel over every open, unlocked
/// database. Return copies the password, ⇧Return the username, ⌥Return the one-time code,
/// ⌘O opens the URL, ⌘Return shows the entry in AgentBroker.
@MainActor
enum QuickFind {
    private static var panel: QuickFindPanel?
    private static var previous: NSRunningApplication?

    static func toggle() {
        if let p = panel, p.isVisible { close(); return }
        show()
    }

    /// A database's name, with its folder when another known database has the same name
    /// ("pwsafe · dencare").
    static func label(for url: URL?, name: String, alwaysFolder: Bool = false) -> String {
        guard let url else { return name }
        let me = url.standardizedFileURL.path
        let known = AppController.shared.windows.compactMap(\.session.url) + AppController.knownClosed.map(\.url)
        let clash = known.contains { other in
            let path = other.standardizedFileURL.path
            guard path != me else { return false }
            if other.deletingPathExtension().lastPathComponent.caseInsensitiveCompare(url.deletingPathExtension().lastPathComponent) == .orderedSame { return true }
            return AppController.shared.windows.contains { w in w.session.url?.standardizedFileURL.path == path && w.session.displayName == name }
        }
        return clash || alwaysFolder ? name + " · " + url.deletingLastPathComponent().lastPathComponent : name
    }

    static func show() {
        previous = NSWorkspace.shared.frontmostApplication
        if previous == NSRunningApplication.current { previous = nil }
        let p = panel ?? QuickFindPanel()
        panel = p
        p.model.reset()
        if let screen = NSScreen.main {
            let f = screen.visibleFrame
            p.setFrameTopLeftPoint(NSPoint(x: f.midX - p.frame.width / 2, y: f.maxY - f.height * 0.2))
        }
        NSApp.activate(ignoringOtherApps: true)
        p.makeKeyAndOrderFront(nil)
    }

    /// Closes the panel; `restoreFocus` returns to the app the user was in.
    static func close(restoreFocus: Bool = true) {
        panel?.orderOut(nil)
        if restoreFocus { restorePrevious() }
    }

    /// Back to the app the user was in before Quick Find.
    static func restorePrevious() {
        if let prev = previous, !prev.isTerminated {
            NSApp.yieldActivation(to: prev)
            prev.activate()
        }
        previous = nil
    }
}

final class QuickFindPanel: NSPanel {
    let model = QuickFindModel()

    init() {
        super.init(contentRect: NSRect(x: 0, y: 0, width: 620, height: 380),
                   styleMask: [.titled, .fullSizeContentView, .nonactivatingPanel], backing: .buffered, defer: false)
        titleVisibility = .hidden
        titlebarAppearsTransparent = true
        standardWindowButton(.closeButton)?.isHidden = true
        standardWindowButton(.miniaturizeButton)?.isHidden = true
        standardWindowButton(.zoomButton)?.isHidden = true
        isMovableByWindowBackground = true
        level = .floating
        hidesOnDeactivate = false
        isReleasedWhenClosed = false
        sharingType = LaunchOptions.allowScreenCapture ? .readOnly : .none
        let host = NSHostingView(rootView: QuickFindView(model: model))
        // The panel has no visible title bar: don't leave room for one at the top.
        host.safeAreaRegions = []
        contentView = host
    }

    override var canBecomeKey: Bool { true }
    override func resignKey() {
        super.resignKey()
        // Clicking elsewhere dismisses it, like Spotlight.
        if isVisible { orderOut(nil) }
    }
    override func cancelOperation(_ sender: Any?) { QuickFind.close() }
}

@MainActor
final class QuickFindModel: ObservableObject {
    struct Hit: Identifiable {
        let id: String
        let session: DatabaseSession
        let entry: Entry
        let resolved: Entry
        let hasCode: Bool
    }

    @Published var query = "" { didSet { selection = 0 } }
    @Published var selection = 0
    @Published var notice = ""
    @Published var refreshToken = 0

    var sessions: [DatabaseSession] { AppController.shared.windows.map(\.session) }
    var unlocked: [DatabaseSession] { sessions.filter { !$0.isLocked } }

    /// Databases left out of the search (by path), remembered between searches.
    @Published var excluded = Set(UserDefaults.standard.stringArray(forKey: "QuickFindExcluded") ?? [])
    func includes(_ s: DatabaseSession) -> Bool { !excluded.contains(s.url?.path ?? s.displayName) }
    func toggle(_ s: DatabaseSession) {
        let k = s.url?.path ?? s.displayName
        if excluded.contains(k) { excluded.remove(k) } else { excluded.insert(k) }
        UserDefaults.standard.set(Array(excluded), forKey: "QuickFindExcluded")
        selection = 0
    }

    func reset() { query = ""; selection = 0; notice = ""; refreshToken += 1 }

    var hits: [Hit] {
        _ = refreshToken
        let q = query.trimmingCharacters(in: .whitespaces).lowercased()
        var out: [Hit] = []
        for s in unlocked where includes(s) {
            let pool: [Entry] = q.isEmpty ? s.db.recentlyUsed.compactMap(s.entry) : s.db.entries
            for e in pool {
                let r: Entry = { if case .shortcut = e.kind, let b = s.db.base(of: e) { return b }; return e }()
                if !q.isEmpty {
                    let words = q.split(separator: " ").map(String.init)
                    let hay = [e.title, e.group, r.username, r.url].joined(separator: " ").lowercased()
                    guard words.allSatisfy({ hay.contains($0) }) else { continue }
                }
                out.append(Hit(id: (s.url?.path ?? s.displayName) + e.uuid.uuidString, session: s, entry: e, resolved: r,
                               hasCode: TOTPSupport.parameters(for: e, in: s.db) != nil))
            }
        }
        if !q.isEmpty {
            out.sort { a, b in
                let aStarts = a.entry.title.lowercased().hasPrefix(q), bStarts = b.entry.title.lowercased().hasPrefix(q)
                if aStarts != bStarts { return aStarts }
                return a.entry.title.localizedStandardCompare(b.entry.title) == .orderedAscending
            }
        }
        return Array(out.prefix(50))
    }

    var current: Hit? { let h = hits; return h.indices.contains(selection) ? h[selection] : nil }

    func move(_ d: Int) {
        let n = hits.count
        guard n > 0 else { return }
        selection = (selection + d + n) % n
    }

    enum Action { case password, username, code, openURL, show }

    func perform(_ action: Action) {
        guard let h = current, !h.session.isLocked else { NSSound.beep(); return }
        let s = h.session
        let exclude = s.prefs.bool("ExcludeFromClipboardHistory")
        func copy(_ v: String, sensitive: Bool, _ what: String) {
            guard !v.isEmpty else { notice = String(format: L("No %@ for this entry."), what); NSSound.beep(); return }
            Clipboard.shared.copy(v, sensitive: sensitive, action: String(format: L("%@ copied"), what), excludeFromHistory: exclude)
            s.noteAccess(h.entry.uuid)
            QuickFind.close()
        }
        switch action {
        case .password:
            // The same confirmation as copying from the main window (Windows default).
            QuickFind.close(restoreFocus: false)
            guard MainWindowController.confirmPasswordCopy() else { return }
            Clipboard.shared.copy(s.db.resolvedPassword(h.entry), sensitive: true, action: L("Password copied"), excludeFromHistory: exclude)
            s.noteAccess(h.entry.uuid)
            QuickFind.restorePrevious()
        case .username: copy(h.resolved.username, sensitive: false, L("username"))
        case .code:
            guard let t = TOTPSupport.parameters(for: h.entry, in: s.db), let c = try? t.codeString(at: Date()) else {
                notice = L("This entry has no one-time code."); NSSound.beep(); return
            }
            copy(c, sensitive: true, L("one-time code"))
        case .openURL:
            guard !h.resolved.url.isEmpty else { notice = L("This entry has no URL."); NSSound.beep(); return }
            QuickFind.close(restoreFocus: false)
            URLSupport.open(h.resolved.url, alternate: false)
            s.noteAccess(h.entry.uuid)
        case .show:
            QuickFind.close(restoreFocus: false)
            if let wc = AppController.shared.windows.first(where: { $0.session === s }) {
                wc.window?.makeKeyAndOrderFront(nil)
                wc.reveal(h.entry.uuid)
            }
        }
    }

    /// Opens databases that aren't open yet (one Touch ID prompt for remembered ones), then
    /// brings Quick Find back to search them.
    func openOnDemand(_ list: [(url: URL, readOnly: Bool)]) {
        QuickFind.close(restoreFocus: false)
        // After the click that started this has finished (a dialog opened inside a SwiftUI
        // click handler can end up with unresponsive buttons).
        DispatchQueue.main.async { AppController.shared.ensureOpen(list, quietly: true) { QuickFind.show() } }
    }

    func unlock(_ s: DatabaseSession) {
        QuickFind.close(restoreFocus: false)
        guard let wc = AppController.shared.windows.first(where: { $0.session === s }) else { return }
        NSApp.activate(ignoringOtherApps: true)
        wc.window?.makeKeyAndOrderFront(nil)
        wc.unlockPrompt()
    }
}

struct QuickFindView: View {
    @ObservedObject var model: QuickFindModel
    @FocusState private var focused: Bool

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Image(systemName: "magnifyingglass").font(.system(size: 20)).foregroundStyle(.secondary)
                TextField("", text: $model.query, prompt: Text(L("Search AgentBroker")))
                    .textFieldStyle(.plain).font(.system(size: 22))
                    .focused($focused)
                    .onKeyPress(.downArrow) { model.move(1); return .handled }
                    .onKeyPress(.upArrow) { model.move(-1); return .handled }
                    .onKeyPress(.return, phases: .down) { press in
                        if press.modifiers.contains(.command) { model.perform(.show) }
                        else if press.modifiers.contains(.shift) { model.perform(.username) }
                        else if press.modifiers.contains(.option) { model.perform(.code) }
                        else { model.perform(.password) }
                        return .handled
                    }
                    .onKeyPress(characters: ["o"], phases: .down) { press in
                        guard press.modifiers.contains(.command) else { return .ignored }
                        model.perform(.openURL); return .handled
                    }
                    .onKeyPress(.escape) { QuickFind.close(); return .handled }
                Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: 26, height: 26)
            }
            .padding(.horizontal, 18).padding(.vertical, 14)
            Divider()
            VStack(spacing: 0) { content }.frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
            Divider()
            HStack(spacing: 14) {
                hint("↩", L("Password")); hint("⇧↩", L("Username")); hint("⌥↩", L("Code")); hint("⌘O", L("Open URL")); hint("⌘↩", L("Show"))
                Spacer()
                if !model.notice.isEmpty { Text(model.notice).font(.caption).foregroundStyle(.orange) }
            }
            .padding(.horizontal, 16).padding(.vertical, 8)
        }
        .frame(width: 620, height: 380)
        .background(.regularMaterial)
        .onAppear { focused = true }
        .onChange(of: model.refreshToken) { focused = true }
    }

    /// One chip per database: open ones toggle whether they're searched; closed ones unlock.
    private var databaseChips: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 6) {
                ForEach(model.unlocked, id: \.identity) { s in
                    let on = model.includes(s)
                    Button { model.toggle(s) } label: {
                        Label(QuickFind.label(for: s.url, name: s.displayName, alwaysFolder: true), systemImage: on ? "checkmark.circle.fill" : "circle")
                            .font(.caption.weight(.medium)).padding(.horizontal, 8).padding(.vertical, 3)
                            .background(Capsule().fill(on ? Color.accentColor.opacity(0.18) : Color.secondary.opacity(0.10)))
                            .foregroundStyle(on ? Color.accentColor : Color.secondary)
                    }
                    .buttonStyle(.plain).help(s.url?.path ?? s.displayName)
                }
                ForEach(AppController.knownClosed, id: \.url) { d in
                    Button { model.openOnDemand([d]) } label: {
                        Label(QuickFind.label(for: d.url, name: d.url.deletingPathExtension().lastPathComponent, alwaysFolder: true), systemImage: "lock.fill")
                            .font(.caption.weight(.medium)).padding(.horizontal, 8).padding(.vertical, 3)
                            .background(Capsule().strokeBorder(Color.secondary.opacity(0.35)))
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain).help(String(format: L("Unlock %@"), d.url.path))
                }
            }
            .padding(.horizontal, 12).padding(.vertical, 6)
        }
        .fixedSize(horizontal: false, vertical: true)
    }

    /// Last session's databases that aren't open: unlock on demand, then search them.
    @ViewBuilder private var closedButtons: some View {
        let closed = AppController.knownClosed
        ForEach(closed, id: \.url) { d in
            Button(String(format: L("Unlock %@"), QuickFind.label(for: d.url, name: d.url.deletingPathExtension().lastPathComponent))) { model.openOnDemand([d]) }
                .help(d.url.path)
        }
        if closed.count > 1 { Button(L("Unlock All")) { model.openOnDemand(closed) }.keyboardShortcut(.defaultAction) }
    }

    @ViewBuilder private var content: some View {
        if model.unlocked.isEmpty {
            VStack(spacing: 10) {
                Image(systemName: "lock").font(.system(size: 28)).foregroundStyle(.tertiary)
                Text(model.sessions.isEmpty ? L("No database is open.") : L("Your databases are locked.")).font(.headline)
                ForEach(model.sessions.filter(\.isLocked), id: \.identity) { s in
                    Button(String(format: L("Unlock %@"), s.displayName)) { model.unlock(s) }
                }
                closedButtons
                if model.sessions.isEmpty && AppController.knownClosed.isEmpty {
                    Button(L("Open AgentBroker")) { QuickFind.close(restoreFocus: false); NSApp.activate(ignoringOtherApps: true); AppController.shared.showStartWindowOrFront() }
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            if model.unlocked.count + AppController.knownClosed.count > 1 { databaseChips }
            let hits = model.hits
            if hits.isEmpty {
                Text(model.query.isEmpty ? L("Type to search your open databases.") : L("No matching entries."))
                    .foregroundStyle(.secondary)
            } else {
                ScrollViewReader { proxy in
                    ScrollView {
                        LazyVStack(spacing: 2) {
                            if model.query.isEmpty {
                                Text(L("Recent")).font(.caption).foregroundStyle(.secondary)
                                    .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 10).padding(.top, 6)
                            }
                            ForEach(Array(hits.enumerated()), id: \.element.id) { i, h in
                                row(h, selected: i == model.selection)
                                    .onTapGesture(count: 2) { model.selection = i; model.perform(.password) }
                                    .onTapGesture { model.selection = i }
                            }
                        }
                        .padding(6)
                    }
                    .onChange(of: model.selection) {
                        // Rows are identified by entry (never by position, which made rows keep
                        // stale contents when the results changed).
                        if hits.indices.contains(model.selection) { proxy.scrollTo(hits[model.selection].id) }
                    }
                }
            }
        }
    }

    private func row(_ h: QuickFindModel.Hit, selected: Bool) -> some View {
        HStack(spacing: 10) {
            Image(systemName: "key.fill").font(.system(size: 12)).foregroundStyle(.white)
                .frame(width: 28, height: 28).background(Circle().fill(Color.accentColor.gradient))
            VStack(alignment: .leading, spacing: 1) {
                Text(h.entry.group.isEmpty ? h.entry.title : h.entry.group.replacingOccurrences(of: ".", with: " › ") + " › " + h.entry.title)
                    .font(.system(size: 14, weight: .medium)).lineLimit(1)
                Text([h.resolved.username, AutoFillShared.host(h.resolved.url) ?? ""].filter { !$0.isEmpty }.joined(separator: " · "))
                    .font(.caption).foregroundStyle(selected ? .white.opacity(0.85) : .secondary).lineLimit(1)
            }
            Spacer()
            if model.unlocked.count > 1 {
                Text(QuickFind.label(for: h.session.url, name: h.session.displayName))
                    .font(.caption.weight(.medium)).lineLimit(1)
                    .padding(.horizontal, 6).padding(.vertical, 2)
                    .background(Capsule().fill(selected ? Color.white.opacity(0.22) : Color.secondary.opacity(0.15)))
                    .foregroundStyle(selected ? Color.white : Color.secondary)
                    .help(h.session.url?.path ?? h.session.displayName)
            }
            if h.hasCode { Image(systemName: "timer").foregroundStyle(selected ? .white.opacity(0.85) : .secondary).help(L("Has a one-time code")) }
        }
        .foregroundStyle(selected ? .white : .primary)
        .padding(.horizontal, 10).padding(.vertical, 6)
        .background(RoundedRectangle(cornerRadius: 8).fill(selected ? Color.accentColor : .clear))
        .contentShape(Rectangle())
    }

    private func hint(_ key: String, _ label: String) -> some View {
        HStack(spacing: 4) {
            Text(key).font(.caption.monospaced()).padding(.horizontal, 4).padding(.vertical, 1)
                .background(RoundedRectangle(cornerRadius: 4).fill(Color.primary.opacity(0.08)))
            Text(label).font(.caption).foregroundStyle(.secondary)
        }
    }
}

extension AppController {
    @objc func showQuickFind(_ sender: Any?) { QuickFind.show() }
}
