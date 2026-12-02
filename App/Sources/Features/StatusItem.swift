import AppKit
import Combine
import SwiftUI
import AgentBrokerCore

/// Menu bar extra: the Windows system tray icon (SystemTray.cpp, IDR_POPTRAY).
/// Shown when UseSystemTray is on, unless HideSystemTray is on and the
/// application hot key is active (as upstream). The icon shows whether no
/// database is open, all are locked, or one is unlocked; the menu is rebuilt
/// each time it opens.
@MainActor
final class StatusItemController: NSObject, NSMenuDelegate {
    static let shared = StatusItemController()
    private var item: NSStatusItem?
    private var sessionWatchers = Set<AnyCancellable>()
    private var watchedSessions: [ObjectIdentifier] = []
    private var prefsObserver: AnyCancellable?

    override init() {
        super.init()
        prefsObserver = NotificationCenter.default.publisher(for: .appPrefsChanged)
            .receive(on: RunLoop.main)
            .sink { [weak self] _ in self?.update() }
        keyObserver = NotificationCenter.default.publisher(for: NSWindow.didBecomeKeyNotification)
            .receive(on: RunLoop.main)
            .sink { [weak self] _ in self?.refreshIcon() }
    }
    private var keyObserver: AnyCancellable?

    /// Called by AppController when windows or lock state change, and on preference changes.
    func update() {
        GlobalHotKey.shared.sync()
        let ap = AppPrefs.shared
        let hotKeyActive = ap.bool("HotKeyEnabled") && ap.int("HotKey") > 0
        let show = ap.bool("UseSystemTray") && !(ap.bool("HideSystemTray") && hotKeyActive)
        if !show {
            if let i = item { NSStatusBar.system.removeStatusItem(i); item = nil }
            return
        }
        if item == nil {
            let i = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
            let m = NSMenu()
            m.delegate = self
            i.menu = m
            item = i
        }
        watchSessions()
        refreshIcon()
    }

    private var windows: [MainWindowController] { AppController.shared.windows }

    /// Re-subscribes to each open session so locking/unlocking one window updates the icon.
    private func watchSessions() {
        let ids = windows.map { ObjectIdentifier($0.session) }
        guard ids != watchedSessions else { return }
        watchedSessions = ids
        sessionWatchers.removeAll()
        for wc in windows {
            wc.session.changed.receive(on: RunLoop.main).sink { [weak self] in self?.refreshIcon() }.store(in: &sessionWatchers)
        }
    }

    private func refreshIcon() {
        guard let button = item?.button else { return }
        // The app icon's shield and keyhole, coloured like Password Safe's tray icon: green and
        // solid when everything is locked, a red outline when a database is open, and the menu
        // bar's own (dimmed) colour when none is open at all.
        let solid: Bool, colour: NSColor?, tip: String
        if windows.isEmpty {
            solid = false; colour = nil; tip = L("AgentBroker") + " — " + L("No database open")
        } else if windows.allSatisfy({ $0.session.isLocked }) {
            solid = true; colour = .systemGreen; tip = L("AgentBroker") + " — " + L("Locked") + ": " + names
        } else {
            solid = false; colour = .systemRed; tip = L("AgentBroker") + ": " + names
        }
        // Database ID of the frontmost database, superimposed like upstream's tray icon.
        let front = (NSApp.keyWindow?.windowController as? MainWindowController) ?? windows.first
        let id = front?.session.databaseID ?? 0
        let base = Self.shield(solid: solid, colour: colour, description: tip)
        button.image = id > 0 ? Self.badged(base, id: id, colour: colour) : base
        button.toolTip = tip
        button.appearsDisabled = windows.isEmpty
    }

    private var names: String {
        windows.map { ($0.session.databaseID > 0 ? "[\($0.session.databaseID)] " : "") + $0.session.displayName }.joined(separator: ", ")
    }

    /// A shield with a keyhole (as in the app icon), 14×16 pt: in `colour`, or a template image
    /// (drawn in the menu bar's own colour) when nil.
    static func shield(solid: Bool, colour: NSColor?, description: String) -> NSImage {
        let img = NSImage(size: NSSize(width: 14, height: 16), flipped: true) { r in
            // The icon's shield (x 240–784, y 158–840 of 1024) fitted to the image, line inside it.
            let sx = (r.width - 1.6) / 544, sy = (r.height - 1.6) / 682
            func P(_ x: CGFloat, _ y: CGFloat) -> NSPoint { NSPoint(x: 0.8 + (x - 240) * sx, y: 0.8 + (y - 158) * sy) }
            let sh = NSBezierPath()
            sh.move(to: P(240, 222))
            sh.curve(to: P(784, 222), controlPoint1: P(421, 179), controlPoint2: P(603, 179))
            sh.line(to: P(784, 518))
            sh.curve(to: P(512, 840), controlPoint1: P(784, 685), controlPoint2: P(693, 792))
            sh.curve(to: P(240, 518), controlPoint1: P(331, 792), controlPoint2: P(240, 685))
            sh.close()
            // Keyhole: a round top and a tapered slot.
            let kh = NSBezierPath(ovalIn: NSRect(x: r.midX - 2.1, y: r.height * 0.27, width: 4.2, height: 4.2))
            let slot = NSBezierPath()
            slot.move(to: NSPoint(x: r.midX - 1.0, y: r.height * 0.27 + 3.2))
            slot.line(to: NSPoint(x: r.midX + 1.0, y: r.height * 0.27 + 3.2))
            slot.line(to: NSPoint(x: r.midX + 1.6, y: r.height * 0.70))
            slot.line(to: NSPoint(x: r.midX - 1.6, y: r.height * 0.70))
            slot.close()
            (colour ?? .black).set()
            if solid {
                sh.fill()
                NSGraphicsContext.current?.compositingOperation = .destinationOut
                kh.fill(); slot.fill()
            } else {
                sh.lineWidth = 1.4; sh.lineJoinStyle = .round; sh.stroke()
                kh.fill(); slot.fill()
            }
            return true
        }
        img.isTemplate = colour == nil
        img.accessibilityDescription = description
        return img
    }

    /// The icon with the database ID beside it, in the icon's colour.
    static func badged(_ shield: NSImage, id: Int, colour: NSColor?) -> NSImage {
        let size = NSSize(width: 22, height: 18)
        let img = NSImage(size: size, flipped: false) { r in
            shield.draw(in: NSRect(x: 0, y: (r.height - shield.size.height) / 2, width: shield.size.width, height: shield.size.height))
            let text = "\(id)" as NSString
            let attrs: [NSAttributedString.Key: Any] = [.font: NSFont.systemFont(ofSize: 10, weight: .heavy),
                                                        .foregroundColor: colour ?? NSColor.black]
            let ts = text.size(withAttributes: attrs)
            text.draw(at: NSPoint(x: r.width - ts.width, y: 0), withAttributes: attrs)
            return true
        }
        // With no colour, a template image: macOS draws it in the menu bar's own colour.
        img.isTemplate = colour == nil
        return img
    }

    /// Close a database that's waiting to be opened on demand: it's no longer offered.
    @objc func forgetWaiting(_ sender: NSMenuItem) {
        guard let u = sender.representedObject as? URL else { return }
        AppController.forgetFromSession(u)
        update()
    }

    @objc func unlockAllWaiting() {
        NSApp.activate(ignoringOtherApps: true)
        AppController.shared.unlockAll(AppController.lastSession)
    }

    @objc func openDatabase(_ sender: NSMenuItem) {
        guard let u = sender.representedObject as? URL else { return }
        NSApp.activate(ignoringOtherApps: true)
        AppController.shared.open(url: u, readOnly: AppController.lastSession.first { $0.url == u }?.readOnly)
    }

    @objc func setDatabaseID(_ sender: NSMenuItem) {
        guard let wc = sender.representedObject as? MainWindowController else { return }
        DatabaseIDPrompt.run(for: wc.session)
        refreshIcon()
    }

    // MARK: Menu

    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()
        // Databases from the last session that aren't open yet (e.g. after starting hidden):
        // one click to unlock each.
        let openPaths = Set(windows.compactMap { $0.session.url?.standardizedFileURL.path })
        let waiting = AppController.lastSession.filter { !openPaths.contains($0.url.standardizedFileURL.path) }
        // Laid out like an open database: its name, then Unlock and Close.
        for d in waiting {
            let header = NSMenuItem(title: DatabaseNames.name(for: d.url), action: #selector(openDatabase(_:)), keyEquivalent: "")
            header.target = self; header.representedObject = d.url; header.toolTip = d.url.path
            header.image = DatabaseColours.colour(for: d.url).dot(size: 12) ?? NSImage(systemSymbolName: "lock.fill", accessibilityDescription: nil)
            menu.addItem(header)
            let unlock = NSMenuItem(title: L("Unlock"), action: #selector(openDatabase(_:)), keyEquivalent: "")
            unlock.target = self; unlock.representedObject = d.url; unlock.indentationLevel = 1
            menu.addItem(unlock)
            let close = NSMenuItem(title: L("Close"), action: #selector(forgetWaiting(_:)), keyEquivalent: "")
            close.target = self; close.representedObject = d.url; close.indentationLevel = 1
            close.toolTip = L("Stop offering this database until you open it again.")
            menu.addItem(close)
            menu.addItem(.separator())
        }
        if waiting.count > 1 {
            let all = NSMenuItem(title: L("Unlock All"), action: #selector(unlockAllWaiting), keyEquivalent: "")
            all.target = self
            all.image = NSImage(systemSymbolName: "lock.open.fill", accessibilityDescription: nil)
            menu.insertItem(all, at: 0)
            menu.insertItem(.separator(), at: 1)
        }
        for wc in windows {
            let s = wc.session
            let header = NSMenuItem(title: (s.databaseID > 0 ? "[\(s.databaseID)] " : "") + s.displayName + (s.isReadOnly ? " [" + L("Read-only") + "]" : ""), action: #selector(showWindow(_:)), keyEquivalent: "")
            header.toolTip = s.url?.path
            header.target = self; header.representedObject = wc
            header.image = DatabaseColours.colour(for: s.url).dot(size: 12)
                ?? NSImage(systemSymbolName: s.isLocked ? "lock.fill" : "lock.open", accessibilityDescription: nil)
            menu.addItem(header)
            let lock = NSMenuItem(title: s.isLocked ? L("Unlock") : L("Lock"), action: #selector(toggleLock(_:)), keyEquivalent: "")
            lock.target = self; lock.representedObject = wc
            lock.indentationLevel = 1
            menu.addItem(lock)
            if !s.isLocked { addRecentEntries(to: menu, for: wc) }
            let close = NSMenuItem(title: L("Close"), action: #selector(closeDatabase(_:)), keyEquivalent: "")
            close.target = self; close.representedObject = wc; close.indentationLevel = 1
            menu.addItem(close)
            menu.addItem(.separator())
        }
        let qf = add(menu, L("Quick Find…"), #selector(quickFind))
        if GlobalHotKey.quickFindEnabled { qf.toolTip = GlobalHotKey.display(GlobalHotKey.quickFindKey) }
        add(menu, L("Open…"), #selector(openOther))
        let recent = RecentDatabases.shared.urls.filter { !openPaths.contains($0.standardizedFileURL.path) }
        if !recent.isEmpty {
            let r = NSMenuItem(title: L("Open Recent"), action: nil, keyEquivalent: "")
            let sub = NSMenu()
            for u in recent {
                let it = add(sub, DatabaseNames.name(for: u), #selector(openDatabase(_:)), u)
            }
            r.submenu = sub
            menu.addItem(r)
        }
        menu.addItem(.separator())
        add(menu, L("Clear Clipboard"), #selector(clearClipboard))
        add(menu, L("Options…"), #selector(showOptions))
        add(menu, L("About AgentBroker"), #selector(showAbout))
        menu.addItem(.separator())
        add(menu, L("Quit AgentBroker"), #selector(quit))
    }

    @discardableResult
    private func add(_ m: NSMenu, _ title: String, _ sel: Selector, _ obj: Any? = nil) -> NSMenuItem {
        let i = NSMenuItem(title: title, action: sel, keyEquivalent: "")
        i.target = self; i.representedObject = obj
        m.addItem(i)
        return i
    }

    /// Recent entries (the database's RUE list, limited to MaxREItems) shown directly under
    /// the database: title, with group and username underneath; each has the entry actions.
    private func addRecentEntries(to menu: NSMenu, for wc: MainWindowController) {
        let s = wc.session
        let maxN = max(AppPrefs.shared.int("MaxREItems"), 0)
        let entries = s.db.recentlyUsed.compactMap(s.entry).prefix(maxN)
        guard !entries.isEmpty else { return }
        let head = NSMenuItem(title: L("Recent Entries"), action: nil, keyEquivalent: "")
        head.image = NSImage(systemSymbolName: "clock", accessibilityDescription: nil)
        head.indentationLevel = 1
        let sub = NSMenu()
        head.submenu = sub
        menu.addItem(head)
        for e in entries {
            let it = NSMenuItem(title: e.title.isEmpty ? L("(untitled)") : e.title, action: nil, keyEquivalent: "")
            let detail = [e.group.replacingOccurrences(of: ".", with: " › "), e.username].filter { !$0.isEmpty }.joined(separator: " · ")
            if #available(macOS 14.4, *) { it.subtitle = detail.isEmpty ? nil : detail }
            else if !detail.isEmpty { it.toolTip = detail }
            it.image = NSImage(systemSymbolName: "key", accessibilityDescription: nil)
            it.submenu = entryMenu(e, wc: wc)
            sub.addItem(it)
        }
        sub.addItem(.separator())
        add(sub, L("Clear Recent Entries"), #selector(clearRecent(_:)), wc)
    }

    private struct Target { let wc: MainWindowController; let uuid: UUID }

    private func entryMenu(_ e: Entry, wc: MainWindowController) -> NSMenu {
        let m = NSMenu()
        let r = wc.resolvedForUse(e)
        let t = Target(wc: wc, uuid: e.uuid)
        let isMailURL = r.url.lowercased().hasPrefix("mailto:")
        add(m, L("Select"), #selector(selectEntry(_:)), t)
        m.addItem(.separator())
        add(m, L("Copy Password to Clipboard"), #selector(copyPassword(_:)), t)
        if !r.username.isEmpty { add(m, L("Copy Username to Clipboard"), #selector(copyUsername(_:)), t) }
        if !r.notes.isEmpty { add(m, L("Copy Notes to Clipboard"), #selector(copyNotes(_:)), t) }
        add(m, L("Perform AutoType"), #selector(autotype(_:)), t)
        if !r.url.isEmpty && !isMailURL { add(m, L("Copy URL to Clipboard"), #selector(copyURL(_:)), t) }
        if !r.email.isEmpty { add(m, L("Copy Email to Clipboard"), #selector(copyEmail(_:)), t) }
        if !r.url.isEmpty && !isMailURL {
            add(m, L("Browse to URL"), #selector(browse(_:)), t)
            add(m, L("Browse to URL + AutoType"), #selector(browseAutotype(_:)), t)
            if !AppPrefs.shared.string("AltBrowser").isEmpty { add(m, L("Browse to URL w/Alt Browser"), #selector(browseAlt(_:)), t) }
        }
        if !r.email.isEmpty || isMailURL { add(m, L("Send Email"), #selector(sendEmail(_:)), t) }
        if !r.runCommand.isEmpty { add(m, L("Run Command"), #selector(runCommand(_:)), t) }
        add(m, L("Delete from Recent Entry List"), #selector(deleteRecent(_:)), t)
        return m
    }

    // MARK: Actions

    private func entry(_ sender: NSMenuItem) -> (MainWindowController, Entry)? {
        guard let t = sender.representedObject as? Target, AppController.shared.windows.contains(where: { $0 === t.wc }),
              !t.wc.session.isLocked, let e = t.wc.session.entry(t.uuid) else { return nil }
        return (t.wc, e)
    }

    private func copy(_ value: String, sensitive: Bool, action: String, wc: MainWindowController, uuid: UUID) {
        guard !value.isEmpty else { NSSound.beep(); return }
        Clipboard.shared.copy(value, sensitive: sensitive, action: action, excludeFromHistory: wc.session.prefs.bool("ExcludeFromClipboardHistory"))
        wc.session.noteAccess(uuid)
    }

    private func front(_ wc: MainWindowController) {
        NSApp.activate(ignoringOtherApps: true)
        if wc.window?.isMiniaturized == true { wc.window?.deminiaturize(nil) }
        wc.window?.makeKeyAndOrderFront(nil)
    }

    @objc private func showWindow(_ sender: NSMenuItem) {
        guard let wc = sender.representedObject as? MainWindowController else { return }
        front(wc)
        if wc.session.isLocked { wc.unlockPrompt() }
    }

    @objc private func toggleLock(_ sender: NSMenuItem) {
        guard let wc = sender.representedObject as? MainWindowController else { return }
        if wc.session.isLocked { front(wc); wc.unlockPrompt() } else { wc.session.lock() }
        refreshIcon()
    }

    @objc private func closeDatabase(_ sender: NSMenuItem) {
        guard let wc = sender.representedObject as? MainWindowController else { return }
        if wc.session.isDirty { front(wc) }
        wc.closeNow()
    }

    @objc private func clearRecent(_ sender: NSMenuItem) {
        guard let wc = sender.representedObject as? MainWindowController else { return }
        wc.session.touchSilently { $0.recentlyUsed = [] }
    }

    @objc private func selectEntry(_ sender: NSMenuItem) {
        guard let (wc, e) = entry(sender) else { return }
        front(wc); wc.reveal(e.uuid)
    }
    @objc private func copyPassword(_ sender: NSMenuItem) {
        guard let (wc, e) = entry(sender), MainWindowController.confirmPasswordCopy() else { return }
        copy(wc.session.db.resolvedPassword(e), sensitive: true, action: L("Password copied"), wc: wc, uuid: e.uuid)
    }
    @objc private func copyUsername(_ sender: NSMenuItem) {
        guard let (wc, e) = entry(sender) else { return }
        copy(wc.resolvedForUse(e).username, sensitive: false, action: L("Username copied"), wc: wc, uuid: e.uuid)
    }
    @objc private func copyNotes(_ sender: NSMenuItem) {
        guard let (wc, e) = entry(sender) else { return }
        copy(wc.resolvedForUse(e).notes, sensitive: false, action: L("Notes copied"), wc: wc, uuid: e.uuid)
    }
    @objc private func copyURL(_ sender: NSMenuItem) {
        guard let (wc, e) = entry(sender) else { return }
        copy(URLSupport.stripAlt(wc.resolvedForUse(e).url), sensitive: false, action: L("URL copied"), wc: wc, uuid: e.uuid)
    }
    @objc private func copyEmail(_ sender: NSMenuItem) {
        guard let (wc, e) = entry(sender) else { return }
        copy(wc.resolvedForUse(e).email, sensitive: false, action: L("Email copied"), wc: wc, uuid: e.uuid)
    }
    @objc private func autotype(_ sender: NSMenuItem) {
        guard let (wc, e) = entry(sender) else { return }
        wc.autotype(e)
    }
    private func browse(_ sender: NSMenuItem, alternate: Bool, thenAutotype: Bool) {
        guard let (wc, e) = entry(sender) else { return }
        URLSupport.open(wc.resolvedForUse(e).url, alternate: alternate)
        if thenAutotype {
            DispatchQueue.main.asyncAfter(deadline: .now() + 2) { [weak wc] in wc?.autotype(e) }
        } else {
            if wc.session.prefs.bool("CopyPasswordWhenBrowseToURL") {
                Clipboard.shared.copy(wc.session.db.resolvedPassword(e), sensitive: true, action: L("Password copied"),
                                      excludeFromHistory: wc.session.prefs.bool("ExcludeFromClipboardHistory"))
            }
            wc.session.noteAccess(e.uuid)
        }
    }
    @objc private func browse(_ sender: NSMenuItem) { browse(sender, alternate: false, thenAutotype: false) }
    @objc private func browseAlt(_ sender: NSMenuItem) { browse(sender, alternate: true, thenAutotype: false) }
    @objc private func browseAutotype(_ sender: NSMenuItem) { browse(sender, alternate: false, thenAutotype: true) }
    @objc private func sendEmail(_ sender: NSMenuItem) {
        guard let (wc, e) = entry(sender) else { return }
        let r = wc.resolvedForUse(e)
        let target = r.email.isEmpty ? r.url : "mailto:" + (r.email.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? r.email)
        if let u = URL(string: target) { NSWorkspace.shared.open(u); wc.session.noteAccess(e.uuid) }
    }
    @objc private func runCommand(_ sender: NSMenuItem) {
        guard let (wc, e) = entry(sender) else { return }
        RunCommand.run(entry: e, session: wc.session, window: wc.window, autotype: { [weak wc] in wc?.autotype(e) })
    }
    @objc private func deleteRecent(_ sender: NSMenuItem) {
        guard let (wc, e) = entry(sender) else { return }
        wc.session.touchSilently { $0.recentlyUsed.removeAll { $0 == e.uuid } }
    }

    @objc private func openOther() { NSApp.activate(ignoringOtherApps: true); AppController.shared.openDocument(nil) }
    @objc private func clearClipboard() { Clipboard.shared.clear() }
    @objc private func showOptions() {
        NSApp.activate(ignoringOtherApps: true)
        let s = windows.first(where: { $0.window?.isKeyWindow == true })?.session ?? windows.first?.session
        OptionsWindow.show(session: s)
    }
    @objc private func showAbout() { NSApp.activate(ignoringOtherApps: true); AboutPanel.show() }
    @objc private func quit() { NSApp.terminate(nil) }
    @objc private func quickFind() { QuickFind.show() }
}


/// Windows IDD_SETDBID: choose 0 (none) or a free number 1–99 for an open database.
@MainActor
enum DatabaseIDPrompt {
    static func run(for s: DatabaseSession) {
        let used = Set(AppController.shared.windows.map(\.session).filter { $0 !== s }.map(\.databaseID)).subtracting([0])
        let a = NSAlert()
        a.messageText = L("Set Database ID")
        a.informativeText = L("Enter a number between 1 and 99 to show on the menu bar icon for this database, or 0 to remove it.")
        let f = NSTextField(frame: NSRect(x: 0, y: 0, width: 80, height: 24))
        f.stringValue = "\(s.databaseID)"
        a.accessoryView = f
        a.addButton(withTitle: L("OK")); a.addButton(withTitle: L("Cancel"))
        a.window.initialFirstResponder = f
        guard a.runModal() == .alertFirstButtonReturn else { return }
        guard let v = Int(f.stringValue.trimmingCharacters(in: .whitespaces)), (0...99).contains(v) else {
            Alerts.error(L("Please enter a number between 0 and 99.")); return
        }
        if v != 0 && used.contains(v) {
            Alerts.error(String(format: L("ID %d is already used by another open database."), v)); return
        }
        s.databaseID = v
        StatusItemController.shared.update()
    }
}

extension MainWindowController {
    @objc func setDatabaseID(_ sender: Any?) { DatabaseIDPrompt.run(for: session) }
}
