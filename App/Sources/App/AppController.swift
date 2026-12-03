import AppKit
import UniformTypeIdentifiers
import AgentBrokerCore

extension UTType {
    static let passwordSafeDB = UTType(exportedAs: "org.pwsafe.psafe3", conformingTo: .data)
    static let passwordSafeDB4 = UTType(exportedAs: "org.pwsafe.psafe4", conformingTo: .data)
}

@main
@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    static func main() {
        let app = NSApplication.shared
        let d = AppDelegate()
        app.delegate = d
        app.run()
    }

    func applicationWillFinishLaunching(_ n: Notification) {
        NSWindow.allowsAutomaticWindowTabbing = false   // no "Show Tab Bar" items
        signal(SIGPIPE, SIG_IGN)
        AppController.applyAppearance()   // before any dialog, so the first one matches too   // a closed socket or pipe is an error to handle, not a reason to exit
        // The Dock icon comes from AppIcon.icon (light and dark); setting applicationIconImage here
        // would pin the light-only fallback.
        NSApp.mainMenu = MainMenu.build()
    }

    func applicationDidFinishLaunching(_ n: Notification) {
        AppController.shared.start()
    }

    func application(_ sender: NSApplication, open urls: [URL]) {
        for u in urls { AppController.shared.open(url: u) }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        !AppPrefs.shared.bool("UseSystemTray") // keep running in the menu bar if the tray icon is on
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        for wc in AppController.shared.windows where !wc.confirmClose() {
            Updater.pending = nil   // quitting was cancelled: don't install on some later quit
            return .terminateCancel
        }
        return .terminateNow
    }

    func applicationWillTerminate(_ n: Notification) {
        AgentBridge.shared.stop()
        MintedTokens.shared.revokeAllBlocking()
        Updater.installPendingOnQuit()
        if AppPrefs.shared.bool("ClearClipboardOnExit") { Clipboard.shared.clearIfOurs() }
        AppController.rememberSession(AppController.shared.windows)
        for wc in AppController.shared.windows { TreeDisplayStatus.store(from: wc); wc.session.close() }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag { AppController.shared.showStartWindowOrFront() }
        return true
    }
}

/// App-wide coordination: open/new flows, window list, locking triggers, menu bar extra.
@MainActor
final class AppController: NSObject {
    static let shared = AppController()
    private(set) var windows: [MainWindowController] = []

    /// Options › Display: system, light or dark, for every window and dialog.
    static func applyAppearance() {
        switch AppPrefs.shared.int("DisplayMode") {
        case 1: NSApp.appearance = NSAppearance(named: .aqua)
        case 2: NSApp.appearance = NSAppearance(named: .darkAqua)
        default: NSApp.appearance = nil
        }
    }
    private var idleTimer: Timer?

    func start() {
        LegacyMigration.run()
        LockTriggers.shared.install()
        BrowserExtensionSetup.refreshIfEnabled()
        AgentBridge.shared.startIfEnabled()
        StatusItemController.shared.update()
        ClaudeSkillInstaller.offerUpdatesWhenIdle()
        Updater.startIfEnabled()
        NotificationCenter.default.addObserver(forName: DatabaseColours.changed, object: nil, queue: .main) { _ in
            MainActor.assumeIsolated {
                for wc in AppController.shared.windows { wc.updateColourAccessory() }
                StatusItemController.shared.update()
            }
        }
        if let db = LaunchOptions.databaseArgument { open(url: db); return }
        if LaunchOptions.startClosed { return }
        // Hidden in the menu bar: nothing until a database is opened from its menu.
        if AppPrefs.shared.bool("StartHidden") && AppPrefs.shared.bool("UseSystemTray") { return }
        if AppPrefs.shared.bool("ReopenAllDatabases"), !Self.lastSession.isEmpty {
            // Any you don't unlock now still come back, locked, ready to unlock later.
            ensureOpen(Self.lastSession, lockedIfNotUnlocked: true)
            return
        }
        showStartWindowOrFront()
    }

    /// The databases open when the app last quit (in window order).
    static var lastSession: [(url: URL, readOnly: Bool)] {
        (UserDefaults.standard.stringArray(forKey: "LastSessionDatabases") ?? []).compactMap { s in
            let ro = s.hasPrefix("ro:")
            let u = URL(fileURLWithPath: ro ? String(s.dropFirst(3)) : s)
            return FileManager.default.fileExists(atPath: u.path) ? (u, ro) : nil
        }
    }
    /// Opens databases: those with a password remembered in the keychain all with one Touch ID /
    /// Mac password prompt, then an unlock dialog for each of the rest, one after another.
    func unlockAll(_ list: [(url: URL, readOnly: Bool)]) { ensureOpen(list) }

    var isTerminating = false

    static func rememberSession(_ windows: [MainWindowController]) {
        shared.isTerminating = true
        var list = windows.compactMap { wc in wc.session.url.map { (wc.session.isReadOnly ? "ro:" : "") + $0.path } }
        // Still waiting to be opened on demand (e.g. after starting hidden): keep them. Only
        // closing a database yourself drops it.
        list += knownClosed.map { ($0.readOnly ? "ro:" : "") + $0.url.path }
        UserDefaults.standard.set(list, forKey: "LastSessionDatabases")
    }

    func showStartWindowOrFront() {
        if let w = windows.first?.window { w.makeKeyAndOrderFront(nil); return }
        if let last = RecentDatabases.shared.urls.first, FileManager.default.fileExists(atPath: last.path) {
            open(url: last)
        } else {
            StartPanel.show()
        }
    }

    // MARK: Open / New

    @objc func openDocument(_ sender: Any?) {
        let p = NSOpenPanel()
        p.allowedContentTypes = [.passwordSafeDB, .passwordSafeDB4, .data]
        p.allowsMultipleSelection = false
        p.message = L("Open Password Database")
        guard p.runModal() == .OK, let u = p.url else { return }
        open(url: u)
    }

    /// Set while databases are opened for the browser, an agent or Quick Find.
    var quietDepth = 0
    var openQuietly: Bool { quietDepth > 0 }

    /// Databases with an unlock dialog showing or about to show.
    private var opening: Set<String> = []

    func open(url: URL, readOnly: Bool? = nil) {
        if let existing = windows.first(where: { $0.session.url?.standardizedFileURL.path == url.standardizedFileURL.path }) {
            existing.window?.makeKeyAndOrderFront(nil); return
        }
        // A second request for the same file (Finder, the recent list, a launch argument)
        // while its unlock dialog is already up: don't stack another dialog.
        guard opening.insert(url.standardizedFileURL.path).inserted else { return }
        // Run the modal on a fresh run-loop pass: when the request comes from a SwiftUI
        // click (start window, recent list) a nested modal inside that event leaves
        // the dialog's own SwiftUI buttons unresponsive.
        DispatchQueue.main.async { self.presentOpen(url: url, readOnly: readOnly) }
    }

    private func presentOpen(url: URL, readOnly: Bool?, requester: String? = nil, lockedIfCancelled: Bool = false,
                             then: (@MainActor () -> Void)? = nil) {
        let key = url.standardizedFileURL.path
        // It may have been opened meanwhile.
        if let existing = windows.first(where: { $0.session.url?.standardizedFileURL.path == key }) {
            opening.remove(key); existing.window?.makeKeyAndOrderFront(nil); then?(); return
        }
        StartPanel.close()
        let ro = readOnly ?? (AppPrefs.shared.bool("DefaultOpenRO") || LaunchOptions.readOnly)
        MasterPasswordPanel.presentModal(mode: .open(url: url, readOnly: ro), requester: requester) { [weak self] result in
            guard let self else { return }
            self.opening.remove(key)
            switch result {
            case .ok(let pass, let readOnly):
                var retried = false
                var retry: (@MainActor () -> Void)? = nil
                if let then {
                    retry = {
                        retried = true
                        self.presentOpen(url: url, readOnly: readOnly, requester: requester, lockedIfCancelled: lockedIfCancelled, then: then)
                    }
                }
                self.finishOpen(url: url, passphrase: pass, readOnly: readOnly, retry: retry)
                if retried { return }
            case .newDatabase: self.newDocument(nil)
            case .openOther: self.openDocument(nil)
            case .cancel where lockedIfCancelled:
                self.addWindow(for: DatabaseSession(lockedAt: url, readOnly: ro))
            default: if self.windows.isEmpty && then == nil { StartPanel.show() }
            }
            then?()
        }
    }

    /// Databases from last session that aren't open now (the ones that can be opened on demand).
    static var knownClosed: [(url: URL, readOnly: Bool)] {
        let open = Set(shared.windows.compactMap { $0.session.url?.standardizedFileURL.path })
        return lastSession.filter { !open.contains($0.url.standardizedFileURL.path) }
    }

    /// Opens databases when something needs them (Quick Find, AutoFill, an agent): those with a
    /// remembered password all with one Touch ID / Mac password prompt, then an unlock dialog
    /// for each of the rest in turn. `completion` runs once all have been tried.
    /// `requester`: who asked (shown in the unlock dialog and the Touch ID prompt).
    /// `lockedIfNotUnlocked`: a database whose unlock dialog is cancelled opens locked (startup).
    func ensureOpen(_ list: [(url: URL, readOnly: Bool)], quietly: Bool = false, requester: String? = nil,
                    lockedIfNotUnlocked: Bool = false, completion: @escaping @MainActor () -> Void = {}) {
        let openPaths = Set(windows.compactMap { $0.session.url?.standardizedFileURL.path })
        // Each database is opened by one operation at a time: reserve it now, before any
        // (asynchronous) authentication, so a parallel request can't open it twice.
        let todo = list.filter { d in
            let k = d.url.standardizedFileURL.path
            return !openPaths.contains(k) && opening.insert(k).inserted
        }
        guard !todo.isEmpty else { completion(); return }
        // Quietly: database windows stay hidden and the app you were in gets focus back.
        let previous = NSWorkspace.shared.frontmostApplication
        if quietly { quietDepth += 1 }
        let completion: @MainActor () -> Void = { [weak self] in
            if quietly {
                self?.quietDepth -= 1
                if let previous, previous != NSRunningApplication.current, !previous.isTerminated {
                    NSApp.yieldActivation(to: previous); previous.activate()
                }
            }
            completion()
        }
        if !quietly { NSApp.activate(ignoringOtherApps: true) }
        func release(_ d: (url: URL, readOnly: Bool)) { opening.remove(d.url.standardizedFileURL.path) }
        // Databases without a remembered password (or whose saved one didn't work): the unlock
        // dialog, one after another. A wrong password retries within this same operation.
        func dialogs(_ rest: ArraySlice<(url: URL, readOnly: Bool)>) {
            guard let d = rest.first else { completion(); return }
            presentOpen(url: d.url, readOnly: d.readOnly, requester: requester, lockedIfCancelled: lockedIfNotUnlocked) {
                release(d); dialogs(rest.dropFirst())
            }
        }
        let saved = todo.filter { SavedUnlock.isSaved($0.url) }
        guard !saved.isEmpty else { dialogs(todo[...]); return }
        SavedUnlock.loadAll(saved.map(\.url), requester: requester) { [weak self] found in
            guard let self else { return }
            var needDialog: [(url: URL, readOnly: Bool)] = []
            for d in todo {
                guard let p = found[d.url] else { needDialog.append(d); continue }
                var failed = false
                self.finishOpen(url: d.url, passphrase: p, readOnly: d.readOnly, retry: { failed = true })
                if failed { needDialog.append(d) } else { release(d) }
            }
            dialogs(needDialog[...])
        }
    }

    /// `retry`: what to do after a wrong password (default: show the unlock dialog again).
    private func finishOpen(url: URL, passphrase: String, readOnly: Bool, ignoreLock: Bool = false,
                            retry: (@MainActor () -> Void)? = nil) {
        // V4 (experimental) databases are always opened read-only; they can be converted to V3.
        let readOnly = readOnly || (try? Data(contentsOf: url)).flatMap(DatabaseCodec.detect) == .v4
        do {
            let (doc, db) = try DatabaseDocument.open(url: url, passphrase: passphrase, readOnly: readOnly, ignoreLock: ignoreLock,
                                                      backupPolicy: AppPrefs.shared.backupPolicy)
            let s = DatabaseSession(document: doc, db: db)
            RecentDatabases.shared.add(url)
            SavedUnlock.opened(url, passphrase: passphrase)
            addWindow(for: s)
            ExpiryWarning.checkOnOpen(session: s)
            AutoFillManager.shared.sessionUpdated(s)
        } catch PWSError.locked(let by) {
            let a = NSAlert()
            a.messageText = String(format: L("The database %@ is in use by %@."), url.lastPathComponent, by)
            a.informativeText = L("Open it read-only, or override the lock if you're sure it isn't open elsewhere.")
            a.addButton(withTitle: L("Open Read-Only")); a.addButton(withTitle: L("Override Lock")); a.addButton(withTitle: L("Cancel"))
            switch a.runModal() {
            case .alertFirstButtonReturn: finishOpen(url: url, passphrase: passphrase, readOnly: true)
            case .alertSecondButtonReturn: finishOpen(url: url, passphrase: passphrase, readOnly: false, ignoreLock: true)
            default: break
            }
        } catch PWSError.wrongPassphrase {
            let usedSaved = SavedUnlock.failed(url)
            Alerts.error(L("Incorrect master password"),
                         info: usedSaved ? L("The password saved in the keychain didn't open this file. Type the master password; with “Remember in Keychain” ticked, the saved one is replaced.") : "")
            if let retry { retry() } else { open(url: url, readOnly: readOnly) }
        } catch PWSError.integrityCheckFailed {
            let a = NSAlert()
            a.messageText = L("The database failed its integrity check.")
            a.informativeText = L("The file may have been damaged or tampered with. You can restore an earlier version from the automatic backups.")
            a.addButton(withTitle: L("Show Backups…")); a.addButton(withTitle: L("Cancel"))
            if a.runModal() == .alertFirstButtonReturn { BackupsPanel.presentStandalone(for: url) }
        } catch {
            Alerts.error(L("Could not load database"), info: error.localizedDescription)
            if windows.isEmpty { StartPanel.show() }
        }
    }

    @objc func newDocument(_ sender: Any?) {
        StartPanel.close()
        let p = NSSavePanel()
        p.allowedContentTypes = [.passwordSafeDB]
        p.nameFieldStringValue = "pwsafe.psafe3"
        p.message = L("Please choose a name for the new database")
        guard p.runModal() == .OK, let url = p.url else { if windows.isEmpty { StartPanel.show() }; return }
        MasterPasswordPanel.presentModal(mode: .create(url: url)) { [weak self] r in
            guard let self, case .ok(let pass, _) = r else { if self?.windows.isEmpty ?? false { StartPanel.show() }; return }
            do {
                let db = PasswordDatabase()
                let doc = try DatabaseDocument.create(url: url, passphrase: pass, database: db, overwrite: true,
                                                      backupPolicy: AppPrefs.shared.backupPolicy)
                let (_, saved) = (doc, try PWSV3File.read(Data(contentsOf: doc.url), passphrase: pass))
                RecentDatabases.shared.add(url)
                self.addWindow(for: DatabaseSession(document: doc, db: PasswordDatabase(file: saved)))
            } catch {
                Alerts.error(L("Couldn't create the database"), info: error.localizedDescription)
            }
        }
    }

    func addWindow(for s: DatabaseSession) {
        let wc = MainWindowController(session: s)
        // Cascade from the frontmost database window instead of stacking exactly on top.
        if let last = windows.last?.window, let w = wc.window, w.frame.origin == last.frame.origin {
            w.setFrameTopLeftPoint(w.cascadeTopLeft(from: NSPoint(x: last.frame.minX, y: last.frame.maxY)))
        }
        windows.append(wc)
        // Opened for the browser, an agent or Quick Find: ready, but not put in front of you.
        if !openQuietly { wc.showWindow(nil) }
        if AppPrefs.shared.bool("FindToolBarActive") { wc.findBar.show() }
        StatusItemController.shared.update()
    }

    /// No longer offered for opening on demand (closed by you).
    static func forgetFromSession(_ u: URL) {
        let list = (UserDefaults.standard.stringArray(forKey: "LastSessionDatabases") ?? [])
            .filter { $0 != u.path && $0 != "ro:" + u.path }
        UserDefaults.standard.set(list, forKey: "LastSessionDatabases")
    }

    func windowClosed(_ wc: MainWindowController) {
        // Closed by you (not by quitting): no longer offered for opening on demand.
        if !isTerminating, let u = wc.session.url { Self.forgetFromSession(u) }
        windows.removeAll { $0 === wc }
        StatusItemController.shared.update()
    }

    // MARK: Locking

    func lockAll() { for wc in windows { wc.session.lock() }; StatusItemController.shared.update() }

    @objc func clearRecent(_ sender: Any?) { RecentDatabases.shared.clear() }
    @objc func openRecent(_ sender: NSMenuItem) { if let u = sender.representedObject as? URL { open(url: u) } }
    @objc func generatePassword(_ sender: Any?) { GeneratorWindow.show(session: (NSApp.keyWindow?.windowController as? MainWindowController)?.session) }
    @objc func showOptionsNoDB(_ sender: Any?) { OptionsWindow.show(session: (NSApp.keyWindow?.windowController as? MainWindowController)?.session ?? windows.first?.session) }
    @objc func showHelp(_ sender: Any?) { HelpSupport.open() }
    @objc func visitWebsite(_ sender: Any?) { NSWorkspace.shared.open(URL(string: "https://pwsafe.org")!) }
    @objc func showAbout(_ sender: Any?) { AboutPanel.show() }
}

/// Idle timeout, screen lock, sleep (Windows Security options).
@MainActor
final class LockTriggers {
    static let shared = LockTriggers()
    private var timer: Timer?
    private var lastActivity = Date()
    private var monitor: Any?

    func install() {
        let dnc = DistributedNotificationCenter.default()
        // Whatever the lock settings, a recent unlock no longer counts once you've stepped away.
        dnc.addObserver(forName: .init("com.apple.screenIsLocked"), object: nil, queue: .main) { _ in
            MainActor.assumeIsolated { AgentAuthorization.forgetRecentAuth() }
        }
        NSWorkspace.shared.notificationCenter.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: .main) { _ in
            MainActor.assumeIsolated { AgentAuthorization.forgetRecentAuth() }
        }
        dnc.addObserver(forName: .init("com.apple.screenIsLocked"), object: nil, queue: .main) { _ in
            MainActor.assumeIsolated { if AppPrefs.shared.bool("LockOnWindowLock") { AppController.shared.lockAll() } }
        }
        NSWorkspace.shared.notificationCenter.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: .main) { _ in
            MainActor.assumeIsolated { if AppPrefs.shared.bool("LockOnWindowLock") { AppController.shared.lockAll() } }
        }
        monitor = NSEvent.addLocalMonitorForEvents(matching: [.keyDown, .leftMouseDown, .rightMouseDown, .scrollWheel, .mouseMoved]) { [weak self] e in
            self?.lastActivity = Date(); return e
        }
        timer = Timer.scheduledTimer(withTimeInterval: 15, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.tick() }
        }
    }

    private func tick() {
        // System-wide idle time, so the database locks even while another app is in use.
        let sysIdle = CGEventSource.secondsSinceLastEventType(.combinedSessionState, eventType: CGEventType(rawValue: ~0)!)
        let idle = sysIdle
        for wc in AppController.shared.windows where !wc.session.isLocked {
            let p = wc.session.prefs
            if p.bool("LockDBOnIdleTimeout"), idle >= Double(p.int("IdleTimeout") * 60) {
                wc.session.lock(); StatusItemController.shared.update()
            }
        }
    }
}
