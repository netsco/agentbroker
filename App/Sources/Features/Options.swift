import AppKit
import Combine
import SwiftUI
import ServiceManagement
import AgentBrokerCore

/// Manage › Options (Windows COptions_PropertySheet): one Settings window with
/// the same seven tabs. Like Windows, changes are buffered and applied on OK;
/// Cancel (or closing the window) discards them.
///
/// Routing: database-class preferences (PrefTables storage .database) are read
/// from `session.prefs` and written with one `session.perform` (together with
/// the unlock difficulty and any password-history bulk action, as upstream
/// does in one MultiCommands, so it's a single undo step). They're disabled
/// when no database is open, it's locked, or read-only. Application-class
/// preferences go to `AppPrefs.shared`.
@MainActor
enum OptionsWindow {
    private static var controller: OptionsWindowController?

    static func show(session: DatabaseSession?) {
        if let c = controller, c.window?.isVisible == true {
            if c.model.session !== session { c.model.load(session: session) }
            c.window?.makeKeyAndOrderFront(nil)
            return
        }
        let c = controller ?? OptionsWindowController()
        controller = c
        c.model.load(session: session)
        c.window?.center()
        c.showWindow(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    static func close() { controller?.window?.orderOut(nil) }
}

enum OptionsTab: String, CaseIterable, Identifiable {
    case backups, display, misc, passwordHistory, security, shortcuts, system
    var id: String { rawValue }
    var title: String {
        switch self {
        case .backups: L("Backups")
        case .display: L("Display")
        case .misc: L("Misc.")
        case .passwordHistory: L("Password History")
        case .security: L("Security")
        case .shortcuts: L("Shortcuts")
        case .system: L("System")
        }
    }
    var symbol: String {
        switch self {
        case .backups: "clock.arrow.circlepath"
        case .display: "eye"
        case .misc: "slider.horizontal.3"
        case .passwordHistory: "list.bullet.rectangle"
        case .security: "lock.shield"
        case .shortcuts: "keyboard"
        case .system: "gearshape"
        }
    }
    var helpPage: String {
        switch self {
        case .backups: "backups_tab"
        case .display: "display_tab"
        case .misc: "misc_tab"
        case .passwordHistory: "password_history_tab"
        case .security: "security_tab"
        case .shortcuts: "shortcuts_tab"
        case .system: "system_tab"
        }
    }
}

/// Sizes the window to each tab's SwiftUI content before switching (the
/// hosting controller's preferredContentSize isn't ready until it's laid out).
final class OptionsTabViewController: NSTabViewController {
    override func tabView(_ tabView: NSTabView, willSelect item: NSTabViewItem?) {
        if let vc = item?.viewController {
            vc.view.layoutSubtreeIfNeeded()
            let size = vc.view.fittingSize
            if size.width > 0, size.height > 0 { vc.preferredContentSize = size }
        }
        super.tabView(tabView, willSelect: item)
    }
}

@MainActor
final class OptionsWindowController: NSWindowController, NSWindowDelegate {
    let model = OptionsModel()

    init() {
        let tabs = OptionsTabViewController()
        tabs.title = L("Options")
        tabs.tabStyle = .toolbar
        tabs.transitionOptions = [.allowUserInteraction]
        let w = NSWindow(contentViewController: tabs)
        w.styleMask = [.titled, .closable]
        w.toolbarStyle = .preference
        w.isReleasedWhenClosed = false
        super.init(window: w)
        for t in OptionsTab.allCases {
            let host = NSHostingController(rootView: OptionsPage(tab: t, model: model) { [weak self] ok in self?.finish(ok: ok) })
            host.sizingOptions = [.preferredContentSize]
            host.title = t.title // macOS settings windows are titled with the selected tab
            let item = NSTabViewItem(viewController: host)
            item.label = t.title
            item.image = NSImage(systemSymbolName: t.symbol, accessibilityDescription: t.title)
            tabs.addTabViewItem(item)
        }
        w.delegate = self
        w.title = L("Options")
        if let s = UserDefaults.standard.string(forKey: "OptionsLastTab"), let i = OptionsTab.allCases.firstIndex(where: { $0.rawValue == s }) {
            tabs.selectedTabViewItemIndex = i
        }
    }

    required init?(coder: NSCoder) { fatalError() }

    private func finish(ok: Bool) {
        if ok { guard model.commit(window: window) else { return } }
        if let tabs = window?.contentViewController as? NSTabViewController {
            UserDefaults.standard.set(OptionsTab.allCases[tabs.selectedTabViewItemIndex].rawValue, forKey: "OptionsLastTab")
        }
        window?.orderOut(nil)
    }

    func windowWillClose(_ notification: Notification) { model.discardTransientState() }

    // Esc cancels, like the Windows property sheet.
    override func cancelOperation(_ sender: Any?) { finish(ok: false) }
}

/// Buffered values for every control in the dialog, plus the routing and
/// upstream's apply rules.
@MainActor
final class OptionsModel: ObservableObject {
    weak var session: DatabaseSession?
    /// Whether the database values were read from an open, unlocked database
    /// (otherwise they're defaults and must never be written back).
    private var loadedFromDB = false
    private var loadedState: (locked: Bool, readOnly: Bool)?
    private var sessionWatch: AnyCancellable?

    @Published var bools: [String: Bool] = [:]
    @Published var ints: [String: Int] = [:]
    @Published var strings: [String: String] = [:]
    private var original: (b: [String: Bool], i: [String: Int], s: [String: String]) = ([:], [:], [:])

    // Backups tab radio buttons
    @Published var backupPrefixOther = false
    @Published var backupDirOther = false
    // Security tab
    @Published var unlockLevel = 0
    private var originalIterations: UInt32 = 0
    // Password History tab ("Manage password history of current entries")
    @Published var pwhAction = 0 // 0 = no change, else PasswordHistoryUpdate.rawValue
    @Published var pwhIncludeProtected = false
    // System tab
    @Published var startAtLogin = false
    private var originalStartAtLogin = false
    // Shortcuts tab
    @Published var shortcutRows: [MenuShortcuts.Row] = []
    @Published var hotKey: Int = 0

    static let boolKeys = [
        // Backups
        "SaveImmediately", "BackupBeforeEverySave",
        // Display
        "AlwaysOnTop", "ShowUsernameInTree", "ShowPasswordInTree", "ShowPWDefault", "ShowNotesDefault",
        "ShowNotesAsToolTipsInViews", "NotesWordWrap", "ListViewGridLines", "ExplorerTypeTree", "HighlightChanges",
        "PreExpiryWarn", "EnableWindowTransparency",
        // Misc
        "deletequestion", "MaintainDateTimeStamps", "EscExits", "MinimizeOnAutotype", "UseDefaultUser", "QuerySetDef",
        // Password history
        "SavePasswordHistory",
        // Security
        "ClearClipboardOnMinimize", "ClearClipboardOnExit", "ExcludeFromClipboardHistory", "dontaskquestion",
        "CopyPasswordWhenBrowseToURL", "ExcludeFromScreenCapture", "DatabaseClear", "LockOnWindowLock", "LockDBOnIdleTimeout",
        // Shortcuts
        "HotKeyEnabled",
        // System
        "UseSystemTray", "HideSystemTray", "MRUOnFileMenu", "DefaultOpenRO", "StartHidden", "ReopenAllDatabases", "CheckForUpdates", "AutoInstallUpdates",
    ]
    static let intKeys = [
        "BackupSuffix", "BackupMaxIncremented",
        "PreExpiryWarnDays", "TreeDisplayStatusAtOpen", "WindowTransparency", "DisplayMode",
        "DoubleClickAction", "ShiftDoubleClickAction", "DefaultAutotypeDelay",
        "NumPWHistoryDefault", "DefaultExpiryDays",
        "IdleTimeout",
        "HotKey",
        "MaxREItems", "maxmruitems",
    ]
    static let stringKeys = [
        "BackupPrefixValue", "BackupDir",
        "DefaultAutotypeString", "DefaultUsername", "AltBrowser", "AltBrowserCmdLineParms", "AltNotesEditor", "AltNotesEditorCmdLineParms",
    ]

    /// Upstream DEFAULT_AUTOTYPE.
    static let defaultAutotype = "\\u\\t\\p\\n"

    static func isDB(_ storage: PrefStorage) -> Bool { storage == .database || storage == .deprecatedDB }
    /// App-only settings (not in upstream's table, e.g. StartHidden) are stored by the app.
    static func boolIsDB(_ k: String) -> Bool {
        guard let d = PrefTables.bools.first(where: { $0.name == k }) else { return false }
        return isDB(d.storage)
    }
    static func intIsDB(_ k: String) -> Bool { isDB(PrefTables.ints[PrefTables.intIndex(k)].storage) }
    static func stringIsDB(_ k: String) -> Bool { isDB(PrefTables.strings[PrefTables.stringIndex(k)].storage) }
    static func intRange(_ k: String) -> ClosedRange<Int> {
        let d = PrefTables.ints[PrefTables.intIndex(k)]
        return d.max >= d.min ? d.min...d.max : d.min...Int(Int32.max)
    }

    /// A database whose preferences can be changed: open, unlocked and read/write.
    var dbEditable: Bool {
        guard loadedFromDB, let s = session else { return false }
        return !s.isLocked && !s.isReadOnly && s.document != nil
    }
    /// Why database preferences are disabled, if they are (IDS_STATIC_DB_PREFS_RO_WARNING).
    var dbDisabledReason: String? {
        guard let s = session, !s.isLocked else {
            return String(format: L("%@. Preferences that are saved in the database can't be changed and are disabled."), L("No database is open"))
        }
        if s.isReadOnly || s.document == nil {
            return String(format: L("%@. Preferences that are saved in the database can't be changed and are disabled."), L("Current database is read-only"))
        }
        return nil
    }

    var databaseBaseName: String {
        session?.url?.deletingPathExtension().lastPathComponent ?? "pwsafe"
    }

    // MARK: Load

    func load(session s: DatabaseSession?) {
        session = s
        loadedFromDB = s.map { !$0.isLocked } ?? false
        loadedState = s.map { ($0.isLocked, $0.isReadOnly) }
        // Locking, unlocking or a mode change while the window is open: re-read, so
        // the controls' enabled state is right and defaults are never written back.
        sessionWatch = s?.changed.receive(on: RunLoop.main).sink { [weak self] in
            guard let self, let s = self.session, let st = self.loadedState,
                  st.locked != s.isLocked || st.readOnly != s.isReadOnly else { return }
            self.load(session: s)
        }
        let ap = AppPrefs.shared
        let dbPrefs: DatabasePreferences = loadedFromDB ? s!.prefs : DatabasePreferences()
        var b = [String: Bool](), i = [String: Int](), st = [String: String]()
        for k in Self.boolKeys { b[k] = Self.boolIsDB(k) ? dbPrefs.bool(k) : ap.bool(k) }
        for k in Self.intKeys { i[k] = Self.intIsDB(k) ? dbPrefs.int(k) : ap.int(k) }
        for k in Self.stringKeys { st[k] = Self.stringIsDB(k) ? dbPrefs.string(k) : ap.string(k) }
        // The main window's "groups first" reads TreeSort ("group"/"alpha"); upstream's name is ExplorerTypeTree.
        b["ExplorerTypeTree"] = ap.string("TreeSort") != "alpha"
        // Passwords are only shown in the tree if usernames are too.
        if b["ShowUsernameInTree"] == false { b["ShowPasswordInTree"] = false }
        if (st["DefaultAutotypeString"] ?? "").isEmpty { st["DefaultAutotypeString"] = Self.defaultAutotype }
        bools = b; ints = i; strings = st
        original = (b, i, st)
        backupPrefixOther = !(st["BackupPrefixValue"] ?? "").isEmpty
        backupDirOther = !(st["BackupDir"] ?? "").isEmpty
        originalIterations = loadedFromDB ? s!.db.iterations : HashIters.minIterations
        unlockLevel = HashIters.unlockDifficulty(forIterations: originalIterations)
        pwhAction = 0
        pwhIncludeProtected = false
        originalStartAtLogin = SMAppService.mainApp.status == .enabled
        startAtLogin = originalStartAtLogin
        shortcutRows = MenuShortcuts.rows()
        hotKey = i["HotKey"] ?? 0
    }

    func discardTransientState() { pwhAction = 0 }

    // MARK: Bindings

    func bool(_ k: String) -> Binding<Bool> { Binding(get: { self.bools[k] ?? false }, set: { self.bools[k] = $0 }) }
    /// For upstream's inverted prefs: "Confirm deletion" = !deletequestion, "Confirm copy" = !dontaskquestion.
    func inverse(_ k: String) -> Binding<Bool> { Binding(get: { !(self.bools[k] ?? false) }, set: { self.bools[k] = !$0 }) }
    func int(_ k: String) -> Binding<Int> {
        let r = Self.intRange(k)
        return Binding(get: { self.ints[k] ?? 0 }, set: { self.ints[k] = min(max($0, r.lowerBound), r.upperBound) })
    }
    func string(_ k: String) -> Binding<String> { Binding(get: { self.strings[k] ?? "" }, set: { self.strings[k] = $0 }) }

    // MARK: Validation (upstream VerifyFields / OnKillActive)

    private func validate() -> String? {
        let b = bools, i = ints, s = strings
        if b["BackupBeforeEverySave"] == true {
            if backupPrefixOther, (s["BackupPrefixValue"] ?? "").trimmingCharacters(in: .whitespaces).isEmpty {
                return L("Enter your backup database prefix.")
            }
            if backupDirOther {
                let dir = expandedBackupDir
                if dir.isEmpty { return L("Specify the destination location to contain all backups.") }
                var isDir: ObjCBool = false
                if !FileManager.default.fileExists(atPath: dir, isDirectory: &isDir) || !isDir.boolValue {
                    return L("Destination location does not exist or is not accessible.")
                }
            }
        }
        if i["DoubleClickAction"] == 6, b["ClearClipboardOnMinimize"] == true {
            return L("'Clear Clipboard on Minimize' and Double Click Action 'Copy Password and Minimize' conflict. Change one or both.")
        }
        return nil
    }

    var expandedBackupDir: String {
        let raw = (strings["BackupDir"] ?? "").trimmingCharacters(in: .whitespaces)
        return raw.isEmpty ? "" : (raw as NSString).expandingTildeInPath
    }

    /// Example backup name (COptionsBackup::SetExample).
    var backupExample: String {
        var ex = backupPrefixOther ? (strings["BackupPrefixValue"] ?? "") : databaseBaseName
        switch ints["BackupSuffix"] ?? 2 {
        case 1: ex += "_" + DatabaseDocument.timestampString()
        case 2: ex += "_001"
        default: break
        }
        return ex + ".ibak"
    }

    // MARK: Commit (OK)

    /// Applies the dialog. Returns false (and says why) if a field is invalid.
    func commit(window: NSWindow?) -> Bool {
        if let msg = validate() { Alerts.error(msg); return false }
        let ap = AppPrefs.shared
        var b = bools, i = ints, s = strings

        // Backups: radio buttons decide whether the "other" values are kept.
        if !backupPrefixOther { s["BackupPrefixValue"] = "" }
        var dir = backupDirOther ? expandedBackupDir : ""
        if !dir.isEmpty, !dir.hasSuffix("/") { dir += "/" }
        s["BackupDir"] = dir
        // MRU 0: put them on the File menu where they don't take up any room.
        if i["maxmruitems"] == 0 { b["MRUOnFileMenu"] = true }
        if b["ShowUsernameInTree"] == false { b["ShowPasswordInTree"] = false }
        if s["DefaultAutotypeString"] == Self.defaultAutotype { s["DefaultAutotypeString"] = "" }
        i["HotKey"] = hotKey

        // Application preferences: only those that changed (each set reloads the windows).
        var appChanged = false
        for k in Self.boolKeys where !Self.boolIsDB(k) && k != "ExplorerTypeTree" && b[k] != original.b[k] {
            ap.set(k, b[k] ?? false); appChanged = true
        }
        if b["ExplorerTypeTree"] != original.b["ExplorerTypeTree"] {
            ap.set("ExplorerTypeTree", b["ExplorerTypeTree"] ?? false)
            ap.set("TreeSort", b["ExplorerTypeTree"] == true ? "group" : "alpha")
            appChanged = true
        }
        for k in Self.intKeys where !Self.intIsDB(k) && i[k] != original.i[k] { ap.set(k, i[k] ?? 0); appChanged = true }
        let originalDefAuto = original.s["DefaultAutotypeString"] == Self.defaultAutotype ? "" : original.s["DefaultAutotypeString"]
        for k in Self.stringKeys where !Self.stringIsDB(k) {
            let before = k == "DefaultAutotypeString" ? originalDefAuto : original.s[k]
            if s[k] != before { ap.set(k, s[k] ?? ""); appChanged = true }
        }

        // Database preferences, unlock difficulty and password-history bulk action: one undoable change.
        if loadedFromDB, dbEditable, let session {
            var p = session.prefs
            for k in Self.boolKeys where Self.boolIsDB(k) { if p.bool(k) != b[k] { p.set(k, b[k] ?? false) } }
            for k in Self.intKeys where Self.intIsDB(k) {
                if k == "NumPWHistoryDefault" && b["SavePasswordHistory"] != true { continue }
                if p.int(k) != i[k] { p.set(k, i[k] ?? 0) }
            }
            for k in Self.stringKeys where Self.stringIsDB(k) { if p.string(k) != s[k] { p.set(k, s[k] ?? "") } }
            let iters = HashIters.iterations(forUnlockDifficulty: unlockLevel, current: session.db.iterations)
            let action = PasswordHistoryUpdate(rawValue: pwhAction)
            let newMax = i["NumPWHistoryDefault"] ?? 3
            var preview = session.db
            let altered = action?.apply(to: &preview, newDefaultMax: newMax, includeProtected: pwhIncludeProtected) ?? []
            if p != session.prefs || iters != session.db.iterations || !altered.isEmpty {
                session.perform(L("Change Options"), touched: altered) { db in
                    db.preferences = p
                    db.iterations = iters
                    action?.apply(to: &db, newDefaultMax: newMax, includeProtected: self.pwhIncludeProtected)
                }
                // Database prefs change what the tree shows and window sharing; have every window re-read its options.
                NotificationCenter.default.post(name: .appPrefsChanged, object: "DatabasePreferences")
            }
            if let action {
                let fmt: String
                switch action {
                case .stopSaving: fmt = L("Number of entries that had their settings changed to not save password history was: %d")
                case .startSaving: fmt = L("Number of entries that had their settings changed to save password history was: %d")
                case .setMaximum: fmt = L("Number of entries that had their 'maximum saved passwords' changed to the new default was %d")
                case .clearAll: fmt = L("Number of entries that had their password history removed was %d")
                }
                Alerts.info(String(format: fmt, altered.count))
            }
        }
        pwhAction = 0

        // Backup settings apply to databases that are already open.
        let policy = ap.backupPolicy
        for wc in AppController.shared.windows { wc.session.document?.backupPolicy = policy }

        // Start at login (SMAppService needs a signed app; report failures).
        if startAtLogin != originalStartAtLogin {
            do {
                if startAtLogin { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
            } catch {
                Alerts.error(L("Couldn't change the login item."), info: error.localizedDescription)
            }
        }

        MenuShortcuts.save(shortcutRows)
        _ = appChanged
        StatusItemController.shared.update()
        load(session: session)
        return true
    }
}
