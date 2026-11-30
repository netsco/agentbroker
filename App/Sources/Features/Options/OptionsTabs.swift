import AppKit
import SwiftUI
import AgentBrokerCore

/// One tab of the Options window: its controls plus the OK / Cancel footer
/// (Windows property sheet buttons).
struct OptionsPage: View {
    let tab: OptionsTab
    @ObservedObject var model: OptionsModel
    let done: (Bool) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Group {
                switch tab {
                case .backups: BackupsTab(m: model)
                case .display: DisplayTab(m: model)
                case .misc: MiscTab(m: model)
                case .passwordHistory: PasswordHistoryTab(m: model)
                case .security: SecurityTab(m: model)
                case .shortcuts: ShortcutsTab(m: model)
                case .system: SystemTab(m: model)
                }
            }
            .padding(20)
            if let why = model.dbDisabledReason, tab.hasDatabasePrefs {
                Label(why, systemImage: "info.circle")
                    .font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, 20).padding(.bottom, 8)
            }
            Divider()
            HStack {
                Button { HelpSupport.open() } label: { Image(systemName: "questionmark") }
                    .buttonStyle(.bordered).clipShape(Circle()).help(L("Help"))
                Spacer()
                Button(L("Cancel")) { done(false) }.keyboardShortcut(.cancelAction)
                Button(L("OK")) { done(true) }.keyboardShortcut(.defaultAction)
            }
            .padding(.horizontal, 20).padding(.vertical, 12)
        }
        .frame(width: 560)
        .fixedSize(horizontal: false, vertical: true)
    }
}

extension OptionsTab {
    var hasDatabasePrefs: Bool { self != .shortcuts && self != .system }
}

/// Integer text field with a stepper, clamped to its preference's range.
struct NumberField: View {
    @Binding var value: Int
    let range: ClosedRange<Int>
    var width: CGFloat = 56
    var body: some View {
        HStack(spacing: 2) {
            TextField("", value: Binding(get: { value }, set: { value = min(max($0, range.lowerBound), range.upperBound) }), format: .number.grouping(.never))
                .frame(width: width).multilineTextAlignment(.trailing)
            Stepper("", value: $value, in: range).labelsHidden()
        }
    }
}

private func chooseFolder(_ message: String, start: String) -> String? {
    let p = NSOpenPanel()
    p.canChooseDirectories = true; p.canChooseFiles = false; p.canCreateDirectories = true
    p.message = message
    if !start.isEmpty { p.directoryURL = URL(fileURLWithPath: (start as NSString).expandingTildeInPath) }
    return p.runModal() == .OK ? p.url?.path : nil
}

private func chooseProgram(start: String) -> String? {
    let p = NSOpenPanel()
    p.canChooseDirectories = false; p.canChooseFiles = true
    p.allowedContentTypes = [.application, .unixExecutable]
    p.directoryURL = URL(fileURLWithPath: start.isEmpty ? "/Applications" : (start as NSString).deletingLastPathComponent)
    p.message = L("Select a program")
    return p.runModal() == .OK ? p.url?.path : nil
}

// MARK: - Backups (IDD_PS_BACKUP)

struct BackupsTab: View {
    @ObservedObject var m: OptionsModel
    var body: some View {
        let on = m.bools["BackupBeforeEverySave"] == true
        VStack(alignment: .leading, spacing: 12) {
            Toggle(L("Save database immediately after any change"), isOn: m.bool("SaveImmediately"))
                .disabled(!m.dbEditable)
                .help(L("If unchecked, you will be prompted to save changes upon exiting AgentBroker."))
            GroupBox(L("Intermediate Backups")) {
                VStack(alignment: .leading, spacing: 10) {
                    Toggle(L("Create intermediate backups (.ibak) before saving"), isOn: m.bool("BackupBeforeEverySave"))
                        .help(L("If enabled, a 'snapshot' will be taken before every save, named as specified below."))
                    GroupBox(L("Backup Name")) {
                        VStack(alignment: .leading, spacing: 8) {
                            Text(L("Base:"))
                            Picker("", selection: $m.backupPrefixOther) {
                                Text(L("Database name")).tag(false)
                                HStack {
                                    Text(L("Other:"))
                                    TextField("", text: m.string("BackupPrefixValue")).disabled(!m.backupPrefixOther).frame(width: 220)
                                }.tag(true)
                            }
                            .pickerStyle(.radioGroup).labelsHidden()
                            Divider()
                            HStack {
                                Text(L("Suffix:"))
                                Picker("", selection: m.int("BackupSuffix")) {
                                    Text(L("None")).tag(0)
                                    Text(L("YYYYMMDD_HHMMSS")).tag(1)
                                    Text(String(format: L("Incremented Number [%d-%d]"), 1, 999)).tag(2)
                                }
                                .labelsHidden().frame(width: 230)
                                Text(L("Max.")).padding(.leading, 8)
                                NumberField(value: m.int("BackupMaxIncremented"), range: OptionsModel.intRange("BackupMaxIncremented"))
                                    .disabled(m.ints["BackupSuffix"] != 2)
                            }
                            HStack {
                                Text(L("Example:")).foregroundStyle(.secondary)
                                Text(m.backupExample).textSelection(.enabled)
                            }
                        }
                        .padding(6).frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .disabled(!on)
                    GroupBox(L("Backup Directory")) {
                        VStack(alignment: .leading, spacing: 8) {
                            Picker("", selection: $m.backupDirOther) {
                                Text(L("Same as database's")).tag(false)
                                HStack {
                                    Text(L("Other:"))
                                    TextField("", text: m.string("BackupDir")).disabled(!m.backupDirOther).frame(width: 260)
                                    Button(L("Browse")) {
                                        if let p = chooseFolder(L("Select Location for Intermediate Backups"), start: m.strings["BackupDir"] ?? "") {
                                            m.strings["BackupDir"] = p
                                        }
                                    }.disabled(!m.backupDirOther)
                                }.tag(true)
                            }
                            .pickerStyle(.radioGroup).labelsHidden()
                            if m.backupDirOther, m.expandedBackupDir != (m.strings["BackupDir"] ?? "") {
                                Text(m.expandedBackupDir).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                        .padding(6).frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .disabled(!on)
                }
                .padding(6).frame(maxWidth: .infinity, alignment: .leading)
            }
            GroupBox(L("Safety Archive")) {
                VStack(alignment: .leading, spacing: 6) {
                    Text(L("In addition, a copy of the database is always kept before each save, whatever the settings above. Recent saves and one copy per day are kept."))
                        .font(.callout).fixedSize(horizontal: false, vertical: true)
                    HStack {
                        Text(BackupPolicy.defaultSafetyArchive.path).font(.caption).foregroundStyle(.secondary)
                            .lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                        Spacer()
                        Button(L("Show in Finder")) {
                            let dir = BackupPolicy.defaultSafetyArchive
                            try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
                            NSWorkspace.shared.activateFileViewerSelecting([dir])
                        }
                    }
                }
                .padding(6).frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }
}

// MARK: - Display (IDD_PS_DISPLAY)

struct DisplayTab: View {
    @ObservedObject var m: OptionsModel
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Toggle(L("Always keep AgentBroker on top"), isOn: m.bool("AlwaysOnTop"))
            Toggle(L("Show Username in Tree View"), isOn: Binding(get: { m.bools["ShowUsernameInTree"] == true }, set: {
                m.bools["ShowUsernameInTree"] = $0; if !$0 { m.bools["ShowPasswordInTree"] = false }
            })).disabled(!m.dbEditable)
            Toggle(L("Show Password in Tree View"), isOn: m.bool("ShowPasswordInTree"))
                .disabled(!m.dbEditable || m.bools["ShowUsernameInTree"] != true)
            Toggle(L("Show Password in Add & Edit"), isOn: m.bool("ShowPWDefault")).disabled(!m.dbEditable)
            Toggle(L("Show Notes in Edit"), isOn: m.bool("ShowNotesDefault")).disabled(!m.dbEditable)
            Toggle(L("Show Notes as ToolTips in Tree & List views"), isOn: m.bool("ShowNotesAsToolTipsInViews"))
            Toggle(L("Word Wrap Notes in Add & Edit"), isOn: m.bool("NotesWordWrap"))
            Toggle(L("Show grid lines in List View"), isOn: m.bool("ListViewGridLines"))
            Toggle(L("Put Groups first in Tree View"), isOn: m.bool("ExplorerTypeTree"))
            Toggle(L("Highlight changed entries"), isOn: m.bool("HighlightChanges"))
            HStack {
                Text(L("Display Mode:"))
                Picker("", selection: m.int("DisplayMode")) {
                    Text(L("System (default)")).tag(0)
                    Text(L("Light")).tag(1)
                    Text(L("Dark")).tag(2)
                }.labelsHidden().frame(width: 180)
            }
            HStack {
                Toggle(L("Warn"), isOn: m.bool("PreExpiryWarn"))
                NumberField(value: m.int("PreExpiryWarnDays"), range: OptionsModel.intRange("PreExpiryWarnDays"), width: 40)
                    .disabled(m.bools["PreExpiryWarn"] != true)
                Text(L("days before passwords expire"))
            }
            GroupBox(L("Initial Tree View")) {
                Picker("", selection: m.int("TreeDisplayStatusAtOpen")) {
                    Text(L("Fully collapsed")).tag(0)
                    Text(L("Fully expanded")).tag(1)
                    Text(L("Same as when last saved")).tag(2)
                }
                .pickerStyle(.radioGroup).labelsHidden()
                .padding(6).frame(maxWidth: .infinity, alignment: .leading)
            }
            .disabled(!m.dbEditable)
            GroupBox(L("Window Transparency")) {
                VStack(alignment: .leading) {
                    Toggle(L("Enable Transparency"), isOn: m.bool("EnableWindowTransparency"))
                    HStack {
                        Text(L("Opaque")).font(.caption)
                        Slider(value: Binding(get: { Double(m.ints["WindowTransparency"] ?? 0) }, set: { m.ints["WindowTransparency"] = Int($0.rounded()) }),
                               in: 0...Double(OptionsModel.intRange("WindowTransparency").upperBound), step: 5)
                            .frame(width: 220)
                        Text("\(m.ints["WindowTransparency"] ?? 0)%").font(.caption).monospacedDigit().frame(width: 40, alignment: .leading)
                    }
                    .disabled(m.bools["EnableWindowTransparency"] != true)
                    .help(L("This is the percentage of Window transparency. 0% means normal fully opaque and 100% is totally transparent and invisible. Values greater than 50% are not supported. Note: This only applies to the main dialog window."))
                }
                .padding(6).frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }
}

// MARK: - Misc (IDD_PS_MISC)

struct MiscTab: View {
    @ObservedObject var m: OptionsModel

    /// IDSC_DCA* in the combo's (sorted) order, with PWSprefs values.
    static let dcaChoices: [(Int, String)] = [
        (2, L("Autotype")), (3, L("Browse to URL")), (7, L("Browse to URL + Autotype")), (4, L("Copy notes to clipboard")),
        (0, L("Copy password to clipboard")), (6, L("Copy password to clipboard, minimize")), (5, L("Copy username to clipboard")),
        (8, L("Run Command")), (9, L("Send Email")), (1, L("View/Edit selected entry")),
    ].sorted { $0.1.localizedCompare($1.1) == .orderedAscending }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Toggle(L("Confirm deletion of items"), isOn: m.inverse("deletequestion"))
            Toggle(L("Record last access times"), isOn: m.bool("MaintainDateTimeStamps")).disabled(!m.dbEditable)
                .help(L("Writes the database when an entry was accessed, unless in read-only mode."))
            Toggle(L("Escape key closes application"), isOn: m.bool("EscExits"))
            Grid(alignment: .leading, horizontalSpacing: 8, verticalSpacing: 6) {
                GridRow {
                    Text(L("Double-Click Action:")).gridColumnAlignment(.trailing)
                    dcaPicker("DoubleClickAction")
                }
                GridRow {
                    Text(L("Shift Double-Click Action:"))
                    dcaPicker("ShiftDoubleClickAction")
                }
            }
            GroupBox(L("Autotype")) {
                Grid(alignment: .leading, horizontalSpacing: 8, verticalSpacing: 6) {
                    GridRow { Toggle(L("Minimize after Autotype"), isOn: m.bool("MinimizeOnAutotype")).gridCellColumns(2) }
                    GridRow {
                        Text(L("Default Autotype string:"))
                        TextField("", text: m.string("DefaultAutotypeString")).frame(width: 200).disabled(!m.dbEditable)
                    }
                    GridRow {
                        Text(L("Default Autotype delay (mS):"))
                        NumberField(value: m.int("DefaultAutotypeDelay"), range: OptionsModel.intRange("DefaultAutotypeDelay"), width: 64)
                    }
                }
                .padding(6).frame(maxWidth: .infinity, alignment: .leading)
            }
            GroupBox(L("Default Username")) {
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Toggle(L("Use"), isOn: m.bool("UseDefaultUser")).disabled(!m.dbEditable)
                        TextField("", text: m.string("DefaultUsername")).frame(width: 180)
                            .disabled(!m.dbEditable || m.bools["UseDefaultUser"] != true)
                        Text(L("as default username")).foregroundStyle(m.bools["UseDefaultUser"] == true ? .primary : .secondary)
                    }
                    Toggle(L("Prompt user for default username"), isOn: m.bool("QuerySetDef"))
                        .disabled(m.bools["UseDefaultUser"] == true)
                }
                .padding(6).frame(maxWidth: .infinity, alignment: .leading)
            }
            programBox(L("Alternate Browser"), path: "AltBrowser", params: "AltBrowserCmdLineParms",
                       paramsLabel: L("Browser Command Line parameters:"))
            programBox(L("Alternate Notes Text Editor"), path: "AltNotesEditor", params: "AltNotesEditorCmdLineParms",
                       paramsLabel: L("Editor Command Line parameters:"))
                .help(L("Specify a program for editing an entry's Notes field via the right-click context menu during Add/Edit. You can specify command line options to the external editor via the external  editor command line parameters field. Do not enclose this value in single or double quotes unless your chosen external editor requires them."))
        }
    }

    func dcaPicker(_ k: String) -> some View {
        Picker("", selection: m.int(k)) {
            ForEach(Self.dcaChoices, id: \.0) { Text($0.1).tag($0.0) }
        }.labelsHidden().frame(width: 280)
    }

    func programBox(_ title: String, path: String, params: String, paramsLabel: String) -> some View {
        GroupBox(title) {
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    TextField("", text: m.string(path))
                    Button(L("Browse")) { if let p = chooseProgram(start: m.strings[path] ?? "") { m.strings[path] = p } }
                }
                HStack {
                    Text(paramsLabel)
                    TextField("", text: m.string(params))
                }
            }
            .padding(6).frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

// MARK: - Password History (IDD_PS_PASSWORDHISTORY)

struct PasswordHistoryTab: View {
    @ObservedObject var m: OptionsModel
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Toggle(L("Save"), isOn: m.bool("SavePasswordHistory")).disabled(!m.dbEditable)
                NumberField(value: m.int("NumPWHistoryDefault"), range: OptionsModel.intRange("NumPWHistoryDefault"), width: 44)
                    .disabled(!m.dbEditable || (m.bools["SavePasswordHistory"] != true && m.pwhAction != 2 && m.pwhAction != 3))
                Text(L("previous passwords per entry"))
            }
            HStack {
                Text(L("Default password expiration (days)"))
                NumberField(value: m.int("DefaultExpiryDays"), range: OptionsModel.intRange("DefaultExpiryDays"), width: 56)
            }
            GroupBox(L("Manage password history of current entries")) {
                VStack(alignment: .leading, spacing: 8) {
                    Picker("", selection: $m.pwhAction) {
                        Text(L("No change")).tag(0)
                        Text(L("Stop saving previous passwords")).tag(PasswordHistoryUpdate.stopSaving.rawValue)
                            .help(L("Stop saving password history for all entries.\n\nSaved histories will not be removed, but changed passwords will no longer be added."))
                        Text(L("Start saving previous passwords")).tag(PasswordHistoryUpdate.startSaving.rawValue)
                            .help(L("Start saving password history for all entries, to the above number of entries."))
                        Text(L("Set maximum number of passwords saved to above value")).tag(PasswordHistoryUpdate.setMaximum.rawValue)
                            .help(L("Update the maximum number of saved passwords per entry."))
                        Text(L("Clear password history for ALL entries")).tag(PasswordHistoryUpdate.clearAll.rawValue)
                            .help(L("Remove all saved passwords for entries and stop saving password change history in all entries."))
                    }
                    .pickerStyle(.radioGroup).labelsHidden()
                    Text(L("Changes to existing entries will be applied on pressing OK.")).font(.callout).foregroundStyle(.secondary)
                    Toggle(L("Apply these changes to Protected Entries (if required)."), isOn: $m.pwhIncludeProtected)
                        .disabled(m.pwhAction == 0)
                        .padding(.leading, 16)
                }
                .padding(6).frame(maxWidth: .infinity, alignment: .leading)
            }
            .disabled(!m.dbEditable)
        }
    }
}

// MARK: - Security (IDD_PS_SECURITY)

struct SecurityTab: View {
    @ObservedObject var m: OptionsModel
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Toggle(L("Clear clipboard upon minimize"), isOn: m.bool("ClearClipboardOnMinimize"))
            Toggle(L("Clear clipboard upon exit"), isOn: m.bool("ClearClipboardOnExit"))
            Toggle(L("Exclude from clipboard history"), isOn: m.bool("ExcludeFromClipboardHistory")).disabled(!m.dbEditable)
            Toggle(L("Confirm copy of password to clipboard"), isOn: m.inverse("dontaskquestion"))
            Toggle(L("'Browse to URL' copies password to clipboard"), isOn: m.bool("CopyPasswordWhenBrowseToURL")).disabled(!m.dbEditable)
            Toggle(L("Exclude from screen capture"), isOn: m.bool("ExcludeFromScreenCapture")).disabled(!m.dbEditable)
                .help(L("Hide AgentBroker from screen capture and related apps."))
            GroupBox(L("Lock password database")) {
                VStack(alignment: .leading, spacing: 6) {
                    Toggle(L("On minimize"), isOn: m.bool("DatabaseClear"))
                    Toggle(L("On screen lock or sleep"), isOn: m.bool("LockOnWindowLock"))
                    HStack {
                        Toggle(L("After"), isOn: m.bool("LockDBOnIdleTimeout")).disabled(!m.dbEditable)
                        NumberField(value: m.int("IdleTimeout"), range: OptionsModel.intRange("IdleTimeout"), width: 44)
                            .disabled(!m.dbEditable || m.bools["LockDBOnIdleTimeout"] != true)
                        Text(L("minutes idle"))
                    }
                }
                .help(L("Locking clears the memory but excludes undo and redo information that can still be used on unlocking of the database."))
                .padding(6).frame(maxWidth: .infinity, alignment: .leading)
            }
            GroupBox(L("Unlock Difficulty")) {
                VStack(alignment: .leading, spacing: 4) {
                    Slider(value: Binding(get: { Double(m.unlockLevel) }, set: { m.unlockLevel = Int($0.rounded()) }),
                           in: 0...Double(HashIters.maxUnlockDifficulty), step: 1)
                        .frame(width: 320)
                    HStack {
                        Text(L("Standard")).font(.caption)
                        Spacer()
                        Text(L("Maximum")).font(.caption)
                    }.frame(width: 320)
                    Text(String(format: L("%@ hash iterations"), NumberFormatter.localizedString(
                        from: NSNumber(value: m.session.map { HashIters.iterations(forUnlockDifficulty: m.unlockLevel, current: $0.db.iterations) }
                                        ?? HashIters.iterations(forUnlockDifficulty: m.unlockLevel)), number: .decimal)))
                        .font(.caption).foregroundStyle(.secondary)
                }
                .padding(6).frame(maxWidth: .infinity, alignment: .leading)
            }
            .disabled(!m.dbEditable)
        }
    }
}

// MARK: - Shortcuts (IDD_PS_SHORTCUTS)

struct ShortcutsTab: View {
    @ObservedObject var m: OptionsModel
    @State private var selection: String?

    struct EntryShortcut: Identifiable { let id: UUID; let shortcut: String; let entry: String }

    var entryShortcuts: [EntryShortcut] {
        guard let s = m.session, !s.isLocked else { return [] }
        return s.db.entries.compactMap { e in
            guard let d = e.raw(FieldType.kbShortcut), d.count >= 3 else { return nil }
            let b = Array(d)
            let vk = Int(b[0]) | Int(b[1]) << 8, mods = b[2]
            guard vk != 0 else { return nil }
            var t = ""
            if mods & 0x02 != 0 { t += "⌃" }
            if mods & 0x01 != 0 { t += "⌥" }
            if mods & 0x04 != 0 { t += "⇧" }
            if mods & 0x40 != 0 || mods & 0x20 != 0 { t += "⌘" }
            switch vk {
            case 0x30...0x39, 0x41...0x5a: t += String(UnicodeScalar(UInt8(vk)))
            case 0x70...0x87: t += "F\(vk - 0x6f)"
            default: t += String(format: "VK %02X", vk)
            }
            let name = [e.group, e.title, e.username].map { "«\($0)»" }.joined(separator: " ")
            return EntryShortcut(id: e.uuid, shortcut: t, entry: name)
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(L("Application Hotkey")).font(.headline)
            HStack {
                Toggle(L("Enable"), isOn: m.bool("HotKeyEnabled"))
                ShortcutRecorder(display: GlobalHotKey.display(m.hotKey)) { e in
                    guard let e else { m.hotKey = 0; return }
                    if let v = GlobalHotKey.encode(e) { m.hotKey = v } else { NSSound.beep() }
                }
                .disabled(m.bools["HotKeyEnabled"] != true)
            }
            .padding(.leading, 12)
            Text(L("Quick Find")).font(.headline)
            QuickFindShortcutRow().padding(.leading, 12)
            Text(L("Program Shortcuts")).font(.headline)
            Table(m.shortcutRows, selection: $selection) {
                TableColumn(L("Menu Item")) { r in
                    Text(r.title).fontWeight(r.isModified ? .semibold : .regular)
                }
                TableColumn(L("Shortcut")) { r in
                    ShortcutRecorder(display: r.shortcut.display) { e in record(e, for: r.id) }
                }
                .width(120)
            }
            .contextMenu(forSelectionType: String.self) { ids in
                Button(L("Reset Shortcut")) { for id in ids { reset(id) } }
                Button(L("Remove Shortcut")) { for id in ids { set(.none, for: id) } }
            }
            .frame(height: 220)
            HStack {
                Spacer()
                Button(L("Reset All Program Shortcuts")) {
                    for i in m.shortcutRows.indices { m.shortcutRows[i].shortcut = m.shortcutRows[i].defaultShortcut }
                }
                Spacer()
            }
            Text(L("Database Entry Shortcuts")).font(.headline)
            Table(entryShortcuts) {
                TableColumn(L("Shortcut"), value: \.shortcut).width(100)
                TableColumn(L("Entry"), value: \.entry)
            }
            .frame(height: 110)
        }
    }

    private func reset(_ id: String) {
        if let i = m.shortcutRows.firstIndex(where: { $0.id == id }) { m.shortcutRows[i].shortcut = m.shortcutRows[i].defaultShortcut }
    }

    private func set(_ s: MenuShortcuts.Shortcut, for id: String) {
        if let i = m.shortcutRows.firstIndex(where: { $0.id == id }) { m.shortcutRows[i].shortcut = s }
    }

    private func record(_ e: NSEvent?, for id: String) {
        guard let e else { set(.none, for: id); return }
        guard let s = MenuShortcuts.shortcut(from: e) else { NSSound.beep(); return }
        if MenuShortcuts.reserved.contains(s) {
            Alerts.error(String(format: L("%@ is reserved by macOS."), s.display)); return
        }
        if let other = m.shortcutRows.first(where: { $0.id != id && $0.shortcut == s }) {
            guard Alerts.confirm(String(format: L("%@ is already used by %@."), s.display, other.title),
                                 info: L("Use it for this item and remove it from the other one?"), ok: L("Reassign")) else { return }
            set(.none, for: other.id)
        }
        set(s, for: id)
    }
}

// MARK: - System (IDD_PS_SYSTEM)

struct SystemTab: View {
    @ObservedObject var m: OptionsModel
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            GroupBox(L("Menu Bar")) {
                VStack(alignment: .leading, spacing: 6) {
                    Toggle(L("Put icon in menu bar"), isOn: m.bool("UseSystemTray"))
                    HStack {
                        Text(L("Remember last"))
                        NumberField(value: m.int("MaxREItems"), range: OptionsModel.intRange("MaxREItems"), width: 36)
                        Text(L("used entries in menu bar menu."))
                    }
                    .disabled(m.bools["UseSystemTray"] != true)
                    Toggle(L("Hide menu bar icon (Hot Key MUST be active)"), isOn: m.bool("HideSystemTray"))
                        .disabled(m.bools["UseSystemTray"] != true)
                    Toggle(L("Start AgentBroker at Login"), isOn: $m.startAtLogin)
                    Toggle(L("Start hidden in the menu bar (open databases from its menu)"), isOn: m.bool("StartHidden"))
                        .disabled(m.bools["UseSystemTray"] != true)
                }
                .padding(6).frame(maxWidth: .infinity, alignment: .leading)
            }
            GroupBox(L("Recent Password Safe Databases")) {
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text(L("Remember last"))
                        NumberField(value: m.int("maxmruitems"), range: OptionsModel.intRange("maxmruitems"), width: 36)
                        Text(L("databases."))
                    }
                    Toggle(L("Recent Databases on File Menu rather than as a sub-menu."), isOn: m.bool("MRUOnFileMenu"))
                        .disabled(m.ints["maxmruitems"] == 0)
                }
                .padding(6).frame(maxWidth: .infinity, alignment: .leading)
            }
            Toggle(L("Reopen all databases that were open when AgentBroker quit"), isOn: m.bool("ReopenAllDatabases"))
            GroupBox(L("Updates")) {
                VStack(alignment: .leading, spacing: 6) {
                    Toggle(L("Check for new versions (once a day, from GitHub)"), isOn: m.bool("CheckForUpdates"))
                    Toggle(L("Download and install updates automatically"), isOn: m.bool("AutoInstallUpdates"))
                        .disabled(m.bools["CheckForUpdates"] != true)
                    Text(L("Updates are only installed if they are signed by the same developer and notarised by Apple. You can also choose AgentBroker › Check for Updates… at any time."))
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                .padding(6).frame(maxWidth: .infinity, alignment: .leading)
            }
            Toggle(L("Open database read-only by default"), isOn: m.bool("DefaultOpenRO"))
        }
    }
}


/// Quick Find's shortcut (applies at once; not part of the upstream preference set).
struct QuickFindShortcutRow: View {
    @State private var enabled = GlobalHotKey.quickFindEnabled
    @State private var key = GlobalHotKey.quickFindKey
    var body: some View {
        HStack {
            Toggle(L("Enable"), isOn: $enabled).onChange(of: enabled) { GlobalHotKey.quickFindEnabled = enabled }
            ShortcutRecorder(display: GlobalHotKey.display(key)) { e in
                guard let e else { key = GlobalHotKey.quickFindDefault; GlobalHotKey.quickFindKey = key; return }
                if let v = GlobalHotKey.encode(e) { key = v; GlobalHotKey.quickFindKey = v } else { NSSound.beep() }
            }
            .disabled(!enabled)
            Text(L("Search open databases from anywhere and copy a username, password or code.")).font(.caption).foregroundStyle(.secondary)
        }
    }
}
