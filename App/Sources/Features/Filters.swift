import AppKit
import Combine
import SwiftUI
import UniformTypeIdentifiers
import PasswordSafeCore

// MARK: - Active filter (per session)

/// The filter applied to each open database (Windows DboxMain m_currentfilter /
/// m_bFilterActive). The ActiveFilterName database preference records which
/// one is applied, and it is re-applied when the database is next opened.
@MainActor final class ActiveFilter {
    static let shared = ActiveFilter()

    final class State {
        weak var session: DatabaseSession?
        /// The current filter (applied or not) and its pool.
        var current: DisplayFilter?
        var currentPool: FilterPool = .database
        var applied = false
        /// Session, imported and autoload pools (database filters live in HDR_FILTERS).
        var other = FilterCollection()
        /// UUIDs present at the last save, to tell "added" from "modified".
        var savedUUIDs: Set<UUID> = []
        var cancellable: AnyCancellable?
        init(session: DatabaseSession) { self.session = session }
    }

    private var states: [ObjectIdentifier: State] = [:]

    func state(for s: DatabaseSession) -> State {
        states = states.filter { $0.value.session != nil }
        if let st = states[ObjectIdentifier(s)] { return st }
        let st = State(session: s)
        st.savedUUIDs = Set(s.db.entries.map(\.uuid))
        st.cancellable = s.changed.sink { [weak st, weak s] in
            guard let st, let s, !s.isDirty, !s.isLocked else { return }
            st.savedUUIDs = Set(s.db.entries.map(\.uuid))
        }
        // Re-apply the filter that was active when the database was saved.
        let name = s.prefs.string("ActiveFilterName")
        if !name.isEmpty, let f = (FilterXML.databaseFilters(s.db) ?? []).first(where: { $0.name == name }), f.isActive {
            st.current = f; st.currentPool = .database; st.applied = true
        }
        states[ObjectIdentifier(s)] = st
        return st
    }

    /// The session of the frontmost database window.
    var currentSession: DatabaseSession? {
        if let wc = NSApp.mainWindow?.windowController as? MainWindowController { return wc.session }
        if let wc = NSApp.keyWindow?.sheetParent?.windowController as? MainWindowController { return wc.session }
        return AppController.shared.windows.first?.session
    }

    var isActive: Bool { currentSession.map(isActive(for:)) ?? false }

    func isActive(for s: DatabaseSession) -> Bool {
        let st = state(for: s)
        return st.applied && (st.current?.isActive ?? false)
    }

    func entryStatus(_ e: Entry, in s: DatabaseSession) -> EntryStatus {
        guard s.changedSinceSave.contains(e.uuid) else { return .clean }
        return state(for: s).savedUUIDs.contains(e.uuid) ? .modified : .added
    }

    func context(for s: DatabaseSession) -> FilterEvaluator.Context {
        FilterEvaluator.Context(db: s.db, now: Date(), status: { [weak self, weak s] e in
            guard let self, let s else { return .clean }
            return self.entryStatus(e, in: s)
        }, defaultDCA: AppPrefs.shared.int("DoubleClickAction"), defaultShiftDCA: AppPrefs.shared.int("ShiftDoubleClickAction"))
    }

    func predicate(for s: DatabaseSession) -> ((Entry) -> Bool)? {
        guard !s.isLocked, isActive(for: s), let f = state(for: s).current else { return nil }
        let ev = FilterEvaluator(f)
        let ctx = context(for: s)
        return { ev.passes($0, ctx) }
    }

    /// Empty groups that pass the active filter (upstream shows empty groups only when
    /// the filter's group criteria allow them).
    func emptyGroupPredicate(for s: DatabaseSession) -> ((String) -> Bool)? {
        guard !s.isLocked, isActive(for: s), let f = state(for: s).current else { return nil }
        let ev = FilterEvaluator(f)
        return { ev.passesEmptyGroup($0) }
    }

    /// Makes `filter` current and applies it (ApplyFilter(true)).
    func apply(_ filter: DisplayFilter, pool: FilterPool, for s: DatabaseSession) {
        let st = state(for: s)
        st.current = filter; st.currentPool = pool
        st.applied = filter.isActive
        rememberName(st.applied ? filter.name : "", in: s)
        reloadWindows(for: s)
    }

    /// Sets the current filter without changing whether it is applied.
    func setCurrent(_ filter: DisplayFilter?, pool: FilterPool, for s: DatabaseSession) {
        let st = state(for: s)
        st.current = filter; st.currentPool = pool
        if filter?.isActive != true, st.applied { st.applied = false; rememberName("", in: s) }
        reloadWindows(for: s)
    }

    func clear() { if let s = currentSession { clear(for: s) } }

    func clear(for s: DatabaseSession) {
        let st = state(for: s)
        guard st.applied else { return }
        st.applied = false
        rememberName("", in: s)
    }

    /// View › Filters › Apply: toggles the current filter; with none, opens Manage Filters.
    func toggle() {
        guard let s = currentSession else { return }
        let st = state(for: s)
        guard let f = st.current, f.isActive || st.applied else {
            if let wc = AppController.shared.windows.first(where: { $0.session === s }), let w = wc.window {
                FiltersPanel.present(on: w, owner: wc)
            }
            return
        }
        st.applied.toggle()
        rememberName(st.applied ? f.name : "", in: s)
    }

    private func rememberName(_ name: String, in s: DatabaseSession) {
        guard !s.isReadOnly, !s.isLocked, s.prefs.string("ActiveFilterName") != name else { return }
        // Remembered with the next save; applying a filter isn't an edit.
        s.touchSilently(markDirty: false) { db in var p = db.preferences; p.set("ActiveFilterName", name); db.preferences = p }
    }

    func reloadWindows(for s: DatabaseSession) {
        for wc in AppController.shared.windows where wc.session === s { wc.reload() }
    }
}

// MARK: - Labels and descriptions

enum FilterText {
    static func dcaName(_ v: Int) -> String {
        switch v {
        case 0: L("Copy password to clipboard"); case 1: L("View/Edit selected entry"); case 2: L("Autotype")
        case 3: L("Browse to URL"); case 4: L("Copy notes to clipboard"); case 5: L("Copy username to clipboard")
        case 6: L("Copy password to clipboard, minimize"); case 7: L("Browse to URL + Autotype"); case 8: L("Run Command")
        case 9: L("Send Email"); default: ""
        }
    }

    static func fieldName(_ f: FilterFieldType) -> String {
        switch f {
        case .group: L("Group"); case .title: L("Title"); case .groupTitle: L("Group/Title"); case .user: L("Username")
        case .password: L("Password"); case .twoFactorKey: L("Authentication Secret"); case .notes: L("Notes")
        case .customText: L("Custom Fields"); case .url: L("URL"); case .autotype: L("AutoType"); case .runCommand: L("Run Command")
        case .dca: L("Double-Click Action"); case .shiftDCA: L("Shift+Double-Click Action"); case .email: L("E-mail")
        case .symbols: L("Symbols"); case .policyName: L("Password Policy Name"); case .protected: L("Protected")
        case .ctime: L("Created Time"); case .atime: L("Last Access Time"); case .pmtime: L("Password Modified Time")
        case .xtime: L("Password Expiry Date"); case .xtimeInterval: L("Password Expiry Interval"); case .rmtime: L("Record Modified Time")
        case .pwHistory: L("Password History") + " -->"; case .policy: L("Password Policy") + " -->"
        case .attachment: L("Attachment") + " -->"
        case .passwordLength: L("Password Length"); case .kbShortcut: L("Keyboard Shortcut")
        case .entryType: L("Entry type"); case .entryStatus: L("Entry status"); case .entrySize: L("Entry size")
        case .unknownFields: L("Unknown fields")
        case .historyPresent, .policyPresent: L("Field present"); case .historyActive: L("Field active")
        case .historyNumber: L("Number stored"); case .historyMaximum: L("Maximum number stored")
        case .historyChangeDate: L("Change Date"); case .historyPasswords: L("Previous Passwords")
        case .policyLength: L("Password length"); case .policyLowercase: L("Minimum lowercase characters")
        case .policyUppercase: L("Minimum uppercase characters"); case .policyDigits: L("Minimum digits")
        case .policySymbols: L("Minimum symbols"); case .policyHexadecimal: L("Hexadecimal characters")
        case .policyEasyVision: L("Easyvision characters"); case .policyPronounceable: L("Pronounceable passwords")
        case .attPresent: L("Attachment"); case .attTitle: L("Title"); case .attCTime: L("Date added")
        case .attMediaType: L("Media Type"); case .attFileName: L("File Name"); case .attFilePath: L("File Path")
        case .attFileCTime: L("File Creation Date"); case .attFileMTime: L("File Last Modified Date"); case .attFileATime: L("File Last Accessed date")
        case .invalid: L("Click here to pick field")
        }
    }

    /// Field choices per filter part (PWFilterLC); nil marks a separator.
    static func fields(_ part: FilterFieldType.Part, attachments: Bool) -> [FilterFieldType?] {
        switch part {
        case .main:
            var f: [FilterFieldType?] = [.group, .title, .groupTitle, .user, .password, .twoFactorKey, .notes, .customText, .url, .autotype,
                                         .runCommand, .dca, .shiftDCA, .email, .symbols, .policyName, .protected, .ctime, .atime, .pmtime,
                                         .xtime, .xtimeInterval, .rmtime, .passwordLength, .kbShortcut, nil,
                                         .entryType, .entryStatus, .entrySize, .unknownFields, nil, .pwHistory, .policy]
            if attachments { f.append(.attachment) }
            return f
        case .history: return [.historyPresent, .historyActive, .historyNumber, .historyMaximum, .historyChangeDate, .historyPasswords]
        case .policy: return [.policyPresent, .policyLength, .policyLowercase, .policyUppercase, .policyDigits, .policySymbols,
                              .policyHexadecimal, .policyEasyVision, .policyPronounceable]
        case .attachment: return [.attPresent, .attTitle, .attCTime, .attMediaType, .attFileName, .attFilePath,
                                  .attFileCTime, .attFileMTime, .attFileATime]
        }
    }

    /// Fields that also offer "is present" / "is not present" (bAddPresent).
    static func addsPresent(_ f: FilterFieldType) -> Bool {
        [.group, .user, .notes, .customText, .url, .autotype, .runCommand, .email, .symbols, .policyName, .twoFactorKey,
         .ctime, .pmtime, .atime, .xtime, .rmtime, .xtimeInterval, .attTitle, .attFilePath,
         .attCTime, .attFileCTime, .attFileMTime, .attFileATime].contains(f)
    }

    static func rules(for f: FilterFieldType) -> [PWSMatchRule] {
        let present: [PWSMatchRule] = addsPresent(f) ? [.present, .notPresent] : []
        switch f.matchType {
        case .string, .mediaType: return present + PWSMatchRule.stringRules
        case .password: return PWSMatchRule.stringRules + (f == .password ? [.expired, .willExpire] : [])
        case .integer, .entrySize: return present + [.equals, .notEqual, .lessThan, .lessOrEqual, .greaterThan, .greaterOrEqual, .between]
        case .date: return present + [.equals, .notEqual, .before, .after, .between]
        case .bool:
            switch f {
            case .protected: return [.is, .isNot]
            case .historyActive: return [.active, .inactive]
            case .policyEasyVision, .policyPronounceable, .policyHexadecimal: return [.set, .notSet]
            default: return [.present, .notPresent]
            }
        case .entryType, .entryStatus, .dca, .shiftDCA: return [.is, .isNot] + (f.matchType == .dca || f.matchType == .shiftDCA ? [.present, .notPresent] : [])
        default: return []
        }
    }

    static func date(_ t: Int64) -> String {
        let f = DateFormatter(); f.dateStyle = .short; f.timeStyle = .none
        return f.string(from: Date(timeIntervalSince1970: TimeInterval(t)))
    }

    /// PWSFilters::GetFilterDescription.
    static func criteria(_ r: FilterRow) -> String {
        switch r.matchType {
        case .pwHistory: return L("See Password History filters")
        case .policy: return L("See Password Policy filters")
        case .attachment: return L("See Attachment filters")
        default: break
        }
        guard r.rule != .invalid else { return L("No criteria defined") }
        let rule = L(r.rule.label)
        let cs = L(r.caseSensitive ? "(case sensitive)" : "(case insensitive)")
        switch r.matchType {
        case .password where r.rule == .expired: return rule
        case .password where r.rule == .willExpire: return rule + " " + String(format: L("within %d day(s)"), r.num1)
        case .password, .string, .mediaType:
            if r.rule == .present || r.rule == .notPresent { return rule }
            let d = r.string.contains(" ") ? "'" : ""
            return "\(rule) \(d)\(r.string)\(d) \(cs)"
        case .integer, .entrySize, .date:
            if r.rule == .present || r.rule == .notPresent { return rule }
            let shift = r.matchType == .entrySize ? max(r.unit, 0) * 10 : 0
            func v(_ n: Int, _ t: Int64) -> String { r.matchType == .date && r.dateType == 0 ? date(t) : String(n >> shift) }
            var s = r.rule == .between ? "\(rule) \(v(r.num1, r.date1)) \(L("and")) \(v(r.num2, r.date2))" : "\(rule) \(v(r.num1, r.date1))"
            if r.matchType == .date && r.dateType == 1 { s += " " + L("relative") }
            if r.matchType == .entrySize { s += [" B", " KB", " MB"][min(max(r.unit, 0), 2)] }
            return s
        case .bool: return rule
        case .dca, .shiftDCA:
            if r.rule == .present || r.rule == .notPresent { return rule }
            if r.dca == -1 {
                let def = AppPrefs.shared.int(r.matchType == .shiftDCA ? "ShiftDoubleClickAction" : "DoubleClickAction")
                return rule + " " + String(format: L(" Current default (%@)"), dcaName(def)).trimmingCharacters(in: .whitespaces)
            }
            return "\(rule) \(dcaName(r.dca))"
        case .entryType: return "\(rule) \(L(r.entryType?.label ?? ""))"
        case .entryStatus: return "\(rule) \(L(r.entryStatus?.label ?? ""))"
        default: return ""
        }
    }
}

// MARK: - Manage Filters (Windows IDD_MANAGEFILTERS)

@MainActor enum FiltersPanel {
    static func present(on w: NSWindow, owner: MainWindowController) {
        let host = HostedSheet()
        host.setView(ManageFiltersView(session: owner.session) { w.endSheet(host.window!) })
        w.beginSheet(host.window!)
    }
}

struct FilterListItem: Identifiable, Hashable {
    var key: FilterKey
    var filter: DisplayFilter
    var id: FilterKey { key }
    static func == (a: FilterListItem, b: FilterListItem) -> Bool { a.key == b.key }
    func hash(into h: inout Hasher) { h.combine(key) }
}

@MainActor final class ManageFiltersModel: ObservableObject {
    let session: DatabaseSession
    @Published var all = FilterCollection()
    @Published var selection: FilterKey?
    @Published var copyToDB: Set<FilterKey> = []
    @Published var export: Set<FilterKey> = []
    let originalDB: [DisplayFilter]
    let dbFiltersReadable: Bool

    init(session: DatabaseSession) {
        self.session = session
        let st = ActiveFilter.shared.state(for: session)
        let db = FilterXML.databaseFilters(session.db)
        dbFiltersReadable = db != nil
        originalDB = db ?? []
        var c = st.other
        for f in originalDB { c[FilterKey(pool: .database, name: f.name)] = f }
        all = c
    }

    var items: [FilterListItem] { all.items.map { FilterListItem(key: $0.key, filter: $0.filter) } }
    var selected: DisplayFilter? { selection.flatMap { all[$0] } }

    func isApplied(_ k: FilterKey) -> Bool {
        let st = ActiveFilter.shared.state(for: session)
        return st.applied && st.currentPool == k.pool && st.current?.name == k.name
    }

    func toggleApply(_ k: FilterKey) {
        guard let f = all[k] else { return }
        if isApplied(k) { ActiveFilter.shared.clear(for: session) }
        else { ActiveFilter.shared.apply(f, pool: k.pool, for: session) }
        ActiveFilter.shared.reloadWindows(for: session)
        objectWillChange.send()
    }

    func store(_ f: DisplayFilter, as key: FilterKey, replacing old: FilterKey? = nil) {
        let wasApplied = old.map(isApplied) ?? isApplied(key)
        if let old { all[old] = nil }
        all[key] = f
        selection = key
        if wasApplied { ActiveFilter.shared.apply(f, pool: key.pool, for: session) }
        else { ActiveFilter.shared.setCurrent(f, pool: key.pool, for: session) }
    }

    func delete(_ k: FilterKey) {
        if isApplied(k) { ActiveFilter.shared.clear(for: session); ActiveFilter.shared.reloadWindows(for: session) }
        all[k] = nil
        copyToDB.remove(k); export.remove(k)
        if selection == k { selection = nil }
    }

    func copyTicked() {
        for k in copyToDB.sorted() {
            guard let f = all[k] else { continue }
            let dbKey = FilterKey(pool: .database, name: k.name)
            if all[dbKey] != nil && !Alerts.confirm(L("This filter already exists"), info: L("Do you wish to replace it?"), ok: L("Yes")) { continue }
            all[dbKey] = f
            copyToDB.remove(k)
        }
    }

    /// Writes the database pool back (one undoable change) and keeps the other pools.
    func finish() {
        let st = ActiveFilter.shared.state(for: session)
        var other = all
        other.removeAll(in: .database)
        st.other = other
        let db = all.filters(in: .database)
        if dbFiltersReadable && db != originalDB {
            session.perform(L("Manage Filters")) { FilterXML.setDatabaseFilters(db, in: &$0) }
        }
    }

    func importFile(window: NSWindow?) {
        let p = NSOpenPanel()
        p.title = L("Choose an XML File to Import")
        p.allowedContentTypes = [.xml]
        if let u = session.url { p.directoryURL = u.deletingLastPathComponent() }
        guard p.runModal() == .OK, let url = p.url else { return }
        guard let text = try? String(contentsOf: url, encoding: .utf8) else { Alerts.error(L("Can't read file")); return }
        switch FilterXML.parse(text) {
        case .failure(let e): Alerts.error(L("Error importing filters"), info: e.message)
        case .success(let filters):
            for f in filters {
                let k = FilterKey(pool: .imported, name: f.name)
                if all[k] != nil && !Alerts.confirm(String(format: L("Filter %@ already exists in the database, do you wish to replace it with this?"), f.name), ok: L("Yes")) { continue }
                all[k] = f
            }
            Alerts.info(L("Filters successfully imported"))
        }
    }

    func exportFile() {
        var keys = export.sorted()
        if keys.isEmpty, let s = selection { keys = [s] }
        let filters = keys.compactMap { all[$0] }
        guard !filters.isEmpty else { NSSound.beep(); return }
        let p = NSSavePanel()
        p.title = L("Name the XML file")
        p.allowedContentTypes = [.xml]
        p.nameFieldStringValue = (session.url?.deletingPathExtension().lastPathComponent ?? "pwsafe") + ".filters.xml"
        if let u = session.url { p.directoryURL = u.deletingLastPathComponent() }
        guard p.runModal() == .OK, let url = p.url else { return }
        let xml = FilterXML.write(filters, formatted: true, export: FilterXML.ExportInfo(db: session.db, path: session.url?.path ?? ""))
        do { try Data(xml.utf8).write(to: url, options: .atomic); Alerts.info(L("Filters successfully exported")) }
        catch { Alerts.error(String(format: L("Could not open file: %@ for writing."), url.path), info: error.localizedDescription) }
    }

    var hasAttachments: Bool { session.db.entries.contains(where: \.hasAttachment) }
}

struct ManageFiltersView: View {
    @StateObject var model: ManageFiltersModel
    let close: () -> Void
    @State private var editing: EditRequest?

    struct EditRequest: Identifiable { let id = UUID(); var filter: DisplayFilter; var key: FilterKey? }

    init(session: DatabaseSession, close: @escaping () -> Void) {
        _model = StateObject(wrappedValue: ManageFiltersModel(session: session)); self.close = close
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(L("Available Filters:"))
            HStack(alignment: .top) {
                Table(model.items, selection: $model.selection) {
                    TableColumn(L("Name")) { Text($0.filter.name) }
                    TableColumn(L("Source")) { Text(L($0.key.pool.label)) }.width(70)
                    TableColumn(L("Apply")) { i in
                        Toggle("", isOn: Binding(get: { model.isApplied(i.key) }, set: { _ in model.toggleApply(i.key) }))
                            .labelsHidden().disabled(!i.filter.isActive)
                    }.width(44)
                    TableColumn(L("Copy to database")) { i in
                        Toggle("", isOn: Binding(get: { model.copyToDB.contains(i.key) },
                                                 set: { if $0 { model.copyToDB.insert(i.key) } else { model.copyToDB.remove(i.key) } }))
                            .labelsHidden().disabled(i.key.pool == .database || !model.dbFiltersReadable || model.session.isReadOnly)
                    }.width(100)
                    TableColumn(L("Export")) { i in
                        Toggle("", isOn: Binding(get: { model.export.contains(i.key) },
                                                 set: { if $0 { model.export.insert(i.key) } else { model.export.remove(i.key) } })).labelsHidden()
                    }.width(50)
                }
                .frame(minHeight: 160)
                VStack(spacing: 6) {
                    Button(L("New")) { editing = EditRequest(filter: DisplayFilter(name: L("Filter1")), key: nil) }
                    Button(L("Edit")) { if let k = model.selection, let f = model.all[k] { editing = EditRequest(filter: f, key: k) } }
                        .disabled(model.selection == nil || (model.selection?.pool == .database && !model.dbFiltersReadable))
                    Button(L("Copy")) { model.copyTicked() }.disabled(model.copyToDB.isEmpty)
                    Button(L("Delete")) { deleteSelected() }.disabled(model.selection == nil)
                    Button(L("Import")) { model.importFile(window: NSApp.keyWindow) }
                    Button(L("Export")) { model.exportFile() }
                    Spacer()
                    Button(L("Help")) { HelpSupport.open() }
                    Button(L("Close")) { model.finish(); close() }.keyboardShortcut(.defaultAction)
                }.frame(width: 90).buttonStyle(.bordered).controlSize(.regular)
            }
            if !model.dbFiltersReadable {
                Text(L("The filters stored in this database could not be read. They are kept unchanged."))
                    .font(.caption).foregroundStyle(.orange)
            }
            HStack { Text(L("Selected filter details:")); Text(model.selected?.name ?? "").bold() }
            Table(detailRows) {
                TableColumn("#") { Text($0.number) }.width(28)
                TableColumn(L("Active")) { Text($0.active) }.width(50)
                TableColumn(L("And / Or")) { Text($0.logic) }.width(55)
                TableColumn(L("Field")) { Text($0.field) }
                TableColumn(L("Criteria")) { Text($0.criteria) }
            }.frame(minHeight: 140)
        }
        .padding(16)
        .frame(width: 720, height: 520)
        .sheet(item: $editing) { req in
            SetFiltersView(filter: req.filter, hasAttachments: model.hasAttachments, allowApply: true,
                           apply: { f in ActiveFilter.shared.apply(f, pool: req.key?.pool ?? .session, for: model.session) },
                           done: { result in
                               editing = nil
                               guard let f = result else { return }
                               let pool = req.key?.pool ?? .session
                               let key = FilterKey(pool: pool, name: f.name)
                               if key != req.key, model.all[key] != nil,
                                  !Alerts.confirm(L("This filter already exists"), info: L("Do you wish to replace it?"), ok: L("Yes")) { return }
                               model.store(f, as: key, replacing: req.key)
                           })
        }
    }

    func deleteSelected() {
        guard let k = model.selection else { return }
        guard Alerts.confirm(String(format: L("Confirm deletion of the %@ filter %@?"), L(k.pool.label), k.name), ok: L("Delete"), destructive: true) else { return }
        model.delete(k)
    }

    struct DetailRow: Identifiable { let id: Int; let number, active, logic, field, criteria: String }

    var detailRows: [DetailRow] {
        guard let f = model.selected else { return [] }
        var out = [DetailRow]()
        func add(_ rows: [FilterRow], header: String?) {
            if let header, !rows.isEmpty { out.append(DetailRow(id: out.count, number: "", active: "", logic: "", field: header, criteria: "")) }
            for (i, r) in rows.enumerated() where r.complete {
                out.append(DetailRow(id: out.count, number: String(i + 1), active: r.active ? L("Yes") : L("No"),
                                     logic: i == 0 ? "" : L(r.logic == .and ? "And" : "Or"), field: FilterText.fieldName(r.field),
                                     criteria: FilterText.criteria(r)))
            }
        }
        add(f.main, header: nil)
        add(f.history, header: L("Password History Filter"))
        add(f.policy, header: L("Password Policy Filter"))
        add(f.attachment, header: L("Attachment Filter"))
        return out
    }
}

// MARK: - Set Display Filters (Windows IDD_SETFILTERS)

struct SetFiltersView: View {
    @State var filter: DisplayFilter
    let hasAttachments: Bool
    let allowApply: Bool
    let apply: (DisplayFilter) -> Void
    let done: (DisplayFilter?) -> Void
    @State private var message = ""
    @State private var subEditor: FilterFieldType.Part?

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(L("Set Display Filters")).font(.headline)
            HStack { Text(L("Filter name:")); TextField("", text: $filter.name).frame(width: 260) }
            FilterRowsEditor(rows: $filter.main, part: .main, hasAttachments: hasAttachments, openSub: { subEditor = $0 })
                .frame(minHeight: 220)
            if !message.isEmpty { Text(message).foregroundStyle(.red).font(.caption) }
            HStack {
                Button(L("Help")) { HelpSupport.open() }
                Spacer()
                if allowApply { Button(L("Apply")) { if let f = validated() { apply(f) } } }
                Button(L("Cancel")) { done(nil) }.keyboardShortcut(.cancelAction)
                Button(L("OK")) { if let f = validated() { done(f) } }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(16)
        .frame(width: 760, height: 440)
        .sheet(item: Binding(get: { subEditor.map(PartBox.init) }, set: { subEditor = $0?.part })) { box in
            SubFilterSheet(rows: binding(for: box.part), part: box.part) { subEditor = nil; syncSubRows() }
        }
    }

    struct PartBox: Identifiable { let part: FilterFieldType.Part; var id: String { "\(part)" } }

    func binding(for part: FilterFieldType.Part) -> Binding<[FilterRow]> {
        switch part {
        case .history: $filter.history
        case .policy: $filter.policy
        case .attachment: $filter.attachment
        case .main: $filter.main
        }
    }

    /// Main pwHistory / policy / attachment rows are complete when their sub-filter has rows.
    func syncSubRows() {
        for i in filter.main.indices {
            switch filter.main[i].field {
            case .pwHistory: filter.main[i].complete = filter.history.contains(where: \.complete)
            case .policy: filter.main[i].complete = filter.policy.contains(where: \.complete)
            case .attachment: filter.main[i].complete = filter.attachment.contains(where: \.complete)
            default: break
            }
        }
    }

    func validated() -> DisplayFilter? {
        syncSubRows()
        var f = filter
        f.name = f.name.trimmingCharacters(in: .whitespaces)
        guard !f.name.isEmpty else { message = L("Name this filter"); return nil }
        for (i, r) in f.main.enumerated() where r.active && !r.complete && r.field != .invalid {
            message = String(format: L("Row %d is incomplete. Both Field and Criteria must be set."), i + 1); return nil
        }
        // Rows never given a field are dropped.
        f.main.removeAll { $0.field == .invalid }
        if !f.main.contains(where: { $0.field == .pwHistory }) { f.history = [] }
        if !f.main.contains(where: { $0.field == .policy }) { f.policy = [] }
        if !f.main.contains(where: { $0.field == .attachment }) { f.attachment = [] }
        f.recount()
        guard f.numMainActive > 0 else { message = L("No rows are enabled"); return nil }
        message = ""
        return f
    }
}

struct SubFilterSheet: View {
    @Binding var rows: [FilterRow]
    let part: FilterFieldType.Part
    let done: () -> Void
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(part == .history ? L("Password History Filter") : part == .policy ? L("Password Policy Filter") : L("Attachment Filter")).font(.headline)
            FilterRowsEditor(rows: $rows, part: part, hasAttachments: false, openSub: { _ in }).frame(minHeight: 200)
            HStack { Spacer(); Button(L("OK"), action: done).keyboardShortcut(.defaultAction) }
        }.padding(16).frame(width: 720, height: 360)
    }
}

/// The rule table (PWFilterLC): #, enabled, +, -, And/Or, Field, Criteria.
struct FilterRowsEditor: View {
    @Binding var rows: [FilterRow]
    let part: FilterFieldType.Part
    let hasAttachments: Bool
    let openSub: (FilterFieldType.Part) -> Void
    @State private var criteriaIndex: IndexBox?

    struct IndexBox: Identifiable { let id: Int }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text(" # ").frame(width: 26); Text(" ? ").frame(width: 24); Text(" + ").frame(width: 24); Text(" - ").frame(width: 24)
                Text(L("And / Or")).frame(width: 80, alignment: .leading)
                Text(L("Field")).frame(width: 210, alignment: .leading)
                Text(L("Criteria")); Spacer()
            }.font(.caption).foregroundStyle(.secondary).padding(.vertical, 4)
            Divider()
            ScrollView {
                VStack(spacing: 4) {
                    ForEach(rows.indices, id: \.self) { i in rowView(i) }
                }
            }
        }
        .onAppear { if rows.isEmpty { rows = [newRow(first: true)] } }
        .sheet(item: $criteriaIndex) { box in
            CriteriaView(row: box.id < rows.count ? rows[box.id] : FilterRow()) { result in
                criteriaIndex = nil
                if var r = result, box.id < rows.count { r.complete = true; rows[box.id] = r }
            }
        }
    }

    func newRow(first: Bool) -> FilterRow { var r = FilterRow(); r.logic = first ? .or : .and; return r }

    /// Bounds-checked binding, so removing a row can't crash a stale view.
    func bind<T>(_ i: Int, _ kp: WritableKeyPath<FilterRow, T>, _ def: T) -> Binding<T> {
        Binding(get: { i < rows.count ? rows[i][keyPath: kp] : def }, set: { if i < rows.count { rows[i][keyPath: kp] = $0 } })
    }

    @ViewBuilder func rowView(_ i: Int) -> some View {
        if i < rows.count { rowContent(i) }
    }

    @ViewBuilder func rowContent(_ i: Int) -> some View {
        HStack {
            Text("\(i + 1)").frame(width: 26)
            Toggle("", isOn: bind(i, \.active, false)).labelsHidden().frame(width: 24)
            Button("+") { rows.insert(newRow(first: false), at: i + 1) }.frame(width: 24)
            Button("-") { guard i < rows.count else { return }; if rows.count > 1 { rows.remove(at: i) } else { rows = [newRow(first: true)] } }.frame(width: 24)
            Group {
                if i == 0 { Text("").frame(width: 80) } else {
                    Picker("", selection: bind(i, \.logic, .and)) {
                        Text(L("And")).tag(LogicConnect.and); Text(L("Or")).tag(LogicConnect.or)
                    }.labelsHidden().frame(width: 80)
                }
            }
            Menu(FilterText.fieldName(rows[i].field)) {
                ForEach(Array(FilterText.fields(part, attachments: hasAttachments).enumerated()), id: \.offset) { _, f in
                    if let f { Button(FilterText.fieldName(f)) { setField(i, f) } } else { Divider() }
                }
            }.frame(width: 210)
            Button(criteriaLabel(rows[i])) { editCriteria(i) }
                .buttonStyle(.link).disabled(rows[i].field == .invalid)
            Spacer()
        }
    }

    func criteriaLabel(_ r: FilterRow) -> String {
        if r.field == .invalid { return L("No criteria defined") }
        if [.pwHistory, .policy, .attachment].contains(r.field) { return FilterText.criteria(r) }
        return r.complete ? FilterText.criteria(r) : L("No criteria defined")
    }

    func setField(_ i: Int, _ f: FilterFieldType) {
        guard i < rows.count, rows[i].field != f else { return }
        // Only one history, policy or attachment row per filter
        if [.pwHistory, .policy, .attachment].contains(f), rows.contains(where: { $0.field == f }) { NSSound.beep(); return }
        var r = FilterRow()
        r.active = rows[i].active; r.logic = rows[i].logic
        r.field = f; r.matchType = f.matchType
        rows[i] = r
        if [.pwHistory, .policy, .attachment].contains(f) { editCriteria(i) }
    }

    func editCriteria(_ i: Int) {
        guard i < rows.count else { return }
        switch rows[i].field {
        case .pwHistory: openSub(.history)
        case .policy: openSub(.policy)
        case .attachment: openSub(.attachment)
        case .invalid: break
        default: criteriaIndex = IndexBox(id: i)
        }
    }
}

// MARK: - Criteria dialogs (IDD_FILTER_STRING, _PASSWORD, _INTEGER, _SIZE, _DATE, _BOOL, _ENTRYTYPE, _ENTRYSTATUS, _DCA, _MEDIATYPES)

struct CriteriaView: View {
    @State var row: FilterRow
    let done: (FilterRow?) -> Void
    @State private var message = ""
    @State private var d1 = Date()
    @State private var d2 = Date()

    var rules: [PWSMatchRule] { FilterText.rules(for: row.field) }
    var needsValue: Bool { row.rule != .present && row.rule != .notPresent && row.rule != .invalid }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(L("Display Filter - ") + FilterText.fieldName(row.field)).font(.headline)
            Form {
                Picker(L("Rule:"), selection: $row.rule) {
                    if row.rule == .invalid { Text("").tag(PWSMatchRule.invalid) }
                    ForEach(rules, id: \.self) { Text(L($0.label)).tag($0) }
                }
                content
            }
            if !message.isEmpty { Text(message).foregroundStyle(.red).font(.caption) }
            HStack {
                Button(L("Help")) { HelpSupport.open() }
                Spacer()
                Button(L("Cancel")) { done(nil) }.keyboardShortcut(.cancelAction)
                Button(L("OK"), action: ok).keyboardShortcut(.defaultAction)
            }
        }
        .padding(16).frame(width: 440)
        .onAppear {
            if row.date1 != 0 { d1 = Date(timeIntervalSince1970: TimeInterval(row.date1)) }
            if row.date2 != 0 { d2 = Date(timeIntervalSince1970: TimeInterval(row.date2)) }
            if row.matchType == .entrySize && row.unit < 0 { row.unit = 0 }
            if (row.matchType == .dca || row.matchType == .shiftDCA) && row.dca == -2 { row.dca = -1 }
        }
    }

    @ViewBuilder var content: some View {
        switch row.matchType {
        case .string, .mediaType:
            if needsValue {
                TextField(L("Text:"), text: $row.string)
                Toggle(L("Case Sensitive"), isOn: $row.caseSensitive)
            }
        case .password:
            if row.rule == .willExpire {
                Stepper(value: $row.num1, in: 1...3650) { Text(L("in") + " \(row.num1) " + L("day(s)")) }
            } else if row.rule != .expired {
                TextField(L("String value:"), text: $row.string)
                Toggle(L("Case Sensitive"), isOn: $row.caseSensitive)
            }
        case .integer, .entrySize:
            if needsValue {
                TextField(L("Value:"), value: $row.num1, format: .number)
                if row.rule == .between { TextField(L("and"), value: $row.num2, format: .number) }
                if row.matchType == .entrySize {
                    Picker("", selection: $row.unit) {
                        Text(L("Bytes")).tag(0); Text(L("KBytes")).tag(1); Text(L("MBytes")).tag(2)
                    }.pickerStyle(.radioGroup).horizontalRadioGroupLayout()
                }
            }
        case .date:
            if needsValue {
                Picker("", selection: $row.dateType) {
                    Text(L("Absolute")).tag(0); Text(L("Relative")).tag(1)
                }.pickerStyle(.radioGroup).horizontalRadioGroupLayout()
                if row.dateType == 0 {
                    DatePicker(L("Date"), selection: $d1, displayedComponents: .date)
                    if row.rule == .between { DatePicker(L("and"), selection: $d2, displayedComponents: .date) }
                } else {
                    Text(L("Relative dates are in days relative to today e.g. '-1' is yesterday and '1' is tomorrow")).font(.caption)
                    TextField(L("Days"), value: $row.num1, format: .number)
                    if row.rule == .between { TextField(L("and"), value: $row.num2, format: .number) }
                }
            }
        case .entryType:
            Picker(L("Entry type"), selection: $row.entryType) {
                Text("").tag(EntryType?.none)
                ForEach([EntryType.normal, .alias, .shortcut, .aliasBase, .shortcutBase], id: \.self) { Text(L($0.label)).tag(EntryType?.some($0)) }
            }
        case .entryStatus:
            Picker(L("Entry status"), selection: $row.entryStatus) {
                Text("").tag(EntryStatus?.none)
                ForEach([EntryStatus.clean, .added, .modified], id: \.self) { Text(L($0.label)).tag(EntryStatus?.some($0)) }
            }
        case .dca, .shiftDCA:
            if needsValue {
                Picker(L("Action"), selection: $row.dca) {
                    let def = AppPrefs.shared.int(row.matchType == .shiftDCA ? "ShiftDoubleClickAction" : "DoubleClickAction")
                    Text(String(format: L(" Current default (%@)"), FilterText.dcaName(def))).tag(-1)
                    ForEach(0...9, id: \.self) { Text(FilterText.dcaName($0)).tag($0) }
                }
            }
        default: EmptyView()
        }
    }

    func ok() {
        guard row.rule != .invalid else { message = L("No rule selected"); return }
        switch row.matchType {
        case .string, .mediaType, .password:
            if needsValue && row.rule != .expired && row.rule != .willExpire && row.string.isEmpty { message = L("Specify text"); return }
            if row.rule != .willExpire { row.num1 = 0 }
        case .integer, .entrySize:
            if needsValue {
                if row.num1 < 0 { message = L("Number must be positive"); return }
                if row.rule == .between && row.num1 >= row.num2 { message = L("Number 1 must be less than number 2"); return }
            }
        case .date:
            if needsValue {
                if row.dateType == 0 {
                    row.date1 = Int64(Calendar.current.startOfDay(for: d1).timeIntervalSince1970)
                    row.date2 = row.rule == .between ? Int64(Calendar.current.startOfDay(for: d2).timeIntervalSince1970) : 0
                    if row.rule == .between && row.date1 >= row.date2 { message = L("Date 1 must be before date 2"); return }
                    row.num1 = 0; row.num2 = 0
                } else {
                    guard (-3650...3650).contains(row.num1), (-3650...3650).contains(row.num2) else { message = L("Value out of range"); return }
                    if row.rule == .between && row.num1 >= row.num2 { message = L("Number 1 must be less than number 2"); return }
                    row.date1 = 0; row.date2 = 0
                }
            }
        case .entryType: if row.entryType == nil { message = L("No rule selected"); return }
        case .entryStatus: if row.entryStatus == nil { message = L("No rule selected"); return }
        default: break
        }
        if row.field == .symbols { row.string = String(Array(row.string).reduce(into: [Character]()) { if !$0.contains($1) { $0.append($1) } }) }
        done(row)
    }
}

// MARK: - Validate (core/Validate.cpp)

@MainActor enum ValidateSupport {
    static func run(owner: MainWindowController) {
        let s = owner.session
        guard !s.isLocked else { return }
        var db = s.db
        let out = DatabaseValidator.validate(&db, readOnly: s.isReadOnly)
        var text = String(format: L("Validate report for %@"), s.url?.path ?? s.displayName) + "\n"
        if out.results.totalIssues == 0 {
            text += "\n" + L("Database validated - no problems found.")
        } else {
            text += out.report.joined(separator: "\n")
        }
        if db != s.db {
            if s.isReadOnly {
                text += "\n\n" + L("The database is read-only, so the problems found were not fixed.")
            } else {
                let fixed = db
                s.perform(L("Validate"), touched: out.touched) { $0 = fixed }
            }
        }
        ReportMenu.shared.record("validate", text)
        ReportWindow.show(title: L("Validate"), text: text)
    }
}
