import AppKit
import SwiftUI
import UniformTypeIdentifiers
import PasswordSafeCore

/// File › Compare / Merge / Synchronize (Windows WZ* wizard, CompareResultsDlg,
/// AdvancedDlg) and Edit › Compare entries (ShowCompareDlg / CompareWithSelectDlg).
@MainActor enum CompareMerge {
    enum Action: String { case compare, merge, synchronize
        var title: String { switch self { case .compare: L("Compare"); case .merge: L("Merge"); case .synchronize: L("Synchronize") } }
        var prompt: String {
            switch self {
            case .compare: L("Comparing current database with:")
            case .merge: L("Merging this database into current database:")
            case .synchronize: L("Synchronizing current database with:")
            }
        }
        var advancedTitle: String {
            switch self { case .compare: L("Advanced Compare Options"); case .merge: L("Advanced Merge Options"); case .synchronize: L("Advanced Synchronize Options") }
        }
    }

    /// Saved Advanced dialog values, per action (Windows m_SaveAdvValues).
    static var saved: [Action: AdvancedValues] = [:]
    static var savedSyncEntryFields: Set<UInt8>?

    static func merge(owner: MainWindowController) { start(.merge, owner: owner) }
    static func compare(owner: MainWindowController) { start(.compare, owner: owner) }
    static func synchronize(owner: MainWindowController) { start(.synchronize, owner: owner) }

    // MARK: Wizard

    static func start(_ action: Action, owner: MainWindowController) {
        let s = owner.session
        guard let w = owner.window, !s.isLocked else { return }
        if action != .compare && s.isReadOnly {
            Alerts.error(String(format: L("%@ failed"), action.title), info: L("The current database is read-only."))
            return
        }
        if action == .synchronize && !DatabaseCompare.hasUniqueGTU(s.db) {
            Alerts.error(L("Synchronization failed"), info: String(format: L("The database:\n\n%@\n\nhas duplicate entries with the same group/title/user combination. You can fix this by validating the database."), s.url?.path ?? s.displayName))
            return
        }
        let p = NSOpenPanel()
        p.title = action.title
        p.message = action.prompt
        p.allowedContentTypes = [UTType(filenameExtension: "psafe3") ?? .data, UTType(filenameExtension: "ibak") ?? .data, .data]
        p.canChooseDirectories = false
        if let u = s.url { p.directoryURL = u.deletingLastPathComponent() }
        p.beginSheetModal(for: w) { r in
            guard r == .OK, let url = p.url else { return }
            if let cur = s.url, cur.resolvingSymlinksInPath().path == url.resolvingSymlinksInPath().path {
                Alerts.error(L("This database is the same as the current database!")); return
            }
            DispatchQueue.main.async { askPassword(action, url: url, owner: owner) }
        }
    }

    static func askPassword(_ action: Action, url: URL, owner: MainWindowController) {
        guard let w = owner.window else { return }
        MasterPasswordPanel.present(on: w, mode: .confirm(title: action.prompt + " " + url.lastPathComponent)) { r in
            guard case .ok(let pass, _) = r else { return }
            let other: PasswordDatabase
            do {
                let (doc, db) = try DatabaseDocument.open(url: url, passphrase: pass, readOnly: true,
                                                          backupPolicy: BackupPolicy(enabled: false, safetyArchive: nil))
                doc.close()
                // V4 attachments live in separate records; embed them so merged/copied entries keep them.
                other = db.format == .v4 ? db.converted(to: .v3) : db
            } catch PWSError.wrongPassphrase {
                Alerts.error(L("Incorrect passkey, not a Password Safe database, or a corrupt database. (Backup database has same name as original, with '.bak' appended)"))
                return
            } catch {
                Alerts.error(String(format: L("%@ failed"), action.title), info: error.localizedDescription); return
            }
            DispatchQueue.main.async { showAdvanced(action, other: other, url: url, owner: owner) }
        }
    }

    static func showAdvanced(_ action: Action, other: PasswordDatabase, url: URL, owner: MainWindowController) {
        guard let w = owner.window else { return }
        let host = HostedSheet()
        let values = saved[action] ?? AdvancedValues.defaults(for: action)
        host.setView(AdvancedView(action: action, values: values, fileName: url.path) { result in
            w.endSheet(host.window!)
            guard let v = result else { return }
            saved[action] = v
            DispatchQueue.main.async { run(action, values: v, other: other, url: url, owner: owner) }
        })
        w.beginSheet(host.window!)
    }

    static func header(_ action: Action, session s: DatabaseSession, url: URL) -> String {
        String(format: L("%@ report for %@"), action.title, s.url?.path ?? s.displayName) + "\n" + action.prompt + " " + url.path + "\n"
    }

    static func run(_ action: Action, values v: AdvancedValues, other: PasswordDatabase, url: URL, owner: MainWindowController) {
        let s = owner.session
        guard !s.isLocked else { return }
        switch action {
        case .compare:
            let wc = CompareResultsController(owner: owner, other: other, otherURL: url, values: v)
            wc.showWindow(nil)
        case .merge:
            var db = s.db
            let outcome = DatabaseCompare.merge(into: &db, from: other, subset: v.subset)
            let merged = db
            s.perform(L("Merge"), touched: outcome.touched) { $0 = merged }
            let text = header(.merge, session: s, url: url) + outcome.report.joined(separator: "\n")
            ReportMenu.shared.record("merge", text)
            ReportWindow.show(title: L("Merge"), text: text)
        case .synchronize:
            var db = s.db
            let outcome = DatabaseCompare.synchronize(into: &db, from: other, fields: v.fields, subset: v.subset)
            let synced = db
            s.perform(L("Synchronize"), touched: outcome.touched) { $0 = synced }
            let text = header(.synchronize, session: s, url: url) + outcome.report.joined(separator: "\n")
            ReportMenu.shared.record("synchronize", text)
            ReportWindow.show(title: L("Synchronize"), text: text)
        }
        owner.reload()
    }

    // MARK: Compare two entries

    static func compareEntries(owner: MainWindowController) {
        let s = owner.session
        guard let w = owner.window else { return }
        let picked = owner.selectedUUIDs().compactMap(s.entry)
        if picked.count == 2 { showEntryComparison(picked[0], s.db, picked[1], s.db, on: w, otherIsDifferentDB: false); return }
        guard let first = picked.first else { NSSound.beep(); return }
        let host = HostedSheet()
        host.setView(EntryPickerView(first: first, entries: s.db.entries.filter { $0.uuid != first.uuid }) { second in
            w.endSheet(host.window!)
            guard let second else { return }
            DispatchQueue.main.async { showEntryComparison(first, s.db, second, s.db, on: w, otherIsDifferentDB: false) }
        })
        w.beginSheet(host.window!)
    }

    static func showEntryComparison(_ a: Entry, _ dbA: PasswordDatabase, _ b: Entry, _ dbB: PasswordDatabase, on w: NSWindow, otherIsDifferentDB: Bool) {
        let host = HostedSheet()
        let rows = EntryComparison.rows(a, in: dbA, b, in: dbB, formatDate: { Fmt.date($0) }, dcaName: { v, shift in
            v < 0 ? String(format: L(" Current default (%@)"), FilterText.dcaName(AppPrefs.shared.int(shift ? "ShiftDoubleClickAction" : "DoubleClickAction"))).trimmingCharacters(in: .whitespaces) : FilterText.dcaName(v)
        })
        host.setView(EntryComparisonView(rows: rows, otherLabel: otherIsDifferentDB ? L("Comparison Entry") : L("Comparison Entry")) { w.endSheet(host.window!) })
        w.beginSheet(host.window!)
    }
}

// MARK: - Advanced options (IDD_WZADVANCED / IDD_ADVANCEDCOMPSYNCH)

struct AdvancedValues: Equatable {
    var subsetOn = false
    var subsetField: UInt8 = FieldType.group
    var subsetRule: MatchRule = .equals
    var subsetText = ""
    var subsetCase = false
    var fields: Set<UInt8> = []
    var treatWhitespaceAsEmpty = false

    var subset: EntrySubset? {
        guard subsetOn, !subsetText.isEmpty else { return nil }
        return EntrySubset(field: subsetField, rule: subsetRule, text: subsetText, caseSensitive: subsetCase)
    }

    static let compareMandatory: [UInt8] = [FieldType.group, FieldType.title, FieldType.user]
    static let compareDefault: [UInt8] = [FieldType.password, FieldType.twoFactorKey, FieldType.policy, FieldType.policyName, FieldType.kbShortcut,
                                          FieldType.notes, FieldType.url, FieldType.autotype, FieldType.pwHistory, FieldType.runCommand,
                                          FieldType.email, FieldType.symbols, FieldType.customText, FieldType.protected]
    static let compareOptional: [UInt8] = [FieldType.ctime, FieldType.pmtime, FieldType.atime, FieldType.rmtime, FieldType.xtime,
                                           FieldType.xtimeInterval, FieldType.dca, FieldType.shiftDCA]
    static let syncFields: [UInt8] = [FieldType.password, FieldType.twoFactorKey, FieldType.notes, FieldType.url, FieldType.autotype,
                                      FieldType.pwHistory, FieldType.runCommand, FieldType.email, FieldType.symbols, FieldType.customText,
                                      FieldType.ctime, FieldType.pmtime, FieldType.atime, FieldType.rmtime, FieldType.xtime,
                                      FieldType.xtimeInterval, FieldType.policy, FieldType.policyName, FieldType.dca, FieldType.shiftDCA,
                                      FieldType.protected, FieldType.kbShortcut]

    static func defaults(for a: CompareMerge.Action) -> AdvancedValues {
        var v = AdvancedValues()
        switch a {
        case .compare: v.fields = Set(compareMandatory + compareDefault)
        case .synchronize: v.fields = Set(syncFields)
        case .merge: break
        }
        return v
    }

    static func allowed(for a: CompareMerge.Action) -> [UInt8] {
        switch a {
        case .compare: compareMandatory + compareDefault + compareOptional
        case .synchronize: syncFields
        case .merge: []
        }
    }

    static func label(_ ft: UInt8) -> String {
        switch ft {
        case FieldType.group: L("Group [Mandatory Field]")
        case FieldType.title: L("Title [Mandatory Field]")
        case FieldType.user: L("User [Mandatory Field]")
        case FieldType.twoFactorKey: L("Authentication Secret")
        case FieldType.dca: L("Double-Click Action")
        case FieldType.shiftDCA: L("Shift+Double-Click Action")
        case FieldType.customText: L("Custom Fields")
        default: L(DatabaseCompare.fieldName(ft))
        }
    }
}

/// Two lists with > >> < << (Available Fields / Selected Fields).
struct FieldSelector: View {
    @Binding var selected: Set<UInt8>
    let allowed: [UInt8]
    let mandatory: [UInt8]
    @State private var leftSel: Set<UInt8> = []
    @State private var rightSel: Set<UInt8> = []

    var available: [UInt8] { allowed.filter { !selected.contains($0) } }
    var chosen: [UInt8] { allowed.filter { selected.contains($0) } }

    var body: some View {
        HStack(alignment: .center) {
            VStack(alignment: .leading) {
                Text(L("Available Fields:"))
                List(available, id: \.self, selection: $leftSel) { Text(AdvancedValues.label($0)) }.frame(width: 220, height: 200)
            }
            VStack(spacing: 6) {
                Button(">") { selected.formUnion(leftSel); leftSel = [] }.help(L("Select some entries"))
                Button(">>") { selected.formUnion(allowed) }.help(L("Select all entries"))
                Spacer().frame(height: 20)
                Button("<") { selected.subtract(rightSel.subtracting(mandatory)); rightSel = [] }.help(L("Deselect some entries"))
                Button("<<") { selected = Set(mandatory) }.help(L("Deselect all entries"))
            }
            VStack(alignment: .leading) {
                Text(L("Selected Fields:"))
                List(chosen, id: \.self, selection: $rightSel) { Text(AdvancedValues.label($0)) }.frame(width: 220, height: 200)
            }
        }
    }
}

struct AdvancedView: View {
    let action: CompareMerge.Action
    @State var values: AdvancedValues
    let fileName: String
    let done: (AdvancedValues?) -> Void
    @State private var message = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(action.advancedTitle).font(.headline)
            Text(action.prompt + " " + fileName).font(.caption).foregroundStyle(.secondary).lineLimit(2).truncationMode(.middle)
            GroupBox {
                VStack(alignment: .leading, spacing: 6) {
                    Toggle(L("Restrict to a subset of entries:"), isOn: $values.subsetOn)
                    HStack {
                        Text(L("where"))
                        Picker("", selection: $values.subsetField) {
                            ForEach(EntrySubset.fields, id: \.self) { f in
                                Text(f == 0 ? L("Group/Title") : f == FieldType.user ? L("Username") : L(DatabaseCompare.fieldName(f))).tag(f)
                            }
                        }.labelsHidden().frame(width: 150)
                        Picker("", selection: $values.subsetRule) {
                            ForEach(MatchRule.allCases, id: \.self) { Text(L($0.englishName)).tag($0) }
                        }.labelsHidden().frame(width: 190)
                    }.disabled(!values.subsetOn)
                    Text(L("the following text:"))
                    TextField("", text: $values.subsetText).disabled(!values.subsetOn)
                    Toggle(L("Case Sensitive"), isOn: $values.subsetCase).disabled(!values.subsetOn)
                }.frame(maxWidth: .infinity, alignment: .leading)
            }
            if action != .merge {
                FieldSelector(selected: $values.fields, allowed: AdvancedValues.allowed(for: action),
                              mandatory: action == .compare ? AdvancedValues.compareMandatory : [])
            }
            if action == .compare {
                Toggle(L("Treat fields that only contain 'whitespace' as empty"), isOn: $values.treatWhitespaceAsEmpty)
            }
            if action == .synchronize {
                Text(L("WARNING: If you continue, fields will be updated in entries in your existing database from your selected input database."))
                    .font(.caption).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
            }
            if !message.isEmpty { Text(message).foregroundStyle(.red).font(.caption) }
            HStack {
                Button(L("Help")) { HelpSupport.open() }
                Button(L("Reset")) { values = AdvancedValues.defaults(for: action) }
                Spacer()
                Button(L("Cancel")) { done(nil) }.keyboardShortcut(.cancelAction)
                Button(action.title, action: ok).keyboardShortcut(.defaultAction)
            }
        }
        .padding(18).frame(width: 560)
    }

    func ok() {
        if values.subsetOn && values.subsetText.isEmpty { message = L("Specify text"); return }
        if action == .compare && values.fields.subtracting(AdvancedValues.compareMandatory).isEmpty { message = L("No fields selected to compare!"); return }
        if action == .synchronize && values.fields.isEmpty { message = L("No fields selected to synchronize!"); return }
        done(values)
    }
}

/// Field selection for synchronising entries from the results (IDD_ADVANCEDCOMPSYNCH).
struct SyncFieldsView: View {
    @State var fields: Set<UInt8>
    let done: (Set<UInt8>?) -> Void
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(L("Synchronize Entries")).font(.headline)
            FieldSelector(selected: $fields, allowed: AdvancedValues.syncFields, mandatory: [])
            HStack {
                Button(L("Help")) { HelpSupport.open() }
                Spacer()
                Button(L("Cancel")) { done(nil) }.keyboardShortcut(.cancelAction)
                Button(L("OK")) { done(fields) }.keyboardShortcut(.defaultAction).disabled(fields.isEmpty)
            }
        }.padding(18).frame(width: 540)
    }
}

// MARK: - Compare results (IDD_COMPARE_RESULTS)

struct CompareRow: Identifiable, Hashable {
    let id: String
    let item: DatabaseCompare.Item
    var original: String
    var comparison: String
    static func == (a: CompareRow, b: CompareRow) -> Bool { a.id == b.id }
    func hash(into h: inout Hasher) { h.combine(id) }
}

@MainActor final class CompareResultsModel: ObservableObject {
    weak var owner: MainWindowController?
    let session: DatabaseSession
    let other: PasswordDatabase
    let otherURL: URL
    let values: AdvancedValues
    @Published var result = DatabaseCompare.Result()
    @Published var showIdentical = false
    @Published var selection: Set<String> = []
    var reportText = ""
    weak var window: NSWindow?

    init(owner: MainWindowController, other: PasswordDatabase, otherURL: URL, values: AdvancedValues) {
        self.owner = owner; session = owner.session; self.other = other; self.otherURL = otherURL; self.values = values
        recompute(initial: true)
    }

    var originalName: String { session.url?.path ?? session.displayName }

    func recompute(initial: Bool = false) {
        result = DatabaseCompare.compare(current: session.db, other: other, fields: values.fields, subset: values.subset,
                                         treatWhitespaceAsEmpty: values.treatWhitespaceAsEmpty)
        if initial {
            reportText = CompareMerge.header(.compare, session: session, url: otherURL) +
                DatabaseCompare.report(result, currentName: originalName, comparisonName: otherURL.path)
            ReportMenu.shared.record("compare", reportText)
        }
    }

    func appendReport(_ line: String) { reportText += "\n" + line; ReportMenu.shared.record("compare", reportText) }

    var optionalColumns: [UInt8] {
        AdvancedValues.allowed(for: .compare).filter { values.fields.contains($0) && !AdvancedValues.compareMandatory.contains($0) }
    }

    var rows: [CompareRow] {
        func mark(_ unknown: Bool, _ s: String) -> String { unknown ? s + "*" : s }
        var out = [CompareRow]()
        for i in sorted(result.onlyInCurrent) { out.append(CompareRow(id: "c\(i.id)", item: i, original: mark(i.unknownFields0, "Y"), comparison: "-")) }
        for i in sorted(result.onlyInComparison) { out.append(CompareRow(id: "o\(i.id)", item: i, original: "-", comparison: mark(i.unknownFields1, "Y"))) }
        for i in sorted(result.conflicts) { out.append(CompareRow(id: "b\(i.id)", item: i, original: mark(i.unknownFields0, "Y"), comparison: mark(i.unknownFields1, "Y"))) }
        if showIdentical {
            for i in sorted(result.identical) { out.append(CompareRow(id: "i\(i.id)", item: i, original: mark(i.unknownFields0, "="), comparison: mark(i.unknownFields1, "="))) }
        }
        return out
    }

    func sorted(_ v: [DatabaseCompare.Item]) -> [DatabaseCompare.Item] {
        v.sorted { ($0.group.lowercased(), $0.title.lowercased(), $0.user.lowercased()) < ($1.group.lowercased(), $1.title.lowercased(), $1.user.lowercased()) }
    }

    var status: String {
        String(format: L("Only in Original: %d; Only in Comparison: %d; In both (differing): %d; In both (identical): %d"),
               result.onlyInCurrent.count, result.onlyInComparison.count, result.conflicts.count, result.identical.count)
    }

    func rows(for ids: Set<String>) -> [CompareRow] { rows.filter { ids.contains($0.id) } }

    // Actions

    func view(_ r: CompareRow, comparison: Bool) {
        guard let w = window else { return }
        if comparison {
            guard let u = r.item.uuid1, let e = other.entry(u) else { return }
            EntryEditorPanel.present(on: w, session: session, entry: e, isNew: false, readOnly: true) { _ in }
        } else {
            guard let u = r.item.uuid0, let e = session.entry(u) else { return }
            EntryEditorPanel.present(on: w, session: session, entry: e, isNew: false, readOnly: session.isReadOnly) { [weak self] saved in
                guard let self, let saved, saved != e else { return }
                self.session.perform(L("Edit Entry"), touched: [saved.uuid]) { $0.update(saved) }
                self.recompute()
            }
        }
    }

    func entryLine(_ i: DatabaseCompare.Item, synced: Bool) -> String {
        String(format: L(synced ? "The following entry was synchronized to the %@ database: '%@:%@:%@'" : "The following entry was copied to the %@ database: '%@:%@:%@'"),
               L("Original"), i.group, i.title, i.user)
    }

    func copyToOriginal(_ rs: [CompareRow]) {
        let eligible = rs.filter { $0.item.uuid1 != nil && $0.item.location != .current && !($0.item.location == .both && $0.item.diffs.isEmpty) }
        guard !eligible.isEmpty, !session.isReadOnly else { NSSound.beep(); return }
        var msg = String(format: L(eligible.count == 1 ? "Confirm that you wish to copy this entry from %@ to %@.\n\nIf already present in the target database, it will be replaced!"
                                   : "Confirm that you wish to copy these entries from %@ to %@\n\nIf already present in the target database, they will be replaced!"),
                         L("Comparison"), L("Original"))
        if eligible.contains(where: { $0.item.unknownFields1 }) { msg += L("\n\nUnknown fields will also be copied with the entry.") }
        guard Alerts.confirm(msg, ok: L("Yes")) else { return }
        var db = session.db
        let touched = DatabaseCompare.copyAll(eligible.map { (from: $0.item.uuid1!, to: $0.item.uuid0) }, into: &db, from: other)
        let copied = db
        session.perform(L("Copy to Original"), touched: touched) { $0 = copied }
        for r in eligible { appendReport(entryLine(r.item, synced: false)) }
        recompute()
    }

    func synchronize(_ rs: [CompareRow]) {
        let eligible = rs.filter { $0.item.location == .both && $0.item.uuid0 != nil && $0.item.uuid1 != nil && !$0.item.isProtected0 }
        guard !eligible.isEmpty, !session.isReadOnly, let w = window else { NSSound.beep(); return }
        if !DatabaseCompare.hasUniqueGTU(session.db) {
            Alerts.error(L("Synchronization failed"), info: String(format: L("The database:\n\n%@\n\nhas duplicate entries with the same group/title/user combination. You can fix this by validating the database."), originalName))
            return
        }
        if eligible.count > 1 {
            let msg = String(format: L("Confirm that you wish to synchronize these entries from %@ to %@?\n\nSelected fields will be replaced in all entries!"), L("Comparison"), L("Original"))
            guard Alerts.confirm(msg, ok: L("Yes")) else { return }
        }
        let host = HostedSheet()
        host.setView(SyncFieldsView(fields: CompareMerge.savedSyncEntryFields ?? Set(AdvancedValues.syncFields)) { [weak self] fields in
            w.endSheet(host.window!)
            guard let self, let fields else { return }
            CompareMerge.savedSyncEntryFields = fields
            var db = self.session.db
            let touched = DatabaseCompare.syncEntries(eligible.map { (from: $0.item.uuid1!, to: $0.item.uuid0!) }, fields: fields, into: &db, from: self.other)
            let synced = db
            self.session.perform(L("Synchronize"), touched: touched) { $0 = synced }
            for r in eligible where touched.contains(r.item.uuid0!) { self.appendReport(self.entryLine(r.item, synced: true)) }
            self.recompute()
        })
        w.beginSheet(host.window!)
    }

    func compareEntries(_ r: CompareRow) {
        guard let w = window, let u0 = r.item.uuid0, let u1 = r.item.uuid1, let a = session.entry(u0), let b = other.entry(u1) else { return }
        CompareMerge.showEntryComparison(a, session.db, b, other, on: w, otherIsDifferentDB: true)
    }
}

final class CompareResultsController: NSWindowController, NSWindowDelegate {
    static var open: [CompareResultsController] = []
    let model: CompareResultsModel

    init(owner: MainWindowController, other: PasswordDatabase, otherURL: URL, values: AdvancedValues) {
        model = CompareResultsModel(owner: owner, other: other, otherURL: otherURL, values: values)
        let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 860, height: 520), styleMask: [.titled, .closable, .resizable, .miniaturizable],
                         backing: .buffered, defer: false)
        w.title = L("Compare Database Results")
        w.isReleasedWhenClosed = false
        w.sharingType = LaunchOptions.allowScreenCapture ? .readOnly : .none
        super.init(window: w)
        w.delegate = self
        model.window = w
        w.contentViewController = NSHostingController(rootView: CompareResultsView(model: model) { [weak w] in w?.close() })
        w.center()
        CompareResultsController.open.append(self)
        // Close with the database (lock wipes it)
        lockObserver = owner.session.changed.sink { [weak self] in if self?.model.session.isLocked == true { self?.close() } }
        // Close with the database window too, so the comparison database leaves memory.
        if let ow = owner.window {
            ownerObserver = NotificationCenter.default.addObserver(forName: NSWindow.willCloseNotification, object: ow, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { self?.close() }
            }
        }
    }
    private var lockObserver: Any?
    private var ownerObserver: NSObjectProtocol?
    required init?(coder: NSCoder) { fatalError() }

    func windowWillClose(_ notification: Notification) {
        if let o = ownerObserver { NotificationCenter.default.removeObserver(o); ownerObserver = nil }
        CompareResultsController.open.removeAll { $0 === self }
    }
}

struct CompareResultsView: View {
    @ObservedObject var model: CompareResultsModel
    let close: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Grid(alignment: .leading) {
                GridRow { Text(L("Original Database:")).gridColumnAlignment(.trailing); Text(model.originalName).lineLimit(1).truncationMode(.middle) }
                GridRow { Text(L("Comparison Database:")); Text(model.otherURL.path).lineLimit(1).truncationMode(.middle) }
            }
            Toggle(L("Show entries with identical compared fields (Note: Unknown fields were not compared.)"), isOn: $model.showIdentical)
            Text(L("Right-click on a row for additional functions")).font(.caption).foregroundStyle(.secondary)
            Table(model.rows, selection: $model.selection) {
                TableColumn(L("Original")) { Text($0.original) }.width(60)
                TableColumn(L("Comparison")) { Text($0.comparison) }.width(75)
                TableColumn(L("Group")) { Text($0.item.group) }
                TableColumn(L("Title")) { Text($0.item.title) }
                TableColumn(L("Username")) { Text($0.item.user) }
                TableColumn(L("Differences")) { r in
                    Text(r.item.location == .both ? model.optionalColumns.filter { r.item.diffs.contains($0) }.map { AdvancedValues.label($0) }.joined(separator: ", ") : "")
                }
            }
            .contextMenu(forSelectionType: String.self) { ids in menu(ids) } primaryAction: { ids in
                if let r = model.rows(for: ids).first { model.view(r, comparison: r.item.uuid0 == nil) }
            }
            HStack {
                Text(model.status).font(.caption)
                Spacer()
                Button(L("Copy all entries to Original")) { model.copyToOriginal(targets) }
                    .disabled(model.session.isReadOnly)
                Button(L("Synchronize all entries")) { model.synchronize(targets) }
                    .disabled(model.session.isReadOnly)
                Button(L("View Report")) { ReportWindow.show(title: L("Compare"), text: model.reportText) }
                Button(L("Close"), action: close).keyboardShortcut(.defaultAction)
            }
        }
        .padding(14)
        .frame(minWidth: 760, minHeight: 420)
    }

    /// Bulk actions apply to the selected rows, or to every row if none is selected.
    var targets: [CompareRow] { model.selection.isEmpty ? model.rows : model.rows(for: model.selection) }

    @ViewBuilder func menu(_ ids: Set<String>) -> some View {
        let rs = model.rows(for: ids)
        if rs.count == 1, let r = rs.first {
            if r.item.uuid0 != nil {
                Button(model.session.isReadOnly ? L("View Entry") : L("Edit Entry")) { model.view(r, comparison: false) }
            }
            if r.item.uuid1 != nil { Button(L("View Entry") + " (" + L("Comparison") + ")") { model.view(r, comparison: true) } }
            if r.item.uuid1 != nil && !(r.item.location == .both && r.item.diffs.isEmpty) {
                Button(L("Copy to Original")) { model.copyToOriginal([r]) }.disabled(model.session.isReadOnly)
            }
            if r.item.location == .both {
                Button(L("Synchronize")) { model.synchronize([r]) }.disabled(model.session.isReadOnly || r.item.isProtected0)
                Button(L("Compare entries...")) { model.compareEntries(r) }
            }
        } else if rs.count > 1 {
            Button(L("Copy all entries to Original")) { model.copyToOriginal(rs) }.disabled(model.session.isReadOnly)
            Button(L("Synchronize all entries")) { model.synchronize(rs) }.disabled(model.session.isReadOnly)
        }
    }
}

// MARK: - Entry comparison (IDD_SHOW_COMPARE) and picker (IDD_COMPARE_WITH)

struct EntryComparisonView: View {
    let rows: [EntryComparison.Row]
    let otherLabel: String
    let done: () -> Void
    @State private var showIdentical = false
    @State private var reveal = false

    var shown: [EntryComparison.Row] { showIdentical ? rows : rows.filter { $0.differs || $0.field == L("Title") || $0.field == "Title" } }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(L("Entry Comparison")).font(.headline)
            Toggle(L("Show identical compared fields (Note: Unknown fields were not compared.)"), isOn: $showIdentical)
            Toggle(L("Show passwords"), isOn: $reveal)
            Table(shown) {
                TableColumn(L("Field")) { r in Text(L(r.field)).foregroundStyle(r.differs ? .red : .primary) }.width(170)
                TableColumn(L("Current Entry")) { r in Text(r.sensitive && !reveal && !r.value1.isEmpty ? "••••••" : r.value1).textSelection(.enabled) }
                TableColumn(otherLabel) { r in Text(r.sensitive && !reveal && !r.value2.isEmpty ? "••••••" : r.value2).textSelection(.enabled) }
            }.frame(minHeight: 320)
            HStack { Spacer(); Button(L("OK"), action: done).keyboardShortcut(.defaultAction) }
        }.padding(16).frame(width: 720, height: 480)
    }
}

struct EntryPickerView: View {
    let first: Entry
    let entries: [Entry]
    let done: (Entry?) -> Void
    @State private var search = ""
    @State private var selection: UUID?

    var filtered: [Entry] {
        let s = entries.sorted { ($0.group, $0.title, $0.username) < ($1.group, $1.title, $1.username) }
        guard !search.isEmpty else { return s }
        return s.filter { ($0.group + " " + $0.title + " " + $0.username).localizedCaseInsensitiveContains(search) }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(L("Select entry to compare")).font(.headline)
            Grid(alignment: .leading) {
                GridRow { Text(L("Group:")); Text(first.group) }
                GridRow { Text(L("Title:")); Text(first.title) }
                GridRow { Text(L("Username:")); Text(first.username) }
            }
            TextField(L("Search"), text: $search)
            Table(filtered, selection: $selection) {
                TableColumn(L("Group")) { Text($0.group) }
                TableColumn(L("Title")) { Text($0.title) }
                TableColumn(L("Username")) { Text($0.username) }
            }
            .contextMenu(forSelectionType: UUID.self) { _ in EmptyView() } primaryAction: { ids in
                if let id = ids.first { done(entries.first { $0.uuid == id }) }
            }
            .frame(minHeight: 260)
            HStack {
                Spacer()
                Button(L("Cancel")) { done(nil) }.keyboardShortcut(.cancelAction)
                Button(L("OK")) { done(entries.first { $0.uuid == selection }) }.keyboardShortcut(.defaultAction).disabled(selection == nil)
            }
        }.padding(16).frame(width: 520, height: 460)
    }
}
