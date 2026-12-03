import AppKit
import SwiftUI
import AgentBrokerCore

/// Add / Edit / View Entry (upstream CAddEdit_PropertySheet). Completion gets
/// the edited entry, or nil on Cancel / Close.
@MainActor enum EntryEditorPanel {
    /// `restoring`: the draft being reopened after an unlock (`entry` is its edited entry).
    static func present(on w: NSWindow, session: DatabaseSession, entry: Entry, isNew: Bool, readOnly: Bool = false,
                        restoring: DatabaseSession.EditorDraft? = nil, completion: @escaping (Entry?) -> Void) {
        let model = EntryEditorModel(session: session, entry: entry, isNew: isNew, readOnly: readOnly || session.isReadOnly, restoring: restoring)
        let sheet = EditorSheet.present(on: w, title: model.headerTitle) { sheet in
            EntryEditorView(m: model, window: sheet.window) { result in
                sheet.close()
                completion(result)
            }
        }
        // Locking while editing: keep the unsaved edits (encrypted) and reopen them after unlocking.
        sheet.onWillLock(session) {
            guard !model.readOnly else { return }
            let draft = model.draftEntry()
            if restoring != nil || draft != model.original || model.password != model.originalPasswordText || model.confirm != model.password {
                session.keepDraft(.init(entry: draft, baseline: model.original, isNew: isNew, password: model.password, confirm: model.confirm))
            }
        }
        sheet.closeOnLock(session) { sheet.close(); completion(nil) }
    }
}

/// Edit Shortcut (upstream CEditShortcutDlg, IDD_EDIT_SHORTCUT).
@MainActor enum ShortcutEditorPanel {
    static func present(on w: NSWindow, session: DatabaseSession, entry: Entry, completion: @escaping (Entry?) -> Void) {
        let readOnly = session.isReadOnly
        let sheet = EditorSheet.present(on: w, title: readOnly ? L("View Shortcut") : L("Edit Shortcut")) { sheet in
            ShortcutEditorView(session: session, entry: entry, readOnly: readOnly) { result in
                sheet.close()
                completion(result)
            }
        }
        sheet.closeOnLock(session) { sheet.close(); completion(nil) }
    }
}

struct ShortcutEditorView: View {
    let session: DatabaseSession
    let entry: Entry
    let readOnly: Bool
    let done: (Entry?) -> Void
    @State private var group: String
    @State private var title: String
    @State private var username: String

    init(session: DatabaseSession, entry: Entry, readOnly: Bool, done: @escaping (Entry?) -> Void) {
        self.session = session; self.entry = entry; self.readOnly = readOnly; self.done = done
        _group = State(initialValue: entry.group)
        _title = State(initialValue: entry.title)
        _username = State(initialValue: entry.username)
    }

    var base: Entry? { session.db.base(of: entry) }

    /// «g» «t» «u», with a space for an empty group or user (as upstream).
    var target: String {
        guard let b = base else { return "" }
        return "«\(b.group.isEmpty ? " " : b.group)» «\(b.title)» «\(b.username.isEmpty ? " " : b.username)»"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(L("This is a shortcut to base entry:"))
            Text(target).textSelection(.enabled).padding(4)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(RoundedRectangle(cornerRadius: 4).stroke(.quaternary))
            Grid(alignment: .leading, horizontalSpacing: 8, verticalSpacing: 6) {
                GridRow {
                    Text(L("Group:")).gridColumnAlignment(.trailing)
                    HStack(spacing: 4) {
                        TextField("", text: $group)
                        Menu {
                            ForEach(session.db.allGroups, id: \.self) { g in Button(g) { group = g } }
                        } label: { Image(systemName: "chevron.down") }
                        .menuStyle(.borderlessButton).fixedSize()
                    }
                }
                GridRow { Text(L("Title:")); TextField("", text: $title) }
                GridRow { Text(L("Username:")); TextField("", text: $username) }
            }
            .disabled(readOnly)
            GroupBox(L("Date/Time Information")) {
                Grid(alignment: .leading, horizontalSpacing: 8, verticalSpacing: 4) {
                    row(L("Created on:"), entry.created)
                    row(L("Target last changed on:"), base?.passwordModified)
                    row(L("Last accessed on:"), entry.lastAccessed)
                    row(L("Any field last changed on:"), entry.modified)
                    GridRow {
                        Text(L("Entry Unique ID:")).gridColumnAlignment(.trailing).foregroundStyle(.secondary)
                        Text(entry.uuid.uuidString.lowercased()).font(.callout.monospaced()).textSelection(.enabled)
                    }
                }
                .padding(4).frame(maxWidth: .infinity, alignment: .leading)
            }
            HStack {
                Spacer()
                if readOnly {
                    Button(L("Close")) { done(nil) }.keyboardShortcut(.defaultAction)
                } else {
                    Button(L("Cancel")) { done(nil) }.keyboardShortcut(.cancelAction)
                    Button(L("OK"), action: ok).keyboardShortcut(.defaultAction)
                }
            }
        }
        .padding(16).frame(width: 460)
    }

    func row(_ label: String, _ d: Date?) -> some View {
        GridRow {
            Text(label).gridColumnAlignment(.trailing).foregroundStyle(.secondary)
            Text(d.map { Fmt.date($0) } ?? L("Unknown"))
        }
    }

    /// CEditShortcutDlg::OnOK
    func ok() {
        func clean(_ s: String) -> String { s.allSatisfy(\.isWhitespace) ? "" : s }
        let g = clean(group), t = clean(title)
        var u = clean(username)
        if t.isEmpty { EditorAlerts.message(L("This entry must have a title.")); return }
        if g.hasPrefix(".") { EditorAlerts.message(L("A dot cannot be used as the first character of the Group field.")); return }
        if session.db.entries.contains(where: { $0.uuid != entry.uuid && $0.group == g && $0.title == t && $0.username == u }) {
            EditorAlerts.message(L("An entry or shortcut with the same Group, Title and Username already exists.")); return
        }
        if u.isEmpty, session.prefs.bool("UseDefaultUser") { u = session.prefs.string("DefaultUsername") }
        var e = entry
        if e.group != g { e.group = g }
        if e.title != t { e.title = t }
        if e.username != u { e.username = u }
        if e != entry { e.modified = Date() }
        done(e)
    }
}
