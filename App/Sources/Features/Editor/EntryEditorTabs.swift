import AppKit
import SwiftUI
import AgentBrokerCore

/// Add/Edit property sheet (upstream CAddEdit_PropertySheet): Basic,
/// Additional, Dates and Times, Password Policy and Attachment tabs.
struct EntryEditorView: View {
    @ObservedObject var m: EntryEditorModel
    weak var window: NSWindow?
    let done: (Entry?) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            EditorBreadcrumb(m: m)
            TabView(selection: $m.tab) {
                AEBasicTab(m: m, window: window).frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top).padding(.top, 6).tabItem { Text(L("Basic")) }.tag(EntryEditorModel.Tab.basic)
                AEAdditionalTab(m: m).frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top).padding(.top, 6).tabItem { Text(L("Additional")) }.tag(EntryEditorModel.Tab.additional)
                AEDatesTab(m: m).frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top).padding(.top, 6).tabItem { Text(L("Dates and Times")) }.tag(EntryEditorModel.Tab.dates)
                AEPolicyTab(m: m).frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top).padding(.top, 6).tabItem { Text(L("Password Policy")) }.tag(EntryEditorModel.Tab.policy)
                AEAttachmentTab(m: m, window: window).frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top).padding(.top, 6).tabItem { Text(L("Attachment")) }.tag(EntryEditorModel.Tab.attachment)
            }
            HStack {
                Spacer()
                if m.readOnly {
                    Button(L("Close")) { done(nil) }.keyboardShortcut(.defaultAction)
                } else {
                    Button(L("Cancel")) { done(nil) }.keyboardShortcut(.cancelAction)
                    Button(L("OK")) { if let e = m.validatedEntry() { done(e) } }.keyboardShortcut(.defaultAction)
                }
            }
        }
        .padding(16)
        .frame(width: 720, height: 580)
    }
}

// MARK: - Layout helpers

private struct AERow<Content: View>: View {
    let label: String
    @ViewBuilder let content: Content
    var body: some View {
        GridRow {
            Text(label).gridColumnAlignment(.trailing).foregroundStyle(.secondary)
            content
        }
    }
}

private struct AERadio<T: Hashable>: View {
    let title: String
    let value: T
    @Binding var selection: T
    var onSelect: () -> Void = {}
    var body: some View {
        Button { if selection != value { selection = value; onSelect() } } label: {
            HStack(spacing: 4) {
                Image(systemName: selection == value ? "largecircle.fill.circle" : "circle").foregroundStyle(.tint)
                Text(title)
            }
        }
        .buttonStyle(.plain)
    }
}

private func trailingLabel(_ s: String) -> String { s.hasSuffix(":") ? s : s + ":" }

// MARK: - Basic

struct AEBasicTab: View {
    @ObservedObject var m: EntryEditorModel
    weak var window: NSWindow?
    @State private var lower = 0 // 0 = Notes, 1 = Custom Fields
    @State private var cfSelection: CustomField.ID?
    @State private var showNotes = true

    var ro: Bool { m.readOnly }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if m.isNew {
                Text(L("To add a new entry, simply fill in the fields below. At least a title and a password are required. If you have set a default username, it will appear in the username field."))
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Grid(alignment: .leading, horizontalSpacing: 8, verticalSpacing: 6) {
                AERow(label: L("Group:")) {
                    HStack(spacing: 4) {
                        TextField("", text: $m.edits.group)
                        Menu {
                            ForEach(m.groups, id: \.self) { g in Button(g) { m.edits.group = g } }
                        } label: { Image(systemName: "chevron.down") }
                        .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
                        .focusable(false)
                        .help(L("Choose an existing group"))
                    }
                    .disabled(ro)
                }
                AERow(label: L("Title:")) { TextField("", text: $m.edits.title).disabled(ro) }
                AERow(label: L("Username:")) { TextField("", text: $m.edits.username).disabled(ro) }
                AERow(label: L("Password:")) {
                    VStack(alignment: .leading, spacing: 3) {
                        EditorSecretField(label: "", text: $m.password, shown: m.showPassword).disabled(ro)
                        EditorStrengthMeter(password: m.password)
                    }
                }
                AERow(label: L("Confirm Password:")) {
                    EditorSecretField(label: "", text: $m.confirm, shown: false).disabled(ro || m.showPassword)
                }
                GridRow {
                    Color.clear.frame(width: 1, height: 1)
                    HStack {
                        Button(m.showPassword ? L("Hide") : L("Show")) {
                            if m.showPassword { m.confirm = m.password }
                            m.showPassword.toggle()
                        }
                        Button(L("Generate")) { m.generate() }.disabled(ro)
                        Button { m.copyPassword() } label: { Image(systemName: "doc.on.doc") }
                            .help(L("Copy password to clipboard"))
                        Spacer()
                        AETOTPCode(m: m)
                    }
                }
                AERow(label: L("URL:")) {
                    HStack {
                        TextField("", text: $m.edits.url).disabled(ro)
                        Button(L("Go")) { URLSupport.open(m.edits.url, alternate: NSEvent.modifierFlags.contains(.option)) }
                            .disabled(m.edits.url.isEmpty)
                    }
                }
                AERow(label: L("E-mail:")) {
                    HStack {
                        TextField("", text: $m.edits.email).disabled(ro)
                        Button(L("Send")) {
                            let s = m.edits.email.lowercased().hasPrefix("mailto:") ? m.edits.email : "mailto:" + m.edits.email
                            if let u = URL(string: s.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? s) { NSWorkspace.shared.open(u) }
                        }
                        .disabled(m.edits.email.isEmpty)
                    }
                }
            }
            Picker("", selection: $lower) {
                Text(L("Notes")).tag(0)
                Text(L("Custom Fields")).tag(1)
            }
            .pickerStyle(.segmented).labelsHidden().fixedSize()
            if lower == 0 {
                if showNotes {
                    EditorNotesView(text: $m.edits.notes, wrap: AppPrefs.shared.bool("NotesWordWrap"), editable: !ro)
                        .frame(minHeight: 110)
                } else {
                    Button(L("[Notes hidden - click here to display]")) { showNotes = true }
                        .frame(maxWidth: .infinity, minHeight: 110)
                }
            } else {
                customFields
            }
            aliasInfo
        }
        .padding(10)
        .onAppear { showNotes = m.isNew || m.session.prefs.bool("ShowNotesDefault") || m.edits.notes.isEmpty }
    }

    @ViewBuilder var aliasInfo: some View {
        if let b = m.aliasBase {
            HStack {
                Text(L("This is an alias of:"))
                Text(AliasSyntax.reference(to: b)).textSelection(.enabled).font(.body.monospaced())
            }
            .font(.callout)
        } else if !m.dependents.isEmpty {
            HStack {
                Text(m.isShortcutBase ? L("This is a shortcut base entry.") : L("This is an alias base entry."))
                Menu(m.isShortcutBase ? L("List of shortcuts:") : L("List of aliases:")) {
                    ForEach(m.dependents) { d in Text(AliasSyntax.reference(to: d)) }
                }
                .fixedSize()
            }
            .font(.callout)
        }
    }

    var customFields: some View {
        VStack(alignment: .leading, spacing: 4) {
            Table(m.edits.customFields, selection: $cfSelection) {
                TableColumn(L("Name")) { f in Text(f.name) }
                TableColumn(L("Value")) { f in Text(f.sensitive ? String(repeating: "•", count: 8) : f.value) }
            }
            .contextMenu(forSelectionType: CustomField.ID.self) { ids in
                if let id = ids.first, let f = m.edits.customFields.first(where: { $0.id == id }) {
                    Button(L("Copy")) {
                        Clipboard.shared.copy(f.value, sensitive: f.sensitive, action: L("Custom field copied"),
                                              excludeFromHistory: m.session.prefs.bool("ExcludeFromClipboardHistory"))
                    }
                }
            } primaryAction: { ids in if let id = ids.first, !ro { editField(id) } }
            .frame(minHeight: 100)
            HStack {
                Button(L("Add")) { editField(nil) }
                Button(L("Edit")) { if let id = cfSelection { editField(id) } }.disabled(cfSelection == nil)
                Button(L("Delete")) {
                    m.edits.customFields.removeAll { $0.id == cfSelection }; cfSelection = nil
                }
                .disabled(cfSelection == nil)
            }
            .disabled(ro)
        }
    }

    /// IDD_CUSTOMFIELD_EDIT
    func editField(_ id: CustomField.ID?) {
        guard let window else { return }
        let existing = id.flatMap { i in m.edits.customFields.first { $0.id == i } }
        EditorSheet.present(on: window) { sheet in
            AECustomFieldEditor(field: existing ?? CustomField(name: "", value: "")) { result in
                sheet.close()
                guard let result else { return }
                if let i = m.edits.customFields.firstIndex(where: { $0.id == result.id }) { m.edits.customFields[i] = result }
                else { m.edits.customFields.append(result); cfSelection = result.id }
            }
        }
    }
}

struct AECustomFieldEditor: View {
    @State var field: CustomField
    let done: (CustomField?) -> Void
    @State private var show = false

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(L("Custom Field")).font(.headline)
            Grid(alignment: .leading) {
                AERow(label: L("Name:")) { TextField("", text: $field.name) }
                AERow(label: L("Value:")) {
                    HStack {
                        EditorSecretField(label: "", text: $field.value, shown: !field.sensitive || show)
                        if field.sensitive { Button(show ? L("Hide") : L("Show")) { show.toggle() } }
                    }
                }
                GridRow {
                    Color.clear.frame(width: 1, height: 1)
                    Toggle(L("Mask value as password"), isOn: $field.sensitive)
                }
            }
            HStack {
                Spacer()
                Button(L("Cancel")) { done(nil) }.keyboardShortcut(.cancelAction)
                Button(L("OK")) { done(field) }.keyboardShortcut(.defaultAction)
                    .disabled(field.name.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        }
        .padding(16).frame(width: 400)
    }
}

/// Live authentication code next to the password (upstream IDC_STATIC_TWOFACTORCODE).
struct AETOTPCode: View {
    @ObservedObject var m: EntryEditorModel
    var params: TOTPParameters? {
        if !m.edits.twoFactorKey.isEmpty {
            var p = m.original.totp ?? TOTPParameters(base32Secret: m.edits.twoFactorKey)
            p.base32Secret = m.edits.twoFactorKey; p.digits = m.edits.totpDigits; p.timeStep = m.edits.totpTimeStep
            return p
        }
        return m.aliasBase?.totp
    }
    var body: some View {
        if let p = params {
            TimelineView(.periodic(from: .now, by: 1)) { ctx in
                let code = (try? p.codeString(at: ctx.date)) ?? "—"
                Button {
                    Clipboard.shared.copy(code, sensitive: true, action: L("Authentication code copied"),
                                          excludeFromHistory: m.session.prefs.bool("ExcludeFromClipboardHistory"))
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "clock")
                        Text(code).font(.body.monospacedDigit())
                        Text("\(p.secondsRemaining(at: ctx.date))s").foregroundStyle(.secondary).font(.callout)
                    }
                }
                .help(L("Click to copy the authentication code"))
            }
        }
    }
}

// MARK: - Additional

struct AEAdditionalTab: View {
    @ObservedObject var m: EntryEditorModel
    @State private var histSel: Int?
    var ro: Bool { m.readOnly }

    func dcaBinding(_ kp: WritableKeyPath<EntryEdits, Int?>, pref: String) -> Binding<Int> {
        Binding(get: { m.edits[keyPath: kp] ?? AppPrefs.shared.int(pref) },
                set: { m.edits[keyPath: kp] = $0 })
    }

    func dcaPicker(_ kp: WritableKeyPath<EntryEdits, Int?>, pref: String) -> some View {
        let def = AppPrefs.shared.int(pref)
        return Picker("", selection: dcaBinding(kp, pref: pref)) {
            ForEach(EditorText.dcaNames, id: \.0) { v, name in
                Text(v == def ? name + L(" (application default)") : name).tag(v)
            }
        }
        .labelsHidden()
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                GroupBox(L("Autotype")) {
                    Grid(alignment: .leading, horizontalSpacing: 8, verticalSpacing: 6) {
                        AERow(label: L("Default:")) { Text(m.defaultAutotypeText).font(.body.monospaced()).textSelection(.enabled) }
                        AERow(label: L("Autotype:")) { TextField("", text: $m.edits.autotype).font(.body.monospaced()).disabled(ro) }
                    }.padding(4)
                }
                Grid(alignment: .leading, horizontalSpacing: 8, verticalSpacing: 6) {
                    AERow(label: L("Run Cmd:")) { TextField("", text: $m.edits.runCommand).font(.body.monospaced()).disabled(ro) }
                    AERow(label: L("Double-Click Action:")) { dcaPicker(\.doubleClickAction, pref: "DoubleClickAction").disabled(ro) }
                    AERow(label: L("Shift Double-Click Action:")) { dcaPicker(\.shiftDoubleClickAction, pref: "ShiftDoubleClickAction").disabled(ro) }
                    AERow(label: L("Keyboard Shortcut:")) {
                        EntryShortcutRecorder(value: $m.edits.keyboardShortcut, disabled: ro) { v in
                            m.session.db.entries.first { $0.keyboardShortcut == v && $0.uuid != m.original.uuid }?.title
                        }
                    }
                }
                GroupBox(L("Authenticator Secret")) {
                    Grid(alignment: .leading, horizontalSpacing: 8, verticalSpacing: 6) {
                        AERow(label: L("Key:")) {
                            HStack {
                                EditorSecretField(label: "", text: $m.edits.twoFactorKey, shown: m.showTOTPKey).disabled(ro)
                                    .help(L("Enter the authentication secret key. This usually taken from the authenticator setup page."))
                                    .onChange(of: m.edits.twoFactorKey) { _, v in
                                        // An otpauth:// link pasted in: keep its key, length and step.
                                        if v.lowercased().hasPrefix("otpauth://"), let setup = try? TOTPSetup.parse(v) { applySetup(setup) }
                                    }
                                Button(m.showTOTPKey ? L("Hide") : L("Show")) { m.showTOTPKey.toggle() }
                                Button(L("Paste QR Code")) { pasteSetupKey() }.disabled(ro)
                                    .help(L("Paste a copied two-factor QR code image, otpauth:// link or setup key."))
                            }
                        }
                        AERow(label: L("Code length:")) {
                            Stepper("\(m.edits.totpDigits)", value: $m.edits.totpDigits, in: 6...10).disabled(ro)
                        }
                        AERow(label: L("Time step (seconds):")) {
                            Stepper("\(m.edits.totpTimeStep)", value: $m.edits.totpTimeStep, in: 1...255).disabled(ro)
                        }
                    }.padding(4)
                }
                history
            }
            .padding(10)
        }
    }

    struct HistoryRow: Identifiable { let id: Int; let changed: Date; let password: String }

    var historyItems: [HistoryRow] {
        guard !m.edits.clearHistory else { return [] }
        return m.edits.history.entries.sorted { $0.changed > $1.changed }.enumerated()
            .map { HistoryRow(id: $0.offset, changed: $0.element.changed, password: $0.element.password) }
    }

    var history: some View {
        GroupBox(L("Password History")) {
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Toggle(L("Keep"), isOn: $m.keepHistory)
                    TextField("", value: $m.maxHistory, format: .number).frame(width: 44).disabled(!m.keepHistory)
                    Stepper("", value: $m.maxHistory, in: 0...255).labelsHidden().disabled(!m.keepHistory)
                    Text(L("last passwords"))
                }
                .disabled(ro || m.isAlias)
                if !m.isNew {
                    Table(historyItems, selection: $histSel) {
                        TableColumn(L("Set Date/Time")) { i in Text(Fmt.date(i.changed)) }
                        TableColumn(L("Password")) { i in Text(i.password).font(.body.monospaced()) }
                    }
                    .contextMenu(forSelectionType: HistoryRow.ID.self) { _ in } primaryAction: { ids in
                        if let id = ids.first, let i = historyItems.first(where: { $0.id == id }) { copy(i.password) }
                    }
                    .frame(height: 110)
                    HStack {
                        Button(L("Clear History")) { m.edits.clearHistory = true }.disabled(ro || historyItems.isEmpty)
                        Spacer()
                        Button(L("Copy All")) {
                            copy(historyItems.map { Fmt.date($0.changed) + "\t" + $0.password }.joined(separator: "\n"))
                        }
                        .disabled(historyItems.isEmpty)
                    }
                }
            }
            .padding(4)
        }
    }

    func copy(_ s: String) {
        Clipboard.shared.copy(s, sensitive: true, action: L("Password history copied"),
                              excludeFromHistory: m.session.prefs.bool("ExcludeFromClipboardHistory"))
    }
}

// MARK: - Dates and Times

extension AEAdditionalTab {
    func applySetup(_ setup: TOTPSetup) {
        m.edits.twoFactorKey = setup.parameters.base32Secret
        m.edits.totpDigits = setup.parameters.digits
        m.edits.totpTimeStep = setup.parameters.timeStep
    }

    /// From the clipboard: a QR code image (Control-click it in the browser › Copy Image),
    /// an otpauth:// link or the key written out.
    func pasteSetupKey() {
        guard let text = SetupKeyReader.fromPasteboard() else {
            let raw = NSPasteboard.general.string(forType: .string) ?? ""
            var why = L("There's no QR code, otpauth:// link or setup key on the clipboard.")
            if !raw.isEmpty { do { _ = try TOTPSetup.parse(raw) } catch { why = SetupKeyReader.explain(error) } }
            Alerts.info(L("Authentication Code Error"), info: why)
            return
        }
        if let setup = try? TOTPSetup.parse(text) { applySetup(setup) }
    }
}

struct AEDatesTab: View {
    @ObservedObject var m: EntryEditorModel
    var ro: Bool { m.readOnly || m.isAlias }

    var originalExpiry: String {
        guard let x = m.original.expires else { return L("Never") }
        var s = DateFormatter.localizedString(from: x, dateStyle: .medium, timeStyle: .none)
        if m.original.expiryIntervalDays > 0 { s += " " + String(format: L("(every %d days)"), m.original.expiryIntervalDays) }
        return s
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            GroupBox(L("Password Expiry")) {
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        AERadio(title: L("On"), value: .onDate, selection: $m.expiryHow) { m.recomputeExpiry() }.frame(width: 60, alignment: .leading)
                        DatePicker("", selection: Binding(get: { m.expiryDate }, set: { if $0 != m.expiryDate { m.expiryDate = $0; m.recomputeExpiry() } }),
                                   in: min(m.expiryDate, Date())..., displayedComponents: .date)
                            .labelsHidden().disabled(m.expiryHow != .onDate)
                    }
                    HStack {
                        AERadio(title: L("In"), value: .inDays, selection: $m.expiryHow) { m.recomputeExpiry() }.frame(width: 60, alignment: .leading)
                        let days = Binding(get: { m.expiryDays }, set: { if $0 != m.expiryDays { m.expiryDays = $0; m.recomputeExpiry() } })
                        Group {
                            TextField("", value: days, format: .number).frame(width: 60)
                            Stepper("", value: days, in: 1...(m.recurring ? 3650 : 18250)).labelsHidden()
                            Text(L("days"))
                            Toggle(L("Recurring"), isOn: Binding(get: { m.recurring }, set: { if $0 != m.recurring { m.recurring = $0; m.recomputeExpiry() } }))
                                .padding(.leading, 20)
                        }
                        .disabled(m.expiryHow != .inDays)   // the "In" radio itself must stay enabled
                    }
                    AERadio(title: L("Never"), value: .never, selection: $m.expiryHow) { m.recomputeExpiry() }
                    HStack {
                        Text(L("Original Value:")).foregroundStyle(.secondary)
                        Text(originalExpiry)
                    }
                    if m.isAlias {
                        Text(L("An alias uses its base entry's password expiry.")).font(.callout).foregroundStyle(.secondary)
                    }
                }
                .padding(4)
                .disabled(ro)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            if !m.isNew {
                GroupBox(L("Statistics")) {
                    Grid(alignment: .leading, horizontalSpacing: 8, verticalSpacing: 6) {
                        stat(L("Created on:"), m.original.created)
                        stat(L("Last accessed on:"), m.original.lastAccessed)
                        stat(L("Password last changed on:"), m.original.passwordModified)
                        stat(L("Other value last changed on:"), m.original.modified)
                        AERow(label: L("Entry size:")) { Text(ByteCountFormatter.string(fromByteCount: Int64(m.original.size), countStyle: .file) + " (\(m.original.size))") }
                        AERow(label: L("Entry Unique ID:")) { Text(m.original.uuid.uuidString.lowercased()).font(.body.monospaced()).textSelection(.enabled) }
                    }
                    .padding(4)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            Spacer()
        }
        .padding(10)
    }

    func stat(_ label: String, _ d: Date?) -> some View {
        AERow(label: label) { Text(d.map { Fmt.date($0) } ?? L("Unknown")) }
    }
}

// MARK: - Password Policy

struct AEPolicyTab: View {
    @ObservedObject var m: EntryEditorModel
    var ro: Bool { m.readOnly || m.isAlias }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                if m.isAlias {
                    Text(L("An alias uses its base entry's password policy.")).font(.callout).foregroundStyle(.secondary)
                }
                GroupBox(L("Random password generation rules")) {
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            AERadio(title: L("Use Named Policy"), value: false, selection: $m.useSpecificPolicy) { m.selectNamedPolicy(m.namedPolicy) }
                            Picker("", selection: Binding(get: { m.namedPolicy }, set: { m.selectNamedPolicy($0) })) {
                                Text(L("Default Policy")).tag("")
                                ForEach(m.namedPolicies.keys.sorted(), id: \.self) { Text($0).tag($0) }
                                if !m.namedPolicy.isEmpty && m.namedPolicies[m.namedPolicy] == nil {
                                    Text(m.namedPolicy).tag(m.namedPolicy)
                                }
                            }
                            .labelsHidden().frame(maxWidth: 260)
                            .disabled(m.useSpecificPolicy)
                        }
                        AERadio(title: L("Use the Policy below:"), value: true, selection: $m.useSpecificPolicy)
                        Divider()
                        PolicyFormView(form: $m.policyForm, enabled: m.useSpecificPolicy && !ro)
                    }
                    .padding(4)
                    .disabled(ro)
                }
            }
            .padding(10)
        }
    }
}

// MARK: - Attachment

struct AEAttachmentTab: View {
    @ObservedObject var m: EntryEditorModel
    weak var window: NSWindow?
    var ro: Bool { m.readOnly }
    var att: EntryAttachment? { m.edits.attachment }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Group {
                if let a = att, let img = NSImage(data: a.content) {
                    Image(nsImage: img).resizable().scaledToFit()
                } else if att != nil {
                    Text(L("Preview Unavailable")).foregroundStyle(.secondary)
                } else {
                    Text(L("No attachment")).foregroundStyle(.secondary)
                }
            }
            .frame(maxWidth: .infinity, minHeight: 200, maxHeight: 230)
            .background(RoundedRectangle(cornerRadius: 6).stroke(.quaternary))
            .contentShape(Rectangle())
            .onTapGesture(count: 2) { viewAttachment() }
            .help(att == nil ? "" : L("View Attachment"))
            Grid(alignment: .leading, horizontalSpacing: 8, verticalSpacing: 6) {
                AERow(label: L("Name:")) {
                    TextField("", text: Binding(get: { att?.title ?? "" }, set: { if m.edits.attachment != nil { m.edits.attachment!.title = $0 } }))
                        .disabled(ro || att == nil)
                }
                AERow(label: L("File:")) { Text(att?.fileName ?? "").textSelection(.enabled).lineLimit(1).truncationMode(.middle) }
            }
            HStack {
                Button(L("Import...")) { importFile() }.disabled(ro || att != nil)
                Spacer()
                Button(L("Export...")) { exportFile() }.disabled(att == nil)
                Spacer()
                Button(L("Remove")) { m.edits.attachment = nil }.disabled(ro || att == nil)
            }
            GroupBox(L("Attachment Properties")) {
                Grid(alignment: .leading, horizontalSpacing: 8, verticalSpacing: 4) {
                    AERow(label: L("Media Type:")) { Text(att.map { $0.mediaType == "unknown" ? L("Unknown") : $0.mediaType } ?? "") }
                    AERow(label: L("File Size:")) { Text(att.map { ByteCountFormatter.string(fromByteCount: Int64($0.content.count), countStyle: .file) } ?? "") }
                    AERow(label: L("Creation date:")) { Text(att.map { $0.created.map { Fmt.date($0) } ?? L("N/A") } ?? "") }
                    AERow(label: L("Last Modified date:")) { Text(att.map { $0.modified.map { Fmt.date($0) } ?? L("N/A") } ?? "") }
                }
                .padding(4)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            Spacer()
        }
        .padding(10)
    }

    /// CAddEdit_Attachment::OnAttImport. A V4 attachment keeps the file's
    /// folder and times too (CItemAtt::Import); V3 stores only its
    /// modification time, so its creation date shows until the editor closes.
    func importFile() {
        let p = NSOpenPanel()
        p.canChooseDirectories = false; p.allowsMultipleSelection = false
        guard p.runModal() == .OK, let u = p.url else { return }
        do {
            let a = try EntryAttachment(importing: u)
            if m.edits.v4Attachment && a.content.isEmpty {
                // A V4 attachment record must have content (upstream rejects the whole file otherwise).
                EditorAlerts.message(L("The file is empty, so it can't be attached.")); return
            }
            m.edits.attachment = a
        } catch {
            EditorAlerts.message(L("Could not read the file."), info: error.localizedDescription)
        }
    }

    func viewAttachment() {
        guard let a = att, let w = window else { return }
        AttachmentSupport.view(title: a.title, fileName: a.fileName, mediaType: a.mediaType, data: a.content, on: w)
    }

    func exportFile() {
        guard let a = att, let w = window else { return }
        AttachmentSupport.export(title: a.title, fileName: a.fileName, mediaType: a.mediaType, data: a.content,
                                 times: (a.created, a.modified), on: w)
    }
}


/// The editor's header: "Edit Entry", then the entry as a breadcrumb (Group › Subgroup ›
/// Title) with its username underneath.
private struct EditorBreadcrumb: View {
    @ObservedObject var m: EntryEditorModel
    var body: some View {
        if m.isNew {
            Text(L("Add Entry")).font(.headline)
        } else {
            VStack(alignment: .leading, spacing: 3) {
                Text(m.readOnly ? L("View Entry") : L("Edit Entry")).font(.callout).foregroundStyle(.secondary)
                HStack(spacing: 5) {
                    ForEach(Array(groups.enumerated()), id: \.offset) { _, g in
                        Text(g).foregroundStyle(.secondary)
                        Image(systemName: "chevron.right").font(.callout.weight(.semibold)).foregroundStyle(.tertiary)
                    }
                    Text(m.original.title.isEmpty ? L("(untitled)") : m.original.title).fontWeight(.semibold)
                }
                .font(.title3).lineLimit(1).truncationMode(.head)
                if !m.original.username.isEmpty {
                    Text(m.original.username).font(.callout).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                }
            }
        }
    }
    private var groups: [String] { m.original.group.isEmpty ? [] : m.original.group.components(separatedBy: ".") }
}
