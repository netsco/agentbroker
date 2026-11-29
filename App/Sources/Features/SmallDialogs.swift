import AppKit
import SwiftUI
import PasswordSafeCore

// MARK: - Authentication Code (IDD_DISPLAY_AUTH_CODE)

@MainActor enum AuthCodePanel {
    static func present(on w: NSWindow, title: String, params: TOTPParameters, copy: @escaping (String) -> Void) {
        EditorSheet.present(on: w, title: L("Authentication Code")) { sheet in
            AuthCodeView(title: title, params: params, copy: copy) { sheet.close() }
        }
    }
}

struct AuthCodeView: View {
    let title: String
    let params: TOTPParameters
    let copy: (String) -> Void
    let close: () -> Void
    @State private var copied = false

    var body: some View {
        VStack(spacing: 12) {
            Text(title).font(.headline).lineLimit(1).truncationMode(.middle)
            TimelineView(.periodic(from: .now, by: 1)) { ctx in
                let code = (try? params.codeString(at: ctx.date))
                let left = params.secondsRemaining(at: ctx.date)
                HStack(spacing: 14) {
                    ZStack {
                        Circle().stroke(.quaternary, lineWidth: 4)
                        Circle().trim(from: 0, to: CGFloat(left) / CGFloat(max(params.timeStep, 1)))
                            .stroke(left <= 5 ? Color.red : Color.accentColor, style: StrokeStyle(lineWidth: 4, lineCap: .round))
                            .rotationEffect(.degrees(-90))
                            .animation(.linear(duration: 1), value: left)
                        Text("\(left)").font(.caption.monospacedDigit())
                    }
                    .frame(width: 38, height: 38)
                    Text(code.map(Self.grouped) ?? L("Invalid authenticator secret"))
                        .font(.system(size: 28, weight: .medium, design: .monospaced))
                        .textSelection(.enabled)
                    Button {
                        if let code { copy(code); copied = true }
                    } label: { Label(L("Copy"), systemImage: "doc.on.doc") }
                    .disabled(code == nil)
                    .help(L("Copy authentication code to clipboard"))
                }
            }
            if copied { Text(L("Authentication code copied")).font(.caption).foregroundStyle(.secondary) }
            HStack {
                Spacer()
                Button(L("Close"), action: close).keyboardShortcut(.defaultAction)
            }
        }
        .padding(16).frame(minWidth: 340)
    }

    /// "123 456" for readability (the copied code has no space).
    static func grouped(_ c: String) -> String {
        guard c.count == 6 || c.count == 8 else { return c }
        let h = c.count / 2
        return String(c.prefix(h)) + " " + String(c.suffix(h))
    }
}

// MARK: - Show a subset of the Password (IDD_PASSWORDSUBSET)

@MainActor enum PasswordSubsetPanel {
    static func present(on w: NSWindow, password: String) {
        EditorSheet.present(on: w, title: L("Show a subset of the Password")) { sheet in
            PasswordSubsetView(password: password) { sheet.close() }
        }
    }
}

struct PasswordSubsetView: View {
    let password: String
    let close: () -> Void
    @State private var positions = ""
    @State private var message = ""
    @FocusState private var focused: Bool

    /// Evaluated as typed, including a last position not yet followed by a separator.
    var result: PasswordSubset.Result { PasswordSubset.evaluate(positions, password: password) }

    var warning: String? {
        guard let p = result.problem else { return nil }
        switch p {
        case .indexTooBig: return String(format: L("Index points after the end of the password (length %d)."), password.count)
        case .indexTooSmall: return String(format: L("Index points before the start of the password (length %d)."), password.count)
        case .invalid: return L("Enter positions of password characters separated by spaces, commas or semi-colons (or * for full password).")
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(L("Enter positions of password characters separated by spaces, commas or semi-colons (or * for full password)."))
                .fixedSize(horizontal: false, vertical: true)
            Grid(alignment: .leading, horizontalSpacing: 8, verticalSpacing: 8) {
                GridRow {
                    Text(L("Positions:")).gridColumnAlignment(.trailing)
                    TextField("", text: Binding(get: { positions }, set: {
                        positions = String($0.filter { $0.isNumber || "-*,; ".contains($0) }); message = ""
                    }))
                    .focused($focused)
                }
                GridRow {
                    Text(L("Values:"))
                    HStack {
                        Text(result.problem == nil ? result.spaced : "")
                            .font(.body.monospaced()).textSelection(.enabled)
                            .frame(maxWidth: .infinity, minHeight: 22, alignment: .leading)
                            .padding(.horizontal, 4)
                            .background(RoundedRectangle(cornerRadius: 4).stroke(.quaternary))
                        Button {
                            Clipboard.shared.copy(result.subset, sensitive: true, action: L("Password copied to clipboard"), excludeFromHistory: true)
                            message = L("Password copied to clipboard")
                        } label: { Image(systemName: "doc.on.doc") }
                        .disabled(result.problem != nil || result.characters.isEmpty)
                        .help(L("Copy password to clipboard"))
                    }
                }
            }
            if let w = warning { Text(w).foregroundStyle(.red).font(.callout) }
            else if !message.isEmpty { Text(message).font(.callout) }
            HStack {
                Spacer()
                Button(L("Close"), action: close).keyboardShortcut(.defaultAction)
            }
        }
        .padding(16).frame(width: 420)
        .onAppear { focused = true }
    }
}

// MARK: - Properties (owned elsewhere)

// STUB: to be implemented (see docs/PARITY.md).
typealias PropertiesPanel = DatabasePropertiesPanel

// MARK: - Advanced Find Options (IDD_ADVANCED, FIND)

@MainActor enum FindOptionsPanel {
    static func present(on w: NSWindow, options: FindOptions, completion: @escaping (FindOptions) -> Void) {
        EditorSheet.present(on: w, title: L("Advanced Find Options")) { sheet in
            FindOptionsView(options: options) { r in
                sheet.close()
                if let r { completion(r) }
            }
        }
    }
}

struct FindOptionsView: View {
    /// The password is searched via FindOptions.includePassword.
    static let passwordTag: UInt8 = FieldType.password

    static let fields: [(UInt8, String)] = [
        (FieldType.group, L("Group")), (FieldType.title, L("Title")), (FieldType.user, L("Username")),
        (passwordTag, L("Password")), (FieldType.notes, L("Notes")), (FieldType.url, L("URL")),
        (FieldType.autotype, L("Autotype")),
        (FieldType.runCommand, L("Run Command")), (FieldType.email, L("E-mail")),
        (FieldType.symbols, L("Symbols")), (FieldType.customText, L("Custom Fields")),
        (FieldType.attTitle, L("Title") + " (" + L("Attachment") + ")"),
        (FieldType.attFileName, L("File Name") + " (" + L("Attachment") + ")"),
    ]

    @State private var selected: Set<UInt8>
    @State private var useSubset: Bool
    @State private var subField: UInt8
    @State private var subRule: MatchRule
    @State private var subText: String
    @State private var subCase: Bool
    let done: (FindOptions?) -> Void

    init(options: FindOptions, done: @escaping (FindOptions?) -> Void) {
        var s = options.fields
        if options.includePassword { s.insert(Self.passwordTag) } else { s.remove(Self.passwordTag) }
        _selected = State(initialValue: s)
        _useSubset = State(initialValue: options.subset != nil)
        _subField = State(initialValue: options.subset?.field ?? FieldType.group)
        _subRule = State(initialValue: options.subset?.rule ?? .contains)
        _subText = State(initialValue: options.subset?.text ?? "")
        _subCase = State(initialValue: options.subset?.caseSensitive ?? false)
        self.done = done
    }

    static func subsetFieldName(_ f: UInt8) -> String {
        switch f {
        case FieldType.group: L("Group")
        case FieldType.title: L("Title")
        case FieldType.user: L("Username")
        case FieldType.url: L("URL")
        case FieldType.notes: L("Notes")
        default: L("Group/Title")
        }
    }

    var available: [(UInt8, String)] { Self.fields.filter { !selected.contains($0.0) }.sorted { $0.1 < $1.1 } }
    var chosen: [(UInt8, String)] { Self.fields.filter { selected.contains($0.0) }.sorted { $0.1 < $1.1 } }
    @State private var availSel: Set<UInt8> = []
    @State private var chosenSel: Set<UInt8> = []

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(L("Advanced Find Options")).font(.headline)
            GroupBox {
                VStack(alignment: .leading, spacing: 6) {
                    Toggle(L("Restrict to a subset of entries:"), isOn: $useSubset)
                    HStack {
                        Text(L("Where"))
                        Picker("", selection: $subField) {
                            ForEach(EntrySubset.fields, id: \.self) { Text(Self.subsetFieldName($0)).tag($0) }
                        }.labelsHidden().frame(width: 130)
                        Picker("", selection: $subRule) {
                            ForEach(MatchRule.allCases, id: \.self) { Text(L($0.englishName)).tag($0) }
                        }.labelsHidden().frame(width: 170)
                        TextField("", text: $subText)
                    }.disabled(!useSubset)
                    Toggle(L("Case sensitive"), isOn: $subCase).disabled(!useSubset)
                }.frame(maxWidth: .infinity, alignment: .leading)
            }
            HStack(alignment: .center, spacing: 8) {
                VStack(alignment: .leading) {
                    Text(L("Available Fields:"))
                    List(available, id: \.0, selection: $availSel) { Text($0.1) }.frame(width: 190, height: 230)
                }
                VStack(spacing: 6) {
                    Button(">") { selected.formUnion(availSel); availSel = [] }.disabled(availSel.isEmpty)
                    Button(">>") { selected = Set(Self.fields.map(\.0)); availSel = [] }
                    Spacer().frame(height: 20)
                    Button("<") { selected.subtract(chosenSel); chosenSel = [] }.disabled(chosenSel.isEmpty)
                    Button("<<") { selected = []; chosenSel = [] }
                }
                VStack(alignment: .leading) {
                    Text(L("Selected Fields:"))
                    List(chosen, id: \.0, selection: $chosenSel) { Text($0.1) }.frame(width: 190, height: 230)
                }
            }
            HStack {
                Button(L("Reset")) { selected = FindOptions().fields.union(FindOptions().includePassword ? [Self.passwordTag] : []) }
                Spacer()
                Button(L("Cancel")) { done(nil) }.keyboardShortcut(.cancelAction)
                Button(L("OK")) {
                    guard !selected.isEmpty else { EditorAlerts.message(L("No fields selected for searching!")); return }
                    if useSubset && subText.isEmpty { EditorAlerts.message(L("Please enter the text to restrict the subset of entries.")); return }
                    var o = FindOptions()
                    o.subset = useSubset ? EntrySubset(field: subField, rule: subRule, text: subText, caseSensitive: subCase) : nil
                    o.includePassword = selected.contains(Self.passwordTag)
                    o.fields = selected.subtracting([Self.passwordTag])
                    done(o)
                }
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(16)
    }
}

// MARK: - Generate Password (Manage › Generate Password, IDS_GENERATEPASSWORD)

@MainActor enum GeneratorWindow {
    private static var controller: NSWindowController?

    static func show(session: DatabaseSession?) {
        let s = (session?.isLocked ?? true) ? nil : session
        let w = controller?.window ?? {
            let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 460, height: 560), styleMask: [.titled, .closable, .miniaturizable],
                             backing: .buffered, defer: false)
            w.isReleasedWhenClosed = false
            w.sharingType = LaunchOptions.allowScreenCapture ? .readOnly : .none
            w.title = L("Generate Password")
            return w
        }()
        w.contentViewController = NSHostingController(rootView: GeneratorView(session: s))
        if controller == nil { controller = NSWindowController(window: w); w.center() }
        controller?.showWindow(nil)
        w.makeKeyAndOrderFront(nil)
    }
}

struct GeneratorView: View {
    let session: DatabaseSession?
    let named: [String: PasswordPolicy]
    let defaultPolicy: PasswordPolicy
    let databaseSymbols: String
    @State private var useNamed = false
    @State private var policyName = ""
    @State private var form: PolicyForm
    @State private var password = ""
    @State private var message = ""

    init(session: DatabaseSession?) {
        self.session = session
        let prefs = session?.prefs ?? DatabasePreferences()
        named = session?.db.namedPolicies ?? [:]
        defaultPolicy = prefs.defaultPolicy
        databaseSymbols = prefs.string("DefaultSymbols")
        _form = State(initialValue: PolicyForm(prefs.defaultPolicy, databaseSymbols: ""))
        _policyName = State(initialValue: named.keys.sorted().first ?? "")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Toggle(L("Use Named Policy"), isOn: $useNamed).disabled(named.isEmpty)
                Picker("", selection: $policyName) {
                    ForEach(named.keys.sorted(), id: \.self) { Text($0).tag($0) }
                }
                .labelsHidden().disabled(!useNamed || named.isEmpty)
            }
            GroupBox(L("Random password generation rules")) {
                PolicyFormView(form: $form, enabled: !useNamed) { useNamed = false }.padding(4)
            }
            HStack {
                TextField("", text: $password).font(.body.monospaced()).onChange(of: password) { message = "" }
                Button(L("Generate"), action: generate).keyboardShortcut(.defaultAction)
                Button {
                    Clipboard.shared.copy(password, sensitive: true, action: L("Password copied to clipboard"),
                                          excludeFromHistory: session?.prefs.bool("ExcludeFromClipboardHistory") ?? true)
                    message = L("Password copied to clipboard")
                } label: { Image(systemName: "doc.on.doc") }
                .disabled(password.isEmpty)
                .help(L("Click to copy generated password to clipboard"))
            }
            EditorStrengthMeter(password: password)
            Text(message).font(.caption).foregroundStyle(.secondary)
        }
        .padding(16).frame(width: 460)
    }

    func generate() {
        let p: PasswordPolicy
        if useNamed, let np = named[policyName] { p = np }
        else {
            if let e = form.validate() { EditorAlerts.message(EditorText.policyError(e)); return }
            p = form.policy
        }
        // A named policy without its own symbols uses the database's DefaultSymbols.
        do { password = try PasswordGenerator.generate(p, databaseSymbols: useNamed ? databaseSymbols : "") }
        catch { NSSound.beep() }
    }
}

// MARK: - Manage Password Policies (IDD_MANAGEPASSWORDPOLICIES)

@MainActor enum PolicyManagerPanel {
    static func present(on w: NSWindow, session: DatabaseSession) {
        guard !session.isLocked else { NSSound.beep(); return }
        let sheet = EditorSheet.present(on: w, title: L("Manage Password Policies")) { sheet in
            PolicyManagerView(session: session, window: sheet.window) { result in
                sheet.close()
                guard let (named, def) = result else { return }
                session.perform(L("Manage Password Policies")) { db in
                    if db.namedPolicies != named { db.namedPolicies = named }
                    var p = db.preferences
                    if p.defaultPolicy != def { p.setDefaultPolicy(def); db.preferences = p }
                }
            }
        }
        sheet.closeOnLock(session) { sheet.close() }
    }
}

struct PolicyManagerView: View {
    struct State_: Equatable { var named: [String: PasswordPolicy]; var def: PasswordPolicy }
    struct Row: Identifiable, Hashable { let id: String; let name: String; let uses: String; let isDefault: Bool }

    let session: DatabaseSession
    weak var window: NSWindow?
    let done: (([String: PasswordPolicy], PasswordPolicy)?) -> Void
    let readOnly: Bool
    let databaseSymbols: String
    @State private var state: State_
    @State private var undo: [State_] = []
    @State private var redo: [State_] = []
    @State private var selection: String? = Self.defaultID
    @State private var listEntries = false
    @State private var testPassword = ""

    static let defaultID = "\u{0}default"

    init(session: DatabaseSession, window: NSWindow?, done: @escaping (([String: PasswordPolicy], PasswordPolicy)?) -> Void) {
        self.session = session; self.window = window; self.done = done
        readOnly = session.isReadOnly
        databaseSymbols = session.prefs.string("DefaultSymbols")
        _state = State(initialValue: State_(named: session.db.namedPolicies, def: session.prefs.defaultPolicy))
    }

    var rows: [Row] {
        [Row(id: Self.defaultID, name: L("Default Policy"), uses: L("N/A"), isDefault: true)] +
        state.named.keys.sorted().map { n in
            let c = session.db.policyUseCount(n)
            return Row(id: n, name: n, uses: c == 0 ? L("Not used") : "\(c)", isDefault: false)
        }
    }

    var selectedPolicy: PasswordPolicy? {
        guard let s = selection else { return nil }
        return s == Self.defaultID ? state.def : state.named[s]
    }
    var selectedIsNamed: Bool { selection.map { $0 != Self.defaultID && state.named[$0] != nil } ?? false }
    var selectedUseCount: Int { selectedIsNamed ? session.db.policyUseCount(selection!) : 0 }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(L("Available Password Policies:"))
            HStack(alignment: .top, spacing: 10) {
                Table(rows, selection: $selection) {
                    TableColumn(L("Policy Name")) { r in Text(r.name).italic(r.isDefault) }
                    TableColumn(L("Use count")) { r in Text(r.uses) }.width(90)
                }
                .contextMenu(forSelectionType: String.self) { _ in } primaryAction: { _ in edit() }
                .frame(height: 170)
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Button(L("New")) { edit(new: true) }.disabled(readOnly || state.named.count >= 255)
                            .help(L("Create a new Password Policy"))
                        Button(readOnly ? L("View") : L("Edit")) { edit() }.disabled(selection == nil)
                            .help(L("Change/View selected Named Password Policy or the database default policy"))
                    }
                    HStack {
                        Button(L("Delete")) { delete() }.disabled(readOnly || !selectedIsNamed || selectedUseCount > 0)
                            .help(L("Delete selected Password Policy\n(only an unused Named Password Policy may be deleted)"))
                        Button(listEntries ? L("Details") : L("List")) { listEntries.toggle() }
                            .disabled(!selectedIsNamed || selectedUseCount == 0)
                            .help(L("Display policy settings or List entries using this named policy\n(The latter may take a while depending on the number of entries in this database)"))
                    }
                    HStack {
                        Button(L("Undo")) { if let s = undo.popLast() { redo.append(state); state = s; fixSelection() } }
                            .disabled(undo.isEmpty).help(L("Undo the last change to password policies"))
                        Button(L("Redo")) { if let s = redo.popLast() { undo.append(state); state = s; fixSelection() } }
                            .disabled(redo.isEmpty).help(L("Redo the last change to password policies that was previously undone"))
                    }
                    GroupBox(L("Test Selected Policy")) {
                        VStack(alignment: .leading, spacing: 4) {
                            Button(L("Generate")) { generate() }.disabled(selectedPolicy == nil)
                                .help(L("Generate Password using selected Password Policy"))
                            HStack(spacing: 4) {
                                TextField("", text: .constant(testPassword)).font(.caption.monospaced()).frame(width: 130)
                                Button {
                                    Clipboard.shared.copy(testPassword, sensitive: true, action: L("Password copied to clipboard"),
                                                          excludeFromHistory: session.prefs.bool("ExcludeFromClipboardHistory"))
                                } label: { Image(systemName: "doc.on.doc") }
                                .disabled(testPassword.isEmpty)
                                .help(L("Click to copy generated password to clipboard"))
                            }
                        }
                        .padding(2)
                    }
                }
                .fixedSize()
            }
            if listEntries && selectedIsNamed {
                Text(L("Entries using selected policy:"))
                Table(session.db.entries(usingPolicy: selection!)) {
                    TableColumn(L("Group")) { e in Text(e.group) }
                    TableColumn(L("Title")) { e in Text(e.title) }
                    TableColumn(L("Username")) { e in Text(e.username) }
                }
                .frame(height: 170)
            } else {
                Text(L("Selected policy details:"))
                Table(detailRows) {
                    TableColumn(L("Policy field")) { r in Text(r.field) }
                    TableColumn(L("Value")) { r in Text(r.value) }
                }
                .frame(height: 170)
            }
            HStack {
                Spacer()
                Button(L("Cancel")) {
                    if !undo.isEmpty && state != initialState &&
                        !EditorAlerts.yesNo(L("One or more Password Policies have been changed. Are you sure you wish to cancel?")) { return }
                    done(nil)
                }
                .keyboardShortcut(.cancelAction)
                Button(L("OK")) { done(readOnly || state == initialState ? nil : (state.named, state.def)) }
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(16).frame(width: 680)
        .onChange(of: selection) { listEntries = false; testPassword = "" }
    }

    var initialState: State_ { State_(named: session.db.namedPolicies, def: session.prefs.defaultPolicy) }

    struct DetailRow: Identifiable { let id: Int; let field: String; let value: String }
    var detailRows: [DetailRow] {
        guard let p = selectedPolicy else { return [] }
        return EditorText.policyRows(p, databaseSymbols: selection == Self.defaultID ? "" : databaseSymbols)
            .enumerated().map { DetailRow(id: $0.offset, field: $0.element.0, value: $0.element.1) }
    }

    func fixSelection() { if let s = selection, s != Self.defaultID, state.named[s] == nil { selection = Self.defaultID } }

    func generate() {
        guard let p = selectedPolicy else { return }
        let syms = selection == Self.defaultID ? "" : databaseSymbols
        testPassword = (try? PasswordGenerator.generate(p, databaseSymbols: syms)) ?? ""
    }

    func delete() {
        guard let s = selection, selectedIsNamed, selectedUseCount == 0 else { return }
        undo.append(state); redo = []
        state.named[s] = nil
        selection = nil
    }

    func edit(new: Bool = false) {
        guard let window else { return }
        let isDefault = !new && selection == Self.defaultID
        let oldName = new || isDefault ? "" : (selection ?? "")
        guard new || isDefault || state.named[oldName] != nil else { return }
        let policy = new ? state.def : (isDefault ? state.def : state.named[oldName]!)
        let others = Set(state.named.keys)
        EditorSheet.present(on: window, title: L("Password Policy")) { sheet in
            PolicyEditorDialog(name: oldName, isDefault: isDefault, nameLocked: !new && !isDefault && session.db.policyUseCount(oldName) > 0,
                               policy: policy, databaseSymbols: isDefault ? "" : databaseSymbols,
                               existingNames: others, readOnly: readOnly) { result in
                sheet.close()
                guard let (name, p) = result else { return }
                var s = state
                if isDefault { s.def = p } else {
                    if !oldName.isEmpty && oldName != name { s.named[oldName] = nil }
                    s.named[name] = p
                }
                guard s != state else { return }
                undo.append(state); redo = []
                state = s
                selection = isDefault ? Self.defaultID : name
            }
        }
    }
}

/// IDD_PASSWORDPOLICY in "named policy" / "database default" mode.
struct PolicyEditorDialog: View {
    @State var name: String
    let oldName: String
    let isDefault: Bool
    let nameLocked: Bool
    @State var form: PolicyForm
    let existingNames: Set<String>
    let readOnly: Bool
    let databaseSymbols: String
    let done: ((String, PasswordPolicy)?) -> Void
    @State private var password = ""
    @State private var message = ""

    init(name: String, isDefault: Bool, nameLocked: Bool, policy: PasswordPolicy, databaseSymbols: String,
         existingNames: Set<String>, readOnly: Bool, done: @escaping ((String, PasswordPolicy)?) -> Void) {
        _name = State(initialValue: name); oldName = name
        self.isDefault = isDefault; self.nameLocked = nameLocked
        _form = State(initialValue: PolicyForm(policy, databaseSymbols: databaseSymbols))
        self.existingNames = existingNames; self.readOnly = readOnly
        self.databaseSymbols = databaseSymbols; self.done = done
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if isDefault {
                Text(L("Change/View Database Default Password Policy")).font(.headline)
            } else {
                Text(oldName.isEmpty ? L("Add a New Database Named Password Policy") : L("Change/View a Database Named Password Policy")).font(.headline)
                HStack {
                    Text(L("Policy Name"))
                    TextField("", text: $name).disabled(readOnly || nameLocked)
                }
            }
            GroupBox(L("Random password generation rules")) {
                PolicyFormView(form: $form, enabled: !readOnly).padding(4)
            }
            HStack {
                SecureField("", text: .constant(password)).frame(maxWidth: .infinity)
                Button(L("Generate")) {
                    if let e = form.validate() { EditorAlerts.message(EditorText.policyError(e)); return }
                    password = (try? PasswordGenerator.generate(form.policy, databaseSymbols: databaseSymbols)) ?? ""
                    message = ""
                }
                Button {
                    Clipboard.shared.copy(password, sensitive: true, action: L("Password copied to clipboard"), excludeFromHistory: true)
                    message = L("Password copied to clipboard")
                } label: { Image(systemName: "doc.on.doc") }
                .disabled(password.isEmpty)
            }
            if !message.isEmpty { Text(message).font(.caption) }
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
        .padding(16).frame(width: 480)
    }

    func ok() {
        if let e = form.validate() { EditorAlerts.message(EditorText.policyError(e)); return }
        let n = name.trimmingCharacters(in: .whitespaces)
        if !isDefault, let e = PolicyForm.validateName(n, oldName: oldName, existing: existingNames) {
            EditorAlerts.message(EditorText.policyError(e)); return
        }
        done((n, form.policy))
    }
}
