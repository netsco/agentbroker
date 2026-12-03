import AppKit
import Combine
import SwiftUI
import UniformTypeIdentifiers
import AgentBrokerCore

// Shared pieces for the Add/Edit sheet and the small dialogs (policies,
// generator, subset, auth code).

/// A HostedSheet presented on a parent window, with a close handle the view can call.
@MainActor
final class EditorSheet {
    let host = HostedSheet()
    private weak var parent: NSWindow?
    var window: NSWindow { host.window! }

    private init(parent: NSWindow) { self.parent = parent }

    /// Presents `build(sheet)` as a sheet on `parent` (which may itself be a sheet).
    @discardableResult
    static func present<V: View>(on parent: NSWindow, title: String = "", _ build: (EditorSheet) -> V) -> EditorSheet {
        let s = EditorSheet(parent: parent)
        s.host.setView(build(s))
        s.window.title = title
        parent.beginSheet(s.window)
        return s
    }

    private var lockWatch: AnyCancellable?
    private var draftWatch: AnyCancellable?

    /// Runs `keep` as the database starts locking, before the sheet closes (see `closeOnLock`).
    func onWillLock(_ session: DatabaseSession, _ keep: @escaping () -> Void) {
        draftWatch = session.willLock.first().sink { _ in keep() }
    }

    /// Ends the sheet (via `onLock`) if the database locks while it is up,
    /// so no decrypted data stays on screen.
    func closeOnLock(_ session: DatabaseSession, _ onLock: @escaping () -> Void) {
        lockWatch = session.$isLocked.filter { $0 }.first().sink { _ in onLock() }
    }

    func close() {
        lockWatch = nil; draftWatch = nil
        if let p = parent { p.endSheet(window) } else { window.orderOut(nil) }
        // Break the view → sheet reference cycle.
        DispatchQueue.main.async { [host] in host.window?.contentViewController = nil }
    }
}

@MainActor
enum EditorAlerts {
    /// Runs as a sheet-free modal alert (the editor is itself a sheet).
    static func message(_ text: String, info: String = "") {
        let a = NSAlert(); a.messageText = text; a.informativeText = info; a.runModal()
    }

    static func yesNo(_ text: String, info: String = "", defaultNo: Bool = true) -> Bool {
        let a = NSAlert(); a.messageText = text; a.informativeText = info
        let y = a.addButton(withTitle: L("Yes")), n = a.addButton(withTitle: L("No"))
        if defaultNo { y.keyEquivalent = ""; n.keyEquivalent = "\r" }
        return a.runModal() == .alertFirstButtonReturn
    }
}

// MARK: - Fields

/// A password-style field with upstream's Show/Hide toggle handled by the caller.
struct EditorSecretField: View {
    let label: String
    @Binding var text: String
    var shown: Bool
    var body: some View {
        if shown { TextField(label, text: $text).font(.body.monospaced()) }
        else { SecureField(label, text: $text) }
    }
}

/// Password strength bar (upstream IDC_PASSWORD_STRENGTH, CalculatePasswordStrength).
struct EditorStrengthMeter: View {
    let password: String
    var body: some View {
        let s = PasswordGenerator.strength(password)
        ProgressView(value: s, total: 100)
            .tint(s < 50 ? .red : s < 80 ? .orange : .green)
            .help(String(format: L("Strength: %d bits"), Int(s)))
    }
}

/// Multi-line notes editor; NSTextView so word wrap can be turned off (NotesWordWrap).
struct EditorNotesView: NSViewRepresentable {
    @Binding var text: String
    var wrap: Bool
    var editable: Bool

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeNSView(context: Context) -> NSScrollView {
        let sv = NSTextView.scrollableTextView()
        let tv = sv.documentView as! NSTextView
        tv.delegate = context.coordinator
        tv.isRichText = false
        tv.allowsUndo = true
        tv.font = .systemFont(ofSize: NSFont.systemFontSize)
        tv.isAutomaticQuoteSubstitutionEnabled = false
        tv.isAutomaticDashSubstitutionEnabled = false
        tv.isAutomaticTextReplacementEnabled = false
        tv.isAutomaticSpellingCorrectionEnabled = false
        sv.borderType = .bezelBorder
        return sv
    }

    func updateNSView(_ sv: NSScrollView, context: Context) {
        context.coordinator.parent = self
        let tv = sv.documentView as! NSTextView
        if tv.string != text { tv.string = text }
        tv.isEditable = editable
        sv.hasHorizontalScroller = !wrap
        if wrap {
            tv.isHorizontallyResizable = false
            tv.textContainer?.widthTracksTextView = true
            tv.textContainer?.containerSize = NSSize(width: sv.contentSize.width, height: .greatestFiniteMagnitude)
            tv.frame.size.width = sv.contentSize.width
        } else {
            tv.isHorizontallyResizable = true
            tv.textContainer?.widthTracksTextView = false
            tv.textContainer?.containerSize = NSSize(width: CGFloat.greatestFiniteMagnitude, height: .greatestFiniteMagnitude)
            tv.maxSize = NSSize(width: CGFloat.greatestFiniteMagnitude, height: .greatestFiniteMagnitude)
        }
    }

    final class Coordinator: NSObject, NSTextViewDelegate {
        var parent: EditorNotesView
        init(_ p: EditorNotesView) { parent = p }
        func textDidChange(_ n: Notification) {
            if let tv = n.object as? NSTextView { parent.text = tv.string }
        }
    }
}

// MARK: - Labels

enum EditorText {
    /// Double-click action names (upstream IDSC_DCA*), indexed by PWSprefs value.
    static let dcaNames: [(Int, String)] = [
        (2, L("Autotype")), (3, L("Browse to URL")), (7, L("Browse to URL + Autotype")),
        (4, L("Copy notes to clipboard")), (0, L("Copy password to clipboard")),
        (6, L("Copy password to clipboard, minimize")), (5, L("Copy username to clipboard")),
        (1, L("View/Edit selected entry")), (8, L("Run Command")), (9, L("Send Email")),
    ]

    /// Entry keyboard shortcut as text, using the same symbols as Settings › Shortcuts.
    static func shortcut(_ v: Int32) -> String {
        guard v != 0 else { return "" }
        let vk = Int(v & 0xff), mods = Int(v >> 16) & 0xff
        var t = ""
        if mods & 0x02 != 0 { t += "⌃" }
        if mods & 0x01 != 0 { t += "⌥" }
        if mods & 0x04 != 0 { t += "⇧" }
        if mods & 0x40 != 0 || mods & 0x20 != 0 || mods & 0x10 != 0 { t += "⌘" }
        switch vk {
        case 0x30...0x39, 0x41...0x5a: t += String(UnicodeScalar(UInt8(vk)))
        case 0x70...0x87: t += "F\(vk - 0x6f)"
        default: t += String(format: "VK %02X", vk)
        }
        return t
    }

    static func policyNotice(_ n: PolicyForm.Notice) -> String {
        switch n {
        case .pronounceableAndEasyVisionExclusive: L("Sorry, 'pronounceable' and 'easy-to-read' are not supported together")
        case .pronounceableNeedsLetters: L("Pronounceable passwords must contain either lowercase or uppercase characters or both")
        case .minimumsIgnoredForPronounceable: L("Sorry, can't specify a minimum number of characters with 'pronounceable' option. Specified values ignored.")
        case .ownSymbolsMissing: L("If you specify using your own symbol list, you cannot leave it empty. Unselecting use of symbols.")
        }
    }

    static func policyError(_ e: PolicyForm.ValidationError) -> String {
        switch e {
        case .hexExclusive: L("Hexadecimal is mutually exclusive to all other options.")
        case .hexLengthOdd: L("Length of passwords generated in hexadecimal format must be even\nas each byte is two hexadecimal digits.")
        case .noCharacterClass: L("At least one type of character (lowercase, uppercase, digits,\nsymbols, hexadecimal) must be permitted.")
        case .lengthOutOfRange(let a, let b): String(format: L("Password length must be between %d and %d characters."), a, b)
        case .minimumsExceedLength: L("Password length is less than sum of 'at least' constraints")
        case .nameBlank: L("Policy Name is blank")
        case .nameInUse: L("Policy Name is already in use")
        case .nameTooLong: L("Policy names can be at most 255 characters long.")
        case .symbolsTooLong: L("A policy's own symbol set can be at most 255 characters long.")
        }
    }

    /// Upstream PWPolicy::Policy2Table rows (Manage Password Policies details).
    static func policyRows(_ p: PasswordPolicy, databaseSymbols: String) -> [(String, String)] {
        let yes = L("Yes"), no = L("No")
        func v(_ on: Bool, _ n: Int) -> String { on ? (n == 0 ? yes : String(format: L("Yes (at least %d)"), n)) : no }
        let f = p.flags
        let ev = f.contains(.easyVision), pr = f.contains(.pronounceable)
        var sym = no
        if f.contains(.symbols) {
            let std = databaseSymbols.isEmpty ? PasswordGenerator.stdSymbols : databaseSymbols
            let set: String, kind: String, descr: String
            if ev || pr {
                set = p.symbols.isEmpty ? (ev ? PasswordGenerator.easySymbols : PasswordGenerator.pronounceableSymbols) : p.symbols
                kind = ""; descr = ev ? L(" (EasyVision Symbols)") : L(" (Pronounceable Symbols)")
            } else {
                set = p.symbols.isEmpty ? std : p.symbols
                kind = p.symbols.isEmpty ? L("default symbol set") : L("policy specific symbols"); descr = ""
            }
            sym = String(format: L("Yes - At least %d from %@: %@%@"), p.minSymbols, kind, set, descr)
        }
        var pron = pr ? yes : no
        if pr && (p.minLowercase > 0 || p.minUppercase > 0 || p.minDigits > 0 || p.minSymbols > 0) {
            pron += L(" (at least N restrictions may be ignored)")
        }
        return [
            (L("Password length"), "\(p.length)"),
            (L("Use lowercase characters"), v(f.contains(.lowercase), p.minLowercase)),
            (L("Use uppercase characters"), v(f.contains(.uppercase), p.minUppercase)),
            (L("Use digits"), v(f.contains(.digits), p.minDigits)),
            (L("Use symbols"), sym),
            (L("Easyvision characters"), ev ? yes : no),
            (L("Pronounceable passwords"), pron),
            (L("Hexadecimal characters"), f.contains(.hexDigits) ? yes : no),
        ]
    }

    static func mediaType(for url: URL) -> String {
        UTType(filenameExtension: url.pathExtension)?.preferredMIMEType ?? "unknown"
    }
}

// MARK: - Policy form (Random password generation rules)

/// Upstream's "Random password generation rules" group, with the same
/// enable/disable and mutual-exclusion behaviour (PolicyForm).
struct PolicyFormView: View {
    @Binding var form: PolicyForm
    var enabled: Bool = true
    /// Called when the user changes anything (upstream UnselectNamedPolicy).
    var onEdit: () -> Void = {}

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(L("Password length:"))
                lengthField($form.length, range: PolicyForm.lengthRange)
            }
            classRow(L("Use Lowercase letters"), $form.useLowercase, $form.minLowercase)
            classRow(L("Use UPPERCASE letters"), $form.useUppercase, $form.minUppercase)
            classRow(L("Use Digits"), $form.useDigits, $form.minDigits)
            classRow(L("Use Symbols"), $form.useSymbols, $form.minSymbols)
            HStack {
                TextField("", text: Binding(get: { form.symbols }, set: { form.symbols = $0; onEdit() }))
                    .font(.body.monospaced())
                    .onSubmit { notice(form.ownSymbolsEdited()) }
                Button(L("Reset")) { form.resetSymbols(); onEdit() }
            }
            .padding(.leading, 20)
            .disabled(!form.symbolsEditEnabled)
            Divider()
            Toggle(L("Use only Easy-to-read characters (i.e., no  'l', '1', etc.)"), isOn: Binding(
                get: { form.easyVision }, set: { notice(form.setEasyVision($0)); onEdit() }))
                .disabled(!form.classesEnabled)
            Toggle(L("Generate Pronounceable passwords"), isOn: Binding(
                get: { form.pronounceable }, set: { notice(form.setPronounceable($0)); onEdit() }))
                .disabled(!form.classesEnabled)
            Text(L("Or")).foregroundStyle(.secondary)
            Toggle(L("Use Hexadecimal digits only (0-9,a-f)"), isOn: Binding(
                get: { form.hexOnly }, set: { form.setHexOnly($0); onEdit() }))
        }
        .disabled(!enabled)
    }

    private func notice(_ n: PolicyForm.Notice?) {
        if let n { EditorAlerts.message(EditorText.policyNotice(n)) }
    }

    private func classRow(_ title: String, _ on: Binding<Bool>, _ min: Binding<Int>) -> some View {
        HStack {
            Toggle(title, isOn: Binding(get: { on.wrappedValue }, set: { on.wrappedValue = $0; onEdit() }))
                .disabled(!form.classesEnabled)
            Spacer()
            HStack(spacing: 4) {
                Text(L("(at least"))
                lengthField(min, range: 0...1024)
                Text(")")
            }
            .disabled(!form.minimumsEnabled || !on.wrappedValue)
        }
    }

    private func lengthField(_ v: Binding<Int>, range: ClosedRange<Int>) -> some View {
        let b = Binding(get: { v.wrappedValue }, set: { v.wrappedValue = $0; onEdit() })
        return HStack(spacing: 2) {
            TextField("", value: b, format: .number).frame(width: 50).multilineTextAlignment(.trailing)
            Stepper("", value: b, in: range).labelsHidden()
        }
    }
}

extension DatabaseSession {
    /// Generates with upstream's symbol rules (policy's own set, else DefaultSymbols).
    func generatePassword(_ p: PasswordPolicy) -> String? {
        do { return try PasswordGenerator.generate(p, databaseSymbols: prefs.string("DefaultSymbols")) }
        catch { NSSound.beep(); return nil }
    }
}
