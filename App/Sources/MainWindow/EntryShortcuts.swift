import AppKit
import SwiftUI
import PasswordSafeCore

/// Per-entry keyboard shortcuts (upstream KBSHORTCUT, 0x19): value = (PWS modifiers << 16) | key,
/// key being '0'–'9' / 'A'–'Z' (Windows virtual-key codes equal ASCII for these).
/// Pressing one while the main window is key selects that entry (DboxMain::ProcessEntryShortcut).
enum EntryShortcut {
    static let alt: Int32 = 0x01, ctrl: Int32 = 0x02, shift: Int32 = 0x04, meta: Int32 = 0x10, cmd: Int32 = 0x40

    static func value(for event: NSEvent) -> Int32? {
        guard let ch = event.charactersIgnoringModifiers?.uppercased().unicodeScalars.first, ch.isASCII,
              ("0"..."9").contains(Character(ch)) || ("A"..."Z").contains(Character(ch)) else { return nil }
        let f = event.modifierFlags
        var m: Int32 = 0
        if f.contains(.option) { m |= alt }
        if f.contains(.control) { m |= ctrl }
        if f.contains(.shift) { m |= shift }
        if f.contains(.command) { m |= cmd }
        guard m != 0 else { return nil } // upstream requires a modifier
        return (m << 16) | Int32(ch.value)
    }

    static func display(_ v: Int32) -> String {
        guard v != 0 else { return L("None") }
        let m = v >> 16, key = Character(Unicode.Scalar(UInt8(v & 0xff)))
        var s = ""
        if m & ctrl != 0 { s += "⌃" }
        if m & alt != 0 { s += "⌥" }
        if m & shift != 0 { s += "⇧" }
        if m & (cmd | meta) != 0 { s += "⌘" }
        return s + String(key)
    }

    /// The menu item already using this combination, if any.
    @MainActor static func menuConflict(_ v: Int32) -> String? {
        let m = v >> 16, key = String(Character(Unicode.Scalar(UInt8(v & 0xff)))).lowercased()
        var flags: NSEvent.ModifierFlags = []
        if m & ctrl != 0 { flags.insert(.control) }
        if m & alt != 0 { flags.insert(.option) }
        if m & shift != 0 { flags.insert(.shift) }
        if m & (cmd | meta) != 0 { flags.insert(.command) }
        func search(_ menu: NSMenu?) -> String? {
            for i in menu?.items ?? [] {
                if i.keyEquivalent.lowercased() == key && i.keyEquivalentModifierMask.intersection([.command, .option, .control, .shift]) == flags
                    && !(i.keyEquivalent != i.keyEquivalent.lowercased() && !flags.contains(.shift)) { return i.title }
                if let r = search(i.submenu) { return r }
            }
            return nil
        }
        return search(NSApp.mainMenu)
    }
}

extension MainWindowController {
    /// Installed once per window: entry shortcuts win over menu equivalents only if
    /// the combination isn't a menu shortcut (upstream warns about such clashes).
    func installEntryShortcutMonitor() {
        entryShortcutMonitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] ev in
            guard let self, let w = self.window, w.isKeyWindow, w.attachedSheet == nil, !self.session.isLocked,
                  let v = EntryShortcut.value(for: ev),
                  let e = self.session.db.entries.first(where: { $0.keyboardShortcut == v }) else { return ev }
            if w.firstResponder is NSTextView, EntryShortcut.menuConflict(v) == nil, ev.modifierFlags.intersection([.command, .control, .option]).isEmpty {
                return ev // plain shifted typing in a text field
            }
            self.reveal(e.uuid)
            return nil
        }
    }
}

/// Recorder used in the entry editor's Additional tab.
struct EntryShortcutRecorder: View {
    @Binding var value: Int32
    var disabled: Bool
    /// Other entries' shortcuts in this database (to refuse duplicates, as upstream).
    var takenBy: (Int32) -> String?
    @State private var recording = false
    @State private var monitor: Any?
    @State private var warning = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack {
                Text(recording ? L("Type shortcut…") : EntryShortcut.display(value))
                    .font(.body.monospaced())
                    .frame(minWidth: 110, alignment: .leading)
                    .padding(.horizontal, 6).padding(.vertical, 3)
                    .background(RoundedRectangle(cornerRadius: 5).strokeBorder(recording ? Color.accentColor : Color.secondary.opacity(0.4)))
                Button(recording ? L("Cancel") : L("Record…")) { recording ? stop() : start() }.disabled(disabled)
                Button(L("Clear")) { value = 0; warning = "" }.disabled(disabled || value == 0)
            }
            if !warning.isEmpty { Text(warning).font(.caption).foregroundStyle(.orange) }
        }
        .onDisappear { stop() }
    }

    func start() {
        recording = true; warning = ""
        monitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { ev in
            if ev.keyCode == 53 { stop(); return nil } // Esc
            guard let v = EntryShortcut.value(for: ev) else {
                warning = L("Use a letter or digit with at least one modifier key (⌘ ⌥ ⌃ ⇧).")
                return nil
            }
            if let other = takenBy(v) {
                warning = String(format: L("This shortcut is already used by entry \"%@\"."), other)
                return nil
            }
            value = v
            if let m = EntryShortcut.menuConflict(v) {
                warning = String(format: L("Warning: this is also the shortcut for the menu item \"%@\"; the entry shortcut takes precedence in the main window."), m)
            }
            stop()
            return nil
        }
    }

    func stop() {
        recording = false
        if let m = monitor { NSEvent.removeMonitor(m); monitor = nil }
    }
}
