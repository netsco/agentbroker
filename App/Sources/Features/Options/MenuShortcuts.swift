import AppKit
import Carbon.HIToolbox
import SwiftUI
import PasswordSafeCore

/// User-editable menu shortcuts (Windows Options › Shortcuts › Program
/// Shortcuts). Overrides are stored in AppPrefs under "MenuShortcuts" as
/// [menu path: "<modifier mask>|<key equivalent>"], only for items that differ
/// from the default; an empty key equivalent removes the shortcut.
///
/// The menu builder should call `MenuShortcuts.apply(to:)` on the finished
/// main menu, so the defaults are recorded before overrides are applied.
/// The Options window also applies changes to the live menu straight away.
@MainActor
enum MenuShortcuts {
    static let prefKey = "MenuShortcuts"

    struct Shortcut: Equatable, Hashable {
        var key: String
        var mods: NSEvent.ModifierFlags
        static let none = Shortcut(key: "", mods: [])
        var isEmpty: Bool { key.isEmpty }
        var encoded: String { "\(mods.intersection(.deviceIndependentFlagsMask).rawValue)|\(key)" }
        init(key: String, mods: NSEvent.ModifierFlags) { self.key = key; self.mods = key.isEmpty ? [] : mods.intersection([.command, .option, .control, .shift, .function]) }
        init?(encoded s: String) {
            guard let bar = s.firstIndex(of: "|"), let m = UInt(s[..<bar]) else { return nil }
            self.init(key: String(s[s.index(after: bar)...]), mods: NSEvent.ModifierFlags(rawValue: m))
        }
        init(_ item: NSMenuItem) { self.init(key: item.keyEquivalent, mods: item.keyEquivalentModifierMask) }
        func hash(into h: inout Hasher) { h.combine(key.lowercased()); h.combine(mods.rawValue) }
        static func == (a: Shortcut, b: Shortcut) -> Bool { a.key.lowercased() == b.key.lowercased() && a.mods == b.mods }

        var display: String {
            guard !key.isEmpty else { return "" }
            var s = ""
            if mods.contains(.control) { s += "⌃" }
            if mods.contains(.option) { s += "⌥" }
            if mods.contains(.shift) || (key.count == 1 && key != key.lowercased()) { s += "⇧" }
            if mods.contains(.command) { s += "⌘" }
            return s + Self.keyName(key)
        }

        static func keyName(_ k: String) -> String {
            guard let c = k.unicodeScalars.first else { return "" }
            switch Int(c.value) {
            case 0x0d, 0x03: return "↩"
            case 0x09: return "⇥"
            case 0x08, 0x7f: return "⌫"
            case 0x1b: return "⎋"
            case 0x20: return L("Space")
            case NSUpArrowFunctionKey: return "↑"
            case NSDownArrowFunctionKey: return "↓"
            case NSLeftArrowFunctionKey: return "←"
            case NSRightArrowFunctionKey: return "→"
            case NSDeleteFunctionKey: return "⌦"
            case NSHomeFunctionKey: return "↖"
            case NSEndFunctionKey: return "↘"
            case NSPageUpFunctionKey: return "⇞"
            case NSPageDownFunctionKey: return "⇟"
            case NSF1FunctionKey...NSF35FunctionKey: return "F\(Int(c.value) - NSF1FunctionKey + 1)"
            default: return k.uppercased()
            }
        }
    }

    struct Row: Identifiable, Equatable {
        let id: String          // menu path, e.g. "File->Open…"
        let title: String       // shown in the list
        let defaultShortcut: Shortcut
        var shortcut: Shortcut
        var isModified: Bool { shortcut != defaultShortcut }
    }

    /// Shortcuts macOS reserves (Windows has its own reserved list).
    static let reserved: Set<Shortcut> = [
        Shortcut(key: "q", mods: .command), Shortcut(key: "h", mods: .command), Shortcut(key: "h", mods: [.command, .option]),
        Shortcut(key: "`", mods: .command), Shortcut(key: "\t", mods: .command),
    ]

    /// Defaults recorded the first time each item is seen, before any override.
    private static var defaults: [String: Shortcut] = [:]

    static var overrides: [String: Shortcut] {
        let raw = UserDefaults.standard.dictionary(forKey: prefKey) as? [String: String] ?? [:]
        return raw.compactMapValues(Shortcut.init(encoded:))
    }

    // MARK: Walking the menu

    private static func walk(_ menu: NSMenu, path: [String], _ visit: (NSMenuItem, String, String) -> Void) {
        if menu === NSApp.servicesMenu || menu.delegate != nil { return } // Services, Open Recent: dynamic
        for item in menu.items {
            if item.isSeparatorItem || item.title.isEmpty { continue }
            if let sub = item.submenu { walk(sub, path: path + [item.title], visit); continue }
            guard let action = item.action, item.isHidden == false, item.view == nil else { continue }
            if action == #selector(NSWindow.makeKeyAndOrderFront(_:)) || item.isAlternate { continue } // window list
            let p = path + [item.title]
            visit(item, p.joined(separator: "->"), p.joined(separator: " › "))
        }
    }

    /// Records defaults and applies the saved overrides. Call after building the main menu.
    static func apply(to menu: NSMenu) {
        let o = overrides
        walk(menu, path: []) { item, id, _ in
            if defaults[id] == nil { defaults[id] = Shortcut(item) }
            let s = o[id] ?? defaults[id]!
            item.keyEquivalent = s.key
            item.keyEquivalentModifierMask = s.mods
        }
    }

    static func rows() -> [Row] {
        guard let menu = NSApp.mainMenu else { return [] }
        var out: [Row] = []
        walk(menu, path: []) { item, id, title in
            if defaults[id] == nil { defaults[id] = Shortcut(item) }
            out.append(Row(id: id, title: title, defaultShortcut: defaults[id]!, shortcut: Shortcut(item)))
        }
        return out
    }

    /// Saves the rows that differ from their defaults and applies all rows to the live menu.
    static func save(_ rows: [Row]) {
        var dict: [String: String] = [:]
        for r in rows where r.isModified { dict[r.id] = r.shortcut.encoded }
        let old = UserDefaults.standard.dictionary(forKey: prefKey) as? [String: String] ?? [:]
        if dict != old {
            if dict.isEmpty { UserDefaults.standard.removeObject(forKey: prefKey) } else { UserDefaults.standard.set(dict, forKey: prefKey) }
        }
        guard let menu = NSApp.mainMenu else { return }
        let byID = Dictionary(uniqueKeysWithValues: rows.map { ($0.id, $0.shortcut) })
        walk(menu, path: []) { item, id, _ in
            if let s = byID[id] { item.keyEquivalent = s.key; item.keyEquivalentModifierMask = s.mods }
        }
    }

    /// Shortcut from a key-down event (nil for plain keys without a modifier, other than function keys).
    static func shortcut(from e: NSEvent) -> Shortcut? {
        let mods = e.modifierFlags.intersection([.command, .option, .control, .shift])
        guard var chars = e.charactersIgnoringModifiers, !chars.isEmpty else { return nil }
        let isFunction = chars.unicodeScalars.first.map { (NSF1FunctionKey...NSF35FunctionKey).contains(Int($0.value)) } ?? false
        guard isFunction || !mods.intersection([.command, .option, .control]).isEmpty else { return nil }
        if chars.count == 1, chars.lowercased() != chars { chars = chars.lowercased() }
        return Shortcut(key: chars, mods: mods)
    }
}

// MARK: - Shortcut recorder

/// A button that shows a shortcut and records a new one when clicked
/// (Esc cancels, Delete clears).
struct ShortcutRecorder: View {
    let display: String
    let onRecord: (NSEvent?) -> Void   // nil = clear
    @State private var recording = false
    @State private var monitor: Any?

    var body: some View {
        Button(recording ? L("Type shortcut…") : (display.isEmpty ? "—" : display)) { recording ? stop() : start() }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .frame(minWidth: 90)
            .onDisappear(perform: stop)
    }

    private func start() {
        recording = true
        monitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { e in
            switch Int(e.keyCode) {
            case kVK_Escape where e.modifierFlags.intersection([.command, .option, .control, .shift]).isEmpty:
                stop()
            case kVK_Delete where e.modifierFlags.intersection([.command, .option, .control]).isEmpty,
                 kVK_ForwardDelete where e.modifierFlags.intersection([.command, .option, .control]).isEmpty:
                onRecord(nil); stop()
            default:
                onRecord(e); stop()
            }
            return nil
        }
    }

    private func stop() {
        if let m = monitor { NSEvent.removeMonitor(m) }
        monitor = nil
        recording = false
    }
}

// MARK: - Application hot key (HotKeyEnabled / HotKey)

/// System-wide hot key that brings Password Safe to the front (Windows
/// "Application Hotkey"). Stored in HotKey as `keyCode | carbonModifiers << 16`.
@MainActor
final class GlobalHotKey {
    static let shared = GlobalHotKey()
    private var ref: EventHotKeyRef?
    private var handler: EventHandlerRef?
    private var registered: Int = 0
    private var quickRef: EventHotKeyRef?
    private var quickRegistered: Int = 0

    /// Quick Find (Mac addition): its own shortcut, default ⌃⌥Space, stored outside the
    /// upstream preference set.
    static let quickFindDefault = kVK_Space | ((controlKey | optionKey) << 16)
    static var quickFindEnabled: Bool {
        get { UserDefaults.standard.object(forKey: "QuickFindEnabled") as? Bool ?? true }
        set { UserDefaults.standard.set(newValue, forKey: "QuickFindEnabled"); shared.sync() }
    }
    static var quickFindKey: Int {
        get { UserDefaults.standard.object(forKey: "QuickFindHotKey") as? Int ?? quickFindDefault }
        set { UserDefaults.standard.set(newValue, forKey: "QuickFindHotKey"); shared.sync() }
    }

    static func encode(_ e: NSEvent) -> Int? {
        let m = e.modifierFlags
        var carbon = 0
        if m.contains(.command) { carbon |= cmdKey }
        if m.contains(.option) { carbon |= optionKey }
        if m.contains(.control) { carbon |= controlKey }
        if m.contains(.shift) { carbon |= shiftKey }
        // Like Windows, require Ctrl, Alt (Option) or Cmd.
        guard carbon & (cmdKey | optionKey | controlKey) != 0 else { return nil }
        return Int(e.keyCode) | (carbon << 16)
    }

    static func display(_ v: Int) -> String {
        guard v > 0 else { return "" }
        let carbon = v >> 16, code = v & 0xffff
        var s = ""
        if carbon & controlKey != 0 { s += "⌃" }
        if carbon & optionKey != 0 { s += "⌥" }
        if carbon & shiftKey != 0 { s += "⇧" }
        if carbon & cmdKey != 0 { s += "⌘" }
        return s + keyName(UInt16(code))
    }

    static func keyName(_ code: UInt16) -> String {
        let fkeys: [Int: String] = [kVK_F1: "F1", kVK_F2: "F2", kVK_F3: "F3", kVK_F4: "F4", kVK_F5: "F5", kVK_F6: "F6",
                                    kVK_F7: "F7", kVK_F8: "F8", kVK_F9: "F9", kVK_F10: "F10", kVK_F11: "F11", kVK_F12: "F12",
                                    kVK_Space: L("Space"), kVK_Return: "↩", kVK_Tab: "⇥", kVK_Escape: "⎋"]
        if let f = fkeys[Int(code)] { return f }
        guard let src = TISCopyCurrentKeyboardLayoutInputSource()?.takeRetainedValue(),
              let ptr = TISGetInputSourceProperty(src, kTISPropertyUnicodeKeyLayoutData) else { return "#\(code)" }
        let data = Unmanaged<CFData>.fromOpaque(ptr).takeUnretainedValue() as Data
        var dead: UInt32 = 0
        var chars = [UniChar](repeating: 0, count: 4)
        var len = 0
        let status = data.withUnsafeBytes { buf -> OSStatus in
            guard let layout = buf.baseAddress?.assumingMemoryBound(to: UCKeyboardLayout.self) else { return -1 }
            return UCKeyTranslate(layout, code, UInt16(kUCKeyActionDisplay), 0, UInt32(LMGetKbdType()),
                                  OptionBits(kUCKeyTranslateNoDeadKeysBit), &dead, 4, &len, &chars)
        }
        guard status == noErr, len > 0 else { return "#\(code)" }
        return String(utf16CodeUnits: chars, count: len).uppercased()
    }

    /// Registers or unregisters to match the preferences.
    func sync() {
        let ap = AppPrefs.shared
        if handler == nil {
            var spec = EventTypeSpec(eventClass: OSType(kEventClassKeyboard), eventKind: UInt32(kEventHotKeyPressed))
            InstallEventHandler(GetApplicationEventTarget(), { _, event, _ in
                var hk = EventHotKeyID()
                GetEventParameter(event, EventParamName(kEventParamDirectObject), EventParamType(typeEventHotKeyID), nil,
                                  MemoryLayout<EventHotKeyID>.size, nil, &hk)
                let which = hk.id
                DispatchQueue.main.async { MainActor.assumeIsolated { if which == 2 { QuickFind.toggle() } else { GlobalHotKey.activate() } } }
                return noErr
            }, 1, &spec, nil, &handler)
        }
        let want = ap.bool("HotKeyEnabled") ? ap.int("HotKey") : 0
        if want != registered {
            if let r = ref { UnregisterEventHotKey(r); ref = nil }
            registered = 0
            var r: EventHotKeyRef?
            if want > 0, RegisterEventHotKey(UInt32(want & 0xffff), UInt32(want >> 16), EventHotKeyID(signature: OSType(0x50575348), id: 1),
                                             GetApplicationEventTarget(), 0, &r) == noErr {
                ref = r; registered = want
            }
        }
        let quick = Self.quickFindEnabled ? Self.quickFindKey : 0
        if quick != quickRegistered {
            if let r = quickRef { UnregisterEventHotKey(r); quickRef = nil }
            quickRegistered = 0
            var r: EventHotKeyRef?
            if quick > 0, RegisterEventHotKey(UInt32(quick & 0xffff), UInt32(quick >> 16), EventHotKeyID(signature: OSType(0x50575348), id: 2),
                                              GetApplicationEventTarget(), 0, &r) == noErr {
                quickRef = r; quickRegistered = quick
            }
        }
    }

    static func activate() {
        NSApp.activate(ignoringOtherApps: true)
        AppController.shared.showStartWindowOrFront()
        if let wc = AppController.shared.windows.first(where: { $0.window?.isKeyWindow == true }) ?? AppController.shared.windows.first {
            if wc.window?.isMiniaturized == true { wc.window?.deminiaturize(nil) }
            if wc.session.isLocked { wc.unlockPrompt() }
        }
    }
}
