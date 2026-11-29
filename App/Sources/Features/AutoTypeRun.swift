import AppKit
import ApplicationServices
import SwiftUI
import PasswordSafeCore

/// Edit › Perform AutoType (upstream DboxMain::AutoType + PWSAuxParse::SendAutoTypeString).
@MainActor enum AutoType {
    static func perform(entry: Entry, session: DatabaseSession, mainWindow: NSWindow?) {
        perform(entry: entry, session: session, mainWindow: mainWindow, sequence: nil)
    }

    /// `sequence` overrides the entry's AutoType string (Run Command `$a(value)`).
    static func perform(entry: Entry, session: DatabaseSession, mainWindow: NSWindow?, sequence: String?) {
        guard !session.isLocked, ensureAccessibility() else { return }
        // Expand everything (including the TOTP code) before hiding: minimising may lock the database.
        let values = EffectiveValues(entry: entry, in: session.db)
        let dbDefault = session.prefs.string("DefaultAutotypeString")
        var seq = sequence ?? ""
        if seq.isEmpty { seq = AutoTypeParser.sequence(for: values, databaseDefault: dbDefault) }
        let (text, offsets) = AutoTypeParser.expand(seq, values: values, databaseDefault: dbDefault)
        let actions = AutoTypeParser.actions(text, actionOffsets: offsets)
        guard !actions.isEmpty else { return }
        let delay = max(AppPrefs.shared.int("DefaultAutotypeDelay"), 0)
        let minimize = AppPrefs.shared.bool("MinimizeOnAutotype")

        // Hide (or minimise) so the previous application is frontmost again.
        if minimize { mainWindow?.miniaturize(nil) }
        NSApp.hide(nil)

        Thread.detachNewThread {
            KeySender.send(actions, delayMilliseconds: delay)
            if !minimize { DispatchQueue.main.async { NSApp.unhideWithoutActivation() } }
        }
    }

    /// AutoType needs Accessibility permission; prompts for it and explains if missing.
    static func ensureAccessibility() -> Bool {
        let opts = ["AXTrustedCheckOptionPrompt": true] as CFDictionary
        if AXIsProcessTrustedWithOptions(opts) { return true }
        let a = NSAlert()
        a.messageText = L("AutoType needs Accessibility permission")
        a.informativeText = L("To type user names and passwords into other applications, Password Safe must be allowed to control your computer. Turn on Password Safe in System Settings › Privacy & Security › Accessibility, then try again.")
        a.addButton(withTitle: L("Open System Settings"))
        a.addButton(withTitle: L("Cancel"))
        if a.runModal() == .alertFirstButtonReturn,
           let u = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility") {
            NSWorkspace.shared.open(u)
        }
        return false
    }
}

/// Posts keystrokes with CGEvent (upstream CKeySend).
nonisolated enum KeySender {
    static func send(_ actions: [AutoTypeParser.Action], delayMilliseconds initial: Int) {
        let src = CGEventSource(stateID: .hidSystemState)
        var delay = initial
        // Upstream waits a second so focus settles after minimising.
        usleep(1_000_000)
        func pause() { if delay > 0 { usleep(useconds_t(delay) * 1000) } }
        func post(_ key: CGKeyCode, flags: CGEventFlags = []) {
            for down in [true, false] {
                guard let ev = CGEvent(keyboardEventSource: src, virtualKey: key, keyDown: down) else { continue }
                ev.flags = flags   // ignore modifiers still held from the shortcut
                ev.post(tap: .cghidEventTap)
            }
            pause()
        }
        for a in actions {
            switch a {
            case .text(let s):
                for ch in s {
                    let u = Array(String(ch).utf16)
                    for down in [true, false] {
                        guard let ev = CGEvent(keyboardEventSource: src, virtualKey: 0, keyDown: down) else { continue }
                        ev.flags = []
                        u.withUnsafeBufferPointer { ev.keyboardSetUnicodeString(stringLength: u.count, unicodeString: $0.baseAddress) }
                        ev.post(tap: .cghidEventTap)
                    }
                    pause()
                }
            case .key(let k):
                switch k {
                case .tab: post(48)
                case .shiftTab: post(48, flags: .maskShift)
                case .enter: post(36)
                case .backspace: post(51)
                case .escape: post(53)
                case .virtual(let vk, let alt, let ctrl, let shift):
                    var f: CGEventFlags = []
                    if alt { f.insert(.maskAlternate) }
                    if ctrl { f.insert(.maskControl) }
                    if shift { f.insert(.maskShift) }
                    let code: CGKeyCode = switch vk {
                    case .enter: 36; case .up: 126; case .down: 125; case .left: 123; case .right: 124
                    case .home: 115; case .end: 119; case .pageUp: 116; case .pageDown: 121; case .tab: 48; case .space: 49
                    }
                    post(code, flags: f)
                }
            case .setDelay(let ms): delay = ms
            case .wait(let ms): usleep(useconds_t(ms) * 1000)
            }
        }
        usleep(100_000)
    }
}

/// Edit › Run Command (upstream DboxMain::OnRunCommand, help run_command.html).
@MainActor enum RunCommand {
    static func run(entry: Entry, session: DatabaseSession, window: NSWindow?, autotype: @escaping () -> Void) {
        guard !session.isLocked else { return }
        let values = EffectiveValues(entry: entry, in: session.db)
        guard !values.runCommand.isEmpty else { return }
        let ctx = RunCommandParser.Context(databasePath: session.url?.path ?? "",
                                           appDirectory: Bundle.main.bundleURL.deletingLastPathComponent().path + "/")
        let r: RunCommandParser.Result
        switch RunCommandParser.expand(values.runCommand, values: values, context: ctx) {
        case .failure(let e):
            Alerts.error(L("Error parsing Run Command"), info: String(format: L("Error at column %d:\n\n%@"), e.column, L(e.kind.message)))
            return
        case .success(let ok): r = ok
        }
        session.noteAccess(entry.uuid)
        if session.prefs.bool("CopyPasswordWhenBrowseToURL") {
            Clipboard.shared.copy(values.password, sensitive: true, action: L("Password copied"),
                                  excludeFromHistory: session.prefs.bool("ExcludeFromClipboardHistory"))
        }
        let command = r.command.trimmingCharacters(in: .whitespacesAndNewlines)
        // [alt] / [ssh] / {alt} in $url: use the alternate browser, as upstream prefixes it.
        if r.urlSpecial, !AppPrefs.shared.string("AltBrowser").isEmpty, isURL(command) {
            URLSupport.open(command, alternate: true)
        } else if isURL(command), let u = URL(string: command) {
            NSWorkspace.shared.open(u)
        } else {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/bin/sh")
            p.arguments = ["-c", r.command]
            p.standardInput = FileHandle.nullDevice
            p.standardOutput = FileHandle.nullDevice
            p.standardError = FileHandle.nullDevice
            do { try p.run() } catch {
                Alerts.error(L("Error parsing Run Command"), info: error.localizedDescription); return
            }
        }
        guard r.doAutoType else { return }
        // Give the launched application time to come forward.
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
            if r.autoTypeOverride.isEmpty { autotype() }
            else { AutoType.perform(entry: entry, session: session, mainWindow: window, sequence: r.autoTypeOverride) }
        }
    }

    /// A single token with a URL scheme (http://…, mailto:…, ssh://…).
    static func isURL(_ s: String) -> Bool {
        guard !s.isEmpty, !s.contains(where: \.isWhitespace), let u = URL(string: s), let scheme = u.scheme, !scheme.isEmpty else { return false }
        return s.contains("://") || scheme == "mailto"
    }
}
