import AppKit
import SwiftUI
import PasswordSafeCore

/// Master password dialogs: Safe Combination Entry (open/unlock), Setup (new),
/// Change, and confirmation (Windows IDD_PASSKEYENTRY*, IDD_PASSKEYSETUP, IDD_KEYCHANGE_DIALOG).
@MainActor
enum MasterPasswordPanel {
    enum Mode {
        case open(url: URL, readOnly: Bool)
        case unlock(name: String, url: URL?)
        case create(url: URL)
        case change
        case confirm(title: String)
    }
    enum Result { case ok(String, readOnly: Bool), changed(old: String, new: String), newDatabase, openOther, cancel }

    static func present(on window: NSWindow, mode: Mode, completion: @escaping (Result) -> Void) {
        let host = HostedSheet()
        let view = MasterPasswordView(mode: mode) { r in
            window.endSheet(host.window!)
            completion(r)
        }
        host.setView(view)
        window.beginSheet(host.window!)
    }

    /// Standalone (no database window yet).
    static func presentModal(mode: Mode, completion: @escaping (Result) -> Void) {
        let host = HostedSheet()
        var result: Result = .cancel
        let view = MasterPasswordView(mode: mode) { r in result = r; NSApp.stopModal() }
        host.setView(view)
        host.window!.title = "Password Safe"
        host.window!.center()
        NSApp.activate(ignoringOtherApps: true)
        host.window!.makeKeyAndOrderFront(nil)
        NSApp.runModal(for: host.window!)
        host.window!.orderOut(nil)
        completion(result)
    }
}

/// An NSPanel hosting SwiftUI content, used for sheets and modal dialogs.
@MainActor
final class HostedSheet: NSWindowController {
    init() {
        let p = NSPanel(contentRect: .zero, styleMask: [.titled, .closable], backing: .buffered, defer: false)
        p.isReleasedWhenClosed = false
        p.sharingType = LaunchOptions.allowScreenCapture ? .readOnly : .none
        super.init(window: p)
    }
    required init?(coder: NSCoder) { fatalError() }
    func setView<V: View>(_ v: V) {
        let h = NSHostingController(rootView: v)
        h.sizingOptions = [.preferredContentSize]
        window?.contentViewController = h
    }
}

struct MasterPasswordView: View {
    let mode: MasterPasswordPanel.Mode
    let done: (MasterPasswordPanel.Result) -> Void
    @State private var pass = ""
    @State private var confirm = ""
    @State private var old = ""
    @State private var readOnly = false
    @State private var show = false
    @State private var warning = ""
    @State private var weakAcknowledged = false
    @State private var capsLock = NSEvent.modifierFlags.contains(.capsLock)
    @FocusState private var focused: Bool

    var title: String {
        switch mode {
        case .open, .unlock: L("Enter Master Password")
        case .create: L("Master Password Setup")
        case .change: L("Change Master Password")
        case .confirm(let t): t
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 12) {
                Image(systemName: "lock.shield").font(.system(size: 34)).foregroundStyle(.tint)
                VStack(alignment: .leading, spacing: 3) {
                    Text(title).font(.headline)
                    switch mode {
                    case .open(let url, _): Text(url.path).font(.caption).foregroundStyle(.secondary).lineLimit(2).truncationMode(.middle)
                    case .unlock(let name, _): Text(name).font(.caption).foregroundStyle(.secondary)
                    case .create(let url): Text(url.path).font(.caption).foregroundStyle(.secondary).lineLimit(2).truncationMode(.middle)
                    default: EmptyView()
                    }
                }
            }
            Form {
                if case .change = mode {
                    field(L("Old master password:"), $old).focused($focused)
                    field(L("New master password:"), $pass)
                    field(L("Confirm new password:"), $confirm)
                } else if case .create = mode {
                    field(L("Master password:"), $pass).focused($focused)
                    field(L("Confirm:"), $confirm)
                } else {
                    field(L("Master password:"), $pass).focused($focused)
                }
                Toggle(L("Show master password"), isOn: $show)
                if case .open = mode { Toggle(L("Open as read-only"), isOn: $readOnly) }
            }
            if capsLock { Label(L("Caps Lock is on"), systemImage: "capslock.fill").foregroundStyle(.orange).font(.caption) }
            if !warning.isEmpty { Text(warning).foregroundStyle(.red).font(.caption).fixedSize(horizontal: false, vertical: true) }
            HStack {
                if case .open = mode {
                    Button(L("New…")) { done(.newDatabase) }
                    Button(L("Open Other…")) { done(.openOther) }
                }
                Spacer()
                Button(L("Cancel")) { done(.cancel) }.keyboardShortcut(.cancelAction)
                Button(L("OK"), action: submit).keyboardShortcut(.defaultAction).disabled(pass.isEmpty)
            }
        }
        .padding(20)
        .frame(width: 440)
        .onAppear {
            focused = true
            DispatchQueue.main.async { focused = true } // after the window becomes key
            if case .open(_, let ro) = mode { readOnly = ro }
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didUpdateNotification)) { _ in
            let c = NSEvent.modifierFlags.contains(.capsLock); if c != capsLock { capsLock = c }
        }
    }

    @ViewBuilder func field(_ label: String, _ text: Binding<String>) -> some View {
        if show { TextField(label, text: text).font(.body.monospaced()) }
        else { SecureField(label, text: text) }
    }

    func submit() {
        switch mode {
        case .create, .change:
            guard pass == confirm else { warning = L("The two entries do not match."); return }
            if !PasswordGenerator.isAcceptableMasterPassword(pass) && !weakAcknowledged {
                weakAcknowledged = true
                // Upstream CheckMasterPassword: warn once, allow on second OK.
                warning = L("This master password is weak. A good master password is at least 12 characters, or at least 8 with upper and lower case letters and a digit or symbol. Press OK again to use it anyway.")
                return
            }
            if case .change = mode { done(.changed(old: old, new: pass)) } else { done(.ok(pass, readOnly: false)) }
        default:
            done(.ok(pass, readOnly: readOnly))
        }
    }
}
