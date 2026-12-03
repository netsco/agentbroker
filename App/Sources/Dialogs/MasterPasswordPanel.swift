import AppKit
import SwiftUI
import AgentBrokerCore

/// Master password dialogs: Safe Combination Entry (open/unlock), Setup (new),
/// Change, and confirmation (Windows IDD_PASSKEYENTRY*, IDD_PASSKEYSETUP, IDD_KEYCHANGE_DIALOG).
@MainActor
enum MasterPasswordPanel {
    enum Mode {
        case open(url: URL, readOnly: Bool)
        case unlock(name: String, url: URL?)
        case create(url: URL)
        case change
        /// `url`: the open database being confirmed, so its saved password (Touch ID) can be used.
        case confirm(title: String, url: URL? = nil)
    }
    /// With a YubiKey, the strings in `.ok` and `.changed` are the passkeys
    /// derived from the key's response (upstream: the response replaces the
    /// password), so callers handle both paths the same way.
    enum Result { case ok(String, readOnly: Bool), changed(old: String, new: String, newIsYubi: Bool = false), newDatabase, openOther, cancel }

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
    static func presentModal(mode: Mode, requester: String? = nil, completion: @escaping (Result) -> Void) {
        let host = HostedSheet()
        var result: Result = .cancel
        var view = MasterPasswordView(mode: mode) { r in result = r; NSApp.stopModal() }
        view.requester = requester
        host.setView(view)
        host.window!.title = "AgentBroker"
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
    /// The database's name, with its colour (full path on hover).
    @ViewBuilder func fileLabel(_ name: String, _ url: URL?) -> some View {
        HStack(spacing: 6) {
            if let c = DatabaseColours.colour(for: url).color { Circle().fill(c).frame(width: 10, height: 10) }
            Text(name).font(.callout).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
        }
        .help(url?.path ?? "")

    }

    let mode: MasterPasswordPanel.Mode
    let onDone: (MasterPasswordPanel.Result) -> Void
    /// Who asked for the database to be opened (the browser extension, an agent…).
    var requester: String? = nil
    @State private var pass = ""
    @State private var confirm = ""
    @State private var old = ""
    @State private var readOnly = false
    @State private var show = false
    @State private var warning = ""
    @State private var weakAcknowledged = false
    @State private var capsLock = NSEvent.modifierFlags.contains(.capsLock)
    @FocusState private var focused: Bool
    // YubiKey (CPKBaseDlg / CYubiMixin). In Change, the first key press
    // answers for the old password and the second for the new one.
    @StateObject private var yubi = YubiChallenge()
    @StateObject private var yubiNew = YubiChallenge()
    @State private var oldYubiPasskey: String?
    @State private var yubiLease: YubiKeyMonitor.Lease?

    /// Ends YubiKey polling and any pending request, then reports the result.
    @State private var closed = false
    /// Ends the dialog exactly once; a late keychain or YubiKey result after that is ignored.
    func done(_ r: MasterPasswordPanel.Result) {
        guard !closed else { return }
        closed = true
        attempt?.cancel(); attempt = nil
        endYubi(); onDone(r)
    }

    func endYubi() { yubi.cancel(); yubiNew.cancel(); yubiLease?.end() }

    // Remember in Keychain (open/unlock): the database file this dialog is for.
    @State private var saved = false
    @State private var remember = false
    @State private var triedKeychain = false
    @State private var attempt: SavedUnlock.Attempt?
    var keychainURL: URL? {
        switch mode {
        case .open(let url, _): url
        case .unlock(_, let url): url
        case .confirm(_, let url): url
        default: nil
        }
    }
    /// Where "Remember in Keychain" applies: opening or unlocking (a confirmation only reads it).
    var rememberURL: URL? {
        switch mode {
        case .open, .unlock: keychainURL
        default: nil
        }
    }

    /// Touch ID / Mac password → the saved master password → OK.
    func useKeychain() {
        guard let url = keychainURL else { return }
        warning = ""
        let ro = readOnly
        // Unticked "Remember" before using the saved password: forget it once this open succeeds.
        if let r = rememberURL { SavedUnlock.request(remember ? nil : .forget, for: r) }
        attempt?.cancel()
        attempt = SavedUnlock.load(for: url) { p in
            attempt = nil
            if let p { done(.ok(p, readOnly: ro)) }
            else { focused = true }   // cancelled or failed: type the password instead
        }
    }

    var title: String {
        switch mode {
        case .open, .unlock: L("Enter Master Password")
        case .create: L("Master Password Setup")
        case .change: L("Change Master Password")
        case .confirm(let t, _): t
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            HStack(spacing: 14) {
                Image(nsImage: AppIconImage.current).resizable().frame(width: 56, height: 56)
                VStack(alignment: .leading, spacing: 3) {
                    Text(title).font(.title3.weight(.semibold))
                    switch mode {
                    case .open(let url, _):
                        fileLabel(DatabaseNames.name(for: url), url)
                        if let requester {
                            Label(String(format: L("Requested by %@"), requester), systemImage: "arrow.down.left.circle")
                                .font(.callout).foregroundStyle(.secondary).lineLimit(2)
                        }
                    case .create(let url): fileLabel(url.lastPathComponent, url)
                    case .unlock(let name, let url): fileLabel(name, url)
                    default: EmptyView()
                    }
                }
            }

            VStack(alignment: .leading, spacing: 12) {
                if case .change = mode {
                    labelled(L("Old master password"), $old, focus: true)
                    labelled(L("New master password"), $pass)
                    labelled(L("Confirm new password"), $confirm)
                } else if case .create = mode {
                    labelled(L("Master password"), $pass, focus: true)
                    labelled(L("Confirm"), $confirm)
                } else {
                    secret(L("Master password"), $pass).focused($focused)
                }
                if saved {
                    Button { useKeychain() } label: {
                        Label(SavedUnlock.buttonTitle, systemImage: SavedUnlock.biometrics ? "touchid" : "lock.open")
                            .frame(maxWidth: .infinity)
                    }
                    .controlSize(.large)
                }
            }

            let showOptions: Bool = { if case .open = mode { return true }; return rememberURL != nil }()
            if showOptions {
                VStack(alignment: .leading, spacing: 8) {
                    if case .open = mode { Toggle(L("Open as read-only"), isOn: $readOnly) }
                    if rememberURL != nil {
                        Toggle(isOn: $remember) {
                            VStack(alignment: .leading, spacing: 1) {
                                Text(L("Remember in Keychain"))
                                Text(SavedUnlock.rememberDetail).font(.callout).foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                    }
                }
                .toggleStyle(.checkbox)
            }

            yubiControls
            if capsLock { Label(L("Caps Lock is on"), systemImage: "capslock.fill").foregroundStyle(.orange).font(.callout) }
            if !warning.isEmpty { Text(warning).foregroundStyle(.red).font(.callout).fixedSize(horizontal: false, vertical: true) }

            HStack(spacing: 8) {
                if case .open = mode {
                    Button(L("New…")) { done(.newDatabase) }
                    Button(L("Open Other…")) { done(.openOther) }
                }
                Spacer()
                Button(L("Cancel")) { done(.cancel) }.keyboardShortcut(.cancelAction)
                // BR1465: no closing with OK while a YubiKey request is in the air.
                Button(L("OK"), action: submit).keyboardShortcut(.defaultAction).disabled(pass.isEmpty || yubi.busy || yubiNew.busy)
            }
            .padding(.top, 2)
        }
        .padding(.horizontal, 24).padding(.vertical, 22)
        .frame(width: 460)
        .onAppear {
            focused = true
            DispatchQueue.main.async { focused = true } // after the window becomes key
            if case .open(_, let ro) = mode { readOnly = ro }
            if yubiLease == nil { yubiLease = YubiKeyMonitor.shared.start() }
            if let url = keychainURL {
                saved = SavedUnlock.isSaved(url); remember = saved
                // Offer Touch ID straight away when a password is saved.
                // Through the main run loop: this dialog may be running modally inside a
                // main-queue block, where DispatchQueue.main wouldn't run until it closes.
                if saved && !triedKeychain { triedKeychain = true; SavedUnlock.onMainRunLoop { useKeychain() } }
            }
        }
        .onDisappear { endYubi(); attempt?.cancel(); attempt = nil }
        .onChange(of: old) { if oldYubiPasskey != nil { oldYubiPasskey = nil; yubi.setMessage(nil) } }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didUpdateNotification)) { _ in
            let c = NSEvent.modifierFlags.contains(.capsLock); if c != capsLock { capsLock = c }
        }
    }

    /// A password box with a show/hide eye (Windows: "Show master password").
    func secret(_ prompt: String, _ text: Binding<String>) -> some View {
        HStack(spacing: 6) {
            Group {
                if show { TextField("", text: text, prompt: Text(prompt)).font(.body.monospaced()) }
                else { SecureField("", text: text, prompt: Text(prompt)) }
            }
            .textFieldStyle(.plain)
            Button { show.toggle() } label: { Image(systemName: show ? "eye.slash" : "eye").foregroundStyle(.secondary) }
                .buttonStyle(.plain).help(show ? L("Hide master password") : L("Show master password"))
        }
        .padding(.horizontal, 9).padding(.vertical, 7)
        .background(RoundedRectangle(cornerRadius: 7).fill(Color(nsColor: .textBackgroundColor)))
        .overlay(RoundedRectangle(cornerRadius: 7).strokeBorder(Color.primary.opacity(0.15)))
    }

    func labelled(_ label: String, _ text: Binding<String>, focus: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label).font(.callout).foregroundStyle(.secondary)
            if focus { secret(label, text).focused($focused) } else { secret(label, text) }
        }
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
            if case .change = mode { done(.changed(old: oldYubiPasskey ?? old, new: pass)) } else { done(.ok(pass, readOnly: false)) }
        default:
            noteKeychainChoice()
            done(.ok(pass, readOnly: readOnly))
        }
    }

    /// A typed password: remember it (or forget the saved one) once the database opens.
    func noteKeychainChoice() {
        guard let url = rememberURL else { return }
        SavedUnlock.request(remember ? .remember : (saved ? .forget : nil), for: url)
    }

    // MARK: YubiKey

    @ViewBuilder var yubiControls: some View {
        if case .change = mode {
            YubiKeyRow(challenge: yubi, caption: L("Old master password:"), enabled: !yubiNew.busy) { yubiOld() }
            YubiKeyRow(challenge: yubiNew, caption: L("New master password:"), enabled: !yubi.busy) { yubiNewPassword() }
        } else {
            YubiKeyRow(challenge: yubi) { yubiPressed() }
        }
    }

    /// Open, unlock, confirm and new: the response is the passkey. An empty
    /// password is accepted (YubiKey-only); otherwise it's two-factor.
    func yubiPressed() {
        warning = ""
        if case .create = mode {
            // CPasskeySetup::OnYubikeyBtn: entries must match; no weak-password check.
            guard pass == confirm else { warning = L("The two entries do not match."); return }
        }
        let ro = readOnly
        // A YubiKey database isn't remembered: a saved passkey would open it without the key.
        if let url = rememberURL { SavedUnlock.request(saved ? .forget : nil, for: url) }
        yubi.run(password: pass) { passkey in done(.ok(passkey, readOnly: ro)) }
    }

    /// Change, old password (CPasskeyChangeDlg::OnYubikeyBtn): keep the response for the old passkey.
    func yubiOld() {
        warning = ""
        let typed = old
        yubi.run(password: typed) { passkey in
            oldYubiPasskey = passkey
            yubi.setMessage(L("YubiKey response received for the old master password"))
        }
    }

    /// Change, new password (CPasskeyChangeDlg::OnYubikey2Btn).
    func yubiNewPassword() {
        warning = ""
        guard pass == confirm else { warning = L("The two entries do not match."); return }
        let oldKey = oldYubiPasskey ?? old
        yubiNew.run(password: pass) { passkey in done(.changed(old: oldKey, new: passkey, newIsYubi: true)) }
    }
}
