import AppKit
import SwiftUI
import PasswordSafeCore

/// Manage › YubiKey… (Windows CYubiCfgDlg, IDD_YUBIKEY "YubiKey Configuration"):
/// shows the inserted key's serial number and the database's YubiKey secret,
/// generates a new secret, and programs slot 2 of the key with it
/// ("Set YubiKey"), saving the secret in the database header (HDR_YUBI_SK)
/// so a backup key can be programmed later.
@MainActor
enum YubiConfigPanel {
    static func present(on w: NSWindow, session: DatabaseSession) {
        guard !session.isLocked else { NSSound.beep(); return }
        let host = HostedSheet()
        let view = YubiConfigView(session: session) { w.endSheet(host.window!) }
        host.setView(view)
        w.beginSheet(host.window!)
    }
}

extension MainWindowController {
    @objc func showYubiKeyConfig(_ sender: Any?) {
        if let w = window { YubiConfigPanel.present(on: w, session: session) }
    }
}

struct YubiConfigView: View {
    let session: DatabaseSession
    let close: () -> Void
    @ObservedObject private var monitor = YubiKeyMonitor.shared
    @State private var serial = ""
    @State private var secret: [UInt8]?
    @State private var hidden = true
    @State private var status = L("YubiKey for PasswordSafe can be purchased at https://www.yubico.com/works-with-yubikey/catalog/password-safe/")
    @State private var statusIsError = false
    @State private var busy = false
    @State private var wasPresent: Bool?
    @State private var lease: YubiKeyMonitor.Lease?

    private var enabled: Bool { monitor.present && !busy }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(L("YubiKey Configuration")).font(.headline)
            HStack {
                Text(L("YubiKey Serial Number:"))
                Text(monitor.present ? serial : L("No YubiKey found")).font(.body.monospacedDigit()).textSelection(.enabled)
                    .frame(minWidth: 90, alignment: .leading)
                    .foregroundStyle(enabled ? .primary : .secondary)
            }
            GroupBox(L("YubiKey Secret Key (20 bytes Hex)")) {
                VStack(alignment: .leading, spacing: 10) {
                    Text(secretText)
                        .font(.body.monospaced())
                        .foregroundStyle(enabled ? .primary : .secondary)
                        .textSelection(.disabled)
                        .frame(maxWidth: .infinity, minHeight: 22, alignment: .leading)
                        .padding(.horizontal, 6).padding(.vertical, 3)
                        .background(RoundedRectangle(cornerRadius: 4).strokeBorder(.quaternary))
                    HStack {
                        Button(hidden ? L("Show") : L("Hide")) { hidden.toggle() }
                            .disabled(!enabled || secret == nil)
                        Spacer()
                        Button(L("Generate"), action: generate).disabled(!enabled || session.isReadOnly)
                        Spacer()
                        Button(L("Set YubiKey"), action: setYubiKey)
                            .disabled(!enabled || secret == nil || session.isReadOnly)
                            .keyboardShortcut(.defaultAction)
                    }
                }
                .padding(6)
            }
            if session.isReadOnly {
                Text(L("The database is open read-only, so the YubiKey can't be set.")).font(.caption).foregroundStyle(.secondary)
            }
            HStack(alignment: .top) {
                if busy { ProgressView().controlSize(.small) }
                Text(status).font(.caption).foregroundStyle(statusIsError ? .red : .secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Spacer()
                Button(L("Close")) { finish(); close() }.keyboardShortcut(.cancelAction).disabled(busy)
                Button(L("Help")) { YubiHelp.open() }
            }
        }
        .padding(20)
        .frame(width: 480)
        .onAppear {
            secret = session.db.yubiSecretKey
            if lease == nil { lease = YubiKeyMonitor.shared.start() }
        }
        .onDisappear(perform: finish)
        .onReceive(monitor.$present) { present in
            guard present != wasPresent else { return }
            wasPresent = present
            present ? inserted() : removed()
        }
    }

    private func finish() {
        if var s = secret { s.wipeBytes() }
        secret = nil
        lease?.end()
    }

    private var secretText: String {
        guard monitor.present else { return L("Insert your YubiKey to see or set its secret") }
        guard let s = secret else { return "" }
        let t = YubiPasskey.secretKeyText(s)
        return hidden ? String(repeating: "*", count: t.count) : t
    }

    /// CYubiCfgDlg::yubiInserted: show the DB's secret (hidden) and read the serial number.
    private func inserted() {
        hidden = true
        secret = session.db.yubiSecretKey
        serial = ""
        statusIsError = false
        Task { @MainActor in
            switch await YubiKeyDevice.info() {
            case .success(let i):
                serial = i.serial.map(String.init) ?? L("Error reading YubiKey")
            case .failure(let e):
                serial = L("Error reading YubiKey")
                if e == .notPermitted || e == .moreThanOne || { if case .unsupportedFirmware = e { true } else { false } }() {
                    status = e.localizedDescription; statusIsError = true
                }
            }
        }
    }

    private func removed() { serial = "" }

    /// OnYubiGenBn: a new random 20-byte secret.
    private func generate() {
        secret = SecureRandom.bytes(PasswordDatabase.yubiSecretKeyLength)
        status = ""; statusIsError = false
    }

    /// OnBnClickedOk ("Set Yubikey"): 1. program the key, 2. if that works,
    /// store the secret in the database, 3. save at once.
    private func setYubiKey() {
        guard let sk = secret, !session.isReadOnly else { return }
        // Not in upstream: programming can't be undone and replaces whatever
        // slot 2 held, so ask first.
        let a = NSAlert()
        a.messageText = L("Program this YubiKey?")
        a.informativeText = L("Slot 2 of the YubiKey will be set to HMAC-SHA1 challenge-response with this secret key, replacing anything it holds now. Slot 1 isn't changed. The secret key is then saved in this database, and the database is saved.")
        a.addButton(withTitle: L("Set YubiKey")); a.addButton(withTitle: L("Cancel"))
        a.alertStyle = .warning
        guard a.runModal() == .alertFirstButtonReturn else { return }
        busy = true
        status = L("Writing to the YubiKey…"); statusIsError = false
        Task { @MainActor in
            let r = await YubiKeyDevice.programSlot2(secret: sk)
            busy = false
            switch r {
            case .success:
                // Not undoable, as upstream: the key now holds this secret.
                if session.db.yubiSecretKey != sk {
                    session.touchSilently { db in db.yubiSecretKey = sk }
                }
                if session.save() {
                    status = L("YubiKey updated successfully, you may close this window."); statusIsError = false
                } else {
                    status = L("Failed to save key in database"); statusIsError = true
                }
            case .failure(let e):
                status = L("Failed to update YubiKey") + (e == .writeFailed ? "" : " (" + YubiChallenge.text(for: e) + ")")
                statusIsError = true
            }
        }
    }
}

@MainActor
enum YubiHelp {
    /// Upstream: manage_menu.html#yubikey.
    static func open() {
        let lang = Bundle.main.preferredLocalizations.first ?? "en"
        if let u = Bundle.main.url(forResource: "manage_menu", withExtension: "html", subdirectory: "help/\(lang)/html")
            ?? Bundle.main.url(forResource: "manage_menu", withExtension: "html", subdirectory: "help/html") {
            NSWorkspace.shared.open(URL(string: u.absoluteString + "#yubikey") ?? u)
        } else {
            HelpSupport.open()
        }
    }
}
