import AppKit
import SwiftUI
import PasswordSafeCore

/// Watches for an inserted YubiKey while a dialog that uses it is open
/// (upstream polls from a timer in each such dialog: CYubiMixin::YubiPoll).
@MainActor
final class YubiKeyMonitor: ObservableObject {
    static let shared = YubiKeyMonitor()

    /// Exactly one key is inserted (upstream works only with one).
    @Published private(set) var present = false
    /// More than one key is inserted.
    @Published private(set) var several = false
    /// A key was seen at some point in this process's life. Upstream shows
    /// the YubiKey controls only then (CYubiMixin::s_yubiDetected).
    @Published private(set) var everDetected = false

    private var timer: Timer?
    private var users = 0
    private var polling = false

    /// Keeps polling while held; `end()` (idempotent) releases it.
    @MainActor final class Lease {
        private var active = true
        fileprivate init() {}
        func end() { if active { active = false; YubiKeyMonitor.shared.release() } }
    }

    func start() -> Lease {
        users += 1
        if timer == nil {
            poll()
            // Common modes: the open/new dialogs run in NSApp.runModal.
            let t = Timer(timeInterval: 1.0, repeats: true) { _ in
                MainActor.assumeIsolated { YubiKeyMonitor.shared.poll() }
            }
            RunLoop.main.add(t, forMode: .common)
            timer = t
        }
        return Lease()
    }

    private func release() {
        users = max(0, users - 1)
        if users == 0 { timer?.invalidate(); timer = nil }
    }

    func poll() {
        guard !polling else { return }
        polling = true
        Task { @MainActor in
            let n = await YubiKeyDevice.count()
            if (n == 1) != present { present = n == 1 }
            if (n > 1) != several { several = n > 1 }
            if n > 0 && !everDetected { everDetected = true }
            polling = false
        }
    }
}

/// One challenge-response at a time for a password dialog, with its status line.
@MainActor
final class YubiChallenge: ObservableObject {
    @Published private(set) var busy = false
    @Published private(set) var message: String?
    @Published private(set) var isError = false
    @Published private(set) var secondsLeft: Int?
    private var token: YubiCancelToken?

    /// Derives the passkey for `password` and calls `completion` with it.
    func run(password: String, completion: @escaping (String) -> Void) {
        guard !busy else { return }
        busy = true; isError = false; secondsLeft = nil
        message = L("Touch YubiKey's button")
        let t = YubiCancelToken(); token = t
        Task { @MainActor [weak self] in
            let r = await YubiKeyDevice.passkey(for: password, cancel: t) { [weak self] w in
                guard let self, self.busy else { return }
                if case .touch(let s) = w { self.secondsLeft = s > 0 ? s : nil }
            }
            guard let self else { return }
            busy = false; secondsLeft = nil; token = nil
            switch r {
            case .success(let passkey):
                message = nil
                completion(passkey)
            case .failure(.cancelled):
                message = nil
            case .failure(let e):
                isError = true
                message = Self.text(for: e)
            }
        }
    }

    func cancel() { token?.cancel() }

    func setMessage(_ m: String?, error: Bool = false) { message = m; isError = error }

    static func text(for e: YubiKeyError) -> String {
        switch e {
        case .touchTimeout: L("Timeout - please try again")
        case .noResponse: L("Error: Unconfigured YubiKey?")
        case .badResponse: L("Error: Bad response from YubiKey")
        case .noDevice: L("Insert your YubiKey")
        default: e.localizedDescription
        }
    }
}

/// The YubiKey button and status text of the master password dialogs
/// (IDC_YUBIKEY_BTN + IDC_YUBI_STATUS). Hidden until a key has been seen.
struct YubiKeyRow: View {
    @ObservedObject var monitor = YubiKeyMonitor.shared
    @ObservedObject var challenge: YubiChallenge
    var caption: String? = nil
    var enabled: Bool = true
    let action: () -> Void

    var body: some View {
        if monitor.everDetected {
            HStack(spacing: 10) {
                if let caption { Text(caption).foregroundStyle(.secondary) }
                Button(action: action) {
                    Label(L("YubiKey"), systemImage: "key.horizontal")
                }
                .disabled(!monitor.present || challenge.busy || !enabled)
                if challenge.busy { ProgressView().controlSize(.small) }
                Text(status)
                    .font(.caption)
                    .foregroundStyle(challenge.isError ? .red : .secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private var status: String {
        if let m = challenge.message {
            if challenge.busy, let s = challenge.secondsLeft { return m + " (\(s))" }
            return m
        }
        if monitor.several { return YubiKeyError.moreThanOne.localizedDescription }
        return monitor.present ? L("Click button, then touch your YubiKey") : L("Insert your YubiKey")
    }
}
