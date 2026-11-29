import Foundation
import LocalAuthentication
import Security

/// Per-database "Remember in Keychain": the master password stored in this Mac's keychain,
/// readable only after Touch ID (or, on a Mac without Touch ID, the Mac login password /
/// Apple Watch), never synced. Keyed by the database file's path.
@MainActor
enum SavedUnlock {
    private static let service = "org.pwsafe.mac.unlock"
    /// Stored with each item: which protection it was saved with, so an update keeps it.
    private static let touchIDMarker = "touchid"
    private static let presenceMarker = "presence"

    /// What the master password dialog asked for, applied after the database really opens.
    enum Intent { case remember, forget }
    private static var pending: [String: Intent] = [:]
    /// The passphrase came from the keychain (a wrong-passphrase failure means it's stale or
    /// the file at that path is a different database).
    private static var fromKeychain: Set<String> = []

    static func key(_ url: URL) -> String { url.standardizedFileURL.resolvingSymlinksInPath().path }

    static var biometrics: Bool {
        LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }
    /// Whether this Mac has Touch ID at all (enrolled or not, keyboard asleep or not).
    private static var hasTouchIDHardware: Bool {
        let ctx = LAContext(); var err: NSError?
        _ = ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err)
        return ctx.biometryType == .touchID
    }
    static var buttonTitle: String { biometrics ? L("Unlock with Touch ID") : L("Unlock with Mac Password") }
    static var rememberDetail: String {
        biometrics ? L("Unlock this database with Touch ID next time.") : L("Unlock this database with your Mac password next time.")
    }

    private static func query(_ k: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: k,
         kSecUseDataProtectionKeychain as String: true]
    }

    /// The item's protection marker, read without prompting (nil if nothing is saved).
    private static func savedMarker(_ k: String) -> String?? {
        let ctx = LAContext(); ctx.interactionNotAllowed = true
        var q = query(k)
        q[kSecReturnAttributes as String] = true
        q[kSecUseAuthenticationContext as String] = ctx
        var out: CFTypeRef?
        let s = SecItemCopyMatching(q as CFDictionary, &out)
        guard s == errSecSuccess || s == errSecInteractionNotAllowed else { return nil }
        let generic = (out as? [String: Any])?[kSecAttrGeneric as String] as? Data
        return .some(generic.flatMap { String(data: $0, encoding: .utf8) })
    }

    /// True if a password is saved for this database (checked without prompting).
    static func isSaved(_ url: URL) -> Bool { savedMarker(key(url)) != nil }

    /// Saves (or replaces) the password. A replacement keeps the protection it was first saved
    /// with: a Touch ID item never quietly becomes a Mac-password item because Touch ID was
    /// briefly unavailable.
    static func save(_ passphrase: String, for url: URL) throws {
        let k = key(url)
        let existing = savedMarker(k) ?? nil
        let useTouchID: Bool
        switch existing {
        case touchIDMarker?: useTouchID = true
        case presenceMarker?: useTouchID = false
        default: useTouchID = biometrics || hasTouchIDHardware
        }
        guard !useTouchID || biometrics else {
            throw NSError(domain: "PasswordSafe", code: 2, userInfo: [NSLocalizedDescriptionKey:
                L("Touch ID isn't available right now, so the saved password wasn't changed. Try again when Touch ID is available.")])
        }
        var err: Unmanaged<CFError>?
        guard let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                                                       useTouchID ? .biometryCurrentSet : .userPresence, &err) else {
            throw err!.takeRetainedValue() as Error
        }
        var q = query(k)
        q[kSecValueData as String] = Data(passphrase.utf8)
        q[kSecAttrAccessControl as String] = ac
        q[kSecAttrGeneric as String] = Data((useTouchID ? touchIDMarker : presenceMarker).utf8)
        q[kSecAttrLabel as String] = "Password Safe: " + url.lastPathComponent
        // Add under a temporary name first, so a failure leaves the old item in place.
        var staged = q; staged[kSecAttrAccount as String] = k + "#new"
        SecItemDelete(query(k + "#new") as CFDictionary)
        let added = SecItemAdd(staged as CFDictionary, nil)
        guard added == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(added)) }
        SecItemDelete(query(k) as CFDictionary)
        // Renaming never prompts; if the keychain wants authentication for it, fall back.
        let quiet = LAContext(); quiet.interactionNotAllowed = true
        var stagedQuery = query(k + "#new"); stagedQuery[kSecUseAuthenticationContext as String] = quiet
        let renamed = SecItemUpdate(stagedQuery as CFDictionary, [kSecAttrAccount as String: k] as CFDictionary)
        if renamed != errSecSuccess {
            // Fall back to a direct add (the staged copy is removed either way).
            SecItemDelete(query(k + "#new") as CFDictionary)
            let s = SecItemAdd(q as CFDictionary, nil)
            guard s == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(s)) }
        }
    }

    /// One Touch ID / Mac password attempt for the dialog. Completes at most once, and not at
    /// all after `cancel()` (dialog closed, password typed instead).
    final class Attempt {
        fileprivate let context = LAContext()
        fileprivate var finished = false
        func cancel() { finished = true; context.invalidate() }
    }

    /// Asks for Touch ID / the Mac password and returns the saved passphrase. The keychain read
    /// runs off the main thread (it waits for the user) and the result comes back on the main
    /// run loop, which also works inside a modal dialog.
    @discardableResult
    static func load(for url: URL, completion: @escaping @MainActor (String?) -> Void) -> Attempt {
        let attempt = Attempt()
        attempt.context.localizedReason = String(format: L("unlock “%@”"), url.lastPathComponent)
        let k = key(url)   // pinned for this attempt
        var q = query(k)
        q[kSecReturnData as String] = true
        q[kSecUseAuthenticationContext as String] = attempt.context
        nonisolated(unsafe) let query = q
        nonisolated(unsafe) let a = attempt
        DispatchQueue.global(qos: .userInitiated).async {
            var out: CFTypeRef?
            let ok = SecItemCopyMatching(query as CFDictionary, &out) == errSecSuccess
            let value = ok ? (out as? Data).flatMap { String(data: $0, encoding: .utf8) } : nil
            onMainRunLoop {
                guard !a.finished else { return }
                a.finished = true
                if value != nil { fromKeychain.insert(k) }
                completion(value)
            }
        }
        return attempt
    }

    /// Runs on the main thread from any run-loop mode, including inside modal dialogs and
    /// while a main-queue block is still on the stack (where DispatchQueue.main can't run).
    nonisolated static func onMainRunLoop(_ work: @escaping @MainActor () -> Void) {
        nonisolated(unsafe) let w = work
        RunLoop.main.perform(inModes: [.common, .modalPanel]) { MainActor.assumeIsolated { w() } }
        CFRunLoopWakeUp(CFRunLoopGetMain())
    }

    static func forget(_ url: URL) {
        let k = key(url)
        SecItemDelete(query(k) as CFDictionary)
        SecItemDelete(query(k + "#new") as CFDictionary)
    }

    /// The dialog's choice for this database; applied by `opened`.
    static func request(_ intent: Intent?, for url: URL) {
        let k = key(url)
        pending[k] = intent
        fromKeychain.remove(k)
    }

    /// After the database opened or unlocked with `passphrase`.
    static func opened(_ url: URL, passphrase: String) {
        let k = key(url)
        defer { pending[k] = nil; fromKeychain.remove(k) }
        switch pending[k] {
        case .remember?:
            do { try save(passphrase, for: url) }
            catch { Alerts.error(L("Couldn't save the master password in the keychain"), info: error.localizedDescription) }
        case .forget?: forget(url)
        case nil: break
        }
    }

    /// After a wrong passphrase. The saved one is kept (the file at that path may simply be a
    /// different database); the next successful typed open replaces or forgets it.
    static func failed(_ url: URL) -> Bool {
        let k = key(url)
        let wasSaved = fromKeychain.contains(k)
        pending[k] = nil; fromKeychain.remove(k)
        return wasSaved
    }

    /// After the master password was changed: keep the saved copy current, or drop it when the
    /// database now needs a YubiKey (a saved passkey would bypass the key).
    static func passwordChanged(_ url: URL, to passphrase: String, yubiKey: Bool) {
        guard isSaved(url) else { return }
        if yubiKey { forget(url); return }
        do { try save(passphrase, for: url) }
        catch {
            forget(url)
            Alerts.error(L("The saved master password was removed"), info: error.localizedDescription)
        }
    }
}
