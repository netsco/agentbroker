// Shared between the app and the AutoFill extension.
import Foundation
import Security
import LocalAuthentication
import AgentBrokerCore

nonisolated enum AutoFillShared {
    /// App group: "<TeamID>.app.agentbroker" (macOS team-prefixed group), read from Info.plist
    /// so the Team ID is configured in one place (project.yml / DEVELOPMENT_TEAM).
    static var appGroup: String? {
        guard let g = Bundle.main.object(forInfoDictionaryKey: "PWSAppGroup") as? String else { return nil }
        // Only valid when team-prefixed ("ABCDE12345.app.agentbroker"), i.e. a signed build.
        let team = g.split(separator: ".").first.map(String.init) ?? ""
        guard team.count == 10, team.allSatisfy({ $0.isUppercase || $0.isNumber }) else { return nil }
        return g
    }

    static var container: URL? {
        appGroup.flatMap { FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: $0) }
    }

    /// Encrypted copy of the AutoFill database (byte-identical to the .psafe3 on disk).
    static var mirrorURL: URL? { container?.appendingPathComponent("AutoFill.psafe3") }

    static var defaults: UserDefaults? { appGroup.flatMap(UserDefaults.init(suiteName:)) }

    static let keychainService = "app.agentbroker.autofill"

    // MARK: Master password in the keychain, gated by Touch ID (optional)

    /// Touch ID present and enrolled. Without it (e.g. a Mac mini with no Touch ID keyboard)
    /// the stored passphrase is protected by user presence instead: login password or Apple Watch.
    static var biometricsAvailable: Bool {
        LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }

    static func storePassphrase(_ p: String, for fileUUID: String) throws {
        var err: Unmanaged<CFError>?
        guard let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, biometricsAvailable ? .biometryCurrentSet : .userPresence, &err) else {
            throw err!.takeRetainedValue() as Error
        }
        deletePassphrase(for: fileUUID)
        var q = baseQuery(fileUUID)
        q[kSecValueData as String] = Data(p.utf8)
        q[kSecAttrAccessControl as String] = ac
        let s = SecItemAdd(q as CFDictionary, nil)
        guard s == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(s)) }
    }

    static func loadPassphrase(for fileUUID: String, reason: String) -> String? {
        let ctx = LAContext()
        ctx.localizedReason = reason
        var q = baseQuery(fileUUID)
        q[kSecReturnData as String] = true
        q[kSecUseAuthenticationContext as String] = ctx
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data else { return nil }
        return String(data: d, encoding: .utf8)
    }

    static func deletePassphrase(for fileUUID: String) { SecItemDelete(baseQuery(fileUUID) as CFDictionary) }

    private static func baseQuery(_ account: String) -> [String: Any] {
        var q: [String: Any] = [kSecClass as String: kSecClassGenericPassword,
                                kSecAttrService as String: keychainService,
                                kSecAttrAccount as String: account,
                                kSecUseDataProtectionKeychain as String: true]
        if let g = appGroup { q[kSecAttrAccessGroup as String] = g }
        return q
    }

    // MARK: Matching

    /// Host of an entry URL, ignoring "[alt]" and scheme.
    static func host(_ url: String) -> String? {
        var s = url.trimmingCharacters(in: .whitespaces)
        if s.lowercased().hasPrefix("[alt]") { s = String(s.dropFirst(5)).trimmingCharacters(in: .whitespaces) }
        if !s.contains("://") { s = "https://" + s }
        return URL(string: s)?.host?.lowercased()
    }

    /// Entries whose URL host matches the requested domain or one of its parents
    /// (login.example.com matches an entry for example.com, and vice versa).
    /// Token sources (and aliases/shortcuts of them) are never filled: their credential is only
    /// used to make tokens.
    static func fillable(_ e: Entry, in db: PasswordDatabase) -> Bool {
        !TokenSource.isTokenSource(e) && !(db.base(of: e).map(TokenSource.isTokenSource) ?? false)
    }

    static func matches(_ db: PasswordDatabase, serviceHosts: [String]) -> [Entry] {
        let want = serviceHosts.map { $0.lowercased() }
        func related(_ a: String, _ b: String) -> Bool { a == b || a.hasSuffix("." + b) || b.hasSuffix("." + a) }
        return db.entries.filter { e in
            guard fillable(e, in: db) else { return false }
            let base = db.base(of: e).map { b -> Entry in if case .shortcut = e.kind { b } else { e } } ?? e
            guard let h = host(base.url) else { return false }
            return want.contains { related($0, h) }
        }
    }
}
