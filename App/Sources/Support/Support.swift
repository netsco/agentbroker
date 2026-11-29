import AppKit
import PasswordSafeCore

/// Application-class preferences (upstream ptApplication), stored in
/// UserDefaults under upstream's names with upstream's defaults.
@MainActor
final class AppPrefs: ObservableObject {
    static let shared = AppPrefs()
    private let d = UserDefaults.standard

    func bool(_ name: String) -> Bool {
        if let v = d.object(forKey: name) as? Bool { return v }
        return PrefTables.bools.first { $0.name == name }?.def ?? false
    }
    /// For app-only settings that aren't upstream prefs.
    func boolDefault(_ name: String, _ def: Bool) -> Bool { (d.object(forKey: name) as? Bool) ?? def }
    func int(_ name: String) -> Int {
        if let v = d.object(forKey: name) as? Int { return v }
        return PrefTables.ints.first { $0.name == name }?.def ?? 0
    }
    func string(_ name: String) -> String {
        if let v = d.string(forKey: name) { return v }
        return PrefTables.strings.first { $0.name == name }?.def ?? ""
    }
    func set(_ name: String, _ v: Any) { objectWillChange.send(); d.set(v, forKey: name); NotificationCenter.default.post(name: .appPrefsChanged, object: name) }

    var backupPolicy: BackupPolicy {
        let dir = string("BackupDir")
        let prefix = string("BackupPrefixValue")
        return BackupPolicy(enabled: bool("BackupBeforeEverySave"),
                            directory: dir.isEmpty ? nil : URL(fileURLWithPath: dir, isDirectory: true),
                            prefix: prefix.isEmpty ? nil : prefix,
                            suffix: BackupPolicy.Suffix(rawValue: int("BackupSuffix")) ?? .incremented,
                            maxBackups: int("BackupMaxIncremented"))
    }
}

extension Notification.Name {
    static let appPrefsChanged = Notification.Name("PWSAppPrefsChanged")
}

/// Clipboard with upstream's behaviours: concealed/transient types so
/// clipboard managers skip it (ExcludeFromClipboardHistory), and clearing
/// only if the clipboard still holds what we put there.
@MainActor
final class Clipboard {
    static let shared = Clipboard()
    private var lastChangeCount: Int?
    private(set) var lastAction: String = ""

    func copy(_ s: String, sensitive: Bool, action: String, excludeFromHistory: Bool) {
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(s, forType: .string)
        if sensitive && excludeFromHistory {
            // nspasteboard.org conventions, honoured by clipboard managers
            pb.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
            pb.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.TransientType"))
        }
        lastChangeCount = pb.changeCount
        lastAction = action
        NotificationCenter.default.post(name: .clipboardChanged, object: nil)
    }

    func clearIfOurs() {
        let pb = NSPasteboard.general
        if let c = lastChangeCount, pb.changeCount == c { pb.clearContents() }
        lastChangeCount = nil
    }

    func clear() {
        NSPasteboard.general.clearContents(); lastChangeCount = nil
        lastAction = NSLocalizedString("Clipboard cleared", comment: "")
        NotificationCenter.default.post(name: .clipboardChanged, object: nil)
    }
}

extension Notification.Name { static let clipboardChanged = Notification.Name("PWSClipboardChanged") }

@MainActor
enum Alerts {
    static func error(_ msg: String, info: String = "", window: NSWindow? = nil) {
        let a = NSAlert(); a.alertStyle = .warning; a.messageText = msg; a.informativeText = info
        a.runModal()
    }

    static func info(_ msg: String, info: String = "") {
        let a = NSAlert(); a.messageText = msg; a.informativeText = info; a.runModal()
    }

    static func confirm(_ msg: String, info: String = "", ok: String = NSLocalizedString("OK", comment: ""),
                        destructive: Bool = false, suppressionKey: String? = nil) -> Bool {
        if let k = suppressionKey, UserDefaults.standard.bool(forKey: k) { return true }
        let a = NSAlert(); a.messageText = msg; a.informativeText = info
        let b = a.addButton(withTitle: ok)
        if destructive { b.hasDestructiveAction = true }
        a.addButton(withTitle: NSLocalizedString("Cancel", comment: ""))
        if suppressionKey != nil {
            a.showsSuppressionButton = true
            a.suppressionButton?.title = NSLocalizedString("Don't ask again", comment: "")
        }
        let r = a.runModal() == .alertFirstButtonReturn
        if r, let k = suppressionKey, a.suppressionButton?.state == .on { UserDefaults.standard.set(true, forKey: k) }
        return r
    }
}

/// MRU list (upstream maxmruitems), as security-scoped-free plain paths (unsandboxed app).
@MainActor
final class RecentDatabases {
    static let shared = RecentDatabases()
    private let key = "MRUFiles"

    var urls: [URL] {
        (UserDefaults.standard.stringArray(forKey: key) ?? []).map { URL(fileURLWithPath: $0) }
    }

    func add(_ url: URL) {
        var list = urls.map(\.path).filter { $0 != url.path }
        list.insert(url.path, at: 0)
        UserDefaults.standard.set(Array(list.prefix(max(AppPrefs.shared.int("maxmruitems"), 0))), forKey: key)
        NSDocumentController.shared.noteNewRecentDocumentURL(url)
        NotificationCenter.default.post(name: .recentChanged, object: nil)
    }

    func clear() {
        UserDefaults.standard.removeObject(forKey: key)
        NSDocumentController.shared.clearRecentDocuments(nil)
        NotificationCenter.default.post(name: .recentChanged, object: nil)
    }
}

extension Notification.Name { static let recentChanged = Notification.Name("PWSRecentChanged") }

/// Localisation helper: keys are upstream's English strings, so the
/// converted upstream translations apply directly.
func L(_ s: String) -> String { NSLocalizedString(s, comment: "") }
