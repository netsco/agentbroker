import AppKit
import Combine
import AgentBrokerCore

/// One open database: the in-memory model, its file, undo history, dirty
/// state, locking and preference routing. Every mutation goes through
/// `perform`, which records undo (whole-database snapshots; the model is a
/// value type), marks the session dirty and saves immediately if the
/// database's SaveImmediately preference is on (upstream default).
@MainActor
final class DatabaseSession: ObservableObject {
    /// Stable identity for lists (names aren't unique: two databases can both be "pwsafe").
    var identity: ObjectIdentifier { ObjectIdentifier(self) }
    @Published private(set) var db: PasswordDatabase
    @Published private(set) var isDirty = false
    @Published private(set) var isLocked = false
    @Published private(set) var lastError: String?
    /// UUIDs changed since the last save (for "Highlight changes" / unsaved-changes view).
    @Published private(set) var changedSinceSave: Set<UUID> = []

    private(set) var document: DatabaseDocument?
    let undoManager = UndoManager()
    var url: URL? { document?.url }
    /// The mode the database is open in. While locked, a read/write database has released its
    /// .plk and is read-only underneath, but still counts as read/write (it retakes the lock on unlock).
    var isReadOnly: Bool { document.map { $0.readOnly && !$0.lockReleased } ?? false }

    /// Fired after every change; the window uses it to refresh views.
    let changed = PassthroughSubject<Void, Never>()
    /// Fired as locking starts, while the data is still there: an open entry editor hands
    /// its unsaved draft to `keepDraft`.
    let willLock = PassthroughSubject<Void, Never>()

    /// An entry editor's unsaved edits, kept through a lock and reopened after unlocking.
    struct EditorDraft {
        /// The entry with the edits applied (what the editor's fields show).
        var entry: Entry
        /// The entry as it was when editing started: the editor compares against it, and its
        /// modification time shows whether another app changed the entry meanwhile.
        var baseline: Entry
        var isNew: Bool
        /// The password boxes exactly as typed (an alias reference is parsed on OK).
        var password: String
        var confirm: String
    }
    private var draftsBeingLocked: [EditorDraft] = []
    /// Drafts kept while locked, encrypted with the master password at the time (like
    /// `sealedUnsaved`). One batch per lock; a batch that the current password can't open
    /// (it was changed elsewhere meanwhile) stays until recovered with the old one or discarded.
    private struct SealedDrafts {
        var data: Data
        var drafts: [(entry: UUID, baseline: UUID, raw: UUID, isNew: Bool)]
    }
    private var sealedDrafts: [SealedDrafts] = []
    /// Drafts unsealed by an unlock, waiting to be reopened one at a time (only while read/write).
    private var restoredDrafts: [EditorDraft] = []

    func keepDraft(_ d: EditorDraft) { draftsBeingLocked.append(d) }
    func nextRestoredDraft() -> EditorDraft? { restoredDrafts.isEmpty ? nil : restoredDrafts.removeFirst() }
    /// The next draft to reopen, left in the queue (so a lock meanwhile still keeps it).
    var peekRestoredDraft: EditorDraft? { restoredDrafts.first }
    var restoredDraftCount: Int { restoredDrafts.count }
    /// Kept edits still encrypted with an earlier master password.
    var hasUnrecoveredDrafts: Bool { !isLocked && !sealedDrafts.isEmpty }
    /// Any kept editor edits not yet reopened (locked, waiting, or under an old password).
    var hasPendingDrafts: Bool { !sealedDrafts.isEmpty || !restoredDrafts.isEmpty || !draftsBeingLocked.isEmpty }
    func discardDrafts() { sealedDrafts = []; restoredDrafts = [] }

    /// Unseals every kept batch that `passphrase` opens; the rest stay. True if any opened.
    @discardableResult
    func recoverDrafts(passphrase: String) -> Bool {
        guard let document else { return false }
        var opened = false
        sealedDrafts.removeAll { s in
            guard let holder = try? document.unseal(s.data, passphrase: passphrase) else { return false }
            for d in s.drafts {
                guard let e = holder.entry(d.entry), var b = holder.entry(d.baseline), let raw = holder.entry(d.raw) else { continue }
                b.uuid = e.uuid
                restoredDrafts.append(EditorDraft(entry: e, baseline: b, isNew: d.isNew, password: raw.password, confirm: raw.notes))
            }
            opened = true
            return true
        }
        return opened
    }

    /// Encrypts `drafts` with the current master password (before it's forgotten at lock).
    /// The baseline and the raw password boxes ride along as extra entries with their own ids.
    private func seal(_ drafts: [EditorDraft], with document: DatabaseDocument) {
        var holder = PasswordDatabase()
        var index: [(entry: UUID, baseline: UUID, raw: UUID, isNew: Bool)] = []
        for d in drafts {
            var b = d.baseline; b.uuid = UUID()
            var raw = Entry(title: "raw"); raw.password = d.password; raw.notes = d.confirm
            holder.update(d.entry); holder.update(b); holder.update(raw)
            index.append((d.entry.uuid, b.uuid, raw.uuid, d.isNew))
        }
        if let data = try? document.seal(holder) { sealedDrafts.append(SealedDrafts(data: data, drafts: index)) }
    }

    init(document: DatabaseDocument?, db: PasswordDatabase) {
        self.document = document
        self.db = db
        document?.backupPolicy = AppPrefs.shared.backupPolicy
        undoManager.levelsOfUndo = 100
    }

    /// Shown locked at startup without being opened yet (see `DatabaseDocument.openedLocked`).
    init(lockedAt url: URL, readOnly: Bool) {
        document = DatabaseDocument.openedLocked(url: url, readOnly: readOnly, backupPolicy: AppPrefs.shared.backupPolicy)
        db = PasswordDatabase(file: PWSV3File(header: [], records: []))
        isLocked = true
        openedLocked = true
        nameWhileLocked = DatabaseNames.name(for: url)
        undoManager.levelsOfUndo = 100
    }
    /// Not unlocked since it was shown at startup (the on-open checks run at the first unlock).
    var openedLocked = false

    private var nameWhileLocked: String?
    /// Windows "Set Database ID": a temporary 1–99 label shown on the menu bar icon; never stored.
    @Published var databaseID = 0

    var displayName: String {
        if isLocked, let n = nameWhileLocked { return n }
        if !db.name.isEmpty { return db.name }
        return url?.deletingPathExtension().lastPathComponent ?? NSLocalizedString("Untitled", comment: "")
    }

    var prefs: DatabasePreferences { db.preferences }

    // MARK: Mutation

    /// Applies a change with undo. `touched` lists entries to mark as changed.
    func perform(_ actionName: String, touched: [UUID] = [], _ change: (inout PasswordDatabase) -> Void) {
        guard !isLocked else { NSSound.beep(); return }
        guard !isReadOnly else { NSSound.beep(); return }
        let before = db, beforeChanged = changedSinceSave
        var after = db
        change(&after)
        guard after != before else { return }
        apply(after, changedUUIDs: changedSinceSave.union(touched))
        undoManager.registerUndo(withTarget: self) { s in
            s.restore(before, changed: beforeChanged, actionName: actionName)
        }
        undoManager.setActionName(actionName)
        autosaveIfNeeded()
    }

    private func restore(_ snapshot: PasswordDatabase, changed: Set<UUID>, actionName: String) {
        let current = db, currentChanged = changedSinceSave
        apply(snapshot, changedUUIDs: changed)
        undoManager.registerUndo(withTarget: self) { s in
            s.restore(current, changed: currentChanged, actionName: actionName)
        }
        undoManager.setActionName(actionName)
        autosaveIfNeeded()
    }

    private func apply(_ newDB: PasswordDatabase, changedUUIDs: Set<UUID>) {
        db = newDB
        changedSinceSave = changedUUIDs
        isDirty = true
        changed.send()
    }

    /// Non-undoable bookkeeping (e.g. last-access time), saved with the next save.
    func touchSilently(markDirty: Bool = true, _ change: (inout PasswordDatabase) -> Void) {
        guard !isLocked, !isReadOnly else { return }
        var after = db
        change(&after)
        if after != db { db = after; if markDirty { isDirty = true }; changed.send() }
    }

    private func autosaveIfNeeded() {
        if prefs.bool("SaveImmediately"), document != nil { _ = save() }
    }

    // MARK: Saving

    @discardableResult
    func save(force: Bool = false) -> Bool {
        // Never save while locked: `db` is an empty placeholder then (e.g. a late async completion).
        guard let document, !isLocked else { return false }
        do {
            try document.save(db, force: force)
            stampSaveMetadata()
            isDirty = false
            changedSinceSave = []
            lastError = nil
            changed.send()
            AutoFillManager.shared.sessionUpdated(self)
            return true
        } catch PWSError.fileChangedOnDisk {
            if Alerts.confirm(NSLocalizedString("The database file has been modified by another program since it was opened.", comment: ""),
                              info: NSLocalizedString("Overwrite the changes on disk with your version? (A backup of the file on disk is made first.)", comment: ""),
                              ok: NSLocalizedString("Overwrite", comment: "")) {
                return save(force: true)
            }
            return false
        } catch {
            lastError = error.localizedDescription
            Alerts.error(NSLocalizedString("Save failed", comment: ""), info: error.localizedDescription + "\n\n" +
                         NSLocalizedString("Your database file on disk was not modified.", comment: ""))
            return false
        }
    }

    /// Mirrors the header fields the save wrote (time, user, host, app) so Properties is current.
    private func stampSaveMetadata() {
        db.setHeaderRaw(HeaderFieldType.lastSaveTime, Self.time32(Date()))
        db.setHeaderRaw(HeaderFieldType.lastSaveUserHost, nil)
        db.setHeaderRaw(HeaderFieldType.lastSaveUser, Data(NSUserName().utf8))
        db.setHeaderRaw(HeaderFieldType.lastSaveHost, Data(systemHostName().utf8))
        db.setHeaderRaw(HeaderFieldType.lastSaveApp, Data(PasswordDatabase.applicationName.utf8))
    }

    func saveAs(_ newURL: URL) -> Bool {
        guard let document, !isLocked else { return false }
        do {
            try document.saveAs(db, to: newURL)
            stampSaveMetadata()
            isDirty = false; changedSinceSave = []
            RecentDatabases.shared.add(newURL)
            changed.send()
            return true
        } catch {
            Alerts.error(NSLocalizedString("Save failed", comment: ""), info: error.localizedDescription)
            return false
        }
    }

    // MARK: Master password

    func verify(passphrase: String) -> Bool { document?.verifyPassphrase(passphrase) ?? false }

    /// Changes the master password and saves. If the save fails, both the
    /// in-memory passphrase and the database are restored, so the file on disk
    /// (still encrypted with `old`) and the session agree.
    func changeMasterPassword(from oldPassphrase: String, to p: String, clearYubiSecret: Bool = false) -> Bool {
        guard let document, !isLocked else { return false }
        let old = db
        document.changePassphrase(p)
        var updated = db
        updated.setHeaderRaw(HeaderFieldType.lastMasterPasswordChange, Self.time32(Date()))
        if clearYubiSecret { updated.yubiSecretKey = nil }
        db = updated
        if save(force: false) { return true }
        document.changePassphrase(oldPassphrase)
        db = old
        return false
    }

    static func time32(_ d: Date) -> Data {
        let t = UInt32(truncatingIfNeeded: Int64(d.timeIntervalSince1970))
        return Data([UInt8(t & 0xff), UInt8((t >> 8) & 0xff), UInt8((t >> 16) & 0xff), UInt8(t >> 24)])
    }

    // MARK: Locking

    /// Incremented on every lock: work that started before a lock (e.g. a pending
    /// AI-agent approval) compares generations and gives up if they differ.
    private(set) var lockGeneration = 0
    /// When you last proved you're here for this database: opening or unlocking it, or
    /// approving a request with Touch ID or a password. Cleared on lock, sleep and screen lock.
    var lastUserAuth: Date? = Date()
    /// Unsaved changes kept *encrypted* (with the master password) when the
    /// pre-lock save failed; restored, still unsaved, on unlock.
    private var sealedUnsaved: Data?
    /// Locked with changes that couldn't be saved (kept encrypted until unlock).
    var hasLockedUnsavedChanges: Bool { isLocked && sealedUnsaved != nil }
    /// Locked with an entry editor's unsaved edits kept (reopened on unlock).
    var hasLockedDrafts: Bool { isLocked && !sealedDrafts.isEmpty }

    /// Locks: saves pending changes, then drops the decrypted data from memory and releases
    /// the .plk so another app or Mac can open the database read/write meanwhile.
    /// Locking always happens (it's a security action): if the save fails, the
    /// unsaved changes are encrypted in memory instead of being lost or left visible,
    /// and the lock is kept so they can still be saved after unlocking.
    @discardableResult
    func lock() -> Bool {
        guard !isLocked, let document else { return false }
        willLock.send()
        var saved = true
        if isDirty && !isReadOnly {
            do {
                try document.save(db)
                stampSaveMetadata()
                isDirty = false
                AutoFillManager.shared.sessionUpdated(self)
            } catch {
                sealedUnsaved = try? document.seal(db)
                lastError = error.localizedDescription
                saved = false
            }
        }
        if saved { document.releaseLock() }
        let drafts = draftsBeingLocked + restoredDrafts
        draftsBeingLocked = []; restoredDrafts = []
        if !drafts.isEmpty { seal(drafts, with: document) }
        Clipboard.shared.clearIfOurs()
        AgentGrants.shared.revokeAll()
        MintedTokens.shared.revokeAll(for: self)
        AgentAuthorization.justUnlocked = nil
        AgentBridge.shared.recentFills = [:]
        AttachmentSupport.closeAll()
        ReportMenu.shared.clearAll()           // reports may contain entry details
        document.forgetPassphrase()            // re-authenticated against the file on unlock
        lockGeneration += 1
        lastUserAuth = nil
        nameWhileLocked = displayName
        db = PasswordDatabase(file: PWSV3File(header: [], records: []))
        undoManager.removeAllActions()
        isLocked = true
        changed.send()
        return true
    }

    func unlock(passphrase: String) throws {
        guard isLocked, let document else { return }
        var readOnlyBecause: PWSError?
        if let sealed = sealedUnsaved {     // the lock was kept (see `lock`)
            do { try document.rememberPassphrase(passphrase) }   // checks it against the file on disk
            catch PWSError.wrongPassphrase { throw PWSError.wrongPassphrase }
            db = try document.unseal(sealed, passphrase: passphrase)
            sealedUnsaved = nil
            isDirty = true            // still unsaved; the user can retry Save
        } else {
            // Checks the passphrase against the file on disk, retakes the lock and loads the
            // file as it is now: another app may have changed it while the lock was released.
            (db, readOnlyBecause) = try document.unlock(passphrase: passphrase)   // V3 or V4
            isDirty = false
            changedSinceSave = []
        }
        recoverDrafts(passphrase: passphrase)
        isLocked = false
        lastUserAuth = Date()
        changed.send()
        if let why = readOnlyBecause {
            let info = if case .locked(let by) = why { String(format: L("%@ opened it read/write while it was locked."), by) } else { why.localizedDescription }
            DispatchQueue.main.async {
                Alerts.info(L("The database is now read-only"), info: info + "\n\n" + L("Use Change to Read/Write mode once it's free."))
            }
        }
        if let e = lastError, isDirty {
            Alerts.error(L("Your changes couldn't be saved before locking"),
                         info: e + "\n\n" + L("They have been kept and are shown again now, but are not saved yet. Use File › Save or Save As."))
        }
        AutoFillManager.shared.sessionUpdated(self)
    }

    func close() {
        discardDrafts()
        MintedTokens.shared.revokeAll(for: self)
        document?.close()
        document = nil
    }

    // MARK: Read-only toggle

    func reopen(readOnly: Bool, passphrase: String) throws {
        guard let old = document else { return }
        let (doc, newDB) = try DatabaseDocument.open(url: old.url, passphrase: passphrase, readOnly: readOnly,
                                                     backupPolicy: AppPrefs.shared.backupPolicy)
        old.close()
        document = doc
        db = newDB
        isDirty = false
        changedSinceSave = []
        undoManager.removeAllActions()
        changed.send()
    }

    // MARK: Database preferences

    func setPreferences(_ p: DatabasePreferences) {
        perform(NSLocalizedString("Change Options", comment: "")) { $0.preferences = p }
    }

    // MARK: Entry helpers

    func entry(_ id: UUID) -> Entry? { db.entry(id) }

    /// Records the access time if "Record last access times" is on (MaintainDateTimeStamps).
    func noteAccess(_ id: UUID) {
        var rue = db.recentlyUsed
        rue.removeAll { $0 == id }; rue.insert(id, at: 0)
        let maxRE = AppPrefs.shared.int("MaxREItems")
        // The recent-entries list rides along with the next save (as upstream);
        // only "Record last access times" makes the database itself modified.
        let stamps = db.preferences.bool("MaintainDateTimeStamps")
        touchSilently(markDirty: stamps) { d in
            d.recentlyUsed = Array(rue.prefix(max(maxRE, 0)))
            if stamps, var e = d.entry(id) { e.lastAccessed = Date(); d.update(e) }
        }
    }
}
