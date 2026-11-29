import AppKit
import Security
import LocalAuthentication
import OSLog
import PasswordSafeCore

/// Serves pwsafe-agent / MCP clients over a user-only Unix socket. Every secret
/// request is authorised by the user in the app (Touch ID or Mac password),
/// unless a narrowly scoped grant (opt-in) exists. Everything is audit-logged.
@MainActor
final class AgentBridge {
    static let shared = AgentBridge()
    private var listenFD: Int32 = -1
    private var source: DispatchSourceRead?
    private let ioQueue = DispatchQueue(label: "pwsafe.agent.io", attributes: .concurrent)

    var isEnabled: Bool { AppPrefs.shared.boolDefault("AgentAccessEnabled", false) }

    /// The bridge also serves the AutoFill extension when AutoFill is set up.
    var autoFillEnabled: Bool { AutoFillManager.shared.isAvailable && AutoFillManager.shared.databasePath != nil }

    func startIfEnabled() { if isEnabled || autoFillEnabled { start() } }

    func setEnabled(_ on: Bool) {
        AppPrefs.shared.set("AgentAccessEnabled", on)
        if on || autoFillEnabled { start() } else { stop() }
    }

    /// Where the socket lives: the app-group container when signed (so the sandboxed
    /// AutoFill extension can reach it), with a symlink at the CLI's well-known path.
    static var bindURL: URL {
        AutoFillShared.container?.appendingPathComponent("agent.sock") ?? AgentProtocol.socketURL
    }

    // MARK: Socket

    func start() {
        guard listenFD < 0 else { return }
        let url = Self.bindURL
        let dir = url.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        chmod(dir.path, 0o700)
        unlink(url.path)
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return }
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(url.path.utf8)
        withUnsafeMutableBytes(of: &addr.sun_path) { p in for (i, b) in bytes.enumerated() where i < p.count - 1 { p[i] = b } }
        let old = umask(0o077)
        let rc = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
        umask(old)
        guard rc == 0, listen(fd, 8) == 0 else { close(fd); NSLog("agent socket bind failed"); return }
        chmod(url.path, 0o600)
        if url != AgentProtocol.socketURL {
            let link = AgentProtocol.socketURL
            try? FileManager.default.createDirectory(at: link.deletingLastPathComponent(), withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            unlink(link.path)
            symlink(url.path, link.path)
        }
        listenFD = fd
        let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: ioQueue)
        let bridge = AgentConnectionHandler(queue: ioQueue)
        src.setEventHandler { @Sendable in
            let c = accept(fd, nil, nil)
            if c >= 0 { bridge.handle(c) }
        }
        src.resume()
        source = src
        AgentAudit.shared.record(.init(event: "bridge-started"))
    }

    func stop() {
        source?.cancel(); source = nil
        if listenFD >= 0 { close(listenFD); listenFD = -1 }
        unlink(Self.bindURL.path)
        unlink(AgentProtocol.socketURL.path)
        AgentGrants.shared.revokeAll()
    }

    // MARK: Requests

    /// An unlocked session to serve from: the AutoFill/agent database if chosen, else the frontmost.
    private func session() -> DatabaseSession? {
        let sessions = AppController.shared.windows.map(\.session)
        if let path = AppPrefs.shared.string("AgentDatabasePath").nilIfEmpty,
           let s = sessions.first(where: { $0.url?.path == path }) { return s }
        if let key = NSApp.keyWindow?.windowController as? MainWindowController { return key.session }
        return sessions.first
    }

    func handle(_ req: AgentProtocol.Request, peer: PeerInfo) -> AgentProtocol.Response {
        if req.op == .autofillList || req.op == .autofill { return handleAutoFill(req, peer: peer) }
        guard isEnabled else {
            return .init(status: .denied, message: "AI agent access is turned off in Password Safe (Manage › AI Agent Access…).")
        }
        guard let s = session() else {
            AgentAudit.shared.record(.init(event: "request", peer: peer, req: req, decision: "no-database"))
            return .init(status: .locked, message: "No database is open in Password Safe.")
        }
        if s.isLocked {
            AgentAudit.shared.record(.init(event: "request", peer: peer, req: req, decision: "locked"))
            return .init(status: .locked, message: "The database is locked. Ask the user to unlock Password Safe.")
        }
        let allowed = AgentAccess.allowedEntries(in: s)
        switch req.op {
        case .hello:
            return .init(status: .ok, message: "Password Safe agent bridge v\(AgentProtocol.version)")
        case .autofillList, .autofill:
            return .init(status: .error, message: "unreachable")
        case .list:
            AgentAudit.shared.record(.init(event: "list", peer: peer, req: req, decision: "allowed"))
            return .init(status: .ok, services: allowed.map { e in
                let r = s.db.base(of: e).flatMap { b -> Entry? in if case .shortcut = e.kind { b } else { nil } } ?? e
                var fields = ["password"]
                if !r.username.isEmpty { fields.append("username") }
                if TOTPSupport.parameters(for: e, in: s.db) != nil { fields.append("totp") }
                fields += r.customFields.map(\.name)
                return .init(name: e.title, group: e.group, url: r.url, username: r.username, fields: fields)
            })
        case .secrets:
            guard let refs = req.refs, !refs.isEmpty, refs.count <= 20 else { return .init(status: .error, message: "No secrets requested.") }
            // AutoFill has its own, signature-checked operations; it can't be claimed here.
            guard req.mode != .autofill else {
                AgentAudit.shared.record(.init(event: "request", peer: peer, req: req, decision: "rejected", detail: "autofill mode on a secrets request"))
                return .init(status: .denied, message: "Invalid mode.")
            }
            // "Inject" is only trustworthy when the requester is our own bundled pwsafe-agent
            // (verified by code identity); anything else gets the values, so it's a reveal.
            let mode: AgentProtocol.Mode = (req.mode ?? .inject) == .inject && peer.isBundledAgentHelper ? .inject : .reveal
            let generation = s.lockGeneration
            // Resolve each reference among the entries the user has opened to agents.
            var resolved: [(name: String, ref: AgentProtocol.SecretRef, entry: Entry)] = []
            for (name, ref) in refs.sorted(by: { $0.key < $1.key }) {
                let c = AgentMatcher.candidates(ref.service, in: allowed)
                guard c.count == 1 else {
                    let why = c.isEmpty ? "No entry available to agents matches \"\(ref.service)\"." : "\"\(ref.service)\" matches \(c.count) entries; use Group.Title."
                    AgentAudit.shared.record(.init(event: "request", peer: peer, req: req, decision: "not-found", detail: why))
                    return .init(status: .notFound, message: why)
                }
                resolved.append((name, ref, c[0]))
            }
            // A grant covers exactly: requesting process chain, command, working directory,
            // and each variable name → entry/field.
            let grantKey = AgentGrants.Key(client: peer.executable + " ← " + peer.summary + " cwd=" + (req.cwd ?? "?"),
                                           command: req.command ?? [],
                                           items: resolved.map { "\($0.name)=\($0.entry.uuid.uuidString):\($0.ref.field)" }.sorted())
            var how = "grant"
            if !(mode == .inject && AgentGrants.shared.isGranted(grantKey)) {
                guard let decision = AgentAuthorization.ask(request: req, mode: mode, peer: peer,
                                                            items: resolved.map { ($0.name, $0.ref.field, $0.entry) }, session: s) else {
                    AgentAudit.shared.record(.init(event: "request", peer: peer, req: req, decision: "denied", entries: resolved.map { $0.entry.title }))
                    return .init(status: .denied, message: "The user denied the request.")
                }
                how = decision.method
                // The database may have been locked while the prompt was open.
                guard !s.isLocked, s.lockGeneration == generation else {
                    AgentAudit.shared.record(.init(event: "request", peer: peer, req: req, decision: "locked", detail: "locked during approval"))
                    return .init(status: .locked, message: "The database was locked.")
                }
                if let minutes = decision.grantMinutes, mode == .inject { AgentGrants.shared.grant(grantKey, minutes: minutes) }
            }
            guard !s.isLocked, s.lockGeneration == generation else { return .init(status: .locked, message: "The database was locked.") }
            var values: [String: String] = [:]
            for r0 in resolved {
                // Re-read the entry from the live database (never use values captured before the prompt).
                guard let fresh = s.entry(r0.entry.uuid) else { return .init(status: .notFound, message: "The entry no longer exists.") }
                let r = (name: r0.name, ref: r0.ref, entry: fresh)
                let src = s.db.base(of: r.entry).flatMap { b -> Entry? in if case .shortcut = r.entry.kind { b } else { nil } } ?? r.entry
                let value: String?
                if r.ref.field.lowercased() == "totp" {
                    value = try? TOTPSupport.parameters(for: r.entry, in: s.db)?.codeString(at: Date())
                } else {
                    value = AgentMatcher.value(r.ref.field, of: src, password: s.db.resolvedPassword(r.entry))
                }
                guard let v = value else {
                    AgentAudit.shared.record(.init(event: "request", peer: peer, req: req, decision: "no-field", entries: [r.entry.title]))
                    return .init(status: .notFound, message: "\"\(r.entry.title)\" has no \(r.ref.field).")
                }
                values[r.name] = v
                s.noteAccess(r.entry.uuid)
            }
            AgentAudit.shared.record(.init(event: "request", peer: peer, req: req, decision: "approved", method: how, entries: resolved.map { $0.entry.title }))
            return .init(status: .ok, values: values)
        }
    }
}

/// The requesting process and its ancestry (e.g. pwsafe-agent ← node ← Claude), shown to the user.
nonisolated struct PeerInfo: Sendable {
    let pid: pid_t
    let executable: String
    let chain: [String]
    /// Verified by code signature (audit token): our AutoFill extension, same team as this app.
    var isOurAutoFillExtension = false
    /// Verified by code identity (audit token cdhash == the bundled helper's): our pwsafe-agent.
    var isBundledAgentHelper = false

    /// True if the peer is exactly the pwsafe-agent binary shipped inside this app (same code
    /// directory hash), so its promise to inject rather than reveal can be trusted.
    static func verifyBundledAgent(_ token: audit_token_t) -> Bool {
        let path = Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/pwsafe-agent")
        var staticCode: SecStaticCode?
        guard SecStaticCodeCreateWithPath(path as CFURL, [], &staticCode) == errSecSuccess, let staticCode,
              SecStaticCodeCheckValidity(staticCode, [], nil) == errSecSuccess else { return false }
        var sInfo: CFDictionary?
        guard SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &sInfo) == errSecSuccess,
              let want = (sInfo as? [String: Any])?[kSecCodeInfoUnique as String] as? Data else { return false }
        var tok = token
        let tokenData = Data(bytes: &tok, count: MemoryLayout<audit_token_t>.size)
        var guest: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributeAudit: tokenData] as CFDictionary, [], &guest) == errSecSuccess,
              let guest, SecCodeCheckValidity(guest, [], nil) == errSecSuccess else { return false }
        var gStatic: SecStaticCode?
        guard SecCodeCopyStaticCode(guest, [], &gStatic) == errSecSuccess, let gStatic else { return false }
        var gInfo: CFDictionary?
        guard SecCodeCopySigningInformation(gStatic, SecCSFlags(rawValue: kSecCSSigningInformation), &gInfo) == errSecSuccess,
              let got = (gInfo as? [String: Any])?[kSecCodeInfoUnique as String] as? Data else { return false }
        return got == want
    }

    static let autoFillBundleID = "org.pwsafe.mac.PasswordSafe.AutoFill"

    /// True only if the peer is validly signed as our AutoFill extension by the same team as this app.
    static func verifyAutoFillExtension(_ token: audit_token_t) -> Bool {
        var selfCode: SecCode?
        guard SecCodeCopySelf([], &selfCode) == errSecSuccess, let selfCode else { return false }
        var staticSelf: SecStaticCode?
        guard SecCodeCopyStaticCode(selfCode, [], &staticSelf) == errSecSuccess, let staticSelf else { return false }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(staticSelf, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let team = (info as? [String: Any])?[kSecCodeInfoTeamIdentifier as String] as? String, !team.isEmpty else {
            return false // unsigned/ad-hoc build: no AutoFill peers accepted
        }
        var tok = token
        let tokenData = Data(bytes: &tok, count: MemoryLayout<audit_token_t>.size)
        var guest: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributeAudit: tokenData] as CFDictionary, [], &guest) == errSecSuccess,
              let guest else { return false }
        let reqText = "identifier \"\(autoFillBundleID)\" and anchor apple generic and certificate leaf[subject.OU] = \"\(team)\""
        var req: SecRequirement?
        guard SecRequirementCreateWithString(reqText as CFString, [], &req) == errSecSuccess, let req else { return false }
        return SecCodeCheckValidity(guest, [], req) == errSecSuccess
    }

    init(pid: pid_t) {
        self.pid = pid
        func path(_ p: pid_t) -> String? {
            var buf = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
            return proc_pidpath(p, &buf, UInt32(buf.count)) > 0 ? String(cString: buf) : nil
        }
        func parent(_ p: pid_t) -> pid_t? {
            var info = proc_bsdinfo()
            let n = proc_pidinfo(p, PROC_PIDTBSDINFO, 0, &info, Int32(MemoryLayout<proc_bsdinfo>.size))
            return n > 0 ? pid_t(info.pbi_ppid) : nil
        }
        executable = path(pid) ?? "pid \(pid)"
        var c: [String] = [], p = pid
        for _ in 0..<6 {
            guard let ex = path(p) else { break }
            c.append(URL(fileURLWithPath: ex).lastPathComponent)
            guard let pp = parent(p), pp > 1 else { break }
            p = pp
        }
        chain = c
    }

    var summary: String { chain.joined(separator: " ← ") }
}

// MARK: - AutoFill through the same authorisation and log

extension AgentBridge {
    /// AutoFill requests from the credential provider extension. Uses the AutoFill
    /// database (all its entries), lists candidates without secrets, and releases one
    /// entry's username + password only after the same per-request approval.
    func handleAutoFill(_ req: AgentProtocol.Request, peer: PeerInfo) -> AgentProtocol.Response {
        var rec = AuditRecord(event: req.op == .autofillList ? "autofill-list" : "autofill", peer: peer, req: req)
        rec.source = "autofill"
        rec.refs = req.hosts
        guard peer.isOurAutoFillExtension else {
            rec.decision = "rejected"; rec.detail = "requester is not the signed Password Safe AutoFill extension"
            AgentAudit.shared.record(rec)
            return .init(status: .denied, message: "AutoFill requests are only accepted from the Password Safe AutoFill extension.")
        }
        guard autoFillEnabled, let path = AutoFillManager.shared.databasePath,
              let s = AppController.shared.windows.map(\.session).first(where: { $0.url?.path == path }) else {
            return .init(status: .locked, message: "not open")   // extension falls back to its own unlock
        }
        guard !s.isLocked else { return .init(status: .locked, message: "locked") }
        let hosts = req.hosts ?? []
        switch req.op {
        case .autofillList:
            // Only entries matching the requesting site; never the whole database.
            let pool = AutoFillShared.matches(s.db, serviceHosts: hosts)
            rec.decision = "listed"; rec.detail = "\(pool.count) matching entries"
            AgentAudit.shared.record(rec)
            return .init(status: .ok, services: pool.map { e in
                let r = s.db.base(of: e).flatMap { b -> Entry? in if case .shortcut = e.kind { b } else { nil } } ?? e
                return .init(id: e.uuid.uuidString, name: e.title, group: e.group, url: r.url, username: r.username, fields: ["username", "password"])
            })
        default:
            guard let id = req.entryID.flatMap(UUID.init(uuidString:)), let e = s.entry(id) else {
                return .init(status: .notFound, message: "No such entry.")
            }
            let title = e.group.isEmpty ? e.title : e.group + "." + e.title
            let generation = s.lockGeneration
            guard AutoFillShared.matches(s.db, serviceHosts: hosts).contains(where: { $0.uuid == e.uuid }) else {
                rec.decision = "rejected"; rec.entries = [title]; rec.detail = "entry doesn't match the requesting site"
                AgentAudit.shared.record(rec)
                return .init(status: .denied, message: "That entry isn't for this website.")
            }
            guard let decision = AgentAuthorization.ask(request: req, mode: .autofill, peer: peer,
                                                        items: [(hosts.joined(separator: ", "), "username and password", e)], session: s) else {
                rec.decision = "denied"; rec.entries = [title]; AgentAudit.shared.record(rec)
                return .init(status: .denied, message: "The user denied the request.")
            }
            guard !s.isLocked, s.lockGeneration == generation, let e = s.entry(id) else {
                rec.decision = "locked"; rec.entries = [title]; AgentAudit.shared.record(rec)
                return .init(status: .locked, message: "locked")
            }
            let r = s.db.base(of: e).flatMap { b -> Entry? in if case .shortcut = e.kind { b } else { nil } } ?? e
            s.noteAccess(e.uuid)
            rec.decision = "approved"; rec.method = decision.method; rec.entries = [title]
            AgentAudit.shared.record(rec)
            return .init(status: .ok, values: ["username": r.username, "password": s.db.resolvedPassword(e)])
        }
    }
}

// MARK: - Grants (opt-in, inject-only, exact client+command+items, short-lived)

@MainActor
final class AgentGrants: ObservableObject {
    static let shared = AgentGrants()
    struct Key: Hashable { let client: String; let command: [String]; let items: [String] }
    @Published private(set) var grants: [Key: Date] = [:]

    var allowed: Bool { AppPrefs.shared.boolDefault("AgentGrantsEnabled", false) }

    func isGranted(_ k: Key) -> Bool {
        guard allowed, let until = grants[k] else { return false }
        if until < Date() { grants[k] = nil; return false }
        return true
    }
    func grant(_ k: Key, minutes: Int) { grants[k] = Date().addingTimeInterval(TimeInterval(min(minutes, 15) * 60)) }
    func revoke(_ k: Key) { grants[k] = nil; AgentAudit.shared.record(.init(event: "grant-revoked")) }
    func revokeAll() { if !grants.isEmpty { grants = [:]; AgentAudit.shared.record(.init(event: "grants-cleared")) } }
}

// MARK: - Which entries agents may use (app-side list; the database file is unchanged)

@MainActor
enum AgentAccess {
    private static func key(_ s: DatabaseSession) -> String { "AgentAccess." + (s.db.fileUUID?.hex32 ?? s.url?.path ?? "") }

    static func allowedIDs(_ s: DatabaseSession) -> Set<UUID> {
        Set((UserDefaults.standard.stringArray(forKey: key(s)) ?? []).compactMap(UUID.init(uuidString:)))
    }
    static func allowedEntries(in s: DatabaseSession) -> [Entry] {
        let ids = allowedIDs(s)
        return s.db.entries.filter { ids.contains($0.uuid) }
    }
    static func isAllowed(_ id: UUID, in s: DatabaseSession) -> Bool { allowedIDs(s).contains(id) }
    static func set(_ id: UUID, allowed: Bool, in s: DatabaseSession) {
        var ids = allowedIDs(s)
        if allowed { ids.insert(id) } else { ids.remove(id) }
        UserDefaults.standard.set(ids.map(\.uuidString).sorted(), forKey: key(s))
        AgentAudit.shared.record(.init(event: allowed ? "access-granted" : "access-removed", entries: [s.entry(id)?.title ?? id.uuidString]))
    }
}

private extension String { var nilIfEmpty: String? { isEmpty ? nil : self } }


/// Runs off the main thread: authenticates the peer, reads one request line,
/// hands it to the bridge on the main actor, writes the reply.
nonisolated final class AgentConnectionHandler: @unchecked Sendable {
    let queue: DispatchQueue
    init(queue: DispatchQueue) { self.queue = queue }

    func handle(_ c: Int32) {
        queue.async { @Sendable in self.serve(c) }
    }

    private func serve(_ c: Int32) {
        // Same user only.
        var uid: uid_t = 0, gid: gid_t = 0
        guard getpeereid(c, &uid, &gid) == 0, uid == getuid() else { close(c); return }
        var pid: pid_t = 0
        var len = socklen_t(MemoryLayout<pid_t>.size)
        getsockopt(c, SOL_LOCAL, LOCAL_PEERPID, &pid, &len)
        var token = audit_token_t()
        var tlen = socklen_t(MemoryLayout<audit_token_t>.size)
        let haveToken = getsockopt(c, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &tlen) == 0
        var buf = Data(), chunk = [UInt8](repeating: 0, count: 4096)
        while buf.count < 1_000_000 {
            let n = read(c, &chunk, chunk.count)
            if n <= 0 { break }
            buf.append(contentsOf: chunk[0..<n])
            if chunk[0..<n].contains(0x0a) { break }
        }
        if let nl = buf.firstIndex(of: 0x0a) { buf = buf[..<nl] }
        let req = try? JSONDecoder().decode(AgentProtocol.Request.self, from: buf)
        var peer = PeerInfo(pid: pid)
        peer.isOurAutoFillExtension = haveToken && PeerInfo.verifyAutoFillExtension(token)
        peer.isBundledAgentHelper = haveToken && PeerInfo.verifyBundledAgent(token)
        let sem = DispatchSemaphore(value: 0)
        final class Box: @unchecked Sendable { var data = Data() }
        let box = Box()
        DispatchQueue.main.async { @Sendable in
            MainActor.assumeIsolated {
                let resp = req.map { AgentBridge.shared.handle($0, peer: peer) } ?? .init(status: .error, message: "bad request")
                box.data = (try? AgentProtocol.encode(resp)) ?? Data()
            }
            sem.signal()
        }
        sem.wait()
        _ = box.data.withUnsafeBytes { write(c, $0.baseAddress, $0.count) }
        close(c)
    }
}
