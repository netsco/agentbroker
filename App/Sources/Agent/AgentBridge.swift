import AppKit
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

    func startIfEnabled() { if isEnabled { start() } }

    func setEnabled(_ on: Bool) {
        AppPrefs.shared.set("AgentAccessEnabled", on)
        on ? start() : stop()
    }

    // MARK: Socket

    func start() {
        guard listenFD < 0 else { return }
        let url = AgentProtocol.socketURL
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
            let mode = req.mode ?? .inject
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
            let grantKey = AgentGrants.Key(client: peer.executable, command: req.command ?? [], items: resolved.map { "\($0.entry.uuid.uuidString):\($0.ref.field)" }.sorted())
            var how = "grant"
            if !(mode == .inject && AgentGrants.shared.isGranted(grantKey)) {
                guard let decision = AgentAuthorization.ask(request: req, mode: mode, peer: peer,
                                                            items: resolved.map { ($0.name, $0.ref.field, $0.entry) }, session: s) else {
                    AgentAudit.shared.record(.init(event: "request", peer: peer, req: req, decision: "denied", entries: resolved.map { $0.entry.title }))
                    return .init(status: .denied, message: "The user denied the request.")
                }
                how = decision.method
                if let minutes = decision.grantMinutes, mode == .inject { AgentGrants.shared.grant(grantKey, minutes: minutes) }
            }
            var values: [String: String] = [:]
            for r in resolved {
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
        var buf = Data(), chunk = [UInt8](repeating: 0, count: 4096)
        while buf.count < 1_000_000 {
            let n = read(c, &chunk, chunk.count)
            if n <= 0 { break }
            buf.append(contentsOf: chunk[0..<n])
            if chunk[0..<n].contains(0x0a) { break }
        }
        if let nl = buf.firstIndex(of: 0x0a) { buf = buf[..<nl] }
        let req = try? JSONDecoder().decode(AgentProtocol.Request.self, from: buf)
        let peer = PeerInfo(pid: pid)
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
