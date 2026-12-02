import AppKit
import Darwin
import AgentBrokerCore

/// AgentBroker's SSH agent (SSH_AUTH_SOCK): keys stay in entries agents may use; each
/// signature is approved here (or covered by a 15-minute grant for logins), then signed in
/// the app. Listing keys never prompts; adding, removing and locking keys are refused.
@MainActor
final class AgentSSHAgent {
    static let shared = AgentSSHAgent()
    private var listenFD: Int32 = -1
    private var source: DispatchSourceRead?
    private let ioQueue = DispatchQueue(label: "agentbroker.ssh-agent", attributes: .concurrent)
    /// Signatures waiting in the prompt queue, by a random id the request carries.
    var pending: [String: (keyBlob: Data, data: Data, flags: UInt32, peer: PeerInfo)] = [:]

    static var enabled: Bool {
        get { AppPrefs.shared.boolDefault("SSHAgentEnabled", false) }
        set { AppPrefs.shared.set("SSHAgentEnabled", newValue); shared.startIfEnabled() }
    }

    static var bindURL: URL { AutoFillShared.container?.appendingPathComponent("ssh-agent.sock") ?? AgentProtocol.sshAgentSocketURL }
    /// What to put in SSH_AUTH_SOCK / IdentityAgent.
    static var socketPath: String { AgentProtocol.sshAgentSocketURL.path }

    func startIfEnabled() {
        if Self.enabled && AgentBridge.shared.isEnabled { start() } else { stop() }
    }

    private func start() {
        guard listenFD < 0 else { return }
        let url = Self.bindURL
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        unlink(url.path)
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return }
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(url.path.utf8)
        guard bytes.count < MemoryLayout.size(ofValue: addr.sun_path) else { close(fd); return }
        withUnsafeMutableBytes(of: &addr.sun_path) { p in for (i, b) in bytes.enumerated() { p[i] = b } }
        let old = umask(0o077)
        let rc = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
        umask(old)
        guard rc == 0, listen(fd, 16) == 0 else { close(fd); NSLog("ssh agent socket bind failed"); return }
        chmod(url.path, 0o600)
        if url != AgentProtocol.sshAgentSocketURL {
            let link = AgentProtocol.sshAgentSocketURL
            try? FileManager.default.createDirectory(at: link.deletingLastPathComponent(), withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            unlink(link.path)
            symlink(url.path, link.path)
        }
        listenFD = fd
        let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: ioQueue)
        let q = ioQueue
        src.setEventHandler { @Sendable in
            let c = accept(fd, nil, nil)
            guard c >= 0 else { return }
            var on: Int32 = 1
            setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
            q.async { SSHAgentConnection.serve(c) }
        }
        src.resume()
        source = src
        AgentAudit.shared.record(.init(event: "ssh-agent-started"))
    }

    func stop() {
        // Connections already open stop too: turning the agent off ends every session.
        SSHAgentConnection.closeAll()
        guard listenFD >= 0 else { return }
        source?.cancel(); source = nil
        close(listenFD); listenFD = -1
        unlink(Self.bindURL.path)
        unlink(AgentProtocol.sshAgentSocketURL.path)
    }

    // MARK: Keys

    struct Key { let entry: Entry; let session: DatabaseSession; let blob: Data; let keyType: String }

    static let supportedTypes: Set<String> = ["ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"]

    /// The key text of an entry (shortcuts use their base's).
    static func pem(of e: Entry, in s: DatabaseSession) -> String? {
        let r = s.db.base(of: e).flatMap { b -> Entry? in if case .shortcut = e.kind { b } else { nil } } ?? e
        return r.customFields.first { OpenSSHKeyFile.looksLikeKey($0.value) }?.value ?? (OpenSSHKeyFile.looksLikeKey(r.notes) ? r.notes : nil)
    }

    /// Keys in entries agents may use, in every open, unlocked database.
    func keys() -> [Key] {
        guard AgentBridge.shared.isEnabled, Self.enabled else { return [] }
        var out: [Key] = [], seen = Set<Data>()
        for s in AppController.shared.windows.map(\.session) where !s.isLocked {
            for e in AgentAccess.allowedEntries(in: s) {
                guard let pem = Self.pem(of: e, in: s), let pub = try? OpenSSHKeyFile.publicKey(pem: pem),
                      Self.supportedTypes.contains(pub.keyType), seen.insert(pub.blob).inserted else { continue }
                out.append(Key(entry: e, session: s, blob: pub.blob, keyType: pub.keyType))
            }
        }
        return out
    }

    // MARK: Signing (runs from the prompt queue)

    func handleSign(_ req: AgentProtocol.Request) -> AgentProtocol.Response {
        guard let id = req.entryID, let p = pending.removeValue(forKey: id) else { return .init(status: .denied, message: "unknown signature request") }
        guard Self.enabled, AgentBridge.shared.isEnabled else { return .init(status: .denied, message: "the SSH agent is turned off") }
        let peer = p.peer
        guard let k = keys().first(where: { $0.blob == p.keyBlob }) else { return .init(status: .notFound, message: "no such key") }
        let s = k.session
        func log(_ decision: String, _ detail: String?, method: String? = nil) {
            var r = AuditRecord(event: "ssh-sign", peer: peer, req: nil, decision: decision, method: method, entries: [k.entry.title], detail: detail)
            r.client = "ssh agent"; r.database = s.displayName
            AgentAudit.shared.record(r)
        }
        let purpose = SSHAgentCodec.classify(data: p.data, keyBlob: p.keyBlob)
        let what: String
        let kind: String
        switch purpose {
        case .login(let user, let matches):
            guard matches else { log("rejected", "login data names a different key"); return .init(status: .denied) }
            what = String(format: L("log in as \"%@\""), user); kind = "login:" + user
        case .signature(let ns):
            what = String(format: L("sign data (namespace \"%@\", e.g. a git commit or file)"), ns); kind = "sig:" + ns
        case .unknown:
            log("rejected", "not an SSH login or ssh-keygen signature")
            return .init(status: .denied)
        }
        // What ssh says it's connecting to is a claim (the data signed doesn't name the host).
        let args = GitAncestry.arguments(peer.pid)?.args ?? []
        var shown = AgentProtocol.Request(op: .sshSign, reason: what, command: args.isEmpty ? nil : args, client: "ssh")
        shown.query = k.entry.title
        let grantKey = AgentGrants.Key(client: "ssh " + peer.chainPaths.joined(separator: " ← "), command: [kind],
                                       items: ["ssh=\(k.entry.uuid.uuidString):key"])
        var how = "grant"
        if !(purpose.isLogin && AgentGrants.shared.isGranted(grantKey)) {
            let generation = s.lockGeneration
            guard let d = AgentAuthorization.ask(request: shown, mode: .inject, peer: peer, items: [("ssh", what, k.entry)], session: s,
                                                 allowGrant: purpose.isLogin) else {
                log("denied", what); return .init(status: .denied)
            }
            guard !s.isLocked, s.lockGeneration == generation else { log("locked", "locked during approval"); return .init(status: .locked) }
            how = d.method
            if let m = d.grantMinutes, purpose.isLogin { AgentGrants.shared.grant(grantKey, minutes: m) }
        }
        // From the live entry, after approval: decrypt (the entry's password is the passphrase) and sign.
        guard let fresh = s.entry(k.entry.uuid), AgentAccess.isAllowed(fresh.uuid, in: s), let pem = Self.pem(of: fresh, in: s) else {
            log("rejected", "entry changed during approval"); return .init(status: .denied)
        }
        do {
            let pass = s.db.resolvedPassword(fresh)
            let key = try OpenSSHKeyFile.decrypt(pem: pem, passphrase: pass.isEmpty ? nil : pass)
            guard key.publicKeyBlob == p.keyBlob else { log("rejected", "key changed during approval"); return .init(status: .denied) }
            let sig = try key.sign(p.data, flags: p.flags)
            s.noteAccess(fresh.uuid)
            log("approved", what + " · " + key.fingerprintSHA256, method: how)
            return .init(status: .ok, values: ["signature": sig.base64EncodedString()])
        } catch {
            log("error", error.localizedDescription)
            return .init(status: .error, message: error.localizedDescription)
        }
    }
}

extension SSHSignPurpose {
    var isLogin: Bool { if case .login = self { true } else { false } }
}

/// One ssh client: frames in, answers out, until it disconnects.
nonisolated enum SSHAgentConnection {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var open: Set<Int32> = []

    /// Shuts every open connection (the agent was turned off).
    static func closeAll() {
        lock.lock(); let fds = open; lock.unlock()
        for fd in fds { shutdown(fd, SHUT_RDWR) }
    }

    static func serve(_ c: Int32) {
        lock.lock(); open.insert(c); lock.unlock()
        defer { lock.lock(); open.remove(c); lock.unlock(); close(c) }
        var uid: uid_t = 0, gid: gid_t = 0
        guard getpeereid(c, &uid, &gid) == 0, uid == getuid() else { return }
        var pid: pid_t = 0
        var len = socklen_t(MemoryLayout<pid_t>.size)
        getsockopt(c, SOL_LOCAL, LOCAL_PEERPID, &pid, &len)
        var buf = Data(), chunk = [UInt8](repeating: 0, count: 16 << 10)
        while true {
            do {
                while let body = try SSHAgentCodec.nextFrame(from: &buf) {
                    let reply = answer(body, pid: pid, fd: c)
                    var off = 0
                    while off < reply.count {
                        let n = reply.withUnsafeBytes { write(c, $0.baseAddress! + off, reply.count - off) }
                        if n < 0 { if errno == EINTR { continue }; return }
                        off += n
                    }
                }
            } catch { return }   // oversize or malformed frame: hang up
            let n = read(c, &chunk, chunk.count)
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { return }
            buf.append(contentsOf: chunk[0..<n])
        }
    }

    static func answer(_ body: Data, pid: pid_t, fd c: Int32) -> Data {
        guard let req = try? SSHAgentCodec.decodeRequest(body) else { return SSHAgentCodec.failure }
        switch req {
        case .requestIdentities:
            return onMain {
                SSHAgentCodec.identitiesAnswer(AgentSSHAgent.shared.keys().map { ($0.blob, $0.entry.title) })
            }
        case .sign(let blob, let data, let flags):
            var peer = PeerInfo(pid: pid)
            // A signature queued behind another prompt is dropped if ssh has gone meanwhile.
            peer.isWaiting = {
                var p = pollfd(fd: c, events: Int16(POLLIN), revents: 0)
                guard poll(&p, 1, 0) > 0 else { return true }
                return p.revents & Int16(POLLHUP | POLLERR | POLLNVAL) == 0
            }
            let sem = DispatchSemaphore(value: 0)
            final class Box: @unchecked Sendable { var out = SSHAgentCodec.failure }
            let box = Box()
            SavedUnlock.onMainRunLoop {
                var bytes = [UInt8](repeating: 0, count: 16)
                _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
                let id = bytes.map { String(format: "%02x", $0) }.joined()
                AgentSSHAgent.shared.pending[id] = (blob, data, flags, peer)
                var r = AgentProtocol.Request(op: .sshSign, client: "ssh")
                r.entryID = id
                AgentBridge.shared.handle(r, peer: peer) { resp in
                    AgentSSHAgent.shared.pending[id] = nil
                    if resp.status == .ok, let s = resp.values?["signature"], let sig = Data(base64Encoded: s) {
                        box.out = SSHAgentCodec.signResponse(signature: sig)
                    }
                    sem.signal()
                }
            }
            sem.wait()
            return box.out
        case .extension, .unsupported:
            return SSHAgentCodec.failure
        }
    }

    static func onMain(_ f: @escaping @MainActor () -> Data) -> Data {
        let sem = DispatchSemaphore(value: 0)
        final class Box: @unchecked Sendable { var v = Data() }
        let box = Box()
        SavedUnlock.onMainRunLoop { box.v = f(); sem.signal() }
        sem.wait()
        return box.v
    }
}
