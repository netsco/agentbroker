// agentbroker-browser-host — native messaging host for the AgentBroker Chrome/Edge extension.
//
// The browser starts this program and talks to it over stdin/stdout (each message is a
// 4-byte little-endian length followed by JSON). It forwards AutoFill requests to the
// AgentBroker app, which checks that this exact binary was started by a signed browser,
// asks the user to approve every fill and logs every request. Nothing but framed
// messages may be written to stdout.

import Darwin
import Foundation
import AgentBrokerCore

/// The extensions allowed to use this host: Chromium (ID fixed by the "key" in its manifest)
/// and Firefox (its gecko ID).
let allowedOrigins: Set<String> = ["chrome-extension://emfggpamhdjhopcbmjgpcfgmlgglakao/"]
let allowedFirefoxIDs: Set<String> = ["agentbroker@agentbroker.app"]

func eprint(_ s: String) { FileHandle.standardError.write(Data(("agentbroker-browser-host: " + s + "\n").utf8)) }

// Chrome and Edge pass the calling extension's origin as the first argument; Firefox passes
// the host manifest's path and then the extension's ID.
let args = CommandLine.arguments
let calledByOurExtension = (args.count > 1 && allowedOrigins.contains(args[1]))
    || (args.count > 2 && allowedFirefoxIDs.contains(args[2]))
guard calledByOurExtension else {
    eprint("refusing: not started by the AgentBroker browser extension")
    exit(1)
}

struct Message: Decodable {
    var id: Int?
    var op: String
    /// The page origin as the browser reported it to the extension's background worker.
    var origin: String?
    var query: String?
    var entryID: String?
    var database: String?
    var username: String?
    var browser: String?
    /// setupTotp: the two-factor setup key or otpauth link the extension found on the page.
    var setupKey: String?
}

struct Reply: Encodable {
    var id: Int?
    var status: String
    var message: String?
    var services: [AgentProtocol.ServiceInfo]?
    var values: [String: String]?
}

func readExactly(_ n: Int) -> Data? {
    var out = Data(), buf = [UInt8](repeating: 0, count: min(max(n, 1), 65536))
    while out.count < n {
        let r = read(0, &buf, min(buf.count, n - out.count))
        if r < 0 && errno == EINTR { continue }
        if r <= 0 { return nil }
        out.append(contentsOf: buf[0..<r])
    }
    return out
}

func send(_ reply: Reply) {
    guard let body = try? JSONEncoder().encode(reply) else { return }
    var len = UInt32(body.count).littleEndian
    var frame = Data(bytes: &len, count: 4)
    frame.append(body)
    var off = 0
    while off < frame.count {
        let n = frame.withUnsafeBytes { write(1, $0.baseAddress! + off, frame.count - off) }
        if n < 0 { if errno == EINTR { continue }; exit(1) }
        off += n
    }
}

func host(of origin: String?) -> String? {
    guard let o = origin, let u = URL(string: o), let scheme = u.scheme?.lowercased(),
          scheme == "https" || scheme == "http", let h = u.host?.lowercased(), !h.isEmpty else { return nil }
    return h
}

/// scheme://host[:port], lower-cased, as shown to the user.
func canonicalOrigin(_ origin: String?) -> String? {
    guard let o = origin, let u = URL(string: o), let scheme = u.scheme?.lowercased(), let h = u.host?.lowercased() else { return nil }
    return "\(scheme)://\(h)" + (u.port.map { ":\($0)" } ?? "")
}

func handle(_ m: Message) -> Reply {
    guard let site = host(of: m.origin) else {
        return Reply(id: m.id, status: "error", message: "AgentBroker only fills logins on web pages.")
    }
    let op: AgentProtocol.Request.Op
    switch m.op {
    case "list": op = .autofillList
    case "search": op = .autofillSearch
    case "fill": op = .autofill
    case "create": op = .autofillCreate
    case "code": op = .autofillCode
    case "setupTotp": op = .autofillSaveTOTP
    default: return Reply(id: m.id, status: "error", message: "unknown request")
    }
    var req = AgentProtocol.Request(op: op, mode: .autofill, client: "Browser extension", hosts: [site],
                                    entryID: m.entryID, database: m.database, query: m.query)
    req.username = m.username
    req.setupKey = m.setupKey
    req.origin = canonicalOrigin(m.origin)
    let r = AgentClient.send(req, notRunning: "AgentBroker isn't running. Open it and unlock a database.")
    return Reply(id: m.id, status: r.status.rawValue, message: r.message, services: r.services, values: r.values)
}

// Serve messages until the browser closes the pipe (one per sendNativeMessage call,
// or many over a connectNative port).
while let lenData = readExactly(4) {
    let len = Int(lenData.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }.littleEndian)
    guard len > 0, len < 1_000_000, let body = readExactly(len) else { exit(1) }
    guard let m = try? JSONDecoder().decode(Message.self, from: body) else {
        send(Reply(id: nil, status: "error", message: "bad message")); continue
    }
    send(handle(m))
}
