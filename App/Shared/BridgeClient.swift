// Client for the app's request bridge (used by the AutoFill extension).
import Foundation
import AgentBrokerCore

nonisolated enum BridgeClient {
    /// Sockets of requests still waiting for an answer, so Cancel can withdraw them: the app
    /// sees the hang-up and closes its approval prompt.
    private static let lock = NSLock()
    nonisolated(unsafe) private static var open: Set<Int32> = []

    /// Hangs up every request still waiting; each `send` then returns nil.
    static func cancelAll() {
        lock.lock(); defer { lock.unlock() }
        for fd in open { shutdown(fd, SHUT_RDWR) }
    }

    /// Socket in the shared container (the sandboxed extension can't reach Application Support).
    static var socketPath: String? { AutoFillShared.container?.appendingPathComponent("agent.sock").path }

    /// Sends one request; nil if the app isn't listening. Blocks until the user answers.
    static func send(_ req: AgentProtocol.Request, timeout: TimeInterval = 150) -> AgentProtocol.Response? {
        guard let path = socketPath else { return nil }
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        lock.lock(); open.insert(fd); lock.unlock()
        defer { lock.lock(); open.remove(fd); lock.unlock(); close(fd) }
        var tv = timeval(tv_sec: Int(timeout), tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        guard bytes.count < MemoryLayout.size(ofValue: addr.sun_path) else { return nil }
        withUnsafeMutableBytes(of: &addr.sun_path) { p in for (i, b) in bytes.enumerated() { p[i] = b } }
        let ok = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
        guard ok == 0, let data = try? AgentProtocol.encode(req) else { return nil }
        _ = data.withUnsafeBytes { write(fd, $0.baseAddress, $0.count) }
        var buf = Data(), chunk = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = read(fd, &chunk, chunk.count)
            if n <= 0 { break }
            buf.append(contentsOf: chunk[0..<n])
            if chunk[0..<n].contains(0x0a) { break }
        }
        if let nl = buf.firstIndex(of: 0x0a) { buf = buf[..<nl] }
        return try? JSONDecoder().decode(AgentProtocol.Response.self, from: buf)
    }
}
