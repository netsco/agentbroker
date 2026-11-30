import Darwin
import Foundation

/// Client side of the app's agent socket, shared by agentbroker-cli and the browser host.
/// One request per connection; the reply is one JSON line (the app may wait on the user).
public enum AgentClient {
    public static func send(_ req: AgentProtocol.Request, notRunning: String) -> AgentProtocol.Response {
        let path = AgentProtocol.socketURL.path
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return .init(status: .error, message: "socket() failed") }
        defer { close(fd) }
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        guard bytes.count < MemoryLayout.size(ofValue: addr.sun_path) else { return .init(status: .error, message: "socket path too long") }
        withUnsafeMutableBytes(of: &addr.sun_path) { p in for (i, b) in bytes.enumerated() { p[i] = b } }
        let ok = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
        guard ok == 0 else { return .init(status: .error, message: notRunning) }
        guard let data = try? AgentProtocol.encode(req) else { return .init(status: .error, message: "encode failed") }
        var off = 0
        while off < data.count {
            let n = data.withUnsafeBytes { write(fd, $0.baseAddress! + off, data.count - off) }
            if n < 0 { if errno == EINTR { continue }; return .init(status: .error, message: "write failed") }
            off += n
        }
        var buf = Data(), chunk = [UInt8](repeating: 0, count: 4096)
        while buf.count < 4_000_000 {
            let n = read(fd, &chunk, chunk.count)
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { break }
            buf.append(contentsOf: chunk[0..<n])
            if chunk[0..<n].contains(0x0a) { break }
        }
        if let nl = buf.firstIndex(of: 0x0a) { buf = buf[..<nl] }
        return (try? JSONDecoder().decode(AgentProtocol.Response.self, from: buf)) ?? .init(status: .error, message: "no response from AgentBroker")
    }
}
