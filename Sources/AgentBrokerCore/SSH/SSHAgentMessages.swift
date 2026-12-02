// The SSH agent protocol (draft-miller-ssh-agent): framing, the requests an
// agent that only lists and signs needs to understand, the replies it sends,
// and a classifier that says what a sign request is for so the approval
// prompt can describe it.

import Foundation

// MARK: - Wire primitives (RFC 4251 §5)

/// Reads SSH wire types. Every length is checked against the bytes actually
/// present, so a hostile length field can't cause a large allocation.
struct SSHWireReader {
    struct Truncated: Error {}

    private let bytes: [UInt8]
    private(set) var offset = 0

    init(_ data: Data) { bytes = [UInt8](data) }
    init(_ bytes: [UInt8]) { self.bytes = bytes }

    var remaining: Int { bytes.count - offset }
    var isAtEnd: Bool { offset == bytes.count }

    mutating func byte() throws -> UInt8 {
        guard remaining >= 1 else { throw Truncated() }
        defer { offset += 1 }
        return bytes[offset]
    }

    mutating func uint32() throws -> UInt32 {
        guard remaining >= 4 else { throw Truncated() }
        defer { offset += 4 }
        return UInt32(bytes[offset]) << 24 | UInt32(bytes[offset + 1]) << 16
            | UInt32(bytes[offset + 2]) << 8 | UInt32(bytes[offset + 3])
    }

    mutating func raw(_ count: Int) throws -> [UInt8] {
        guard count >= 0, remaining >= count else { throw Truncated() }
        defer { offset += count }
        return Array(bytes[offset..<offset + count])
    }

    mutating func string() throws -> [UInt8] {
        let length = try uint32()
        guard Int(length) <= remaining else { throw Truncated() }
        return try raw(Int(length))
    }

    mutating func data() throws -> Data { Data(try string()) }

    mutating func text() throws -> String {
        guard let s = String(bytes: try string(), encoding: .utf8) else { throw Truncated() }
        return s
    }

    mutating func rest() -> [UInt8] {
        defer { offset = bytes.count }
        return Array(bytes[offset...])
    }
}

/// Builds SSH wire types.
struct SSHWireWriter {
    private(set) var bytes: [UInt8] = []
    var data: Data { Data(bytes) }

    mutating func byte(_ b: UInt8) { bytes.append(b) }

    mutating func uint32(_ v: UInt32) {
        bytes += [UInt8(v >> 24), UInt8((v >> 16) & 0xff), UInt8((v >> 8) & 0xff), UInt8(v & 0xff)]
    }

    mutating func string<C: Collection>(_ s: C) where C.Element == UInt8 {
        uint32(UInt32(s.count)); bytes += s
    }

    mutating func string(_ s: String) { string(Array(s.utf8)) }

    /// An unsigned big-endian magnitude as an SSH mpint: no redundant leading
    /// zeros, plus one zero byte if the top bit is set.
    mutating func mpint<C: Collection>(_ magnitude: C) where C.Element == UInt8 {
        var m = Array(magnitude.drop { $0 == 0 })
        if let first = m.first, first & 0x80 != 0 { m.insert(0, at: 0) }
        string(m)
    }
}

// MARK: - Agent messages

public enum SSHAgentError: Error, LocalizedError, Equatable {
    case frameTooLarge(Int)
    case emptyMessage
    case malformed(String)

    public var errorDescription: String? {
        switch self {
        case .frameTooLarge(let n): "The SSH agent message is too large (\(n) bytes; the limit is \(SSHAgentCodec.maxFrameLength))."
        case .emptyMessage: "The SSH agent message is empty."
        case .malformed(let what): "The SSH agent message is malformed: \(what)."
        }
    }
}

/// A request from an SSH client.
public enum SSHAgentRequest: Equatable, Sendable {
    /// SSH_AGENTC_REQUEST_IDENTITIES (11).
    case requestIdentities
    /// SSH_AGENTC_SIGN_REQUEST (13).
    case sign(keyBlob: Data, data: Data, flags: UInt32)
    /// SSH_AGENTC_EXTENSION (27): the name and the extension-specific contents.
    case `extension`(name: String, contents: Data)
    /// Anything else, including adding/removing identities and lock/unlock,
    /// which this agent doesn't support: answer with `SSHAgentCodec.failure`.
    case unsupported(type: UInt8)
}

public enum SSHAgentCodec {
    public static let maxFrameLength = 256 * 1024

    public static let requestIdentities: UInt8 = 11
    public static let signRequest: UInt8 = 13
    public static let addIdentity: UInt8 = 17
    public static let removeIdentity: UInt8 = 18
    public static let removeAllIdentities: UInt8 = 19
    public static let lock: UInt8 = 22
    public static let unlock: UInt8 = 23
    public static let extensionRequest: UInt8 = 27

    public static let failureType: UInt8 = 5
    public static let successType: UInt8 = 6
    public static let identitiesAnswerType: UInt8 = 12
    public static let signResponseType: UInt8 = 14

    /// Sign-request flags.
    public static let rsaSHA2_256: UInt32 = 2
    public static let rsaSHA2_512: UInt32 = 4

    /// Takes one complete frame off the front of a stream buffer and returns
    /// its body, or nil if the buffer doesn't yet hold a whole frame. Throws
    /// (and the connection should be dropped) if the announced length is over
    /// `maxFrameLength` or zero.
    public static func nextFrame(from buffer: inout Data) throws -> Data? {
        guard buffer.count >= 4 else { return nil }
        let b = [UInt8](buffer.prefix(4))
        let length = Int(UInt32(b[0]) << 24 | UInt32(b[1]) << 16 | UInt32(b[2]) << 8 | UInt32(b[3]))
        guard length <= maxFrameLength else { throw SSHAgentError.frameTooLarge(length) }
        guard length > 0 else { throw SSHAgentError.emptyMessage }
        guard buffer.count >= 4 + length else { return nil }
        let body = Data(buffer.dropFirst(4).prefix(length))
        buffer = Data(buffer.dropFirst(4 + length))
        return body
    }

    /// Parses a frame body (without the length prefix).
    public static func decodeRequest(_ body: Data) throws -> SSHAgentRequest {
        var r = SSHWireReader(body)
        guard let type = try? r.byte() else { throw SSHAgentError.emptyMessage }
        do {
            switch type {
            case requestIdentities:
                return .requestIdentities
            case signRequest:
                let blob = try r.data()
                let data = try r.data()
                let flags = try r.uint32()
                return .sign(keyBlob: blob, data: data, flags: flags)
            case extensionRequest:
                let name = try r.text()
                return .extension(name: name, contents: Data(r.rest()))
            default:
                return .unsupported(type: type)
            }
        } catch is SSHWireReader.Truncated {
            throw SSHAgentError.malformed("message type \(type) is truncated")
        }
    }

    /// Prefixes a body with its uint32 length.
    public static func frame(_ body: Data) -> Data {
        var w = SSHWireWriter()
        w.string(body)
        return w.data
    }

    /// SSH_AGENT_IDENTITIES_ANSWER, framed.
    public static func identitiesAnswer(_ identities: [(blob: Data, comment: String)]) -> Data {
        var w = SSHWireWriter()
        w.byte(identitiesAnswerType)
        w.uint32(UInt32(identities.count))
        for id in identities {
            w.string(id.blob)
            w.string(id.comment)
        }
        return frame(w.data)
    }

    /// SSH_AGENT_SIGN_RESPONSE, framed. `signature` is the signature blob
    /// from `OpenSSHPrivateKey.sign`.
    public static func signResponse(signature: Data) -> Data {
        var w = SSHWireWriter()
        w.byte(signResponseType)
        w.string(signature)
        return frame(w.data)
    }

    /// SSH_AGENT_FAILURE, framed.
    public static var failure: Data { frame(Data([failureType])) }

    /// SSH_AGENT_SUCCESS, framed.
    public static var success: Data { frame(Data([successType])) }
}

// MARK: - What is being signed

public enum SSHSignPurpose: Equatable, Sendable {
    /// An SSH public-key login (RFC 4252 §7). `keyMatches` is whether the key
    /// named inside the request is the key being asked to sign it.
    case login(user: String, keyMatches: Bool)
    /// An `ssh-keygen -Y sign` signature (git commits, files) in `namespace`.
    case signature(namespace: String)
    case unknown
}

extension SSHAgentCodec {
    /// Works out what `data` from a sign request is, for the approval prompt.
    public static func classify(data: Data, keyBlob: Data) -> SSHSignPurpose {
        if let p = classifyUserAuth(data, keyBlob: keyBlob) { return p }
        if let p = classifySSHSIG(data) { return p }
        return .unknown
    }

    private static func classifyUserAuth(_ data: Data, keyBlob: Data) -> SSHSignPurpose? {
        var r = SSHWireReader(data)
        do {
            let sessionID = try r.string()
            guard !sessionID.isEmpty, sessionID.count <= 64 else { return nil }
            guard try r.byte() == 50 else { return nil }  // SSH_MSG_USERAUTH_REQUEST
            let user = try r.text()
            guard try r.text() == "ssh-connection" else { return nil }
            let method = try r.text()
            let hostbound = method == "publickey-hostbound-v00@openssh.com"
            guard method == "publickey" || hostbound else { return nil }
            guard try r.byte() == 1 else { return nil }  // TRUE: a real signature, not a query
            _ = try r.text()  // algorithm
            let embedded = try r.data()
            if hostbound { _ = try r.string() }  // server host key
            guard r.isAtEnd else { return nil }
            return .login(user: user, keyMatches: embedded == keyBlob)
        } catch {
            return nil
        }
    }

    private static func classifySSHSIG(_ data: Data) -> SSHSignPurpose? {
        var r = SSHWireReader(data)
        do {
            guard try r.raw(6) == Array("SSHSIG".utf8) else { return nil }
            let namespace = try r.text()
            _ = try r.string()  // reserved
            let hashAlg = try r.text()
            guard hashAlg == "sha256" || hashAlg == "sha512" else { return nil }
            _ = try r.string()  // H(message)
            guard r.isAtEnd, !namespace.isEmpty else { return nil }
            return .signature(namespace: namespace)
        } catch {
            return nil
        }
    }
}
