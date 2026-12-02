// OpenSSH private keys in the openssh-key-v1 format
// ("-----BEGIN OPENSSH PRIVATE KEY-----", OpenSSH's PROTOCOL.key): reading the
// public half, decrypting the private half, and signing as an SSH agent would.
//
// Supported: ciphers none, aes256-ctr and aes256-gcm@openssh.com with the
// bcrypt KDF; key types ssh-ed25519, ecdsa-sha2-nistp256/384/521 and ssh-rsa.
// Not supported: DSA, security-key (sk-*) and certificate keys, the older PEM
// (BEGIN RSA/EC PRIVATE KEY) formats.

import CommonCrypto
import CryptoKit
import Foundation
import Security

public enum SSHKeyError: Error, LocalizedError, Equatable {
    case notAKey
    case malformed(String)
    case unsupportedCipher(String)
    case unsupportedKDF(String)
    case unsupportedKeyType(String)
    case tooManyRounds(Int)
    case multipleKeys
    case passphraseRequired
    case wrongPassphrase
    case signingFailed(String)

    public var errorDescription: String? {
        switch self {
        case .notAKey:
            "This isn't an OpenSSH private key (one starting \"-----BEGIN OPENSSH PRIVATE KEY-----\")."
        case .malformed(let what):
            "The OpenSSH private key is damaged or incomplete: \(what)."
        case .unsupportedCipher(let c):
            "The key is encrypted with \"\(c)\", which isn't supported (only aes256-ctr and aes256-gcm@openssh.com are)."
        case .unsupportedKDF(let k):
            "The key uses the \"\(k)\" key-derivation function, which isn't supported (only bcrypt is)."
        case .unsupportedKeyType(let t):
            "\"\(t)\" keys aren't supported (only Ed25519, ECDSA and RSA keys are)."
        case .tooManyRounds(let n):
            "The key asks for \(n) bcrypt rounds, more than the \(OpenSSHKeyFile.maxRounds) allowed."
        case .multipleKeys:
            "The file holds more than one key; only single-key files are supported."
        case .passphraseRequired:
            "The key is encrypted, and the entry has no password to decrypt it with."
        case .wrongPassphrase:
            "The passphrase (the entry's password) doesn't decrypt this key."
        case .signingFailed(let why):
            "Signing with the SSH key failed: \(why)."
        }
    }
}

/// A decrypted OpenSSH private key, ready to sign.
public struct OpenSSHPrivateKey: @unchecked Sendable {  // SecKey is immutable and thread-safe
    /// "ssh-ed25519", "ecdsa-sha2-nistp256/384/521" or "ssh-rsa".
    public let keyType: String
    /// The public key in SSH wire format, as agents list it and servers see it.
    public let publicKeyBlob: Data
    public let comment: String

    enum Material {
        case ed25519(Curve25519.Signing.PrivateKey)
        case p256(P256.Signing.PrivateKey)
        case p384(P384.Signing.PrivateKey)
        case p521(P521.Signing.PrivateKey)
        case rsa(SecKey)
    }
    let material: Material

    /// "SHA256:…" as `ssh-keygen -l` shows it.
    public var fingerprintSHA256: String { OpenSSHKeyFile.fingerprintSHA256(publicKeyBlob) }

    /// Signs `data` and returns the SSH signature blob (string algorithm,
    /// string signature). `flags` are the agent sign-request flags; for RSA
    /// they pick the hash (as OpenSSH's agent does, SHA-256 wins if both are
    /// set): 0 → ssh-rsa (SHA-1), 2 → rsa-sha2-256, 4 → rsa-sha2-512. Other
    /// key types ignore them.
    public func sign(_ data: Data, flags: UInt32 = 0) throws -> Data {
        var w = SSHWireWriter()
        do {
            switch material {
            case .ed25519(let k):
                w.string(keyType)
                w.string(try k.signature(for: data))
            case .p256(let k):
                w.string(keyType)
                w.string(Self.ecdsaSignature(try k.signature(for: data).rawRepresentation))
            case .p384(let k):
                w.string(keyType)
                w.string(Self.ecdsaSignature(try k.signature(for: data).rawRepresentation))
            case .p521(let k):
                w.string(keyType)
                w.string(Self.ecdsaSignature(try k.signature(for: data).rawRepresentation))
            case .rsa(let k):
                let (alg, secAlg) = Self.rsaAlgorithm(flags: flags)
                var error: Unmanaged<CFError>?
                guard let sig = SecKeyCreateSignature(k, secAlg, data as CFData, &error) as Data? else {
                    let why = error?.takeRetainedValue().localizedDescription ?? "unknown error"
                    throw SSHKeyError.signingFailed(why)
                }
                w.string(alg)
                w.string(sig)
            }
        } catch let e as SSHKeyError {
            throw e
        } catch {
            throw SSHKeyError.signingFailed(error.localizedDescription)
        }
        return w.data
    }

    /// The signature algorithm name RSA signing uses for these agent flags.
    public static func rsaAlgorithmName(flags: UInt32) -> String { rsaAlgorithm(flags: flags).0 }

    private static func rsaAlgorithm(flags: UInt32) -> (String, SecKeyAlgorithm) {
        if flags & SSHAgentCodec.rsaSHA2_256 != 0 { return ("rsa-sha2-256", .rsaSignatureMessagePKCS1v15SHA256) }
        if flags & SSHAgentCodec.rsaSHA2_512 != 0 { return ("rsa-sha2-512", .rsaSignatureMessagePKCS1v15SHA512) }
        return ("ssh-rsa", .rsaSignatureMessagePKCS1v15SHA1)
    }

    /// CryptoKit's raw r ‖ s → SSH's mpint r ‖ mpint s.
    private static func ecdsaSignature(_ raw: Data) -> Data {
        let half = raw.count / 2
        var w = SSHWireWriter()
        w.mpint(raw.prefix(half))
        w.mpint(raw.suffix(half))
        return w.data
    }
}

public enum OpenSSHKeyFile {
    static let beginMarker = "-----BEGIN OPENSSH PRIVATE KEY-----"
    static let endMarker = "-----END OPENSSH PRIVATE KEY-----"
    static let magic = Array("openssh-key-v1\0".utf8)
    /// Larger than any real key file (a 16384-bit RSA key is about 13 KB).
    static let maxPEMLength = 256 * 1024
    /// Upper bound on bcrypt rounds, so a hostile file can't hang the app.
    /// ssh-keygen's default is 16.
    public static let maxRounds = 4096

    /// Whether `s` contains an OpenSSH private key.
    public static func looksLikeKey(_ s: String) -> Bool { s.contains(beginMarker) }

    /// "SHA256:" + unpadded base64 of SHA-256(blob), as `ssh-keygen -l` shows.
    public static func fingerprintSHA256(_ blob: Data) -> String {
        let b64 = Data(SHA256.hash(data: blob)).base64EncodedString()
        return "SHA256:" + b64.replacingOccurrences(of: "=", with: "")
    }

    /// The public half, read without decrypting (openssh-key-v1 stores the
    /// public key in the clear). The comment is only available when the key
    /// isn't encrypted.
    public static func publicKey(pem: String) throws -> (blob: Data, keyType: String, comment: String?, encrypted: Bool) {
        let c = try Container(pem: pem)
        let type = try keyType(ofBlob: c.publicBlob)
        var comment: String?
        if !c.encrypted, let key = try? decrypt(container: c, passphrase: nil) { comment = key.comment }
        return (Data(c.publicBlob), type, comment, c.encrypted)
    }

    /// Decrypts and parses the private key. `passphrase` is ignored for an
    /// unencrypted key.
    public static func decrypt(pem: String, passphrase: String?) throws -> OpenSSHPrivateKey {
        try decrypt(container: Container(pem: pem), passphrase: passphrase)
    }

    // MARK: - Container

    private struct Container {
        let cipher: String
        let kdf: String
        let kdfOptions: [UInt8]
        let publicBlob: [UInt8]
        let encryptedSection: [UInt8]
        let tag: [UInt8]   // aes256-gcm only
        var encrypted: Bool { cipher != "none" }

        init(pem: String) throws {
            guard pem.utf8.count <= OpenSSHKeyFile.maxPEMLength else { throw SSHKeyError.malformed("the file is too large") }
            guard let start = pem.range(of: OpenSSHKeyFile.beginMarker) else { throw SSHKeyError.notAKey }
            guard let end = pem.range(of: OpenSSHKeyFile.endMarker, range: start.upperBound..<pem.endIndex) else {
                throw SSHKeyError.malformed("the END line is missing")
            }
            let body = pem[start.upperBound..<end.lowerBound].filter { !$0.isWhitespace }
            guard let decoded = Data(base64Encoded: String(body)) else { throw SSHKeyError.malformed("the base64 is invalid") }

            var r = SSHWireReader(decoded)
            do {
                guard try r.raw(OpenSSHKeyFile.magic.count) == OpenSSHKeyFile.magic else {
                    throw SSHKeyError.malformed("the openssh-key-v1 header is missing")
                }
                cipher = try r.text()
                kdf = try r.text()
                kdfOptions = try r.string()
                let count = try r.uint32()
                guard count == 1 else { throw count == 0 ? SSHKeyError.malformed("it holds no key") : SSHKeyError.multipleKeys }
                publicBlob = try r.string()
                encryptedSection = try r.string()
                tag = r.rest()
            } catch is SSHWireReader.Truncated {
                throw SSHKeyError.malformed("it is truncated")
            }
        }
    }

    private static func keyType(ofBlob blob: [UInt8]) throws -> String {
        var r = SSHWireReader(blob)
        guard let t = try? r.text() else { throw SSHKeyError.malformed("the public key is unreadable") }
        return t
    }

    // MARK: - Decryption

    private static func decrypt(container c: Container, passphrase: String?) throws -> OpenSSHPrivateKey {
        var plain: [UInt8]
        switch c.cipher {
        case "none":
            guard c.kdf == "none" else { throw SSHKeyError.malformed("an unencrypted key names a KDF") }
            guard c.encryptedSection.count % 8 == 0 else { throw SSHKeyError.malformed("the private section is misaligned") }
            plain = c.encryptedSection
        case "aes256-ctr", "aes256-gcm@openssh.com":
            guard c.kdf == "bcrypt" else { throw SSHKeyError.unsupportedKDF(c.kdf) }
            guard let passphrase, !passphrase.isEmpty else { throw SSHKeyError.passphraseRequired }
            guard c.encryptedSection.count % 16 == 0 else { throw SSHKeyError.malformed("the private section is misaligned") }
            var r = SSHWireReader(c.kdfOptions)
            let salt: [UInt8], rounds: UInt32
            do { salt = try r.string(); rounds = try r.uint32() } catch {
                throw SSHKeyError.malformed("the bcrypt options are unreadable")
            }
            guard rounds >= 1, !salt.isEmpty else { throw SSHKeyError.malformed("the bcrypt options are invalid") }
            guard rounds <= maxRounds else { throw SSHKeyError.tooManyRounds(Int(rounds)) }

            let gcm = c.cipher == "aes256-gcm@openssh.com"
            let ivLength = gcm ? 12 : 16
            var password = Array(passphrase.utf8)
            defer { password.wipe() }
            var keyIV = try BcryptPBKDF.derive(password: password, salt: salt, rounds: Int(rounds), keyLength: 32 + ivLength)
            defer { keyIV.wipe() }
            let key = Array(keyIV[0..<32]), iv = Array(keyIV[32...])
            if gcm {
                guard c.tag.count == 16 else { throw SSHKeyError.malformed("the authentication tag is missing") }
                do {
                    let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: iv), ciphertext: c.encryptedSection, tag: c.tag)
                    plain = Array(try AES.GCM.open(box, using: SymmetricKey(data: key)))
                } catch {
                    throw SSHKeyError.wrongPassphrase
                }
            } else {
                plain = try aesCTR(c.encryptedSection, key: key, iv: iv)
            }
        default:
            throw SSHKeyError.unsupportedCipher(c.cipher)
        }
        defer { plain.wipe() }
        return try parsePrivateSection(plain, publicBlob: c.publicBlob)
    }

    private static func aesCTR(_ input: [UInt8], key: [UInt8], iv: [UInt8]) throws -> [UInt8] {
        var cryptor: CCCryptorRef?
        var status = CCCryptorCreateWithMode(CCOperation(kCCDecrypt), CCMode(kCCModeCTR), CCAlgorithm(kCCAlgorithmAES),
                                             CCPadding(ccNoPadding), iv, key, key.count, nil, 0, 0,
                                             CCModeOptions(kCCModeOptionCTR_BE), &cryptor)
        guard status == kCCSuccess, let cryptor else { throw SSHKeyError.malformed("AES-CTR couldn't be set up") }
        defer { CCCryptorRelease(cryptor) }
        var out = [UInt8](repeating: 0, count: input.count)
        var moved = 0
        status = CCCryptorUpdate(cryptor, input, input.count, &out, out.count, &moved)
        guard status == kCCSuccess, moved == input.count else { throw SSHKeyError.malformed("AES-CTR decryption failed") }
        return out
    }

    // MARK: - Private section

    private static func parsePrivateSection(_ plain: [UInt8], publicBlob: [UInt8]) throws -> OpenSSHPrivateKey {
        var r = SSHWireReader(plain)
        do {
            let check1 = try r.uint32(), check2 = try r.uint32()
            // The check-ints are equal random words; after decryption with the
            // wrong key they almost never are.
            guard check1 == check2 else { throw SSHKeyError.wrongPassphrase }

            let type = try r.text()
            let material: OpenSSHPrivateKey.Material
            var pub = SSHWireWriter()
            pub.string(type)
            switch type {
            case "ssh-ed25519":
                let publicKey = try r.string()
                var secret = try r.string()
                defer { secret.wipe() }
                guard publicKey.count == 32, secret.count == 64 else { throw SSHKeyError.malformed("the Ed25519 key has the wrong length") }
                let key = try Curve25519.Signing.PrivateKey(rawRepresentation: secret[0..<32])
                guard Array(key.publicKey.rawRepresentation) == publicKey else {
                    throw SSHKeyError.malformed("the Ed25519 private and public keys don't match")
                }
                pub.string(publicKey)
                material = .ed25519(key)

            case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
                let curve = try r.text()
                let point = try r.string()
                var scalar = try r.string()
                defer { scalar.wipe() }
                guard "ecdsa-sha2-" + curve == type else { throw SSHKeyError.malformed("the ECDSA curve doesn't match the key type") }
                let size = curve == "nistp256" ? 32 : curve == "nistp384" ? 48 : 66
                var d = try fixedWidth(scalar, size)
                defer { d.wipe() }
                switch curve {
                case "nistp256":
                    let k = try P256.Signing.PrivateKey(rawRepresentation: d)
                    guard Array(k.publicKey.x963Representation) == point else { throw ecdsaMismatch }
                    material = .p256(k)
                case "nistp384":
                    let k = try P384.Signing.PrivateKey(rawRepresentation: d)
                    guard Array(k.publicKey.x963Representation) == point else { throw ecdsaMismatch }
                    material = .p384(k)
                default:
                    let k = try P521.Signing.PrivateKey(rawRepresentation: d)
                    guard Array(k.publicKey.x963Representation) == point else { throw ecdsaMismatch }
                    material = .p521(k)
                }
                pub.string(curve)
                pub.string(point)

            case "ssh-rsa":
                let n = try r.string(), e = try r.string()
                var d = try r.string(), iqmp = try r.string(), p = try r.string(), q = try r.string()
                defer { d.wipe(); iqmp.wipe(); p.wipe(); q.wipe() }
                let nLength = BigNum.magnitude(n).count
                guard nLength >= 128 else { throw SSHKeyError.malformed("the RSA key is shorter than 1024 bits") }
                guard nLength <= 2048 else { throw SSHKeyError.malformed("the RSA key is longer than 16384 bits") }
                // Bound the CRT arithmetic and reject degenerate primes before it runs.
                guard [e, d, iqmp, p, q].allSatisfy({ BigNum.magnitude($0).count <= nLength }),
                      BigNum.magnitude(p).count >= 2, BigNum.magnitude(q).count >= 2 else {
                    throw SSHKeyError.malformed("the RSA key's parts are invalid")
                }
                material = .rsa(try rsaKey(n: n, e: e, d: d, iqmp: iqmp, p: p, q: q))
                pub.string(e)
                pub.string(n)

            case "ssh-dss":
                throw SSHKeyError.unsupportedKeyType("DSA")
            default:
                throw SSHKeyError.unsupportedKeyType(type)
            }
            let comment = String(decoding: try r.string(), as: UTF8.self)

            // Padding is 1, 2, 3, … up to the cipher's block size.
            for (i, b) in r.rest().enumerated() where Int(b) != i + 1 {
                throw SSHKeyError.malformed("the padding is invalid")
            }
            guard pub.bytes == publicBlob else {
                throw SSHKeyError.malformed("the private key doesn't match the public key stored with it")
            }
            return OpenSSHPrivateKey(keyType: type, publicKeyBlob: Data(publicBlob), comment: comment, material: material)
        } catch is SSHWireReader.Truncated {
            throw SSHKeyError.malformed("the private section is truncated")
        } catch let e as SSHKeyError {
            throw e
        } catch {
            throw SSHKeyError.malformed(error.localizedDescription)
        }
    }

    private static let ecdsaMismatch = SSHKeyError.malformed("the ECDSA private and public keys don't match")

    /// An mpint's magnitude left-padded to exactly `size` bytes.
    private static func fixedWidth(_ mpint: [UInt8], _ size: Int) throws -> [UInt8] {
        let m = BigNum.magnitude(mpint)
        guard m.count <= size else { throw SSHKeyError.malformed("the ECDSA private scalar is too long") }
        return [UInt8](repeating: 0, count: size - m.count) + m
    }

    // MARK: - RSA

    /// Builds a PKCS#1 RSAPrivateKey and imports it into Security.
    private static func rsaKey(n: [UInt8], e: [UInt8], d: [UInt8], iqmp: [UInt8], p: [UInt8], q: [UInt8]) throws -> SecKey {
        var dp = BigNum.mod(d, BigNum.subtractOne(p))
        var dq = BigNum.mod(d, BigNum.subtractOne(q))
        defer { dp.wipe(); dq.wipe() }
        var der = DER.sequence([
            DER.integer([0]), DER.integer(n), DER.integer(e), DER.integer(d),
            DER.integer(p), DER.integer(q), DER.integer(dp), DER.integer(dq), DER.integer(iqmp),
        ])
        defer { der.wipe() }
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass: kSecAttrKeyClassPrivate,
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateWithData(Data(der) as CFData, attributes as CFDictionary, &error) else {
            let why = error?.takeRetainedValue().localizedDescription ?? "unknown error"
            throw SSHKeyError.malformed("the RSA key was rejected (\(why))")
        }
        // Check the parts are consistent: sign and verify a probe.
        guard let publicKey = SecKeyCopyPublicKey(key) else { throw SSHKeyError.malformed("the RSA key has no public part") }
        let probe = Data("AgentBroker RSA key check".utf8)
        guard let sig = SecKeyCreateSignature(key, .rsaSignatureMessagePKCS1v15SHA256, probe as CFData, nil),
              SecKeyVerifySignature(publicKey, .rsaSignatureMessagePKCS1v15SHA256, probe as CFData, sig, nil) else {
            throw SSHKeyError.malformed("the RSA key's parts are inconsistent")
        }
        return key
    }
}

// MARK: - Minimal DER and big-number helpers for RSA

private enum DER {
    static func length(_ n: Int) -> [UInt8] {
        if n < 0x80 { return [UInt8(n)] }
        var bytes: [UInt8] = []
        var v = n
        while v > 0 { bytes.insert(UInt8(v & 0xff), at: 0); v >>= 8 }
        return [0x80 | UInt8(bytes.count)] + bytes
    }

    /// A non-negative INTEGER from a big-endian magnitude.
    static func integer(_ magnitude: [UInt8]) -> [UInt8] {
        var m = BigNum.magnitude(magnitude)
        if m.isEmpty || m[0] & 0x80 != 0 { m.insert(0, at: 0) }
        return [0x02] + length(m.count) + m
    }

    static func sequence(_ items: [[UInt8]]) -> [UInt8] {
        let body = items.flatMap { $0 }
        return [0x30] + length(body.count) + body
    }
}

/// Just enough unsigned big-integer arithmetic on big-endian byte arrays to
/// derive the RSA CRT exponents d mod (p−1) and d mod (q−1).
enum BigNum {
    /// Strips leading zero bytes (an mpint's sign byte included).
    static func magnitude(_ b: [UInt8]) -> [UInt8] { Array(b.drop { $0 == 0 }) }

    static func subtractOne(_ b: [UInt8]) -> [UInt8] {
        var r = magnitude(b)
        var i = r.count - 1
        while i >= 0 {
            if r[i] > 0 { r[i] -= 1; break }
            r[i] = 0xff
            i -= 1
        }
        return magnitude(r)
    }

    /// a mod m by binary long division on 32-bit limbs (least significant
    /// first). Returns a big-endian magnitude.
    static func mod(_ a: [UInt8], _ m: [UInt8]) -> [UInt8] {
        let mLimbs = limbs(magnitude(m))
        guard !mLimbs.isEmpty else { return [] }  // callers reject a zero modulus first
        let aMag = magnitude(a)
        var rem = [UInt32](repeating: 0, count: mLimbs.count + 1)
        let modulus = mLimbs + [0]
        for byte in aMag {
            for bit in stride(from: 7, through: 0, by: -1) {
                // rem = rem << 1 | bit
                var carry = UInt32((byte >> UInt8(bit)) & 1)
                for i in 0..<rem.count {
                    let next = rem[i] >> 31
                    rem[i] = rem[i] << 1 | carry
                    carry = next
                }
                if compare(rem, modulus) >= 0 { subtract(&rem, modulus) }
            }
        }
        defer { rem.wipe() }
        var out: [UInt8] = []
        out.reserveCapacity(rem.count * 4)
        for w in rem.reversed() {
            out += [UInt8(w >> 24), UInt8((w >> 16) & 0xff), UInt8((w >> 8) & 0xff), UInt8(w & 0xff)]
        }
        return magnitude(out)
    }

    // Helpers below work on little-endian UInt32 limbs.

    private static func limbs(_ be: [UInt8]) -> [UInt32] {
        var out: [UInt32] = []
        var i = be.count
        while i > 0 {
            var w: UInt32 = 0
            for k in Swift.max(0, i - 4)..<i { w = w << 8 | UInt32(be[k]) }
            out.append(w)
            i -= 4
        }
        return out
    }

    private static func compare(_ a: [UInt32], _ b: [UInt32]) -> Int {
        for i in stride(from: a.count - 1, through: 0, by: -1) where a[i] != b[i] {
            return a[i] < b[i] ? -1 : 1
        }
        return 0
    }

    private static func subtract(_ a: inout [UInt32], _ b: [UInt32]) {
        var borrow: UInt64 = 0
        for i in 0..<a.count {
            let diff = UInt64(a[i]) &- UInt64(b[i]) &- borrow
            a[i] = UInt32(truncatingIfNeeded: diff)
            borrow = (diff >> 63) & 1
        }
    }
}
