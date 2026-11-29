import CommonCrypto
import CryptoKit
import Foundation
import Security

public enum CryptoError: Error, Sendable {
    case invalidKeyLength
    case randomFailure
}

extension Array where Element: FixedWidthInteger {
    /// Overwrite contents with zeros. Best effort: Swift may have made copies.
    mutating func wipe() {
        withUnsafeMutableBytes { buf in
            if let base = buf.baseAddress { memset_s(base, buf.count, 0, buf.count) }
        }
    }
}

extension Data {
    mutating func wipe() {
        let n = count
        withUnsafeMutableBytes { buf in
            if let base = buf.baseAddress { memset_s(base, n, 0, n) }
        }
    }
}

public enum SecureRandom {
    public static func bytes(_ count: Int) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: count)
        let rc = out.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, count, $0.baseAddress!) }
        precondition(rc == errSecSuccess, "SecRandomCopyBytes failed")
        return out
    }

    /// Uniform integer in 0..<upperBound, without modulo bias.
    public static func uniform(_ upperBound: Int) -> Int {
        precondition(upperBound > 0)
        var g = SystemRandomNumberGenerator()
        return Int.random(in: 0..<upperBound, using: &g)
    }
}

public enum KeyStretch {
    /// P' = SHA256^N(SHA256(passphrase || salt)), per the V3 spec (Section 2.3).
    public static func stretch(passphrase: [UInt8], salt: [UInt8], iterations: UInt32) -> [UInt8] {
        var x = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        var ctx = CC_SHA256_CTX()
        CC_SHA256_Init(&ctx)
        passphrase.withUnsafeBytes { _ = CC_SHA256_Update(&ctx, $0.baseAddress, CC_LONG($0.count)) }
        salt.withUnsafeBytes { _ = CC_SHA256_Update(&ctx, $0.baseAddress, CC_LONG($0.count)) }
        CC_SHA256_Final(&x, &ctx)
        x.withUnsafeMutableBytes { buf in
            let p = buf.baseAddress!
            for _ in 0..<iterations { CC_SHA256(p, 32, p.assumingMemoryBound(to: UInt8.self)) }
        }
        return x
    }

    public static func sha256(_ bytes: [UInt8]) -> [UInt8] {
        Array(SHA256.hash(data: bytes))
    }
}

/// Host name as upstream's pws_os::gethostname reports it (gethostname(3)).
public func systemHostName() -> String {
    var buf = [CChar](repeating: 0, count: 256)
    guard gethostname(&buf, buf.count) == 0 else { return "" }
    return String(cString: buf)
}
