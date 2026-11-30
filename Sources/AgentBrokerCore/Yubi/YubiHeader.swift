// HDR_YUBI_SK (0x12): the 20-byte YubiKey HMAC secret upstream keeps in the
// (encrypted) header so a backup key can be programmed later
// (PWSfileHeader::m_yubi_sk, PWSfileV3.cpp ReadHeader/WriteHeader).
//
// Reading follows upstream: the last SK in the header wins, and a 0x10 field
// (HDR_YUBI_OLD_SK in 3.27Y, since reused for HDR_PSWDPOLICIES) is taken as
// an old SK when it is exactly 20 bytes and its first three bytes aren't all
// hex digits (upstream's check tests bytes 0, 1, 1 and 2). Writing follows
// upstream too: only 0x12 is written, after every other header field.

import Foundation

extension PasswordDatabase {
    public static let yubiSecretKeyLength = 20

    /// Upstream's test for a 0x10 field holding a pre-0x030c YubiKey SK.
    public static func isOldYubiSecretKey(_ d: Data) -> Bool {
        let b = Array(d)
        guard b.count == yubiSecretKeyLength else { return false }
        func x(_ c: UInt8) -> Bool { (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x46) || (c >= 0x61 && c <= 0x66) }
        return !(x(b[0]) && x(b[1]) && x(b[1]) && x(b[2]))
    }

    /// The YubiKey secret key stored in the header, or nil. A 0x12 field of
    /// the wrong length makes upstream refuse the file; here it reads as nil.
    public var yubiSecretKey: [UInt8]? {
        get {
            var sk: [UInt8]?
            for f in header {
                if f.type == HeaderFieldType.yubiSK {
                    sk = f.data.count == Self.yubiSecretKeyLength ? Array(f.data) : nil
                } else if f.type == HeaderFieldType.passwordPolicies, Self.isOldYubiSecretKey(f.data) {
                    sk = Array(f.data)
                }
            }
            return sk
        }
        set {
            precondition(newValue == nil || newValue!.count == Self.yubiSecretKeyLength, "YubiKey SK must be 20 bytes")
            header.removeAll { $0.type == HeaderFieldType.yubiSK
                || ($0.type == HeaderFieldType.passwordPolicies && Self.isOldYubiSecretKey($0.data)) }
            if let newValue { header.append(RawField(type: HeaderFieldType.yubiSK, data: Data(newValue))) }
        }
    }

    public var hasYubiSecretKey: Bool { yubiSecretKey != nil }
}
