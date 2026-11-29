// YubiKey support: passkey derivation as upstream (YubiMixin / PKBaseDlg),
// the OTP HID protocol against a virtual key, and HDR_YUBI_SK.
import CryptoKit
import Foundation
import Testing
@testable import PasswordSafeCore

private func hx(_ s: String) -> [UInt8] {
    var out = [UInt8](); var it = s.filter { !$0.isWhitespace }.makeIterator()
    while let a = it.next(), let b = it.next() { out.append(UInt8(String([a, b]), radix: 16)!) }
    return out
}

@Suite struct YubiPasskeyTests {
    static let k0b = [UInt8](repeating: 0x0b, count: 20)

    @Test func hmacSHA1RFC2202() {
        #expect(YubiPasskey.hmacSHA1(key: Self.k0b, message: Array("Hi There".utf8)) == hx("b617318655057264e28bc0b6fb378c8ef146be00"))
        #expect(YubiPasskey.hmacSHA1(key: Array("Jefe".utf8), message: Array("what do ya want for nothing?".utf8))
                == hx("effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"))
    }

    @Test func challengeIsUTF16LE() {
        #expect(YubiPasskey.challenge(for: "") == [])
        #expect(YubiPasskey.challenge(for: "abc") == [0x61, 0, 0x62, 0, 0x63, 0])
        #expect(YubiPasskey.challenge(for: "é") == [0xe9, 0])
        #expect(YubiPasskey.challenge(for: "✓") == [0x13, 0x27])
        // Outside the BMP: a surrogate pair, as Windows sends.
        #expect(YubiPasskey.challenge(for: "😀") == [0x3d, 0xd8, 0x00, 0xde])
    }

    @Test func challengeLengthWrapsLikeUpstreamBYTE() {
        func len(_ n: Int) -> Int { YubiPasskey.challenge(for: String(repeating: "x", count: n)).count }
        #expect(len(31) == 62)
        #expect(len(32) == 64)
        #expect(len(33) == 64)
        #expect(len(127) == 64)  // 254
        #expect(len(128) == 0)   // BYTE(256) == 0
        #expect(len(130) == 4)   // BYTE(260) == 4
        #expect(len(160) == 64)  // BYTE(320) == 64
        #expect(YubiPasskey.challenge(for: String(repeating: "x", count: 130)) == [0x78, 0, 0x78, 0])
        #expect(YubiPasskey.payload(for: "abc").count == 64)
    }

    @Test func deviceStripsTrailingPaddingWithLT64() {
        // yubikit's device test: "Hi There", padded, hashes as "Hi There".
        let p = Array("Hi There".utf8) + [UInt8](repeating: 0, count: 56)
        #expect(YubiPasskey.hmacSHA1(key: Self.k0b, message: YubiPasskey.deviceMessage(payload: p))
                == hx("b617318655057264e28bc0b6fb378c8ef146be00"))
        #expect(YubiPasskey.deviceMessage(payload: YubiPasskey.payload(for: "abc")) == [0x61, 0, 0x62, 0, 0x63])
        #expect(YubiPasskey.deviceMessage(payload: YubiPasskey.payload(for: "")) == [])
        #expect(YubiPasskey.deviceMessage(payload: YubiPasskey.payload(for: String(repeating: "x", count: 32))).count == 63)
        #expect(YubiPasskey.deviceMessage(payload: YubiPasskey.payload(for: "abc"), lt64: false).count == 64)
        // Modelled, not verified on hardware: a full 64-byte challenge ending in
        // a non-zero byte loses its trailing run of that byte too (U+0101 = 01 01).
        let full = String(repeating: "x", count: 31) + "\u{0101}"
        #expect(YubiPasskey.challenge(for: full).count == 64)
        #expect(YubiPasskey.deviceMessage(payload: YubiPasskey.payload(for: full)).count == 62)
    }

    @Test func passkeyVectors() {
        // Independently computed (Python hmac) over the device message bytes.
        #expect(YubiPasskey.passkey(secret: Self.k0b, password: "abc") == "28d2fcbefef38f042db4cb15d0312520d1ce42a2")
        #expect(YubiPasskey.passkey(secret: Self.k0b, password: "") == "123fd78bda0100786ae86b76f50f01bd18e477f3")
        #expect(YubiPasskey.passkey(secret: Self.k0b, password: "Hi There") == "c499a104f216258b03797c83b51df0ecf3788e03")
        let sk = (1...20).map { UInt8($0) }
        #expect(YubiPasskey.passkey(secret: sk, password: "Cr0ss-check ✓ passphrase") == "275dd820ccac54ad9f0dc80a0fa3c72108d583f2")
        // Bin2Hex: 40 lower-case hex digits; this is the whole passkey.
        #expect(YubiPasskey.passkey(fromResponse: [0x00, 0x0a, 0xff]) == "000aff")
    }

    @Test func secretKeyText() {
        let sk = (0..<20).map { UInt8($0 * 13 & 0xff) }
        let t = YubiPasskey.secretKeyText(sk)
        #expect(t.hasPrefix("00 0d 1a 27"))
        #expect(YubiPasskey.parseSecretKey(t) == sk)
        #expect(YubiPasskey.parseSecretKey(t.replacingOccurrences(of: " ", with: "")) == sk)
        #expect(YubiPasskey.parseSecretKey("00 01") == nil)
        #expect(YubiPasskey.parseSecretKey(String(repeating: "zz ", count: 20)) == nil)
    }
}

@Suite struct YubiOTPProtocolTests {
    static let secret = (1...20).map { UInt8($0) }

    @Test func crcAndFrame() {
        // CRC residue: data followed by its complemented CRC (little-endian).
        let d: [UInt8] = [1, 2, 3, 4]
        let c = ~YubiOTP.crc16(d)
        #expect(YubiOTP.crc16(d + [UInt8(c & 0xff), UInt8(c >> 8)]) == YubiOTP.crcOKResidue)
        let f = YubiOTP.frame(slot: YubiOTP.slotChalHMAC2, payload: [0x61, 0])
        #expect(f.count == 70 && f[64] == 0x38)
        #expect(UInt16(f[65]) | UInt16(f[66]) << 8 == YubiOTP.crc16(f[0..<64]))
        let reps = YubiOTP.reports(for: f)
        // First slice, then the all-zero middle slices skipped, then the slice with slot+CRC (index 9).
        #expect(reps.map { $0[7] } == [0x80, 0x89])
        #expect(reps.allSatisfy { $0.count == 8 })
    }

    @Test func configBlockMatchesYubiCfgDlg() {
        let cfg = YubiOTP.hmacConfig(secret: Self.secret)
        #expect(cfg.count == 52)
        #expect(Array(cfg[22..<38]) == Array(Self.secret[0..<16]))
        #expect(Array(cfg[16..<20]) == Array(Self.secret[16..<20]))
        #expect(cfg[45] == 0x04 && cfg[46] == 0x40 && cfg[47] == 0x2e)
        #expect(YubiOTP.crc16(cfg) == YubiOTP.crcOKResidue)
    }

    @Test func challengeResponseMatchesSoftware() throws {
        let key = VirtualYubiKey(secret: Self.secret)
        let s = try YubiOTPSession(transport: key)
        #expect(s.supportsChallengeResponse && s.slot2Configured)
        var waits: [YubiKeyWait] = []
        for pw in ["", "abc", "Cr0ss-check ✓ passphrase", String(repeating: "long", count: 20), "😀x"] {
            let r = try s.challengeResponseSlot2(YubiPasskey.challenge(for: pw), wait: { waits.append($0) })
            #expect(YubiPasskey.passkey(fromResponse: r) == YubiPasskey.passkey(secret: Self.secret, password: pw))
        }
        #expect(waits.contains { if case .touch = $0 { true } else { false } })
    }

    @Test func serial() throws {
        let key = VirtualYubiKey(secret: Self.secret)
        key.serialNumber = 0x01020304
        #expect(try YubiOTPSession(transport: key).serial() == 0x01020304)
    }

    @Test func noTouchTimesOut() throws {
        let key = VirtualYubiKey(secret: Self.secret)
        key.touchAfterPolls = nil
        let s = try YubiOTPSession(transport: key)
        #expect(throws: YubiKeyError.touchTimeout) { try s.challengeResponseSlot2([1, 2]) }
        // We stopped polling, and left the key reset.
        #expect(key.reportsRead < 400)
        #expect(key.reportsWritten.last?[7] != nil)
    }

    @Test func ourDeadlineAppliesIfTheKeyNeverGivesUp() throws {
        let key = VirtualYubiKey(secret: Self.secret)
        key.touchAfterPolls = nil; key.touchTimeoutPolls = .max
        let s = try YubiOTPSession(transport: key)
        s.touchDeadline = .seconds(2)
        #expect(throws: YubiKeyError.touchTimeout) { try s.challengeResponseSlot2([1]) }
        #expect(key.reportsRead < 60)
        #expect(key.reportsWritten.last?[7] == YubiOTP.dummyReportWrite)
    }

    @Test func cancel() throws {
        let key = VirtualYubiKey(secret: Self.secret)
        key.touchAfterPolls = nil
        let s = try YubiOTPSession(transport: key)
        var n = 0
        #expect(throws: YubiKeyError.cancelled) { try s.challengeResponseSlot2([1], cancel: { n += 1; return n > 3 }) }
        #expect(key.reportsWritten.last?[7] == YubiOTP.dummyReportWrite)
    }

    @Test func unconfiguredSlot2() throws {
        let key = VirtualYubiKey()
        let s = try YubiOTPSession(transport: key)
        #expect(!s.slot2Configured)
        #expect(throws: YubiKeyError.noResponse) { try s.challengeResponseSlot2([1]) }
    }

    @Test func oldFirmwareRefused() throws {
        let key = VirtualYubiKey(secret: Self.secret)
        key.version = (2, 1, 0)
        let s = try YubiOTPSession(transport: key)
        #expect(throws: YubiKeyError.unsupportedFirmware("2.1.0")) { try s.challengeResponseSlot2([1]) }
    }

    @Test func ioErrorsSurface() throws {
        struct Boom: Error {}
        let key = VirtualYubiKey(secret: Self.secret)
        let s = try YubiOTPSession(transport: key)
        key.failReads = Boom()
        #expect(throws: YubiKeyError.self) { try s.challengeResponseSlot2([1]) }
    }

    @Test func programSlot2ThenChallenge() throws {
        let key = VirtualYubiKey()
        let s = try YubiOTPSession(transport: key)
        let seq = key.programmingSequence
        try s.programSlot2HMAC(secret: Self.secret)
        #expect(key.programmingSequence == seq &+ 1)
        #expect(key.slot2 == .init(secret: Self.secret, lt64: true, requireTouch: true))
        #expect(s.slot2Configured)
        let r = try s.challengeResponseSlot2(YubiPasskey.challenge(for: "pw"))
        #expect(YubiPasskey.passkey(fromResponse: r) == YubiPasskey.passkey(secret: Self.secret, password: "pw"))
        #expect(throws: YubiKeyError.writeFailed) { try s.programSlot2HMAC(secret: [UInt8](repeating: 0, count: 20)) }
    }
}

@Suite struct YubiHeaderTests {
    static let sk = (100..<120).map { UInt8($0) }

    @Test func roundTripThroughFile() throws {
        var db = PasswordDatabase(name: "y")
        #expect(db.yubiSecretKey == nil)
        db.yubiSecretKey = Self.sk
        #expect(db.header.last == RawField(type: 0x12, data: Data(Self.sk)))
        let pass = YubiPasskey.passkey(secret: Self.sk, password: "two factor")
        let data = try db.fileForSaving().write(passphrase: pass)
        let back = PasswordDatabase(file: try PWSV3File.read(data, passphrase: pass))
        #expect(back.yubiSecretKey == Self.sk)
        #expect(throws: PWSError.wrongPassphrase) { try PWSV3File.read(data, passphrase: "two factor") }
        var cleared = back; cleared.yubiSecretKey = nil
        #expect(!cleared.header.contains { $0.type == 0x12 })
    }

    @Test func lastSKWinsAndOldSKIsRecognised() {
        var db = PasswordDatabase()
        let old = [UInt8](repeating: 0xfe, count: 20)
        db.header.append(RawField(type: 0x10, data: Data(old)))
        #expect(db.yubiSecretKey == old)
        db.header.append(RawField(type: 0x12, data: Data(Self.sk)))
        #expect(db.yubiSecretKey == Self.sk)
        db.yubiSecretKey = Self.sk
        #expect(!db.header.contains { $0.type == 0x10 })
        // A 20-byte password-policy field starting with hex digits isn't an SK.
        var p = PasswordDatabase()
        p.header.append(RawField(type: 0x10, data: Data("01abcdefghijklmnopqr".utf8)))
        #expect(p.yubiSecretKey == nil)
        p.header.append(RawField(type: 0x12, data: Data([1, 2, 3])))
        #expect(p.yubiSecretKey == nil)
    }
}
