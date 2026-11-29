// The YubiKey OTP-interface HID protocol: 8-byte feature reports carrying a
// 70-byte frame (64-byte payload, command/slot, CRC, filler), with responses
// read back in 7-byte slices. Same protocol as upstream's Windows YkLib
// (src/os/windows/yubi/YkLib.cpp) and Yubico's ykcore / yubikit, which
// upstream uses on Linux and macOS (src/os/unix/PWYubi.cpp).
//
// The protocol logic lives here, behind `YubiOTPTransport`, so it can be
// tested against `VirtualYubiKey`. Only the IOKit transport lives in the app.

import Foundation

public enum YubiOTP {
    // ykdef.h
    public static let slotConfig: UInt8 = 0x01
    public static let slotConfig2: UInt8 = 0x03
    public static let slotDeviceSerial: UInt8 = 0x10
    public static let slotChalHMAC1: UInt8 = 0x30
    public static let slotChalHMAC2: UInt8 = 0x38

    public static let respItemMask: UInt8 = 0x07
    public static let respSequenceMask: UInt8 = 0x1f
    public static let respTimeoutWaitMask: UInt8 = 0x1f
    public static let respTimeoutWaitFlag: UInt8 = 0x20
    public static let respPendingFlag: UInt8 = 0x40
    public static let slotWriteFlag: UInt8 = 0x80
    /// DUMMY_REPORT_WRITE: forces an update / aborts a pending request (ykcore yk_force_key_update).
    public static let dummyReportWrite: UInt8 = 0x8f

    public static let tktflagChalResp: UInt8 = 0x40
    public static let cfgflagChalHMAC: UInt8 = 0x22
    public static let cfgflagHMACLT64: UInt8 = 0x04
    public static let cfgflagChalBtnTrig: UInt8 = 0x08
    public static let extflagSerialAPIVisible: UInt8 = 0x04

    public static let config2Valid: UInt8 = 0x02

    public static let featureReportSize = 8
    public static let featurePayloadSize = 7
    public static let slotDataSize = 64
    public static let frameSize = 70
    public static let configSize = 52
    public static let accessCodeSize = 6
    public static let crcOKResidue: UInt16 = 0xf0b8

    /// USB vendor IDs upstream's YkLib accepts (Yubico, OnlyKey, GoTrust Idem Key; FR894).
    public static let vendorIDs: [Int] = [0x1050, 0x1d50, 0x1fc9]

    /// yubikey_crc16 / CYkLib::getCrc: CRC-16/X.25 without the final complement.
    public static func crc16(_ bytes: some Sequence<UInt8>) -> UInt16 {
        var crc: UInt16 = 0xffff
        for b in bytes {
            crc ^= UInt16(b)
            for _ in 0..<8 { let j = crc & 1; crc >>= 1; if j != 0 { crc ^= 0x8408 } }
        }
        return crc
    }

    /// The 70-byte frame: payload, slot, CRC of the payload (little-endian), 3 filler bytes.
    public static func frame(slot: UInt8, payload: [UInt8]) -> [UInt8] {
        precondition(payload.count <= slotDataSize)
        var f = payload + [UInt8](repeating: 0, count: slotDataSize - payload.count)
        let crc = crc16(f)
        f.append(slot); f.append(UInt8(crc & 0xff)); f.append(UInt8(crc >> 8))
        f += [0, 0, 0]
        return f
    }

    /// The feature reports for a frame. Empty slices other than the first and
    /// last are skipped, as YkLib's rawWrite and ykcore's yk_write_to_key do.
    public static func reports(for frame: [UInt8]) -> [[UInt8]] {
        var out: [[UInt8]] = []
        let n = frame.count / featurePayloadSize
        for i in 0..<n {
            let slice = Array(frame[(i * featurePayloadSize)..<((i + 1) * featurePayloadSize)])
            if i > 0 && i < n - 1 && slice.allSatisfy({ $0 == 0 }) { continue }
            out.append(slice + [UInt8(i) | slotWriteFlag])
        }
        return out
    }

    /// The CONFIG block upstream's YubiCfgDlg::WriteYubiSK writes to slot 2:
    /// HMAC-SHA1 challenge-response, HMAC_LT64, button-triggered, serial
    /// visible over the API, with the 20-byte secret in key[16] + uid[0..<4]
    /// (CYkLib::setKey160). The CRC is the complement, little-endian.
    public static func hmacConfig(secret: [UInt8]) -> [UInt8] {
        precondition(secret.count == 20)
        var c = [UInt8](repeating: 0, count: configSize)
        // fixed[16] uid[6] key[16] accCode[6] fixedSize extFlags tktFlags cfgFlags rfu[2] crc[2]
        for i in 0..<16 { c[22 + i] = secret[i] }        // key
        for i in 0..<4 { c[16 + i] = secret[16 + i] }    // uid[0..<4]
        c[45] = extflagSerialAPIVisible
        c[46] = tktflagChalResp
        c[47] = cfgflagChalHMAC | cfgflagHMACLT64 | cfgflagChalBtnTrig
        let crc = ~crc16(c[0..<(configSize - 2)])
        c[50] = UInt8(crc & 0xff); c[51] = UInt8(crc >> 8)
        return c
    }
}

/// One feature-report transport to a single YubiKey OTP interface.
public protocol YubiOTPTransport: AnyObject {
    /// Reads the 8-byte feature report.
    func getReport() throws -> [UInt8]
    /// Writes an 8-byte feature report.
    func setReport(_ report: [UInt8]) throws
    /// Waits between polls. Tests pass a no-op.
    func pause(milliseconds: Int)
}

public enum YubiKeyError: Error, Equatable, Sendable, LocalizedError {
    case noDevice
    case moreThanOne
    case notPermitted
    case unsupportedFirmware(String)
    /// The key wanted a touch and none came (the key gave up, or we did).
    case touchTimeout
    case cancelled
    /// The key returned no data: typically slot 2 isn't configured for challenge-response.
    case noResponse
    case notReady
    case badResponse(String)
    case writeFailed
    case io(String)

    public var errorDescription: String? {
        switch self {
        case .noDevice: "Insert your YubiKey"
        case .moreThanOne: "More than one YubiKey is inserted. Remove all but one."
        case .notPermitted: "Password Safe isn't allowed to talk to the YubiKey. Allow it in System Settings › Privacy & Security › Input Monitoring, then try again."
        case .unsupportedFirmware(let v): "YubiKey firmware version unsupported (\(v); 2.2 or later is needed)"
        case .touchTimeout: "Timeout - please try again"
        case .cancelled: "Cancelled"
        case .noResponse: "Error: Unconfigured YubiKey?"
        case .notReady: "The YubiKey is busy. Please try again."
        case .badResponse: "Error: Bad response from YubiKey"
        case .writeFailed: "Failed to update YubiKey"
        case .io(let s): s
        }
    }
}

/// Progress while waiting on the key.
public enum YubiKeyWait: Equatable, Sendable {
    case processing
    /// The key wants a touch; `secondsLeft` is what the key reports (0 if it doesn't say).
    case touch(secondsLeft: Int)
}

/// The YubiKey OTP protocol over a transport. Not thread-safe: use from one thread.
public final class YubiOTPSession {
    public let transport: YubiOTPTransport
    public private(set) var version: (major: Int, minor: Int, build: Int)
    public private(set) var touchLevel: UInt16

    /// Hard limit on any operation waiting for a touch. The key itself gives
    /// up after its challenge timeout (15 s by default).
    public var touchDeadline: Duration = .seconds(30)
    /// Limit for operations that don't need a touch.
    public var shortDeadline: Duration = .seconds(3)

    public init(transport: YubiOTPTransport) throws(YubiKeyError) {
        self.transport = transport
        let r = try Self.get(transport)
        version = (Int(r[1]), Int(r[2]), Int(r[3]))
        touchLevel = UInt16(r[5]) | (UInt16(r[6]) << 8)
    }

    public var versionString: String { "\(version.major).\(version.minor).\(version.build)" }
    /// Password Safe needs firmware 2.2 or later (challenge-response).
    public var supportsChallengeResponse: Bool { version.major > 2 || (version.major == 2 && version.minor >= 2) }
    public var slot2Configured: Bool { (version.major > 2 || (version.major == 2 && version.minor >= 1)) && touchLevel & UInt16(YubiOTP.config2Valid) != 0 }

    private static func get(_ t: YubiOTPTransport) throws(YubiKeyError) -> [UInt8] {
        let r: [UInt8]
        do { r = try t.getReport() } catch let e as YubiKeyError { throw e } catch { throw .io(String(describing: error)) }
        guard r.count == YubiOTP.featureReportSize else { throw .badResponse("feature report size \(r.count)") }
        return r
    }
    private func get() throws(YubiKeyError) -> [UInt8] { try Self.get(transport) }
    private func set(_ r: [UInt8]) throws(YubiKeyError) {
        do { try transport.setReport(r) } catch let e as YubiKeyError { throw e } catch { throw .io(String(describing: error)) }
    }

    private func requireFirmware() throws(YubiKeyError) {
        guard supportsChallengeResponse else { throw .unsupportedFirmware(versionString) }
    }

    /// Aborts a pending request and resets the key's read state.
    public func reset() {
        var r = [UInt8](repeating: 0, count: YubiOTP.featureReportSize)
        r[7] = YubiOTP.dummyReportWrite
        try? set(r)
    }

    private func awaitReadyToWrite() throws(YubiKeyError) {
        for _ in 0..<20 {
            if try get()[7] & YubiOTP.slotWriteFlag == 0 { return }
            transport.pause(milliseconds: 50)
        }
        throw .notReady
    }

    /// Sends a frame, returning the programming sequence number from before.
    private func send(slot: UInt8, payload: [UInt8]) throws(YubiKeyError) -> UInt8 {
        var status = try get()
        if status[7] != 0 {
            // Something is pending (an earlier request left behind): abort it once.
            reset(); transport.pause(milliseconds: 20)
            status = try get()
            if status[7] & YubiOTP.slotWriteFlag != 0 { throw .notReady }
        }
        let seq = status[4]
        var frame = YubiOTP.frame(slot: slot, payload: payload)
        defer { frame.wipe() }
        for var report in YubiOTP.reports(for: frame) {
            try awaitReadyToWrite()
            try set(report)
            report.wipe()
        }
        return seq
    }

    /// Reads a response (`expected` data bytes + CRC), or nil for a
    /// status-only command whose programming sequence moved on.
    private func readResponse(previousSeq: UInt8, expected: Int?, deadline: Duration,
                              cancel: () -> Bool, wait: (YubiKeyWait) -> Void) throws(YubiKeyError) -> [UInt8]? {
        let clock = ContinuousClock()
        let start = clock.now
        var waited = 0 // ms, counted from pauses so a virtual transport needs no real time
        var response: [UInt8] = []
        var seq: UInt8 = 0
        var needsTouch = false
        var lastWait: YubiKeyWait?
        var zeroPolls = 0
        let maxBytes = 8 * YubiOTP.featurePayloadSize
        defer { response.wipe() }

        while true {
            let r = try get()
            let flags = r[7]
            if flags & YubiOTP.respPendingFlag != 0 {
                let s = flags & YubiOTP.respSequenceMask
                if s == seq && response.count < maxBytes {
                    response += r[0..<YubiOTP.featurePayloadSize]; seq += 1
                } else if s == 0 && !response.isEmpty {
                    reset()
                    return try finish(response, expected)
                } else if response.count >= maxBytes {
                    reset(); throw .badResponse("response too long")
                }
                if let e = expected, response.count >= e + 2, response.count >= ((e + 2 + 6) / 7) * 7 {
                    // Got everything we need; don't depend on the wrap-around.
                    reset()
                    return try finish(response, expected)
                }
            } else if flags == 0 {
                if !response.isEmpty { throw .badResponse("incomplete transfer") }
                if expected == nil {
                    if r[4] == previousSeq &+ 1 || (r[4] == 0 && previousSeq > 0 && r[5] & 0x03 == 0) { return nil }
                    // Some firmware reports the old status for a moment after the last slice.
                    zeroPolls += 1
                    if zeroPolls > 25 { throw .writeFailed }
                    transport.pause(milliseconds: 20); waited += 20
                } else {
                    if needsTouch { throw .touchTimeout }
                    // Before the key starts processing, the status may read 0 briefly.
                    zeroPolls += 1
                    if zeroPolls > 10 { throw .noResponse }
                    transport.pause(milliseconds: 20); waited += 20
                }
            } else {
                zeroPolls = 0
                let w: YubiKeyWait
                if flags & YubiOTP.respTimeoutWaitFlag != 0 {
                    needsTouch = true
                    w = .touch(secondsLeft: Int(flags & YubiOTP.respTimeoutWaitMask))
                    transport.pause(milliseconds: 100); waited += 100
                } else {
                    w = .processing
                    transport.pause(milliseconds: 20); waited += 20
                }
                if w != lastWait { lastWait = w; wait(w) }
            }
            if cancel() { reset(); throw .cancelled }
            let limitMS = Int(deadline.components.seconds * 1000)
            if waited > limitMS || clock.now - start > deadline {
                reset(); throw needsTouch ? .touchTimeout : .noResponse
            }
        }
    }

    private func finish(_ response: [UInt8], _ expected: Int?) throws(YubiKeyError) -> [UInt8] {
        guard let e = expected else { return [] }
        guard response.count >= e + 2 else { throw .badResponse("response too short") }
        guard YubiOTP.crc16(response[0..<(e + 2)]) == YubiOTP.crcOKResidue else { throw .badResponse("CRC") }
        return Array(response[0..<e])
    }

    // MARK: Operations

    /// SLOT_DEVICE_SERIAL: the serial number (big-endian u32).
    public func serial() throws(YubiKeyError) -> UInt32 {
        try requireFirmware()
        let seq = try send(slot: YubiOTP.slotDeviceSerial, payload: [])
        guard let r = try readResponse(previousSeq: seq, expected: 4, deadline: shortDeadline, cancel: { false }, wait: { _ in }), r.count == 4 else {
            throw .badResponse("serial")
        }
        return (UInt32(r[0]) << 24) | (UInt32(r[1]) << 16) | (UInt32(r[2]) << 8) | UInt32(r[3])
    }

    /// HMAC-SHA1 challenge-response on slot 2. `challenge` is sent in a
    /// zeroed 64-byte payload, exactly as upstream does.
    public func challengeResponseSlot2(_ challenge: [UInt8], cancel: () -> Bool = { false },
                                       wait: (YubiKeyWait) -> Void = { _ in }) throws(YubiKeyError) -> [UInt8] {
        try requireFirmware()
        guard challenge.count <= YubiOTP.slotDataSize else { throw .badResponse("challenge too long") }
        let seq = try send(slot: YubiOTP.slotChalHMAC2, payload: challenge)
        guard let r = try readResponse(previousSeq: seq, expected: YubiPasskey.responseLength, deadline: touchDeadline,
                                       cancel: cancel, wait: wait), r.count == YubiPasskey.responseLength else {
            throw .noResponse
        }
        return r
    }

    /// Programs slot 2 for HMAC-SHA1 challenge-response with `secret`, as
    /// upstream's YubiCfgDlg::WriteYubiSK. No access code. This overwrites
    /// whatever slot 2 held.
    public func programSlot2HMAC(secret: [UInt8]) throws(YubiKeyError) {
        try requireFirmware()
        guard secret.count == 20, secret.contains(where: { $0 != 0 }) else { throw .writeFailed }
        var cfg = YubiOTP.hmacConfig(secret: secret)
        // Never send an all-zero config: the key would treat it as "erase slot".
        guard cfg.contains(where: { $0 != 0 }) else { throw .writeFailed }
        var payload = cfg + [UInt8](repeating: 0, count: YubiOTP.accessCodeSize)
        defer { cfg.wipe(); payload.wipe() }
        let seq = try send(slot: YubiOTP.slotConfig2, payload: payload)
        _ = try readResponse(previousSeq: seq, expected: nil, deadline: shortDeadline, cancel: { false }, wait: { _ in })
        let r = try get()
        touchLevel = UInt16(r[5]) | (UInt16(r[6]) << 8)
    }
}
