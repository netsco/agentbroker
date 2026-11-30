// A software YubiKey for tests: emulates the OTP interface at the
// feature-report level (frames, CRCs, slices, touch wait, programming
// sequence), with slot 2 HMAC-SHA1 challenge-response as the firmware does
// it, including HMAC_LT64 length detection.

import Foundation

public final class VirtualYubiKey: YubiOTPTransport {
    public struct Slot2: Equatable {
        public var secret: [UInt8]
        public var lt64: Bool
        public var requireTouch: Bool
    }

    public var version: (UInt8, UInt8, UInt8) = (5, 4, 3)
    public var serialNumber: UInt32 = 12_345_678
    public private(set) var slot2: Slot2?
    public private(set) var programmingSequence: UInt8 = 1
    /// How many status polls before the user "touches" the key; nil = never
    /// (the key then times out after `touchTimeoutPolls`).
    public var touchAfterPolls: Int? = 3
    public var touchTimeoutPolls = 150
    /// Number of reports read and written, for tests.
    public private(set) var reportsRead = 0
    public private(set) var reportsWritten: [[UInt8]] = []
    /// Fails every getReport with this error, to simulate I/O errors.
    public var failReads: Error?

    private var frame = [UInt8](repeating: 0, count: YubiOTP.frameSize)
    private var response: [UInt8]?   // data + CRC, padded to whole slices
    private var responseIndex = 0
    private var pendingTouch: (() -> [UInt8]?)?
    private var touchPolls = 0

    public init(secret: [UInt8]? = nil, requireTouch: Bool = true) {
        if let secret { slot2 = Slot2(secret: secret, lt64: true, requireTouch: requireTouch) }
    }

    public func pause(milliseconds: Int) {}

    private var status: [UInt8] {
        let touch: UInt8 = (programmingSequence > 0 ? 0x01 : 0) | (slot2 != nil ? YubiOTP.config2Valid : 0) | (slot2?.requireTouch == true ? 0x08 : 0)
        return [0, version.0, version.1, version.2, programmingSequence, touch, 0]
    }

    public func getReport() throws -> [UInt8] {
        reportsRead += 1
        if let e = failReads { throw e }
        if let t = pendingTouch {
            touchPolls += 1
            if let after = touchAfterPolls, touchPolls > after {
                pendingTouch = nil
                startResponse(t())
            } else if touchPolls > touchTimeoutPolls {
                pendingTouch = nil
                return status + [0]
            } else {
                let left = UInt8(max(0, 15 - touchPolls / 10))
                return status + [YubiOTP.respTimeoutWaitFlag | left]
            }
        }
        if let r = response {
            let n = r.count / YubiOTP.featurePayloadSize
            let i = responseIndex % n
            // After the last slice the sequence wraps to 0, as ykcore expects.
            let seq = responseIndex >= n ? 0 : i
            responseIndex += 1
            return Array(r[(seq * 7)..<(seq * 7 + 7)]) + [YubiOTP.respPendingFlag | UInt8(seq)]
        }
        return status + [0]
    }

    public func setReport(_ report: [UInt8]) throws {
        precondition(report.count == YubiOTP.featureReportSize)
        reportsWritten.append(report)
        let flags = report[7]
        if flags == YubiOTP.dummyReportWrite || flags == 0xff {
            response = nil; responseIndex = 0; pendingTouch = nil; return
        }
        guard flags & YubiOTP.slotWriteFlag != 0 else { return }
        let seq = Int(flags & 0x7f)
        guard seq < YubiOTP.frameSize / YubiOTP.featurePayloadSize else { return }
        if seq == 0 { frame = [UInt8](repeating: 0, count: YubiOTP.frameSize); response = nil; pendingTouch = nil }
        for i in 0..<7 { frame[seq * 7 + i] = report[i] }
        if seq == YubiOTP.frameSize / YubiOTP.featurePayloadSize - 1 { process() }
    }

    private func startResponse(_ data: [UInt8]?) {
        guard let data else { response = nil; return }
        let crc = ~YubiOTP.crc16(data)
        var r = data + [UInt8(crc & 0xff), UInt8(crc >> 8)]
        while r.count % 7 != 0 { r.append(0) }
        response = r; responseIndex = 0
    }

    private func process() {
        let payload = Array(frame[0..<64])
        let slot = frame[64]
        let crc = UInt16(frame[65]) | (UInt16(frame[66]) << 8)
        guard crc == YubiOTP.crc16(payload) else { return } // corrupt frame: ignored
        switch slot {
        case YubiOTP.slotDeviceSerial:
            let s = serialNumber
            startResponse([UInt8(s >> 24), UInt8((s >> 16) & 0xff), UInt8((s >> 8) & 0xff), UInt8(s & 0xff)])
        case YubiOTP.slotChalHMAC2:
            guard let s2 = slot2 else { return } // unconfigured: no response
            let compute: () -> [UInt8]? = {
                YubiPasskey.hmacSHA1(key: s2.secret, message: YubiPasskey.deviceMessage(payload: payload, lt64: s2.lt64))
            }
            if s2.requireTouch { pendingTouch = compute; touchPolls = 0 } else { startResponse(compute()) }
        case YubiOTP.slotConfig2:
            let cfg = Array(payload[0..<YubiOTP.configSize])
            guard YubiOTP.crc16(cfg) == YubiOTP.crcOKResidue else { return } // rejected: sequence unchanged
            if cfg.allSatisfy({ $0 == 0 }) { slot2 = nil; programmingSequence &+= 1; return }
            let key = Array(cfg[22..<38]) + Array(cfg[16..<20])
            let cfgFlags = cfg[47]
            guard cfg[46] & YubiOTP.tktflagChalResp != 0, cfgFlags & YubiOTP.cfgflagChalHMAC == YubiOTP.cfgflagChalHMAC else { return }
            slot2 = Slot2(secret: key, lt64: cfgFlags & YubiOTP.cfgflagHMACLT64 != 0,
                          requireTouch: cfgFlags & YubiOTP.cfgflagChalBtnTrig != 0)
            programmingSequence &+= 1
        default:
            return
        }
    }
}
