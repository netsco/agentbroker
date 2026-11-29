import Foundation
import IOKit
import IOKit.hid
import PasswordSafeCore

// YubiKey hardware access over USB HID (IOKit). The OTP interface is a HID
// keyboard; the protocol (feature reports, frames, CRCs, touch polling) is
// in PasswordSafeCore's YubiOTPSession. Everything here runs on one serial
// background queue, never on the main thread.
//
// Not testable without a key. Defensive by design: every wait is bounded
// (YubiOTPSession's deadlines), operations can be cancelled, and the device
// is closed after each operation.

nonisolated final class YubiHIDTransport: YubiOTPTransport {
    private let device: IOHIDDevice

    init(device: IOHIDDevice) throws(YubiKeyError) {
        self.device = device
        let r = IOHIDDeviceOpen(device, IOOptionBits(kIOHIDOptionsTypeNone))
        if r == kIOReturnNotPermitted { throw .notPermitted }
        guard r == kIOReturnSuccess else { throw .io(String(format: "Couldn't open the YubiKey (IOKit error 0x%08x)", r)) }
    }

    deinit { IOHIDDeviceClose(device, IOOptionBits(kIOHIDOptionsTypeNone)) }

    func getReport() throws -> [UInt8] {
        var buf = [UInt8](repeating: 0, count: YubiOTP.featureReportSize)
        var len = CFIndex(buf.count)
        let r = IOHIDDeviceGetReport(device, kIOHIDReportTypeFeature, 0, &buf, &len)
        if r == kIOReturnNotPermitted { throw YubiKeyError.notPermitted }
        guard r == kIOReturnSuccess else { throw YubiKeyError.io(String(format: "YubiKey read failed (IOKit error 0x%08x)", r)) }
        guard len == YubiOTP.featureReportSize else { throw YubiKeyError.badResponse("report length \(len)") }
        return buf
    }

    func setReport(_ report: [UInt8]) throws {
        precondition(report.count == YubiOTP.featureReportSize)
        let r = report.withUnsafeBufferPointer {
            IOHIDDeviceSetReport(device, kIOHIDReportTypeFeature, 0, $0.baseAddress!, CFIndex(report.count))
        }
        if r == kIOReturnNotPermitted { throw YubiKeyError.notPermitted }
        guard r == kIOReturnSuccess else { throw YubiKeyError.io(String(format: "YubiKey write failed (IOKit error 0x%08x)", r)) }
    }

    func pause(milliseconds: Int) { usleep(useconds_t(max(1, milliseconds) * 1000)) }
}

/// A cancellation flag shared between the UI and the HID queue.
nonisolated final class YubiCancelToken: @unchecked Sendable {
    private let lock = NSLock()
    private var flag = false
    func cancel() { lock.lock(); flag = true; lock.unlock() }
    var isCancelled: Bool { lock.lock(); defer { lock.unlock() }; return flag }
}

/// Synchronous hardware operations. Call only on `YubiKeyHardware.queue`.
nonisolated enum YubiKeyHardware {
    static let queue = DispatchQueue(label: "org.pwsafe.mac.yubikey", qos: .userInitiated)

    static let fidoUsagePage = 0xf1d0, fidoUsage = 0x01

    /// The HID interfaces of one physical key, in the order to try them.
    /// As ykcore_osx.c does, the FIDO interface comes first: macOS asks the
    /// user for Input Monitoring permission before an app may open a
    /// keyboard, but not a FIDO device. The keyboard (OTP) interface is the
    /// fallback.
    struct Key { var interfaces: [IOHIDDevice] }

    /// Attached keys from the vendors upstream accepts (CYkLib::enumPorts),
    /// grouped by USB location. Enumerating doesn't open anything, so it
    /// needs no permission.
    static func keys() -> [Key] {
        let m = IOHIDManagerCreate(kCFAllocatorDefault, IOOptionBits(kIOHIDOptionsTypeNone))
        let matching: [[String: Any]] = YubiOTP.vendorIDs.flatMap { v -> [[String: Any]] in [
            [kIOHIDVendorIDKey: v, kIOHIDPrimaryUsagePageKey: fidoUsagePage, kIOHIDPrimaryUsageKey: fidoUsage],
            [kIOHIDVendorIDKey: v, kIOHIDPrimaryUsagePageKey: kHIDPage_GenericDesktop, kIOHIDPrimaryUsageKey: kHIDUsage_GD_Keyboard],
        ] }
        IOHIDManagerSetDeviceMatchingMultiple(m, matching as CFArray)
        guard let set = IOHIDManagerCopyDevices(m) else { return [] }
        let all = (set as NSSet).allObjects.map { $0 as! IOHIDDevice }
        func int(_ d: IOHIDDevice, _ k: String) -> Int { (IOHIDDeviceGetProperty(d, k as CFString) as? NSNumber)?.intValue ?? 0 }
        var byLocation: [Int: [IOHIDDevice]] = [:]
        for d in all { byLocation[int(d, kIOHIDLocationIDKey), default: []].append(d) }
        // Only keys with a keyboard (OTP) interface count, as in upstream's
        // enumPorts: a FIDO-only security key can't do challenge-response.
        let kbd = kIOHIDPrimaryUsagePageKey
        return byLocation.keys.sorted().filter { loc in
            byLocation[loc]!.contains { int($0, kbd) == kHIDPage_GenericDesktop }
        }.map { loc in
            Key(interfaces: byLocation[loc]!.sorted {
                int($0, kIOHIDPrimaryUsagePageKey) == fidoUsagePage && int($1, kIOHIDPrimaryUsagePageKey) != fidoUsagePage
            })
        }
    }

    /// Number of keys present. Upstream works only with exactly one (CYkLib::enumPorts() == 1).
    static func count() -> Int { keys().count }

    /// Opens the one inserted key and runs `body` on a protocol session.
    static func withSession<T>(_ body: (YubiOTPSession) throws(YubiKeyError) -> T) throws(YubiKeyError) -> T {
        let k = keys()
        guard !k.isEmpty else { throw .noDevice }
        guard k.count == 1 else { throw .moreThanOne }
        var lastError = YubiKeyError.noDevice
        for d in k[0].interfaces {
            let s: YubiOTPSession
            do {
                let t = try YubiHIDTransport(device: d)
                s = try YubiOTPSession(transport: t)
                // An interface that doesn't speak the OTP protocol may still
                // return 8 bytes; only accept a plausible status.
                guard s.supportsChallengeResponse, s.version.major < 100 else {
                    lastError = .unsupportedFirmware(s.versionString); continue
                }
            } catch {
                lastError = error; continue // try the next interface
            }
            return try body(s)
        }
        throw lastError
    }
}

/// Main-actor façade: each call runs on the HID queue and completes on the main thread.
@MainActor
enum YubiKeyDevice {
    struct Info: Sendable { var serial: UInt32?; var firmware: String; var slot2Configured: Bool }

    private static func run<T: Sendable>(_ work: @escaping @Sendable () throws(YubiKeyError) -> T) async -> Result<T, YubiKeyError> {
        await withCheckedContinuation { (c: CheckedContinuation<Result<T, YubiKeyError>, Never>) in
            YubiKeyHardware.queue.async {
                do { c.resume(returning: .success(try work())) }
                catch let e as YubiKeyError { c.resume(returning: .failure(e)) }
                catch { c.resume(returning: .failure(.io(String(describing: error)))) }
            }
        }
    }

    static func count() async -> Int {
        (try? await run { YubiKeyHardware.count() }.get()) ?? 0
    }

    static func info() async -> Result<Info, YubiKeyError> {
        await run { () throws(YubiKeyError) -> Info in
            try YubiKeyHardware.withSession { (s) throws(YubiKeyError) -> Info in
                let serial = try? s.serial()
                return Info(serial: serial, firmware: s.versionString, slot2Configured: s.slot2Configured)
            }
        }
    }

    /// Challenge-response for a master password: returns the passkey
    /// (upstream's Bin2Hex of the slot 2 HMAC-SHA1 response).
    static func passkey(for password: String, cancel: YubiCancelToken,
                        progress: @escaping @MainActor (YubiKeyWait) -> Void) async -> Result<String, YubiKeyError> {
        var challenge = YubiPasskey.challenge(for: password)
        defer { challenge.wipeBytes() }
        let chal = challenge
        return await run { () throws(YubiKeyError) -> String in
            try YubiKeyHardware.withSession { (s) throws(YubiKeyError) -> String in
                var r = try s.challengeResponseSlot2(chal, cancel: { cancel.isCancelled }, wait: { w in
                    DispatchQueue.main.async { MainActor.assumeIsolated { progress(w) } }
                })
                defer { r.wipeBytes() }
                return YubiPasskey.passkey(fromResponse: r)
            }
        }
    }

    /// Programs slot 2 with `secret` (YubiCfgDlg::WriteYubiSK).
    static func programSlot2(secret: [UInt8]) async -> Result<Void, YubiKeyError> {
        await run { () throws(YubiKeyError) -> Void in
            try YubiKeyHardware.withSession { (s) throws(YubiKeyError) -> Void in try s.programSlot2HMAC(secret: secret) }
        }
    }
}

nonisolated extension Array where Element == UInt8 {
    /// Best-effort zeroing (the core's `wipe()` is internal).
    mutating func wipeBytes() { for i in indices { self[i] = 0 } }
}
