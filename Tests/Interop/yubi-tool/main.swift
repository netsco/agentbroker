// yubi-tool: the Swift side of the YubiKey cross-checks. The passkey always
// goes through the full HID protocol path (YubiOTPSession talking feature
// reports to a VirtualYubiKey holding the secret), as the app does with a
// real key.
//
//   yubi-tool passkey <passphrase> <secret-hex>
//   yubi-tool create  <out.psafe3> <passphrase> <secret-hex> <title>...
//   yubi-tool dump    <file.psafe3> <passphrase> <secret-hex>
//
// Not a SwiftPM target: Tests/Interop/crosscheck.py compiles it with swiftc
// together with Sources/PasswordSafeCore.

import Foundation

func fail(_ msg: String, _ code: Int32 = 2) -> Never {
    FileHandle.standardError.write(Data((msg + "\n").utf8)); exit(code)
}

func printJSON(_ j: [String: Any]) {
    let d = try! JSONSerialization.data(withJSONObject: j, options: [.sortedKeys])
    FileHandle.standardOutput.write(d); FileHandle.standardOutput.write(Data("\n".utf8))
}

func secret(_ s: String) -> [UInt8] {
    guard let b = YubiPasskey.parseSecretKey(s) else { fail("secret must be 20 bytes of hex") }
    return b
}

func hex(_ b: [UInt8]) -> String { YubiPasskey.passkey(fromResponse: b) }

/// The passkey via the HID protocol against a software key.
func hidPasskey(_ pass: String, _ sk: [UInt8]) -> String {
    let key = VirtualYubiKey(secret: sk)
    do {
        let s = try YubiOTPSession(transport: key)
        let r = try s.challengeResponseSlot2(YubiPasskey.challenge(for: pass))
        let p = YubiPasskey.passkey(fromResponse: r)
        guard p == YubiPasskey.passkey(secret: sk, password: pass) else { fail("HID path and software derivation disagree") }
        return p
    } catch { fail("virtual key: \(error)") }
}

let a = CommandLine.arguments
guard a.count >= 2 else { fail("usage: yubi-tool passkey|create|dump …") }
switch a[1] {
case "passkey" where a.count == 4:
    let sk = secret(a[3])
    printJSON(["passkey": hidPasskey(a[2], sk), "challenge": hex(YubiPasskey.challenge(for: a[2]))])
case "create" where a.count >= 5:
    let sk = secret(a[4])
    var db = PasswordDatabase(name: "yubi")
    for t in a.dropFirst(5) { var e = Entry(title: t); e.password = "pw-" + t; db.entries.append(e) }
    db.yubiSecretKey = sk
    do {
        try db.fileForSaving().write(passphrase: hidPasskey(a[3], sk)).write(to: URL(fileURLWithPath: a[2]))
    } catch { fail("create: \(error)") }
    printJSON(["status": 0])
case "dump" where a.count == 5 || a.count == 4:
    let sk = secret(a[a.count - 1])
    do {
        let (_, db) = try DatabaseDocument.open(url: URL(fileURLWithPath: a[2]), passphrase: hidPasskey(a[3], sk), readOnly: true)
        printJSON(["status": 0, "statusName": "SUCCESS",
                   "titles": db.entries.map(\.title).sorted(),
                   "passwords": db.entries.sorted { $0.title < $1.title }.map(\.password),
                   "yubiSK": db.yubiSecretKey.map(hex) ?? NSNull()])
    } catch PWSError.wrongPassphrase {
        printJSON(["status": 1, "statusName": "WRONG_PASSWORD"])
    } catch { printJSON(["status": 2, "statusName": "\(error)"]) }
default:
    fail("bad arguments")
}
