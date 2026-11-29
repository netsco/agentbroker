// Ported from upstream src/test/TwoFishTest.cpp.
import Testing
@testable import PasswordSafeCore

private func hex(_ s: String) -> [UInt8] {
    var out = [UInt8](); var it = s.filter { !$0.isWhitespace }.makeIterator()
    while let a = it.next(), let b = it.next() { out.append(UInt8(String([a, b]), radix: 16)!) }
    return out
}

@Suite struct TwofishTests {
    @Test func knownAnswerVectors() throws {
        let tests: [(key: String, pt: String, ct: String)] = [
            ("9F589F5CF6122C32B6BFEC2F2AE8C35A", "D491DB16E7B1C39E86CB086B789F5419", "019F9809DE1711858FAAC3A3BA20FBC3"),
            ("88B2B2706B105E36B446BB6D731A1E88EFA71F788965BD44", "39DA69D6BA4997D585B6DC073CA341B2", "182B02D81497EA45F9DAACDC29193A65"),
            ("D43BB7556EA32E46F2A282B7D45B4E0D57FF739D4DC92C1BD7FC01700CC8216F", "90AFE91BB288544F2C32DC239B2635E6", "6CB4561C40BF0A9705931CB6D408E7FA"),
        ]
        for (i, t) in tests.enumerated() {
            let tf = try Twofish(key: hex(t.key))
            let ct = tf.encrypt(block: hex(t.pt))
            #expect(ct == hex(t.ct), "vector \(i)")
            #expect(tf.decrypt(block: ct) == hex(t.pt), "vector \(i)")
            // 1000x encrypt then 1000x decrypt returns to zero block
            var b = [UInt8](repeating: 0, count: 16)
            for _ in 0..<1000 { b = tf.encrypt(block: b) }
            for _ in 0..<1000 { b = tf.decrypt(block: b) }
            #expect(b == [UInt8](repeating: 0, count: 16), "vector \(i) roundtrip")
        }
    }

    @Test func variableKeyKnownAnswer() throws {
        // (bit index I, expected ciphertext) for a 256-bit key with only bit I set.
        let vectors: [(Int, String)] = [
            (1, "785229B51B515F30A1FCC88B969A4E47"), (8, "005EA3AF8AFF3DDA323148690537853C"),
            (16, "6D1B6F1409036803 4E10CF0C1E4F5744"), (24, "1329EA7551CE6C335DB924D563694058"),
            (32, "436A5D315AF443DEA9BEF8D1E817E7E0"), (40, "E09206EB6A5E8AC933BAAB46547E4CD9"),
            (52, "8FB6CA966B5ACFB180A296EA5D93711F"), (64, "13645DBEDE21FF7C79C06141AD9E4CD1"),
            (81, "0CF408A2FBDA07068BDB13A371867FCC"), (92, "B7DF971F9C3444EFCC13210292126942"),
            (129, "12C00618DA7EBA5EFA5E58D2696D891F"), (142, "7DB9ADCFA26C1E784E7F485BD0A0A52C"),
            (160, "6B35A344BD8DFD4002F5F22EA288F8E6"), (183, "F51410475B33FBD3DB2117B5C17C82D4"),
            (202, "51BE07BA8106A19CCC2005B8B3932FBF"), (219, "39AE859D255487A68093A376D358BBC2"),
            (233, "550726375ABB0F9A7C010DC4E47833F9"), (247, "88811B506D565779F09DE9BDF8702BD8"),
            (256, "85F345366155D13F8F257734D2CBD6D9"),
        ]
        for (bit, ct) in vectors {
            var key = [UInt8](repeating: 0, count: 32)
            let idx = bit - 1
            key[idx / 8] = 0x80 >> UInt8(idx % 8)
            let tf = try Twofish(key: key)
            #expect(tf.encrypt(block: [UInt8](repeating: 0, count: 16)) == hex(ct), "I=\(bit)")
        }
    }
}
