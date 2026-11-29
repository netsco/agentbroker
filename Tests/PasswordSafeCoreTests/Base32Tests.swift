// Ported from upstream src/test/Base32Test.cpp.
//
// Upstream tests Chromium's unpadded base32_encode/base32_decode; here the
// same vectors go through Base32.encode/decode, both padded (RFC 4648) and
// unpadded (as upstream strips the padding).
import Testing
@testable import PasswordSafeCore

private let base32Vectors: [(plain: String, encoded: String)] = [
        ("", ""),
        ("f", "MY======"),
        ("fo", "MZXQ===="),
        ("foo", "MZXW6==="),
        ("foob", "MZXW6YQ="),
        ("fooba", "MZXW6YTB"),
        ("foobar", "MZXW6YTBOI======"),
        ("T", "KQ======"),
        ("Th", "KRUA===="),
        ("The", "KRUGK==="),
        ("The ", "KRUGKIA="),
        ("The q", "KRUGKIDR"),
        ("The qu", "KRUGKIDROU======"),
        ("The qui", "KRUGKIDROVUQ===="),
        ("The quic", "KRUGKIDROVUWG==="),
        ("The quick", "KRUGKIDROVUWG2Y="),
        ("The quick ", "KRUGKIDROVUWG2ZA"),
        ("The quick b", "KRUGKIDROVUWG2ZAMI======"),
        ("The quick br", "KRUGKIDROVUWG2ZAMJZA===="),
        ("The quick bro", "KRUGKIDROVUWG2ZAMJZG6==="),
        ("The quick brow", "KRUGKIDROVUWG2ZAMJZG65Y="),
        ("The quick brown", "KRUGKIDROVUWG2ZAMJZG653O"),
        ("The quick brown ", "KRUGKIDROVUWG2ZAMJZG653OEA======"),
        ("The quick brown f", "KRUGKIDROVUWG2ZAMJZG653OEBTA===="),
        ("The quick brown fo", "KRUGKIDROVUWG2ZAMJZG653OEBTG6==="),
        ("The quick brown fox", "KRUGKIDROVUWG2ZAMJZG653OEBTG66A="),
        ("The quick brown fox ", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BA"),
        ("The quick brown fox j", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANI======"),
        ("The quick brown fox ju", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2Q===="),
        ("The quick brown fox jum", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W2==="),
        ("The quick brown fox jump", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24A="),
        ("The quick brown fox jumps", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DT"),
        ("The quick brown fox jumps ", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEA======"),
        ("The quick brown fox jumps o", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXQ===="),
        ("The quick brown fox jumps ov", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXM==="),
        ("The quick brown fox jumps ove", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZI="),
        ("The quick brown fox jumps over", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLS"),
        ("The quick brown fox jumps over ", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEA======"),
        ("The quick brown fox jumps over t", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2A===="),
        ("The quick brown fox jumps over th", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQ==="),
        ("The quick brown fox jumps over the", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZI="),
        ("The quick brown fox jumps over the ", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJA"),
        ("The quick brown fox jumps over the l", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANQ======"),
        ("The quick brown fox jumps over the la", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQQ===="),
        ("The quick brown fox jumps over the laz", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU==="),
        ("The quick brown fox jumps over the lazy", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6I="),
        ("The quick brown fox jumps over the lazy ", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JA"),
        ("The quick brown fox jumps over the lazy d", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMQ======"),
        ("The quick brown fox jumps over the lazy do", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXQ===="),
        ("The quick brown fox jumps over the lazy dog", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWO==="),
        ("The quick brown fox jumps over the lazy dog ", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIA="),
        ("The quick brown fox jumps over the lazy dog 1", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBR"),
        ("The quick brown fox jumps over the lazy dog 12", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGI======"),
        ("The quick brown fox jumps over the lazy dog 123", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZQ===="),
        ("The quick brown fox jumps over the lazy dog 1234", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTI==="),
        ("The quick brown fox jumps over the lazy dog 12345", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINI="),
        ("The quick brown fox jumps over the lazy dog 123456", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJW"),
        ("The quick brown fox jumps over the lazy dog 1234567", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG4======"),
        ("The quick brown fox jumps over the lazy dog 12345679", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44Q===="),
        ("The quick brown fox jumps over the lazy dog 123456790", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44TA==="),
        ("The quick brown fox jumps over the lazy dog 123456790 ", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44TAIA="),
        ("The quick brown fox jumps over the lazy dog 123456790 t", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44TAIDU"),
        ("The quick brown fox jumps over the lazy dog 123456790 ti", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44TAIDUNE======"),
        ("The quick brown fox jumps over the lazy dog 123456790 tim", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44TAIDUNFWQ===="),
        ("The quick brown fox jumps over the lazy dog 123456790 time", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44TAIDUNFWWK==="),
        ("The quick brown fox jumps over the lazy dog 123456790 times", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44TAIDUNFWWK4Y="),
        ("The quick brown fox jumps over the lazy dog 123456790 times.", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44TAIDUNFWWK4ZO"),
        ("The quick brown fox jumps over the lazy dog 123456790 times. ", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44TAIDUNFWWK4ZOEA======"),
        ("The quick brown fox jumps over the lazy dog 123456790 times. \u{1}", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44TAIDUNFWWK4ZOEAAQ===="),
        ("The quick brown fox jumps over the lazy dog 123456790 times. \u{1}\u{2}", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44TAIDUNFWWK4ZOEAAQE==="),
        ("The quick brown fox jumps over the lazy dog 123456790 times. \u{1}\u{2}\u{7}", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44TAIDUNFWWK4ZOEAAQEBY="),
        ("The quick brown fox jumps over the lazy dog 123456790 times. \u{1}\u{2}\u{7}\u{0}", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44TAIDUNFWWK4ZOEAAQEBYA"),
        ("The quick brown fox jumps over the lazy dog 123456790 times. \u{1}\u{2}\u{7}\u{0} ", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44TAIDUNFWWK4ZOEAAQEBYAEA======"),
        ("The quick brown fox jumps over the lazy dog 123456790 times. \u{1}\u{2}\u{7}\u{0} H", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44TAIDUNFWWK4ZOEAAQEBYAEBEA===="),
        ("The quick brown fox jumps over the lazy dog 123456790 times. \u{1}\u{2}\u{7}\u{0} He", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44TAIDUNFWWK4ZOEAAQEBYAEBEGK==="),
        ("The quick brown fox jumps over the lazy dog 123456790 times. \u{1}\u{2}\u{7}\u{0} Hel", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44TAIDUNFWWK4ZOEAAQEBYAEBEGK3A="),
        ("The quick brown fox jumps over the lazy dog 123456790 times. \u{1}\u{2}\u{7}\u{0} Hell", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44TAIDUNFWWK4ZOEAAQEBYAEBEGK3DM"),
        ("The quick brown fox jumps over the lazy dog 123456790 times. \u{1}\u{2}\u{7}\u{0} Hello", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44TAIDUNFWWK4ZOEAAQEBYAEBEGK3DMN4======"),
        ("The quick brown fox jumps over the lazy dog 123456790 times. \u{1}\u{2}\u{7}\u{0} Hello ", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44TAIDUNFWWK4ZOEAAQEBYAEBEGK3DMN4QA===="),
        ("The quick brown fox jumps over the lazy dog 123456790 times. \u{1}\u{2}\u{7}\u{0} Hello B", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44TAIDUNFWWK4ZOEAAQEBYAEBEGK3DMN4QEE==="),
        ("The quick brown fox jumps over the lazy dog 123456790 times. \u{1}\u{2}\u{7}\u{0} Hello Ba", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44TAIDUNFWWK4ZOEAAQEBYAEBEGK3DMN4QEEYI="),
        ("The quick brown fox jumps over the lazy dog 123456790 times. \u{1}\u{2}\u{7}\u{0} Hello Bas", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44TAIDUNFWWK4ZOEAAQEBYAEBEGK3DMN4QEEYLT"),
        ("The quick brown fox jumps over the lazy dog 123456790 times. \u{1}\u{2}\u{7}\u{0} Hello Base", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44TAIDUNFWWK4ZOEAAQEBYAEBEGK3DMN4QEEYLTMU======"),
        ("The quick brown fox jumps over the lazy dog 123456790 times. \u{1}\u{2}\u{7}\u{0} Hello Base3", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44TAIDUNFWWK4ZOEAAQEBYAEBEGK3DMN4QEEYLTMUZQ===="),
        ("The quick brown fox jumps over the lazy dog 123456790 times. \u{1}\u{2}\u{7}\u{0} Hello Base32", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44TAIDUNFWWK4ZOEAAQEBYAEBEGK3DMN4QEEYLTMUZTE==="),
        ("The quick brown fox jumps over the lazy dog 123456790 times. \u{1}\u{2}\u{7}\u{0} Hello Base32 ", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44TAIDUNFWWK4ZOEAAQEBYAEBEGK3DMN4QEEYLTMUZTEIA="),
        ("The quick brown fox jumps over the lazy dog 123456790 times. \u{1}\u{2}\u{7}\u{0} Hello Base32 W", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44TAIDUNFWWK4ZOEAAQEBYAEBEGK3DMN4QEEYLTMUZTEICX"),
        ("The quick brown fox jumps over the lazy dog 123456790 times. \u{1}\u{2}\u{7}\u{0} Hello Base32 Wo", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44TAIDUNFWWK4ZOEAAQEBYAEBEGK3DMN4QEEYLTMUZTEICXN4======"),
        ("The quick brown fox jumps over the lazy dog 123456790 times. \u{1}\u{2}\u{7}\u{0} Hello Base32 Wor", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44TAIDUNFWWK4ZOEAAQEBYAEBEGK3DMN4QEEYLTMUZTEICXN5ZA===="),
        ("The quick brown fox jumps over the lazy dog 123456790 times. \u{1}\u{2}\u{7}\u{0} Hello Base32 Worl", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44TAIDUNFWWK4ZOEAAQEBYAEBEGK3DMN4QEEYLTMUZTEICXN5ZGY==="),
        ("The quick brown fox jumps over the lazy dog 123456790 times. \u{1}\u{2}\u{7}\u{0} Hello Base32 World", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44TAIDUNFWWK4ZOEAAQEBYAEBEGK3DMN4QEEYLTMUZTEICXN5ZGYZA="),
        ("The quick brown fox jumps over the lazy dog 123456790 times. \u{1}\u{2}\u{7}\u{0} Hello Base32 World.", "KRUGKIDROVUWG2ZAMJZG653OEBTG66BANJ2W24DTEBXXMZLSEB2GQZJANRQXU6JAMRXWOIBRGIZTINJWG44TAIDUNFWWK4ZOEAAQEBYAEBEGK3DMN4QEEYLTMUZTEICXN5ZGYZBO"),
]

private func bytes(_ s: String) -> [UInt8] {
    // Every vector is ASCII (with a few control characters and an embedded NUL).
    s.unicodeScalars.map { UInt8($0.value) }
}

private func unpadded(_ s: String) -> String {
    var s = s
    while s.hasSuffix("=") { s.removeLast() }
    return s
}

@Suite struct Base32Tests {
    @Test func vectorCount() {
        #expect(base32Vectors.count == 92)
    }

    @Test func base32_encode_test() {
        for (i, v) in base32Vectors.enumerated() {
            #expect(Base32.encode(bytes(v.plain)) == v.encoded, "padded, vector \(i)")
            #expect(Base32.encode(bytes(v.plain), padding: false) == unpadded(v.encoded), "unpadded, vector \(i)")
        }
    }

    @Test func base32_decode_test() {
        for (i, v) in base32Vectors.enumerated() {
            #expect(Base32.decode(unpadded(v.encoded)) == bytes(v.plain), "unpadded, vector \(i)")
            #expect(Base32.decode(v.encoded) == bytes(v.plain), "padded, vector \(i)")
            #expect(Base32.decode(v.encoded.lowercased()) == bytes(v.plain), "lowercase, vector \(i)")
        }
    }

    @Test func invalidInputIsRejected() {
        #expect(Base32.decode("MZXW6$TB") == nil)   // character outside the alphabet
        #expect(Base32.decode("MZXW6YQ=A") == nil)  // data after padding
        #expect(Base32.decode("MZ1W6YTB") == nil)   // '1' isn't a base32 digit
    }
}
