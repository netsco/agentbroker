// Ported from upstream src/test/ItemAttTest.cpp (CItemAtt -> Attachment, and
// CItemAtt::Read's handling of malformed records -> PWSV4File.read).
import Foundation
import Testing
@testable import PasswordSafeCore

private let passphrase = "att-test"

private func f(_ type: UInt8, _ b: [UInt8]) -> RawField { RawField(type: type, data: Data(b)) }
private func le32(_ v: UInt32) -> [UInt8] { var b = [UInt8](); appendUInt32(&b, v); return b }

/// A file whose only record is `fields`, written as plain fields: no content
/// blocks follow a CONTENT field, so the reader sees whatever comes next.
private func fileWithRecord(_ fields: [RawField]) throws -> Data {
    try PWSV4File(header: [], records: [fields]).write(passphrase: passphrase)
}

@Suite struct ItemAttTests {
    let title = "a-title"

    @Test func emptyItems() {
        var a1 = Attachment(fields: [], content: Data()), a2 = Attachment(fields: [], content: Data())
        #expect(a1 == a2)
        a1.title = title
        #expect(a1 != a2)
        a2.title = title
        #expect(a1 == a2)
    }

    @Test func uuids() {
        var a1 = Attachment(fields: [], content: Data())
        #expect(a1.raw(AttachmentFieldType.uuid) == nil)
        a1.uuid = UUID()
        var a2 = Attachment(fields: [], content: Data())
        a2.uuid = UUID()
        #expect(a1 != a2)
        a2.uuid = a1.uuid
        #expect(a1 == a2)
    }

    @Test func impExp() throws {
        #expect(throws: (any Error).self) { try Attachment.importing(URL(fileURLWithPath: "/nonexistent/nosuchfile")) }
        let url = try #require(Bundle.module.url(forResource: "image1", withExtension: "jpg", subdirectory: "Vectors"))
        let a = try Attachment.importing(url)
        #expect(a.fileName == "image1.jpg")
        #expect(a.filePath == url.deletingLastPathComponent().path + "/")
        #expect(a.mediaType == "image/jpeg")
        #expect(a.content == (try Data(contentsOf: url)))
        #expect(a.fileModified != nil && a.created != nil)
        // Through a file and back.
        let back = try PWSV4File.read(try PWSV4File(header: [], records: [], attachments: [a.record]).write(passphrase: passphrase),
                                      passphrase: passphrase)
        #expect(back.attachments.map(Attachment.init(record:)) == [a])
    }

    @Test func copyCtor() throws {
        let a1 = Attachment(fields: [], content: Data())
        let a2 = a1
        #expect(a1 == a2)
        var b1 = try Attachment.importing(try #require(Bundle.module.url(forResource: "image1", withExtension: "jpg", subdirectory: "Vectors")))
        b1.title = title
        let b2 = b1
        #expect(b1 == b2)
    }

    @Test func gettersAndSetters() {
        let content = Data((0..<122).map { UInt8(($0 * 37 + 11) & 0xff) })
        let uuid = UUID(), ctime = Date(timeIntervalSince1970: 1425836169)
        var a = Attachment(fields: [], content: Data())
        a.uuid = uuid; a.title = title; a.created = ctime; a.content = content
        #expect(a.uuid == uuid && a.title == title && a.created == ctime)
        #expect(a.content.count == 122 && a.content == content)
        // Times are kept as upstream's 64-bit time_t.
        #expect(a.raw(AttachmentFieldType.ctime) == Data(le32(1425836169) + [0, 0, 0, 0]))
    }

    @Test func lengthRegressionBorderValuesFailSafely() throws {
        for v: UInt32 in [0x0000_0000, 0x8000_0000, 0xc000_0000, 0xffff_fff5, 0xffff_ffff] {
            let data = try fileWithRecord([f(AttachmentFieldType.uuid, UUID().bytes), f(AttachmentFieldType.iv, [UInt8](repeating: 0, count: 16)),
                                           f(AttachmentFieldType.encryptionKey, [UInt8](repeating: 0, count: 32)),
                                           f(AttachmentFieldType.content, le32(v))])
            #expect(throws: PWSError.self) { try PWSV4File.read(data, passphrase: passphrase) }
        }
    }

    @Test func lengthRegressionValidPositiveLengthsStillParse() throws {
        // No AK or content HMAC, and the "content" is the following ciphertext:
        // a read failure, never a crash.
        for v: UInt32 in [1, 15, 16, 17, 100, 4096] {
            let data = try fileWithRecord([f(AttachmentFieldType.uuid, UUID().bytes), f(AttachmentFieldType.iv, [UInt8](repeating: 0, count: 16)),
                                           f(AttachmentFieldType.encryptionKey, [UInt8](repeating: 0, count: 32)),
                                           f(AttachmentFieldType.content, le32(v))])
            #expect(throws: PWSError.self) { try PWSV4File.read(data, passphrase: passphrase) }
        }
    }

    @Test func attUUIDShortLengthMustNotBeAccepted() throws {
        let data = try fileWithRecord([f(AttachmentFieldType.uuid, [0xAA]), f(AttachmentFieldType.title, Array("x".utf8))])
        #expect(throws: PWSError.self) { try PWSV4File.read(data, passphrase: passphrase) }
    }

    @Test func contentBeforeKeysIsRejected() throws {
        let data = try fileWithRecord([f(AttachmentFieldType.uuid, UUID().bytes), f(AttachmentFieldType.content, le32(4))])
        #expect(throws: PWSError.self) { try PWSV4File.read(data, passphrase: passphrase) }
    }
}
