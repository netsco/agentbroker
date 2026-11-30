import Foundation
import UniformTypeIdentifiers

/// A V4 attachment (upstream CItemAtt): a separate record that entries refer
/// to through their ATTREF field (0x1a). A typed view over the record's raw
/// fields, so unknown fields survive; the content is held decrypted.
public struct Attachment: Identifiable, Hashable, Sendable {
    public var fields: [RawField]
    public var content: Data

    public init(fields: [RawField], content: Data) { self.fields = fields; self.content = content }

    /// A new attachment, with fields in the order upstream writes them.
    public init(uuid: UUID = UUID(), title: String = "", mediaType: String, fileName: String = "", filePath: String = "",
                content: Data, created: Date? = nil, fileCreated: Date? = nil, fileModified: Date? = nil, fileAccessed: Date? = nil) {
        fields = []
        self.content = content
        self.uuid = uuid
        self.title = title
        self.created = created
        self.mediaType = mediaType
        self.fileName = fileName
        self.filePath = filePath
        self.fileCreated = fileCreated
        self.fileModified = fileModified
        self.fileAccessed = fileAccessed
    }

    /// CItemAtt::Import: the file's content, name, folder, media type and
    /// times, stamped as added at `now`. Upstream doesn't set ATTCTIME on
    /// import; it's set here so the record says when it was attached.
    public static func importing(_ url: URL, title: String? = nil, now: Date = Date()) throws -> Attachment {
        let data = try Data(contentsOf: url)
        guard UInt64(data.count) <= UInt64(UInt32.max) else { throw PWSError.io("The file is larger than 4 GB.") }
        let v = try? url.resourceValues(forKeys: [.creationDateKey, .contentModificationDateKey, .contentAccessDateKey])
        return Attachment(title: title ?? url.deletingPathExtension().lastPathComponent, mediaType: mediaType(for: url),
                          fileName: url.lastPathComponent, filePath: url.deletingLastPathComponent().path + "/",
                          content: data, created: now, fileCreated: v?.creationDate, fileModified: v?.contentModificationDate,
                          fileAccessed: v?.contentAccessDate)
    }

    /// pws_os::GetMediaType: the MIME type for the file's extension.
    public static func mediaType(for url: URL) -> String {
        UTType(filenameExtension: url.pathExtension)?.preferredMIMEType ?? "unknown"
    }

    public init(record: PWSV4AttachmentRecord) { fields = record.fields; content = record.content }
    public var record: PWSV4AttachmentRecord { PWSV4AttachmentRecord(fields: fields, content: content) }

    public var id: UUID { uuid }

    public func raw(_ type: UInt8) -> Data? { fields.first { $0.type == type }?.data }

    public mutating func setRaw(_ type: UInt8, _ data: Data?) {
        if let data, !data.isEmpty {
            let i = fields.firstIndex(where: { $0.type == type }) ?? fields.endIndex
            fields.removeAll { $0.type == type }
            fields.insert(RawField(type: type, data: data), at: min(i, fields.endIndex))
        } else {
            fields.removeAll { $0.type == type }
        }
    }

    private func text(_ t: UInt8) -> String { raw(t).map { String(decoding: $0, as: UTF8.self) } ?? "" }
    private mutating func setText(_ t: UInt8, _ v: String) { setRaw(t, v.isEmpty ? nil : Data(v.utf8)) }

    private func time(_ t: UInt8) -> Date? {
        guard let d = raw(t), let v = decodeTime(d), v != 0 else { return nil }
        return Date(timeIntervalSince1970: TimeInterval(v))
    }

    /// Upstream stores attachment times as a native 64-bit time_t
    /// (CItem::SetTime, written with WriteIfSet(..., false)); so do we.
    private mutating func setTime(_ t: UInt8, _ d: Date?) {
        guard let d else { setRaw(t, nil); return }
        let v = UInt64(bitPattern: Int64(d.timeIntervalSince1970.rounded(.down)))
        setRaw(t, Data((0..<8).map { UInt8(truncatingIfNeeded: v >> (8 * UInt64($0))) }))
    }

    public var uuid: UUID {
        get {
            guard let d = raw(AttachmentFieldType.uuid), d.count == 16 else { return UUID(uuid: (0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0)) }
            return UUID(bytes: Array(d))
        }
        set { setRaw(AttachmentFieldType.uuid, Data(newValue.bytes)) }
    }

    public var title: String { get { text(AttachmentFieldType.title) } set { setText(AttachmentFieldType.title, newValue) } }
    public var mediaType: String { get { text(AttachmentFieldType.mediaType) } set { setText(AttachmentFieldType.mediaType, newValue) } }
    public var fileName: String { get { text(AttachmentFieldType.fileName) } set { setText(AttachmentFieldType.fileName, newValue) } }
    public var filePath: String { get { text(AttachmentFieldType.filePath) } set { setText(AttachmentFieldType.filePath, newValue) } }
    /// When the attachment was added (ATTCTIME).
    public var created: Date? { get { time(AttachmentFieldType.ctime) } set { setTime(AttachmentFieldType.ctime, newValue) } }
    /// The attached file's own times when it was imported.
    public var fileCreated: Date? { get { time(AttachmentFieldType.fileCTime) } set { setTime(AttachmentFieldType.fileCTime, newValue) } }
    public var fileModified: Date? { get { time(AttachmentFieldType.fileMTime) } set { setTime(AttachmentFieldType.fileMTime, newValue) } }
    public var fileAccessed: Date? { get { time(AttachmentFieldType.fileATime) } set { setTime(AttachmentFieldType.fileATime, newValue) } }
}

/// An attachment change made in the entry editor, applied to the database by
/// `PasswordDatabase.update(_:)` together with the entry (one undo step).
public enum AttachmentChange: Hashable, Sendable {
    case set(Attachment)
    case remove
}

extension Entry {
    /// ATTREF (0x1a): the UUID of this entry's V4 attachment record.
    public var attachmentRef: UUID? {
        get {
            guard let d = raw(V4FieldType.attRef), d.count == 16 else { return nil }
            return UUID(bytes: Array(d))
        }
        set { setRaw(V4FieldType.attRef, newValue.map { Data($0.bytes) }) }
    }

    /// True if the entry has the V3 in-record attachment fields set (0x25-0x29).
    public var hasV3Attachment: Bool {
        !(raw(FieldType.attMediaType)?.isEmpty ?? true) || raw(FieldType.attContent) != nil || !attachmentTitle.isEmpty
            || raw(FieldType.attFileName) != nil
    }

    mutating func clearV3Attachment() {
        for t in [FieldType.attTitle, FieldType.attMediaType, FieldType.attFileName, FieldType.attMTime, FieldType.attContent] {
            setRaw(t, nil)
        }
    }
}
