// Format-independent reading and writing of a whole database: detects V3 or
// V4 from the file itself, and encodes a PasswordDatabase in its `format`.

import Foundation

public enum DatabaseCodec {
    /// The file's format, from its structure alone (no passphrase needed):
    /// V3 starts with "PWS3"; V4 has a run of key blocks ended by SHA256(nonce).
    public static func detect(_ data: Data) -> DatabaseFormat? {
        if data.count >= 4, Array(data.prefix(4)) == PWSV3File.tag { return .v3 }
        if PWSV4File.isV4(data) { return .v4 }
        return nil
    }

    /// Decodes a V3 or V4 file. The key blocks are returned for V4 (empty for V3).
    public static func decode(_ data: Data, passphrase: String) throws(PWSError) -> (PasswordDatabase, PWSV4KeyBlocks) {
        switch detect(data) {
        case .v3: return (PasswordDatabase(file: try PWSV3File.read(data, passphrase: passphrase)), PWSV4KeyBlocks())
        case .v4:
            let f = try PWSV4File.read(data, passphrase: passphrase)
            return (PasswordDatabase(v4: f), f.keyBlocks)
        case nil:
            throw data.count < PWSV3File.minFileLength ? .truncated : .notPasswordSafe3
        }
    }

    /// Correct passphrase, without decrypting the body.
    public static func checkPassphrase(_ data: Data, passphrase: String) throws(PWSError) {
        switch detect(data) {
        case .v3: try PWSV3File.checkPassphrase(data, passphrase: passphrase)
        case .v4: try PWSV4File.checkPassphrase(data, passphrase: passphrase)
        case nil: throw .notPasswordSafe3
        }
    }

    /// The raw file a database encodes to, in its own format.
    public enum File: Equatable, Sendable {
        case v3(PWSV3File)
        case v4(PWSV4File)

        public func write(passphrase: String) throws(PWSError) -> Data {
            switch self {
            case .v3(let f): try f.write(passphrase: passphrase)
            case .v4(let f): try f.write(passphrase: passphrase)
            }
        }
    }

    public static func file(for db: PasswordDatabase, keyBlocks: PWSV4KeyBlocks = PWSV4KeyBlocks(), now: Date = Date()) -> File {
        switch db.format {
        case .v3: .v3(db.fileForSaving(now: now))
        case .v4: .v4(db.v4FileForSaving(now: now, keyBlocks: keyBlocks))
        }
    }

    /// Decrypts `data` again and checks it holds exactly `file`, field for field
    /// (attachments by decrypted content: their keys are fresh on every write).
    public static func verify(_ data: Data, matches file: File, passphrase: String) throws(PWSError) {
        switch file {
        case .v3(let f):
            let back: PWSV3File
            do { back = try PWSV3File.read(data, passphrase: passphrase) } catch {
                throw .verificationFailed("couldn't decrypt: \(error.localizedDescription)")
            }
            let expected = f.normalisedForWriting()
            guard back.header == expected.header else { throw .verificationFailed("header mismatch") }
            guard back.records == expected.records else { throw .verificationFailed("record mismatch") }
        case .v4(let f):
            let back: PWSV4File
            do { back = try PWSV4File.read(data, passphrase: passphrase) } catch {
                throw .verificationFailed("couldn't decrypt: \(error.localizedDescription)")
            }
            let expected = f.normalisedForWriting()
            guard back.header == expected.header else { throw .verificationFailed("header mismatch") }
            guard back.records == expected.records else { throw .verificationFailed("record mismatch") }
            guard back.attachments == expected.attachments else { throw .verificationFailed("attachment mismatch") }
        }
    }
}

extension PasswordDatabase {
    /// Reads a V3 or V4 database.
    public static func read(_ data: Data, passphrase: String) throws(PWSError) -> PasswordDatabase {
        try DatabaseCodec.decode(data, passphrase: passphrase).0
    }
}
