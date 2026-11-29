import AppKit
import PDFKit
import SwiftUI
import UniformTypeIdentifiers
import PasswordSafeCore

/// View / Export Attachment (Windows IDD_VIEWATTACHMENT and the attachment
/// export). Previews are built from memory, so no plaintext copy is written.
@MainActor enum AttachmentSupport {
    private static var windows: [NSWindowController] = []

    /// Closes every preview (called when a database locks), dropping the decrypted content.
    static func closeAll() {
        for wc in windows { wc.window?.contentViewController = nil; wc.close() }
        windows.removeAll()
    }

    /// The attachment an entry carries (V3) or refers to (V4, looked up in
    /// the database of the window's session).
    static func attachment(of e: Entry, on w: NSWindow) -> EntryAttachment? {
        if e.attachmentRef != nil {
            let db = (w.windowController as? MainWindowController)?.session.db
                ?? (w.sheetParent?.windowController as? MainWindowController)?.session.db
            return db?.attachment(for: e).map(EntryAttachment.init(attachment:))
        }
        return EntryAttachment(entry: e)
    }

    static func view(_ e: Entry, on w: NSWindow) {
        guard e.hasAttachment, let a = attachment(of: e, on: w) else { NSSound.beep(); return }
        view(title: a.title, fileName: a.fileName, mediaType: a.mediaType, data: a.content, on: w)
    }

    static func view(title: String, fileName: String, mediaType: String, data: Data, on w: NSWindow) {
        let type = mediaType.lowercased()
        let content: NSView
        if type == "application/pdf" || data.starts(with: Array("%PDF".utf8)), let doc = PDFDocument(data: data) {
            let v = PDFView(); v.document = doc; v.autoScales = true
            content = v
        } else if let img = NSImage(data: data) {
            content = NSHostingView(rootView: ImagePreview(image: img))
        } else if type.hasPrefix("text/"), let s = String(data: data, encoding: .utf8) {
            let scroll = NSTextView.scrollableTextView()
            if let tv = scroll.documentView as? NSTextView { tv.string = s; tv.isEditable = false; tv.font = .monospacedSystemFont(ofSize: 12, weight: .regular) }
            content = scroll
        } else {
            Alerts.info(L("No preview is available for this attachment."), info: L("Use Export Attachment to save it to a file."))
            return
        }
        let win = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 640, height: 480), styleMask: [.titled, .closable, .resizable, .miniaturizable],
                           backing: .buffered, defer: false)
        let name = title.isEmpty ? fileName : title
        win.title = L("View Attachment") + (name.isEmpty ? "" : " – " + name)
        win.isReleasedWhenClosed = false
        win.sharingType = LaunchOptions.allowScreenCapture ? .readOnly : .none
        win.contentView = content
        let wc = NSWindowController(window: win)
        windows.append(wc)
        NotificationCenter.default.addObserver(forName: NSWindow.willCloseNotification, object: win, queue: .main) { _ in
            MainActor.assumeIsolated { windows.removeAll { $0 === wc } }
        }
        win.center()
        wc.showWindow(nil)
    }

    static func export(_ e: Entry, on w: NSWindow) {
        guard e.hasAttachment, let a = attachment(of: e, on: w) else { NSSound.beep(); return }
        export(title: a.title, fileName: a.fileName, mediaType: a.mediaType, data: a.content, times: (a.created, a.modified), on: w)
    }

    /// Saves the attachment; as upstream, the exported file gets the original
    /// file's creation and modification times back where they're known.
    static func export(title: String, fileName: String, mediaType: String, data: Data,
                       times: (created: Date?, modified: Date?) = (nil, nil), on w: NSWindow) {
        let p = NSSavePanel()
        p.title = L("Export Attachment")
        let name = fileName.isEmpty ? (title.isEmpty ? "attachment" : title) : fileName
        p.nameFieldStringValue = (name as NSString).lastPathComponent
        if let t = UTType(mimeType: mediaType) { p.allowedContentTypes = [t]; p.allowsOtherFileTypes = true }
        p.beginSheetModal(for: w) { r in
            guard r == .OK, let url = p.url else { return }
            do {
                try write(data, to: url)
                var attrs: [FileAttributeKey: Any] = [:]
                if let c = times.created { attrs[.creationDate] = c }
                if let m = times.modified { attrs[.modificationDate] = m }
                if !attrs.isEmpty { try? FileManager.default.setAttributes(attrs, ofItemAtPath: url.path) }
            } catch {
                Alerts.error(String(format: L("Could not open file: %@ for writing."), url.path), info: error.localizedDescription)
            }
        }
    }

    /// Writes with owner-only permissions from creation (via a 0600 temp file and rename).
    static func write(_ data: Data, to url: URL) throws {
        try DatabaseDocument.checkExportDestination(url, allowOverwritingClosedDatabase: false)
        let dir = url.deletingLastPathComponent()
        let tmp = dir.appendingPathComponent(".\(url.lastPathComponent).\(UUID().uuidString).tmp")
        let fd = Darwin.open(tmp.path, O_WRONLY | O_CREAT | O_EXCL, 0o600)
        guard fd >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        let ok = data.withUnsafeBytes { buf -> Bool in
            var off = 0
            while off < buf.count {
                let n = Darwin.write(fd, buf.baseAddress! + off, buf.count - off)
                if n <= 0 { return false }
                off += n
            }
            return fsync(fd) == 0
        }
        Darwin.close(fd)
        guard ok else { unlink(tmp.path); throw POSIXError(.EIO) }
        guard rename(tmp.path, url.path) == 0 else { let e = errno; unlink(tmp.path); throw POSIXError(POSIXErrorCode(rawValue: e) ?? .EIO) }
    }
}

/// Image preview with the Windows dialog's 1x-10x zoom.
struct ImagePreview: View {
    let image: NSImage
    @State private var zoom = 1.0
    var body: some View {
        VStack(spacing: 6) {
            HStack {
                Text(L("Zoom in 1x -10x:"))
                Slider(value: $zoom, in: 1...10, step: 1).frame(width: 160)
                Text("\(Int(zoom))x").monospacedDigit()
                Spacer()
            }.padding([.horizontal, .top], 10)
            ScrollView([.horizontal, .vertical]) {
                Image(nsImage: image).resizable().interpolation(.high)
                    .frame(width: image.size.width * zoom, height: image.size.height * zoom)
            }
        }.frame(minWidth: 320, minHeight: 240)
    }
}
