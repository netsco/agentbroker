import AppKit
import PDFKit
import SwiftUI
import UniformTypeIdentifiers
import PasswordSafeCore

/// View / Export Attachment (Windows IDD_VIEWATTACHMENT and the attachment
/// export). Previews are built from memory, so no plaintext copy is written.
@MainActor enum AttachmentSupport {
    private static var windows: [NSWindowController] = []

    static func view(_ e: Entry, on w: NSWindow) {
        guard e.hasAttachment else { NSSound.beep(); return }
        let data = e.attachmentContent
        let type = e.attachmentMediaType.lowercased()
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
        let name = e.attachmentTitle.isEmpty ? e.attachmentFileName : e.attachmentTitle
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
        guard e.hasAttachment else { NSSound.beep(); return }
        let p = NSSavePanel()
        p.title = L("Export Attachment")
        let name = e.attachmentFileName.isEmpty ? (e.attachmentTitle.isEmpty ? "attachment" : e.attachmentTitle) : e.attachmentFileName
        p.nameFieldStringValue = (name as NSString).lastPathComponent
        if let t = UTType(mimeType: e.attachmentMediaType) { p.allowedContentTypes = [t]; p.allowsOtherFileTypes = true }
        let data = e.attachmentContent
        p.beginSheetModal(for: w) { r in
            guard r == .OK, let url = p.url else { return }
            do { try write(data, to: url) }
            catch { Alerts.error(String(format: L("Could not open file: %@ for writing."), url.path), info: error.localizedDescription) }
        }
    }

    /// Writes with owner-only permissions from creation (via a 0600 temp file and rename).
    static func write(_ data: Data, to url: URL) throws {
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
