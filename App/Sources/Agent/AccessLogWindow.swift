import AppKit
import SwiftUI

/// Manage › Access Log…: every time a secret left Password Safe other than by your own clicks —
/// Safari/app AutoFill, the browser extension and AI agents — approved or not. Never holds
/// secret values.
@MainActor
enum AccessLogWindow {
    private static var wc: NSWindowController?
    final class SourceBox: ObservableObject { @Published var value = "" }
    static let source = SourceBox()

    /// `source`: "agent", "autofill", "browser", or nil for everything.
    static func show(source: String? = nil) {
        if wc == nil {
            let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 920, height: 560), styleMask: [.titled, .closable, .resizable, .miniaturizable],
                             backing: .buffered, defer: false)
            w.title = L("Access Log"); w.isReleasedWhenClosed = false
            w.contentViewController = NSHostingController(rootView: AccessLogView())
            w.setFrameAutosaveName("AccessLog")
            wc = NSWindowController(window: w); w.center()
        }
        Self.source.value = source ?? ""
        wc?.showWindow(nil)
        NSApp.activate(ignoringOtherApps: true)
    }
}

struct AccessLogView: View {
    @ObservedObject var audit = AgentAudit.shared
    @ObservedObject var source = AccessLogWindow.source
    @State private var filter = ""

    var shown: [AgentAudit.Record] {
        let q = filter.lowercased()
        return audit.records.reversed().filter { r in
            (source.value.isEmpty || (r.source ?? "agent") == source.value)
                && (q.isEmpty || [r.event, r.client, r.process, r.decision, r.reason, r.database, r.detail, r.entries?.joined(separator: " "),
                                  r.command?.joined(separator: " ")].compactMap { $0 }.joined(separator: " ").lowercased().contains(q))
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Picker("", selection: $source.value) {
                    Text(L("Everything")).tag("")
                    Text(L("AutoFill")).tag("autofill")
                    Text(L("Browser Extension")).tag("browser")
                    Text(L("AI Agents")).tag("agent")
                }
                .pickerStyle(.segmented).labelsHidden().fixedSize()
                Spacer()
                TextField(L("Filter"), text: $filter).textFieldStyle(.roundedBorder).frame(width: 200)
                Button(L("Export…")) { export() }
                Button(L("Clear Log…")) { if Alerts.confirm(L("Clear the access log?"), destructive: true) { audit.clear() } }
            }
            Text(L("Every fill and every AI-agent request, approved or not. Secret values are never recorded."))
                .font(.caption).foregroundStyle(.secondary)
            Table(shown) {
                TableColumn(L("Time")) { r in Text(Fmt.date(r.time)).font(.caption) }.width(min: 110, ideal: 130)
                TableColumn(L("Source")) { r in
                    Label(r.sourceLabel, systemImage: r.source == "autofill" ? "globe" : (r.source == "browser" ? "puzzlepiece.extension" : "sparkles")).font(.caption)
                }.width(min: 70, ideal: 90)
                TableColumn(L("Event")) { r in Text(r.event + (r.mode.map { " (\($0))" } ?? "")).font(.caption) }.width(min: 80, ideal: 110)
                TableColumn(L("Decision")) { r in
                    Text(r.decision ?? "").font(.caption.weight(.semibold))
                        .foregroundStyle(["approved", "revoked"].contains(r.decision ?? "") ? .green : (r.decision == "denied" ? .red : .secondary))
                }.width(min: 60, ideal: 80)
                TableColumn(L("Database")) { r in Text(r.database ?? "").font(.caption) }.width(min: 70, ideal: 100)
                TableColumn(L("Entries")) { r in Text((r.entries ?? r.refs ?? []).joined(separator: ", ")).font(.caption) }
                TableColumn(L("Requested by")) { r in Text(r.process ?? r.client ?? "").font(.caption).help(r.client ?? "") }
                TableColumn(L("Details")) { r in
                    let text = [r.reason.map { "“\($0)”" }, r.command?.joined(separator: " "), r.detail].compactMap { $0 }.joined(separator: "  ")
                    Text(text).font(.caption).help(text)
                }
            }
        }
        .padding(16)
        .frame(minWidth: 720, minHeight: 360)
    }

    func export() {
        let p = NSSavePanel(); p.nameFieldStringValue = "password-safe-access-log.jsonl"
        if p.runModal() == .OK, let u = p.url {
            try? FileManager.default.removeItem(at: u)
            try? FileManager.default.copyItem(at: AgentAudit.fileURL, to: u)
        }
    }
}

extension AppController {
    @objc func showAccessLog(_ sender: Any?) { AccessLogWindow.show() }
}
