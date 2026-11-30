import AppKit
import SwiftUI

/// Manage › Browser Extension…: switch it on or off, and step-by-step installation for each browser.
@MainActor
enum BrowserExtensionWindow {
    private static var wc: NSWindowController?
    static func show() {
        if wc == nil {
            let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 620, height: 640),
                             styleMask: [.titled, .closable, .miniaturizable], backing: .buffered, defer: false)
            w.title = L("Browser Extension")
            w.isReleasedWhenClosed = false
            let host = NSHostingController(rootView: BrowserExtensionView())
            host.sizingOptions = [.preferredContentSize]
            w.contentViewController = host
            wc = NSWindowController(window: w)
            w.center()
        }
        wc?.showWindow(nil)
        NSApp.activate(ignoringOtherApps: true)
    }
}

private struct BrowserGuide: Identifiable {
    let id: String
    let bundleIDs: [String]
    let extensionsURL: String
    let developerMode: String
    let firefox: Bool
    var installed: Bool { bundleIDs.contains { NSWorkspace.shared.urlForApplication(withBundleIdentifier: $0) != nil } }
    var appURL: URL? { bundleIDs.lazy.compactMap { NSWorkspace.shared.urlForApplication(withBundleIdentifier: $0) }.first }
}

private let guides: [BrowserGuide] = [
    .init(id: "Chrome", bundleIDs: ["com.google.Chrome"], extensionsURL: "chrome://extensions",
          developerMode: L("Switch on **Developer mode** (top right)."), firefox: false),
    .init(id: "Edge", bundleIDs: ["com.microsoft.edgemac"], extensionsURL: "edge://extensions",
          developerMode: L("Switch on **Developer mode** (left-hand side, at the bottom)."), firefox: false),
    .init(id: "Brave", bundleIDs: ["com.brave.Browser"], extensionsURL: "brave://extensions",
          developerMode: L("Switch on **Developer mode** (top right)."), firefox: false),
    .init(id: "Firefox", bundleIDs: ["org.mozilla.firefox", "org.mozilla.firefoxdeveloperedition", "org.mozilla.nightly"],
          extensionsURL: "about:debugging#/runtime/this-firefox", developerMode: "", firefox: true),
]

private struct BrowserExtensionView: View {
    @State private var on = AgentBridge.browserExtensionEnabled
    @State private var browser = guides.first(where: \.installed)?.id ?? "Chrome"
    @State private var error = ""
    @State private var copied = ""

    private var guide: BrowserGuide { guides.first { $0.id == browser } ?? guides[0] }
    private var folder: URL { guide.firefox ? BrowserExtensionSetup.firefoxFolder : BrowserExtensionSetup.extensionFolder }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(alignment: .top, spacing: 14) {
                Image(systemName: "puzzlepiece.extension.fill").font(.system(size: 34)).foregroundStyle(.tint)
                VStack(alignment: .leading, spacing: 4) {
                    Text(L("Fill logins in Chrome, Edge, Brave and Firefox")).font(.title3.weight(.semibold))
                    Text(L("The extension offers logins from your open, unlocked databases. Every fill is approved here and recorded in the access log; the extension never sees a password you haven't approved."))
                        .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }
            GroupBox {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(on ? L("The browser extension is on") : L("The browser extension is off")).font(.headline)
                        Text(on ? L("AgentBroker answers requests from the extension.") : L("Turn it on before installing the extension."))
                            .font(.caption).foregroundStyle(.secondary)
                        ForEach(BrowserExtensionSetup.lastFailures, id: \.self) { f in
                            Text(String(format: L("Couldn't set up %@. Switch off and on to retry."), f))
                                .font(.caption).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    Spacer()
                    Button(L("Show Access Log")) { AccessLogWindow.show(source: "browser") }
                    Toggle("", isOn: Binding(get: { on }, set: setOn)).toggleStyle(.switch).labelsHidden()
                }
                .padding(6)
            }
            if !error.isEmpty { Text(error).foregroundStyle(.red).font(.caption) }

            Picker("", selection: $browser) {
                ForEach(guides) { g in Text(g.id).tag(g.id) }
            }
            .pickerStyle(.segmented).labelsHidden()

            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    if !guide.installed {
                        Label(String(format: L("%@ isn't installed on this Mac."), guide.id), systemImage: "exclamationmark.circle")
                            .font(.callout).foregroundStyle(.secondary)
                    }
                    if guide.firefox { firefoxSteps } else { chromiumSteps }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .disabled(!on)
            .opacity(on ? 1 : 0.5)
        }
        .padding(20)
        .frame(width: 620, height: 640)
    }

    // MARK: Steps

    @ViewBuilder private var chromiumSteps: some View {
        step(1, L("Open the Extensions page"), detail: String(format: L("Paste **%@** into %@'s address bar."), guide.extensionsURL, guide.id)) {
            copyButton(guide.extensionsURL, label: L("Copy Address"))
            openBrowserButton
        }
        step(2, guide.developerMode, detail: L("This is needed to load an extension that isn't from the store."))
        step(3, L("Click **Load unpacked** and choose the extension folder"),
             detail: L("In the folder dialog press ⇧⌘G, paste the folder path and press Return, then click **Select**.")) {
            copyButton(folder.path, label: L("Copy Folder Path"))
            Button(L("Show in Finder")) { NSWorkspace.shared.activateFileViewerSelecting([folder]) }
        }
        step(4, L("Pin it to the toolbar"), detail: L("Click the puzzle-piece icon and the pin next to **AgentBroker**."))
        step(5, L("Check it"), detail: String(format: L("The extension's ID should be **%@**. Then click into a login field: a small AgentBroker button appears in it."), BrowserExtensionSetup.extensionID))
        note(L("The folder is inside the AgentBroker app, so other programs can't change the extension and app updates update it; click the reload arrow on the extension's card afterwards. If you loaded it from another folder before, remove that one and load this folder instead."))
    }

    @ViewBuilder private var firefoxSteps: some View {
        step(1, L("Open Firefox's debugging page"), detail: String(format: L("Paste **%@** into the address bar."), guide.extensionsURL)) {
            copyButton(guide.extensionsURL, label: L("Copy Address"))
            openBrowserButton
        }
        step(2, L("Click **Load Temporary Add-on…** and choose **manifest.json**"),
             detail: L("In the file dialog press ⇧⌘G, paste the path and press Return, then click **Open**.")) {
            copyButton(folder.appendingPathComponent("manifest.json").path, label: L("Copy File Path"))
            Button(L("Show in Finder")) { NSWorkspace.shared.activateFileViewerSelecting([folder.appendingPathComponent("manifest.json")]) }
        }
        step(3, L("Allow it on websites"), detail: L("If Firefox asks, allow the extension to access websites (needed to show the button in login fields)."))
        step(4, L("Check it"), detail: L("Click into a login field: a small AgentBroker button appears in it."))
        note(L("Firefox removes temporary add-ons when it quits, so repeat step 2 after restarting Firefox. To keep it installed, use Firefox Developer Edition or Nightly with xpinstall.signatures.required set to false in about:config, or have the add-on signed by Mozilla."))
    }

    // MARK: Pieces

    private func step<Buttons: View>(_ n: Int, _ title: String, detail: String, @ViewBuilder buttons: () -> Buttons = { EmptyView() }) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Text("\(n)").font(.callout.weight(.semibold)).foregroundStyle(.white)
                .frame(width: 24, height: 24).background(Circle().fill(Color.accentColor))
            VStack(alignment: .leading, spacing: 4) {
                Text(.init(title)).font(.body.weight(.medium))
                Text(.init(detail)).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
                HStack(spacing: 8) { buttons() }.controlSize(.small).padding(.top, 2)
            }
        }
    }

    private func note(_ text: String) -> some View {
        Label { Text(text).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true) }
            icon: { Image(systemName: "info.circle").foregroundStyle(.secondary) }
            .padding(.top, 4)
    }

    private func copyButton(_ text: String, label: String) -> some View {
        Button(copied == text ? L("Copied") : label) {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(text, forType: .string)
            copied = text
        }
    }

    @ViewBuilder private var openBrowserButton: some View {
        if let app = guide.appURL {
            Button(String(format: L("Open %@"), guide.id)) {
                NSWorkspace.shared.openApplication(at: app, configuration: NSWorkspace.OpenConfiguration())
            }
        }
    }

    private func setOn(_ v: Bool) {
        error = ""
        if v {
            do { try BrowserExtensionSetup.enable(); on = true }
            catch { self.error = error.localizedDescription; on = false }
        } else {
            BrowserExtensionSetup.disable(); on = false
        }
    }
}
