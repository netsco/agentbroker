import AppKit
import SwiftUI

/// A colour you give a database, so it's recognisable everywhere it appears: the title bar,
/// Quick Find results and chips, the menu-bar menu, the unlock dialog and approval prompts.
/// Kept in AgentBroker's settings by file path (it isn't stored in the database file).
enum DatabaseColour: String, CaseIterable, Identifiable {
    case none, red, orange, yellow, green, teal, blue, purple, pink, graphite
    var id: String { rawValue }

    var title: String {
        switch self {
        case .none: L("None")
        case .red: L("Red")
        case .orange: L("Orange")
        case .yellow: L("Yellow")
        case .green: L("Green")
        case .teal: L("Teal")
        case .blue: L("Blue")
        case .purple: L("Purple")
        case .pink: L("Pink")
        case .graphite: L("Graphite")
        }
    }

    var nsColor: NSColor? {
        switch self {
        case .none: nil
        case .red: .systemRed
        case .orange: .systemOrange
        case .yellow: .systemYellow
        case .green: .systemGreen
        case .teal: .systemTeal
        case .blue: .systemBlue
        case .purple: .systemPurple
        case .pink: .systemPink
        case .graphite: .systemGray
        }
    }
    var color: Color? { nsColor.map(Color.init(nsColor:)) }

    /// A filled circle for menus and the title bar.
    func dot(size: CGFloat = 12) -> NSImage? {
        guard let c = nsColor else { return nil }
        let img = NSImage(size: NSSize(width: size, height: size), flipped: false) { r in
            c.setFill(); NSBezierPath(ovalIn: r.insetBy(dx: 1, dy: 1)).fill(); return true
        }
        img.isTemplate = false
        return img
    }
}

@MainActor
enum DatabaseColours {
    private static let key = "DatabaseColours"
    static let changed = Notification.Name("AgentBrokerDatabaseColoursChanged")

    private static func path(_ url: URL) -> String { url.standardizedFileURL.resolvingSymlinksInPath().path }

    static func colour(for url: URL?) -> DatabaseColour {
        guard let url, let map = UserDefaults.standard.dictionary(forKey: key) as? [String: String],
              let raw = map[path(url)] else { return .none }
        return DatabaseColour(rawValue: raw) ?? .none
    }

    static func set(_ c: DatabaseColour, for url: URL) {
        var map = UserDefaults.standard.dictionary(forKey: key) as? [String: String] ?? [:]
        map[path(url)] = c == .none ? nil : c.rawValue
        UserDefaults.standard.set(map, forKey: key)
        NotificationCenter.default.post(name: changed, object: url)
    }
}

/// Database names, remembered from when each was last open: the name is inside the encrypted
/// file, so without this a locked database could only be shown by its file name.
@MainActor
enum DatabaseNames {
    private static let key = "DatabaseNames"
    private static func path(_ url: URL) -> String { url.standardizedFileURL.resolvingSymlinksInPath().path }

    /// The remembered name, else the file name without its extension.
    static func name(for url: URL) -> String {
        (UserDefaults.standard.dictionary(forKey: key) as? [String: String])?[path(url)] ?? url.deletingPathExtension().lastPathComponent
    }
    static func remember(_ name: String, for url: URL) {
        var map = UserDefaults.standard.dictionary(forKey: key) as? [String: String] ?? [:]
        guard map[path(url)] != name else { return }
        map[path(url)] = name
        UserDefaults.standard.set(map, forKey: key)
    }
}

/// A row of colour swatches (Properties).
struct DatabaseColourPicker: View {
    let url: URL
    @State private var selected: DatabaseColour = .none
    var body: some View {
        HStack(spacing: 6) {
            ForEach(DatabaseColour.allCases) { c in
                Button { selected = c; DatabaseColours.set(c, for: url) } label: {
                    ZStack {
                        if let col = c.color { Circle().fill(col) }
                        else { Circle().strokeBorder(Color.secondary, lineWidth: 1).overlay(Image(systemName: "slash.circle").foregroundStyle(.secondary)) }
                        if selected == c { Circle().strokeBorder(Color.primary, lineWidth: 2).padding(-3) }
                    }
                    .frame(width: 18, height: 18)
                }
                .buttonStyle(.plain).help(c.title)
            }
        }
        .padding(.vertical, 3)
        .onAppear { selected = DatabaseColours.colour(for: url) }
    }
}

extension MainWindowController {
    /// A coloured dot after the window buttons, when the database has a colour.
    func updateColourAccessory() {
        guard let w = window else { return }
        let image = DatabaseColours.colour(for: session.url).dot(size: 12)
        if let acc = w.titlebarAccessoryViewControllers.first(where: { $0.identifier?.rawValue == "colour" }) {
            if let image { (acc.view as? NSImageView)?.image = image } else if let i = w.titlebarAccessoryViewControllers.firstIndex(of: acc) { w.removeTitlebarAccessoryViewController(at: i) }
            return
        }
        guard let image else { return }
        let iv = NSImageView(image: image)
        iv.frame = NSRect(x: 0, y: 0, width: 22, height: 28)
        iv.imageAlignment = .alignCenter
        let acc = NSTitlebarAccessoryViewController()
        acc.identifier = NSUserInterfaceItemIdentifier("colour")
        acc.view = iv
        acc.layoutAttribute = .leading
        w.addTitlebarAccessoryViewController(acc)
    }
}
