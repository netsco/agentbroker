// Renders the app icon (1024×1024 master + every macOS size) with CoreGraphics.
// Usage: swift tools/make-icon.swift <AppIcon.appiconset dir> [master-1024.png]
// Design: Apple's icon grid (824pt body, ~185pt corner radius, soft shadow); a shield with a
// keyhole cut through it (AgentBroker guards access) and a gold star over its corner (an AI
// agent). Light: graphite shield on near-white. Dark: silver shield on graphite. The SVG
// masters are docs/icon-light.svg and docs/icon-dark.svg.
// A third argument writes the browser extension's icons into that folder.
import AppKit
import CoreGraphics

let outDir = URL(fileURLWithPath: CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : ".")
let S: CGFloat = 1024

func hex(_ h: String) -> CGColor {
    let v = Int(h.dropFirst(), radix: 16)!
    return CGColor(srgbRed: CGFloat((v >> 16) & 255) / 255, green: CGFloat((v >> 8) & 255) / 255, blue: CGFloat(v & 255) / 255, alpha: 1)
}

func render(dark: Bool) -> CGImage {
    let cs = CGColorSpace(name: CGColorSpace.displayP3)!
    let ctx = CGContext(data: nil, width: Int(S), height: Int(S), bitsPerComponent: 8, bytesPerRow: 0,
                        space: cs, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
    ctx.setShouldAntialias(true)
    ctx.interpolationQuality = .high
    // Work in the SVG's coordinates (y down). Shadow offsets aren't affected by the flip.
    ctx.translateBy(x: 0, y: S); ctx.scaleBy(x: 1, y: -1)
    let bg = dark ? (hex("#4d525c"), hex("#121419")) : (hex("#fcfcff"), hex("#d6dbe3"))
    let shieldC = dark ? (hex("#f4f5f7"), hex("#c9ccd2")) : (hex("#4a4f59"), hex("#22252b"))
    let star = dark ? hex("#ffcc54") : hex("#d99a1e")
    func vgrad(_ c: (CGColor, CGColor), _ top: CGFloat, _ bottom: CGFloat) {
        let g = CGGradient(colorsSpace: cs, colors: [c.0, c.1] as CFArray, locations: [0, 1])!
        ctx.drawLinearGradient(g, start: CGPoint(x: 0, y: top), end: CGPoint(x: 0, y: bottom), options: [.drawsBeforeStartLocation, .drawsAfterEndLocation])
    }

    // Body.
    let body = CGRect(x: 100, y: 100, width: 824, height: 824)
    let bodyPath = CGPath(roundedRect: body, cornerWidth: 185.4, cornerHeight: 185.4, transform: nil)
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -10), blur: 28, color: CGColor(gray: 0, alpha: 0.30))
    ctx.addPath(bodyPath); ctx.setFillColor(bg.1); ctx.fillPath()
    ctx.restoreGState()
    ctx.saveGState(); ctx.addPath(bodyPath); ctx.clip(); vgrad(bg, body.minY, body.maxY); ctx.restoreGState()

    // Shield (with a 16-unit rounded edge, as in the SVG), keyhole cut through.
    let shield = CGMutablePath()
    shield.move(to: CGPoint(x: 240, y: 222))
    shield.addQuadCurve(to: CGPoint(x: 784, y: 222), control: CGPoint(x: 512, y: 158))
    shield.addLine(to: CGPoint(x: 784, y: 518))
    shield.addQuadCurve(to: CGPoint(x: 512, y: 840), control: CGPoint(x: 784, y: 768))
    shield.addQuadCurve(to: CGPoint(x: 240, y: 518), control: CGPoint(x: 240, y: 768))
    shield.closeSubpath()
    let edge = shield.copy(strokingWithWidth: 16, lineCap: .round, lineJoin: .round, miterLimit: 4)
    // Keyhole (SVG: translate(512 480) scale(0.62) translate(-512 -540)).
    let t = CGAffineTransform(translationX: 512, y: 480).scaledBy(x: 0.62, y: 0.62).translatedBy(x: -512, y: -540)
    let keyhole = CGMutablePath()
    keyhole.addArc(center: CGPoint(x: 512, y: 420), radius: 120, startAngle: .pi * 0.5 + 0.475, endAngle: .pi * 0.5 - 0.475, clockwise: false, transform: t)
    keyhole.addLines(between: [CGPoint(x: 567, y: 526), CGPoint(x: 604, y: 740), CGPoint(x: 595, y: 760), CGPoint(x: 429, y: 760),
                               CGPoint(x: 420, y: 740), CGPoint(x: 457, y: 526)].map { $0.applying(t) })
    keyhole.closeSubpath()
    let soft = { ctx.setShadow(offset: CGSize(width: 0, height: -8), blur: 20, color: CGColor(gray: 0, alpha: 0.28)) }
    ctx.saveGState(); soft()
    ctx.beginTransparencyLayer(auxiliaryInfo: nil)
    // Fill and edge in two passes (one clip of both would leave a gap where their windings cancel).
    for part in [shield as CGPath, edge] { ctx.saveGState(); ctx.addPath(part); ctx.clip(); vgrad(shieldC, 150, 848); ctx.restoreGState() }
    ctx.setBlendMode(.clear); ctx.addPath(keyhole); ctx.fillPath(); ctx.setBlendMode(.normal)
    ctx.endTransparencyLayer()
    ctx.restoreGState()

    // Star over the shield's top-right corner.
    let c = CGPoint(x: 772, y: 228), r: CGFloat = 96, k = r * 0.16
    let sp = CGMutablePath()
    sp.move(to: CGPoint(x: c.x, y: c.y - r))
    sp.addQuadCurve(to: CGPoint(x: c.x + r, y: c.y), control: CGPoint(x: c.x + k, y: c.y - k))
    sp.addQuadCurve(to: CGPoint(x: c.x, y: c.y + r), control: CGPoint(x: c.x + k, y: c.y + k))
    sp.addQuadCurve(to: CGPoint(x: c.x - r, y: c.y), control: CGPoint(x: c.x - k, y: c.y + k))
    sp.addQuadCurve(to: CGPoint(x: c.x, y: c.y - r), control: CGPoint(x: c.x - k, y: c.y - k))
    ctx.saveGState(); soft(); ctx.setFillColor(star); ctx.addPath(sp); ctx.fillPath(); ctx.restoreGState()
    return ctx.makeImage()!
}

func png(_ img: CGImage, size: Int) -> Data {
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: size, pixelsHigh: size, bitsPerSample: 8,
                               samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
                               bytesPerRow: 0, bitsPerPixel: 0)!
    rep.size = NSSize(width: size, height: size)
    NSGraphicsContext.saveGraphicsState()
    let g = NSGraphicsContext(bitmapImageRep: rep)!
    g.imageInterpolation = .high
    NSGraphicsContext.current = g
    NSImage(cgImage: img, size: NSSize(width: S, height: S)).draw(in: NSRect(x: 0, y: 0, width: size, height: size))
    NSGraphicsContext.restoreGraphicsState()
    return rep.representation(using: .png, properties: [:])!
}

// macOS app icon sets have no dark appearance (that needs an Icon Composer .icon); the dark
// master is written next to the light one for that.
let master = render(dark: false), darkMaster = render(dark: true)
var images: [[String: Any]] = []
for base in [16, 32, 128, 256, 512] {
    for scale in [1, 2] {
        let name = "icon_\(base)x\(base)@\(scale)x.png"
        try! png(master, size: base * scale).write(to: outDir.appendingPathComponent(name))
        images.append(["filename": name, "idiom": "mac", "scale": "\(scale)x", "size": "\(base)x\(base)"])
    }
}
let contents: [String: Any] = ["images": images, "info": ["author": "xcode", "version": 1]]
try! JSONSerialization.data(withJSONObject: contents, options: [.prettyPrinted, .sortedKeys])
    .write(to: outDir.appendingPathComponent("Contents.json"))
if CommandLine.arguments.count > 2 {
    let light = URL(fileURLWithPath: CommandLine.arguments[2])
    try! png(master, size: 1024).write(to: light)
    try! png(darkMaster, size: 1024).write(to: light.deletingPathExtension().appendingPathExtension("dark.png"))
}
if CommandLine.arguments.count > 3 {
    let dir = URL(fileURLWithPath: CommandLine.arguments[3])
    for size in [16, 32, 48, 128] { try! png(master, size: size).write(to: dir.appendingPathComponent("icon-\(size).png")) }
}
print("wrote icon to \(outDir.path)")
