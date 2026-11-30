// Renders the app icon (1024×1024 master + every macOS size) with CoreGraphics.
// Usage: swift tools/make-icon.swift <AppIcon.appiconset dir> [master-1024.png]
// Design: Apple's icon grid (824pt body, ~185pt corner radius, soft shadow), a graphite
// gradient, a white key (the password manager) and gold sparkles (the AI agents).
// A third argument writes the browser extension's icons into that folder.
import AppKit
import CoreGraphics

let outDir = URL(fileURLWithPath: CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : ".")
let S: CGFloat = 1024

func render() -> CGImage {
    let cs = CGColorSpace(name: CGColorSpace.displayP3)!
    let ctx = CGContext(data: nil, width: Int(S), height: Int(S), bitsPerComponent: 8, bytesPerRow: 0,
                        space: cs, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
    ctx.setShouldAntialias(true)
    ctx.interpolationQuality = .high

    // Body: rounded square per Apple's macOS template.
    let body = CGRect(x: 100, y: 100, width: 824, height: 824)
    let bodyPath = CGPath(roundedRect: body, cornerWidth: 185.4, cornerHeight: 185.4, transform: nil)
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -10), blur: 28, color: CGColor(gray: 0, alpha: 0.35))
    ctx.addPath(bodyPath); ctx.setFillColor(CGColor(srgbRed: 0.07, green: 0.08, blue: 0.10, alpha: 1)); ctx.fillPath()
    ctx.restoreGState()

    // Graphite gradient with a soft top sheen.
    ctx.saveGState()
    ctx.addPath(bodyPath); ctx.clip()
    let grad = CGGradient(colorsSpace: cs, colors: [
        CGColor(srgbRed: 0.30, green: 0.32, blue: 0.36, alpha: 1),
        CGColor(srgbRed: 0.17, green: 0.18, blue: 0.21, alpha: 1),
        CGColor(srgbRed: 0.07, green: 0.08, blue: 0.10, alpha: 1),
    ] as CFArray, locations: [0, 0.55, 1])!
    ctx.drawLinearGradient(grad, start: CGPoint(x: 512, y: body.maxY), end: CGPoint(x: 512, y: body.minY), options: [])
    let sheen = CGGradient(colorsSpace: cs, colors: [CGColor(gray: 1, alpha: 0.16), CGColor(gray: 1, alpha: 0)] as CFArray, locations: [0, 1])!
    ctx.drawLinearGradient(sheen, start: CGPoint(x: 512, y: body.maxY), end: CGPoint(x: 512, y: body.midY + 40), options: [])

    // The key (white): ring bow, shaft and two teeth.
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -6), blur: 14, color: CGColor(gray: 0, alpha: 0.30))
    ctx.setFillColor(CGColor(gray: 1, alpha: 1))
    let bow = CGMutablePath()
    bow.addEllipse(in: CGRect(x: 230, y: 362, width: 300, height: 300))
    bow.addEllipse(in: CGRect(x: 318, y: 450, width: 124, height: 124))
    ctx.beginTransparencyLayer(auxiliaryInfo: nil)
    ctx.addPath(bow); ctx.fillPath(using: .evenOdd)
    ctx.fill(CGRect(x: 512, y: 482, width: 300, height: 60))
    ctx.addPath(CGPath(roundedRect: CGRect(x: 690, y: 400, width: 52, height: 100), cornerWidth: 10, cornerHeight: 10, transform: nil)); ctx.fillPath()
    ctx.addPath(CGPath(roundedRect: CGRect(x: 760, y: 420, width: 52, height: 80), cornerWidth: 10, cornerHeight: 10, transform: nil)); ctx.fillPath()
    ctx.endTransparencyLayer()
    ctx.restoreGState()

    // The agent: gold sparkles.
    func sparkle(_ c: CGPoint, _ r: CGFloat) {
        let p = CGMutablePath()
        p.move(to: CGPoint(x: c.x, y: c.y + r))
        p.addQuadCurve(to: CGPoint(x: c.x + r, y: c.y), control: CGPoint(x: c.x + r * 0.16, y: c.y + r * 0.16))
        p.addQuadCurve(to: CGPoint(x: c.x, y: c.y - r), control: CGPoint(x: c.x + r * 0.16, y: c.y - r * 0.16))
        p.addQuadCurve(to: CGPoint(x: c.x - r, y: c.y), control: CGPoint(x: c.x - r * 0.16, y: c.y - r * 0.16))
        p.addQuadCurve(to: CGPoint(x: c.x, y: c.y + r), control: CGPoint(x: c.x - r * 0.16, y: c.y + r * 0.16))
        ctx.addPath(p); ctx.fillPath()
    }
    ctx.setFillColor(CGColor(srgbRed: 1.0, green: 0.86, blue: 0.45, alpha: 1))
    sparkle(CGPoint(x: 720, y: 700), 92)
    sparkle(CGPoint(x: 830, y: 790), 40)
    ctx.restoreGState()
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

let master = render()
var images: [[String: String]] = []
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
if CommandLine.arguments.count > 2 { try! png(master, size: 1024).write(to: URL(fileURLWithPath: CommandLine.arguments[2])) }
if CommandLine.arguments.count > 3 {
    let dir = URL(fileURLWithPath: CommandLine.arguments[3])
    for size in [16, 32, 48, 128] { try! png(master, size: size).write(to: dir.appendingPathComponent("icon-\(size).png")) }
}
print("wrote icon to \(outDir.path)")
