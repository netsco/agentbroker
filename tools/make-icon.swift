// Renders the app icon (1024×1024 master + every macOS size) with CoreGraphics.
// Usage: swift tools/make-icon.swift <AppIcon.appiconset dir> [master-1024.png]
// Design: Apple's icon grid (824pt body, ~185pt corner radius, soft shadow) with a crimson
// gradient (after upstream Password Safe's red) and a white safe dial + keyhole.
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
    let radius: CGFloat = 185.4
    let bodyPath = CGPath(roundedRect: body, cornerWidth: radius, cornerHeight: radius, transform: nil)

    // Drop shadow
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -10), blur: 28, color: CGColor(gray: 0, alpha: 0.35))
    ctx.addPath(bodyPath); ctx.setFillColor(CGColor(red: 0.6, green: 0.05, blue: 0.1, alpha: 1)); ctx.fillPath()
    ctx.restoreGState()

    // Gradient fill
    ctx.saveGState()
    ctx.addPath(bodyPath); ctx.clip()
    let grad = CGGradient(colorsSpace: cs, colors: [
        CGColor(srgbRed: 0.93, green: 0.22, blue: 0.27, alpha: 1),   // top: bright crimson
        CGColor(srgbRed: 0.70, green: 0.06, blue: 0.14, alpha: 1),
        CGColor(srgbRed: 0.45, green: 0.02, blue: 0.09, alpha: 1),   // bottom: deep red
    ] as CFArray, locations: [0, 0.55, 1])!
    ctx.drawLinearGradient(grad, start: CGPoint(x: 512, y: body.maxY), end: CGPoint(x: 512, y: body.minY), options: [])
    // Subtle top sheen
    let sheen = CGGradient(colorsSpace: cs, colors: [CGColor(gray: 1, alpha: 0.18), CGColor(gray: 1, alpha: 0)] as CFArray, locations: [0, 1])!
    ctx.drawLinearGradient(sheen, start: CGPoint(x: 512, y: body.maxY), end: CGPoint(x: 512, y: body.midY + 40), options: [])
    ctx.restoreGState()

    let c = CGPoint(x: 512, y: 512)
    let white = CGColor(gray: 1, alpha: 1)

    // Dial: outer ring with inner shadow feel
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -6), blur: 14, color: CGColor(gray: 0, alpha: 0.30))
    ctx.setStrokeColor(white); ctx.setLineWidth(46)
    ctx.addEllipse(in: CGRect(x: c.x - 270, y: c.y - 270, width: 540, height: 540)); ctx.strokePath()
    ctx.restoreGState()

    // Tick marks around the dial (every 30°, longer at 12/3/6/9)
    ctx.setStrokeColor(CGColor(gray: 1, alpha: 0.9)); ctx.setLineCap(.round)
    for i in 0..<24 {
        let a = CGFloat(i) * .pi / 12
        let major = i % 6 == 0
        let r1: CGFloat = major ? 175 : 192, r2: CGFloat = 222
        ctx.setLineWidth(major ? 16 : 9)
        ctx.move(to: CGPoint(x: c.x + cos(a) * r1, y: c.y + sin(a) * r1))
        ctx.addLine(to: CGPoint(x: c.x + cos(a) * r2, y: c.y + sin(a) * r2))
        ctx.strokePath()
    }

    // Keyhole: circle + tapered slot, white with a soft shadow
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -5), blur: 10, color: CGColor(gray: 0, alpha: 0.35))
    ctx.setFillColor(white)
    let kr: CGFloat = 62
    let kc = CGPoint(x: c.x, y: c.y + 38)
    let hole = CGMutablePath()
    hole.move(to: CGPoint(x: kc.x - 30, y: kc.y - 20))
    hole.addLine(to: CGPoint(x: kc.x + 30, y: kc.y - 20))
    hole.addLine(to: CGPoint(x: kc.x + 52, y: kc.y - 150))
    hole.addQuadCurve(to: CGPoint(x: kc.x - 52, y: kc.y - 150), control: CGPoint(x: kc.x, y: kc.y - 172))
    hole.closeSubpath()
    // Circle and slot filled separately so their overlap can't cancel out.
    ctx.beginTransparencyLayer(auxiliaryInfo: nil)
    ctx.addEllipse(in: CGRect(x: kc.x - kr, y: kc.y - kr, width: kr * 2, height: kr * 2)); ctx.fillPath()
    ctx.addPath(hole); ctx.fillPath()
    ctx.endTransparencyLayer()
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
print("wrote icon to \(outDir.path)")
