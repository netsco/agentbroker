// Frames a window screenshot in place: transparent padding, a hairline edge and a soft shadow
// that follow the window's own shape, so a light window still stands out on a white page.
// Usage: frame <png>...
import AppKit

for path in CommandLine.arguments.dropFirst() {
    let url = URL(fileURLWithPath: path)
    guard let src = NSBitmapImageRep(data: (try? Data(contentsOf: url)) ?? Data()), let cg = src.cgImage else { continue }
    let pad = 40, w = cg.width + 2 * pad, h = cg.height + 2 * pad
    let cs = CGColorSpace(name: CGColorSpace.sRGB)!
    guard let ctx = CGContext(data: nil, width: w, height: h, bitsPerComponent: 8, bytesPerRow: 0, space: cs,
                              bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) else { continue }
    let r = CGRect(x: pad, y: pad, width: cg.width, height: cg.height)
    // Soft shadow below, then a crisp edge all round, then the window itself on top.
    ctx.saveGState(); ctx.setShadow(offset: CGSize(width: 0, height: -12), blur: 34, color: CGColor(gray: 0, alpha: 0.22)); ctx.draw(cg, in: r); ctx.restoreGState()
    ctx.saveGState(); ctx.setShadow(offset: .zero, blur: 1.5, color: CGColor(gray: 0, alpha: 0.45)); ctx.draw(cg, in: r); ctx.restoreGState()
    ctx.draw(cg, in: r)
    guard let out = ctx.makeImage() else { continue }
    let rep = NSBitmapImageRep(cgImage: out)
    try? rep.representation(using: .png, properties: [:])?.write(to: url)
}
