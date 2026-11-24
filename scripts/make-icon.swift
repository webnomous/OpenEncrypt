// Renders Resources/AppIcon.icns from vector shapes (no fonts, symbols or external images).
// Usage: swift scripts/make-icon.swift Resources/AppIcon.icns
import AppKit

let output = URL(fileURLWithPath: CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "AppIcon.icns")
let iconset = FileManager.default.temporaryDirectory.appendingPathComponent("AppIcon-\(UUID().uuidString).iconset")
try FileManager.default.createDirectory(at: iconset, withIntermediateDirectories: true)

func render(pixels: Int) -> Data {
    let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: pixels, pixelsHigh: pixels,
                               bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                               colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    let s = CGFloat(pixels) / 1024
    let ctx = NSGraphicsContext.current!.cgContext
    ctx.scaleBy(x: s, y: s)

    // Squircle tile on the macOS icon grid (824 pt inside a 1024 canvas).
    let tile = NSRect(x: 100, y: 100, width: 824, height: 824)
    let shape = NSBezierPath(roundedRect: tile, xRadius: 185, yRadius: 185)
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -10), blur: 28, color: NSColor.black.withAlphaComponent(0.35).cgColor)
    NSColor.black.setFill(); shape.fill()
    ctx.restoreGState()

    shape.addClip()
    NSGradient(colors: [NSColor(srgbRed: 0.05, green: 0.16, blue: 0.42, alpha: 1),
                        NSColor(srgbRed: 0.10, green: 0.46, blue: 0.86, alpha: 1),
                        NSColor(srgbRed: 0.33, green: 0.86, blue: 0.94, alpha: 1)])!
        .draw(in: tile, angle: 65)
    // Glass sheen across the top half.
    NSGradient(colors: [NSColor.white.withAlphaComponent(0.38), NSColor.white.withAlphaComponent(0.0)])!
        .draw(in: NSBezierPath(ovalIn: NSRect(x: 40, y: 520, width: 944, height: 560)), angle: -90)

    // Padlock: shackle + body with a keyhole.
    let white = NSColor.white
    let shackle = NSBezierPath()
    shackle.lineWidth = 62
    shackle.lineCapStyle = .round
    shackle.move(to: NSPoint(x: 382, y: 560))
    shackle.line(to: NSPoint(x: 382, y: 590))
    shackle.appendArc(withCenter: NSPoint(x: 512, y: 590), radius: 130, startAngle: 180, endAngle: 0, clockwise: true)
    shackle.line(to: NSPoint(x: 642, y: 560))
    white.setStroke(); shackle.stroke()

    let body = NSBezierPath(roundedRect: NSRect(x: 300, y: 250, width: 424, height: 320), xRadius: 64, yRadius: 64)
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -6), blur: 18, color: NSColor.black.withAlphaComponent(0.25).cgColor)
    white.setFill(); body.fill()
    ctx.restoreGState()

    let keyhole = NSBezierPath(ovalIn: NSRect(x: 476, y: 410, width: 72, height: 72))
    keyhole.append(NSBezierPath(roundedRect: NSRect(x: 494, y: 318, width: 36, height: 120), xRadius: 18, yRadius: 18))
    NSColor(srgbRed: 0.08, green: 0.30, blue: 0.66, alpha: 1).setFill(); keyhole.fill()

    NSGraphicsContext.restoreGraphicsState()
    return rep.representation(using: .png, properties: [:])!
}

for (points, scale) in [(16, 1), (16, 2), (32, 1), (32, 2), (128, 1), (128, 2), (256, 1), (256, 2), (512, 1), (512, 2)] {
    let name = scale == 1 ? "icon_\(points)x\(points).png" : "icon_\(points)x\(points)@2x.png"
    try render(pixels: points * scale).write(to: iconset.appendingPathComponent(name))
}

let iconutil = Process()
iconutil.executableURL = URL(fileURLWithPath: "/usr/bin/iconutil")
iconutil.arguments = ["-c", "icns", iconset.path, "-o", output.path]
try iconutil.run()
iconutil.waitUntilExit()
try? FileManager.default.removeItem(at: iconset)
exit(iconutil.terminationStatus)
