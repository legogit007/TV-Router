// Renders the README banner, GitHub's social preview (one drawing) and the
// README's download button. The banner uses the app's own colours and route line: solid cyan to a country, thin
// grey for the normal connection, and a branch that ends where trackers are
// blocked. No third-party names or logos.
//
//   swiftc -O -parse-as-library branding/LogoGeometry.swift branding/hero.swift -o /tmp/tvr-hero
//   /tmp/tvr-hero branding
//
// The "TV Router" wordmark is the outline in tv-router-banner.svg (made by
// logo.swift), so no font is needed for it. The other text is Roboto, set with
// ROBOTO_TTF (default: Android Studio's copy).
import Foundation
import CoreGraphics
import CoreText
import ImageIO
import UniformTypeIdentifiers

// The same values as the app's colour scheme (ui/Theme.kt).
let BACKGROUND = Logo.color("#101415")
let PANEL = Logo.color("#1C2021")
let ON_SURFACE = Logo.color("#DFE3E4")
let MUTED = Logo.color("#BEC8CB")
let ROUTE = Logo.color("#76D4E7")
let space = CGColorSpace(name: CGColorSpace.sRGB)!

func font(_ size: CGFloat, _ weight: CGFloat) -> CTFont {
    let file = ProcessInfo.processInfo.environment["ROBOTO_TTF"]
        ?? "/Applications/Android Studio.app/Contents/plugins/design-tools/resources/layoutlib/data/fonts/Roboto-Regular.ttf"
    guard let descs = CTFontManagerCreateFontDescriptorsFromURL(URL(fileURLWithPath: file) as CFURL) as? [CTFontDescriptor],
          let first = descs.first else { fatalError("Set ROBOTO_TTF to Roboto's variable font") }
    let d = CTFontDescriptorCreateCopyWithAttributes(first, [kCTFontVariationAttribute: [0x77676874: weight]] as CFDictionary)
    return CTFontCreateWithFontDescriptor(d, size, nil)
}

func line(_ s: String, _ f: CTFont, _ color: CGColor) -> CTLine {
    CTLineCreateWithAttributedString(NSAttributedString(string: s, attributes: [
        kCTFontAttributeName as NSAttributedString.Key: f,
        kCTForegroundColorAttributeName as NSAttributedString.Key: color]))
}

func text(_ c: CGContext, _ s: String, _ f: CTFont, _ color: CGColor, x: CGFloat, baseline: CGFloat, centered: Bool = false) {
    let l = line(s, f, color)
    let w = CGFloat(CTLineGetTypographicBounds(l, nil, nil, nil))
    c.saveGState()
    c.translateBy(x: centered ? x - w / 2 : x, y: baseline)
    c.scaleBy(x: 1, y: -1)
    c.textPosition = .zero
    CTLineDraw(l, c)
    c.restoreGState()
}

// Reads the path syntax Logo.pathData writes: absolute M, L, Q, C and Z.
func parsePath(_ d: String) -> CGPath {
    let p = CGMutablePath()
    let scanner = Scanner(string: d)
    scanner.charactersToBeSkipped = CharacterSet(charactersIn: " ,")
    func pt() -> CGPoint { CGPoint(x: scanner.scanDouble()!, y: scanner.scanDouble()!) }
    while let command = scanner.scanCharacter() {
        switch command {
        case "M": p.move(to: pt())
        case "L": p.addLine(to: pt())
        case "Q": let a = pt(); p.addQuadCurve(to: pt(), control: a)
        case "C": let a = pt(), b = pt(); p.addCurve(to: pt(), control1: a, control2: b)
        case "Z": p.closeSubpath()
        default: fatalError("Unexpected path command \(command)")
        }
    }
    return p
}

// The wordmark is the last path of the banner SVG.
func wordmark(_ dir: String) -> CGPath {
    let svg = try! String(contentsOfFile: "\(dir)/tv-router-banner.svg", encoding: .utf8)
    let d = svg.components(separatedBy: " d=\"").last!.components(separatedBy: "\"").first!
    return parsePath(d)
}

func stroke(_ c: CGContext, _ p: CGPath, _ color: CGColor, _ w: CGFloat) {
    c.addPath(p); c.setStrokeColor(color); c.setLineWidth(w)
    c.setLineCap(.round); c.setLineJoin(.round); c.strokePath()
}

func fill(_ c: CGContext, _ p: CGPath, _ color: CGColor) { c.addPath(p); c.setFillColor(color); c.fillPath() }

// A route: level where it leaves the TV and where it arrives.
func route(_ a: CGPoint, _ b: CGPoint) -> CGPath {
    let p = CGMutablePath(), mx = (a.x + b.x) / 2
    p.move(to: a)
    p.addCurve(to: b, control1: CGPoint(x: mx, y: a.y), control2: CGPoint(x: mx, y: b.y))
    return p
}

// The point a third of the way along route(a, b), and the direction there.
func branchPoint(_ a: CGPoint, _ b: CGPoint) -> (at: CGPoint, slope: CGFloat) {
    let t: CGFloat = 0.36, u = 1 - t, mx = (a.x + b.x) / 2
    let x = u * u * u * a.x + 3 * u * t * mx + t * t * t * b.x
    let y = a.y + (b.y - a.y) * t * t * (3 - 2 * t)
    let dx = 3 * u * u * (mx - a.x) + 3 * t * t * (b.x - mx)
    return (CGPoint(x: x, y: y), 6 * u * t * (b.y - a.y) / dx)
}

// One app's row on the TV: its tile, with a plain glyph, and its name.
func appRow(_ c: CGContext, x left: CGFloat, y: CGFloat, _ name: String, _ hex: String, glyph: Int) {
    let r: CGFloat = 19, x = left + r
    fill(c, Logo.rrect(left, y - r, 2 * r, 2 * r, 9), Logo.color(hex))
    switch glyph {
    case 0: // play
        fill(c, Logo.polygon([(x - 5.5, y - 9), (x + 10, y), (x - 5.5, y + 9)]), BACKGROUND)
    case 1: // ball
        stroke(c, Logo.circle(x, y, 9), BACKGROUND, 3)
        let seam = CGMutablePath()
        seam.move(to: CGPoint(x: x - 9, y: y)); seam.addLine(to: CGPoint(x: x + 9, y: y))
        stroke(c, seam, BACKGROUND, 3)
    default: // equaliser
        for (i, h) in [CGFloat(10), 18, 13].enumerated() {
            fill(c, Logo.rrect(x - 9 + CGFloat(i) * 7, y + 9 - h, 4, h, 1.5), BACKGROUND)
        }
    }
    text(c, name, font(22, 500), ON_SURFACE, x: left + 2 * r + 14, baseline: y + 8)
}

// The country badge, as in the app: a ring around the country's code.
func badge(_ c: CGContext, _ centre: CGPoint, _ code: String) {
    let ring = Logo.rrect(centre.x - 36, centre.y - 22, 72, 44, 17)
    fill(c, ring, BACKGROUND)
    stroke(c, ring, ROUTE, 4)
    text(c, code, font(23, 700), ON_SURFACE, x: centre.x, baseline: centre.y + 8, centered: true)
}

func context(_ w: Int, _ h: Int) -> CGContext {
    CGContext(data: nil, width: w, height: h, bitsPerComponent: 8, bytesPerRow: 0,
              space: space, bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue)!
}

// 1280 units wide and `height` tall, drawn at `k` pixels a unit.
func hero(_ k: CGFloat, height: CGFloat, corner: CGFloat, brand: String) -> CGImage {
    let c = context(Int(1280 * k), Int(height * k))
    c.translateBy(x: 0, y: height * k); c.scaleBy(x: k, y: -k)
    c.interpolationQuality = .high
    if corner > 0 { c.addPath(Logo.rrect(0, 0, 1280, height, corner)); c.clip() }
    fill(c, CGPath(rect: CGRect(x: 0, y: 0, width: 1280, height: height), transform: nil), BACKGROUND)

    let mid = height / 2

    // Left: the logo, and what the app does.
    let ink = Logo.inkBounds, s = 62 / ink.height, left: CGFloat = 64, top = mid - 150
    Logo.draw(c, CGAffineTransform(translationX: left - ink.minX * s, y: top - ink.minY * s).scaledBy(x: s, y: s))
    let word = wordmark(brand), wb = word.boundingBoxOfPath, ws = 38 / wb.height
    var place = CGAffineTransform(translationX: left + ink.width * s + 20 - wb.minX * ws, y: top + 10 - wb.minY * ws).scaledBy(x: ws, y: ws)
    fill(c, word.copy(using: &place)!, Logo.color(Logo.textHex))

    let headline = font(49, 600), body = font(23, 400)
    text(c, "Every app on your TV", headline, ON_SURFACE, x: left - 3, baseline: mid - 8)
    text(c, "takes its own route", headline, ON_SURFACE, x: left - 1, baseline: mid + 50)
    text(c, "Pick a country for each app over WireGuard,", body, MUTED, x: left, baseline: mid + 108)
    text(c, "and block ads and trackers on the way.", body, MUTED, x: left, baseline: mid + 140)

    // Right: a TV with three apps, and where each one's traffic goes.
    let tv = CGRect(x: 588, y: mid - 97, width: 252, height: 164)
    let rows = [tv.midY - 50, tv.midY, tv.midY + 50], ends = [mid - 122, mid + 14, mid + 122]
    let badgeX: CGFloat = 1006, labelX: CGFloat = 1056

    let start = CGPoint(x: tv.maxX, y: rows[0]), uk = CGPoint(x: badgeX - 36, y: ends[0])
    let split = branchPoint(start, uk), blockedAt = CGPoint(x: 966, y: mid - 54)
    let trackers = CGMutablePath()
    trackers.move(to: split.at)
    trackers.addCurve(to: CGPoint(x: blockedAt.x - 13, y: blockedAt.y),
                      control1: CGPoint(x: split.at.x + 26, y: split.at.y + 26 * split.slope),
                      control2: CGPoint(x: split.at.x + 22, y: blockedAt.y))
    stroke(c, trackers, MUTED, 3)
    stroke(c, route(CGPoint(x: tv.maxX, y: rows[2]), CGPoint(x: labelX - 16, y: ends[2])), MUTED, 3)
    stroke(c, route(CGPoint(x: tv.maxX, y: rows[1]), CGPoint(x: badgeX - 36, y: ends[1])), ROUTE, 5.5)
    stroke(c, route(start, uk), ROUTE, 5.5)

    let frame = Logo.rrect(tv.minX, tv.minY, tv.width, tv.height, 18)
    fill(c, frame, PANEL)
    stroke(c, frame, ON_SURFACE, 5)
    let stand = CGMutablePath()
    stand.move(to: CGPoint(x: tv.midX - 44, y: tv.maxY + 18)); stand.addLine(to: CGPoint(x: tv.midX + 44, y: tv.maxY + 18))
    stroke(c, stand, ON_SURFACE, 5)
    for (i, app) in [("Video", "#FFC24B"), ("Sport", "#AECFAD"), ("Music", "#CDE7ED")].enumerated() {
        appRow(c, x: tv.minX + 26, y: rows[i], app.0, app.1, glyph: i)
    }

    stroke(c, Logo.circle(blockedAt.x, blockedAt.y, 12), MUTED, 3)
    let bar = CGMutablePath()
    bar.move(to: CGPoint(x: blockedAt.x - 8.5, y: blockedAt.y - 8.5)); bar.addLine(to: CGPoint(x: blockedAt.x + 8.5, y: blockedAt.y + 8.5))
    stroke(c, bar, MUTED, 3)

    let country = font(23, 500), note = font(21, 400)
    badge(c, CGPoint(x: badgeX, y: ends[0]), "GB")
    text(c, "United Kingdom", country, ON_SURFACE, x: labelX, baseline: ends[0] + 8)
    text(c, "Trackers blocked", note, MUTED, x: blockedAt.x + 24, baseline: blockedAt.y + 7)
    badge(c, CGPoint(x: badgeX, y: ends[1]), "JP")
    text(c, "Japan", country, ON_SURFACE, x: labelX, baseline: ends[1] + 8)
    text(c, "Normal connection", note, MUTED, x: labelX, baseline: ends[2] + 7)
    return c.makeImage()!
}

// The README's main button, the same size and margins as badge-obtainium.png
// so the two line up side by side.
func downloadBadge() -> CGImage {
    let c = context(646, 250)
    c.translateBy(x: 0, y: 250); c.scaleBy(x: 1, y: -1)
    let ink = Logo.color("#00363E")
    fill(c, Logo.rrect(42, 42, 562, 166, 20), ROUTE)
    let arrow = CGMutablePath()
    arrow.move(to: CGPoint(x: 125, y: 80)); arrow.addLine(to: CGPoint(x: 125, y: 138))
    arrow.move(to: CGPoint(x: 100, y: 114)); arrow.addLine(to: CGPoint(x: 125, y: 139)); arrow.addLine(to: CGPoint(x: 150, y: 114))
    arrow.move(to: CGPoint(x: 90, y: 146)); arrow.addLine(to: CGPoint(x: 90, y: 170)); arrow.addLine(to: CGPoint(x: 160, y: 170)); arrow.addLine(to: CGPoint(x: 160, y: 146))
    stroke(c, arrow, ink, 11)
    text(c, "Download for", font(34, 500), ink, x: 202, baseline: 97)
    text(c, "Android TV", font(72, 600), ink, x: 199, baseline: 172)
    return c.makeImage()!
}

func save(_ image: CGImage, _ path: String) {
    let d = CGImageDestinationCreateWithURL(URL(fileURLWithPath: path) as CFURL, UTType.png.identifier as CFString, 1, nil)!
    CGImageDestinationAddImage(d, image, nil)
    guard CGImageDestinationFinalize(d) else { fatalError("Couldn't write \(path)") }
}

@main enum Main {
    static func main() {
        let dir = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "branding"
        // Transparent corners, so the banner sits well on GitHub's light and dark pages.
        save(hero(2, height: 460, corner: 28, brand: dir), "\(dir)/readme-hero.png")
        // GitHub Settings › Social preview: 1280 x 640, under 1 MB, solid to the edges.
        save(hero(1, height: 640, corner: 0, brand: dir), "\(dir)/social-preview.png")
        save(downloadBadge(), "\(dir)/badge-download.png")
    }
}
