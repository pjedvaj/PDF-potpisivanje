import Foundation
import AppKit
import CoreGraphics

enum StampGenerator {
    static func generateStampPNG(
        ime: String,
        izdavatelj: String,
        tsaUsed: String?,
        addStamp: Bool
    ) -> Data? {
        guard addStamp else { return nil }

        let width: CGFloat = 1520
        let height: CGFloat = 380

        let colorSpace = CGColorSpaceCreateDeviceRGB()
        guard let ctx = CGContext(
            data: nil,
            width: Int(width),
            height: Int(height),
            bitsPerComponent: 8,
            bytesPerRow: 0,
            space: colorSpace,
            bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
        ) else {
            return nil
        }

        // Flip koordinatni sustav da (0,0) bude gore lijevo (kao u PIL-u)
        ctx.translateBy(x: 0, y: height)
        ctx.scaleBy(x: 1.0, y: -1.0)

        // Pozadina
        ctx.setFillColor(NSColor(red: 248/255, green: 251/255, blue: 255/255, alpha: 1.0).cgColor)
        ctx.fill(CGRect(x: 0, y: 0, width: width, height: height))

        // Plavi okvir (debljina 8 px)
        ctx.setStrokeColor(NSColor(red: 15/255, green: 82/255, blue: 186/255, alpha: 1.0).cgColor)
        ctx.setLineWidth(8.0)
        ctx.stroke(CGRect(x: 6, y: 6, width: width - 12, height: height - 12))

        // Zelena kvačica lijevo
        ctx.setStrokeColor(NSColor(red: 34/255, green: 139/255, blue: 34/255, alpha: 1.0).cgColor)
        ctx.setLineWidth(24.0)
        ctx.setLineCap(.round)
        ctx.setLineJoin(.round)

        ctx.beginPath()
        ctx.move(to: CGPoint(x: 70, y: 195))
        ctx.addLine(to: CGPoint(x: 125, y: 250))
        ctx.addLine(to: CGPoint(x: 235, y: 130))
        ctx.strokePath()
        
        // Priprema teksta
        let df = DateFormatter()
        df.dateFormat = "dd.MM.yyyy. HH:mm:ss"
        let datumStr = df.string(from: Date())
        let textX: CGFloat = 290

        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = NSGraphicsContext(cgContext: ctx, flipped: true)

        let titleFont = NSFont.boldSystemFont(ofSize: 44)
        let bodyFont = NSFont.systemFont(ofSize: 36)
        let smallFont = NSFont.systemFont(ofSize: 32)

        let titleAttrs: [NSAttributedString.Key: Any] = [
            .font: titleFont,
            .foregroundColor: NSColor(red: 15/255, green: 82/255, blue: 186/255, alpha: 1.0)
        ]
        let nameAttrs: [NSAttributedString.Key: Any] = [
            .font: bodyFont,
            .foregroundColor: NSColor(red: 20/255, green: 20/255, blue: 20/255, alpha: 1.0)
        ]
        let metaAttrs: [NSAttributedString.Key: Any] = [
            .font: smallFont,
            .foregroundColor: NSColor(red: 80/255, green: 80/255, blue: 80/255, alpha: 1.0)
        ]

        NSString(string: "ELEKTRONIČKI POTPISANO").draw(at: NSPoint(x: textX, y: 38), withAttributes: titleAttrs)
        NSString(string: "Potpisnik: \(ime)").draw(at: NSPoint(x: textX, y: 112), withAttributes: nameAttrs)

        let timeLabel = tsaUsed != nil ? "Vrijeme (TSA): \(datumStr)" : "Lokalno vrijeme: \(datumStr)"
        NSString(string: timeLabel).draw(at: NSPoint(x: textX, y: 175), withAttributes: metaAttrs)
        NSString(string: "Izdavatelj: \(izdavatelj)").draw(at: NSPoint(x: textX, y: 235), withAttributes: metaAttrs)

        let standardLabel = tsaUsed != nil
            ? "Standard: PAdES-B-T (eIDAS) | \(tsaUsed!)"
            : "Standard: PAdES-B-B (eIDAS)"
        NSString(string: standardLabel).draw(at: NSPoint(x: textX, y: 295), withAttributes: metaAttrs)

        NSGraphicsContext.restoreGraphicsState()

        guard let cgImage = ctx.makeImage() else { return nil }
        let bitmapRep = NSBitmapImageRep(cgImage: cgImage)
        return bitmapRep.representation(using: .png, properties: [:])
    }
}

