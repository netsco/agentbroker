import AppKit
import CoreImage
import AgentBrokerCore

/// Finds a two-factor setup key on the clipboard (the entry editor's Paste QR Code): an otpauth link or key copied as text,
/// or a copied QR code image (Control-click it in the browser › Copy Image, or a screenshot).
enum SetupKeyReader {
    /// The text that parses as a setup key, or nil.
    static func fromPasteboard(_ pb: NSPasteboard = .general) -> String? {
        if let s = pb.string(forType: .string), (try? TOTPSetup.parse(s)) != nil { return s }
        guard let images = pb.readObjects(forClasses: [NSImage.self]) as? [NSImage] else { return nil }
        for image in images { if let s = fromImage(image) { return s } }
        return nil
    }

    /// Decodes QR codes in an image; the first that holds a setup key.
    static func fromImage(_ image: NSImage) -> String? {
        guard let tiff = image.tiffRepresentation, let ci = CIImage(data: tiff),
              let detector = CIDetector(ofType: CIDetectorTypeQRCode, context: nil, options: [CIDetectorAccuracy: CIDetectorAccuracyHigh]) else { return nil }
        for case let f as CIQRCodeFeature in detector.features(in: ci) {
            if let s = f.messageString, (try? TOTPSetup.parse(s)) != nil { return s }
        }
        return nil
    }

    /// What went wrong, in words, for a key that didn't parse.
    static func explain(_ error: Error) -> String {
        switch error as? TOTPSetup.ParseError {
        case .notTimeBased?: L("That QR code is for counter-based codes (HOTP), which AgentBroker can't make.")
        case .unsupportedAlgorithm(let a)?: String(format: L("That QR code uses %@ codes; AgentBroker only makes SHA-1 codes."), a)
        case .unsupportedParameters?: L("That QR code asks for a code length or time step AgentBroker can't store.")
        default: L("That isn't a two-factor setup key or QR code.")
        }
    }
}
