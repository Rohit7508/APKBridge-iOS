import CoreImage
import CoreImage.CIFilterBuiltins
import CoreVideo

enum LookPreset: String, CaseIterable, Identifiable {
    case natural = "Natural"
    case cinematic = "Cinematic"
    case warm = "Warm"
    case cool = "Cool"
    case noir = "Noir"
    case lowLight = "Low light"

    var id: String { rawValue }
}

final class LiveFilterEngine {
    private let context = CIContext(options: [.cacheIntermediates: false])

    func render(pixelBuffer: CVPixelBuffer, look: LookPreset, maxDimension: CGFloat) -> CGImage? {
        var image = CIImage(cvPixelBuffer: pixelBuffer)
        let longest = max(image.extent.width, image.extent.height)
        if longest > maxDimension {
            let scale = maxDimension / longest
            image = image.transformed(by: CGAffineTransform(scaleX: scale, y: scale))
        }
        return context.createCGImage(apply(look, to: image), from: image.extent)
    }

    static func autoLook(for scene: CameraLabSceneInfo) -> LookPreset {
        if scene.meanLuma < 0.15 || scene.ev100 < 4 { return .lowLight }
        if scene.clippedPercent > 5 { return .cinematic }
        if scene.kelvin > 0 && scene.kelvin < 3600 { return .warm }
        if scene.kelvin > 7000 { return .cool }
        return .cinematic
    }

    private func apply(_ look: LookPreset, to image: CIImage) -> CIImage {
        switch look {
        case .natural:
            return image
        case .cinematic:
            return color(image, saturation: 0.9, contrast: 1.12, brightness: -0.02)
        case .warm:
            return tint(color(image, saturation: 1.05, contrast: 1.04, brightness: 0.01), red: 1.08, green: 1.02, blue: 0.88)
        case .cool:
            return tint(color(image, saturation: 0.85, contrast: 1.08, brightness: -0.03), red: 0.92, green: 0.98, blue: 1.1)
        case .noir:
            let filter = CIFilter.photoEffectNoir()
            filter.inputImage = image
            return filter.outputImage ?? image
        case .lowLight:
            let filter = CIFilter.exposureAdjust()
            filter.inputImage = image
            filter.ev = 0.7
            return filter.outputImage ?? image
        }
    }

    private func color(_ image: CIImage, saturation: Float, contrast: Float, brightness: Float) -> CIImage {
        let filter = CIFilter.colorControls()
        filter.inputImage = image
        filter.saturation = saturation
        filter.contrast = contrast
        filter.brightness = brightness
        return filter.outputImage ?? image
    }

    private func tint(_ image: CIImage, red: CGFloat, green: CGFloat, blue: CGFloat) -> CIImage {
        let filter = CIFilter.colorMatrix()
        filter.inputImage = image
        filter.rVector = CIVector(x: red, y: 0, z: 0, w: 0)
        filter.gVector = CIVector(x: 0, y: green, z: 0, w: 0)
        filter.bVector = CIVector(x: 0, y: 0, z: blue, w: 0)
        return filter.outputImage ?? image
    }
}
