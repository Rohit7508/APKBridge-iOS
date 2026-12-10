import Foundation

struct CameraLabShutterOption: Identifiable {
    let id: String
    let fps: Double
    let shutter: Double?
    let angle: Double?

    var isSafe: Bool { shutter != nil }
    var fpsText: String { fps == fps.rounded() ? "\(Int(fps))" : String(format: "%.3f", fps) }
    var shutterText: String { shutter.map(CameraLabShutterCalculator.fraction) ?? "—" }
}

enum CameraLabShutterCalculator {
    static let commonFrameRates: [Double] = [23.976, 24, 25, 29.97, 30, 48, 50, 59.94, 60, 100, 120, 240]

    static func flickerFreeShutters(flickerHz: Double, longest: Double) -> [Double] {
        guard flickerHz > 0, longest > 0 else { return [] }
        return (1...200).map { Double($0) / flickerHz }.filter { $0 <= longest + 0.000000001 }
    }

    static func options(flickerHz: Double) -> [CameraLabShutterOption] {
        commonFrameRates.map { frameRate in
            let frameDuration = 1 / frameRate
            let cinematicTarget = frameDuration / 2
            let safe = flickerFreeShutters(flickerHz: flickerHz, longest: frameDuration)
            let shutter = safe.min { abs($0 - cinematicTarget) < abs($1 - cinematicTarget) }
            return CameraLabShutterOption(id: "\(frameRate)-\(flickerHz)", fps: frameRate,
                                          shutter: shutter, angle: shutter.map { $0 * frameRate * 360 })
        }
    }

    static func fraction(_ seconds: Double) -> String {
        guard seconds > 0, seconds.isFinite else { return "—" }
        return seconds >= 1 ? String(format: "%.1f s", seconds) : "1/\(Int((1 / seconds).rounded()))"
    }
}
