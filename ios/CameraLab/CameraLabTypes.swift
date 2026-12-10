import AVFoundation
import Foundation

enum CameraLabCaptureMode: String {
    case camera
    case analyzer
}

struct CameraLabPreset: Identifiable, Hashable {
    let id: String
    let title: String
    let fps: Int
    let shutterDenominator: Double
    let width: Int32
    let height: Int32

    init(title: String, fps: Int, shutterDenominator: Double, width: Int32 = 3840, height: Int32 = 2160) {
        self.id = title
        self.title = title
        self.fps = fps
        self.shutterDenominator = shutterDenominator
        self.width = width
        self.height = height
    }

    static let all: [CameraLabPreset] = [
        .init(title: "24p · 1/50 · 4K", fps: 24, shutterDenominator: 50),
        .init(title: "25p · 1/50 · 4K", fps: 25, shutterDenominator: 50),
        .init(title: "30p · 1/50 · 4K", fps: 30, shutterDenominator: 50),
        .init(title: "50p · 1/100 · 4K", fps: 50, shutterDenominator: 100),
        .init(title: "60p · 1/100 · 4K", fps: 60, shutterDenominator: 100),
        .init(title: "120p · 1/200 · 1080p", fps: 120, shutterDenominator: 200, width: 1920, height: 1080)
    ]
}

enum FlickerVerdict: String {
    case collecting = "Collecting samples"
    case none = "No significant flicker"
    case mild = "Mild flicker"
    case strong = "Strong flicker"
}

struct FlickerReport: Equatable {
    var sampleCount = 0
    var validSampleCount = 0
    var droppedFrameCount = 0
    var nominalSampleRate = 0.0
    var measuredSampleRate = 0.0
    var timingQuality = 0.0
    var meanLuma = 0.0
    var percentFlicker = 0.0
    var flickerIndex = 0.0
    var variationPercent = 0.0
    var dominantFrequency: Double?
    var peakStrength = 0.0
    var confidence = 0.0
    var aliasWarning: String?
    var spectrum: [Float] = []
    var spectrumBinHz = 0.0
    var waveform: [Float] = []
    var waveformMonitor: [[Float]] = []
    var clippedPercent = 0.0
    var crushedPercent = 0.0
    var verdict: FlickerVerdict = .collecting

    var isReady: Bool { validSampleCount >= FlickerEngine.minimumSampleCount }

    static let empty = FlickerReport()
}

struct CameraLabSceneInfo: Equatable {
    var meanLuma = 0.0
    var iso: Float = 0
    var exposureSeconds = 0.0
    var kelvin: Float = 0
    var ev100 = 0.0
    var clippedPercent = 0.0
    var crushedPercent = 0.0
    var description = "—"

    static let empty = CameraLabSceneInfo()
}

struct CameraLabFrameSettings {
    var fps = 24
    var filterEnabled = false
    var autoFilter = true
    var look: LookPreset = .cinematic
}
