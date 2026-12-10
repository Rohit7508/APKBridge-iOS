import XCTest
@testable import APKBridge

final class CameraLabTests: XCTestCase {
    func testFiftyHertzMainsOffersWholeCycleShutters() {
        let options = CameraLabShutterCalculator.options(flickerHz: 100)
        guard let twentyFive = options.first(where: { $0.fps == 25 }),
              let twentyFiveShutter = twentyFive.shutter,
              let thirty = options.first(where: { $0.fps == 30 }),
              let thirtyShutter = thirty.shutter else {
            return XCTFail("Expected flicker-safe options")
        }
        XCTAssertEqual(twentyFiveShutter, 0.02, accuracy: 0.000001)
        XCTAssertEqual(thirtyShutter, 0.02, accuracy: 0.000001)
    }

    func testFoldedFrequencyExplainsCameraAliasing() {
        XCTAssertEqual(FlickerEngine.folded(100, sampleRate: 60), 20, accuracy: 0.000001)
        XCTAssertEqual(FlickerEngine.folded(120, sampleRate: 240), 120, accuracy: 0.000001)
    }

    func testPresetUsesFlickerAwareThirtyFrameShutter() {
        let preset = CameraLabPreset.all.first(where: { $0.fps == 30 })
        XCTAssertEqual(preset?.shutterDenominator, 50)
    }
}
