import Accelerate
import CoreVideo
import Foundation

final class FlickerEngine {
    static let minimumSampleCount = 64

    private let maximumSampleCount = 256
    private let waveformColumns = 96
    private let waveformLevels = 64
    private let rowBins = 64
    private let lock = NSLock()
    private let fftSetup: FFTSetup
    private var lumaSamples: [Float] = []
    private var timestamps: [Double] = []
    private var rowProfile: [Float] = []
    private var waveformGrid: [Float] = []
    private var clippedPercent = 0.0
    private var crushedPercent = 0.0
    private var nominalSampleRate = 0.0
    private var droppedFrameCount = 0
    private var invalidTimestampCount = 0

    init() {
        fftSetup = vDSP_create_fftsetup(8, FFTRadix(kFFTRadix2))!
    }

    deinit {
        vDSP_destroy_fftsetup(fftSetup)
    }

    func reset(nominalSampleRate: Double = 0) {
        lock.lock()
        lumaSamples.removeAll(keepingCapacity: true)
        timestamps.removeAll(keepingCapacity: true)
        rowProfile.removeAll(keepingCapacity: true)
        waveformGrid.removeAll(keepingCapacity: true)
        clippedPercent = 0
        crushedPercent = 0
        self.nominalSampleRate = nominalSampleRate
        droppedFrameCount = 0
        invalidTimestampCount = 0
        lock.unlock()
    }

    func noteDroppedFrame(at timestamp: CMTime) {
        guard timestamp.isValid else { return }
        lock.lock()
        droppedFrameCount += 1
        lock.unlock()
    }

    func ingest(pixelBuffer: CVPixelBuffer, timestamp: CMTime, nominalSampleRate: Double) {
        guard timestamp.isValid else { return }
        let seconds = timestamp.seconds
        guard seconds.isFinite else { return }

        let measurement = Self.measure(pixelBuffer: pixelBuffer, waveformColumns: waveformColumns,
                                       waveformLevels: waveformLevels, rowBins: rowBins)
        lock.lock()
        if let previous = timestamps.last {
            let interval = seconds - previous
            if interval <= 0 || !interval.isFinite {
                invalidTimestampCount += 1
                lock.unlock()
                return
            }
            if nominalSampleRate > 0 {
                let expected = 1.0 / nominalSampleRate
                if interval > expected * 1.75 {
                    droppedFrameCount += max(1, Int((interval / expected).rounded()) - 1)
                }
            }
        }
        self.nominalSampleRate = nominalSampleRate
        lumaSamples.append(measurement.mean)
        timestamps.append(seconds)
        if lumaSamples.count > maximumSampleCount {
            lumaSamples.removeFirst()
            timestamps.removeFirst()
        }
        rowProfile = measurement.rows
        waveformGrid = measurement.grid
        clippedPercent = measurement.clippedPercent
        crushedPercent = measurement.crushedPercent
        lock.unlock()
    }

    func report() -> FlickerReport {
        lock.lock()
        let samples = lumaSamples
        let times = timestamps
        let rows = rowProfile
        let grid = waveformGrid
        let clip = clippedPercent
        let crush = crushedPercent
        let nominal = nominalSampleRate
        let dropped = droppedFrameCount
        let invalid = invalidTimestampCount
        lock.unlock()

        var result = FlickerReport()
        result.sampleCount = samples.count
        result.nominalSampleRate = nominal
        result.droppedFrameCount = dropped
        result.clippedPercent = clip
        result.crushedPercent = crush
        result.waveform = Array(samples.suffix(128))
        result.waveformMonitor = Self.normalizedGrid(grid, columns: waveformColumns, levels: waveformLevels)
        result.meanLuma = Double(samples.last ?? 0)

        guard samples.count >= Self.minimumSampleCount, times.count == samples.count else { return result }
        let intervals = zip(times.dropFirst(), times.dropLast()).map { $0 - $1 }
        let stableIntervals = intervals.filter { $0 > 0 && $0.isFinite && $0 < 1.0 }
        guard let medianInterval = Self.median(stableIntervals), medianInterval > 0 else { return result }
        let sampleRate = 1.0 / medianInterval
        let powerOfTwoCount = samples.count >= 256 ? 256 : (samples.count >= 128 ? 128 : 64)
        guard let uniformSamples = Self.resample(samples: samples, times: times, count: powerOfTwoCount,
                                                 sampleRate: sampleRate) else { return result }

        result.validSampleCount = uniformSamples.count
        result.measuredSampleRate = sampleRate
        result.timingQuality = Double(stableIntervals.count) / Double(max(1, intervals.count))
        result.meanLuma = Double(uniformSamples.reduce(0, +)) / Double(uniformSamples.count)
        let sorted = uniformSamples.sorted()
        let low = Double(sorted[max(0, Int(Double(sorted.count) * 0.05))])
        let high = Double(sorted[min(sorted.count - 1, Int(Double(sorted.count) * 0.95))])
        let mean = result.meanLuma
        let variance = uniformSamples.reduce(0.0) { partial, value in
            partial + pow(Double(value) - mean, 2)
        } / Double(uniformSamples.count)
        result.percentFlicker = high + low > 0 ? (high - low) / (high + low) * 100 : 0
        let positiveArea = uniformSamples.reduce(0.0) { $0 + max(0, Double($1) - mean) }
        let totalArea = uniformSamples.reduce(0.0) { $0 + Double($1) }
        result.flickerIndex = totalArea > 0 ? positiveArea / totalArea : 0
        result.variationPercent = mean > 0 ? sqrt(variance) / mean * 100 : 0

        let spectrum = magnitudeSpectrum(uniformSamples)
        let binHz = sampleRate / Double(uniformSamples.count)
        result.spectrum = spectrum
        result.spectrumBinHz = binHz
        if let peak = peak(in: spectrum, from: max(1, Int(ceil(3.0 / binHz)))) {
            result.dominantFrequency = Double(peak.index) * binHz
            result.peakStrength = peak.strength
            let noiseBins = Array(spectrum.dropFirst(max(1, Int(ceil(3.0 / binHz)))))
            let noiseFloor = Self.median(noiseBins.map(Double.init)) ?? 0
            let timing = result.timingQuality
            let spectral = min(1.0, max(0.0, (peak.magnitude - noiseFloor) / max(peak.magnitude, 0.0001)))
            result.confidence = min(1.0, max(0.0, 0.55 * spectral + 0.3 * timing + 0.15 * min(1, Double(uniformSamples.count) / 256)))
            if result.confidence > 0.65 && result.percentFlicker > 2 {
                result.verdict = result.percentFlicker > 6 ? .strong : .mild
            } else {
                result.verdict = .none
            }
        }

        if let frequency = result.dominantFrequency {
            result.aliasWarning = Self.aliasWarning(frequency: frequency, sampleRate: sampleRate,
                                                    binHz: binHz, droppedFrameCount: dropped,
                                                    timingQuality: result.timingQuality)
        }
        if result.verdict != .none, let frequency = result.dominantFrequency {
            result.aliasWarning = result.aliasWarning ?? Self.explain(frequency: frequency, sampleRate: sampleRate,
                                                                      binHz: binHz)
        }
        if invalid > 0 && result.aliasWarning == nil {
            result.aliasWarning = "Some frames had invalid timestamps and were ignored."
        }
        return result
    }

    static func folded(_ frequency: Double, sampleRate: Double) -> Double {
        guard sampleRate > 0 else { return frequency }
        let remainder = frequency.truncatingRemainder(dividingBy: sampleRate)
        return remainder > sampleRate / 2 ? sampleRate - remainder : abs(remainder)
    }

    private struct Measurement {
        let mean: Float
        let rows: [Float]
        let grid: [Float]
        let clippedPercent: Double
        let crushedPercent: Double
    }

    private static func measure(pixelBuffer: CVPixelBuffer, waveformColumns: Int, waveformLevels: Int,
                                rowBins: Int) -> Measurement {
        CVPixelBufferLockBaseAddress(pixelBuffer, .readOnly)
        defer { CVPixelBufferUnlockBaseAddress(pixelBuffer, .readOnly) }
        let width = CVPixelBufferGetWidthOfPlane(pixelBuffer, 0)
        let height = CVPixelBufferGetHeightOfPlane(pixelBuffer, 0)
        let bytesPerRow = CVPixelBufferGetBytesPerRowOfPlane(pixelBuffer, 0)
        let format = CVPixelBufferGetPixelFormatType(pixelBuffer)
        let tenBit = format == kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange ||
            format == kCVPixelFormatType_420YpCbCr10BiPlanarFullRange
        let videoRange = format == kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange ||
            format == kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange
        let base = CVPixelBufferGetBaseAddressOfPlane(pixelBuffer, 0)
        guard width > 0, height > 0, bytesPerRow > 0, let base else {
            return Measurement(mean: 0, rows: [], grid: [], clippedPercent: 0, crushedPercent: 0)
        }

        func normalizedLuma(x: Int, y: Int) -> Float {
            let row = base.advanced(by: y * bytesPerRow)
            if tenBit {
                let offset = x * 2
                let low = UInt32(row.load(fromByteOffset: offset, as: UInt8.self))
                let high = UInt32(row.load(fromByteOffset: offset + 1, as: UInt8.self))
                let tenBitValue = (low | (high << 8)) >> 6
                let lower = videoRange ? 64.0 : 0.0
                let upper = videoRange ? 940.0 : 1023.0
                return Float(min(1, max(0, (Double(tenBitValue) - lower) / (upper - lower))))
            }
            let value = Double(row.load(fromByteOffset: x, as: UInt8.self))
            let lower = videoRange ? 16.0 : 0.0
            let upper = videoRange ? 235.0 : 255.0
            return Float(min(1, max(0, (value - lower) / (upper - lower))))
        }

        let horizontalStep = max(1, width / 64)
        var rows = [Float](repeating: 0, count: rowBins)
        for rowIndex in 0..<rowBins {
            let y = min(height - 1, rowIndex * height / rowBins)
            var total: Float = 0
            var count = 0
            var x = 0
            while x < width {
                total += normalizedLuma(x: x, y: y)
                count += 1
                x += horizontalStep
            }
            rows[rowIndex] = total / Float(max(1, count))
        }

        var grid = [Float](repeating: 0, count: waveformColumns * waveformLevels)
        let verticalStep = max(1, height / 72)
        var totalPixels = 0
        var clipped = 0
        var crushed = 0
        for column in 0..<waveformColumns {
            let x = min(width - 1, column * width / waveformColumns)
            var y = 0
            while y < height {
                let value = normalizedLuma(x: x, y: y)
                let level = min(waveformLevels - 1, Int(value * Float(waveformLevels)))
                grid[column * waveformLevels + level] += 1
                if value >= 0.98 { clipped += 1 }
                if value <= 0.02 { crushed += 1 }
                totalPixels += 1
                y += verticalStep
            }
        }
        var mean: Float = 0
        vDSP_meanv(rows, 1, &mean, vDSP_Length(rows.count))
        let denominator = Double(max(1, totalPixels))
        return Measurement(mean: mean, rows: rows, grid: grid,
                           clippedPercent: Double(clipped) / denominator * 100,
                           crushedPercent: Double(crushed) / denominator * 100)
    }

    private func magnitudeSpectrum(_ signal: [Float]) -> [Float] {
        let count = signal.count
        let log2Count = vDSP_Length(log2(Float(count)))
        var mean: Float = 0
        vDSP_meanv(signal, 1, &mean, vDSP_Length(count))
        var centered = [Float](repeating: 0, count: count)
        var negativeMean = -mean
        vDSP_vsadd(signal, 1, &negativeMean, &centered, 1, vDSP_Length(count))
        var window = [Float](repeating: 0, count: count)
        vDSP_hann_window(&window, vDSP_Length(count), Int32(vDSP_HANN_NORM))
        var windowed = [Float](repeating: 0, count: count)
        vDSP_vmul(centered, 1, window, 1, &windowed, 1, vDSP_Length(count))
        let halfCount = count / 2
        var real = [Float](repeating: 0, count: halfCount)
        var imaginary = [Float](repeating: 0, count: halfCount)
        var magnitudes = [Float](repeating: 0, count: halfCount)
        real.withUnsafeMutableBufferPointer { realBuffer in
            imaginary.withUnsafeMutableBufferPointer { imaginaryBuffer in
                var split = DSPSplitComplex(realp: realBuffer.baseAddress!, imagp: imaginaryBuffer.baseAddress!)
                windowed.withUnsafeBytes { rawBuffer in
                    let complexBuffer = rawBuffer.bindMemory(to: DSPComplex.self)
                    vDSP_ctoz(complexBuffer.baseAddress!, 2, &split, 1, vDSP_Length(halfCount))
                }
                vDSP_fft_zrip(fftSetup, &split, 1, log2Count, FFTDirection(FFT_FORWARD))
                vDSP_zvabs(&split, 1, &magnitudes, 1, vDSP_Length(halfCount))
            }
        }
        if !magnitudes.isEmpty { magnitudes[0] = 0 }
        return magnitudes
    }

    private func peak(in spectrum: [Float], from start: Int) -> (index: Int, magnitude: Double, strength: Double)? {
        guard start < spectrum.count else { return nil }
        let band = Array(spectrum[start...])
        guard let maximum = band.max(), maximum > 0 else { return nil }
        let index = band.firstIndex(of: maximum).map { $0 + start } ?? start
        let noise = Self.median(band.map(Double.init)) ?? 0
        return (index, Double(maximum), Double(maximum) / max(noise, 0.000001))
    }

    private static func resample(samples: [Float], times: [Double], count: Int, sampleRate: Double) -> [Float]? {
        guard samples.count == times.count, count > 1, sampleRate > 0,
              let end = times.last, let start = times.first else { return nil }
        let duration = Double(count - 1) / sampleRate
        let requestedStart = end - duration
        let targetStart = max(start, requestedStart)
        guard end - targetStart >= duration * 0.75 else { return nil }
        var output = [Float](repeating: 0, count: count)
        var sourceIndex = 0
        for outputIndex in 0..<count {
            let target = targetStart + Double(outputIndex) / sampleRate
            while sourceIndex + 1 < times.count && times[sourceIndex + 1] < target { sourceIndex += 1 }
            if sourceIndex + 1 >= times.count {
                output[outputIndex] = samples[sourceIndex]
                continue
            }
            let leftTime = times[sourceIndex]
            let rightTime = times[sourceIndex + 1]
            let fraction = rightTime > leftTime ? (target - leftTime) / (rightTime - leftTime) : 0
            output[outputIndex] = samples[sourceIndex] + (samples[sourceIndex + 1] - samples[sourceIndex]) * Float(min(1, max(0, fraction)))
        }
        return output
    }

    private static func median(_ values: [Double]) -> Double? {
        guard !values.isEmpty else { return nil }
        let sorted = values.sorted()
        return sorted[sorted.count / 2]
    }

    private static func normalizedGrid(_ grid: [Float], columns: Int, levels: Int) -> [[Float]] {
        guard grid.count == columns * levels, let maximum = grid.max(), maximum > 0 else { return [] }
        return (0..<columns).map { column in
            (0..<levels).map { level in
                sqrt(grid[column * levels + level] / maximum)
            }
        }
    }

    private static func aliasWarning(frequency: Double, sampleRate: Double, binHz: Double,
                                     droppedFrameCount: Int, timingQuality: Double) -> String? {
        if droppedFrameCount > 0 || timingQuality < 0.9 {
            return "Dropped frames or timing jitter detected; the estimate was resampled and may be less reliable."
        }
        if frequency > sampleRate * 0.42 {
            return "The peak is close to the camera Nyquist limit; a higher-frequency PWM signal may be aliased."
        }
        let knownHighFrequency = [100.0, 120.0].contains { $0 > sampleRate / 2 }
        if knownHighFrequency && frequency > sampleRate * 0.35 {
            return "This camera frame rate cannot distinguish some 100/120 Hz sources from aliases."
        }
        if binHz > 2.0 {
            return "Frequency resolution is coarse; collect a longer sample window for a more confident result."
        }
        return nil
    }

    private static func explain(frequency: Double, sampleRate: Double, binHz: Double) -> String {
        let candidates: [(Double, String)] = [
            (100, "Common full-wave flicker on 50 Hz mains"),
            (120, "Common full-wave flicker on 60 Hz mains"),
            (50, "Possible half-wave driver or shutter interaction"),
            (60, "Possible half-wave driver on 60 Hz mains")
        ]
        let tolerance = max(1.5 * binHz, 1.0)
        let matches = candidates.filter { abs(folded($0.0, sampleRate: sampleRate) - frequency) <= tolerance }
        if matches.isEmpty {
            return "No mains-frequency match; this may be PWM from an LED, ring light, display, or another driver."
        }
        if matches.count > 1 {
            return "Several mains frequencies can alias to this reading; select the local mains setting."
        }
        return matches[0].1
    }
}
