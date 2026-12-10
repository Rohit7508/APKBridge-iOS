import AVFoundation
import Charts
import SwiftUI

struct CameraLabRootView: View {
    @StateObject private var camera = CameraManager()

    var body: some View {
        TabView {
            ProCameraView(camera: camera)
                .tabItem { Label("Camera", systemImage: "camera") }
            LightAnalyzerView(camera: camera)
                .tabItem { Label("Analyze", systemImage: "waveform.path.ecg") }
            FlickerScannerView(camera: camera)
                .tabItem { Label("Scan", systemImage: "scope") }
            ShutterCalculatorView(camera: camera)
                .tabItem { Label("Shutter", systemImage: "timer") }
            CameraLabView(camera: camera)
                .tabItem { Label("Lab", systemImage: "chart.xyaxis.line") }
        }
        .onAppear { camera.start() }
        .onDisappear { camera.stop() }
    }
}

private final class CameraPreviewView: UIView {
    override class var layerClass: AnyClass { AVCaptureVideoPreviewLayer.self }

    var previewLayer: AVCaptureVideoPreviewLayer { layer as! AVCaptureVideoPreviewLayer }
}

private struct CameraPreview: UIViewRepresentable {
    let session: AVCaptureSession

    func makeUIView(context: Context) -> CameraPreviewView {
        let view = CameraPreviewView()
        view.previewLayer.session = session
        view.previewLayer.videoGravity = .resizeAspectFill
        return view
    }

    func updateUIView(_ view: CameraPreviewView, context: Context) {
        view.previewLayer.session = session
    }
}

private struct ProCameraView: View {
    @ObservedObject var camera: CameraManager

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 12) {
                    ZStack {
                        CameraPreview(session: camera.session)
                        if camera.filterEnabled, let filteredFrame = camera.filteredFrame {
                            Image(decorative: filteredFrame, scale: 1, orientation: .up, label: Text("Filtered preview"))
                                .resizable()
                                .scaledToFill()
                        }
                        VStack {
                            HStack {
                                Text(camera.formatText).font(.caption.monospacedDigit())
                                Spacer()
                                Text(camera.proResAvailable ? "ProRes ready" : "HEVC / H.264")
                                    .font(.caption2)
                            }
                            .padding(8)
                            .background(.black.opacity(0.55), in: Capsule())
                            Spacer()
                            HStack(spacing: 22) {
                                Button { camera.capturePhoto() } label: {
                                    Image(systemName: "camera.circle.fill").font(.system(size: 58))
                                }
                                Button { camera.toggleRecording() } label: {
                                    Image(systemName: camera.isRecording ? "stop.circle.fill" : "record.circle")
                                        .font(.system(size: 58))
                                        .foregroundStyle(camera.isRecording ? .red : .white)
                                }
                            }
                            .padding(.bottom, 12)
                        }
                        .padding()
                        .foregroundStyle(.white)
                    }
                    .frame(height: 360)
                    .clipShape(RoundedRectangle(cornerRadius: 16))

                    Picker("Preset", selection: Binding(get: { camera.preset }, set: { camera.applyPreset($0) })) {
                        ForEach(CameraLabPreset.all) { preset in
                            Text(preset.title).tag(preset)
                        }
                    }
                    .pickerStyle(.menu)
                    .frame(maxWidth: .infinity, alignment: .leading)

                    Toggle("Record audio", isOn: $camera.recordAudio)
                    Toggle("ProRes (device and format dependent)", isOn: Binding(get: { camera.useProRes }, set: { camera.setProRes($0) }))
                        .disabled(!camera.proResAvailable || camera.isRecording)
                    Toggle("Filtered preview only", isOn: $camera.filterEnabled)
                    if camera.filterEnabled {
                        Toggle("Auto look", isOn: $camera.autoFilter)
                        Picker("Look", selection: $camera.manualLook) {
                            ForEach(LookPreset.allCases) { look in Text(look.rawValue).tag(look) }
                        }
                    }
                    ManualControlsPanel(camera: camera)
                    if !camera.statusText.isEmpty {
                        Text(camera.statusText).font(.footnote).foregroundStyle(.secondary)
                    }
                    Text("Photos and recordings use native capture outputs. The filtered image is a downscaled preview overlay; it is never written into the original photo or video.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .padding()
            }
            .navigationTitle("Camera Lab")
        }
    }
}

private struct ManualControlsPanel: View {
    @ObservedObject var camera: CameraManager

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Toggle("Auto exposure", isOn: Binding(get: { camera.autoExposure }, set: { camera.setAutoExposure($0) }))
            if !camera.autoExposure {
                Text("ISO \(Int(camera.iso))").font(.caption.monospacedDigit())
                Slider(value: Binding(get: { camera.iso }, set: { camera.setManualExposure(iso: $0) }), in: camera.isoRange)
                Text("Shutter \(CameraLabShutterCalculator.fraction(1 / camera.shutterDenominator))")
                    .font(.caption.monospacedDigit())
                Slider(value: Binding(get: { log2(camera.shutterDenominator) },
                                      set: { camera.setManualExposure(shutterDenominator: pow(2, $0)) }),
                       in: log2(camera.shutterRange.lowerBound)...log2(camera.shutterRange.upperBound))
            }
            Toggle("Auto white balance", isOn: Binding(get: { camera.autoWhiteBalance }, set: { camera.setWhiteBalance(auto: $0) }))
            if !camera.autoWhiteBalance {
                Text("White balance \(Int(camera.kelvin))K").font(.caption.monospacedDigit())
                Slider(value: Binding(get: { camera.kelvin }, set: { camera.setWhiteBalance(auto: false, kelvin: $0) }), in: 2500...8000, step: 50)
            }
            Toggle("Auto focus", isOn: Binding(get: { camera.autoFocus }, set: { camera.setFocus(auto: $0) }))
            if !camera.autoFocus {
                Slider(value: Binding(get: { camera.lensPosition }, set: { camera.setFocus(auto: false, lens: $0) }), in: 0...1)
            }
        }
        .font(.footnote)
        .padding()
        .background(.thinMaterial, in: RoundedRectangle(cornerRadius: 14))
    }
}

private struct LightAnalyzerView: View {
    @ObservedObject var camera: CameraManager

    var body: some View {
        NavigationStack {
            List {
                Section("Signal") {
                    infoRow("Status", camera.report.verdict.rawValue)
                    infoRow("Peak", camera.report.dominantFrequency.map { String(format: "%.1f Hz", $0) } ?? "—")
                    infoRow("Confidence", String(format: "%.0f %%", camera.report.confidence * 100))
                    infoRow("Flicker", String(format: "%.1f %%", camera.report.percentFlicker))
                    infoRow("Samples", "\(camera.report.validSampleCount)/\(camera.report.sampleCount)")
                    infoRow("Dropped", "\(camera.report.droppedFrameCount)")
                }
                Section("Camera") {
                    infoRow("Format", camera.formatText)
                    infoRow("Scene", camera.scene.description)
                    infoRow("Brightness", String(format: "%.0f %%", camera.scene.meanLuma * 100))
                    infoRow("Clipped", String(format: "%.1f %%", camera.scene.clippedPercent))
                }
                if let warning = camera.report.aliasWarning {
                    Section("Accuracy warning") { Text(warning).font(.footnote) }
                }
                Section {
                    Button(camera.mode == .analyzer ? "Return to camera preset" : "Precision analyzer mode") {
                        if camera.mode == .analyzer { camera.exitAnalyzerMode() } else { camera.enterAnalyzerMode() }
                    }
                } footer: {
                    Text("Camera analysis estimates optical modulation. A photodiode is required for calibrated high-frequency PWM measurements.")
                }
            }
            .navigationTitle("Light Analyzer")
        }
    }
}

private struct FlickerScannerView: View {
    @ObservedObject var camera: CameraManager
    @State private var scanning = false
    @State private var progress = 0.0
    @State private var result: FlickerReport?

    var body: some View {
        NavigationStack {
            VStack(spacing: 16) {
                Text("Point the camera at a plain surface lit by one light. Keep the phone still while at least 128 valid samples are collected.")
                    .font(.footnote)
                    .multilineTextAlignment(.center)
                if scanning { ProgressView(value: progress) }
                Button(scanning ? "Scanning…" : "Start validated scan") { Task { await scan() } }
                    .buttonStyle(.borderedProminent)
                    .disabled(scanning)
                if let result {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(result.verdict.rawValue).font(.headline)
                        Text(result.dominantFrequency.map { String(format: "Peak %.1f Hz", $0) } ?? "No stable peak")
                        Text("\(result.validSampleCount) valid samples · \(result.droppedFrameCount) dropped frames · \(Int(result.confidence * 100))% confidence")
                            .font(.caption.monospacedDigit())
                        if let warning = result.aliasWarning { Text(warning).font(.caption).foregroundStyle(.orange) }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding()
                    .background(.thinMaterial, in: RoundedRectangle(cornerRadius: 14))
                }
                Spacer()
            }
            .padding()
            .navigationTitle("Flicker Scanner")
        }
    }

    @MainActor
    private func scan() async {
        scanning = true
        result = nil
        progress = 0
        camera.enterAnalyzerMode()
        let deadline = Date().addingTimeInterval(8)
        while Date() < deadline && !Task.isCancelled {
            try? await Task.sleep(nanoseconds: 100_000_000)
            let current = camera.report
            progress = min(0.99, Double(current.validSampleCount) / 128.0)
            if current.validSampleCount >= 128 && current.isReady {
                result = current
                progress = 1
                break
            }
        }
        if result == nil { result = camera.report }
        camera.exitAnalyzerMode()
        scanning = false
    }
}

private struct ShutterCalculatorView: View {
    @ObservedObject var camera: CameraManager
    @State private var mainsFrequency = 100.0

    var body: some View {
        NavigationStack {
            List {
                Section("Light frequency") {
                    Picker("Mains", selection: $mainsFrequency) {
                        Text("50 Hz mains → 100 Hz optical").tag(100.0)
                        Text("60 Hz mains → 120 Hz optical").tag(120.0)
                    }
                    .pickerStyle(.segmented)
                    Text("For 50 Hz mains, start with 1/50 or 1/100. A 30 fps preset should not default to 1/60 under these lights.")
                        .font(.footnote)
                }
                Section("Recommended combinations") {
                    ForEach(CameraLabShutterCalculator.options(flickerHz: mainsFrequency)) { option in
                        HStack {
                            Text("\(option.fpsText) fps").frame(width: 75, alignment: .leading)
                            Text(option.shutterText).frame(width: 65, alignment: .leading)
                            Text(option.angle.map { "\(Int($0.rounded()))°" } ?? "unsafe")
                            Spacer()
                            Image(systemName: option.isSafe ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                                .foregroundStyle(option.isSafe ? .green : .orange)
                        }
                        .font(.callout.monospacedDigit())
                    }
                }
                Section {
                    Button("Apply 25 fps flicker-safe preset") { apply(fps: 25) }
                    Button("Apply 30 fps flicker-safe preset") { apply(fps: 30) }
                }
            }
            .navigationTitle("Shutter Calculator")
        }
    }

    private func apply(fps: Int) {
        guard let option = CameraLabShutterCalculator.options(flickerHz: mainsFrequency).first(where: { Int($0.fps.rounded()) == fps }),
              let shutter = option.shutter else { return }
        let base = CameraLabPreset.all.first(where: { $0.fps == fps }) ?? CameraLabPreset.all[0]
        camera.applyPreset(CameraLabPreset(title: "\(fps)p · \(CameraLabShutterCalculator.fraction(shutter))",
                                           fps: fps, shutterDenominator: 1 / shutter,
                                           width: base.width, height: base.height))
    }
}

private struct CameraLabView: View {
    @ObservedObject var camera: CameraManager

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    Text("Brightness waveform").font(.headline)
                    Chart(Array(camera.report.waveform.enumerated()), id: \.offset) { item in
                        LineMark(x: .value("Frame", item.offset), y: .value("Luma", item.element))
                    }
                    .chartYScale(domain: 0...1)
                    .frame(height: 150)
                    Text("Spectrum").font(.headline)
                    Chart(Array(camera.report.spectrum.enumerated()), id: \.offset) { item in
                        LineMark(x: .value("Hz", Double(item.offset) * camera.report.spectrumBinHz), y: .value("Magnitude", item.element))
                    }
                    .frame(height: 150)
                    Text("The chart uses timestamp-resampled samples. Dropped-frame count, confidence, and alias warnings remain visible in Analyze.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .padding()
            }
            .navigationTitle("Camera Lab")
        }
    }
}

private func infoRow(_ title: String, _ value: String) -> some View {
    HStack {
        Text(title)
        Spacer()
        Text(value).foregroundStyle(.secondary).multilineTextAlignment(.trailing)
    }
}
