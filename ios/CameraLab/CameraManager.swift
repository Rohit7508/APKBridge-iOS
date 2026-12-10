import AVFoundation
import Photos
import UIKit

private final class CameraLabLocked<Value> {
    private var value: Value
    private let lock = NSLock()

    init(_ value: Value) { self.value = value }

    func get() -> Value {
        lock.lock()
        defer { lock.unlock() }
        return value
    }

    func set(_ value: Value) {
        lock.lock()
        self.value = value
        lock.unlock()
    }
}

private struct CameraLabReadout {
    var iso: Float = 0
    var exposureSeconds = 0.0
    var kelvin: Float = 0
    var lensAperture: Float = 0
}

private struct CameraLabRecordingOptions {
    var useProRes = false
    var recordAudio = true
}

final class CameraManager: NSObject, ObservableObject {
    let session = AVCaptureSession()

    @Published var statusText = ""
    @Published var isRunning = false
    @Published var isRecording = false
    @Published var mode: CameraLabCaptureMode = .camera
    @Published var preset = CameraLabPreset.all[0]
    @Published var formatText = "—"
    @Published var proResAvailable = false
    @Published var useProRes = false { didSet { updateRecordingOptions() } }
    @Published var report = FlickerReport.empty
    @Published var scene = CameraLabSceneInfo.empty
    @Published var filteredFrame: CGImage?
    @Published var activeLook: LookPreset = .cinematic
    @Published var autoExposure = true
    @Published var iso: Float = 100
    @Published var isoRange: ClosedRange<Float> = 32...3200
    @Published var shutterDenominator: Double = 50
    @Published var shutterRange: ClosedRange<Double> = 24...8000
    @Published var autoWhiteBalance = true
    @Published var kelvin: Float = 5600
    @Published var autoFocus = true
    @Published var lensPosition: Float = 0.5
    @Published var filterEnabled = false { didSet { syncFrameSettings() } }
    @Published var autoFilter = true { didSet { syncFrameSettings() } }
    @Published var manualLook: LookPreset = .cinematic { didSet { syncFrameSettings() } }
    @Published var recordAudio = true { didSet { updateRecordingOptions() } }

    let engine = FlickerEngine()
    private let filters = LiveFilterEngine()
    private let sessionQueue = DispatchQueue(label: "dev.apkbridge.cameralab.session")
    private let videoQueue = DispatchQueue(label: "dev.apkbridge.cameralab.video", qos: .userInitiated)
    private let videoOutput = AVCaptureVideoDataOutput()
    private let movieOutput = AVCaptureMovieFileOutput()
    private let photoOutput = AVCapturePhotoOutput()
    private let frameSettings = CameraLabLocked(CameraLabFrameSettings())
    private let recordingOptions = CameraLabLocked(CameraLabRecordingOptions())
    private let readout = CameraLabLocked(CameraLabReadout())
    private var device: AVCaptureDevice?
    private var videoInput: AVCaptureDeviceInput?
    private var audioInput: AVCaptureDeviceInput?
    private var isConfigured = false
    private var frameCounter = 0
    private var currentAutoLook: LookPreset = .cinematic

    func start() {
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            configureAndStart()
        case .notDetermined:
            AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
                guard let self else { return }
                if granted { self.configureAndStart() }
                else { self.publish { $0.statusText = "Camera access was denied." } }
            }
        default:
            statusText = "Camera access is off. Enable it in Settings → Privacy & Security → Camera."
        }
    }

    func stop() {
        sessionQueue.async { [weak self] in
            guard let self else { return }
            if self.movieOutput.isRecording { self.movieOutput.stopRecording() }
            if self.session.isRunning { self.session.stopRunning() }
            self.removeAudioInputIfNeeded()
            self.publish { $0.isRunning = false }
        }
    }

    func applyPreset(_ preset: CameraLabPreset) {
        guard !isRecording else {
            statusText = "Stop recording before changing format."
            return
        }
        self.preset = preset
        mode = .camera
        let wantsTenBit = useProRes
        sessionQueue.async { [weak self] in
            guard let self else { return }
            self.applyPresetOnSessionQueue(preset, preferTenBit: wantsTenBit)
        }
    }

    func enterAnalyzerMode() {
        mode = .analyzer
        sessionQueue.async { [weak self] in
            guard let self, let camera = self.device,
                  let fastest = self.fastestFormat(for: camera) else { return }
            let frameDuration = fastest.range.minFrameDuration
            self.configure(camera, format: fastest.format, frameDuration: frameDuration) { camera in
                let shortest = self.clampedExposure(CMTime(value: 1, timescale: 2000), camera: camera,
                                                   frameDuration: frameDuration)
                let analyzerISO = min(max(Float(800), camera.activeFormat.minISO), camera.activeFormat.maxISO)
                camera.setExposureModeCustom(duration: shortest, iso: analyzerISO, completionHandler: nil)
            }
            self.engine.reset(nominalSampleRate: 1 / max(frameDuration.seconds, 0.0001))
            self.resetFrameCounter()
            self.publish { $0.autoExposure = false }
        }
    }

    func exitAnalyzerMode() {
        applyPreset(preset)
    }

    func setManualExposure(iso newISO: Float? = nil, shutterDenominator newDenominator: Double? = nil) {
        if let newISO { iso = newISO }
        if let newDenominator { shutterDenominator = max(1, newDenominator) }
        autoExposure = false
        let requestedISO = iso
        let requestedDenominator = shutterDenominator
        sessionQueue.async { [weak self] in
            guard let self, let camera = self.device else { return }
            self.withDeviceLock(camera) { camera in
                let clampedISO = min(max(requestedISO, camera.activeFormat.minISO), camera.activeFormat.maxISO)
                let duration = self.clampedExposure(CMTime(seconds: 1 / requestedDenominator,
                                                           preferredTimescale: 1_000_000),
                                                    camera: camera, frameDuration: camera.activeVideoMinFrameDuration)
                camera.setExposureModeCustom(duration: duration, iso: clampedISO, completionHandler: nil)
            }
            self.updateReadout(camera)
        }
    }

    func setAutoExposure(_ enabled: Bool) {
        autoExposure = enabled
        sessionQueue.async { [weak self] in
            guard let self, let camera = self.device else { return }
            self.withDeviceLock(camera) { camera in
                if enabled, camera.isExposureModeSupported(.continuousAutoExposure) {
                    camera.exposureMode = .continuousAutoExposure
                } else if !enabled {
                    camera.setExposureModeCustom(duration: camera.exposureDuration, iso: camera.iso, completionHandler: nil)
                }
            }
            self.updateReadout(camera)
            if !enabled {
                self.publish { manager in
                    manager.iso = camera.iso
                    manager.shutterDenominator = max(1, 1 / camera.exposureDuration.seconds)
                }
            }
        }
    }

    func setWhiteBalance(auto enabled: Bool, kelvin newKelvin: Float? = nil) {
        autoWhiteBalance = enabled
        if let newKelvin { kelvin = newKelvin }
        let requestedKelvin = kelvin
        sessionQueue.async { [weak self] in
            guard let self, let camera = self.device else { return }
            self.withDeviceLock(camera) { camera in
                if enabled {
                    if camera.isWhiteBalanceModeSupported(.continuousAutoWhiteBalance) {
                        camera.whiteBalanceMode = .continuousAutoWhiteBalance
                    }
                } else if camera.isLockingWhiteBalanceWithCustomDeviceGainsSupported {
                    var gains = camera.deviceWhiteBalanceGains(for: AVCaptureDevice.WhiteBalanceTemperatureAndTintValues(temperature: requestedKelvin, tint: 0))
                    let maximum = camera.maxWhiteBalanceGain
                    gains.redGain = min(max(gains.redGain, 1), maximum)
                    gains.greenGain = min(max(gains.greenGain, 1), maximum)
                    gains.blueGain = min(max(gains.blueGain, 1), maximum)
                    camera.setWhiteBalanceModeLocked(with: gains, completionHandler: nil)
                }
            }
            self.updateReadout(camera)
        }
    }

    func setFocus(auto enabled: Bool, lens newLensPosition: Float? = nil) {
        autoFocus = enabled
        if let newLensPosition { lensPosition = newLensPosition }
        let requestedLensPosition = min(1, max(0, lensPosition))
        sessionQueue.async { [weak self] in
            guard let self, let camera = self.device else { return }
            self.withDeviceLock(camera) { camera in
                if enabled {
                    if camera.isFocusModeSupported(.continuousAutoFocus) { camera.focusMode = .continuousAutoFocus }
                } else if camera.isLockingFocusWithCustomLensPositionSupported {
                    camera.setFocusModeLocked(lensPosition: requestedLensPosition, completionHandler: nil)
                }
            }
        }
    }

    func setProRes(_ enabled: Bool) {
        useProRes = enabled && proResAvailable
        if useProRes && !isRecording { applyPreset(preset) }
    }

    func toggleRecording() {
        sessionQueue.async { [weak self] in
            guard let self else { return }
            if self.movieOutput.isRecording {
                self.movieOutput.stopRecording()
                return
            }
            if self.recordingOptions.get().recordAudio {
                self.requestMicrophoneAndStartRecording()
            } else {
                self.startRecordingOnSessionQueue(audioDeniedMessage: nil)
            }
        }
    }

    func capturePhoto() {
        sessionQueue.async { [weak self] in
            guard let self, self.isConfigured else { return }
            var settings: AVCapturePhotoSettings
            if self.photoOutput.availablePhotoCodecTypes.contains(AVVideoCodecType.hevc) {
                settings = AVCapturePhotoSettings(format: [AVVideoCodecKey: AVVideoCodecType.hevc])
            } else {
                settings = AVCapturePhotoSettings()
            }
            settings.flashMode = .off
            settings.photoQualityPrioritization = .quality
            self.photoOutput.capturePhoto(with: settings, delegate: self)
        }
    }

    private func configureAndStart() {
        let requestedPreset = preset
        let wantsTenBit = useProRes
        sessionQueue.async { [weak self] in
            guard let self else { return }
            if !self.isConfigured { self.configureSession() }
            guard self.isConfigured else { return }
            self.applyPresetOnSessionQueue(requestedPreset, preferTenBit: wantsTenBit)
            if !self.session.isRunning { self.session.startRunning() }
            self.publish { $0.isRunning = true }
        }
    }

    private func configureSession() {
        session.beginConfiguration()
        defer { session.commitConfiguration() }
        guard let camera = AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .back),
              let input = try? AVCaptureDeviceInput(device: camera), session.canAddInput(input) else {
            publish { $0.statusText = "A back camera is not available. The iOS Simulator has no camera." }
            return
        }
        session.addInput(input)
        device = camera
        videoInput = input
        videoOutput.alwaysDiscardsLateVideoFrames = true
        videoOutput.setSampleBufferDelegate(self, queue: videoQueue)
        if session.canAddOutput(videoOutput) { session.addOutput(videoOutput) }
        if session.canAddOutput(movieOutput) { session.addOutput(movieOutput) }
        photoOutput.isHighResolutionCaptureEnabled = true
        if session.canAddOutput(photoOutput) { session.addOutput(photoOutput) }
        isConfigured = true
    }

    private func applyPresetOnSessionQueue(_ preset: CameraLabPreset, preferTenBit: Bool) {
        guard let camera = device else { return }
        guard let format = findFormat(for: camera, width: preset.width, height: preset.height,
                                     fps: Double(preset.fps), preferTenBit: preferTenBit) ??
                findFormat(for: camera, width: 1920, height: 1080, fps: Double(preset.fps), preferTenBit: preferTenBit) else {
            publish { $0.statusText = "\(preset.fps) fps is not supported by this camera." }
            return
        }
        let frameDuration = CMTime(value: 1, timescale: CMTimeScale(preset.fps))
        configure(camera, format: format, frameDuration: frameDuration) { camera in
            let shutter = self.clampedExposure(CMTime(seconds: 1 / preset.shutterDenominator,
                                                       preferredTimescale: 1_000_000),
                                               camera: camera, frameDuration: frameDuration)
            camera.setExposureModeCustom(duration: shutter, iso: camera.iso, completionHandler: nil)
        }
        engine.reset(nominalSampleRate: Double(preset.fps))
        resetFrameCounter()
        publish { manager in
            manager.mode = .camera
            manager.autoExposure = false
            manager.shutterDenominator = preset.shutterDenominator
            manager.iso = camera.iso
            manager.statusText = ""
        }
    }

    private func findFormat(for camera: AVCaptureDevice, width: Int32, height: Int32,
                            fps: Double, preferTenBit: Bool) -> AVCaptureDevice.Format? {
        let matches = camera.formats.filter { format in
            let dimensions = CMVideoFormatDescriptionGetDimensions(format.formatDescription)
            guard dimensions.width == width, dimensions.height == height else { return false }
            return format.videoSupportedFrameRateRanges.contains {
                $0.minFrameRate <= fps && fps <= $0.maxFrameRate
            }
        }
        if preferTenBit, let tenBit = matches.last(where: isTenBit) { return tenBit }
        return matches.last(where: { !isTenBit($0) }) ?? matches.last
    }

    private func fastestFormat(for camera: AVCaptureDevice) -> (format: AVCaptureDevice.Format, range: AVFrameRateRange)? {
        var best: (format: AVCaptureDevice.Format, range: AVFrameRateRange)?
        for format in camera.formats where CMVideoFormatDescriptionGetDimensions(format.formatDescription).height >= 720 {
            for range in format.videoSupportedFrameRateRanges where range.maxFrameRate > (best?.range.maxFrameRate ?? 0) {
                best = (format, range)
            }
        }
        return best
    }

    private func isTenBit(_ format: AVCaptureDevice.Format) -> Bool {
        let subtype = CMFormatDescriptionGetMediaSubType(format.formatDescription)
        return subtype == kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange ||
            subtype == kCVPixelFormatType_420YpCbCr10BiPlanarFullRange
    }

    private func clampedExposure(_ requested: CMTime, camera: AVCaptureDevice, frameDuration: CMTime) -> CMTime {
        let shortest = camera.activeFormat.minExposureDuration
        let longest = CMTimeMinimum(camera.activeFormat.maxExposureDuration, frameDuration)
        return CMTimeClampToRange(requested, range: CMTimeRange(start: shortest, end: longest))
    }

    private func configure(_ camera: AVCaptureDevice, format: AVCaptureDevice.Format,
                           frameDuration: CMTime, controls: (AVCaptureDevice) -> Void) {
        session.beginConfiguration()
        withDeviceLock(camera) { camera in
            camera.activeFormat = format
            camera.activeVideoMinFrameDuration = frameDuration
            camera.activeVideoMaxFrameDuration = frameDuration
            controls(camera)
        }
        let subtype = CMFormatDescriptionGetMediaSubType(format.formatDescription)
        if videoOutput.availableVideoPixelFormatTypes.contains(subtype) {
            videoOutput.videoSettings = [kCVPixelBufferPixelFormatTypeKey as String: subtype]
        } else if videoOutput.availableVideoPixelFormatTypes.contains(kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange) {
            videoOutput.videoSettings = [kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange]
        }
        session.commitConfiguration()
        updateReadout(camera)
        refreshState(camera, format: format)
    }

    private func withDeviceLock(_ camera: AVCaptureDevice, _ body: (AVCaptureDevice) -> Void) {
        do {
            try camera.lockForConfiguration()
            body(camera)
            camera.unlockForConfiguration()
        } catch {
            publish { $0.statusText = "Camera configuration is busy: \(error.localizedDescription)" }
        }
    }

    private func refreshState(_ camera: AVCaptureDevice, format: AVCaptureDevice.Format) {
        let dimensions = CMVideoFormatDescriptionGetDimensions(format.formatDescription)
        let fps = max(1, 1 / camera.activeVideoMinFrameDuration.seconds)
        let supportsCodec = movieOutput.availableVideoCodecTypes.contains(AVVideoCodecType.proRes422)
        let has10BitFormat = isTenBit(format)
        let hasVideoConnection = movieOutput.connection(with: .video) != nil
        let proRes = supportsCodec && has10BitFormat && hasVideoConnection
        let minimumDenominator = max(1 / format.maxExposureDuration.seconds, fps)
        let maximumDenominator = max(minimumDenominator + 1, 1 / format.minExposureDuration.seconds)
        let text = "\(dimensions.width)×\(dimensions.height) · \(Int(fps.rounded())) fps · \(has10BitFormat ? "10-bit" : "8-bit")"
        publish { manager in
            manager.formatText = text
            manager.proResAvailable = proRes
            if !proRes { manager.useProRes = false }
            manager.isoRange = format.minISO...format.maxISO
            manager.shutterRange = minimumDenominator...maximumDenominator
        }
    }

    private func resetFrameCounter() {
        videoQueue.async { [weak self] in self?.frameCounter = 0 }
    }

    private func syncFrameSettings() {
        var settings = frameSettings.get()
        settings.filterEnabled = filterEnabled
        settings.autoFilter = autoFilter
        settings.look = manualLook
        frameSettings.set(settings)
    }

    private func updateRecordingOptions() {
        var options = recordingOptions.get()
        options.useProRes = useProRes
        options.recordAudio = recordAudio
        recordingOptions.set(options)
    }

    private func updateReadout(_ camera: AVCaptureDevice) {
        let values = CameraLabReadout(iso: camera.iso, exposureSeconds: camera.exposureDuration.seconds,
                                      kelvin: camera.temperatureAndTintValues(for: camera.deviceWhiteBalanceGains).temperature,
                                      lensAperture: camera.lensAperture)
        readout.set(values)
    }

    private func publish(_ change: @escaping (CameraManager) -> Void) {
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            change(self)
        }
    }
}

extension CameraManager: AVCaptureVideoDataOutputSampleBufferDelegate {
    func captureOutput(_ output: AVCaptureOutput, didOutput sampleBuffer: CMSampleBuffer,
                       from connection: AVCaptureConnection) {
        guard let pixelBuffer = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
        let settings = frameSettings.get()
        let nominalRate = Double(max(1, settings.fps))
        engine.ingest(pixelBuffer: pixelBuffer,
                      timestamp: CMSampleBufferGetPresentationTimeStamp(sampleBuffer),
                      nominalSampleRate: nominalRate)
        frameCounter += 1
        if frameCounter % max(1, Int(nominalRate / 10)) == 0 {
            let newReport = engine.report()
            let newScene = makeScene(report: newReport)
            currentAutoLook = LiveFilterEngine.autoLook(for: newScene)
            let selectedLook = settings.autoFilter ? currentAutoLook : settings.look
            publish { manager in
                manager.report = newReport
                manager.scene = newScene
                manager.activeLook = selectedLook
            }
        }
        if settings.filterEnabled && frameCounter % max(1, Int(nominalRate / 24)) == 0 {
            let selectedLook = settings.autoFilter ? currentAutoLook : settings.look
            if let image = filters.render(pixelBuffer: pixelBuffer, look: selectedLook, maxDimension: 960) {
                publish { $0.filteredFrame = image }
            }
        }
    }

    func captureOutput(_ output: AVCaptureOutput, didDrop sampleBuffer: CMSampleBuffer,
                       from connection: AVCaptureConnection) {
        engine.noteDroppedFrame(at: CMSampleBufferGetPresentationTimeStamp(sampleBuffer))
    }

    private func makeScene(report: FlickerReport) -> CameraLabSceneInfo {
        let values = readout.get()
        var scene = CameraLabSceneInfo(meanLuma: report.meanLuma, iso: values.iso,
                                       exposureSeconds: values.exposureSeconds, kelvin: values.kelvin,
                                       ev100: 0, clippedPercent: report.clippedPercent,
                                       crushedPercent: report.crushedPercent, description: "—")
        if values.exposureSeconds > 0, values.iso > 0, values.lensAperture > 0 {
            let cameraEV = log2(Double(values.lensAperture * values.lensAperture) / values.exposureSeconds) - log2(Double(values.iso) / 100)
            scene.ev100 = cameraEV + log2(max(report.meanLuma, 0.005) / 0.46)
        }
        let light = scene.ev100 < 4 ? "Low light" : (scene.ev100 < 8 ? "Indoor" : (scene.ev100 < 12 ? "Bright indoor / shade" : "Daylight"))
        let colour = scene.kelvin < 3600 ? "warm" : (scene.kelvin > 7000 ? "cool" : "neutral")
        scene.description = "\(light) · \(colour)"
        return scene
    }
}

extension CameraManager: AVCaptureFileOutputRecordingDelegate {
    func fileOutput(_ output: AVCaptureFileOutput, didStartRecordingTo fileURL: URL,
                    from connections: [AVCaptureConnection]) {
        publish { $0.isRecording = true }
    }

    func fileOutput(_ output: AVCaptureFileOutput, didFinishRecordingTo outputFileURL: URL,
                    from connections: [AVCaptureConnection], error: Error?) {
        publish { $0.isRecording = false }
        sessionQueue.async { [weak self] in self?.removeAudioInputIfNeeded() }
        if let error {
            let nsError = error as NSError
            let finished = nsError.userInfo[AVErrorRecordingSuccessfullyFinishedKey] as? Bool == true
            if !finished {
                publish { $0.statusText = "Recording failed: \(nsError.localizedDescription)" }
                return
            }
        }
        saveVideoToPhotos(outputFileURL)
    }

    private func saveVideoToPhotos(_ url: URL) {
        PHPhotoLibrary.requestAuthorization(for: .addOnly) { [weak self] authorization in
            guard let self else { return }
            guard authorization == .authorized || authorization == .limited else {
                self.publish { $0.statusText = "Photos access was denied; the original video remains in temporary storage." }
                return
            }
            PHPhotoLibrary.shared().performChanges({
                PHAssetChangeRequest.creationRequestForAssetFromVideo(atFileURL: url)
            }) { saved, error in
                self.publish { $0.statusText = saved ? "Original video saved to Photos." : "Video save failed: \(error?.localizedDescription ?? "unknown error")" }
                if saved { try? FileManager.default.removeItem(at: url) }
            }
        }
    }
}

extension CameraManager: AVCapturePhotoCaptureDelegate {
    func photoOutput(_ output: AVCapturePhotoOutput, didFinishProcessingPhoto photo: AVCapturePhoto,
                     error: Error?) {
        guard error == nil, let data = photo.fileDataRepresentation() else {
            publish { $0.statusText = "Photo capture failed." }
            return
        }
        PHPhotoLibrary.requestAuthorization(for: .addOnly) { [weak self] authorization in
            guard let self else { return }
            guard authorization == .authorized || authorization == .limited else {
                self.publish { $0.statusText = "Photos access was denied; the original photo was not saved." }
                return
            }
            PHPhotoLibrary.shared().performChanges({
                let request = PHAssetCreationRequest.forAsset()
                request.addResource(with: .photo, data: data, options: nil)
            }) { saved, error in
                self.publish { $0.statusText = saved ? "Original photo saved to Photos." : "Photo save failed: \(error?.localizedDescription ?? "unknown error")" }
            }
        }
    }
}

private extension CameraManager {
    func requestMicrophoneAndStartRecording() {
        switch AVCaptureDevice.authorizationStatus(for: .audio) {
        case .authorized:
            addAudioInputIfPossible()
            startRecordingOnSessionQueue(audioDeniedMessage: nil)
        case .notDetermined:
            AVCaptureDevice.requestAccess(for: .audio) { [weak self] granted in
                guard let self else { return }
                self.sessionQueue.async {
                    if granted {
                        self.addAudioInputIfPossible()
                        self.startRecordingOnSessionQueue(audioDeniedMessage: nil)
                    } else {
                        self.startRecordingOnSessionQueue(audioDeniedMessage: "Microphone access was denied; recording video without audio.")
                    }
                }
            }
        default:
            startRecordingOnSessionQueue(audioDeniedMessage: "Microphone access is off; recording video without audio.")
        }
    }

    func addAudioInputIfPossible() {
        guard audioInput == nil, let microphone = AVCaptureDevice.default(for: .audio),
              let input = try? AVCaptureDeviceInput(device: microphone), session.canAddInput(input) else { return }
        session.beginConfiguration()
        session.addInput(input)
        session.commitConfiguration()
        audioInput = input
    }

    func removeAudioInputIfNeeded() {
        guard let input = audioInput, !movieOutput.isRecording else { return }
        session.beginConfiguration()
        session.removeInput(input)
        session.commitConfiguration()
        audioInput = nil
    }

    func startRecordingOnSessionQueue(audioDeniedMessage: String?) {
        guard let connection = movieOutput.connection(with: .video) else {
            publish { $0.statusText = "Recording is not available for this camera format." }
            return
        }
        let options = recordingOptions.get()
        let supportsProRes = proResAvailable && (device.map { isTenBit($0.activeFormat) } ?? false)
        let wantsProRes = options.useProRes && supportsProRes && movieOutput.availableVideoCodecTypes.contains(AVVideoCodecType.proRes422)
        if wantsProRes {
            movieOutput.setOutputSettings([AVVideoCodecKey: AVVideoCodecType.proRes422], for: connection)
        } else if movieOutput.availableVideoCodecTypes.contains(AVVideoCodecType.hevc) {
            movieOutput.setOutputSettings([AVVideoCodecKey: AVVideoCodecType.hevc], for: connection)
        }
        if connection.isVideoOrientationSupported { connection.videoOrientation = Self.videoOrientation(UIDevice.current.orientation) }
        if connection.isVideoStabilizationSupported { connection.preferredVideoStabilizationMode = .auto }
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("CameraLab-\(UUID().uuidString).mov")
        movieOutput.startRecording(to: url, recordingDelegate: self)
        if let audioDeniedMessage { publish { $0.statusText = audioDeniedMessage } }
    }

    static func videoOrientation(_ orientation: UIDeviceOrientation) -> AVCaptureVideoOrientation {
        switch orientation {
        case .landscapeLeft: return .landscapeRight
        case .landscapeRight: return .landscapeLeft
        case .portraitUpsideDown: return .portraitUpsideDown
        default: return .portrait
        }
    }
}
