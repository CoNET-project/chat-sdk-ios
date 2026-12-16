import Foundation
import CoreMedia
import CoreVideo
import CoreImage
import VideoToolbox

/// System H.264 for BV01 (CONTRACT-V4 §3A.2): Constrained Baseline, realtime, no B-frames.
/// Output is Annex-B with SPS and PPS inline on every keyframe. iOS uses VideoToolbox only (no libvpx, no VP8).
enum BeamioVoiceH264Annex {
    static let startCode: [UInt8] = [0, 0, 0, 1]

    /// Splits Annex-B into NAL units (without start codes).
    static func nalUnits(_ data: [UInt8]) -> [[UInt8]] {
        var out: [[UInt8]] = []
        var i = 0
        var start: Int? = nil
        while i + 2 < data.count {
            if data[i] == 0, data[i + 1] == 0, data[i + 2] == 1 {
                if let s = start { out.append(trimTrailingZero(Array(data[s..<i]))) }
                i += 3
                start = i
                continue
            }
            i += 1
        }
        if let s = start, s < data.count { out.append(trimTrailingZero(Array(data[s...]))) }
        return out.filter { !$0.isEmpty }
    }

    private static func trimTrailingZero(_ nal: [UInt8]) -> [UInt8] {
        var n = nal
        while let last = n.last, last == 0 { n.removeLast() }
        return n
    }

    /// Joins NAL units into Annex-B with four-byte start codes.
    static func annexB(_ nals: [[UInt8]]) -> [UInt8] {
        var out: [UInt8] = []
        for nal in nals {
            out.append(contentsOf: startCode)
            out.append(contentsOf: nal)
        }
        return out
    }

    /// SPS (type 7) and PPS (type 8) from an Annex-B config payload.
    static func parameterSets(_ data: [UInt8]) -> (sps: [[UInt8]], pps: [[UInt8]]) {
        var sps: [[UInt8]] = []
        var pps: [[UInt8]] = []
        for nal in nalUnits(data) where !nal.isEmpty {
            switch nal[0] & 0x1F {
            case 7: sps.append(nal)
            case 8: pps.append(nal)
            default: break
            }
        }
        return (sps, pps)
    }
}

/// H.264 encoder (VideoToolbox). Synchronous: `encode` returns once the frame is complete.
final class BeamioVoiceH264Encoder {
    struct Output: Equatable {
        let annexB: [UInt8]
        let keyframe: Bool
    }

    enum EncodeError: Error, Equatable {
        case sessionCreate(OSStatus)
        case encodeFrame(OSStatus)
        case noOutput
        case propertyRejected(String, OSStatus)
        case profileNotBaseline(UInt8)
    }

    let width: Int
    let height: Int
    private var session: VTCompressionSession?
    private var pending: [Output] = []
    private var callbackError: OSStatus = noErr

    init(width: Int, height: Int, fps: Int32 = 15, bitrateBps: Int = 400_000, keyframeIntervalSec: Double = 2) throws {
        self.width = width
        self.height = height
        let refcon = Unmanaged.passUnretained(self).toOpaque()
        var created: VTCompressionSession?
        let attrs: [String: Any] = [
            kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_32BGRA,
            kCVPixelBufferWidthKey as String: width,
            kCVPixelBufferHeightKey as String: height,
        ]
        let status = VTCompressionSessionCreate(
            allocator: nil, width: Int32(width), height: Int32(height),
            codecType: kCMVideoCodecType_H264, encoderSpecification: nil,
            imageBufferAttributes: attrs as CFDictionary, compressedDataAllocator: nil,
            outputCallback: { refcon, _, status, _, sample in
                guard let refcon else { return }
                let me = Unmanaged<BeamioVoiceH264Encoder>.fromOpaque(refcon).takeUnretainedValue()
                me.collect(status: status, sample: sample)
            },
            refcon: refcon, compressionSessionOut: &created
        )
        guard status == noErr, let s = created else { throw EncodeError.sessionCreate(status) }
        // Every property must be accepted: a rejected setting never passes silently.
        do {
            try Self.setChecked(s, kVTCompressionPropertyKey_RealTime, kCFBooleanTrue, "RealTime")
            // Constrained Baseline first; Baseline AutoLevel only when the platform rejects it (the simulator does, -12902).
            // The output SPS profile_idc must be 66 in both cases (checked on every keyframe).
            do {
                try Self.setChecked(s, kVTCompressionPropertyKey_ProfileLevel,
                                    kVTProfileLevel_H264_ConstrainedBaseline_AutoLevel, "ProfileLevel")
            } catch EncodeError.propertyRejected(_, _) {
                try Self.setChecked(s, kVTCompressionPropertyKey_ProfileLevel,
                                    kVTProfileLevel_H264_Baseline_AutoLevel, "ProfileLevel")
            }
            try Self.setChecked(s, kVTCompressionPropertyKey_AllowFrameReordering, kCFBooleanFalse,
                                "AllowFrameReordering")
            try Self.setChecked(s, kVTCompressionPropertyKey_ExpectedFrameRate, NSNumber(value: fps),
                                "ExpectedFrameRate")
            try Self.setChecked(s, kVTCompressionPropertyKey_AverageBitRate, NSNumber(value: bitrateBps),
                                "AverageBitRate")
            try Self.setChecked(s, kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration,
                                NSNumber(value: keyframeIntervalSec), "MaxKeyFrameIntervalDuration")
            try Self.setChecked(s, kVTCompressionPropertyKey_MaxKeyFrameInterval,
                                NSNumber(value: Int(Double(fps) * keyframeIntervalSec)), "MaxKeyFrameInterval")
        } catch {
            VTCompressionSessionInvalidate(s)
            throw error
        }
        session = s
        VTCompressionSessionPrepareToEncodeFrames(s)
    }

    deinit {
        if let s = session {
            VTCompressionSessionInvalidate(s)
        }
    }

    /// Encodes one frame. `forceKeyframe` asks for an IDR now (PLI response). Returns the frame's Annex-B output.
    func encode(_ pixelBuffer: CVPixelBuffer, ptsMs: Int64, forceKeyframe: Bool) throws -> Output {
        guard let s = session else { throw EncodeError.noOutput }
        pending.removeAll()
        callbackError = noErr
        let props: CFDictionary? = forceKeyframe
            ? [kVTEncodeFrameOptionKey_ForceKeyFrame as String: kCFBooleanTrue] as CFDictionary
            : nil
        let pts = CMTime(value: ptsMs, timescale: 1_000)
        let status = VTCompressionSessionEncodeFrame(s, imageBuffer: pixelBuffer, presentationTimeStamp: pts,
                                                     duration: .invalid, frameProperties: props,
                                                     sourceFrameRefcon: nil, infoFlagsOut: nil)
        guard status == noErr else { throw EncodeError.encodeFrame(status) }
        VTCompressionSessionCompleteFrames(s, untilPresentationTimeStamp: .invalid)
        if callbackError != noErr { throw EncodeError.encodeFrame(callbackError) }
        guard let out = pending.first else { throw EncodeError.noOutput }
        // Keyframes must carry a Baseline SPS (profile_idc 66); anything else is refused, never sent as h264.
        if out.keyframe {
            let p = Self.profileIdc(out.annexB)
            guard p == 66 else { throw EncodeError.profileNotBaseline(p ?? 0) }
        }
        return out
    }

    private static func setChecked(_ s: VTCompressionSession, _ key: CFString, _ value: CFTypeRef, _ name: String) throws {
        let st = VTSessionSetProperty(s, key: key, value: value)
        guard st == noErr else { throw EncodeError.propertyRejected(name, st) }
    }

    /// profile_idc of the first SPS (the byte after the NAL header), or nil when no SPS is present.
    static func profileIdc(_ annexB: [UInt8]) -> UInt8? {
        guard let sps = BeamioVoiceH264Annex.parameterSets(annexB).sps.first, sps.count >= 2 else { return nil }
        return sps[1]
    }

    /// Platform self-test, cached: one synthetic keyframe must come out as Baseline. Host advertises video 3 only if true.
    static let baselineSelfTestPassed: Bool = {
        guard let enc = try? BeamioVoiceH264Encoder(width: 320, height: 240) else { return false }
        var pb: CVPixelBuffer?
        CVPixelBufferCreate(kCFAllocatorDefault, 320, 240, kCVPixelFormatType_32BGRA, nil, &pb)
        guard let frame = pb else { return false }
        return (try? enc.encode(frame, ptsMs: 0, forceKeyframe: true)) != nil
    }()

    fileprivate func collect(status: OSStatus, sample: CMSampleBuffer?) {
        guard status == noErr, let sb = sample else {
            callbackError = status == noErr ? kVTVideoEncoderMalfunctionErr : status
            return
        }
        var keyframe = true
        if let attachments = CMSampleBufferGetSampleAttachmentsArray(sb, createIfNecessary: false) as? [[CFString: Any]],
           let first = attachments.first {
            keyframe = !((first[kCMSampleAttachmentKey_NotSync] as? Bool) ?? false)
        }
        var annexB: [UInt8] = []
        if keyframe, let fd = CMSampleBufferGetFormatDescription(sb) {
            var count = 0
            CMVideoFormatDescriptionGetH264ParameterSetAtIndex(fd, parameterSetIndex: 0, parameterSetPointerOut: nil,
                                                               parameterSetSizeOut: nil,
                                                               parameterSetCountOut: &count, nalUnitHeaderLengthOut: nil)
            for i in 0..<count {
                var ptr: UnsafePointer<UInt8>?
                var size = 0
                CMVideoFormatDescriptionGetH264ParameterSetAtIndex(fd, parameterSetIndex: i, parameterSetPointerOut: &ptr,
                                                                   parameterSetSizeOut: &size, parameterSetCountOut: nil,
                                                                   nalUnitHeaderLengthOut: nil)
                if let ptr {
                    annexB.append(contentsOf: BeamioVoiceH264Annex.startCode)
                    annexB.append(contentsOf: UnsafeBufferPointer(start: ptr, count: size))
                }
            }
        }
        guard let block = CMSampleBufferGetDataBuffer(sb) else {
            callbackError = kVTVideoEncoderMalfunctionErr
            return
        }
        let length = CMBlockBufferGetDataLength(block)
        var avcc = [UInt8](repeating: 0, count: length)
        CMBlockBufferCopyDataBytes(block, atOffset: 0, dataLength: length, destination: &avcc)
        var offset = 0
        while offset + 4 <= avcc.count {
            let n = (Int(avcc[offset]) << 24) | (Int(avcc[offset + 1]) << 16)
                | (Int(avcc[offset + 2]) << 8) | Int(avcc[offset + 3])
            offset += 4
            guard n > 0, offset + n <= avcc.count else { break }
            annexB.append(contentsOf: BeamioVoiceH264Annex.startCode)
            annexB.append(contentsOf: avcc[offset..<(offset + n)])
            offset += n
        }
        pending.append(Output(annexB: annexB, keyframe: keyframe))
    }
}

/// H.264 decoder (VideoToolbox). Output frames are BGRA pixel buffers, handed to the host.
final class BeamioVoiceH264Decoder {
    enum DecodeError: Error, Equatable {
        case noParameterSets
        case truncatedParameterSets
        case formatDescription(OSStatus)
        case sessionCreate(OSStatus)
        case decode(OSStatus)
    }

    private var session: VTDecompressionSession?
    private var format: CMVideoFormatDescription?
    private var currentSps: [[UInt8]] = []
    private var currentPps: [[UInt8]] = []
    private var lastImage: CVPixelBuffer?
    private var callbackError: OSStatus = noErr

    init() {}

    deinit {
        if let s = session { VTDecompressionSessionInvalidate(s) }
    }

    /// Decodes one Annex-B access unit. A keyframe carries SPS and PPS; a change of parameter sets rebuilds the session.
    func decode(annexB: [UInt8]) throws -> CVPixelBuffer? {
        let nals = BeamioVoiceH264Annex.nalUnits(annexB)
        var sps: [[UInt8]] = []
        var pps: [[UInt8]] = []
        var slices: [[UInt8]] = []
        for nal in nals where !nal.isEmpty {
            switch nal[0] & 0x1F {
            case 7: sps.append(nal)
            case 8: pps.append(nal)
            default: slices.append(nal)
            }
        }
        // An IDR must carry its own complete SPS and PPS; never decode it against a stale session.
        // SPS needs profile, constraint and level bytes after the NAL header (>= 4 bytes); PPS >= 2.
        if slices.contains(where: { ($0[0] & 0x1F) == 5 }) {
            guard !sps.isEmpty, !pps.isEmpty else { throw DecodeError.noParameterSets }
            guard sps.allSatisfy({ $0.count >= 4 }), pps.allSatisfy({ $0.count >= 2 }) else {
                throw DecodeError.truncatedParameterSets
            }
        }
        if !sps.isEmpty && !pps.isEmpty && (sps != currentSps || pps != currentPps || session == nil) {
            try rebuild(sps: sps, pps: pps)
        }
        guard let fd = format, let s = session else { throw DecodeError.noParameterSets }
        var avcc: [UInt8] = []
        for nal in slices {
            let n = nal.count
            avcc.append(UInt8((n >> 24) & 0xFF))
            avcc.append(UInt8((n >> 16) & 0xFF))
            avcc.append(UInt8((n >> 8) & 0xFF))
            avcc.append(UInt8(n & 0xFF))
            avcc.append(contentsOf: nal)
        }
        guard !avcc.isEmpty else { return nil }
        var blockBuffer: CMBlockBuffer?
        let count = avcc.count
        let blockStatus = CMBlockBufferCreateWithMemoryBlock(
            allocator: kCFAllocatorDefault, memoryBlock: nil, blockLength: count,
            blockAllocator: kCFAllocatorDefault, customBlockSource: nil, offsetToData: 0,
            dataLength: count, flags: 0, blockBufferOut: &blockBuffer)
        guard blockStatus == noErr, let block = blockBuffer else { throw DecodeError.decode(blockStatus) }
        let copyStatus = avcc.withUnsafeBytes { raw in
            CMBlockBufferReplaceDataBytes(with: raw.baseAddress!, blockBuffer: block, offsetIntoDestination: 0,
                                          dataLength: count)
        }
        guard copyStatus == noErr else { throw DecodeError.decode(copyStatus) }
        var sample: CMSampleBuffer?
        var sizes = [count]
        let sbStatus = CMSampleBufferCreateReady(allocator: kCFAllocatorDefault, dataBuffer: block,
                                                 formatDescription: fd, sampleCount: 1, sampleTimingEntryCount: 0,
                                                 sampleTimingArray: nil, sampleSizeEntryCount: 1,
                                                 sampleSizeArray: &sizes, sampleBufferOut: &sample)
        guard sbStatus == noErr, let sb = sample else { throw DecodeError.decode(sbStatus) }
        lastImage = nil
        callbackError = noErr
        let decodeStatus = VTDecompressionSessionDecodeFrame(s, sampleBuffer: sb, flags: [],
                                                             frameRefcon: nil, infoFlagsOut: nil)
        guard decodeStatus == noErr else { throw DecodeError.decode(decodeStatus) }
        VTDecompressionSessionWaitForAsynchronousFrames(s)
        if callbackError != noErr { throw DecodeError.decode(callbackError) }
        return lastImage
    }

    private func rebuild(sps: [[UInt8]], pps: [[UInt8]]) throws {
        if let s = session { VTDecompressionSessionInvalidate(s) }
        session = nil
        let all = sps + pps
        var fd: CMFormatDescription?
        let owned: [UnsafeMutablePointer<UInt8>] = all.map { p in
            let m = UnsafeMutablePointer<UInt8>.allocate(capacity: p.count)
            m.initialize(from: p, count: p.count)
            return m
        }
        defer { owned.forEach { $0.deallocate() } }
        let ptrs: [UnsafePointer<UInt8>] = owned.map { UnsafePointer($0) }
        let sizes: [Int] = all.map { $0.count }
        let status: OSStatus = ptrs.withUnsafeBufferPointer { pb in
            sizes.withUnsafeBufferPointer { sb in
                CMVideoFormatDescriptionCreateFromH264ParameterSets(
                    allocator: kCFAllocatorDefault, parameterSetCount: all.count,
                    parameterSetPointers: pb.baseAddress!, parameterSetSizes: sb.baseAddress!,
                    nalUnitHeaderLength: 4, formatDescriptionOut: &fd)
            }
        }
        guard status == noErr, let format = fd else { throw DecodeError.formatDescription(status) }
        self.format = format
        currentSps = sps
        currentPps = pps
        let attrs: [String: Any] = [kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_32BGRA]
        var created: VTDecompressionSession?
        let refcon = Unmanaged.passUnretained(self).toOpaque()
        var callback = VTDecompressionOutputCallbackRecord(
            decompressionOutputCallback: { refcon, _, status, _, image, _, _ in
                guard let refcon else { return }
                let me = Unmanaged<BeamioVoiceH264Decoder>.fromOpaque(refcon).takeUnretainedValue()
                if status != noErr {
                    me.callbackError = status
                } else {
                    me.lastImage = image
                }
            },
            decompressionOutputRefCon: refcon)
        let sessionStatus = VTDecompressionSessionCreate(
            allocator: kCFAllocatorDefault, formatDescription: format, decoderSpecification: nil,
            imageBufferAttributes: attrs as CFDictionary, outputCallback: &callback,
            decompressionSessionOut: &created)
        guard sessionStatus == noErr, let s = created else { throw DecodeError.sessionCreate(sessionStatus) }
        session = s
    }
}
