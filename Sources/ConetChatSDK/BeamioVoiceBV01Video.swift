import Foundation
import CoreVideo
import CoreImage

/// BV01 video sender (CONTRACT-V4 §3A.2 / §3A.3 PLI / §3A.4). The host hands in captured pixel buffers and sends
/// the returned kind=1 packets through its CVC2 channel. The sender owns encoding, resolution ladder and PLI response.
public final class BeamioVoiceBV01VideoSender {
    enum SendError: Error, Equatable {
        case scaleBufferCreate(CVReturn)
    }

    /// Long-edge ladder (D6): 640 by default, stepped down only when a keyframe still exceeds four fragments.
    static let edgeLadder = [640, 480, 320]

    private(set) var step = 0
    private(set) var width = 0
    private(set) var height = 0
    private var encoder: BeamioVoiceH264Encoder?
    private var frameId: UInt32 = 0
    private var pendingKeyframe = true
    private var ptsBaseMs: Int64?
    private var pliGate = BeamioVoiceV4.MediaControlPliGate()
    private let ci = CIContext(options: nil)

    public init() {}

    /// Encodes one captured frame and returns its kind=1 packets (each at most 8904 bytes). Empty when dropped.
    public func packets(for pixelBuffer: CVPixelBuffer, captureMs: UInt64, nowMs: Int64) throws -> [[UInt8]] {
        if ptsBaseMs == nil { ptsBaseMs = nowMs }
        let pts = nowMs - (ptsBaseMs ?? nowMs)
        for _ in 0..<(Self.edgeLadder.count + 1) {
            let (w, h) = Self.target(srcWidth: CVPixelBufferGetWidth(pixelBuffer),
                                     srcHeight: CVPixelBufferGetHeight(pixelBuffer),
                                     edge: Self.edgeLadder[step])
            if encoder == nil || w != width || h != height {
                encoder = try BeamioVoiceH264Encoder(width: w, height: h)
                width = w
                height = h
                pendingKeyframe = true
            }
            guard let enc = encoder else { return [] }
            let input = try scaled(pixelBuffer, width: w, height: h)
            let out = try enc.encode(input, ptsMs: pts, forceKeyframe: pendingKeyframe)
            pendingKeyframe = false
            frameId &+= 1
            if let packets = BeamioVoiceBV01Packetizer.packetize(
                codec: BeamioVoiceBV01.codecH264, width: w, height: h, frameId: frameId,
                captureMs: captureMs, keyframe: out.keyframe, config: out.keyframe,
                frame: out.keyframe ? BeamioVoiceH264SpsNormalizer.normalizeAnnexB(out.annexB) : out.annexB
            ) {
                return packets
            }
            // Too large for four fragments: step down and resend the keyframe at the smaller size.
            if step + 1 < Self.edgeLadder.count {
                step += 1
                encoder = nil
                pendingKeyframe = true
                continue
            }
            pendingKeyframe = true
            return []
        }
        return []
    }

    /// PLI from the peer (`voice_video_pli_v1`, already admitted by the caller). At most one forced keyframe per 1000 ms.
    /// Returns true when a keyframe was scheduled.
    @discardableResult
    public func respondToPli(nowMs: Int64) -> Bool {
        guard pliGate.admit(role: .send, atMs: nowMs) == .forceKeyframe else { return false }
        pendingKeyframe = true
        return true
    }

    /// Target size for a long edge. Keeps the aspect ratio, rounds to even numbers, never upscales.
    static func target(srcWidth: Int, srcHeight: Int, edge: Int) -> (Int, Int) {
        let long = max(srcWidth, srcHeight)
        guard long > edge else { return (even(srcWidth), even(srcHeight)) }
        let s = Double(edge) / Double(long)
        return (even(Int(Double(srcWidth) * s)), even(Int(Double(srcHeight) * s)))
    }

    private static func even(_ v: Int) -> Int { max(2, v & ~1) }

    private func scaled(_ pb: CVPixelBuffer, width w: Int, height h: Int) throws -> CVPixelBuffer {
        if CVPixelBufferGetWidth(pb) == w, CVPixelBufferGetHeight(pb) == h { return pb }
        var out: CVPixelBuffer?
        let rc = CVPixelBufferCreate(kCFAllocatorDefault, w, h, kCVPixelFormatType_32BGRA,
                                     [kCVPixelBufferIOSurfacePropertiesKey as String: [:]] as CFDictionary, &out)
        guard rc == kCVReturnSuccess, let dst = out else { throw SendError.scaleBufferCreate(rc) }
        let sx = CGFloat(w) / CGFloat(CVPixelBufferGetWidth(pb))
        let sy = CGFloat(h) / CGFloat(CVPixelBufferGetHeight(pb))
        ci.render(CIImage(cvPixelBuffer: pb).transformed(by: CGAffineTransform(scaleX: sx, y: sy)), to: dst)
        return dst
    }
}

/// BV01 video receiver: reassembly (350 ms, 3 frames), keyframe gate and H.264 decode. Returns decoded BGRA frames.
public final class BeamioVoiceBV01VideoReceiver {
    private let reassembler = BeamioVoiceBV01Reassembler()
    private var gate = BeamioVoiceBV01KeyframeGate()
    private let decoder = BeamioVoiceH264Decoder()
    private var pliGate = BeamioVoiceV4.MediaControlPliGate()
    /// Set when a frame was dropped for lack of a reference. The host asks for a keyframe with `takePliIfAllowed`.
    private(set) var needsKeyframe = false
    private(set) var lastGaps: [BeamioVoiceBV01Reassembler.Gap] = []

    public init() {}

    /// Ingests one kind=1 packet (already decrypted from CVC2). `atMs` is the arrival time.
    public func ingest(packet: [UInt8], callId: String, direction: String, atMs: Int64) -> [CVPixelBuffer] {
        switch BeamioVoiceBV01.parse(packet) {
        case .failure:
            return []
        case .success(let fragment):
            let result = reassembler.accept(callId: callId, direction: direction, fragment: fragment, atMs: atMs)
            lastGaps = result.gaps
            var images: [CVPixelBuffer] = []
            for frame in result.completed {
                guard frame.codec == BeamioVoiceBV01.codecH264 else { continue }
                guard gate.admit(frame) else {
                    needsKeyframe = true
                    continue
                }
                do {
                    if let image = try decoder.decode(annexB: frame.payload) {
                        images.append(image)
                    }
                } catch {
                    gate.expectKeyframe()
                    needsKeyframe = true
                }
            }
            return images
        }
    }

    /// Sweeps timeouts without a new packet (call on a timer). Returns the gaps found.
    func sweep(nowMs: Int64) -> [BeamioVoiceBV01Reassembler.Gap] {
        let gaps = reassembler.expire(nowMs: nowMs)
        lastGaps = gaps
        return gaps
    }

    /// Keyframe request as a finished control text (CONTRACT-V4 3A.3, unsigned kind=2). Returns nil unless a keyframe is
    /// needed and the rate limit allows it. The SDK builds the text, so the host never writes JSON (r3c).
    public func takePliControlIfAllowed(callId: String, sessionId: String, from: String, nowMs: Int64) -> String? {
        guard takePliIfAllowed(nowMs: nowMs) else { return nil }
        return BeamioVoiceV4.videoPliText(callId: callId, sessionId: sessionId, from: from, atMs: nowMs)
    }

    /// True when a PLI may be sent now (at most one per 1000 ms). Clears `needsKeyframe` when true.
    func takePliIfAllowed(nowMs: Int64) -> Bool {
        guard needsKeyframe else { return false }
        guard pliGate.admit(role: .recv, atMs: nowMs) == .accept else { return false }
        needsKeyframe = false
        return true
    }
}
