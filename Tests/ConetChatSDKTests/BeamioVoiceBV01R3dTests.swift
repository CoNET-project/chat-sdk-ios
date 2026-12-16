import XCTest
import CoreVideo
@testable import ConetChatSDK

/// r3d: C (keyframe loss on the web sample, env-gated, read only) and the r3d stream export (env-gated).
final class BeamioVoiceBV01R3dTests: XCTestCase {
    private func loadRecords() throws -> [[UInt8]] {
        let env = ProcessInfo.processInfo.environment
        let data: Data
        if let b64 = env["BV01_XDEC_B64"], let decoded = Data(base64Encoded: b64) {
            data = decoded
        } else if let path = env["BV01_XDEC_IN"] {
            data = try Data(contentsOf: URL(fileURLWithPath: path))
        } else {
            throw XCTSkip("BV01_XDEC_IN / BV01_XDEC_B64 not set")
        }
        var records: [[UInt8]] = []
        var off = 0
        while off + 4 <= data.count {
            let n = Int(data[off]) | Int(data[off + 1]) << 8 | Int(data[off + 2]) << 16 | Int(data[off + 3]) << 24
            off += 4
            guard n > 0, off + n <= data.count else { break }
            records.append([UInt8](data[off ..< off + n]))
            off += n
        }
        return records
    }

    private func frameId(_ packet: [UInt8]) -> UInt32? {
        if case .success(let f) = BeamioVoiceBV01.parse(packet) { return f.frameId }
        return nil
    }

    /// C: drop every fragment of the first keyframe, feed the rest; fewer frames come out and a complete PLI text is produced.
    func testCKeyframeLossOnWebSampleRequestsKeyframeWithFiveFields() throws {
        let records = try loadRecords()
        var dropId: UInt32?
        for p in records {
            if case .success(let f) = BeamioVoiceBV01.parse(p), f.flags & BeamioVoiceBV01.flagKeyframe != 0 {
                dropId = f.frameId
                break
            }
        }
        guard let drop = dropId else { return XCTFail("sample must contain a keyframe") }
        let totalFrames = Set(records.compactMap { frameId($0) }).count
        let kept = records.filter { frameId($0) != drop }
        XCTAssertLessThan(kept.count, records.count, "the first keyframe must have fragments to drop")
        let rx = BeamioVoiceBV01VideoReceiver()
        var pictures = 0
        var texts: [String] = []
        for (i, p) in kept.enumerated() {
            let atMs = Int64(i + 1) * 33
            pictures += rx.ingest(packet: p, callId: "xdec", direction: "peer", atMs: atMs).count
            if let t = rx.takePliControlIfAllowed(callId: "xdec", sessionId: "xdec-session", from: "xdec-from", nowMs: atMs) {
                texts.append(t)
            }
        }
        XCTAssertLessThan(pictures, totalFrames, "frames out must be fewer than frames in the sample")
        XCTAssertFalse(texts.isEmpty, "at least one keyframe request text")
        for t in texts {
            let obj = (try? JSONSerialization.jsonObject(with: Data(t.utf8), options: [])) as? [String: Any]
            let keys = Set(obj?.keys.map { $0 } ?? [])
            XCTAssertTrue(keys.isSuperset(of: ["type", "callId", "sessionId", "from", "at"]), "keys were \(keys)")
        }
        print("BV01_R3D_C frames_total=\(totalFrames) pictures=\(pictures) pli_texts=\(texts.count) dropped_packets=\(records.count - kept.count)")
    }

    private func makeStripes(width: Int, height: Int, phase: Int) -> CVPixelBuffer {
        var pb: CVPixelBuffer?
        CVPixelBufferCreate(kCFAllocatorDefault, width, height, kCVPixelFormatType_32BGRA, nil, &pb)
        let buf = pb!
        CVPixelBufferLockBaseAddress(buf, [])
        let base = CVPixelBufferGetBaseAddress(buf)!.assumingMemoryBound(to: UInt8.self)
        let stride = CVPixelBufferGetBytesPerRow(buf)
        for y in 0..<height {
            for x in 0..<width {
                let on = ((x + phase * 7) / 32) % 2 == 0
                let p = base + y * stride + x * 4
                p[0] = on ? 200 : 30
                p[1] = UInt8((y * 255) / max(1, height))
                p[2] = on ? 90 : 220
                p[3] = 255
            }
        }
        CVPixelBufferUnlockBaseAddress(buf, [])
        return buf
    }

    /// Export (env BV01_R3D_OUT): 60 frames 640x480 from the normalizing sender, PLI at frames 0, 26, 52, written in the r2 record format.
    func testExportR3dStreamWhenRequested() throws {
        guard let outPath = ProcessInfo.processInfo.environment["BV01_R3D_OUT"] else {
            throw XCTSkip("BV01_R3D_OUT not set")
        }
        let sender = BeamioVoiceBV01VideoSender()
        var stream: [UInt8] = []
        var packetCount = 0
        var frames = 0
        var keyframes = 0
        var firstSpsHex = ""
        for i in 0..<60 {
            let now = Int64(1_000 + i * 40)
            if i == 0 || i == 26 || i == 52 {
                XCTAssertTrue(sender.respondToPli(nowMs: now), "PLI at frame \(i) must be admitted")
            }
            let packets = try sender.packets(for: makeStripes(width: 640, height: 480, phase: i), captureMs: UInt64(now), nowMs: now)
            frames += 1
            if let first = packets.first, first.count > 5, first[5] & BeamioVoiceBV01.flagKeyframe != 0 {
                keyframes += 1
                if firstSpsHex.isEmpty {
                    var frags: [(Int, [UInt8])] = []
                    for p in packets {
                        if case .success(let f) = BeamioVoiceBV01.parse(p) { frags.append((f.fragIdx, f.payload)) }
                    }
                    let annexB = frags.sorted { $0.0 < $1.0 }.flatMap { $0.1 }
                    let sps = annexB.count > 4 ? BeamioVoiceH264Annex.parameterSets(annexB).sps.first : nil
                    firstSpsHex = (sps ?? []).map { String(format: "%02x", $0) }.joined()
                }
            }
            for p in packets {
                let n = UInt32(p.count)
                stream += [UInt8(n & 0xff), UInt8((n >> 8) & 0xff), UInt8((n >> 16) & 0xff), UInt8((n >> 24) & 0xff)]
                stream += p
                packetCount += 1
            }
        }
        XCTAssertGreaterThanOrEqual(keyframes, 2, "at least two keyframes")
        try Data(stream).write(to: URL(fileURLWithPath: outPath))
        print("BV01_R3D_EXPORT bytes=\(stream.count) packets=\(packetCount) frames=\(frames) keyframes=\(keyframes) firstSps=\(firstSpsHex)")
    }
}
