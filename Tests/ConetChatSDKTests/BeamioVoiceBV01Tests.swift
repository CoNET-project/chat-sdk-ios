import XCTest
import CoreVideo
@testable import ConetChatSDK

/// BV01 (CONTRACT-V4 §3A.2) replay of vectors/media/bv01-frames.json and media-caps-negotiation.json (iOS-mappable cases),
/// plus a real VideoToolbox H.264 round trip on synthetic frames.
final class BeamioVoiceBV01Tests: XCTestCase {
    private func loadRoot(_ name: String) throws -> [String: Any] {
        let url = try XCTUnwrap(
            Bundle.module.url(forResource: name, withExtension: "json", subdirectory: "voice-v4/vectors/media"),
            "bundled voice-v4/vectors/media/\(name).json"
        )
        return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
    }

    private func bytes(hex: String) -> [UInt8] {
        var out: [UInt8] = []
        var idx = hex.startIndex
        while idx < hex.endIndex {
            let next = hex.index(idx, offsetBy: 2)
            out.append(UInt8(hex[idx..<next], radix: 16) ?? 0)
            idx = next
        }
        return out
    }

    private func hex(_ b: [UInt8]) -> String {
        b.map { String(format: "%02x", $0) }.joined()
    }

    func testValidVectorsParse() throws {
        let root = try loadRoot("bv01-frames")
        let valid = try XCTUnwrap(root["valid"] as? [[String: Any]])
        XCTAssertEqual(valid.count, 6)
        var single = 0
        var reassembled = 0
        for c in valid {
            let id = try XCTUnwrap(c["id"] as? String)
            if let h = c["hex"] as? String {
                switch BeamioVoiceBV01.parse(bytes(hex: h)) {
                case .success: single += 1
                case .failure(let e): XCTFail("\(id) rejected: \(e.rawValue)")
                }
                continue
            }
            // accept_after_reassembly: every fragment parses, and the set reassembles into one keyframe with its config.
            let fragments = try XCTUnwrap(c["fragments"] as? [[String: Any]], id)
            let re = BeamioVoiceBV01Reassembler()
            var done: [BeamioVoiceBV01Reassembler.CompletedFrame] = []
            for f in fragments {
                let frag = try XCTUnwrap(BeamioVoiceBV01.parse(bytes(hex: try XCTUnwrap(f["hex"] as? String))).get(), id)
                done += re.accept(callId: String(repeating: "c", count: 32), direction: "caller-to-callee",
                                  fragment: frag, atMs: 0).completed
            }
            XCTAssertEqual(done.count, 1, id)
            if let f = done.first {
                XCTAssertNotEqual(f.flags & BeamioVoiceBV01.flagKeyframe, 0, id)
                XCTAssertNotEqual(f.flags & BeamioVoiceBV01.flagConfig, 0, id)
                var gate = BeamioVoiceBV01KeyframeGate()
                XCTAssertTrue(gate.admit(f), id)
            }
            reassembled += 1
        }
        XCTAssertEqual(single, 4)
        XCTAssertEqual(reassembled, 2)
        print("BV01_VALID single=\(single) reassembled=\(reassembled)")
    }

    func testInvalidVectorsRejectWithReason() throws {
        let root = try loadRoot("bv01-frames")
        let invalid = try XCTUnwrap(root["invalid"] as? [[String: Any]])
        XCTAssertEqual(invalid.count, 13)
        for c in invalid {
            let id = try XCTUnwrap(c["id"] as? String)
            let want = try XCTUnwrap(c["reason"] as? String)
            switch BeamioVoiceBV01.parse(bytes(hex: try XCTUnwrap(c["hex"] as? String))) {
            case .success: XCTFail("\(id) must be rejected")
            case .failure(let e): XCTAssertEqual(e.rawValue, want, id)
            }
        }
    }

    func testReassemblyVectors() throws {
        let root = try loadRoot("bv01-frames")
        let cases = try XCTUnwrap(root["reassembly"] as? [[String: Any]])
        XCTAssertEqual(cases.count, 6)
        for c in cases {
            let id = try XCTUnwrap(c["id"] as? String)
            let re = BeamioVoiceBV01Reassembler()
            var completed: [BeamioVoiceBV01Reassembler.CompletedFrame] = []
            var gaps: [BeamioVoiceBV01Reassembler.Gap] = []
            for input in try XCTUnwrap(c["input"] as? [[String: Any]]) {
                let frag = try XCTUnwrap(BeamioVoiceBV01.parse(bytes(hex: try XCTUnwrap(input["hex"] as? String))).get(),
                                         "\(id) fragment")
                let at = (input["at"] as? NSNumber)?.int64Value ?? 0
                let r = re.accept(callId: try XCTUnwrap(input["callId"] as? String),
                                  direction: try XCTUnwrap(input["direction"] as? String),
                                  fragment: frag, atMs: at)
                completed += r.completed
                gaps += r.gaps
            }
            let now = (c["now"] as? NSNumber)?.int64Value ?? 0
            gaps += re.expire(nowMs: now)
            let result = try XCTUnwrap(c["result"] as? [String: Any], id)
            let wantCompleted = try XCTUnwrap(result["completed"] as? [[String: Any]], id)
            XCTAssertEqual(completed.count, wantCompleted.count, "\(id) completed count")
            for (got, want) in zip(completed, wantCompleted) {
                XCTAssertEqual(Int(got.frameId), (want["frameId"] as? NSNumber)?.intValue, id)
                XCTAssertEqual(Int(got.flags), (want["flags"] as? NSNumber)?.intValue, id)
                XCTAssertEqual(hex(got.payload), want["payloadHex"] as? String, id)
            }
            let wantGaps = try XCTUnwrap(result["gaps"] as? [[String: Any]], id)
            XCTAssertEqual(gaps.map { $0.reason }, wantGaps.map { $0["reason"] as? String ?? "" }, id)
            XCTAssertEqual(gaps.map { Int($0.frameId) }, wantGaps.map { ($0["frameId"] as? NSNumber)?.intValue ?? -1 }, id)
            let wantIncomplete = (result["incomplete"] as? [NSNumber] ?? []).map { $0.intValue }
            XCTAssertEqual(re.incompleteFrameIds.map { Int($0) }, wantIncomplete, id)
        }
    }

    /// Caps negotiation replay for the cases an iOS device can express: local H.264 plus legacy BJP2, never VP8.
    /// Skipped and listed by id: cases with a null expectation (no verdict in the vector), `fallback-vp8` (VP8 is
    /// not an iOS codec), `remote-degraded-remove-h264` (a step sequence), and `caps-burst-schedule`, checked separately.
    func testCapsNegotiationVectorsForIOS() throws {
        let root = try loadRoot("media-caps-negotiation")
        let cases = try XCTUnwrap(root["cases"] as? [[String: Any]])
        var verified: [String] = []
        for c in cases {
            let id = try XCTUnwrap(c["id"] as? String)
            guard let expect = c["expect"] as? [String: Any], let local = c["local"] as? [String: Any] else { continue }
            if expect["videoSend"] as? String == "vp8" || id == "remote-degraded-remove-h264" { continue }
            let remoteRaw = c["remote"]
            let remote: BeamioVoiceMediaNegotiation.Declaration? = (remoteRaw as? [String: Any]).map(decl)
            var lc = BeamioVoiceMediaNegotiation.Local()
            lc.audioCodecs = names(local["audioCodecs"]) ?? ["opus"]
            lc.videoCodecs = names(local["videoCodecs"]) ?? ["h264"]
            lc.videoVersion = (local["video"] as? NSNumber)?.intValue ?? 3
            lc.videoMaxFrag = (local["videoMaxFrag"] as? NSNumber)?.intValue ?? 4
            lc.videoMaxEdge = (local["videoMaxEdge"] as? NSNumber)?.intValue ?? 1_920
            let r = BeamioVoiceMediaNegotiation.negotiate(local: lc, remote: remote)
            if let a = expect["audioSend"] as? String {
                XCTAssertEqual(a == "opus" ? "opus" : "bpcm", r.audio == .opus ? "opus" : "bpcm", id)
            }
            if let v = expect["videoSend"] as? String, v != "vp8" {
                XCTAssertEqual(v == "h264" ? "h264" : "bjp2", r.video == .bv01H264 ? "h264" : "bjp2", id)
            }
            if let f = (expect["videoMaxFrag"] as? NSNumber)?.intValue { XCTAssertEqual(r.videoMaxFrag, f, id) }
            if let e = (expect["videoMaxEdge"] as? NSNumber)?.intValue { XCTAssertEqual(r.videoMaxEdge, e, id) }
            verified.append(id)
        }
        XCTAssertFalse(verified.isEmpty)
        print("BV01_CAPS_VERIFIED \(verified.count) \(verified.joined(separator: ","))")
    }

    func testCapsBurstScheduleMatchesVector() throws {
        let root = try loadRoot("media-caps-negotiation")
        let cases = try XCTUnwrap(root["cases"] as? [[String: Any]])
        let c = try XCTUnwrap(cases.first { $0["id"] as? String == "caps-burst-schedule" })
        let want = try XCTUnwrap((c["expect"] as? [String: Any])?["schedule"] as? [NSNumber])
        XCTAssertEqual(BeamioVoiceMediaNegotiation.capsBurstOffsetsMs, want.map { $0.int64Value })
    }

    private func names(_ raw: Any?) -> [String]? {
        guard let items = raw as? [[String: Any]] else { return nil }
        return items.compactMap { $0["codec"] as? String }
    }

    private func decl(_ obj: [String: Any]) -> BeamioVoiceMediaNegotiation.Declaration {
        BeamioVoiceMediaNegotiation.Declaration(
            videoVersion: (obj["video"] as? NSNumber)?.intValue ?? 2,
            audioCodecs: names(obj["audioCodecs"]) ?? ["bpcm"],
            videoCodecs: names(obj["videoCodecs"]) ?? [],
            videoMaxFrag: (obj["videoMaxFrag"] as? NSNumber)?.intValue,
            videoMaxEdge: (obj["videoMaxEdge"] as? NSNumber)?.intValue
        )
    }

    // MARK: - VideoToolbox round trip (synthetic moving stripes, not camera data)

    private func stripes(width: Int, height: Int, phase: Int) -> CVPixelBuffer {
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

    func testH264RoundTripSyntheticFrames() throws {
        let sender = BeamioVoiceBV01VideoSender()
        let receiver = BeamioVoiceBV01VideoReceiver()
        let callId = String(repeating: "a", count: 32)
        let dir = "caller-to-callee"
        var sentFrames = 0
        var keyframes = 0
        var multiFragFrames = 0
        var decoded = 0
        var maxPacket = 0
        var stream: [UInt8] = []
        let frames = 30
        for i in 0..<frames {
            let now = Int64(1_000 + i * 67)
            if i == 15 {
                XCTAssertTrue(sender.respondToPli(nowMs: now), "first PLI must force a keyframe")
                XCTAssertFalse(sender.respondToPli(nowMs: now + 10), "second PLI inside 1000 ms must be ignored")
            }
            let pb = stripes(width: 640, height: 480, phase: i)
            let packets = try sender.packets(for: pb, captureMs: UInt64(now), nowMs: now)
            XCTAssertFalse(packets.isEmpty, "frame \(i) must produce packets")
            sentFrames += 1
            if let first = packets.first, first[5] & BeamioVoiceBV01.flagKeyframe != 0 { keyframes += 1 }
            if packets.count > 1 { multiFragFrames += 1 }
            for p in packets {
                maxPacket = max(maxPacket, p.count)
                XCTAssertLessThanOrEqual(p.count, BeamioVoiceBV01.maxPacketBytes)
                var rec = UInt32(p.count).littleEndian
                stream += withUnsafeBytes(of: &rec) { Array($0) }
                stream += p
                decoded += receiver.ingest(packet: p, callId: callId, direction: dir, atMs: now).count
            }
        }
        XCTAssertEqual(sentFrames, frames)
        XCTAssertGreaterThanOrEqual(keyframes, 2)
        XCTAssertGreaterThanOrEqual(multiFragFrames, 1)
        XCTAssertEqual(decoded, frames, "every encoded frame must decode once, in order")
        XCTAssertLessThanOrEqual(maxPacket, BeamioVoiceBV01.maxPacketBytes)
        if let out = ProcessInfo.processInfo.environment["BV01_XDEC_DIR"] {
            let url = URL(fileURLWithPath: out).appendingPathComponent("bv01-stream-ios.bin")
            try? FileManager.default.createDirectory(atPath: out, withIntermediateDirectories: true)
            try Data(stream).write(to: url)
        }
        print("BV01_RT frames=\(frames) keyframes=\(keyframes) multiFragFrames=\(multiFragFrames) decoded=\(decoded) maxPacket=\(maxPacket)")
    }
}
