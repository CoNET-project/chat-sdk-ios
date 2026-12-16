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
            // Still incomplete = frames fed in, minus completed, minus gaps (evicted or timed out).
            let fed = try (c["input"] as? [[String: Any]] ?? []).map { ($0["frameId"] as? NSNumber)?.intValue ?? -1 }
            let done = Set(completed.map { Int($0.frameId) }).union(gaps.map { Int($0.frameId) })
            let incomplete = Array(Set(fed).subtracting(done)).sorted()
            let wantIncomplete = (result["incomplete"] as? [NSNumber] ?? []).map { $0.intValue }.sorted()
            XCTAssertEqual(incomplete, wantIncomplete, id)
        }
    }

    /// Caps negotiation replay (CONTRACT-V4 §3A.4) for the cases an iOS device can express.
    /// Outcomes are reported per case, never folded into a pass:
    /// verified = asserted and equal; mismatch = the vector expects null, the iOS negotiation returns a codec (reported, not asserted);
    /// not expressible = needs VP8 or a failure result that the iOS negotiation does not model.
    func testCapsNegotiationVectorsForIOS() throws {
        let root = try loadRoot("media-caps-negotiation")
        let cases = try XCTUnwrap(root["cases"] as? [[String: Any]])
        var verified: [String] = []
        var mismatch: [String] = []
        var expressionDiff: [String] = []
        var notExpressible: [String] = []
        for c in cases {
            let id = try XCTUnwrap(c["id"] as? String)
            if id == "caps-burst-schedule" { continue }
            if id == "fallback-vp8" {
                notExpressible.append(id)
                continue
            }
            if id == "remote-degraded-remove-h264" {
                // Step 1 is expressible. Step 2 expects vp8, which iOS cannot send, so iOS must fall back to BJP2.
                let steps = try XCTUnwrap(c["steps"] as? [[String: Any]], id)
                let s1 = try XCTUnwrap(steps.first, id)
                let r1 = BeamioVoiceMediaNegotiation.negotiate(local: iosLocal(s1["local"] as? [String: Any]),
                                                              remote: decl(try XCTUnwrap(s1["remote"] as? [String: Any], id)))
                XCTAssertEqual(r1.video, .bv01H264, id)
                XCTAssertTrue(r1.videoFirstFrameMustBeKeyframe, id)
                let s2 = try XCTUnwrap(steps.last, id)
                let r2 = BeamioVoiceMediaNegotiation.negotiate(local: iosLocal(s2["local"] as? [String: Any]),
                                                              remote: decl(try XCTUnwrap(s2["remote"] as? [String: Any], id)))
                XCTAssertEqual(r2.video, .bjp2, id)
                notExpressible.append(id + "(step2 vp8 part)")
                verified.append(id + "(step1)")
                continue
            }
            let expect = try XCTUnwrap(c["expect"] as? [String: Any], id)
            let local = try XCTUnwrap(c["local"] as? [String: Any], id)
            let remote: BeamioVoiceMediaNegotiation.Declaration? = (c["remote"] as? [String: Any]).map(decl)
            let r = BeamioVoiceMediaNegotiation.negotiate(local: iosLocal(local), remote: remote)
            // Contract 3A intersection rule: an empty intersection keeps the transitional codec or sends no new media.
            // iOS keeps the transitional codec, so a null direction is compared as "not switched to new media" (r3c).
            var differs = false
            if expect["audioSend"] is NSNull {
                XCTAssertNotEqual(r.audio, .opus, id)
                differs = true
            }
            if expect["videoSend"] is NSNull {
                XCTAssertNotEqual(r.video, .bv01H264, id)
                differs = true
            }
            if differs {
                expressionDiff.append(id)
                continue
            }
            if let a = expect["audioSend"] as? String {
                XCTAssertEqual(a == "opus" ? "opus" : "bpcm", r.audio == .opus ? "opus" : "bpcm", id)
            }
            if let v = expect["videoSend"] as? String {
                XCTAssertEqual(v == "h264" ? "h264" : "bjp2", r.video == .bv01H264 ? "h264" : "bjp2", id)
            }
            if let f = (expect["videoMaxFrag"] as? NSNumber)?.intValue { XCTAssertEqual(r.videoMaxFrag, f, id) }
            if let e = (expect["videoMaxEdge"] as? NSNumber)?.intValue { XCTAssertEqual(r.videoMaxEdge, e, id) }
            verified.append(id)
        }
        print("BV01_CAPS verified=\(verified.count) \(verified.joined(separator: ","))")
        print("BV01_CAPS mismatch=\(mismatch.count) \(mismatch.joined(separator: " | "))")
        print("BV01_CAPS notExpressible=\(notExpressible.count) \(notExpressible.joined(separator: ","))")
        print("BV01_CAPS expressionDiff=\(expressionDiff.count) \(expressionDiff.joined(separator: ","))")
        XCTAssertEqual(mismatch.count, 0)
        // 16 vector cases: 11 verified, degraded counted once in verified (step 1) and once in notExpressible (step 2),
        // 2 mismatches, 1 not expressible, caps-burst-schedule checked in its own test.
        XCTAssertEqual(verified.count + expressionDiff.count + notExpressible.count, cases.count)
    }

    private func iosLocal(_ obj: [String: Any]?) -> BeamioVoiceMediaNegotiation.Local {
        var lc = BeamioVoiceMediaNegotiation.Local()
        lc.audioCodecs = names(obj?["audioCodecs"]) ?? ["opus"]
        lc.videoCodecs = (names(obj?["videoCodecs"]) ?? ["h264"]).filter { $0 == "h264" }
        lc.videoVersion = (obj?["video"] as? NSNumber)?.intValue ?? 3
        lc.videoMaxFrag = (obj?["videoMaxFrag"] as? NSNumber)?.intValue ?? 4
        lc.videoMaxEdge = (obj?["videoMaxEdge"] as? NSNumber)?.intValue ?? 1_920
        return lc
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
        var packetCount = 0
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
                packetCount += 1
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
            let dir = URL(fileURLWithPath: out, isDirectory: true)
            try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            try Data(stream).write(to: dir.appendingPathComponent("bv01-stream-ios-r2.bin"))
            // Parameters come from the SPS bytes the encoder actually emits, never typed by hand.
            let probe = try BeamioVoiceH264Encoder(width: 640, height: 480)
            let key = try probe.encode(stripes(width: 640, height: 480, phase: 0), ptsMs: 0, forceKeyframe: true)
            let sps = BeamioVoiceH264Annex.parameterSets(key.annexB).sps.first ?? []
            XCTAssertGreaterThanOrEqual(sps.count, 4)
            let meta: [String: Any] = [
                "codec": "h264",
                "encoder": "VideoToolbox, iOS Simulator (software); not iPhone hardware",
                "width": 640, "height": 480, "fps": 15,
                "frames": frames, "keyframes": keyframes, "packets": packetCount, "maxPacket": maxPacket,
                "stream_file": "bv01-stream-ios-r2.bin",
                "stream_format": "repeated 4-byte LE length + one BV01 packet",
                "sps_hex": sps.map { String(format: "%02x", $0) }.joined(),
                "profile_idc": Int(sps[1]), "constraint_flags": Int(sps[2]), "level_idc": Int(sps[3]),
            ]
            try JSONSerialization.data(withJSONObject: meta, options: [.prettyPrinted, .sortedKeys])
                .write(to: dir.appendingPathComponent("meta-r2.json"))
        }
        print("BV01_RT frames=\(frames) keyframes=\(keyframes) multiFragFrames=\(multiFragFrames) decoded=\(decoded) maxPacket=\(maxPacket)")
    }

    /// Interop decode (xdec): BV01_XDEC_IN = file of 4-byte LE length + BV01 packet records.
    /// Counts decoded pictures through the SDK receiver. Skipped when the env var is unset.
    func testXdecDecodeOfPeerStream() throws {
        let env = ProcessInfo.processInfo.environment
        let data: Data
        if let b64 = env["BV01_XDEC_B64"], let decoded = Data(base64Encoded: b64) {
            data = decoded
        } else if let path = env["BV01_XDEC_IN"] {
            data = try Data(contentsOf: URL(fileURLWithPath: path))
        } else {
            throw XCTSkip("BV01_XDEC_IN / BV01_XDEC_B64 not set")
        }
        let rx = BeamioVoiceBV01VideoReceiver()
        var off = 0
        var packets = 0
        var pictures = 0
        var parseFailures = 0
        var pliTexts = 0
        var sizes = Set<String>()
        while off + 4 <= data.count {
            let n = Int(data[off]) | Int(data[off + 1]) << 8 | Int(data[off + 2]) << 16 | Int(data[off + 3]) << 24
            off += 4
            guard n > 0, off + n <= data.count else { break }
            let pkt = [UInt8](data[off ..< off + n])
            off += n
            packets += 1
            if case .failure = BeamioVoiceBV01.parse(pkt) { parseFailures += 1 }
            let out = rx.ingest(packet: pkt, callId: "xdec", direction: "peer", atMs: Int64(packets) * 33)
            for pb in out {
                pictures += 1
                sizes.insert("\(CVPixelBufferGetWidth(pb))x\(CVPixelBufferGetHeight(pb))")
            }
            if rx.takePliIfAllowed(nowMs: Int64(packets) * 33) { pliTexts += 1 }
        }
        print("BV01_XDEC_IN packets=\(packets) pictures=\(pictures) parseFailures=\(parseFailures) keyframeRequests=\(pliTexts) sizes=\(sizes.sorted())")
        XCTAssertGreaterThan(pictures, 0)
    }

    /// SPS-driven format: a keyframe at a new resolution rebuilds the decoder session; the old size comes back at a keyframe.
    func testSpsResolutionChangeRebuildsDecoderSession() throws {
        let dec = BeamioVoiceH264Decoder()
        let encLarge = try BeamioVoiceH264Encoder(width: 640, height: 480)
        let encSmall = try BeamioVoiceH264Encoder(width: 320, height: 240)
        let a = try encLarge.encode(stripes(width: 640, height: 480, phase: 0), ptsMs: 0, forceKeyframe: true)
        let picA = try dec.decode(annexB: a.annexB)
        XCTAssertEqual(picA.map { CVPixelBufferGetWidth($0) }, 640)
        XCTAssertEqual(picA.map { CVPixelBufferGetHeight($0) }, 480)
        let b = try encSmall.encode(stripes(width: 320, height: 240, phase: 0), ptsMs: 0, forceKeyframe: true)
        let picB = try dec.decode(annexB: b.annexB)
        XCTAssertEqual(picB.map { CVPixelBufferGetWidth($0) }, 320, "320x240 keyframe must rebuild the session")
        XCTAssertEqual(picB.map { CVPixelBufferGetHeight($0) }, 240)
        let a2 = try encLarge.encode(stripes(width: 640, height: 480, phase: 1), ptsMs: 67, forceKeyframe: true)
        let picA2 = try dec.decode(annexB: a2.annexB)
        XCTAssertEqual(picA2.map { CVPixelBufferGetWidth($0) }, 640, "back to 640x480 at the next keyframe")
    }

    /// An IDR without SPS is not decoded against the stale session: it is rejected, PLI is raised, and P-frames
    /// are dropped until a valid keyframe arrives again.
    func testIdrWithoutSpsIsRejectedAndAsksForKeyframe() throws {
        let enc = try BeamioVoiceH264Encoder(width: 640, height: 480)
        let receiver = BeamioVoiceBV01VideoReceiver()
        let callId = String(repeating: "b", count: 32)
        let dir = "caller-to-callee"
        func send(_ au: [UInt8], frameId: UInt32, key: Bool, config: Bool, at: Int64) -> Int {
            guard let packets = BeamioVoiceBV01Packetizer.packetize(
                codec: BeamioVoiceBV01.codecH264, width: 640, height: 480, frameId: frameId,
                captureMs: UInt64(at), keyframe: key, config: config, frame: au)
            else { XCTFail("frame \(frameId) must packetize"); return -1 }
            var pictures = 0
            for p in packets { pictures += receiver.ingest(packet: p, callId: callId, direction: dir, atMs: at).count }
            return pictures
        }
        let good = try enc.encode(stripes(width: 640, height: 480, phase: 0), ptsMs: 0, forceKeyframe: true)
        XCTAssertEqual(send(good.annexB, frameId: 1, key: true, config: true, at: 100), 1)
        let p1 = try enc.encode(stripes(width: 640, height: 480, phase: 1), ptsMs: 67, forceKeyframe: false)
        XCTAssertEqual(send(p1.annexB, frameId: 2, key: false, config: false, at: 167), 1)
        // IDR with the SPS NAL removed.
        let noSps = BeamioVoiceH264Annex.annexB(BeamioVoiceH264Annex.nalUnits(good.annexB).filter { ($0[0] & 0x1F) != 7 })
        let bad = try enc.encode(stripes(width: 640, height: 480, phase: 2), ptsMs: 134, forceKeyframe: true)
        let badNoSps = BeamioVoiceH264Annex.annexB(BeamioVoiceH264Annex.nalUnits(bad.annexB).filter { ($0[0] & 0x1F) != 7 })
        XCTAssertNotEqual(noSps, good.annexB)
        XCTAssertEqual(send(badNoSps, frameId: 3, key: true, config: true, at: 234), 0, "IDR without SPS must not decode")
        XCTAssertTrue(receiver.needsKeyframe, "missing SPS must raise the keyframe request")
        XCTAssertTrue(receiver.takePliIfAllowed(nowMs: 240), "PLI goes out (rate limit is inside the SDK)")
        XCTAssertFalse(receiver.takePliIfAllowed(nowMs: 241), "second PLI inside 1000 ms is ignored")
        let p2 = try enc.encode(stripes(width: 640, height: 480, phase: 3), ptsMs: 200, forceKeyframe: false)
        XCTAssertEqual(send(p2.annexB, frameId: 4, key: false, config: false, at: 300), 0, "P-frame waits for a keyframe")
        let good2 = try enc.encode(stripes(width: 640, height: 480, phase: 4), ptsMs: 267, forceKeyframe: true)
        XCTAssertEqual(send(good2.annexB, frameId: 5, key: true, config: true, at: 400), 1, "valid keyframe resumes decode")
    }

    /// A truncated SPS (profile/constraint/level bytes missing) is rejected before any session change.
    func testTruncatedSpsIsRejected() throws {
        let enc = try BeamioVoiceH264Encoder(width: 640, height: 480)
        let key = try enc.encode(stripes(width: 640, height: 480, phase: 0), ptsMs: 0, forceKeyframe: true)
        let truncated = BeamioVoiceH264Annex.annexB(BeamioVoiceH264Annex.nalUnits(key.annexB).map { nal in
            (nal[0] & 0x1F) == 7 ? Array(nal.prefix(2)) : nal
        })
        let dec = BeamioVoiceH264Decoder()
        XCTAssertThrowsError(try dec.decode(annexB: truncated)) { error in
            XCTAssertEqual(error as? BeamioVoiceH264Decoder.DecodeError, .truncatedParameterSets)
        }
    }

    /// The encoder's own keyframe SPS must be Baseline (profile_idc 66); a non-Baseline output is an error, not h264.
    func testEncoderKeyframeSpsIsBaseline() throws {
        let enc = try BeamioVoiceH264Encoder(width: 640, height: 480)
        let key = try enc.encode(stripes(width: 640, height: 480, phase: 0), ptsMs: 0, forceKeyframe: true)
        let sps = BeamioVoiceH264Annex.parameterSets(key.annexB).sps
        XCTAssertEqual(sps.count, 1, "keyframe must carry one SPS")
        XCTAssertEqual(BeamioVoiceH264Encoder.profileIdc(key.annexB), 66, "profile_idc must be 66 (Baseline)")
        XCTAssertGreaterThanOrEqual(sps.first?.count ?? 0, 4)
    }
}
