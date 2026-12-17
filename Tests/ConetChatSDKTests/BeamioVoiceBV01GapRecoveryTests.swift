import XCTest
import CoreVideo
@testable import ConetChatSDK

/// BV01 gap recovery (CONTRACT-V4 §3A.2 reassembly, §3A.3 PLI). Frame-id continuity, reorder tolerance, late frames,
/// frame-id wrap, call switch and keyframe restore. Real pipeline: VideoToolbox H.264 encode of synthetic frames, real
/// packetizer, reassembler, sequencer, keyframe gate and decoder. Offline only; no network, no device.
final class BeamioVoiceBV01GapRecoveryTests: XCTestCase {
    private let dir = "caller-to-callee"
    private let callId = String(repeating: "b", count: 32)

    private struct Encoded {
        let frameId: UInt32
        let keyframe: Bool
        let packets: [[UInt8]]
        let atMs: Int64
    }

    /// Synthetic stripes; `amp` > 0 adds deterministic low-amplitude texture so keyframes span several fragments.
    private func synthetic(width: Int, height: Int, phase: Int, amp: Int = 0) -> CVPixelBuffer {
        var pb: CVPixelBuffer?
        CVPixelBufferCreate(kCFAllocatorDefault, width, height, kCVPixelFormatType_32BGRA, nil, &pb)
        let buf = pb!
        CVPixelBufferLockBaseAddress(buf, [])
        let base = CVPixelBufferGetBaseAddress(buf)!.assumingMemoryBound(to: UInt8.self)
        let stride = CVPixelBufferGetBytesPerRow(buf)
        for y in 0..<height {
            for x in 0..<width {
                let on = ((x + phase * 7) / 32) % 2 == 0
                let nz = amp == 0 ? 0 : Int(((x &* 73856093) ^ (y &* 19349663)) >> 7 & 0xFF) % amp
                let p = base + y * stride + x * 4
                p[0] = UInt8(truncatingIfNeeded: (on ? 200 : 30) + nz)
                p[1] = UInt8(truncatingIfNeeded: (y * 255) / max(1, height) + nz)
                p[2] = UInt8(truncatingIfNeeded: (on ? 90 : 220) + nz)
                p[3] = 255
            }
        }
        CVPixelBufferUnlockBaseAddress(buf, [])
        return buf
    }

    private func noisy(width: Int, height: Int, state: inout UInt64) -> CVPixelBuffer {
        var pb: CVPixelBuffer?
        CVPixelBufferCreate(kCFAllocatorDefault, width, height, kCVPixelFormatType_32BGRA, nil, &pb)
        let buf = pb!
        CVPixelBufferLockBaseAddress(buf, [])
        let base = CVPixelBufferGetBaseAddress(buf)!.assumingMemoryBound(to: UInt8.self)
        let stride = CVPixelBufferGetBytesPerRow(buf)
        for y in 0..<height {
            for x in 0..<width {
                state = state &* 6364136223846793005 &+ 1442695040888963407
                let p = base + y * stride + x * 4
                p[0] = UInt8(truncatingIfNeeded: state >> 33)
                p[1] = UInt8(truncatingIfNeeded: state >> 41)
                p[2] = UInt8(truncatingIfNeeded: state >> 49)
                p[3] = 255
            }
        }
        CVPixelBufferUnlockBaseAddress(buf, [])
        return buf
    }

    /// Encodes `count` synthetic frames (keyframe at every `keyEvery`-th index) and packetizes each with the real packetizer.
    /// Frame ids are `firstId &+ i`, so the base can sit on the u32 wrap point. Arrival time of frame i is 1000 + 67 i ms.
    private func encodeStream(count: Int, keyEvery: Int, firstId: UInt32 = 1, width: Int = 320, height: Int = 240, amp: Int = 0) throws -> [Encoded] {
        let enc = try BeamioVoiceH264Encoder(width: width, height: height)
        var out: [Encoded] = []
        for i in 0..<count {
            let at = Int64(1_000 + i * 67)
            let res = try enc.encode(synthetic(width: width, height: height, phase: i, amp: amp),
                                     ptsMs: Int64(i * 67), forceKeyframe: i % keyEvery == 0)
            let frame = res.keyframe ? BeamioVoiceH264SpsNormalizer.normalizeAnnexB(res.annexB) : res.annexB
            let id = firstId &+ UInt32(i)
            let packets = try XCTUnwrap(BeamioVoiceBV01Packetizer.packetize(
                codec: BeamioVoiceBV01.codecH264, width: width, height: height, frameId: id,
                captureMs: UInt64(at), keyframe: res.keyframe, config: res.keyframe, frame: frame))
            out.append(Encoded(frameId: id, keyframe: res.keyframe, packets: packets, atMs: at))
        }
        return out
    }

    /// Ingests packets at `at`. Returns decoded pictures and every gap reported after each packet.
    private func feed(_ rx: BeamioVoiceBV01VideoReceiver, _ packets: [[UInt8]], callId: String, at: Int64)
        -> (pictures: Int, gaps: [BeamioVoiceBV01Reassembler.Gap]) {
        var pictures = 0
        var gaps: [BeamioVoiceBV01Reassembler.Gap] = []
        for p in packets {
            pictures += rx.ingest(packet: p, callId: callId, direction: dir, atMs: at).count
            gaps += rx.lastGaps
        }
        return (pictures, gaps)
    }

    // MARK: sequencer unit

    func testSequencerFirstFrameIsBaselineAndTheWindowDecidesTheGap() {
        var s = BeamioVoiceBV01FrameSequencer()
        let first = s.screen(frameId: 500, atMs: 0, isOpen: false)
        XCTAssertTrue(first.accept)
        XCTAssertEqual(first.missing, [], "the first frame of a stream is never judged")
        let ahead = s.screen(frameId: 502, atMs: 100, isOpen: false)
        XCTAssertTrue(ahead.accept)
        XCTAssertEqual(ahead.missing, [])
        XCTAssertEqual(s.candidateIds, [501])
        XCTAssertEqual(s.expire(nowMs: 449), [], "inside the 350 ms window nothing is declared")
        XCTAssertEqual(s.expire(nowMs: 450), [.init(frameId: 501, reason: "missing_frame_350ms")])
        XCTAssertFalse(s.screen(frameId: 501, atMs: 460, isOpen: false).accept, "a declared frame that arrives late is dropped")
    }

    func testSequencerIsModularAcrossTheU32Wrap() {
        var s = BeamioVoiceBV01FrameSequencer()
        _ = s.screen(frameId: 0xFFFF_FFFE, atMs: 0, isOpen: false)
        let skip = s.screen(frameId: 0, atMs: 10, isOpen: false)
        XCTAssertTrue(skip.accept)
        XCTAssertEqual(s.candidateIds, [0xFFFF_FFFF], "the id after 0xFFFFFFFE is 0xFFFFFFFF, not 0")
        let fill = s.screen(frameId: 0xFFFF_FFFF, atMs: 20, isOpen: false)
        XCTAssertTrue(fill.accept)
        XCTAssertEqual(fill.missing, [])
        XCTAssertEqual(s.candidateIds, [])
    }

    // MARK: receiver (real encode, packetize, reassemble, gate, decode)

    func testLosslessStreamDecodesEveryFrameWithoutGap() throws {
        let frames = try encodeStream(count: 30, keyEvery: 10)
        let rx = BeamioVoiceBV01VideoReceiver()
        var pictures = 0
        var gaps: [BeamioVoiceBV01Reassembler.Gap] = []
        var needs = false
        for f in frames {
            let r = feed(rx, f.packets, callId: callId, at: f.atMs)
            pictures += r.pictures
            gaps += r.gaps
            needs = needs || rx.needsKeyframe
        }
        XCTAssertEqual(pictures, 30)
        XCTAssertTrue(gaps.isEmpty)
        XCTAssertFalse(needs)
    }

    /// Single-packet P frame lost. Frames after it wait behind the hole, the gap is declared 350 ms after the first later
    /// frame, the gate stays closed until the keyframe at index 10, and nothing depending on the lost frame is decoded.
    func testSinglePacketPFrameLossIsDeclaredAfterWindowAndRecoversAtNextKeyframe() throws {
        let frames = try encodeStream(count: 30, keyEvery: 10)
        let lost = 4
        XCTAssertFalse(frames[lost].keyframe)
        XCTAssertEqual(frames[lost].packets.count, 1, "the lost frame must be one packet")
        let rx = BeamioVoiceBV01VideoReceiver()
        var pictures = [Int](repeating: 0, count: frames.count)
        var gaps: [(index: Int, gap: BeamioVoiceBV01Reassembler.Gap)] = []
        var needsAt: [Int: Bool] = [:]
        for (i, f) in frames.enumerated() where i != lost {
            let r = feed(rx, f.packets, callId: callId, at: f.atMs)
            pictures[i] = r.pictures
            gaps += r.gaps.map { (index: i, gap: $0) }
            needsAt[i] = rx.needsKeyframe
        }
        for i in 0..<4 { XCTAssertEqual(pictures[i], 1, "frame \(i) before the loss decodes") }
        for i in 5...9 { XCTAssertEqual(pictures[i], 0, "frame \(i) depends on the lost frame and must not reach the decoder") }
        XCTAssertEqual(gaps.count, 1)
        XCTAssertEqual(gaps.first?.gap.frameId, frames[lost].frameId)
        XCTAssertEqual(gaps.first?.gap.reason, "missing_frame_350ms")
        XCTAssertEqual(gaps.first?.index, 11, "declared when frame 11 arrives, 402 ms after frame 5")
        XCTAssertEqual(needsAt[11], true)
        XCTAssertEqual(pictures[11], 2, "keyframe 10 and frame 11 decode in order at recovery")
        for i in 12..<30 { XCTAssertEqual(pictures[i], 1, "frame \(i) after recovery decodes") }
        XCTAssertTrue(rx.takePliIfAllowed(nowMs: frames[11].atMs), "the gap asks for one keyframe")
        XCTAssertFalse(rx.takePliIfAllowed(nowMs: frames[11].atMs + 500), "PLI stays limited to one per 1000 ms")
        print("BV01_GAP_RECOVERY lost=\(frames[lost].frameId) declared_at_frame=11 first_restored_keyframe=10 " +
              "restore_ms_after_lost_frame=\(frames[11].atMs - frames[lost].atMs) pictures_5_to_9=0 pictures_11=2")
    }

    /// A frame declared missing that arrives afterwards is dropped, and the drop does not set `needsKeyframe` again.
    func testLateFrameAfterDeclaredGapIsDroppedWithoutSecondRequest() throws {
        let frames = try encodeStream(count: 12, keyEvery: 10)
        let lost = 4
        let rx = BeamioVoiceBV01VideoReceiver()
        for (i, f) in frames.enumerated() where i != lost {
            _ = feed(rx, f.packets, callId: callId, at: f.atMs)
        }
        XCTAssertTrue(rx.needsKeyframe)
        XCTAssertTrue(rx.takePliIfAllowed(nowMs: frames[11].atMs))
        XCTAssertFalse(rx.needsKeyframe, "the first request is sent and cleared")
        let late = feed(rx, frames[lost].packets, callId: callId, at: frames[11].atMs + 60)
        XCTAssertEqual(late.pictures, 0)
        XCTAssertTrue(late.gaps.isEmpty, "a late frame reports no new gap")
        XCTAssertFalse(rx.needsKeyframe, "the late frame must not request a keyframe again")
    }

    /// Frame 7 arrives before frame 6, both inside the window: accepted in order, no gap, no request.
    func testReorderInsideWindowIsAcceptedWithoutGap() throws {
        let frames = try encodeStream(count: 20, keyEvery: 10)
        var order = Array(0..<20)
        order.swapAt(6, 7)
        let rx = BeamioVoiceBV01VideoReceiver()
        var pictures = 0
        var gaps: [BeamioVoiceBV01Reassembler.Gap] = []
        var needs = false
        for (pos, i) in order.enumerated() {
            let r = feed(rx, frames[i].packets, callId: callId, at: Int64(1_000 + pos * 67))
            pictures += r.pictures
            gaps += r.gaps
            needs = needs || rx.needsKeyframe
        }
        XCTAssertEqual(pictures, 20)
        XCTAssertTrue(gaps.isEmpty, "reordering inside the window is not a gap")
        XCTAssertFalse(needs)
    }

    /// One fragment of the keyframe at index 10 is lost. The incomplete frame times out after 350 ms (reassembler gap),
    /// frames after it stay closed, and the keyframe at index 20 restores the picture.
    func testMissingFragmentOfKeyframeKeepsGateClosedUntilACompleteKeyframe() throws {
        let frames = try encodeStream(count: 30, keyEvery: 10, width: 320, height: 240, amp: 64)
        XCTAssertGreaterThan(frames[10].packets.count, 1, "keyframe 10 must be fragmented")
        let rx = BeamioVoiceBV01VideoReceiver()
        var pictures = [Int](repeating: 0, count: frames.count)
        var gaps: [(index: Int, gap: BeamioVoiceBV01Reassembler.Gap)] = []
        for (i, f) in frames.enumerated() {
            var packets = f.packets
            if i == 10, packets.count > 1 { packets.remove(at: 1) }
            let r = feed(rx, packets, callId: callId, at: f.atMs)
            pictures[i] = r.pictures
            gaps += r.gaps.map { (index: i, gap: $0) }
        }
        for i in 0..<10 { XCTAssertEqual(pictures[i], 1, "frame \(i) before the lost fragment decodes") }
        for i in 10..<20 { XCTAssertEqual(pictures[i], 0, "frame \(i) must not reach the decoder without a complete keyframe") }
        XCTAssertEqual(gaps.map { $0.gap.frameId }, [frames[10].frameId])
        XCTAssertEqual(gaps.first?.gap.reason, "timeout_350ms")
        XCTAssertEqual(gaps.first?.index, 16, "the slot of frame 10 times out on frame 16, 402 ms after its first fragment")
        XCTAssertEqual(pictures[20], 1, "the complete keyframe at index 20 restores the picture")
        for i in 21..<30 { XCTAssertEqual(pictures[i], 1) }
    }

    /// Frame ids 0xFFFFFFFE.. wrap to 0. Lossless across the wrap: no gap. Frame id 0 lost: exactly one gap, id 0.
    func testFrameIdWrapIsContinuousAndAGapAcrossZeroIsDetected() throws {
        do {
            let frames = try encodeStream(count: 12, keyEvery: 6, firstId: 0xFFFF_FFFE)
            XCTAssertEqual(frames[2].frameId, 0)
            let rx = BeamioVoiceBV01VideoReceiver()
            var pictures = 0
            var gaps: [BeamioVoiceBV01Reassembler.Gap] = []
            for f in frames {
                let r = feed(rx, f.packets, callId: callId, at: f.atMs)
                pictures += r.pictures
                gaps += r.gaps
            }
            XCTAssertEqual(pictures, 12, "lossless across the wrap decodes every frame")
            XCTAssertTrue(gaps.isEmpty)
            XCTAssertFalse(rx.needsKeyframe)
        }
        do {
            let frames = try encodeStream(count: 12, keyEvery: 6, firstId: 0xFFFF_FFFE)
            XCTAssertFalse(frames[2].keyframe)
            XCTAssertEqual(frames[2].packets.count, 1)
            let rx = BeamioVoiceBV01VideoReceiver()
            var pictures = 0
            var gaps: [(index: Int, gap: BeamioVoiceBV01Reassembler.Gap)] = []
            for (i, f) in frames.enumerated() where i != 2 {
                let r = feed(rx, f.packets, callId: callId, at: f.atMs)
                pictures += r.pictures
                gaps += r.gaps.map { (index: i, gap: $0) }
            }
            XCTAssertEqual(gaps.map { $0.gap.frameId }, [0])
            XCTAssertEqual(gaps.map { $0.gap.reason }, ["missing_frame_350ms"])
            XCTAssertEqual(gaps.first?.index, 9)
            XCTAssertEqual(pictures, 8, "frames 0 and 1, then keyframe 6 and frames 7 to 11")
        }
    }

    /// A new call starts a new baseline: its first frame id is far from the old call's ids and reports no gap.
    func testCallSwitchStartsNewBaselineWithoutGap() throws {
        let rx = BeamioVoiceBV01VideoReceiver()
        let a = try encodeStream(count: 10, keyEvery: 5, firstId: 100)
        let b = try encodeStream(count: 10, keyEvery: 5, firstId: 5_000)
        let otherCall = String(repeating: "c", count: 32)
        var picturesA = 0
        for f in a { picturesA += feed(rx, f.packets, callId: callId, at: f.atMs).pictures }
        XCTAssertEqual(picturesA, 10)
        let first = feed(rx, b[0].packets, callId: otherCall, at: b[0].atMs + 10_000)
        XCTAssertTrue(first.gaps.isEmpty, "the first frame of a new call is not judged against the old call's ids")
        XCTAssertFalse(rx.needsKeyframe)
        var picturesB = first.pictures
        for f in b.dropFirst() { picturesB += feed(rx, f.packets, callId: otherCall, at: f.atMs + 10_000).pictures }
        XCTAssertEqual(picturesB, 10)
    }

    /// Sender side: frames that cannot be packetized at any ladder step (noise at 640x480, 480x360 and 320x240) spend no
    /// frame id. The three synthetic frames that do leave must carry ids 1, 2, 3. Old behaviour spent an id on each failed try.
    func testSenderFrameIdsStayContiguousWhenFramesCannotBePacketized() throws {
        let sender = BeamioVoiceBV01VideoSender()
        var ids: [UInt32] = []
        var state: UInt64 = 0x9E37_79B9_7F4A_7C15
        for i in 0..<2 {
            let pb = noisy(width: 640, height: 480, state: &state)
            let packets = try sender.packets(for: pb, captureMs: UInt64(i * 67), nowMs: Int64(1_000 + i * 67))
            XCTAssertTrue(packets.isEmpty, "full-noise frame \(i) must be too large for four fragments at every step")
        }
        for i in 0..<3 {
            let pb = synthetic(width: 640, height: 480, phase: i)
            let packets = try sender.packets(for: pb, captureMs: UInt64(i * 67), nowMs: Int64(2_000 + i * 67))
            if let first = packets.first, let f = try? BeamioVoiceBV01.parse(first).get() { ids.append(f.frameId) }
        }
        XCTAssertGreaterThanOrEqual(sender.step, 1, "the size must have stepped down")
        XCTAssertEqual(ids, [1, 2, 3], "emitted frame ids must start at 1 and stay contiguous")
    }
}
