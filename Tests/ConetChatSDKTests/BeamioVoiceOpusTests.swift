import XCTest
import CryptoKit
@testable import ConetChatSDK

/// BOPU v1 audio codec tests (libopus 1.6.1 fixed point, 48 kHz mono, 60 ms frames).
///
/// Unit tests run on every `swift test`. The interop vector writer and decode entry are test-only:
/// they run only when their environment variables are set and never change product behaviour.
///   BOPU_PCM_PATH       raw 48 kHz mono int16 LE PCM, 1000 frames of 2880 samples
///   BOPU_INTEROP_DIR    directory to write vectors-ios-<kbps>.jsonl into
///   BOPU_INTEROP_IN     a vectors-<end>-<kbps>.jsonl file to decode
///   BOPU_INTEROP_OUT    where to write the decode result json
final class BeamioVoiceOpusTests: XCTestCase {

    private let frameSamples = 2_880

    // MARK: - helpers

    private func sineFrame(_ index: Int) -> [Int16] {
        (0..<frameSamples).map { i in
            let t = Double(index * frameSamples + i) / 48_000.0
            return Int16((8_000.0 * sin(2.0 * Double.pi * 440.0 * t)).rounded())
        }
    }

    private func sha256Hex(_ bytes: [UInt8]) -> String {
        SHA256.hash(data: Data(bytes)).map { String(format: "%02x", $0) }.joined()
    }

    private func pcmBytes(_ pcm: [Int16]) -> [UInt8] {
        var out = [UInt8]()
        out.reserveCapacity(pcm.count * 2)
        for s in pcm {
            let u = UInt16(bitPattern: s)
            out.append(UInt8(u & 0xFF))
            out.append(UInt8(u >> 8))
        }
        return out
    }

    // MARK: - container boundaries

    func testContainerOneBytePacketRoundTrips() throws {
        let bytes = try BeamioBopuCodec.build(frameMs: 60, fec: false, packets: [[0x00]])
        XCTAssertEqual(bytes.count, 12 + 2 + 1)
        let parsed = try BeamioBopuCodec.parse(bytes)
        XCTAssertEqual(parsed.packets, [[0x00]])
        XCTAssertFalse(parsed.fec)
    }

    func testContainerMaxPacketAndMaxTotalBoundaries() throws {
        let max = [UInt8](repeating: 0x11, count: 1_275)
        let bytes = try BeamioBopuCodec.build(frameMs: 60, fec: true, packets: [max])
        XCTAssertEqual(bytes.count, 12 + 2 + 1_275)
        XCTAssertEqual(try BeamioBopuCodec.parse(bytes).packets, [max])
        // a 1276-byte packet is not a legal Opus packet
        XCTAssertThrowsError(try BeamioBopuCodec.build(frameMs: 60, fec: false,
                                                       packets: [[UInt8](repeating: 0, count: 1_276)]))
        // whole container above 1500 bytes is refused on build and on parse
        let over = [UInt8](repeating: 0, count: 1_490)
        XCTAssertThrowsError(try BeamioBopuCodec.build(frameMs: 60, fec: false, packets: [over]))
        var raw = try BeamioBopuCodec.build(frameMs: 60, fec: false, packets: [[0x00]])
        raw += [UInt8](repeating: 0, count: 1_500)
        XCTAssertThrowsError(try BeamioBopuCodec.parse(raw))
    }

    func testOversizeContainerRejectedAndCounted() throws {
        let pipe = try BeamioVoiceOpusPipe(bitrate: 20_000)
        let raw = [UInt8](repeating: 0x42, count: 1_501)
        XCTAssertFalse(pipe.receive(Data(raw), tickMs: 0, nowMs: 1_000))
        XCTAssertEqual(pipe.stats.invalid, 1)
        XCTAssertEqual(pipe.stats.overflow, 0)
        // a refused container does not move the clock guard: a valid frame at an earlier clock is still accepted
        let valid = try BeamioVoiceOpusPipe(bitrate: 20_000).encode(sineFrame(0))
        XCTAssertTrue(pipe.receive(valid, tickMs: 0, nowMs: 0))
    }

    func testProductionPacketAboveTwoHundredBytesRejected() throws {
        // production frames are at most 200 bytes; a 201-byte packet is refused even if it parses as a container
        let pipe = try BeamioVoiceOpusPipe(bitrate: 20_000)
        let bytes = try BeamioBopuCodec.build(frameMs: 60, fec: false,
                                              packets: [[UInt8](repeating: 0x78, count: 201)])
        XCTAssertFalse(pipe.receive(Data(bytes), tickMs: 0, nowMs: 0))
        XCTAssertEqual(pipe.stats.invalid, 1)
    }

    func testEncoderOutputFitsProductionLimits() throws {
        for kbps in [20_000, 24_000] {
            let enc = try BeamioVoiceOpusPipe(bitrate: kbps)
            let container = try enc.encode(sineFrame(3))
            XCTAssertLessThanOrEqual(container.count, 1_500)
            let parsed = try BeamioBopuCodec.parse([UInt8](container))
            XCTAssertEqual(parsed.frameMs, 60)
            XCTAssertEqual(parsed.packets.count, 1)
            XCTAssertLessThanOrEqual(parsed.packets[0].count, 200)
        }
    }

    // MARK: - codec and buffer behaviour

    func testRoundTripAt20And24Kbps() throws {
        for kbps in [20_000, 24_000] {
            let enc = try BeamioVoiceOpusPipe(bitrate: kbps)
            let dec = try BeamioVoiceOpusPipe(bitrate: kbps)
            var containers: [Data] = []
            for i in 0..<60 { containers.append(try enc.encode(sineFrame(i))) }
            var nonSilent = 0
            for i in 0..<(60 + 5) {
                if i < 60 { XCTAssertTrue(dec.receive(containers[i], tickMs: Int64(i) * 60, nowMs: Int64(i) * 60)) }
                let out = try dec.pull(frameSamples, nowMs: Int64(i) * 60)
                if out.contains(where: { $0 != 0 }) { nonSilent += 1 }
            }
            XCTAssertGreaterThanOrEqual(nonSilent, 55, "kbps \(kbps)")
            XCTAssertEqual(dec.stats.invalid, 0)
        }
    }

    /// CONTRACT-V4 3A.7 smoke criterion 2: CBR packet bytes must be exactly 120 / 150 / 180 at 16 / 20 / 24 kbps,
    /// and each packet must parse to 2880 samples at 48 kHz.
    func testCbrPacketSizesMatchSmokeCriteria() throws {
        for (kbps, bytes) in [(16_000, 120), (20_000, 150), (24_000, 180)] {
            let enc = try BeamioVoiceOpusPipe(bitrate: kbps)
            for i in 0..<5 {
                let parsed = try BeamioBopuCodec.parse([UInt8](try enc.encode(sineFrame(i))))
                XCTAssertEqual(parsed.packets[0].count, bytes, "kbps \(kbps) frame \(i)")
                XCTAssertEqual(BeamioVoiceOpusPipe.opusSamples(parsed.packets[0]), 2_880)
            }
        }
    }

    func testOutOfOrderArrivalPlaysInAudioClockOrder() throws {
        let enc = try BeamioVoiceOpusPipe(bitrate: 20_000)
        var containers: [Data] = []
        for i in 0..<5 { containers.append(try enc.encode(sineFrame(i))) }

        func playout(_ order: [Int]) throws -> [Int16] {
            let dec = try BeamioVoiceOpusPipe(bitrate: 20_000)
            for i in order { XCTAssertTrue(dec.receive(containers[i], tickMs: Int64(i) * 60, nowMs: 0)) }
            var out: [Int16] = []
            for k in 0..<10 { out += try dec.pull(frameSamples, nowMs: Int64(k) * 60) }
            return out
        }
        XCTAssertEqual(try playout([0, 2, 1, 3, 4]), try playout([0, 1, 2, 3, 4]))
    }

    func testDuplicateAndLateFramesRejected() throws {
        let enc = try BeamioVoiceOpusPipe(bitrate: 20_000)
        let c0 = try enc.encode(sineFrame(0))
        let c1 = try enc.encode(sineFrame(1))
        let dec = try BeamioVoiceOpusPipe(bitrate: 20_000)
        XCTAssertTrue(dec.receive(c0, tickMs: 0, nowMs: 0))
        XCTAssertFalse(dec.receive(c0, tickMs: 0, nowMs: 1))
        XCTAssertEqual(dec.stats.duplicate, 1)
        XCTAssertTrue(dec.receive(c1, tickMs: 60, nowMs: 2))
        for k in 0..<8 { _ = try dec.pull(frameSamples, nowMs: 300 + Int64(k) * 60) }
        XCTAssertFalse(dec.receive(c0, tickMs: 0, nowMs: 1_000))
        XCTAssertEqual(dec.stats.late, 1)
    }

    func testCapacityIs480msEightFramesOfSixty() throws {
        let enc = try BeamioVoiceOpusPipe(bitrate: 20_000)
        let dec = try BeamioVoiceOpusPipe(bitrate: 20_000)
        for i in 0..<8 {
            let c = try enc.encode(sineFrame(i))
            XCTAssertTrue(dec.receive(c, tickMs: Int64(i) * 60, nowMs: 0), "frame \(i)")
        }
        let ninth = try enc.encode(sineFrame(8))
        // Fifth rule (addendum-rx-buffer-2): a new frame is accepted; the OLDEST audio is dropped, not the new frame.
        XCTAssertTrue(dec.receive(ninth, tickMs: 480, nowMs: 0))
        XCTAssertEqual(dec.stats.overflow, 1, "one container dropped (the oldest)")
        // Drain from outside: 24 pulls of 60 ms cover the 300 ms prebuffer and the 480 ms held; voiced = pulled - silent.
        var voiced = 0
        var now: Int64 = 0
        for _ in 0..<24 {
            let before = dec.stats.silentSamples
            let out = try dec.pull(2_880, nowMs: now)
            voiced += out.count - (dec.stats.silentSamples - before)
            now += 60
        }
        XCTAssertEqual(voiced, 8 * 2_880, "buffered audio held at the 480 ms capacity")
    }

    func testBufferingReturnsZeroFramesCountedAsSilence() throws {
        let enc = try BeamioVoiceOpusPipe(bitrate: 20_000)
        let dec = try BeamioVoiceOpusPipe(bitrate: 20_000)
        XCTAssertTrue(dec.receive(try enc.encode(sineFrame(0)), tickMs: 0, nowMs: 0))
        let out = try dec.pull(frameSamples, nowMs: 0)
        XCTAssertEqual(out, [Int16](repeating: 0, count: frameSamples))
        XCTAssertEqual(dec.stats.silentSamples, frameSamples)
    }

    func testOneFrameGapWithFECUsesDecodeFecOnly() throws {
        let enc = try BeamioVoiceOpusPipe(bitrate: 20_000)
        let dec = try BeamioVoiceOpusPipe(bitrate: 20_000)
        var containers: [Data] = []
        for i in 0..<5 { containers.append(try enc.encode(sineFrame(i))) }
        // frame 2 is lost; frame 3 carries in-band FEC for it
        for i in [0, 1, 3, 4] {
            XCTAssertTrue(dec.receive(containers[i], tickMs: Int64(i) * 60, nowMs: Int64(i) * 60))
        }
        for k in 0..<12 { _ = try dec.pull(frameSamples, nowMs: 300 + Int64(k) * 60) }
        XCTAssertEqual(dec.stats.fecDecodes, 1)
        XCTAssertEqual(dec.stats.plcDecodes, 0)
        XCTAssertEqual(dec.stats.concealedSamples, frameSamples)
    }

    func testGapOver120msResetsDecoderAndIsNotFilled() throws {
        let enc = try BeamioVoiceOpusPipe(bitrate: 20_000)
        let dec = try BeamioVoiceOpusPipe(bitrate: 20_000)
        XCTAssertTrue(dec.receive(try enc.encode(sineFrame(0)), tickMs: 0, nowMs: 0))
        XCTAssertTrue(dec.receive(try enc.encode(sineFrame(5)), tickMs: 300, nowMs: 0))
        for k in 0..<14 { _ = try dec.pull(frameSamples, nowMs: 60 * Int64(k)) }
        XCTAssertEqual(dec.stats.resets, 1)
        XCTAssertEqual(dec.stats.concealedSamples, 0)
    }

    func testPullBackwardsClockThrows() throws {
        let dec = try BeamioVoiceOpusPipe(bitrate: 20_000)
        _ = try dec.pull(frameSamples, nowMs: 100)
        XCTAssertThrowsError(try dec.pull(frameSamples, nowMs: 50))
    }

    func testEncodeRejectsWrongSampleCount() throws {
        let enc = try BeamioVoiceOpusPipe(bitrate: 20_000)
        XCTAssertThrowsError(try enc.encode([Int16](repeating: 0, count: 2_879)))
    }

    func testBitrateOutsidePlanRangeRejected() {
        XCTAssertThrowsError(try BeamioVoiceOpusPipe(bitrate: 26_000))
        XCTAssertThrowsError(try BeamioVoiceOpusPipe(bitrate: 12_000))
    }

    func testCloseReleasesAndRejectsLateCalls() throws {
        let enc = try BeamioVoiceOpusPipe(bitrate: 20_000)
        let c = try enc.encode(sineFrame(0))
        let dec = try BeamioVoiceOpusPipe(bitrate: 20_000)
        XCTAssertTrue(dec.receive(c, tickMs: 0, nowMs: 0))
        dec.close()
        XCTAssertFalse(dec.receive(c, tickMs: 60, nowMs: 1))
        XCTAssertThrowsError(try dec.pull(frameSamples, nowMs: 2))
        enc.close()
        XCTAssertThrowsError(try enc.encode(sineFrame(1)))
    }

    // MARK: - per-call media object

    func testCallMediaRoundTripAndTickRules() throws {
        let a = try BeamioVoiceOpusCallMedia(generation: 1)
        let b = try BeamioVoiceOpusCallMedia(generation: 1)
        // Opus is used only after the peer has declared it and the frame boundary committed the switch (3A.4).
        a.markActive(callId: "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1", sessionId: "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2", localAddress: "0x2222222222222222222222222222222222222222", nowMs: 0)
        let peerCaps = "{\"type\":\"voice_media_caps_v1\",\"callId\":\"a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1\",\"sessionId\":\"b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2\",\"from\":\"0x1111111111111111111111111111111111111111\",\"at\":0,\"video\":2,\"audioCodecs\":[{\"codec\":\"opus\"}],\"videoCodecs\":[]}"
        _ = a.applyPeerCaps(peerCaps, peerFrom: "0x1111111111111111111111111111111111111111", nowMs: 0)
        XCTAssertTrue(a.frameBoundary())
        let c0 = try a.offerPCM(sineFrame(0), rate: 48_000, tickMs: 0)
        XCTAssertThrowsError(try a.offerPCM(sineFrame(1), rate: 48_000, tickMs: 0), "tick must advance")
        let c1 = try a.offerPCM(sineFrame(1), rate: 48_000, tickMs: 60)
        XCTAssertThrowsError(try a.offerPCM(sineFrame(2), rate: 16_000, tickMs: 120), "rate 48 kHz only")
        XCTAssertThrowsError(try a.offerPCM([Int16](repeating: 0, count: 100), rate: 48_000, tickMs: 120))
        XCTAssertTrue(b.receive(c0, tickMs: 0, nowMs: 0))
        XCTAssertTrue(b.receive(c1, tickMs: 60, nowMs: 60))
        for k in 0..<6 { _ = try b.pull(frameSamples, nowMs: 60 + 60 * UInt64(k)) }
        a.close()
        XCTAssertThrowsError(try a.offerPCM(sineFrame(2), rate: 48_000, tickMs: 120))
        XCTAssertFalse(a.receive(c0, tickMs: 0, nowMs: 0))
        XCTAssertThrowsError(try a.pull(frameSamples, nowMs: 0))
        b.close()
        XCTAssertFalse(b.receive(c1, tickMs: 60, nowMs: 100))
    }

    // MARK: - caps negotiation and burst (CONTRACT-V4 3A.4)

    private typealias Neg = BeamioVoiceMediaNegotiation

    func testNegotiationWithoutRemoteCapsStartsLegacy() {
        let r = Neg.negotiate(local: .init(), remote: nil)
        XCTAssertEqual(r.audio, .bpcm)
        XCTAssertEqual(r.video, .bjp2)
        XCTAssertFalse(r.videoFirstFrameMustBeKeyframe)
    }

    func testNegotiationSwitchesToOpusAndBV01OnlyWhenBothListThem() {
        let both = Neg.Declaration(videoVersion: 3, audioCodecs: ["opus"], videoCodecs: ["h264", "vp8"],
                                   videoMaxFrag: 4, videoMaxEdge: 1_280)
        let r = Neg.negotiate(local: .init(), remote: both)
        XCTAssertEqual(r.audio, .opus)
        XCTAssertEqual(r.video, .bv01H264)
        XCTAssertTrue(r.videoFirstFrameMustBeKeyframe)
        XCTAssertEqual(r.videoMaxEdge, 1_280, "smaller of the two edge limits")
        XCTAssertEqual(r.videoMaxFrag, 4)
    }

    func testLegacyPeerOrVp8OnlyKeepsVideoLegacyWhileAudioFollowsOpus() {
        let legacyVideo = Neg.Declaration(videoVersion: 2, audioCodecs: ["opus"], videoCodecs: ["h264"],
                                          videoMaxFrag: nil, videoMaxEdge: nil)
        let r1 = Neg.negotiate(local: .init(), remote: legacyVideo)
        XCTAssertEqual(r1.audio, .opus)
        XCTAssertEqual(r1.video, .bjp2)
        let vp8Only = Neg.Declaration(videoVersion: 3, audioCodecs: [], videoCodecs: ["vp8"],
                                      videoMaxFrag: nil, videoMaxEdge: nil)
        let r2 = Neg.negotiate(local: .init(), remote: vp8Only)
        XCTAssertEqual(r2.audio, .bpcm, "empty intersection keeps the transitional codec")
        XCTAssertEqual(r2.video, .bjp2)
    }

    func testNotReadyLocalNeverSwitches() {
        let both = Neg.Declaration(videoVersion: 3, audioCodecs: ["opus"], videoCodecs: ["h264"],
                                   videoMaxFrag: nil, videoMaxEdge: nil)
        let r = Neg.negotiate(local: .init(ready: false), remote: both)
        XCTAssertEqual(r.audio, .bpcm)
        XCTAssertEqual(r.video, .bjp2)
    }

    func testDegradedDeclarationConvergesOnNextCall() {
        let first = Neg.Declaration(videoVersion: 3, audioCodecs: ["opus"], videoCodecs: ["h264"],
                                    videoMaxFrag: nil, videoMaxEdge: nil)
        XCTAssertEqual(Neg.negotiate(local: .init(), remote: first).audio, .opus)
        // the peer removed Opus after an encoder failure; the next declaration decides, nothing is kept
        let degraded = Neg.Declaration(videoVersion: 3, audioCodecs: [], videoCodecs: ["h264"],
                                       videoMaxFrag: nil, videoMaxEdge: nil)
        XCTAssertEqual(Neg.negotiate(local: .init(), remote: degraded).audio, .bpcm)
    }

    func testCapsBurstSendsFiveTimesAtContractOffsets() {
        XCTAssertEqual(Neg.capsBurstOffsetsMs, [0, 500, 1_500, 4_000, 8_000])
        var burst = Neg.CapsBurst(activeAtMs: 10_000)
        XCTAssertFalse(burst.due(nowMs: 9_999))
        XCTAssertTrue(burst.due(nowMs: 10_000))
        XCTAssertFalse(burst.due(nowMs: 10_000), "one send per offset per tick")
        XCTAssertFalse(burst.due(nowMs: 10_499))
        XCTAssertTrue(burst.due(nowMs: 10_500))
        XCTAssertTrue(burst.due(nowMs: 11_500))
        XCTAssertTrue(burst.due(nowMs: 14_000))
        XCTAssertTrue(burst.due(nowMs: 18_000))
        XCTAssertTrue(burst.finished)
        XCTAssertFalse(burst.due(nowMs: 99_999))
    }

    // MARK: - interop vectors (test-only, env gated)

    private func loadPCM() throws -> [Int16]? {
        guard let path = ProcessInfo.processInfo.environment["BOPU_PCM_PATH"] else { return nil }
        let data = try Data(contentsOf: URL(fileURLWithPath: path))
        XCTAssertEqual(data.count, 1_000 * frameSamples * 2)
        var pcm: [Int16] = []
        pcm.reserveCapacity(data.count / 2)
        var i = data.startIndex
        while i < data.endIndex {
            let lo = UInt16(data[i])
            let hi = UInt16(data[i + 1])
            pcm.append(Int16(bitPattern: lo | (hi << 8)))
            i += 2
        }
        return pcm
    }

    /// Writes vectors-ios-20.jsonl and vectors-ios-24.jsonl (1000 frames each, 60 ms, one BOPU container per frame).
    func testWriteInteropVectorsWhenRequested() throws {
        guard let dir = ProcessInfo.processInfo.environment["BOPU_INTEROP_DIR"],
              let pcmPath = ProcessInfo.processInfo.environment["BOPU_PCM_PATH"] else {
            throw XCTSkip("set BOPU_INTEROP_DIR and BOPU_PCM_PATH to write interop vectors")
        }
        let raw = try Data(contentsOf: URL(fileURLWithPath: pcmPath))
        let pcmSha = SHA256.hash(data: raw).map { String(format: "%02x", $0) }.joined()
        guard let pcm = try loadPCM() else { return }
        for kbps in [20, 24] {
            let enc = try BeamioVoiceOpusPipe(bitrate: kbps * 1_000)
            var lines = [
                "{\"v\":1,\"end\":\"ios\",\"libopus\":\"1.6.1-fixed\",\"rate\":48000,\"ch\":1,\"frameMs\":60,"
                + "\"kbps\":\(kbps),\"pcmSha256\":\"\(pcmSha)\",\"frames\":1000}"
            ]
            for i in 0..<1_000 {
                let frame = Array(pcm[(i * frameSamples)..<((i + 1) * frameSamples)])
                let container = try enc.encode(frame)
                let hex = container.map { String(format: "%02x", $0) }.joined()
                lines.append("{\"i\":\(i),\"tickMs\":\(i * 60),\"bopu\":\"\(hex)\"}")
            }
            let out = lines.joined(separator: "\n") + "\n"
            try out.write(toFile: dir + "/vectors-ios-\(kbps).jsonl", atomically: false, encoding: .utf8)
        }
    }

    /// Decodes one vectors file frame by frame through receive -> pull and writes the decode result json.
    func testDecodeInteropVectorWhenRequested() throws {
        guard let inPath = ProcessInfo.processInfo.environment["BOPU_INTEROP_IN"],
              let outPath = ProcessInfo.processInfo.environment["BOPU_INTEROP_OUT"] else {
            throw XCTSkip("set BOPU_INTEROP_IN and BOPU_INTEROP_OUT to decode an interop vector")
        }
        let text = try String(contentsOfFile: inPath, encoding: .utf8)
        let rows = text.split(separator: "\n").map(String.init)
        guard let headerData = rows.first?.data(using: .utf8),
              let header = try JSONSerialization.jsonObject(with: headerData) as? [String: Any],
              let encoder = header["end"] as? String, let kbps = header["kbps"] as? Int else {
            XCTFail("bad vector header"); return
        }
        let dec = try BeamioVoiceOpusPipe(bitrate: 20_000)
        var pcm: [Int16] = []
        var accepted = 0
        var errors: [String] = []
        let frames = rows.dropFirst()
        var n = 0
        for row in frames {
            guard let obj = try JSONSerialization.jsonObject(with: Data(row.utf8)) as? [String: Any],
                  let tick = obj["tickMs"] as? Int, let hex = obj["bopu"] as? String else {
                errors.append("bad row \(n)"); n += 1; continue
            }
            let bytes = stride(from: 0, to: hex.count, by: 2).map { i -> UInt8 in
                let s = hex.index(hex.startIndex, offsetBy: i)
                let e = hex.index(s, offsetBy: 2)
                return UInt8(hex[s..<e], radix: 16) ?? 0
            }
            if dec.receive(Data(bytes), tickMs: Int64(tick), nowMs: Int64(tick)) {
                accepted += 1
            } else {
                errors.append("rejected \(n)")
            }
            pcm += try dec.pull(frameSamples, nowMs: Int64(tick))
            n += 1
        }
        // flush the queued tail on the same 60 ms clock
        let lastTick = (frames.count - 1) * 60
        for k in 1...5 { pcm += try dec.pull(frameSamples, nowMs: Int64(lastTick + k * 60)) }
        let sha = sha256Hex(pcmBytes(pcm))
        let json = "{\"decoder\":\"ios\",\"encoder\":\"\(encoder)\",\"kbps\":\(kbps),\"frames\":\(frames.count),"
            + "\"decodedFrames\":\(accepted),\"errors\":[\(errors.map { "\"\($0)\"" }.joined(separator: ","))],"
            + "\"pcmSha256\":\"\(sha)\"}\n"
        try json.write(toFile: outPath, atomically: false, encoding: .utf8)
    }
}
