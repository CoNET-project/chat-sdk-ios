import XCTest
import CoreVideo
@testable import ConetChatSDK

/// r3d: keyframe SPS normalization (Baseline without bitstream_restriction gets max_num_reorder_frames 0).
/// Synthetic frames only; fixed SPS samples are hex, without start codes.
final class BeamioVoiceH264SpsTests: XCTestCase {
    private func hex(_ s: String) -> [UInt8] {
        var out: [UInt8] = []
        var idx = s.startIndex
        while idx < s.endIndex {
            let next = s.index(idx, offsetBy: 2)
            out.append(UInt8(s[idx..<next], radix: 16)!)
            idx = next
        }
        return out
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

    /// Annex-B units of one access unit (start codes removed).
    private func nalUnits(_ annexB: [UInt8]) -> [[UInt8]] {
        var starts: [Int] = []
        var k = 0
        while k + 2 < annexB.count {
            if annexB[k] == 0, annexB[k + 1] == 0, annexB[k + 2] == 1 { starts.append(k); k += 3 } else { k += 1 }
        }
        var out: [[UInt8]] = []
        for (i, s) in starts.enumerated() {
            let end = i + 1 < starts.count ? starts[i + 1] : annexB.count
            var e = end
            if i + 1 < starts.count { while e > s + 3 && annexB[e - 1] == 0 { e -= 1 } }
            out.append(Array(annexB[(s + 3)..<e]))
        }
        return out
    }

    private func firstSps(_ annexB: [UInt8]) -> [UInt8]? {
        nalUnits(annexB).first { ($0.first ?? 0) & 0x1F == 7 }
    }

    /// Reassembles one BV01 frame from its packets, in fragment order.
    private func reassemble(_ packets: [[UInt8]]) -> [UInt8] {
        var frags: [(Int, [UInt8])] = []
        for p in packets {
            if case .success(let f) = BeamioVoiceBV01.parse(p) { frags.append((f.fragIdx, f.payload)) }
        }
        return frags.sorted { $0.0 < $1.0 }.flatMap { $0.1 }
    }

    /// Test 1 (negative control target): the keyframe SPS on the sender output must carry the Baseline restriction.
    func testAKeyframeSpsOnTheWireCarriesBitstreamRestriction() throws {
        let sender = BeamioVoiceBV01VideoSender()
        let pb = makeStripes(width: 640, height: 480, phase: 0)
        let packets = try sender.packets(for: pb, captureMs: 1_000, nowMs: 1_000)
        let frame = reassemble(packets)
        guard let wireSps = firstSps(frame) else { return XCTFail("keyframe must carry an SPS") }
        let wire = readSpsView(wireSps)
        XCTAssertEqual(wire?.profileIdc, 66)
        XCTAssertEqual(wire?.bitstreamRestriction, true, "keyframe SPS must carry bitstream_restriction")
        XCTAssertEqual(wire?.maxNumReorderFrames, 0)
        // Same encoder output without the normalizer: fields before VUI and the HRD presence must match.
        let enc = try BeamioVoiceH264Encoder(width: 640, height: 480)
        let raw = try enc.encode(pb, ptsMs: 0, forceKeyframe: true)
        guard let rawSps = firstSps(raw.annexB), let rawInfo = readSpsView(rawSps) else {
            return XCTFail("raw SPS must parse")
        }
        XCTAssertEqual(wire?.preVuiBits, rawInfo.preVuiBits, "fields before VUI must be unchanged")
        XCTAssertEqual(wire?.hrdPresent, rawInfo.hrdPresent, "HRD presence must be preserved")
        XCTAssertEqual(wire?.levelIdc, rawInfo.levelIdc)
    }

    /// Test 2: a Baseline SPS with no VUI is rewritten, reads back correctly and is idempotent.
    func testBSampleWithoutRestrictionIsRewrittenAndReadsBack() throws {
        let nal = hex("2742e016a9181407b602d4080808c2b5ef7c04")
        let before = readSpsView(nal)
        XCTAssertEqual(before?.profileIdc, 66)
        XCTAssertEqual(before?.bitstreamRestriction, false)
        let out = BeamioVoiceH264SpsNormalizer.normalizeSps(nal)
        XCTAssertNotEqual(out, nal, "sample must be rewritten")
        let after = readSpsView(out)
        XCTAssertEqual(after?.bitstreamRestriction, true)
        XCTAssertEqual(after?.maxNumReorderFrames, 0)
        XCTAssertEqual(after?.maxDecFrameBuffering, max(1, before?.maxNumRefFrames ?? 0))
        XCTAssertEqual(after?.preVuiBits, before?.preVuiBits)
        XCTAssertEqual(after?.levelIdc, before?.levelIdc)
        XCTAssertEqual(after?.constraintFlags, before?.constraintFlags)
        XCTAssertEqual(BeamioVoiceH264SpsNormalizer.normalizeSps(out), out, "normalization must be idempotent")
    }

    /// Test 3: SPS that already carry bitstream_restriction stay byte-identical.
    func testCSamplesWithRestrictionStayByteIdentical() {
        for hexText in ["6742c0298d680a03da420404040f08846a", "27420016898a381407b4d40434041e10084f"] {
            let nal = hex(hexText)
            XCTAssertEqual(BeamioVoiceH264SpsNormalizer.normalizeSps(nal), nal, "\(hexText) must not change")
        }
    }

    /// Test 4: truncated, garbled and non-66 SPS come back unchanged, never throw.
    func testDGarbledTruncatedAndNonBaselineAreReturnedUnchanged() {
        let inputs = [
            "2742e016a918",            // truncated mid-SPS
            "274200",                  // shorter than the parser needs
            "2764001facac",            // profile 100, high profile
            "27",                      // header only
        ]
        for hexText in inputs {
            let nal = hex(hexText)
            XCTAssertEqual(BeamioVoiceH264SpsNormalizer.normalizeSps(nal), nal, "\(hexText) must be unchanged")
        }
        XCTAssertEqual(BeamioVoiceH264SpsNormalizer.normalizeAnnexB([0, 0, 1, 0x27]), [0, 0, 1, 0x27])
    }

    /// Test 5: emulation prevention round trip, and no 00 00 0x pattern left after escaping.
    func testEEmulationPreventionRoundTrips() {
        let rbsp: [UInt8] = [0, 0, 0, 1, 0, 0, 2, 0, 0, 3, 0, 0]
        let emulated = BeamioVoiceH264SpsNormalizer.escapeRBSP(rbsp)
        var zeros = 0
        for (i, x) in emulated.enumerated() {
            // A 00 00 pair followed by 00, 01 or 02 would be a forbidden sequence; 03 is the emulation byte itself.
            XCTAssertFalse(zeros >= 2 && x <= 2, "forbidden 00 00 0x sequence at \(i)")
            zeros = x == 0 ? zeros + 1 : 0
        }
        XCTAssertEqual(BeamioVoiceH264SpsNormalizer.unescapeRBSP(emulated), rbsp)
    }

    /// Test 6: only SPS bytes change inside an access unit; PPS and the start codes are copied as they were.
    func testFAccessUnitKeepsPpsAndStartCodes() {
        let sps = hex("2742e016a9181407b602d4080808c2b5ef7c04")
        let pps = hex("68ce3c80")
        let au: [UInt8] = [0, 0, 0, 1] + sps + [0, 0, 1] + pps
        let out = BeamioVoiceH264SpsNormalizer.normalizeAnnexB(au)
        let units = nalUnits(out)
        XCTAssertEqual(units.count, 2)
        XCTAssertEqual(units[1], pps, "PPS must be unchanged")
        XCTAssertEqual(Array(out.prefix(4)), [0, 0, 0, 1], "4-byte start code must stay")
        XCTAssertEqual(readSpsView(units[0])?.bitstreamRestriction, true)
    }

    /// Test 7: encode, normalize (through the sender), decode on the local decoder: N frames in, N frames out, no keyframe request.
    func testGEncodeNormalizeDecodeNFramesInNFramesOut() throws {
        let sender = BeamioVoiceBV01VideoSender()
        let receiver = BeamioVoiceBV01VideoReceiver()
        let callId = String(repeating: "b", count: 32)
        let frames = 30
        var pictures = 0
        for i in 0..<frames {
            let now = Int64(1_000 + i * 67)
            if i == 0 { XCTAssertTrue(sender.respondToPli(nowMs: now)) }
            let packets = try sender.packets(for: makeStripes(width: 640, height: 480, phase: i), captureMs: UInt64(now), nowMs: now)
            XCTAssertFalse(packets.isEmpty, "frame \(i) must produce packets")
            for p in packets {
                pictures += receiver.ingest(packet: p, callId: callId, direction: "caller-to-callee", atMs: now).count
            }
        }
        XCTAssertEqual(pictures, frames, "N frames in, N frames out")
        XCTAssertFalse(receiver.needsKeyframe, "no keyframe request on a clean stream")
    }

    /// r3f pin: the rewritten bytes of the old stream's SPS are fixed; this must hold before and after any refactor.
    func testHPinnedNormalizedBytesOfTheSample() {
        let input = hex("2742e016a9181407b602d4080808c2b5ef7c04")
        let expected = hex("2742e016a9181407b602d4080808c2b5ef7c0da08846e0")
        XCTAssertEqual(BeamioVoiceH264SpsNormalizer.normalizeSps(input), expected)
    }
}

/// r3f: independent SPS reader for the assertions. It shares no code with the product normalizer.
private struct SpsFieldsView {
    var profileIdc: Int
    var constraintFlags: Int
    var levelIdc: Int
    var maxNumRefFrames: Int
    var vuiPresent: Bool
    var hrdPresent: Bool
    var bitstreamRestriction: Bool
    var maxNumReorderFrames: Int?
    var maxDecFrameBuffering: Int?
    var preVuiBits: [UInt8]
}

private struct SpsBitCursor {
    let bytes: [UInt8]
    var pos = 0

    mutating func bit() throws -> Int {
        guard pos < bytes.count * 8 else { throw SpsReadError.short }
        let b = Int((bytes[pos >> 3] >> UInt8(7 - (pos & 7))) & 1)
        pos += 1
        return b
    }

    mutating func bits(_ n: Int) throws -> Int {
        var v = 0
        for _ in 0..<n { v = (v << 1) | (try bit()) }
        return v
    }

    mutating func ue() throws -> Int {
        var zeros = 0
        while try bit() == 0 {
            zeros += 1
            guard zeros <= 31 else { throw SpsReadError.short }
        }
        return (1 << zeros) - 1 + (try bits(zeros))
    }

    mutating func se() throws -> Int {
        let k = try ue()
        return k % 2 == 1 ? (k + 1) / 2 : -(k / 2)
    }
}

private enum SpsReadError: Error { case short }

private func readSpsView(_ nal: [UInt8]) -> SpsFieldsView? {
    guard nal.count >= 4, nal[0] & 0x1F == 7 else { return nil }
    var rbsp: [UInt8] = []
    var zeros = 0
    for x in nal[1...] {
        if zeros >= 2 && x == 3 {
            zeros = 0
            continue
        }
        rbsp.append(x)
        zeros = x == 0 ? zeros + 1 : 0
    }
    var c = SpsBitCursor(bytes: rbsp)
    return try? parseSpsView(&c, rbsp: rbsp)
}

private func parseSpsView(_ c: inout SpsBitCursor, rbsp: [UInt8]) throws -> SpsFieldsView {
    let profile = try c.bits(8)
    let constraint = try c.bits(8)
    let level = try c.bits(8)
    _ = try c.ue()
    _ = try c.ue()
    let pocType = try c.ue()
    if pocType == 0 {
        _ = try c.ue()
    } else if pocType == 1 {
        _ = try c.bit()
        _ = try c.se()
        _ = try c.se()
        let cycle = try c.ue()
        for _ in 0..<cycle { _ = try c.se() }
    }
    let maxRef = try c.ue()
    _ = try c.bit()
    _ = try c.ue()
    _ = try c.ue()
    if try c.bit() == 0 { _ = try c.bit() }
    _ = try c.bit()
    if try c.bit() == 1 {
        for _ in 0..<4 { _ = try c.ue() }
    }
    let vuiPos = c.pos
    let preVui: [UInt8] = (0..<vuiPos).map { i in (rbsp[i >> 3] >> UInt8(7 - (i & 7))) & 1 }
    var view = SpsFieldsView(profileIdc: profile, constraintFlags: constraint, levelIdc: level,
                             maxNumRefFrames: maxRef, vuiPresent: false, hrdPresent: false,
                             bitstreamRestriction: false, maxNumReorderFrames: nil,
                             maxDecFrameBuffering: nil, preVuiBits: preVui)
    guard try c.bit() == 1 else { return view }
    view.vuiPresent = true
    if try c.bit() == 1 {
        if try c.bits(8) == 255 { _ = try c.bits(16); _ = try c.bits(16) }
    }
    if try c.bit() == 1 { _ = try c.bit() }
    if try c.bit() == 1 {
        _ = try c.bits(3)
        _ = try c.bit()
        if try c.bit() == 1 { _ = try c.bits(24) }
    }
    if try c.bit() == 1 { _ = try c.ue(); _ = try c.ue() }
    if try c.bit() == 1 { _ = try c.bits(32); _ = try c.bits(32); _ = try c.bit() }
    let nalHrd = try c.bit() == 1
    if nalHrd { try skipHrdView(&c) }
    let vclHrd = try c.bit() == 1
    if vclHrd { try skipHrdView(&c) }
    view.hrdPresent = nalHrd || vclHrd
    if nalHrd || vclHrd { _ = try c.bit() }
    _ = try c.bit()
    let restriction = try c.bit() == 1
    view.bitstreamRestriction = restriction
    if restriction {
        _ = try c.bit()
        _ = try c.ue()
        _ = try c.ue()
        _ = try c.ue()
        _ = try c.ue()
        view.maxNumReorderFrames = try c.ue()
        view.maxDecFrameBuffering = try c.ue()
    }
    return view
}

private func skipHrdView(_ c: inout SpsBitCursor) throws {
    let cnt = try c.ue()
    _ = try c.bits(4)
    _ = try c.bits(4)
    for _ in 0...cnt {
        _ = try c.ue()
        _ = try c.ue()
        _ = try c.bit()
    }
    _ = try c.bits(5)
    _ = try c.bits(5)
    _ = try c.bits(5)
    _ = try c.bits(5)
}
