import XCTest
@testable import ConetChatSDK

/// Time-scale invariance of the BOPU pipe (iOS host r4). A tick is audio time only: the same container
/// sequence must play out identically on a small clock and on a wall-clock Unix millisecond clock.
final class BeamioVoiceOpusTimeScaleTests: XCTestCase {

    private let frameSamples = 2_880
    /// Wall-clock Unix ms magnitude (2026-12), a multiple of 60.
    private let wallBase: UInt64 = 1_797_406_944_060
    private let timeCeiling: UInt64 = 1 << 52

    private func sineFrame(_ index: Int) -> [Int16] {
        (0..<frameSamples).map { i in
            let t = Double(index * frameSamples + i) / 48_000.0
            return Int16((8_000.0 * sin(2.0 * Double.pi * 440.0 * t)).rounded())
        }
    }

    /// Five frames. With `withFEC` frame 3 carries in-band FEC for lost frame 2; without it frame 3 is rebuilt with no FEC.
    private func containers(withFEC: Bool) throws -> [Data] {
        let enc = try BeamioVoiceOpusPipe(bitrate: 20_000)
        var out: [Data] = []
        for i in 0..<5 {
            let c = try enc.encode(sineFrame(i))
            if !withFEC && i == 3 {
                let parsed = try BeamioBopuCodec.parse([UInt8](c))
                out.append(Data(try BeamioBopuCodec.build(frameMs: parsed.frameMs, fec: false, packets: parsed.packets)))
            } else {
                out.append(c)
            }
        }
        return out
    }

    /// Frame 2 is lost. Ticks are `base + 60 * i`; the monotonic clock is the same in every scenario.
    private func play(base: UInt64, withFEC: Bool) throws -> ([Int16], BeamioVoiceOpusStats) {
        let c = try containers(withFEC: withFEC)
        let dec = try BeamioVoiceOpusPipe(bitrate: 20_000)
        for i in [0, 1, 3, 4] {
            XCTAssertTrue(dec.receive(c[i], tickMs: Int64(base) + Int64(i) * 60, nowMs: Int64(i) * 60),
                          "frame \(i) base \(base) withFEC \(withFEC)")
        }
        var pcm: [Int16] = []
        for k in 0..<12 { pcm += try dec.pull(frameSamples, nowMs: 300 + Int64(k) * 60) }
        return (pcm, dec.stats)
    }

    func testSameStreamOnSmallAndWallClockTicksPlaysIdentically() throws {
        for withFEC in [true, false] {
            let small = try play(base: 0, withFEC: withFEC)
            let wall = try play(base: wallBase, withFEC: withFEC)
            XCTAssertEqual(small.0, wall.0, "PCM differs (withFEC \(withFEC))")
            XCTAssertEqual(small.1, wall.1, "stats differ (withFEC \(withFEC))")
            XCTAssertEqual(wall.1.concealedSamples, frameSamples)
            if withFEC {
                XCTAssertEqual(wall.1.fecDecodes, 1)
                XCTAssertEqual(wall.1.plcDecodes, 0)
            } else {
                XCTAssertEqual(wall.1.plcDecodes, 1)
                XCTAssertEqual(wall.1.fecDecodes, 0)
            }
        }
    }

    func testTickCeilingAcceptsLimitAndRejectsOneMore() throws {
        let c = try containers(withFEC: true)
        let accept = try BeamioVoiceOpusPipe(bitrate: 20_000)
        XCTAssertTrue(accept.receive(c[0], tickMs: Int64(timeCeiling), nowMs: 0))
        let reject = try BeamioVoiceOpusPipe(bitrate: 20_000)
        XCTAssertFalse(reject.receive(c[0], tickMs: Int64(timeCeiling) + 1, nowMs: 0))
        XCTAssertEqual(reject.stats.invalid, 1)
    }

    func testClockCeilingAcceptsLimitAndRejectsOneMore() throws {
        let c = try containers(withFEC: true)
        let accept = try BeamioVoiceOpusPipe(bitrate: 20_000)
        XCTAssertTrue(accept.receive(c[0], tickMs: 0, nowMs: Int64(timeCeiling)))
        XCTAssertNoThrow(try accept.pull(frameSamples, nowMs: Int64(timeCeiling)))
        let reject = try BeamioVoiceOpusPipe(bitrate: 20_000)
        XCTAssertFalse(reject.receive(c[0], tickMs: 0, nowMs: Int64(timeCeiling) + 1))
        XCTAssertEqual(reject.stats.invalid, 1)
        XCTAssertThrowsError(try reject.pull(frameSamples, nowMs: Int64(timeCeiling) + 1))
    }
}
