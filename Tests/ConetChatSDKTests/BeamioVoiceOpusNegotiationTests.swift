import XCTest
@testable import ConetChatSDK

/// Negotiation wiring of the per-call audio object (CONTRACT-V4 3A.4, iOS). Each rule has a test that a
/// one-line mutation of the production code must turn red.
final class BeamioVoiceOpusNegotiationTests: XCTestCase {
    private let callId = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
    private let sid = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"
    private let peer = "0x1111111111111111111111111111111111111111"
    private let local = "0x2222222222222222222222222222222222222222"

    private func caps(_ extra: [String: Any] = [:], at: Int64 = 1_000, drop: [String] = []) -> String {
        var o: [String: Any] = [
            "type": "voice_media_caps_v1", "callId": callId, "sessionId": sid, "from": peer, "at": at,
            "video": 2,
            "audioCodecs": [["codec": "opus"], ["codec": "bpcm"]],
            "videoCodecs": [["codec": "bjp2"]],
        ]
        for (k, v) in extra { o[k] = v }
        for k in drop { o.removeValue(forKey: k) }
        let data = try! JSONSerialization.data(withJSONObject: o, options: [.sortedKeys])
        return String(decoding: data, as: UTF8.self)
    }

    private func activeMedia() throws -> BeamioVoiceOpusCallMedia {
        let m = try BeamioVoiceOpusCallMedia(generation: 1)
        m.markActive(callId: callId, sessionId: sid, localAddress: local, nowMs: 0)
        return m
    }

    // Caps burst offsets: 0 / 500 / 1500 / 4000 / 8000 ms after active (D2, contract r16).
    func testCapsBurstFiresAtFiveOffsetsIncludingFiveHundred() throws {
        let m = try activeMedia()
        XCTAssertNotNil(m.capsDue(nowMs: 0))
        XCTAssertNil(m.capsDue(nowMs: 499))
        XCTAssertNotNil(m.capsDue(nowMs: 500))
        XCTAssertNil(m.capsDue(nowMs: 1_499))
        XCTAssertNotNil(m.capsDue(nowMs: 1_500))
        XCTAssertNotNil(m.capsDue(nowMs: 4_000))
        XCTAssertNotNil(m.capsDue(nowMs: 8_000))
        XCTAssertNil(m.capsDue(nowMs: 9_000))
    }

    func testCapsBurstNeverFiresBeforeActive() throws {
        let m = try BeamioVoiceOpusCallMedia(generation: 2)
        XCTAssertNil(m.capsDue(nowMs: 10_000))
    }

    // Legacy `timestamp` is read when `at` is absent; a caps with no time field is rejected.
    func testLegacyTimestampFieldIsAcceptedAndMissingTimeRejected() throws {
        let m = try activeMedia()
        XCTAssertNotNil(m.applyPeerCaps(caps(["timestamp": 1_000], drop: ["at"]), peerFrom: peer, nowMs: 1_000))
        let n = try activeMedia()
        XCTAssertNil(n.applyPeerCaps(caps(drop: ["at"]), peerFrom: peer, nowMs: 1_000))
    }

    // Local caps text is a valid caps for the peer: it lists opus while ready, and video stays legacy.
    func testLocalCapsTextListsOpusAndStaysLegacyVideo() throws {
        let m = try activeMedia()
        let text = try XCTUnwrap(m.capsDue(nowMs: 0))
        XCTAssertTrue(text.contains("\"codec\":\"opus\""))
        XCTAssertTrue(text.contains("\"video\":2"))
        XCTAssertFalse(text.contains("\"h264\""))
        let decl = BeamioVoiceV4.mediaCapsDeclaration(text: text, callId: callId, sessionId: sid,
                                                      peerFrom: local, active: true, nowMs: 0)
        XCTAssertEqual(decl?.audioCodecs, ["opus", "bpcm"])
    }

    // Peer listing opus, local ready: BOPU is chosen, but only at the frame boundary.
    func testSwitchToBOPUOnlyAtFrameBoundary() throws {
        let m = try activeMedia()
        let pcm = [Int16](repeating: 0, count: 2_880)
        XCTAssertThrowsError(try m.offerPCM(pcm, rate: 48_000, tickMs: 0))
        _ = m.applyPeerCaps(caps(), peerFrom: peer, nowMs: 1_000)
        XCTAssertFalse(m.audioUsesBOPU, "switch must not take effect before the frame boundary")
        XCTAssertThrowsError(try m.offerPCM(pcm, rate: 48_000, tickMs: 0))
        XCTAssertTrue(m.frameBoundary())
        XCTAssertTrue(m.audioUsesBOPU)
        XCTAssertNoThrow(try m.offerPCM(pcm, rate: 48_000, tickMs: 0))
    }

    // Old caps (no audioCodecs) only use the legacy audio codec.
    func testLegacyPeerWithoutAudioCodecsStaysBPCM() throws {
        let m = try activeMedia()
        _ = m.applyPeerCaps(caps(drop: ["audioCodecs"]), peerFrom: peer, nowMs: 1_000)
        XCTAssertFalse(m.frameBoundary())
    }

    // Peer intersection without opus keeps BPCM.
    func testIntersectionWithoutOpusStaysBPCM() throws {
        let m = try activeMedia()
        _ = m.applyPeerCaps(caps(["audioCodecs": [["codec": "bpcm"]]]), peerFrom: peer, nowMs: 1_000)
        XCTAssertFalse(m.frameBoundary())
    }

    // Local Opus not ready keeps BPCM even if the peer lists opus.
    func testLocalNotReadyStaysBPCM() throws {
        let m = try activeMedia()
        _ = m.localAudioCodecFailed(nowMs: 500)
        _ = m.applyPeerCaps(caps(), peerFrom: peer, nowMs: 1_000)
        XCTAssertFalse(m.frameBoundary())
    }

    // First valid peer caps gets one reply; later valid caps do not.
    func testFirstValidPeerCapsRepliesOnlyOnce() throws {
        let m = try activeMedia()
        XCTAssertNotNil(m.applyPeerCaps(caps(at: 1_000), peerFrom: peer, nowMs: 1_000))
        XCTAssertNil(m.applyPeerCaps(caps(at: 1_100), peerFrom: peer, nowMs: 1_100))
        XCTAssertNil(m.applyPeerCaps(caps(at: 1_200), peerFrom: peer, nowMs: 1_200))
    }

    // An invalid caps (legacy `audio` key) is not admitted and triggers no reply and no switch.
    func testInvalidCapsIsIgnored() throws {
        let m = try activeMedia()
        XCTAssertNil(m.applyPeerCaps(caps(["audio": [["codec": "opus"]]]), peerFrom: peer, nowMs: 1_000))
        XCTAssertFalse(m.frameBoundary())
    }

    // A later degraded caps (opus removed) converges back to BPCM at the next frame boundary.
    func testDegradedPeerCapsConvergesToBPCM() throws {
        let m = try activeMedia()
        _ = m.applyPeerCaps(caps(), peerFrom: peer, nowMs: 1_000)
        XCTAssertTrue(m.frameBoundary())
        _ = m.applyPeerCaps(caps(["audioCodecs": [["codec": "bpcm"]]], at: 1_500), peerFrom: peer, nowMs: 1_500)
        XCTAssertFalse(m.frameBoundary())
        XCTAssertFalse(m.audioUsesBOPU)
    }

    // A local Opus failure drops opus from the re-announced caps and makes the switch fall back at the boundary.
    func testLocalFailureReannouncesWithoutOpusAndFallsBack() throws {
        let m = try activeMedia()
        _ = m.applyPeerCaps(caps(), peerFrom: peer, nowMs: 1_000)
        XCTAssertTrue(m.frameBoundary())
        let text = try XCTUnwrap(m.localAudioCodecFailed(nowMs: 2_000))
        XCTAssertFalse(text.contains("\"opus\""))
        XCTAssertTrue(text.contains("\"bpcm\""))
        XCTAssertFalse(m.frameBoundary())
    }
}
