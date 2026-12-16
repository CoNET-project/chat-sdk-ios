import XCTest
@testable import ConetChatSDK

/// Video decision of the per-call V4 media object (`videoUsesBV01`, r3b) and the V4 caps advertisement gate.
final class BeamioVoiceVideoGateTests: XCTestCase {
    private let callId = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
    private let sid = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"
    private let peer = "0x1111111111111111111111111111111111111111"
    private let local = "0x2222222222222222222222222222222222222222"
    private var savedAdvertise = false

    override func setUp() {
        super.setUp()
        savedAdvertise = BeamioVoiceBV01.advertiseEnabled
    }

    override func tearDown() {
        BeamioVoiceBV01.advertiseEnabled = savedAdvertise
        super.tearDown()
    }

    private func caps(video: Int, videoCodecs: [String]) -> String {
        let o: [String: Any] = [
            "type": "voice_media_caps_v1", "callId": callId, "sessionId": sid, "from": peer, "at": 1_000,
            "video": video,
            "audioCodecs": [["codec": "opus"], ["codec": "bpcm"]],
            "videoCodecs": videoCodecs.map { ["codec": $0] },
        ]
        let data = try! JSONSerialization.data(withJSONObject: o, options: [.sortedKeys])
        return String(decoding: data, as: UTF8.self)
    }

    private func activeMedia() throws -> BeamioVoiceOpusCallMedia {
        let m = try BeamioVoiceOpusCallMedia(generation: 1)
        m.markActive(callId: callId, sessionId: sid, localAddress: local, nowMs: 0)
        return m
    }

    /// Both sides video 3 with h264 and this side can advertise: BV01 is committed at the next frame boundary.
    func testVideoUsesBV01OnlyAfterFrameBoundaryWhenBothDeclareH264() throws {
        BeamioVoiceBV01.advertiseEnabled = true
        let m = try activeMedia()
        _ = m.applyPeerCaps(caps(video: 3, videoCodecs: ["h264", "bjp2"]), peerFrom: peer, nowMs: 1_000)
        XCTAssertFalse(m.videoUsesBV01, "pending until frameBoundary")
        m.frameBoundary()
        XCTAssertEqual(m.videoUsesBV01, BeamioVoiceBV01.canAdvertise(), "true exactly when this side can advertise")
    }

    func testRemoteWithoutH264KeepsVideoOffBV01() throws {
        BeamioVoiceBV01.advertiseEnabled = true
        let m = try activeMedia()
        _ = m.applyPeerCaps(caps(video: 3, videoCodecs: ["bjp2"]), peerFrom: peer, nowMs: 1_000)
        m.frameBoundary()
        XCTAssertFalse(m.videoUsesBV01)
    }

    func testRemoteVideoVersion2KeepsVideoOffBV01() throws {
        BeamioVoiceBV01.advertiseEnabled = true
        let m = try activeMedia()
        _ = m.applyPeerCaps(caps(video: 2, videoCodecs: ["h264", "bjp2"]), peerFrom: peer, nowMs: 1_000)
        m.frameBoundary()
        XCTAssertFalse(m.videoUsesBV01)
    }

    func testLocalCannotAdvertiseKeepsVideoOffBV01() throws {
        BeamioVoiceBV01.advertiseEnabled = false
        let m = try activeMedia()
        _ = m.applyPeerCaps(caps(video: 3, videoCodecs: ["h264", "bjp2"]), peerFrom: peer, nowMs: 1_000)
        m.frameBoundary()
        XCTAssertFalse(m.videoUsesBV01)
    }

    /// The second update site: a local audio codec failure re-runs the decision and clears BV01 at the next boundary.
    func testLocalAudioCodecFailureRecomputesVideoDecision() throws {
        BeamioVoiceBV01.advertiseEnabled = true
        let m = try activeMedia()
        _ = m.applyPeerCaps(caps(video: 3, videoCodecs: ["h264", "bjp2"]), peerFrom: peer, nowMs: 1_000)
        m.frameBoundary()
        XCTAssertEqual(m.videoUsesBV01, BeamioVoiceBV01.canAdvertise())
        _ = m.localAudioCodecFailed(nowMs: 2_000)
        XCTAssertEqual(m.videoUsesBV01, BeamioVoiceBV01.canAdvertise(), "committed value holds until the boundary")
        m.frameBoundary()
        XCTAssertFalse(m.videoUsesBV01)
    }

    func testCloseClearsVideoDecision() throws {
        BeamioVoiceBV01.advertiseEnabled = true
        let m = try activeMedia()
        _ = m.applyPeerCaps(caps(video: 3, videoCodecs: ["h264", "bjp2"]), peerFrom: peer, nowMs: 1_000)
        m.frameBoundary()
        m.close()
        XCTAssertFalse(m.videoUsesBV01)
    }

    /// The caps advertisement announces video 3 and h264 only when canAdvertise() is true, not from the switch alone.
    func testV4CapsAdvertiseH264OnlyWhenCanAdvertise() {
        for enabled in [false, true] {
            BeamioVoiceBV01.advertiseEnabled = enabled
            let text = BeamioVoiceV4.localMediaCapsText(callId: callId, sessionId: sid, from: local, atMs: 1, opusReady: true)
            XCTAssertEqual(text.contains("h264"), BeamioVoiceBV01.canAdvertise(), "advertiseEnabled=\(enabled)")
            XCTAssertEqual(text.contains("\"video\":3"), BeamioVoiceBV01.canAdvertise(), "advertiseEnabled=\(enabled)")
        }
    }

    /// The host mirrors this cap (VoiceV4VideoFrameRule.frameMaxPackets = 4) because the SDK value is internal.
    func testMaxFragCountIsFourAsMirroredByHost() {
        XCTAssertEqual(BeamioVoiceBV01.maxFragCount, 4)
    }
}
