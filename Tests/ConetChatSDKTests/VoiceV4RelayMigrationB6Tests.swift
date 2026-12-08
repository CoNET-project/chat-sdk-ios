import XCTest
@testable import ConetChatSDK

/// PROTOCOL-B6 §6 relay table (iOS SDK segment): ADOPT / STALE / INVALID by signed seq, same rules as the Android shell.
/// Ready frames are signed here with a synthetic test key, so the seq and relay cases can be built on demand.
final class VoiceV4RelayMigrationB6Tests: XCTestCase {
    private let nowMs: Int64 = 1_796_256_001_000
    private let callId = String(repeating: "a1", count: 16)
    private let sessionId = String(repeating: "b2", count: 16)
    private let sid = String(repeating: "33", count: 16)
    private let keyHex = String(repeating: "22", count: 32)
    /// Lower-case form: the SDK's wire address check accepts lower-case hex only (the shared vectors use lower case).
    private var peer: String { BeamioNativeEthSigner.address(privateKey: [UInt8](repeating: 0x22, count: 32))!.lowercased() }

    private func verdict(seq: Int64, adopted: Int64, voice: String?, video: String?,
                         seedVoice: String? = nil, seedVideo: String? = nil) -> BeamioVoiceV4.RelayVerdict {
        BeamioVoiceV4.relayVerdict(announceSeq: seq, adoptedSeq: adopted, voiceRelay: voice, videoRelay: video,
                                   seedVoice: seedVoice, seedVideo: seedVideo)
    }

    private func signedReady(seq: Int64, voice: String, video: String) -> [String: Any] {
        var body: [String: Any] = ["type": "voice_channel_ready_v3", "callId": callId, "sessionId": sessionId,
                                   "from": peer, "at": nowMs, "seq": seq, "voiceRelay": voice, "videoRelay": video]
        body["sig"] = BeamioNativeEthSigner.signEip191(privateKeyHex: keyHex, message: BeamioVoiceV4.frameCanonical(body)!)
        return body
    }

    private func sequence() -> BeamioVoiceV4.FrameSequence {
        BeamioVoiceV4.FrameSequence(callId: callId, sessionId: sessionId, peer: peer, channelSid: sid, direction: "incoming")
    }

    private func admit(_ seqObj: BeamioVoiceV4.FrameSequence, seq: Int64, voice: String, video: String) -> BeamioVoiceV4.FrameSequence.ControlKind? {
        seqObj.admitControl(signedReady(seq: seq, voice: voice, video: video), channelSid: sid, direction: "incoming", nowMs: nowMs)
    }

    /// b6_migrate (pure rule): ADOPT only for a higher seq with valid identifiers; equal or lower seq is STALE.
    func testB6MigrateVerdictTable() {
        let a = "TESTRELAY1", b = "TESTRELAY2", c = "TESTRELAY3", d = "TESTRELAY4"
        XCTAssertEqual(verdict(seq: 1, adopted: 0, voice: a, video: b), .adopt, "first announcement adopts")
        XCTAssertEqual(verdict(seq: 1, adopted: 1, voice: c, video: d), .stale, "equal seq is stale")
        XCTAssertEqual(verdict(seq: 1, adopted: 2, voice: c, video: d), .stale, "lower seq is stale")
        XCTAssertEqual(verdict(seq: 2, adopted: 1, voice: c, video: d), .adopt, "higher seq adopts")
        XCTAssertEqual(verdict(seq: 1, adopted: 0, voice: c, video: d, seedVoice: a, seedVideo: b), .invalid,
                       "first announcement must match the accept seed")
        XCTAssertEqual(verdict(seq: 1, adopted: 0, voice: a, video: b, seedVoice: a, seedVideo: b), .adopt)
        XCTAssertEqual(verdict(seq: 2, adopted: 1, voice: c, video: d, seedVoice: a, seedVideo: b), .adopt,
                       "the seed binds only before anything is adopted")
        XCTAssertEqual(verdict(seq: 5, adopted: 0, voice: "bad_host", video: b), .invalid, "bad identifier is invalid")
        XCTAssertEqual(verdict(seq: 5, adopted: 0, voice: a, video: nil), .invalid, "missing identifier is invalid")
        XCTAssertEqual(verdict(seq: 1, adopted: 1, voice: "bad_host", video: d), .invalid,
                       "invalid is judged before stale")
    }

    /// b6_migrate (frame level): a signed lower or equal seq leaves the table; a higher seq replaces it.
    func testB6MigrateAdoptsOnlyHigherSeq() {
        let seq = sequence()
        XCTAssertEqual(admit(seq, seq: 1, voice: "TESTRELAY1", video: "TESTRELAY2"), .ready)
        XCTAssertEqual(seq.readyRelays(), BeamioVoiceV4.ReadyRelays(voiceRelay: "TESTRELAY1", videoRelay: "TESTRELAY2"))
        XCTAssertNil(admit(seq, seq: 1, voice: "TESTRELAY3", video: "TESTRELAY4"), "same seq is refused")
        XCTAssertEqual(seq.readyRelays(), BeamioVoiceV4.ReadyRelays(voiceRelay: "TESTRELAY1", videoRelay: "TESTRELAY2"))
        XCTAssertEqual(admit(seq, seq: 2, voice: "TESTRELAY3", video: "TESTRELAY4"), .ready, "higher seq is adopted")
        XCTAssertEqual(seq.readyRelays(), BeamioVoiceV4.ReadyRelays(voiceRelay: "TESTRELAY3", videoRelay: "TESTRELAY4"))
    }

    /// b6_migrate (invalid signed announcement): refused, state unchanged, and the seq is not consumed.
    func testB6InvalidSignedAnnounceLeavesStateUnchanged() {
        let seq = sequence()
        XCTAssertEqual(admit(seq, seq: 1, voice: "TESTRELAY1", video: "TESTRELAY2"), .ready)
        XCTAssertNil(admit(seq, seq: 2, voice: "bad_host", video: "TESTRELAY4"), "invalid identifier is refused")
        XCTAssertEqual(seq.readyRelays(), BeamioVoiceV4.ReadyRelays(voiceRelay: "TESTRELAY1", videoRelay: "TESTRELAY2"))
        XCTAssertEqual(admit(seq, seq: 2, voice: "TESTRELAY3", video: "TESTRELAY4"), .ready,
                       "seq 2 remains available after an invalid announcement")
    }

    /// b6_migrate (seed): when an accept seed is present, the first ready must match it.
    func testB6SeedMismatchFailsFirstAnnounce() {
        let seq = sequence()
        seq.peerSeed = BeamioVoiceV4.ReadyRelays(voiceRelay: "TESTRELAY3", videoRelay: "TESTRELAY4")
        XCTAssertNil(admit(seq, seq: 1, voice: "TESTRELAY1", video: "TESTRELAY2"), "mismatch with the accept seed is INVALID")
        XCTAssertNil(seq.readyRelays())
        XCTAssertEqual(admit(seq, seq: 1, voice: "TESTRELAY3", video: "TESTRELAY4"), .ready)
    }
}
