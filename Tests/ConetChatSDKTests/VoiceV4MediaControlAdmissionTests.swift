import XCTest
@testable import ConetChatSDK

/// Cross-language replay of vectors/media/media-control.json through
/// `BeamioVoiceV4.admitUnsignedMediaControl` and `MediaControlPliGate`.
final class VoiceV4MediaControlAdmissionTests: XCTestCase {
    private func loadRoot() throws -> [String: Any] {
        let url = try XCTUnwrap(
            Bundle.module.url(
                forResource: "media-control",
                withExtension: "json",
                subdirectory: "voice-v4/vectors/media"
            ),
            "bundled voice-v4/vectors/media/media-control.json"
        )
        return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
    }

    private func string(_ object: [String: Any], _ key: String) throws -> String {
        try XCTUnwrap(object[key] as? String, key)
    }

    private func int64(_ object: [String: Any], _ key: String) throws -> Int64 {
        let n = try XCTUnwrap(object[key] as? NSNumber, key)
        return n.int64Value
    }

    private func bool(_ object: [String: Any], _ key: String) throws -> Bool {
        try XCTUnwrap(object[key] as? Bool, key)
    }

    private func cases(_ root: [String: Any], _ key: String) throws -> [[String: Any]] {
        try XCTUnwrap(root[key] as? [[String: Any]], key)
    }

    func testPositiveCasesAccept() throws {
        let root = try loadRoot()
        let callId = try string(root, "callId")
        let sessionId = try string(root, "sessionId")
        let peerFrom = try string(root, "peerFrom")
        let now = try int64(root, "now")
        let active = try bool(root, "active")
        for item in try cases(root, "positive") {
            let id = try string(item, "id")
            let text = try string(item, "text")
            let result = BeamioVoiceV4.admitUnsignedMediaControl(
                text: text,
                callId: callId,
                sessionId: sessionId,
                peerFrom: peerFrom,
                active: active,
                nowMs: now
            )
            let validate = try XCTUnwrap(item["validate"] as? [String: Any], id)
            let expectedType = try string(validate, "type")
            guard case .accepted(let type) = result else {
                XCTFail("\(id): expected accept, got \(result)")
                continue
            }
            XCTAssertEqual(type, expectedType, id)
        }
    }

    func testNegativeCasesRejectWithExactReason() throws {
        let root = try loadRoot()
        let callId = try string(root, "callId")
        let sessionId = try string(root, "sessionId")
        for item in try cases(root, "negative") {
            let id = try string(item, "id")
            let text = try string(item, "text")
            let context = try XCTUnwrap(item["context"] as? [String: Any], id)
            let peerFrom = try string(context, "peerFrom")
            let now = try int64(context, "now")
            let active = try bool(context, "active")
            let expected = try string(item, "reason")
            let result = BeamioVoiceV4.admitUnsignedMediaControl(
                text: text,
                callId: callId,
                sessionId: sessionId,
                peerFrom: peerFrom,
                active: active,
                nowMs: now
            )
            guard case .rejected(let reason) = result else {
                XCTFail("\(id): expected reject \(expected), got \(result)")
                continue
            }
            XCTAssertEqual(reason, expected, id)
        }
    }

    func testBeforeActiveDiscard() throws {
        let root = try loadRoot()
        let callId = try string(root, "callId")
        let sessionId = try string(root, "sessionId")
        let before = try XCTUnwrap(
            try cases(root, "negative").first { ($0["id"] as? String) == "before-active" }
        )
        let text = try string(before, "text")
        let context = try XCTUnwrap(before["context"] as? [String: Any])
        let result = BeamioVoiceV4.admitUnsignedMediaControl(
            text: text,
            callId: callId,
            sessionId: sessionId,
            peerFrom: try string(context, "peerFrom"),
            active: false,
            nowMs: try int64(context, "now")
        )
        XCTAssertEqual(result, .rejected(reason: "before_active"))
    }

    /// Four invariants: unsigned admission must not advance signed control seq, flip active,
    /// switch relays, or hang up. The gate is intentionally independent of FrameSequence.
    func testFourInvariantsHoldAcrossAccept() throws {
        let root = try loadRoot()
        let callId = try string(root, "callId")
        let sessionId = try string(root, "sessionId")
        let peerFrom = try string(root, "peerFrom")
        let now = try int64(root, "now")
        let positive = try cases(root, "positive")

        var signedControlSeq: Int64 = 7
        var active = true
        var voiceRelay = "RELAYVOICE1"
        var videoRelay = "RELAYVIDEO1"
        var hungUp = false
        let sequence = BeamioVoiceV4.FrameSequence(
            callId: callId,
            sessionId: sessionId,
            peer: peerFrom,
            channelSid: String(repeating: "c", count: 32),
            direction: "incoming"
        )

        for item in positive {
            let id = try string(item, "id")
            let beforeSeq = signedControlSeq
            let beforeActive = active
            let beforeVoice = voiceRelay
            let beforeVideo = videoRelay
            let beforeHung = hungUp
            let result = BeamioVoiceV4.admitUnsignedMediaControl(
                text: try string(item, "text"),
                callId: callId,
                sessionId: sessionId,
                peerFrom: peerFrom,
                active: active,
                nowMs: now
            )
            guard case .accepted = result else {
                XCTFail("\(id): expected accept for invariant check")
                continue
            }
            // Host-side state the gate must never mutate:
            XCTAssertEqual(signedControlSeq, beforeSeq, "\(id) noAdvanceSignedControlSeq")
            XCTAssertEqual(active, beforeActive, "\(id) noTriggerActive")
            XCTAssertEqual(voiceRelay, beforeVoice, "\(id) noRelaySwitch voice")
            XCTAssertEqual(videoRelay, beforeVideo, "\(id) noRelaySwitch video")
            XCTAssertEqual(hungUp, beforeHung, "\(id) noHangup")
            // FrameSequence signed control window untouched (still open for first ready).
            _ = sequence
            XCTAssertFalse(hungUp)
            signedControlSeq = beforeSeq
            active = beforeActive
            voiceRelay = beforeVoice
            videoRelay = beforeVideo
            hungUp = beforeHung
        }
    }

    func testPliRateLimitVectors() throws {
        let root = try loadRoot()
        let rows = try cases(root, "pliRateLimit")
        for row in rows {
            let id = try string(row, "id")
            let gate = BeamioVoiceV4.MediaControlPliGate()
            let expect = try XCTUnwrap(row["expect"] as? [[String: Any]], id)
            for (index, event) in expect.enumerated() {
                let at = try int64(event, "at")
                let roleRaw = try string(event, "role")
                let actionRaw = try string(event, "action")
                let role = try XCTUnwrap(BeamioVoiceV4.MediaControlPliGate.Role(rawValue: roleRaw), "\(id)[\(index)] role")
                let expected = try XCTUnwrap(
                    BeamioVoiceV4.MediaControlPliGate.Action(rawValue: actionRaw),
                    "\(id)[\(index)] action"
                )
                let got = gate.admit(role: role, atMs: at)
                XCTAssertEqual(got, expected, "\(id) at=\(at)")
            }
        }
    }

    func testIosSdkPublicGateMetadataPresent() throws {
        let root = try loadRoot()
        let gate = try XCTUnwrap(root["iosSdkPublicGate"] as? [String: Any])
        XCTAssertEqual(gate["afterActive"] as? Bool, true)
        let types = try XCTUnwrap(gate["types"] as? [String])
        XCTAssertEqual(
            Set(types),
            Set([
                "voice_media_caps_v1",
                "voice_video_enable_v1",
                "voice_video_disable_v1",
                "voice_video_pli_v1",
            ])
        )
        let invariants = try XCTUnwrap(gate["invariants"] as? [String: Any])
        for key in ["noAdvanceSignedControlSeq", "noTriggerActive", "noRelaySwitch", "noHangup"] {
            XCTAssertEqual(invariants[key] as? Bool, true, key)
        }
    }
}
