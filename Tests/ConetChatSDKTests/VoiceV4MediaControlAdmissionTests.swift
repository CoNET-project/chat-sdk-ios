import XCTest
@testable import ConetChatSDK

/// Cross-language replay of vectors/media/media-control.json through
/// `BeamioVoiceV4.admitUnsignedMediaControl` and internal `MediaControlPliGate` (@testable).
final class VoiceV4MediaControlAdmissionTests: XCTestCase {
    override func setUp() {
        super.setUp()
        BeamioVoiceV4CallStage.clear()
    }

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
    /// switch relays, or hang up. Drives CallStage + FrameSequence; the unsigned gate stays
    /// independent of FrameSequence (host passes `active:` from the vector).
    func testFourInvariantsHoldAcrossAccept() throws {
        let root = try loadRoot()
        let callId = try string(root, "callId")
        let sessionId = try string(root, "sessionId")
        let peerFrom = try string(root, "peerFrom")
        let now = try int64(root, "now")
        let vectorActive = try bool(root, "active")
        let positive = try cases(root, "positive")
        let keyHex = String(repeating: "22", count: 32)
        let knownSigner = try XCTUnwrap(
            BeamioNativeEthSigner.address(privateKey: [UInt8](repeating: 0x22, count: 32))
        ).lowercased()
        let voiceSeed = "TESTRELAY1"
        let videoSeed = "TESTRELAY2"
        let channelSid = String(repeating: "33", count: 16)

        BeamioVoiceV4CallStage.clear()
        BeamioVoiceV4CallStage.clockMs = { now }
        defer {
            BeamioVoiceV4CallStage.clear()
            BeamioVoiceV4CallStage.clockMs = { Int64(Date().timeIntervalSince1970 * 1000) }
        }
        BeamioVoiceV4CallStage.retain(
            callId: callId, sessionId: sessionId, expiresAt: now + 120_000,
            owner: knownSigner, peer: knownSigner
        )
        BeamioVoiceV4CallStage.retainAcceptRelays(
            callId: callId, sessionId: sessionId,
            voice: voiceSeed, video: videoSeed, callee: knownSigner, nowMs: now
        )
        // FrameSequence peer is the EIP-191 signer (0x22…), not the vector peerFrom placeholder.
        let sequence = BeamioVoiceV4.FrameSequence(
            callId: callId, sessionId: sessionId, peer: knownSigner,
            channelSid: channelSid, direction: "incoming"
        )

        for item in positive {
            let id = try string(item, "id")
            let beforeRelays = BeamioVoiceV4CallStage.acceptRelays(
                callId: callId, sessionId: sessionId, peer: knownSigner
            )
            let result = BeamioVoiceV4.admitUnsignedMediaControl(
                text: try string(item, "text"),
                callId: callId,
                sessionId: sessionId,
                peerFrom: peerFrom,
                active: vectorActive,
                nowMs: now
            )
            guard case .accepted = result else {
                XCTFail("\(id): expected accept for invariant check")
                continue
            }
            // noAdvanceSignedControlSeq — ready window still empty.
            XCTAssertNil(sequence.readyRelays(), "\(id) noAdvanceSignedControlSeq")
            // noTriggerActive — CallStage stays preconnect.
            XCTAssertTrue(BeamioVoiceV4CallStage.isPreconnect(callId: callId, sessionId: sessionId), "\(id) noTriggerActive (still preconnect)")
            // noRelaySwitch — accept seed unchanged.
            let afterRelays = BeamioVoiceV4CallStage.acceptRelays(
                callId: callId, sessionId: sessionId, peer: knownSigner
            )
            XCTAssertEqual(afterRelays?.voice, beforeRelays?.voice, "\(id) noRelaySwitch voice")
            XCTAssertEqual(afterRelays?.video, beforeRelays?.video, "\(id) noRelaySwitch video")
            XCTAssertEqual(afterRelays?.voice, voiceSeed, "\(id) seed voice")
            XCTAssertEqual(afterRelays?.video, videoSeed, "\(id) seed video")
            // noHangup — retain still live.
            XCTAssertTrue(
                BeamioVoiceV4CallStage.hasRetained(callId: callId, sessionId: sessionId, nowMs: now),
                "\(id) noHangup"
            )
        }

        // After unsigned admits, a matching signed ready then end still drive FrameSequence.
        func signedReady(seq: Int64) -> [String: Any] {
            var body: [String: Any] = [
                "type": "voice_channel_ready_v3", "callId": callId, "sessionId": sessionId,
                "from": knownSigner, "at": now, "seq": seq,
                "voiceRelay": voiceSeed, "videoRelay": videoSeed,
            ]
            body["sig"] = BeamioNativeEthSigner.signEip191(
                privateKeyHex: keyHex, message: BeamioVoiceV4.frameCanonical(body)!
            )
            return body
        }
        func signedEnd(seq: Int64) -> [String: Any] {
            var body: [String: Any] = [
                "type": "voice_end_v1", "callId": callId, "sessionId": sessionId,
                "from": knownSigner, "at": now, "seq": seq,
            ]
            body["sig"] = BeamioNativeEthSigner.signEip191(
                privateKeyHex: keyHex, message: BeamioVoiceV4.frameCanonical(body)!
            )
            return body
        }
        XCTAssertEqual(
            sequence.admitControl(signedReady(seq: 1), channelSid: channelSid, direction: "incoming", nowMs: now),
            .ready,
            "signed ready after unsigned admits"
        )
        XCTAssertEqual(
            sequence.readyRelays(),
            BeamioVoiceV4.ReadyRelays(voiceRelay: voiceSeed, videoRelay: videoSeed)
        )
        XCTAssertEqual(
            sequence.admitControl(signedEnd(seq: 2), channelSid: channelSid, direction: "incoming", nowMs: now),
            .end,
            "signed end after ready"
        )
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

    func testAdmitUnsignedMediaControlPliRateLimitedPerCall() throws {
        let root = try loadRoot()
        let callId = try string(root, "callId")
        let sessionId = try string(root, "sessionId")
        let peerFrom = try string(root, "peerFrom")
        let now = try int64(root, "now")
        let pli = try XCTUnwrap(
            try cases(root, "positive").first { ($0["id"] as? String) == "pli" },
            "positive pli case"
        )
        let text = try string(pli, "text")
        let first = BeamioVoiceV4.admitUnsignedMediaControl(
            text: text,
            callId: callId,
            sessionId: sessionId,
            peerFrom: peerFrom,
            active: true,
            nowMs: now
        )
        guard case .accepted(let type) = first else {
            return XCTFail("first PLI must accept, got \(first)")
        }
        XCTAssertEqual(type, "voice_video_pli_v1")
        let second = BeamioVoiceV4.admitUnsignedMediaControl(
            text: text,
            callId: callId,
            sessionId: sessionId,
            peerFrom: peerFrom,
            active: true,
            nowMs: now + 500
        )
        guard case .rejected(let reason) = second else {
            return XCTFail("second PLI within 1000ms must reject, got \(second)")
        }
        XCTAssertEqual(reason, "pli_rate_limited")
        let third = BeamioVoiceV4.admitUnsignedMediaControl(
            text: text,
            callId: callId,
            sessionId: sessionId,
            peerFrom: peerFrom,
            active: true,
            nowMs: now + 1_000
        )
        guard case .accepted(let type3) = third else {
            return XCTFail("PLI at +1000ms must accept again, got \(third)")
        }
        XCTAssertEqual(type3, "voice_video_pli_v1")
    }

    func testVoiceV4MarkEndedClearsPliGate() throws {
        let root = try loadRoot()
        let callId = try string(root, "callId")
        let sessionId = try string(root, "sessionId")
        let peerFrom = try string(root, "peerFrom")
        let now = try int64(root, "now")
        let pli = try XCTUnwrap(
            try cases(root, "positive").first { ($0["id"] as? String) == "pli" },
            "positive pli case"
        )
        let text = try string(pli, "text")
        let first = BeamioVoiceV4.admitUnsignedMediaControl(
            text: text,
            callId: callId,
            sessionId: sessionId,
            peerFrom: peerFrom,
            active: true,
            nowMs: now
        )
        guard case .accepted = first else {
            return XCTFail("first PLI must accept, got \(first)")
        }
        BeamioConetChatModule.voiceV4MarkEnded(callId: callId, sessionId: sessionId)
        let afterEnd = BeamioVoiceV4.admitUnsignedMediaControl(
            text: text,
            callId: callId,
            sessionId: sessionId,
            peerFrom: peerFrom,
            active: true,
            nowMs: now + 200
        )
        guard case .accepted = afterEnd else {
            return XCTFail("PLI after call-end cleanup must accept, got \(afterEnd)")
        }
    }

    private func rewritePliText(_ text: String, callId: String? = nil, sessionId: String? = nil, at: Int64) throws -> String {
        let data = Data(text.utf8)
        var obj = try XCTUnwrap(
            JSONSerialization.jsonObject(with: data) as? [String: Any],
            "PLI fixture must be JSON object"
        )
        if let callId { obj["callId"] = callId }
        if let sessionId { obj["sessionId"] = sessionId }
        obj["at"] = at
        let out = try JSONSerialization.data(withJSONObject: obj)
        return try XCTUnwrap(String(data: out, encoding: .utf8))
    }

    func testVoiceV4MarkEndedDoesNotClearSameCallIdOtherSessionPliGate() throws {
        BeamioVoiceV4CallStage.clear()
        let prevClock = BeamioVoiceV4CallStage.clockMs
        defer {
            BeamioVoiceV4CallStage.clockMs = prevClock
            BeamioVoiceV4CallStage.clear()
        }
        let root = try loadRoot()
        let callId = try string(root, "callId")
        let sessionA = try string(root, "sessionId")
        let sessionB = String(repeating: "b", count: 32)
        XCTAssertNotEqual(sessionA, sessionB)
        let peerFrom = try string(root, "peerFrom")
        let now = try int64(root, "now")
        let pli = try XCTUnwrap(
            try cases(root, "positive").first { ($0["id"] as? String) == "pli" },
            "positive pli case"
        )
        let base = try string(pli, "text")
        let textA = try rewritePliText(base, callId: callId, sessionId: sessionA, at: now)
        let textB = try rewritePliText(base, callId: callId, sessionId: sessionB, at: now)
        // The new session B of the same call id takes its PLI and is then rate limited.
        guard case .accepted = BeamioVoiceV4.admitUnsignedMediaControl(
            text: textB, callId: callId, sessionId: sessionB, peerFrom: peerFrom, active: true, nowMs: now
        ) else { return XCTFail("session B first PLI must accept") }
        guard case .rejected(let r1) = BeamioVoiceV4.admitUnsignedMediaControl(
            text: textB, callId: callId, sessionId: sessionB, peerFrom: peerFrom, active: true, nowMs: now + 100
        ) else { return XCTFail("session B second PLI must be rate limited") }
        XCTAssertEqual(r1, "pli_rate_limited")
        BeamioVoiceV4CallStage.clockMs = { now + 100 }
        // The old session A of that call id ends, and a late end callback of A arrives again.
        BeamioConetChatModule.voiceV4MarkEnded(callId: callId, sessionId: sessionA)
        BeamioConetChatModule.voiceV4MarkEnded(callId: callId, sessionId: sessionA)
        // Session B keeps its own gate: it is still rate limited, not reset by the old session's end.
        guard case .rejected(let r2) = BeamioVoiceV4.admitUnsignedMediaControl(
            text: textB, callId: callId, sessionId: sessionB, peerFrom: peerFrom, active: true, nowMs: now + 100
        ) else { return XCTFail("session B must stay rate limited after the old session ended") }
        XCTAssertEqual(r2, "pli_rate_limited")
        // Session B is not ended, and session A stays ended: the replay guard is unchanged.
        XCTAssertFalse(BeamioVoiceV4CallStage.isPreconnect(callId: callId, sessionId: sessionA))
        _ = textA
    }

    func testVoiceV4MarkEndedDoesNotClearOtherCallPliGate() throws {
        BeamioVoiceV4CallStage.clear()
        let prevClock = BeamioVoiceV4CallStage.clockMs
        var mockNow: Int64 = 0
        BeamioVoiceV4CallStage.clockMs = { mockNow }
        defer {
            BeamioVoiceV4CallStage.clockMs = prevClock
            BeamioVoiceV4CallStage.clear()
        }
        let root = try loadRoot()
        let callIdA = try string(root, "callId")
        let sessionIdA = try string(root, "sessionId")
        let callIdB = String(repeating: "b", count: 32)
        let sessionIdB = String(repeating: "d", count: 32)
        let peerFrom = try string(root, "peerFrom")
        let now = try int64(root, "now")
        let pli = try XCTUnwrap(
            try cases(root, "positive").first { ($0["id"] as? String) == "pli" },
            "positive pli case"
        )
        let baseText = try string(pli, "text")

        mockNow = now
        let firstA = BeamioVoiceV4.admitUnsignedMediaControl(
            text: try rewritePliText(baseText, callId: callIdA, sessionId: sessionIdA, at: now),
            callId: callIdA,
            sessionId: sessionIdA,
            peerFrom: peerFrom,
            active: true,
            nowMs: now
        )
        guard case .accepted = firstA else {
            return XCTFail("first PLI for call A must accept, got \(firstA)")
        }

        mockNow = now + 10
        let firstB = BeamioVoiceV4.admitUnsignedMediaControl(
            text: try rewritePliText(baseText, callId: callIdB, sessionId: sessionIdB, at: now + 10),
            callId: callIdB,
            sessionId: sessionIdB,
            peerFrom: peerFrom,
            active: true,
            nowMs: now + 10
        )
        guard case .accepted = firstB else {
            return XCTFail("first PLI for call B must accept, got \(firstB)")
        }

        mockNow = now + 150
        BeamioConetChatModule.voiceV4MarkEnded(callId: callIdA, sessionId: sessionIdA)

        // Call A's PLI gate was cleared by markEnded(callA), so it accepts within cooldown.
        let secondA = BeamioVoiceV4.admitUnsignedMediaControl(
            text: try rewritePliText(baseText, callId: callIdA, sessionId: sessionIdA, at: now + 200),
            callId: callIdA,
            sessionId: sessionIdA,
            peerFrom: peerFrom,
            active: true,
            nowMs: now + 200
        )
        guard case .accepted = secondA else {
            return XCTFail("call A PLI after markEnded(callA) must accept, got \(secondA)")
        }

        // Call B's PLI gate must NOT be cleared by markEnded(callA).
        let secondB = BeamioVoiceV4.admitUnsignedMediaControl(
            text: try rewritePliText(baseText, callId: callIdB, sessionId: sessionIdB, at: now + 200),
            callId: callIdB,
            sessionId: sessionIdB,
            peerFrom: peerFrom,
            active: true,
            nowMs: now + 200
        )
        if case .accepted = secondB {
            XCTFail("markEnded on call A must not clear active call B PLI gate")
        }
    }

    func testVoiceV4MarkEndedPrunesExpiredIdlePliGates() throws {
        BeamioVoiceV4CallStage.clear()
        let prevClock = BeamioVoiceV4CallStage.clockMs
        var mockNow: Int64 = 0
        BeamioVoiceV4CallStage.clockMs = { mockNow }
        defer {
            BeamioVoiceV4CallStage.clockMs = prevClock
            BeamioVoiceV4CallStage.clear()
        }

        let root = try loadRoot()
        let callIdA = try string(root, "callId")
        let sessionIdA = try string(root, "sessionId")
        let callIdB = String(repeating: "c", count: 32)
        let sessionIdB = String(repeating: "e", count: 32)
        let peerFrom = try string(root, "peerFrom")
        let now = try int64(root, "now")
        let pli = try XCTUnwrap(
            try cases(root, "positive").first { ($0["id"] as? String) == "pli" },
            "positive pli case"
        )
        let baseText = try string(pli, "text")

        mockNow = now
        let firstB = BeamioVoiceV4.admitUnsignedMediaControl(
            text: try rewritePliText(baseText, callId: callIdB, sessionId: sessionIdB, at: now),
            callId: callIdB,
            sessionId: sessionIdB,
            peerFrom: peerFrom,
            active: true,
            nowMs: now
        )
        guard case .accepted = firstB else {
            return XCTFail("initial PLI for call B must accept, got \(firstB)")
        }

        // Before TTL expires, markEnded on unrelated call A must NOT prune call B's gate.
        mockNow = now + 100
        BeamioConetChatModule.voiceV4MarkEnded(callId: callIdA, sessionId: sessionIdA)
        let stillGated = BeamioVoiceV4.admitUnsignedMediaControl(
            text: try rewritePliText(baseText, callId: callIdB, sessionId: sessionIdB, at: now + 100),
            callId: callIdB,
            sessionId: sessionIdB,
            peerFrom: peerFrom,
            active: true,
            nowMs: now + 100
        )
        if case .accepted = stillGated {
            XCTFail("unexpired call B gate must not be pruned by markEnded(callA)")
        }

        // Note stillGated touched lastTouchMs at (now + 100), so TTL expires at (now + 100) + TTL.
        mockNow = now + 100 + BeamioVoiceV4.unsignedMediaControlPliGateTtlMs
        BeamioConetChatModule.voiceV4MarkEnded(callId: callIdA, sessionId: sessionIdA)
        let afterPrune = BeamioVoiceV4.admitUnsignedMediaControl(
            text: try rewritePliText(baseText, callId: callIdB, sessionId: sessionIdB, at: now + 150),
            callId: callIdB,
            sessionId: sessionIdB,
            peerFrom: peerFrom,
            active: true,
            nowMs: now + 150
        )
        guard case .accepted = afterPrune else {
            return XCTFail("expired idle call B gate pruned by markEnded must allow fresh PLI, got \(afterPrune)")
        }
    }

    func testVoiceV4CallStageClearClearsAllPliGates() throws {
        BeamioVoiceV4CallStage.clear()
        defer { BeamioVoiceV4CallStage.clear() }
        let root = try loadRoot()
        let callIdA = try string(root, "callId")
        let sessionIdA = try string(root, "sessionId")
        let callIdB = String(repeating: "f", count: 32)
        let sessionIdB = String(repeating: "9", count: 32)
        let peerFrom = try string(root, "peerFrom")
        let now = try int64(root, "now")
        let pli = try XCTUnwrap(
            try cases(root, "positive").first { ($0["id"] as? String) == "pli" },
            "positive pli case"
        )
        let baseText = try string(pli, "text")

        for (cid, sid, t) in [(callIdA, sessionIdA, now), (callIdB, sessionIdB, now + 10)] {
            let res = BeamioVoiceV4.admitUnsignedMediaControl(
                text: try rewritePliText(baseText, callId: cid, sessionId: sid, at: t),
                callId: cid,
                sessionId: sid,
                peerFrom: peerFrom,
                active: true,
                nowMs: t
            )
            guard case .accepted = res else {
                return XCTFail("initial PLI must accept, got \(res)")
            }
        }

        for (cid, sid) in [(callIdA, sessionIdA), (callIdB, sessionIdB)] {
            let gated = BeamioVoiceV4.admitUnsignedMediaControl(
                text: try rewritePliText(baseText, callId: cid, sessionId: sid, at: now + 100),
                callId: cid,
                sessionId: sid,
                peerFrom: peerFrom,
                active: true,
                nowMs: now + 100
            )
            if case .accepted = gated {
                XCTFail("PLI within cooldown before clear() must be rate-limited")
            }
        }

        BeamioVoiceV4CallStage.clear()

        for (cid, sid) in [(callIdA, sessionIdA), (callIdB, sessionIdB)] {
            let afterClear = BeamioVoiceV4.admitUnsignedMediaControl(
                text: try rewritePliText(baseText, callId: cid, sessionId: sid, at: now + 200),
                callId: cid,
                sessionId: sid,
                peerFrom: peerFrom,
                active: true,
                nowMs: now + 200
            )
            guard case .accepted = afterClear else {
                return XCTFail("PLI after BeamioVoiceV4CallStage.clear() must accept, got \(afterClear)")
            }
        }
    }

    /// Rewrite JSON `at` so freshness checks use `atMs` (TTL tests advance wall clock
    /// far past `framePastToleranceMs`).
    private func rewritingAt(_ text: String, atMs: Int64) throws -> String {
        var obj = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any]
        )
        obj["at"] = atMs
        let data = try JSONSerialization.data(withJSONObject: obj, options: [])
        return try XCTUnwrap(String(data: data, encoding: .utf8))
    }

    func testPliGateTtlEvictsIdleCall() throws {
        let root = try loadRoot()
        let callId = try string(root, "callId")
        let sessionId = try string(root, "sessionId")
        let peerFrom = try string(root, "peerFrom")
        let now = try int64(root, "now")
        let pli = try XCTUnwrap(
            try cases(root, "positive").first { ($0["id"] as? String) == "pli" },
            "positive pli case"
        )
        let text = try string(pli, "text")
        let first = BeamioVoiceV4.admitUnsignedMediaControl(
            text: text,
            callId: callId,
            sessionId: sessionId,
            peerFrom: peerFrom,
            active: true,
            nowMs: now
        )
        guard case .accepted = first else {
            return XCTFail("first PLI must accept, got \(first)")
        }
        // Idle past TTL: prune drops the gate before admit, so a new gate accepts.
        // Refresh `at` with the advanced clock (15 min >> framePastToleranceMs).
        let later = now + BeamioVoiceV4.unsignedMediaControlPliGateTtlMs
        let freshText = try rewritingAt(text, atMs: later)
        let afterTtl = BeamioVoiceV4.admitUnsignedMediaControl(
            text: freshText,
            callId: callId,
            sessionId: sessionId,
            peerFrom: peerFrom,
            active: true,
            nowMs: later
        )
        guard case .accepted = afterTtl else {
            return XCTFail("PLI after TTL eviction must accept, got \(afterTtl)")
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
