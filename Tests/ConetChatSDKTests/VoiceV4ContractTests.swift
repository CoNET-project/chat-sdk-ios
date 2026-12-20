import XCTest
@testable import ConetChatSDK

final class VoiceV4ContractTests: XCTestCase {
    private var nodeWatch: BeamioGuardianNodeWatch!

    override func setUpWithError() throws {
        try super.setUpWithError()
        nodeWatch = VoiceV4R7RelayFixture.install(try VoiceV4R7RelayFixture.infrastructureNodes())
    }

    override func tearDown() {
        nodeWatch = nil
        super.tearDown()
    }

    private func bytes(_ hex: String) -> Data? {
        guard hex.count.isMultiple(of: 2) else { return nil }
        var result = Data()
        for index in stride(from: 0, to: hex.count, by: 2) {
            let start = hex.index(hex.startIndex, offsetBy: index)
            guard let byte = UInt8(hex[start..<hex.index(start, offsetBy: 2)], radix: 16) else { return nil }
            result.append(byte)
        }
        return result
    }
    private func fixture(_ name: String) throws -> [String: Any] {
        // Bundle.module — sim host cannot read #filePath under Downloads (sandbox Code=257).
        let parts = name.split(separator: "/").map(String.init)
        let url = try XCTUnwrap(Bundle.module.url(forResource: (parts.last! as NSString).deletingPathExtension,
            withExtension: "json", subdirectory: "voice-v4/vectors/" + parts.dropLast().joined(separator: "/")))
        return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
    }

    func testR4BuildsAndReverifiesCompleteAccept() throws {
        let wire = try fixture("wire/offer-accept.json")
        let offer = try XCTUnwrap(wire["offer"] as? [String: Any])
        let frozen = try XCTUnwrap(wire["accept"] as? [String: Any])
        let callee = try XCTUnwrap(offer["to"] as? String)
        let generation = String(repeating: "a", count: 32)
        let ev = try XCTUnwrap(frozen["ev"] as? [String: Any]).filter { $0.key != "auth" }
        let eV = try XCTUnwrap(frozen["eV"] as? [String: Any]).filter { $0.key != "auth" }
        let now: Int64 = 1_796_256_001_000
        let sign: (String) -> String? = {
            BeamioNativeEthSigner.signEip191(privateKeyHex: String(repeating: "22", count: 32), message: $0)
        }
        let verifier = VoiceV4R7RelayFixture.verifier(nodeWatch, sign: sign, admitsAccept: { _, _ in true })
        let made = verifier.buildVerifiedAccept(offer: offer, ev: ev, eV: eV,
            callee: callee, generation: generation, currentGeneration: { generation },
            createdAt: now, nowMs: now)
        let accept = try XCTUnwrap(try made.get())
        XCTAssertTrue(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyAccept(accept, offer: offer,
            recipient: offer["from"] as! String, nowMs: now))
        for role in ["ev", "eV"] {
            let channel = try XCTUnwrap(accept[role] as? [String: Any])
            XCTAssertEqual(Set(channel.keys).subtracting(["auth"]),
                           Set(["sid", "key", "temp", "tempPgpArmor", "tempPgpFpr", "wk", "relayArmor"]))
            XCTAssertNotNil(channel["relayArmor"] as? String)
        }
        XCTAssertEqual(BeamioVoiceV4.acceptCanonical(accept, offer: offer),
                       BeamioVoiceV4.acceptCanonical(frozen, offer: offer))

        var duplicateSid = eV
        duplicateSid["sid"] = ev["sid"]
        let collision = verifier.buildVerifiedAccept(offer: offer, ev: ev, eV: duplicateSid,
            callee: callee, generation: generation, currentGeneration: { generation },
            createdAt: now, nowMs: now)
        if case .failure(.invalidChannels) = collision {} else { XCTFail("duplicate sid accepted") }

        var stale = generation
        let rejected = verifier.buildVerifiedAccept(offer: offer, ev: ev, eV: eV,
            callee: callee, generation: generation, currentGeneration: { stale },
            createdAt: now, nowMs: now)
        XCTAssertNoThrow(try rejected.get())
        stale = String(repeating: "b", count: 32)
        let old = verifier.buildVerifiedAccept(offer: offer, ev: ev, eV: eV,
            callee: callee, generation: generation, currentGeneration: { stale },
            createdAt: now, nowMs: now)
        if case .failure(.staleGeneration) = old {} else { XCTFail("old generation accepted") }
        stale = generation
        var signCount = 0
        let lateVerifier = VoiceV4R7RelayFixture.verifier(nodeWatch, sign: { message in
            signCount += 1
            stale = String(repeating: "c", count: 32)
            return sign(message)
        }, admitsAccept: { _, _ in true })
        let late = lateVerifier.buildVerifiedAccept(offer: offer, ev: ev, eV: eV,
            callee: callee, generation: generation, currentGeneration: { stale },
            createdAt: now, nowMs: now)
        if case .failure(.staleGeneration) = late {} else { XCTFail("generation changed during signing") }
        XCTAssertEqual(signCount, 1)
    }

    func testR4BuilderRejectsAcceptWithoutCallerAdmission() throws {
        BeamioCallerKeyJudge.forgetVerdicts()
        defer { BeamioCallerKeyJudge.forgetVerdicts() }
        let wire = try fixture("wire/offer-accept.json")
        let frozen = try XCTUnwrap(wire["accept"] as? [String: Any])
        let offer = try XCTUnwrap(wire["offer"] as? [String: Any])
        let callee = try XCTUnwrap(offer["to"] as? String)
        let ev = try XCTUnwrap(frozen["ev"] as? [String: Any]).filter { $0.key != "auth" }
        let eV = try XCTUnwrap(frozen["eV"] as? [String: Any]).filter { $0.key != "auth" }
        let generation = String(repeating: "a", count: 32)
        let verifier = VoiceV4R7RelayFixture.verifier(nodeWatch, admitsAccept: { localEoa, offer in
            BeamioCallerKeyJudge.admitsAccept(localEoa: localEoa, offer: offer)
        })

        let result = verifier.buildVerifiedAccept(offer: offer, ev: ev, eV: eV,
            callee: callee, generation: generation, currentGeneration: { generation },
            createdAt: 1_796_256_001_000, nowMs: 1_796_256_001_000)

        guard case .failure(.invalidOffer) = result else { return XCTFail("accept without a kept passing caller verdict must be refused") }
    }

    func testR4ReceivedAcceptUsesOriginalOfferAndLiveGeneration() throws {
        let wire = try fixture("wire/offer-accept.json")
        let bridge = try fixture("lifecycle/native-bridge-r4.json")
        let original = try XCTUnwrap(wire["offer"] as? [String: Any])
        let accept = try XCTUnwrap(wire["accept"] as? [String: Any])
        let generation = try XCTUnwrap(bridge["generation"] as? String)
        let local = try XCTUnwrap(original["from"] as? String)
        XCTAssertEqual(BeamioVoiceV4.offerSignatureSHA256(original),
            ((bridge["acceptReady"] as? [String: Any])?["payload"] as? [String: Any])?["offerSigSha256"] as? String)
        func check(_ bridged: [String: Any], _ accepted: [String: Any], _ active: String) -> Bool {
            VoiceV4R7RelayFixture.verifier(nodeWatch).verifyReceivedAccept(originalOffer: original, bridgedOffer: bridged,
                accept: accepted, localEoa: local, generation: generation,
                currentGeneration: { active }, nowMs: 1_796_256_001_000)
        }
        XCTAssertTrue(check(original, accept, generation))
        var changed = original
        changed["codec"] = "other"
        XCTAssertFalse(check(changed, accept, generation))
        XCTAssertFalse(check(original, accept, String(repeating: "f", count: 32)))
        changed = accept
        changed.removeValue(forKey: "eV")
        XCTAssertFalse(check(original, changed, generation))
        changed = accept
        changed["sig"] = "0x" + String(repeating: "0", count: 130)
        XCTAssertFalse(check(original, changed, generation))
    }

    func testR3UnlockPhaseFixtureKeepsExternalClosedSet() throws {
        let vector = try fixture("lifecycle/route-unlock.json")
        XCTAssertEqual(vector["unlockPhase"] as? [String], ["load", "input"])
        let cases = try XCTUnwrap(vector["cases"] as? [[String: Any]])
        func item(_ id: String) throws -> [String: Any] {
            try XCTUnwrap(cases.first { $0["id"] as? String == id })
        }
        let cold = try item("cold-unlock")
        XCTAssertEqual((cold["event"] as? [String: Any])?["phase"] as? String, "load")
        XCTAssertEqual((cold["shown"] as? [String: Any])?["type"] as? String, "incomingCallUnlockShown")
        XCTAssertEqual((cold["shown"] as? [String: Any])?["callId"] as? String,
                       (cold["event"] as? [String: Any])?["callId"] as? String)
        let steps = try XCTUnwrap(cold["steps"] as? [String])
        XCTAssertLessThan(try XCTUnwrap(steps.firstIndex(of: "same bound account/call/session/generation input becomes operable")),
                          try XCTUnwrap(steps.firstIndex(of: "send incomingCallUnlockShown once")))
        XCTAssertLessThan(try XCTUnwrap(steps.firstIndex(of: "matching ack success")),
                          try XCTUnwrap(steps.firstIndex(of: "authorize")))
        XCTAssertEqual((try item("input-already-shown")["event"] as? [String: Any])?["phase"] as? String, "input")
        XCTAssertEqual((try item("invalid-awaiting-unlock")["event"] as? [String: Any])?["phase"] as? String, "awaiting_unlock")
        XCTAssertEqual((try item("expired-unlock")["event"] as? [String: Any])?["remainingMs"] as? Int, 0)
    }

    func testR3HeaderWindowBoundariesForMediaAndSharedControlGate() throws {
        let vector = try fixture("lifecycle/cvc2-header.json")
        let replay = try XCTUnwrap(vector["replayWindow"] as? [String: Any])
        XCTAssertEqual(replay["positions"] as? Int, Int(BeamioVoiceV4.MediaReplayWindow.positions))
        let cases = try XCTUnwrap(replay["cases"] as? [[String: Any]])
        XCTAssertEqual(cases.count, 10)
        let call = String(repeating: "a1", count: 16)
        let session = String(repeating: "b2", count: 16)
        let sid = String(repeating: "3", count: 32)
        let peer = "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"
        for item in cases {
            let id = try XCTUnwrap(item["id"] as? String)
            let accepted = try XCTUnwrap(item["accepted"] as? [UInt32])
            let candidate = try XCTUnwrap(item["candidate"] as? UInt32)
            let expected = (item["expect"] as? String)?.hasPrefix("accept") == true
            let media = BeamioVoiceV4.MediaReplayWindow()
            let gate = BeamioVoiceV4.FrameSequence(callId: call, sessionId: session,
                peer: peer, channelSid: sid, direction: "incoming")
            let controlGate = BeamioVoiceV4.FrameSequence(callId: call, sessionId: session,
                peer: peer, channelSid: sid, direction: "incoming")
            func decoded(_ sequence: UInt32, sid value: String = sid) -> BeamioVoiceV4.DecodedCVC2 {
                BeamioVoiceV4.DecodedCVC2(sid: value, channel: "ev", kind: 0, role: 0,
                                          sequence: sequence, captureMs: 0, payload: Data())
            }
            for sequence in accepted {
                XCTAssertTrue(media.admit(sequence), "setup: \(id)")
                XCTAssertTrue(gate.admitDecodedMedia(decoded(sequence)), "setup: \(id)")
                XCTAssertTrue(controlGate.admitDecodedMedia(decoded(sequence)), "setup control: \(id)")
            }
            var body: [String: Any] = ["type": "voice_channel_ready_v3", "callId": call,
                                       "sessionId": session, "from": peer,
                                       "at": 1_796_256_002_000, "seq": 1,
                                       "voiceRelay": "EEE5F14679F8B461", "videoRelay": "B9E7CF24948FDA17"]
            body["sig"] = try XCTUnwrap(BeamioNativeEthSigner.signEip191(
                privateKeyHex: String(repeating: "11", count: 32),
                message: try XCTUnwrap(BeamioVoiceV4.frameCanonical(body))))
            func control(_ sequence: UInt32, validSignature: Bool = true) throws -> BeamioVoiceV4.DecodedCVC2 {
                var payload = body
                if !validSignature { payload["sig"] = "0x" + String(repeating: "0", count: 130) }
                return BeamioVoiceV4.DecodedCVC2(sid: sid, channel: "ev", kind: 2, role: 0,
                    sequence: sequence, captureMs: 0, payload: try JSONSerialization.data(withJSONObject: payload))
            }
            if id == "invalid-high-no-advance" {
                XCTAssertFalse(gate.admitDecodedMedia(decoded(candidate, sid: String(repeating: "4", count: 32))), id)
                XCTAssertNil(controlGate.admitDecodedControl(try control(candidate, validSignature: false),
                    channelSid: sid, direction: "incoming", nowMs: 1_796_256_002_001), id)
                let old = try XCTUnwrap(item["thenCandidate"] as? UInt32)
                XCTAssertTrue(media.admit(old), id)
                XCTAssertTrue(gate.admitDecodedMedia(decoded(old)), id)
                XCTAssertEqual(controlGate.admitDecodedControl(try control(old), channelSid: sid,
                    direction: "incoming", nowMs: 1_796_256_002_001), .ready, id)
            } else {
                XCTAssertEqual(media.admit(candidate), expected, id)
                XCTAssertEqual(gate.admitDecodedMedia(decoded(candidate)), expected, id)
                XCTAssertEqual(controlGate.admitDecodedControl(try control(candidate), channelSid: sid,
                    direction: "incoming", nowMs: 1_796_256_002_001), expected ? .ready : nil, id)
            }
        }
    }

    func testOfferAcceptAndCanonicalVectors() throws {
        let wire = try fixture("wire/offer-accept.json")
        let crypto = try fixture("crypto/canonical.json")
        let offer = try XCTUnwrap(wire["offer"] as? [String: Any])
        let accept = try XCTUnwrap(wire["accept"] as? [String: Any])
        let auth = try XCTUnwrap(crypto["auth"] as? [String: [String: Any]])
        for role in ["cv", "cV", "ev", "eV"] {
            let channel = try XCTUnwrap((role.hasPrefix("c") ? offer : accept)[role] as? [String: Any])
            XCTAssertEqual(BeamioVoiceV4.authCanonical(callId: offer["callId"] as! String,
                sessionId: offer["sessionId"] as! String, role: role, channel: channel), auth[role]?["canonical"] as? String)
        }
        XCTAssertEqual(BeamioVoiceV4.offerCanonical(offer), (crypto["offer"] as? [String: Any])?["canonical"] as? String)
        XCTAssertEqual(BeamioVoiceV4.acceptCanonical(accept, offer: offer), (crypto["accept"] as? [String: Any])?["canonical"] as? String)
        XCTAssertTrue(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyOffer(offer, recipient: offer["to"] as! String, nowMs: 1_796_256_000_000))
        XCTAssertTrue(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyAccept(accept, offer: offer, recipient: offer["from"] as! String, nowMs: 1_796_256_001_000))
    }

    func testWireMutationsFailClosed() throws {
        let wire = try fixture("wire/offer-accept.json")
        let offer = try XCTUnwrap(wire["offer"] as? [String: Any])
        let accept = try XCTUnwrap(wire["accept"] as? [String: Any])
        let recipient = offer["to"] as! String
        func rejected(_ mutate: (inout [String: Any]) -> Void) {
            var candidate = offer; mutate(&candidate)
            XCTAssertFalse(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyOffer(candidate, recipient: recipient, nowMs: 1_796_256_000_000))
        }
        rejected { $0.removeValue(forKey: "proto") }
        rejected { $0["proto"] = 3 }
        rejected { $0["callerPgp"] = "legacy" }
        rejected { $0["timestamp"] = 1_796_256_000_001 }
        rejected { $0["createdAt"] = "1796256000000" }
        rejected { $0["callId"] = String(repeating: "A", count: 32) }
        rejected { var c = $0["cv"] as! [String: Any]; c["tk"] = "legacy"; $0["cv"] = c }
        rejected { var c = $0["cv"] as! [String: Any]; c["key"] = "00"; $0["cv"] = c }
        rejected { var c = $0["cv"] as! [String: Any]; c["tempPgpFpr"] = String(repeating: "0", count: 40); $0["cv"] = c }
        rejected { var c = $0["cv"] as! [String: Any]; var a = c["auth"] as! [String: Any]; a["tempPgpFpr"] = "x"; c["auth"] = a; $0["cv"] = c }
        var wrong = accept; wrong["payer"] = recipient
        XCTAssertFalse(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyAccept(wrong, offer: offer, recipient: offer["from"] as! String, nowMs: 1_796_256_001_000))
        wrong = accept
        var eV = wrong["eV"] as! [String: Any]
        eV["sid"] = (wrong["ev"] as! [String: Any])["sid"]
        wrong["eV"] = eV
        XCTAssertFalse(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyAccept(wrong, offer: offer, recipient: offer["from"] as! String, nowMs: 1_796_256_001_000))
    }

    func testMailboxGuardUsesV4SchemaAndLimit() throws {
        let wire = try fixture("wire/offer-accept.json")
        let offer = try XCTUnwrap(wire["offer"] as? [String: Any])
        let valid = String(data: try JSONSerialization.data(withJSONObject: offer), encoding: .utf8)!
        XCTAssertFalse(BeamioVoiceMailboxGuard.refusesChatText(valid))
        // Name-only Guard: proto 3 still carries an allowed type name, so discard keeps it; verifyOffer refuses shape.
        var old = offer; old["proto"] = 3
        let oldText = String(data: try JSONSerialization.data(withJSONObject: old), encoding: .utf8)!
        XCTAssertFalse(BeamioVoiceMailboxGuard.refusesChatText(oldText))
        XCTAssertFalse(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyOffer(old, recipient: offer["to"] as! String, nowMs: 1_796_256_001_000))
        var oversized = offer; oversized["codec"] = String(repeating: "a", count: 16_385)
        XCTAssertTrue(BeamioVoiceMailboxGuard.refusesChatText(String(data: try JSONSerialization.data(withJSONObject: oversized), encoding: .utf8)!))
    }

    func testFrameReplayAndImmediateEnd() throws {
        let crypto = try fixture("crypto/canonical.json")
        let frameVector = try XCTUnwrap(crypto["endFrame"] as? [String: Any])
        let canonical = try XCTUnwrap(frameVector["canonical"] as? String)
        let sig = try XCTUnwrap(frameVector["sig"] as? String)
        let peer = try XCTUnwrap(frameVector["recovered"] as? String)
        var frame: [String: Any] = [:]
        for line in canonical.split(separator: "\n").dropFirst() {
            let pair = line.split(separator: ":", maxSplits: 1).map(String.init)
            frame[pair[0]] = ["at", "seq"].contains(pair[0]) ? Int(pair[1])! as Any : pair[1] as Any
        }
        frame["sig"] = sig
        let sid = String(repeating: "1", count: 32)
        let state = BeamioVoiceV4.FrameSequence(callId: frame["callId"] as! String,
            sessionId: frame["sessionId"] as! String, peer: peer, channelSid: sid, direction: "incoming")
        XCTAssertFalse(state.admit(frame, channelSid: sid, direction: "incoming", nowMs: 1_796_256_062_001))
        XCTAssertFalse(state.admit(frame, channelSid: sid, direction: "incoming", nowMs: 1_796_255_996_999))
        XCTAssertFalse(state.admit(frame, channelSid: sid, direction: "outgoing", nowMs: 1_796_256_002_000))
        XCTAssertFalse(state.admit(frame, channelSid: String(repeating: "2", count: 32), direction: "incoming", nowMs: 1_796_256_002_000))
        XCTAssertTrue(state.admit(frame, channelSid: sid, direction: "incoming", nowMs: 1_796_256_002_000))
        XCTAssertFalse(state.admit(frame, channelSid: sid, direction: "incoming", nowMs: 1_796_256_002_000))
        var high = frame; high["seq"] = 999_999
        XCTAssertFalse(state.admit(high, channelSid: sid, direction: "incoming", nowMs: 1_796_256_002_000))
        var next = frame; next["seq"] = 2
        let nextCanonical = try XCTUnwrap(BeamioVoiceV4.frameCanonical(next))
        next["sig"] = try XCTUnwrap(BeamioNativeEthSigner.signEip191(
            privateKeyHex: String(repeating: "11", count: 32), message: nextCanonical))
        XCTAssertFalse(state.admit(next, channelSid: sid, direction: "incoming", nowMs: 1_796_256_002_000))
    }

    func testR2ControlAtWindowIncludesBothBoundariesAndDoesNotAdvanceOnInvalidHighSeq() throws {
        let vector = try fixture("crypto/at-window.json")
        let cases = try XCTUnwrap(vector["cases"] as? [[String: Any]])
        let call = String(repeating: "a1", count: 16)
        let session = String(repeating: "b2", count: 16)
        let sid = String(repeating: "3", count: 32)
        let peer = "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"
        for item in cases {
            guard let canonical = item["canonical"] as? String, let sig = item["sig"] as? String,
                  let now = item["now"] as? Int64, let id = item["id"] as? String else { continue }
            var frame: [String: Any] = ["type": "voice_end_v1", "callId": call, "sessionId": session,
                                        "from": peer, "at": item["at"]!, "seq": 1, "sig": sig]
            XCTAssertEqual(BeamioVoiceV4.frameCanonical(frame), canonical, id)
            let gate = BeamioVoiceV4.FrameSequence(callId: call, sessionId: session,
                peer: peer, channelSid: sid, direction: "incoming")
            guard ["accept", "discard"].contains(item["expect"] as? String ?? "") else { continue }
            let expected = item["expect"] as? String == "accept"
            XCTAssertEqual(gate.admit(frame, channelSid: sid, direction: "incoming", nowMs: now), expected, id)
            if expected { XCTAssertFalse(gate.admit(frame, channelSid: sid, direction: "incoming", nowMs: now), id) }
            frame["seq"] = 999_999
        }
        let highCase = try XCTUnwrap(cases.first { $0["id"] as? String == "invalid-high-seq" })
        let gate = BeamioVoiceV4.FrameSequence(callId: call, sessionId: session,
            peer: peer, channelSid: sid, direction: "incoming")
        let high = try XCTUnwrap(highCase["high"] as? [String: Any])
        let next = try XCTUnwrap(highCase["next"] as? [String: Any])
        let now = try XCTUnwrap(highCase["now"] as? Int64)
        func frame(_ item: [String: Any]) -> [String: Any] {
            ["type": "voice_end_v1", "callId": call, "sessionId": session, "from": peer,
             "at": highCase["at"]!, "seq": item["seq"]!, "sig": item["sig"]!]
        }
        XCTAssertFalse(gate.admit(frame(high), channelSid: sid, direction: "incoming", nowMs: now))
        XCTAssertTrue(gate.admit(frame(next), channelSid: sid, direction: "incoming", nowMs: now))
    }

    func testReadyThenAuthenticatedEndIsTerminalOnce() throws {
        let call = String(repeating: "a1", count: 16)
        let session = String(repeating: "b2", count: 16)
        let sid = String(repeating: "3", count: 32)
        let peer = "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"
        let gate = BeamioVoiceV4.FrameSequence(callId: call, sessionId: session,
            peer: peer, channelSid: sid, direction: "incoming")
        func signedFrame(_ type: String, _ seq: Int) throws -> [String: Any] {
            var frame: [String: Any] = ["type": type, "callId": call, "sessionId": session,
                                         "from": peer, "at": 1_796_256_002_000, "seq": seq]
            if type == "voice_channel_ready_v3" {
                frame["voiceRelay"] = "EEE5F14679F8B461"
                frame["videoRelay"] = "B9E7CF24948FDA17"
            }
            frame["sig"] = try XCTUnwrap(BeamioNativeEthSigner.signEip191(
                privateKeyHex: String(repeating: "11", count: 32), message: try XCTUnwrap(BeamioVoiceV4.frameCanonical(frame))))
            return frame
        }
        let ready = try signedFrame("voice_channel_ready_v3", 1)
        let end = try signedFrame("voice_end_v1", 2)
        let laterEnd = try signedFrame("voice_end_v1", 3)
        XCTAssertEqual(gate.admitControl(ready, channelSid: sid, direction: "incoming", nowMs: 1_796_256_002_001), .ready)
        XCTAssertNil(gate.admitControl(ready, channelSid: sid, direction: "incoming", nowMs: 1_796_256_002_001))
        XCTAssertEqual(gate.admitControl(end, channelSid: sid, direction: "incoming", nowMs: 1_796_256_002_001), .end)
        XCTAssertNil(gate.admitControl(laterEnd, channelSid: sid, direction: "incoming", nowMs: 1_796_256_002_001))
    }

    func testDecodedControlCommitsHeaderAndSignatureSequencesTogether() throws {
        let call = String(repeating: "a1", count: 16)
        let session = String(repeating: "b2", count: 16)
        let sid = String(repeating: "3", count: 32)
        let peer = "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"
        let gate = BeamioVoiceV4.FrameSequence(callId: call, sessionId: session,
            peer: peer, channelSid: sid, direction: "incoming")
        func packet(_ type: String, controlSeq: Int, headerSeq: UInt32, validSignature: Bool) throws -> BeamioVoiceV4.DecodedCVC2 {
            var body: [String: Any] = ["type": type, "callId": call, "sessionId": session,
                                       "from": peer, "at": 1_796_256_002_000, "seq": controlSeq]
            if type == "voice_channel_ready_v3" {
                body["voiceRelay"] = "EEE5F14679F8B461"
                body["videoRelay"] = "B9E7CF24948FDA17"
            }
            body["sig"] = validSignature ? try XCTUnwrap(BeamioNativeEthSigner.signEip191(
                privateKeyHex: String(repeating: "11", count: 32), message: try XCTUnwrap(BeamioVoiceV4.frameCanonical(body)))) :
                "0x" + String(repeating: "0", count: 130)
            return BeamioVoiceV4.DecodedCVC2(sid: sid, channel: "ev", kind: 2, role: 0, sequence: headerSeq, captureMs: 0,
                payload: try JSONSerialization.data(withJSONObject: body))
        }
        let badReady = try packet("voice_channel_ready_v3", controlSeq: 1, headerSeq: 0, validSignature: false)
        let ready = try packet("voice_channel_ready_v3", controlSeq: 1, headerSeq: 0, validSignature: true)
        let wrongSidReady = BeamioVoiceV4.DecodedCVC2(sid: String(repeating: "4", count: 32), channel: "eV",
            kind: ready.kind, role: ready.role, sequence: ready.sequence, captureMs: ready.captureMs, payload: ready.payload)
        let repeatedHeader = try packet("voice_end_v1", controlSeq: 2, headerSeq: 0, validSignature: true)
        let end = try packet("voice_end_v1", controlSeq: 2, headerSeq: 1, validSignature: true)
        XCTAssertNil(gate.admitDecodedControl(badReady, channelSid: sid, direction: "incoming", nowMs: 1_796_256_002_001))
        XCTAssertNil(gate.admitDecodedControl(wrongSidReady, channelSid: sid, direction: "incoming", nowMs: 1_796_256_002_001))
        XCTAssertEqual(gate.admitDecodedControl(ready, channelSid: sid, direction: "incoming", nowMs: 1_796_256_002_001), .ready)
        XCTAssertNil(gate.admitDecodedControl(repeatedHeader, channelSid: sid, direction: "incoming", nowMs: 1_796_256_002_001))
        XCTAssertEqual(gate.admitDecodedControl(end, channelSid: sid, direction: "incoming", nowMs: 1_796_256_002_001), .end)
        XCTAssertNil(gate.admitDecodedControl(end, channelSid: sid, direction: "incoming", nowMs: 1_796_256_002_001))
    }

    func testR2CVC2LiteralDecodingAndMutations() throws {
        let wire = try fixture("wire/offer-accept.json")
        let offer = try XCTUnwrap(wire["offer"] as? [String: Any])
        let accept = try XCTUnwrap(wire["accept"] as? [String: Any])
        let vector = try fixture("lifecycle/cvc2-bytes.json")
        let cases = try XCTUnwrap(vector["cases"] as? [[String: Any]])
        XCTAssertEqual(cases.count, 7)
        for item in cases {
            let role = try XCTUnwrap(item["channel"] as? String)
            let channel = try XCTUnwrap((role.hasPrefix("c") ? offer : accept)[role] as? [String: Any])
            let literal = try XCTUnwrap(bytes(try XCTUnwrap(item["literalHex"] as? String)))
            let decoded = BeamioVoiceV4.decodeCVC2(literal: literal,
                sid: channel["sid"] as! String, keyBase64: channel["key"] as! String,
                wkBase64: channel["wk"] as! String, channel: role)
            XCTAssertEqual(decoded?.payload, try XCTUnwrap(bytes(try XCTUnwrap(item["payloadHex"] as? String))), item["id"] as? String ?? "")
            XCTAssertEqual(decoded?.sid, channel["sid"] as? String)
            XCTAssertEqual(decoded?.channel, role)
            XCTAssertEqual(decoded?.sequence, UInt32(item["seq"] as! Int), item["id"] as? String ?? "")
            XCTAssertEqual(decoded?.kind, UInt8(item["kind"] as! Int), item["id"] as? String ?? "")
        }
        let malformed = try XCTUnwrap(vector["malformed"] as? [[String: Any]])
        XCTAssertEqual(malformed.count, 13)
        for item in malformed {
            let role = item["from"] as? String ?? "caller-audio-to-ev"
            guard let source = cases.first(where: { $0["id"] as? String == role }),
                  let channelRole = source["channel"] as? String,
                  let channel = (channelRole.hasPrefix("c") ? offer : accept)[channelRole] as? [String: Any],
                  let literalHex = item["literalHex"] as? String,
                  let literal = bytes(literalHex) else { XCTFail("malformed vector missing fields"); continue }
            XCTAssertNil(BeamioVoiceV4.decodeCVC2(literal: literal, sid: channel["sid"] as! String,
                keyBase64: channel["key"] as! String, wkBase64: channel["wk"] as! String,
                channel: channelRole), item["id"] as? String ?? "")
        }
        let sse = try XCTUnwrap(vector["sse"] as? [String: Any])
        let line = try XCTUnwrap(sse["line"] as? String)
        let body = try XCTUnwrap(line.split(separator: "\n").first { $0.hasPrefix("data:") })
        let payload = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(body.dropFirst(5).utf8)) as? [String: String])
        XCTAssertEqual(payload["t"], "c")
        XCTAssertEqual(Data(base64Encoded: try XCTUnwrap(payload["d"])), bytes(try XCTUnwrap(sse["decodedBlobHex"] as? String)))
    }

    func testRelayBlobFourChannelsAndBindingFailures() throws {
        let wire = try fixture("wire/offer-accept.json")
        let vector = try fixture("lifecycle/cvc2-bytes.json")
        let cases = try XCTUnwrap(vector["cases"] as? [[String: Any]])
        for role in ["cv", "cV", "ev", "eV"] {
            let owner = try XCTUnwrap(wire[role.hasPrefix("c") ? "offer" : "accept"] as? [String: Any])
            let channel = try XCTUnwrap(owner[role] as? [String: Any])
            let sid = try XCTUnwrap(channel["sid"] as? String)
            let key = try XCTUnwrap(channel["key"] as? String)
            let item = try XCTUnwrap(cases.first { $0["channel"] as? String == role })
            let literal = try XCTUnwrap(bytes(try XCTUnwrap(item["literalHex"] as? String)))
            let blob = literal.subdata(in: 36..<literal.count)
            let decoded = BeamioVoiceV4.decodeRelayBlob(blob: blob, sid: sid,
                keyBase64: key, channel: role)
            XCTAssertEqual(decoded?.sid, sid, role)
            XCTAssertEqual(decoded?.channel, role, role)
            XCTAssertEqual(decoded?.payload, try XCTUnwrap(bytes(try XCTUnwrap(item["payloadHex"] as? String))), role)
            XCTAssertNil(BeamioVoiceV4.decodeRelayBlob(blob: blob, sid: String(repeating: "f", count: 32),
                keyBase64: key, channel: role), "wrong sid: \(role)")
            XCTAssertNil(BeamioVoiceV4.decodeRelayBlob(blob: blob, sid: sid,
                keyBase64: Data(repeating: 0, count: 32).base64EncodedString(), channel: role), "wrong key: \(role)")
            XCTAssertNil(BeamioVoiceV4.decodeRelayBlob(blob: blob, sid: sid,
                keyBase64: key, channel: role == "cv" ? "cV" : "cv"), "wrong channel: \(role)")
            var corrupted = blob
            corrupted[corrupted.count - 1] ^= 1
            XCTAssertNil(BeamioVoiceV4.decodeRelayBlob(blob: corrupted, sid: sid,
                keyBase64: key, channel: role), "corrupted tag: \(role)")
            XCTAssertNil(BeamioVoiceV4.decodeRelayBlob(blob: blob.dropLast(), sid: sid,
                keyBase64: key, channel: role), "short blob: \(role)")
        }
    }

    func testEphemeralLimitsAndHelloCapability() throws {
        let sid = String(repeating: "a", count: 32)
        BeamioVoiceEphemeral.forget(sid: sid)
        XCTAssertEqual(BeamioVoiceEphemeral.tempSig(sid: sid, text: "x").failureValue, .unknownSid)
        XCTAssertEqual(BeamioVoiceEphemeral.tempSig(sid: sid, text: String(repeating: "x", count: 4097)).failureValue, .badRequest)
        XCTAssertTrue(BeamioConetChatProtocol.capabilities.contains("voiceCallV4"))
        XCTAssertEqual(BeamioConetChatProtocol.capabilities.filter { $0 == "voiceCallV4" }.count, 1)
        let hello = try fixture("hello/capability.json")
        let platforms = try XCTUnwrap(hello["platforms"] as? [String: Any])
        let ios = try XCTUnwrap(platforms["ios"] as? [String: Any])
        let release = try XCTUnwrap(ios["release"] as? [String])
        // Release hello pin matches the product table exactly (24 items; shell.chat.local-first.v1 removed). Full-table equality, not a prefix check.
        XCTAssertEqual(BeamioConetChatProtocol.capabilities, release)
        XCTAssertEqual(release.count, 24)
        XCTAssertFalse(release.contains("shell.chat.local-first.v1"))
        XCTAssertFalse(BeamioConetChatProtocol.capabilities.contains("shell.chat.local-first.v1"))
    }

    func testCryptoNegativeVectorMutations() throws {
        let wire = try fixture("wire/offer-accept.json")
        let negative = try fixture("crypto/negative.json")
        let offer = try XCTUnwrap(wire["offer"] as? [String: Any])
        let accept = try XCTUnwrap(wire["accept"] as? [String: Any])
        XCTAssertEqual((negative["cases"] as? [[String: Any]])?.count, 22)
        let recipient = offer["to"] as! String
        func badOffer(_ mutate: (inout [String: Any]) -> Void, now: Int64 = 1_796_256_000_000) {
            var candidate = offer; mutate(&candidate)
            XCTAssertFalse(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyOffer(candidate, recipient: recipient, nowMs: now))
        }
        badOffer { var cv = $0["cv"] as! [String: Any]; cv["auth"] = ($0["cV"] as! [String: Any])["auth"]; $0["cv"] = cv }
        badOffer { var cv = $0["cv"] as! [String: Any]; var auth = cv["auth"] as! [String: Any]; auth["from"] = recipient; cv["auth"] = auth; $0["cv"] = cv }
        XCTAssertFalse(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyOffer(offer, recipient: recipient, nowMs: 1_796_256_900_001))
        badOffer { var cv = $0["cv"] as! [String: Any]; var auth = cv["auth"] as! [String: Any]; auth["validUntil"] = 1_796_256_900_001; cv["auth"] = auth; $0["cv"] = cv }
        badOffer { var cv = $0["cv"] as! [String: Any]; cv["tempPgpArmor"] = ($0["cV"] as! [String: Any])["tempPgpArmor"]; $0["cv"] = cv }
        badOffer { var cv = $0["cv"] as! [String: Any]; cv["key"] = ($0["cV"] as! [String: Any])["key"]; $0["cv"] = cv }
        badOffer { $0["to"] = $0["from"] }
        var bad = accept
        var eV = bad["eV"] as! [String: Any]
        eV.removeValue(forKey: "relayArmor")
        bad["eV"] = eV
        XCTAssertFalse(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyAccept(bad, offer: offer, recipient: offer["from"] as! String, nowMs: 1_796_256_001_000))
    }

    func testPgpCrossLanguagePublicVectorsAndMediaHeader() throws {
        let pgp = try fixture("ephemeral/pgp-cross-language.json")
        let cases = try XCTUnwrap(pgp["cases"] as? [[String: Any]])
        XCTAssertEqual(cases.count, 4)
        for item in cases {
            let publicKey = try XCTUnwrap(item["publicKey"] as? String)
            let fingerprint = try XCTUnwrap(item["fingerprint"] as? String)
            let armor = try XCTUnwrap(item["armor"] as? String)
            XCTAssertEqual(BeamioVoiceEphemeral.fingerprint(armor: publicKey), fingerprint)
            XCTAssertEqual(BeamioPGPInbound.scan(armor: armor)?.recipientKeyIDs.count, 1)
            if BeamioPGPNative.available {
                let privateKey = try XCTUnwrap(item["privateKey"] as? String)
                let plain = try XCTUnwrap(item["plaintext"] as? String)
                XCTAssertEqual(BeamioPGPNative.decryptArmoredText(privateArmor: privateKey, armoredMessage: armor), .plain(Data(plain.utf8)))
                let encrypted = try BeamioVoiceEphemeral.encryptInner(plaintext: plain, peerArmor: publicKey, peerFingerprint: fingerprint).get()
                XCTAssertEqual(BeamioPGPNative.decryptArmoredText(privateArmor: privateKey, armoredMessage: encrypted), .plain(Data(plain.utf8)))
            }
        }
        let cvc = try fixture("lifecycle/cvc2-header.json")
        let rows = try XCTUnwrap(cvc["cases"] as? [[String: Any]])
        let window = BeamioVoiceV4.MediaReplayWindow()
        for (index, item) in rows.enumerated() {
            let hex = item["headerHex"] as! String
            let bytes = stride(from: 0, to: hex.count, by: 2).map { i -> UInt8 in
                let start = hex.index(hex.startIndex, offsetBy: i)
                return UInt8(hex[start..<hex.index(start, offsetBy: 2)], radix: 16)!
            }
            let seq = BeamioVoiceV4.mediaSequence(decrypted: bytes)
            if index == 4 { XCTAssertNil(seq); continue }
            XCTAssertEqual(seq, UInt32(item["seq"] as! Int))
            XCTAssertEqual(window.admit(try XCTUnwrap(seq)), index != 2)
        }
    }

    func testHelloUsesRunningHostVersionAndFailsClosedWhenMalformed() throws {
        let vector = try fixture("hello/capability.json")
        let cases = try XCTUnwrap(vector["cases"] as? [[String: Any]])
        let caps = try XCTUnwrap(BeamioConetChatProtocol.helloResult()["capabilities"] as? [String])
        XCTAssertTrue(caps.contains("voiceCallV4"))
        // Fail-closed nativeApp parsing (Bundle.main is read only through nativeApp(info:); no hostInfoOverride seam).
        for item in cases where (item["nativeApp"] as? [String: String])?["platform"] == "ios" {
            let app = item["nativeApp"] as! [String: String]
            let version = app["version"] ?? ""
            let build = app["build"] ?? ""
            let parsed = BeamioConetChatProtocol.nativeApp(info: [
                "CFBundleShortVersionString": version,
                "CFBundleVersion": build,
            ])
            if version.hasPrefix("v") {
                XCTAssertNil(parsed, version)
            } else {
                XCTAssertEqual(parsed, ["platform": "ios", "version": version, "build": build])
            }
        }
        XCTAssertNil(BeamioConetChatProtocol.nativeApp(info: [
            "CFBundleShortVersionString": "v1.0.0",
            "CFBundleVersion": "1",
        ]))
        XCTAssertNil(BeamioConetChatProtocol.nativeApp(info: [
            "CFBundleShortVersionString": "1.0.0",
            "CFBundleVersion": "build-1",
        ]))
    }

    func testFourPreparedChannelSecretsAreIndependent() throws {
        let sids = ["1", "2", "3", "4"].map { String(repeating: $0, count: 32) }
        defer { sids.forEach { BeamioVoiceEphemeral.forget(sid: $0) } }
        let channels = try sids.map { try BeamioVoiceEphemeral.prepare(role: "caller", sid: $0, needPgp: false).get() }
        XCTAssertEqual(Set(channels.map(\.temp)).count, 4)
        XCTAssertEqual(Set(channels.map(\.key)).count, 4)
        XCTAssertEqual(Set(channels.map(\.wk)).count, 4)
        XCTAssertEqual(BeamioVoiceEphemeral.prepare(role: "caller", sid: sids[0], needPgp: false), .failure(.badRequest))
        XCTAssertEqual(BeamioVoiceEphemeral.tempSig(sid: sids[0], text: "still held").failureValue, nil)
    }
}

private extension Result where Success == String, Failure == BeamioVoiceEphemeral.EphemeralError {
    var failureValue: Failure? { if case .failure(let error) = self { return error }; return nil }
}
