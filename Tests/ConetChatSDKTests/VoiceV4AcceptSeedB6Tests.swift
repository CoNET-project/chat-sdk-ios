import XCTest
@testable import ConetChatSDK

/// PROTOCOL-B6 §6 seed (SDK-internal): the relay identifiers of a verified accept stay inside the SDK, keyed by callId and
/// sessionId, for 60 s. They seed the first ready of the same call. No public surface is added.
final class VoiceV4AcceptSeedB6Tests: XCTestCase {
    private let nowMs: Int64 = 1_796_256_001_000
    private let callId = String(repeating: "a1", count: 16)
    private let sessionId = String(repeating: "b2", count: 16)
    private let sid = String(repeating: "33", count: 16)
    private let keyHex = String(repeating: "22", count: 32)
    private var nodeWatch: BeamioGuardianNodeWatch!
    private var peer: String { BeamioNativeEthSigner.address(privateKey: [UInt8](repeating: 0x22, count: 32))!.lowercased() }

    override func setUp() {
        super.setUp()
        nodeWatch = VoiceV4R7RelayFixture.install((try? VoiceV4R7RelayFixture.infrastructureNodes()) ?? [])
        BeamioVoiceV4CallStage.clear()
        BeamioVoiceV4CallStage.clockMs = { self.nowMs }
    }

    override func tearDown() {
        nodeWatch = nil
        BeamioVoiceV4CallStage.clear()
        BeamioVoiceV4CallStage.clockMs = { Int64(Date().timeIntervalSince1970 * 1000) }
        super.tearDown()
    }

    private func fixture(_ name: String) throws -> [String: Any] {
        let parts = name.split(separator: "/").map(String.init)
        let url = try XCTUnwrap(Bundle.module.url(forResource: (parts.last! as NSString).deletingPathExtension,
            withExtension: "json", subdirectory: "voice-v4/vectors/" + parts.dropLast().joined(separator: "/")))
        return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
    }

    /// Verifies the shared accept; verification itself retains its relays in the SDK.
    private func verifiedVectorAccept() throws -> (offer: [String: Any], accept: [String: Any]) {
        let wire = try fixture("wire/offer-accept.json")
        let offer = try XCTUnwrap(wire["offer"] as? [String: Any])
        let accept = try XCTUnwrap(wire["accept"] as? [String: Any])
        let caller = try XCTUnwrap(offer["from"] as? String)
        XCTAssertTrue(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyAccept(accept, offer: offer, recipient: caller, nowMs: nowMs))
        return (offer, accept)
    }

    private func signedReady(call: String, session: String, seq: Int64, voice: String, video: String) -> [String: Any] {
        var body: [String: Any] = ["type": "voice_channel_ready_v3", "callId": call, "sessionId": session,
                                   "from": peer, "at": nowMs, "seq": seq, "voiceRelay": voice, "videoRelay": video]
        body["sig"] = BeamioNativeEthSigner.signEip191(privateKeyHex: keyHex, message: BeamioVoiceV4.frameCanonical(body)!)
        return body
    }

    private func sequence(call: String? = nil) -> BeamioVoiceV4.FrameSequence {
        BeamioVoiceV4.FrameSequence(callId: call ?? callId, sessionId: sessionId, peer: peer, channelSid: sid, direction: "incoming")
    }

    private func admit(_ seq: BeamioVoiceV4.FrameSequence, _ frame: [String: Any]) -> BeamioVoiceV4.FrameSequence.ControlKind? {
        seq.admitControl(frame, channelSid: sid, direction: "incoming", nowMs: nowMs)
    }

    private func relays(_ voice: String, _ video: String) -> BeamioVoiceV4.ReadyRelays {
        BeamioVoiceV4.ReadyRelays(voiceRelay: voice, videoRelay: video)
    }

    /// Expiry: the seed holds through the 60 s deadline and is gone after it.
    func testB6SeedExpiresAfter60Seconds() throws {
        _ = try verifiedVectorAccept()
        XCTAssertNotNil(BeamioVoiceV4CallStage.acceptRelays(callId: callId, sessionId: sessionId, peer: peer))
        BeamioVoiceV4CallStage.clockMs = { self.nowMs + 60_000 }
        XCTAssertNotNil(BeamioVoiceV4CallStage.acceptRelays(callId: callId, sessionId: sessionId, peer: peer), "at the deadline the seed still holds")
        BeamioVoiceV4CallStage.clockMs = { self.nowMs + 60_001 }
        XCTAssertNil(BeamioVoiceV4CallStage.acceptRelays(callId: callId, sessionId: sessionId, peer: peer), "after the deadline the seed is gone")
    }

    /// Account switch (clearIdentity): clear() drops the seed.
    func testB6SeedClearedByClear() throws {
        _ = try verifiedVectorAccept()
        BeamioVoiceV4CallStage.clear()
        XCTAssertNil(BeamioVoiceV4CallStage.acceptRelays(callId: callId, sessionId: sessionId, peer: peer))
    }

    /// Call end: markEnded drops the seed of that call only.
    func testB6SeedClearedAtCallEnd() throws {
        _ = try verifiedVectorAccept()
        BeamioVoiceV4CallStage.markEnded(callId: callId, sessionId: sessionId)
        XCTAssertNil(BeamioVoiceV4CallStage.acceptRelays(callId: callId, sessionId: sessionId, peer: peer))
    }

    /// Init: after the SDK's clear at init, a new frame sequence has no seed.
    func testB6SeedGoneForNewSequenceAfterInitClear() throws {
        _ = try verifiedVectorAccept()
        XCTAssertNotNil(sequence().peerSeed, "a new sequence after verification takes the seed")
        BeamioVoiceV4CallStage.clear()
        XCTAssertNil(sequence().peerSeed, "after the init-time clear the seed is gone")
    }

    /// Two calls: each call keeps its own seed; a ready of one call is judged against that call's seed only.
    func testB6SeedTwoCallsDoNotCross() {
        let otherCall = String(repeating: "c3", count: 16)
        BeamioVoiceV4CallStage.retainAcceptRelays(callId: callId, sessionId: sessionId, voice: "TESTRELAY3", video: "TESTRELAY4", callee: peer, nowMs: nowMs)
        BeamioVoiceV4CallStage.retainAcceptRelays(callId: otherCall, sessionId: sessionId, voice: "TESTRELAY1", video: "TESTRELAY2", callee: peer, nowMs: nowMs)
        let first = sequence()
        let second = sequence(call: otherCall)
        XCTAssertEqual(first.peerSeed, relays("TESTRELAY3", "TESTRELAY4"))
        XCTAssertEqual(second.peerSeed, relays("TESTRELAY1", "TESTRELAY2"))
        XCTAssertNil(admit(first, signedReady(call: callId, session: sessionId, seq: 1, voice: "TESTRELAY1", video: "TESTRELAY2")),
                     "the first call refuses the second call's relays")
        XCTAssertEqual(admit(first, signedReady(call: callId, session: sessionId, seq: 1, voice: "TESTRELAY3", video: "TESTRELAY4")), .ready)
    }

    /// Active, INVALID re-announcement: ignored, the adopted table and its sequence stay.
    func testB6ActiveInvalidReannouncementIgnored() {
        let seq = sequence()
        XCTAssertEqual(admit(seq, signedReady(call: callId, session: sessionId, seq: 1, voice: "TESTRELAY1", video: "TESTRELAY2")), .ready)
        XCTAssertNil(admit(seq, signedReady(call: callId, session: sessionId, seq: 2, voice: "bad_host", video: "TESTRELAY4")))
        XCTAssertEqual(seq.readyRelays(), relays("TESTRELAY1", "TESTRELAY2"))
        XCTAssertEqual(admit(seq, signedReady(call: callId, session: sessionId, seq: 2, voice: "TESTRELAY3", video: "TESTRELAY4")), .ready,
                       "the sequence is not consumed by the ignored announcement")
    }

    /// STALE: an equal or lower sequence is ignored.
    func testB6StaleAnnouncementIgnored() {
        let seq = sequence()
        XCTAssertEqual(admit(seq, signedReady(call: callId, session: sessionId, seq: 1, voice: "TESTRELAY1", video: "TESTRELAY2")), .ready)
        XCTAssertNil(admit(seq, signedReady(call: callId, session: sessionId, seq: 1, voice: "TESTRELAY3", video: "TESTRELAY4")))
        XCTAssertEqual(seq.readyRelays(), relays("TESTRELAY1", "TESTRELAY2"))
    }

    /// End to end, real signatures: the shared callee ready matches the seed from the verified accept;
    /// a ready of the same call with other relays is refused by the seed.
    func testB6SeedFromVerifiedAcceptEndToEnd() throws {
        _ = try verifiedVectorAccept()
        let vector = try fixture("wire/relay-announce.json")
        let ready = try XCTUnwrap(vector["ready"] as? [String: Any])
        let callee = try XCTUnwrap(ready["callee"] as? [String: Any])
        let body = try XCTUnwrap(callee["body"] as? [String: Any])
        let calleeAddress = try XCTUnwrap(callee["recovered"] as? String)
        let matching = BeamioVoiceV4.FrameSequence(callId: callId, sessionId: sessionId, peer: calleeAddress, channelSid: sid, direction: "incoming")
        XCTAssertEqual(matching.admitControl(body, channelSid: sid, direction: "incoming", nowMs: nowMs), .ready)
        XCTAssertEqual(matching.readyRelays(), relays("1C6E08F30B2C01CE", "B95965BFE5EB3AE9"),
                       "the seed of the verified accept is the keyID of each announced relayArmor")
        XCTAssertNil(admit(sequence(), signedReady(call: callId, session: sessionId, seq: 1, voice: "TESTRELAY1", video: "TESTRELAY2")),
                     "a first ready that differs from the verified accept is refused")
    }

    /// The callee side has no seed. Its first ready (seq 1) from the caller is adopted directly (PROTOCOL-B6 §6).
    func testB6CalleeFirstReadyAdoptedWithoutSeed() throws {
        let vector = try fixture("wire/relay-announce.json")
        let ready = try XCTUnwrap(vector["ready"] as? [String: Any])
        let caller = try XCTUnwrap(ready["caller"] as? [String: Any])
        let body = try XCTUnwrap(caller["body"] as? [String: Any])
        let callerAddress = try XCTUnwrap(caller["recovered"] as? String)
        let seq = BeamioVoiceV4.FrameSequence(callId: callId, sessionId: sessionId, peer: callerAddress, channelSid: sid, direction: "incoming")
        XCTAssertNil(seq.peerSeed, "the callee sequence has no seed")
        XCTAssertEqual(seq.admitControl(body, channelSid: sid, direction: "incoming", nowMs: nowMs), .ready)
        XCTAssertEqual(seq.readyRelays(), relays("EEE5F14679F8B461", "B9E7CF24948FDA17"))
    }

    /// Call end clears every per-call container for that call only. The containers are private; the observers read them:
    /// hasRetained (retained, retainedOrder), isOwned (owners), acceptRelays (acceptRelays). A stale retainedOrder slot
    /// with no retained entry is not observable through these readers.
    func testMarkEndedEmptiesRetainedOwnerAndSeedOnlyForThatCall() {
        let otherCall = String(repeating: "c3", count: 16)
        BeamioVoiceV4CallStage.retain(callId: callId, sessionId: sessionId, expiresAt: nowMs + 900_000, owner: peer)
        BeamioVoiceV4CallStage.retain(callId: otherCall, sessionId: sessionId, expiresAt: nowMs + 900_000, owner: peer)
        BeamioVoiceV4CallStage.retainAcceptRelays(callId: callId, sessionId: sessionId, voice: "TESTRELAY1", video: "TESTRELAY2", callee: peer, nowMs: nowMs)
        BeamioVoiceV4CallStage.retainAcceptRelays(callId: otherCall, sessionId: sessionId, voice: "TESTRELAY3", video: "TESTRELAY4", callee: peer, nowMs: nowMs)
        XCTAssertTrue(BeamioVoiceV4CallStage.hasRetained(callId: callId, sessionId: sessionId, nowMs: nowMs))
        XCTAssertTrue(BeamioVoiceV4CallStage.isOwned(callId: callId, sessionId: sessionId, by: peer))
        BeamioVoiceV4CallStage.markEnded(callId: callId, sessionId: sessionId)
        XCTAssertFalse(BeamioVoiceV4CallStage.hasRetained(callId: callId, sessionId: sessionId, nowMs: nowMs), "retained entry gone")
        XCTAssertFalse(BeamioVoiceV4CallStage.isOwned(callId: callId, sessionId: sessionId, by: peer), "owner mark gone")
        XCTAssertNil(BeamioVoiceV4CallStage.acceptRelays(callId: callId, sessionId: sessionId, peer: peer), "accept relay seed gone")
        XCTAssertTrue(BeamioVoiceV4CallStage.hasRetained(callId: otherCall, sessionId: sessionId, nowMs: nowMs), "other call keeps its entry")
        XCTAssertTrue(BeamioVoiceV4CallStage.isOwned(callId: otherCall, sessionId: sessionId, by: peer), "other call keeps its owner")
        XCTAssertNotNil(BeamioVoiceV4CallStage.acceptRelays(callId: otherCall, sessionId: sessionId, peer: peer), "other call keeps its seed")
    }

    /// Callee side, production builder: the accept this callee builds retains its relays through verifyAccept.
    /// The disposable key 0x22 signs as the callee of the shared offer (same as the builder helper in VoiceV4RelayAnnounceB6Tests).
    private func buildCalleeAccept() throws -> [String: Any] {
        let wire = try fixture("wire/offer-accept.json")
        let offer = try XCTUnwrap(wire["offer"] as? [String: Any])
        let accept = try XCTUnwrap(wire["accept"] as? [String: Any])
        let ev = try XCTUnwrap(accept["ev"] as? [String: Any]).filter { $0.key != "auth" }
        let eV = try XCTUnwrap(accept["eV"] as? [String: Any]).filter { $0.key != "auth" }
        let callee = try XCTUnwrap(offer["to"] as? String)
        let generation = String(repeating: "a", count: 32)
        let key = keyHex
        let sign: (String) -> String? = { BeamioNativeEthSigner.signEip191(privateKeyHex: key, message: $0) }
        return try VoiceV4R7RelayFixture.verifier(nodeWatch, sign: sign, admitsAccept: { _, _ in true }).buildVerifiedAccept(offer: offer, ev: ev, eV: eV, callee: callee, generation: generation,
            currentGeneration: { generation }, createdAt: nowMs, nowMs: nowMs).get()
    }

    /// Receive-side linkage, callee side: the callee's own accept seeds the relays of the caller's first ready only
    /// when that ready comes from the callee's peer. Here the ready comes from the caller, so it is adopted, and the table then
    /// holds: a repeat of the adopted seq 1 is STALE.
    func testB6CalleeAdoptsCallerFirstReadyDespiteOwnAcceptSeed() throws {
        _ = try buildCalleeAccept()
        XCTAssertNotNil(BeamioVoiceV4CallStage.acceptRelays(callId: callId, sessionId: sessionId, peer: peer), "the callee's accept retains its relays")
        let vector = try fixture("wire/relay-announce.json")
        let ready = try XCTUnwrap(vector["ready"] as? [String: Any])
        let caller = try XCTUnwrap(ready["caller"] as? [String: Any])
        let body = try XCTUnwrap(caller["body"] as? [String: Any])
        let callerAddress = try XCTUnwrap(caller["recovered"] as? String)
        let seq = BeamioVoiceV4.FrameSequence(callId: callId, sessionId: sessionId, peer: callerAddress, channelSid: sid, direction: "incoming")
        XCTAssertEqual(seq.admitControl(body, channelSid: sid, direction: "incoming", nowMs: nowMs), .ready,
                       "the callee adopts the caller's first ready even though its own accept carries other relays")
        XCTAssertEqual(seq.readyRelays(), relays("EEE5F14679F8B461", "B9E7CF24948FDA17"))
        XCTAssertNil(seq.admitControl(body, channelSid: sid, direction: "incoming", nowMs: nowMs),
                     "the adopted seq 1 is consumed: a repeat is STALE and changes nothing")
    }

    /// Receive-side linkage, caller side: the caller's verified accept (verifyReceivedAccept) retains the callee's relays.
    /// The callee's first ready must match them: a differing ready is refused, a matching one is adopted.
    func testB6CallerFirstReadyFromCalleeMatchesSeedOnly() throws {
        let wire = try fixture("wire/offer-accept.json")
        let offer = try XCTUnwrap(wire["offer"] as? [String: Any])
        let accept = try XCTUnwrap(wire["accept"] as? [String: Any])
        let caller = try XCTUnwrap(offer["from"] as? String)
        let generation = String(repeating: "a", count: 32)
        XCTAssertTrue(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyReceivedAccept(originalOffer: offer, bridgedOffer: offer, accept: accept, localEoa: caller,
                                                         generation: generation, currentGeneration: { generation }, nowMs: nowMs),
                      "the caller's received accept verifies and retains the callee's relays")
        // peer is the callee: the key 0x22 signs as the callee (see buildCalleeAccept)
        let seq = BeamioVoiceV4.FrameSequence(callId: callId, sessionId: sessionId, peer: peer, channelSid: sid, direction: "incoming")
        XCTAssertNil(admit(seq, signedReady(call: callId, session: sessionId, seq: 1, voice: "TESTRELAY1", video: "TESTRELAY2")),
                     "a callee ready that differs from the accept is refused")
        XCTAssertEqual(admit(seq, signedReady(call: callId, session: sessionId, seq: 1, voice: "1C6E08F30B2C01CE", video: "B95965BFE5EB3AE9")), .ready,
                       "a callee ready matching the accept is adopted")
    }
}
