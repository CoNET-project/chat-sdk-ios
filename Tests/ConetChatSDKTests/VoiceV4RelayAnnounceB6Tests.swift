import XCTest
import CryptoKit
@testable import ConetChatSDK

/// PROTOCOL-B6 relay announcement, iOS SDK segment, in the r7 form: every offer `cv`/`cV` and accept `ev`/`eV` channel is a closed
/// set carrying `relayArmor` (the sender's receiving relay public key); no channel carries a relay label; no pay appears in offer or
/// accept; ready carries voiceRelay and videoRelay as the keyID of the announced armor; end keeps its nine keys.
/// Shared vectors from spec/voice-v4 (r7 export).
final class VoiceV4RelayAnnounceB6Tests: XCTestCase {
    private let nowMs: Int64 = 1_796_256_001_000
    private var nodeWatch: BeamioGuardianNodeWatch!

    override func setUp() {
        super.setUp()
        nodeWatch = VoiceV4R7RelayFixture.install((try? VoiceV4R7RelayFixture.infrastructureNodes()) ?? [])
    }

    override func tearDown() {
        nodeWatch = nil
        super.tearDown()
    }

    private func fixture(_ name: String) throws -> [String: Any] {
        let parts = name.split(separator: "/").map(String.init)
        let url = try XCTUnwrap(Bundle.module.url(forResource: (parts.last! as NSString).deletingPathExtension,
            withExtension: "json", subdirectory: "voice-v4/vectors/" + parts.dropLast().joined(separator: "/")))
        return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
    }

    private func wireOfferAndAccept() throws -> (offer: [String: Any], accept: [String: Any]) {
        let wire = try fixture("wire/offer-accept.json")
        let offer = try XCTUnwrap(wire["offer"] as? [String: Any])
        let accept = try XCTUnwrap(wire["accept"] as? [String: Any])
        return (offer, accept)
    }

    /// The shared offer and accept verify with their relayArmor channels; both are checked against the same node table.
    func testR7SharedOfferAndAcceptVerify() throws {
        let (offer, accept) = try wireOfferAndAccept()
        let recipient = try XCTUnwrap(offer["to"] as? String)
        XCTAssertNil(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyOfferFailureCode(offer, recipient: recipient, nowMs: nowMs))
        let caller = try XCTUnwrap(offer["from"] as? String)
        XCTAssertTrue(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyAccept(accept, offer: offer, recipient: caller, nowMs: nowMs),
                      "shared accept with relayArmor on ev/eV must verify")
        XCTAssertTrue(BeamioVoiceV4.acceptShape(accept, localEoa: try XCTUnwrap(accept["to"] as? String), nowMs: nowMs))
    }

    /// An offer channel without relayArmor is a closed-set failure; a relay label on an offer channel is an extra key.
    func testR7OfferChannelNeedsRelayArmorAndNoRelayLabel() throws {
        let (offer, _) = try wireOfferAndAccept()
        let recipient = try XCTUnwrap(offer["to"] as? String)
        var missing = offer
        var cv = try XCTUnwrap(offer["cv"] as? [String: Any])
        cv.removeValue(forKey: "relayArmor")
        missing["cv"] = cv
        XCTAssertNotNil(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyOfferFailureCode(missing, recipient: recipient, nowMs: nowMs),
                        "an offer cv channel without relayArmor must be refused")

        var labelled = offer
        var cvLabel = try XCTUnwrap(offer["cv"] as? [String: Any])
        cvLabel["relay"] = "TESTNODE1"
        labelled["cv"] = cvLabel
        XCTAssertNotNil(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyOfferFailureCode(labelled, recipient: recipient, nowMs: nowMs),
                        "an offer cv channel carrying a relay label must be refused")
        XCTAssertFalse(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyOffer(labelled, recipient: recipient, nowMs: nowMs))
    }

    /// Accept ev/eV need relayArmor; a relay label is refused on the accept as well.
    func testR7AcceptChannelNeedsRelayArmor() throws {
        let (offer, accept) = try wireOfferAndAccept()
        let caller = try XCTUnwrap(offer["from"] as? String)
        let callee = try XCTUnwrap(accept["to"] as? String)
        var missing = accept
        var ev = try XCTUnwrap(accept["ev"] as? [String: Any])
        ev.removeValue(forKey: "relayArmor")
        missing["ev"] = ev
        XCTAssertFalse(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyAccept(missing, offer: offer, recipient: caller, nowMs: nowMs),
                       "an accept ev channel without relayArmor must be refused")
        XCTAssertFalse(BeamioVoiceV4.acceptShape(missing, localEoa: callee, nowMs: nowMs))

        var labelled = accept
        var eV = try XCTUnwrap(accept["eV"] as? [String: Any])
        eV["relay"] = "TESTNODE1"
        labelled["eV"] = eV
        XCTAssertFalse(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyAccept(labelled, offer: offer, recipient: caller, nowMs: nowMs),
                       "an accept eV channel carrying a relay label must be refused")
    }

    /// r7 P1′: no pay object exists in offer or accept; each *_pay key is outside the closed set.
    func testR7AcceptRefusesEveryPayKey() throws {
        let (offer, accept) = try wireOfferAndAccept()
        let caller = try XCTUnwrap(offer["from"] as? String)
        let callee = try XCTUnwrap(accept["to"] as? String)
        for key in ["cv_pay", "cV_pay", "ev_pay", "eV_pay"] {
            var withPay = accept
            withPay[key] = ["role": "ev", "temp": "0x" + String(repeating: "1", count: 40), "notAfter": 1,
                            "maxBytes": 0, "maxSeconds": 0, "sig": "0x" + String(repeating: "2", count: 130)]
            XCTAssertFalse(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyAccept(withPay, offer: offer, recipient: caller, nowMs: nowMs), key)
            XCTAssertFalse(BeamioVoiceV4.acceptShape(withPay, localEoa: callee, nowMs: nowMs), key)
            XCTAssertFalse(BeamioVoiceV4.validChatShape(withPay), key)
        }
    }

    /// r7 accept canonical is nine lines and has no payDigest line; the first line stays `_v4`.
    func testR7AcceptCanonicalHasNineLinesAndNoPayDigest() throws {
        let (offer, accept) = try wireOfferAndAccept()
        let canonical = try XCTUnwrap(BeamioVoiceV4.acceptCanonical(accept, offer: offer))
        let lines = canonical.components(separatedBy: "\n")
        XCTAssertEqual(lines.count, 9)
        XCTAssertEqual(lines.first, "CoNET voice_call_accept_v4")
        XCTAssertFalse(canonical.contains("payDigest"))
    }

    /// relayArmor is covered by the accept signature: changing it breaks verification (channel summary carries relayArmorSha256).
    func testR7AcceptRelayArmorIsCoveredBySignature() throws {
        let (offer, accept) = try wireOfferAndAccept()
        let caller = try XCTUnwrap(offer["from"] as? String)
        var changed = accept
        var eV = try XCTUnwrap(accept["eV"] as? [String: Any])
        let ev = try XCTUnwrap(accept["ev"] as? [String: Any])
        eV["relayArmor"] = ev["relayArmor"]
        changed["eV"] = eV
        XCTAssertFalse(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyAccept(changed, offer: offer, recipient: caller, nowMs: nowMs),
                       "a changed accept relayArmor must fail the accept signature")
    }

    /// ready is nine keys with both relays; end keeps its nine keys. A verified ready hands its relays to the host.
    func testR7ReadyAndEndKeySets() throws {
        let (offer, accept) = try wireOfferAndAccept()
        let callerAddress = try XCTUnwrap(offer["from"] as? String)
        let calleeAddress = try XCTUnwrap(offer["to"] as? String)
        let verifier = VoiceV4R7RelayFixture.verifier(nodeWatch)
        XCTAssertNil(verifier.verifyOfferFailureCode(offer, recipient: calleeAddress, nowMs: nowMs))
        XCTAssertTrue(verifier.verifyAccept(accept, offer: offer, recipient: callerAddress, nowMs: nowMs),
                      "the signed accept verifies and retains ev/eV relay identifiers for the callee peer")

        let vector = try fixture("wire/relay-announce.json")
        let ready = try XCTUnwrap(vector["ready"] as? [String: Any])
        let caller = try XCTUnwrap(ready["caller"] as? [String: Any])
        let body = try XCTUnwrap(caller["body"] as? [String: Any])
        let peer = try XCTUnwrap(caller["recovered"] as? String)
        let callId = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
        let sessionId = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"
        let sid = "33333333333333333333333333333333"
        let at = try XCTUnwrap((body["at"] as? NSNumber)?.int64Value)

        let seq = BeamioVoiceV4.FrameSequence(callId: callId, sessionId: sessionId, peer: peer, channelSid: sid, direction: "incoming")
        XCTAssertEqual(seq.admitControl(body, channelSid: sid, direction: "incoming", nowMs: at), .ready)
        XCTAssertEqual(seq.readyRelays(), BeamioVoiceV4.ReadyRelays(voiceRelay: "EEE5F14679F8B461", videoRelay: "B9E7CF24948FDA17"))

        let callee = try XCTUnwrap(ready["callee"] as? [String: Any])
        let calleeBody = try XCTUnwrap(callee["body"] as? [String: Any])
        let calleePeer = try XCTUnwrap(callee["recovered"] as? String)
        let acceptSequence = BeamioVoiceV4.FrameSequence(callId: callId, sessionId: sessionId, peer: calleePeer, channelSid: sid, direction: "incoming")
        XCTAssertEqual(acceptSequence.admitControl(calleeBody, channelSid: sid, direction: "incoming", nowMs: at), .ready)
        XCTAssertEqual(acceptSequence.readyRelays(), BeamioVoiceV4.ReadyRelays(voiceRelay: "1C6E08F30B2C01CE", videoRelay: "B95965BFE5EB3AE9"),
                       "the signed callee ready matches the verified accept's ev/eV relay identifiers")

        let wrongPeerSequence = BeamioVoiceV4.FrameSequence(callId: callId, sessionId: sessionId, peer: callerAddress, channelSid: sid, direction: "incoming")
        XCTAssertNil(wrongPeerSequence.admitControl(calleeBody, channelSid: sid, direction: "incoming", nowMs: at),
                     "a signed ready from the wrong peer cannot adopt the accept relay seed")

        var noVoice = body
        noVoice.removeValue(forKey: "voiceRelay")
        let seqShort = BeamioVoiceV4.FrameSequence(callId: callId, sessionId: sessionId, peer: peer, channelSid: sid, direction: "incoming")
        XCTAssertNil(seqShort.admitControl(noVoice, channelSid: sid, direction: "incoming", nowMs: at),
                     "ready without voiceRelay must be refused")

        var extra = body
        extra["extra"] = "x"
        let seqExtra = BeamioVoiceV4.FrameSequence(callId: callId, sessionId: sessionId, peer: peer, channelSid: sid, direction: "incoming")
        XCTAssertNil(seqExtra.admitControl(extra, channelSid: sid, direction: "incoming", nowMs: at),
                     "ready with an extra key must be refused")

        var endWithRelays = body
        endWithRelays["type"] = "voice_end_v1"
        let seqEnd = BeamioVoiceV4.FrameSequence(callId: callId, sessionId: sessionId, peer: peer, channelSid: sid, direction: "incoming")
        XCTAssertNil(seqEnd.admitControl(endWithRelays, channelSid: sid, direction: "incoming", nowMs: at),
                     "end carrying ready relay keys must be refused")
    }

    /// Builder: accept ev/eV carry relayArmor and no pay; a missing or unusable relayArmor is refused as `.relay`.
    private func builderInputs() throws -> (offer: [String: Any], ev: [String: Any], eV: [String: Any], callee: String) {
        let (offer, accept) = try wireOfferAndAccept()
        let ev = try XCTUnwrap(accept["ev"] as? [String: Any]).filter { $0.key != "auth" }
        let eV = try XCTUnwrap(accept["eV"] as? [String: Any]).filter { $0.key != "auth" }
        return (offer, ev, eV, try XCTUnwrap(offer["to"] as? String))
    }

    private func buildAccept(_ inputs: (offer: [String: Any], ev: [String: Any], eV: [String: Any], callee: String),
                             ev: [String: Any]? = nil, eV: [String: Any]? = nil) -> Result<[String: Any], BeamioVoiceV4.AcceptBuildError> {
        let generation = String(repeating: "a", count: 32)
        let sign: (String) -> String? = {
            BeamioNativeEthSigner.signEip191(privateKeyHex: String(repeating: "22", count: 32), message: $0)
        }
        return VoiceV4R7RelayFixture.verifier(nodeWatch, sign: sign, admitsAccept: { _, _ in true }).buildVerifiedAccept(offer: inputs.offer, ev: ev ?? inputs.ev, eV: eV ?? inputs.eV,
            callee: inputs.callee, generation: generation, currentGeneration: { generation },
            createdAt: nowMs, nowMs: nowMs)
    }

    /// The built accept carries relayArmor on ev/eV and no pay key.
    func testR7BuilderAcceptsRelayArmorAndNoPay() throws {
        let inputs = try builderInputs()
        let accept = try buildAccept(inputs).get()
        let evChannel = try XCTUnwrap(accept["ev"] as? [String: Any])
        let eVChannel = try XCTUnwrap(accept["eV"] as? [String: Any])
        XCTAssertEqual(evChannel["relayArmor"] as? String, inputs.ev["relayArmor"] as? String)
        XCTAssertEqual(eVChannel["relayArmor"] as? String, inputs.eV["relayArmor"] as? String)
        for key in ["cv_pay", "cV_pay", "ev_pay", "eV_pay"] {
            XCTAssertNil(accept[key], key)
        }
    }

    /// Builder: a missing relayArmor on ev or eV is refused with `.relay`.
    func testR7BuilderRefusesMissingRelayArmor() throws {
        let inputs = try builderInputs()
        var evNoArmor = inputs.ev
        evNoArmor.removeValue(forKey: "relayArmor")
        guard case .failure(let evFailure) = buildAccept(inputs, ev: evNoArmor) else { return XCTFail("ev without relayArmor must fail") }
        XCTAssertEqual(evFailure, .relay)

        var eVNoArmor = inputs.eV
        eVNoArmor.removeValue(forKey: "relayArmor")
        guard case .failure(let eVFailure) = buildAccept(inputs, eV: eVNoArmor) else { return XCTFail("eV without relayArmor must fail") }
        XCTAssertEqual(eVFailure, .relay)
    }

    /// Builder: an empty relayArmor on ev or eV is refused with `.relay`.
    func testR7BuilderRefusesEmptyRelayArmor() throws {
        let inputs = try builderInputs()
        var evEmpty = inputs.ev
        evEmpty["relayArmor"] = ""
        guard case .failure(let evFailure) = buildAccept(inputs, ev: evEmpty) else { return XCTFail("ev with empty relayArmor must fail") }
        XCTAssertEqual(evFailure, .relay)
    }

    /// Relay identifiers keep the B6 node-identifier form: validRelay is the ready-value check, unchanged in r7.
    func testR7ReadyValueFormIsUnchanged() {
        XCTAssertFalse(BeamioVoiceV4.validRelay("bad_host"))
        XCTAssertFalse(BeamioVoiceV4.validRelay("-EDGE"))
        XCTAssertTrue(BeamioVoiceV4.validRelay("EEE5F14679F8B461"))
        XCTAssertFalse(BeamioVoiceV4.validRelay("eee5f14679f8b461"))
    }
}
