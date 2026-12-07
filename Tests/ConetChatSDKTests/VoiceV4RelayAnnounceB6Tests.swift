import XCTest
import CryptoKit
@testable import ConetChatSDK

/// PROTOCOL-B6 relay announcement, iOS SDK segment: accept channels carry `relay`, offer channels reject it,
/// ready carries voiceRelay and videoRelay, end keeps its seven keys. Shared vectors from spec/voice-v4 (ca07339).
final class VoiceV4RelayAnnounceB6Tests: XCTestCase {
    private let nowMs: Int64 = 1_796_256_001_000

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

    /// b6_offer_relay_rejected: offer cv/cV channels are a closed set without relay.
    func testB6OfferRelayRejected() throws {
        let (offer, _) = try wireOfferAndAccept()
        let recipient = try XCTUnwrap(offer["to"] as? String)
        XCTAssertNil(BeamioVoiceV4.verifyOfferFailureCode(offer, recipient: recipient, nowMs: nowMs),
                     "baseline shared offer must pass before the relay probe")
        var tampered = offer
        var cv = try XCTUnwrap(offer["cv"] as? [String: Any])
        cv["relay"] = "TESTRELAY1"
        tampered["cv"] = cv
        XCTAssertNotNil(BeamioVoiceV4.verifyOfferFailureCode(tampered, recipient: recipient, nowMs: nowMs),
                        "an offer cv channel carrying relay must be refused")
        XCTAssertFalse(BeamioVoiceV4.verifyOffer(tampered, recipient: recipient, nowMs: nowMs))
    }

    /// Accept ev/eV require a relay that is an eligible node identifier, and the shared accept verifies with it.
    func testB6AcceptRelayRequiredAndEligible() throws {
        let (offer, accept) = try wireOfferAndAccept()
        let caller = try XCTUnwrap(offer["from"] as? String)
        XCTAssertTrue(BeamioVoiceV4.verifyAccept(accept, offer: offer, recipient: caller, nowMs: nowMs),
                      "shared accept with relay on ev/eV must verify")
        XCTAssertTrue(BeamioVoiceV4.acceptShape(accept, localEoa: try XCTUnwrap(accept["to"] as? String), nowMs: nowMs))

        var missing = accept
        var ev = try XCTUnwrap(accept["ev"] as? [String: Any])
        ev.removeValue(forKey: "relay")
        missing["ev"] = ev
        XCTAssertFalse(BeamioVoiceV4.verifyAccept(missing, offer: offer, recipient: caller, nowMs: nowMs),
                       "an accept ev channel without relay must be refused")
        XCTAssertFalse(BeamioVoiceV4.acceptShape(missing, localEoa: try XCTUnwrap(accept["to"] as? String), nowMs: nowMs))

        var ineligible = accept
        var eV = try XCTUnwrap(accept["eV"] as? [String: Any])
        eV["relay"] = "bad_host"
        ineligible["eV"] = eV
        XCTAssertFalse(BeamioVoiceV4.verifyAccept(ineligible, offer: offer, recipient: caller, nowMs: nowMs),
                       "a non-conforming relay identifier must be refused")
        XCTAssertFalse(BeamioVoiceV4.validRelay("bad_host"))
        XCTAssertFalse(BeamioVoiceV4.validRelay("-EDGE"))
        XCTAssertTrue(BeamioVoiceV4.validRelay("TESTRELAY1"))
    }

    /// b6_vectors: ready canonical bytes and sha256 match the shared relay-announce vector.
    func testB6VectorsReadyCanonicalMatches() throws {
        let vector = try fixture("wire/relay-announce.json")
        let ready = try XCTUnwrap(vector["ready"] as? [String: Any])
        let caller = try XCTUnwrap(ready["caller"] as? [String: Any])
        let body = try XCTUnwrap(caller["body"] as? [String: Any])
        let canonical = try XCTUnwrap(caller["canonical"] as? String)
        XCTAssertEqual(BeamioVoiceV4.frameCanonical(body), canonical)
        let sha = SHA256.hash(data: Data(canonical.utf8)).map { String(format: "%02x", $0) }.joined()
        XCTAssertEqual(sha, caller["canonicalSha256"] as? String)
    }

    /// ready is nine keys with both relays; end keeps seven keys. Verified ready hands its relays to the host.
    func testB6ReadyAndEndKeySets() throws {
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
        XCTAssertEqual(seq.readyRelays(), BeamioVoiceV4.ReadyRelays(voiceRelay: "TESTRELAY1", videoRelay: "TESTRELAY2"))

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
}
