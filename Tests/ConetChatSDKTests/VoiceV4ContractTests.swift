import XCTest
@testable import ConetChatSDK

final class VoiceV4ContractTests: XCTestCase {
    private func fixture(_ name: String) throws -> [String: Any] {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .appendingPathComponent("Resources/voice-v4/vectors/").appendingPathComponent(name)
        return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: root)) as? [String: Any])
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
        XCTAssertTrue(BeamioVoiceV4.verifyOffer(offer, recipient: offer["to"] as! String, nowMs: 1_796_256_000_000))
        XCTAssertTrue(BeamioVoiceV4.verifyAccept(accept, offer: offer, recipient: offer["from"] as! String, nowMs: 1_796_256_001_000))
    }

    func testWireMutationsFailClosed() throws {
        let wire = try fixture("wire/offer-accept.json")
        let offer = try XCTUnwrap(wire["offer"] as? [String: Any])
        let accept = try XCTUnwrap(wire["accept"] as? [String: Any])
        let recipient = offer["to"] as! String
        func rejected(_ mutate: (inout [String: Any]) -> Void) {
            var candidate = offer; mutate(&candidate)
            XCTAssertFalse(BeamioVoiceV4.verifyOffer(candidate, recipient: recipient, nowMs: 1_796_256_000_000))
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
        XCTAssertFalse(BeamioVoiceV4.verifyAccept(wrong, offer: offer, recipient: offer["from"] as! String, nowMs: 1_796_256_001_000))
        wrong = accept; var pay = wrong["cv_pay"] as! [String: Any]; pay["notAfter"] = offer["expiresAt"]; wrong["cv_pay"] = pay
        XCTAssertFalse(BeamioVoiceV4.verifyAccept(wrong, offer: offer, recipient: offer["from"] as! String, nowMs: 1_796_256_001_000))
    }

    func testMailboxGuardUsesV4SchemaAndLimit() throws {
        let wire = try fixture("wire/offer-accept.json")
        let offer = try XCTUnwrap(wire["offer"] as? [String: Any])
        let valid = String(data: try JSONSerialization.data(withJSONObject: offer), encoding: .utf8)!
        XCTAssertFalse(BeamioVoiceMailboxGuard.refusesChatText(valid))
        var old = offer; old["proto"] = 3
        XCTAssertTrue(BeamioVoiceMailboxGuard.refusesChatText(String(data: try JSONSerialization.data(withJSONObject: old), encoding: .utf8)!))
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
        XCTAssertFalse(state.admit(frame, channelSid: sid, direction: "incoming", nowMs: 1_796_256_032_001))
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
        XCTAssertTrue(state.admit(next, channelSid: sid, direction: "incoming", nowMs: 1_796_256_002_000))
    }

    func testEphemeralLimitsAndHelloCapability() throws {
        let sid = String(repeating: "a", count: 32)
        BeamioVoiceEphemeral.forget(sid: sid)
        XCTAssertEqual(BeamioVoiceEphemeral.tempSig(sid: sid, text: "x").failureValue, .unknownSid)
        XCTAssertEqual(BeamioVoiceEphemeral.tempSig(sid: sid, text: String(repeating: "x", count: 4097)).failureValue, .badRequest)
        XCTAssertTrue(BeamioConetChatProtocol.capabilities.contains("voiceCallV4"))
        XCTAssertEqual(BeamioConetChatProtocol.capabilities.filter { $0 == "voiceCallV4" }.count, 1)
        let hello = try fixture("hello/capability.json")
        let base = try XCTUnwrap(hello["releaseBase"] as? [String])
        XCTAssertEqual(Array(BeamioConetChatProtocol.capabilities.prefix(base.count)), base)
    }

    func testCryptoNegativeVectorMutations() throws {
        let wire = try fixture("wire/offer-accept.json")
        let negative = try fixture("crypto/negative.json")
        let offer = try XCTUnwrap(wire["offer"] as? [String: Any])
        let accept = try XCTUnwrap(wire["accept"] as? [String: Any])
        XCTAssertEqual((negative["cases"] as? [[String: Any]])?.count, 15)
        let recipient = offer["to"] as! String
        func badOffer(_ mutate: (inout [String: Any]) -> Void, now: Int64 = 1_796_256_000_000) {
            var candidate = offer; mutate(&candidate)
            XCTAssertFalse(BeamioVoiceV4.verifyOffer(candidate, recipient: recipient, nowMs: now))
        }
        badOffer { var cv = $0["cv"] as! [String: Any]; cv["auth"] = ($0["cV"] as! [String: Any])["auth"]; $0["cv"] = cv }
        badOffer { var cv = $0["cv"] as! [String: Any]; var auth = cv["auth"] as! [String: Any]; auth["from"] = recipient; cv["auth"] = auth; $0["cv"] = cv }
        XCTAssertFalse(BeamioVoiceV4.verifyOffer(offer, recipient: recipient, nowMs: 1_796_256_900_001))
        badOffer { var cv = $0["cv"] as! [String: Any]; var auth = cv["auth"] as! [String: Any]; auth["validUntil"] = 1_796_256_900_001; cv["auth"] = auth; $0["cv"] = cv }
        badOffer { var cv = $0["cv"] as! [String: Any]; cv["tempPgpArmor"] = ($0["cV"] as! [String: Any])["tempPgpArmor"]; $0["cv"] = cv }
        badOffer { var cv = $0["cv"] as! [String: Any]; cv["key"] = ($0["cV"] as! [String: Any])["key"]; $0["cv"] = cv }
        badOffer { $0["to"] = $0["from"] }
        var bad = accept; var pay = bad["cv_pay"] as! [String: Any]; pay["maxBytes"] = 1; bad["cv_pay"] = pay
        XCTAssertFalse(BeamioVoiceV4.verifyAccept(bad, offer: offer, recipient: offer["from"] as! String, nowMs: 1_796_256_001_000))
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
            let seq = try XCTUnwrap(BeamioVoiceV4.mediaSequence(decrypted: bytes))
            XCTAssertEqual(seq, UInt32(item["seq"] as! Int))
            XCTAssertEqual(window.admit(seq), index != 2)
        }
    }

    func testHelloUsesRunningHostVersionAndFailsClosedWhenMalformed() throws {
        let vector = try fixture("hello/capability.json")
        let cases = try XCTUnwrap(vector["cases"] as? [[String: Any]])
        defer { BeamioConetChatProtocol.hostInfoOverride = nil }
        for item in cases where (item["nativeApp"] as? [String: String])?["platform"] == "ios" {
            let app = item["nativeApp"] as! [String: String]
            BeamioConetChatProtocol.hostInfoOverride = { ["CFBundleShortVersionString": app["version"] ?? "", "CFBundleVersion": app["build"] ?? ""] }
            let installed = BeamioConetChatProtocol.helloResult()["nativeApp"] as? [String: String]
            if ["ios-ok", "missing-capability"].contains(item["id"] as? String ?? "") { XCTAssertEqual(installed, app) }
            else { XCTAssertNil(installed) }
        }
        BeamioConetChatProtocol.hostInfoOverride = { nil }
        XCTAssertNil(BeamioConetChatProtocol.helloResult()["nativeApp"])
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
