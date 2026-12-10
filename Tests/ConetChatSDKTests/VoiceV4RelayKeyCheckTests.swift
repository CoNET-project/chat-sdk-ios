import XCTest
@testable import ConetChatSDK

/// The relay-key check on verification: offer `cv`/`cV` (callee) and accept `ev`/`eV` (caller). A relay armor that is not a usable
/// infrastructure node key, or that equals the recipient's own mailbox node key, fails the check.
final class VoiceV4RelayKeyCheckTests: XCTestCase {
    private let nowMs: Int64 = 1_796_256_001_000
    private let callerKey = [UInt8](repeating: 0x11, count: 32)
    private let calleeKey = [UInt8](repeating: 0x22, count: 32)
    private var caller: String { BeamioNativeEthSigner.address(privateKey: callerKey)!.lowercased() }
    private var callee: String { BeamioNativeEthSigner.address(privateKey: calleeKey)!.lowercased() }
    private var defaultStore: BeamioChatPgpKeyStoring!
    private var nodeWatch: BeamioGuardianNodeWatch!

    override func setUp() {
        super.setUp()
        nodeWatch = VoiceV4R7RelayFixture.install((try? VoiceV4R7RelayFixture.infrastructureNodes()) ?? [])
        defaultStore = BeamioChatPgpKeychain.keyStore
        BeamioChatPgpKeychain.keyStore = MemoryBeamioChatPgpKeyStore()
    }

    override func tearDown() {
        BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
        BeamioChatPgpKeychain.keyStore = defaultStore
        BeamioVoiceV4CallStage.clear()
        nodeWatch = nil
        super.tearDown()
    }

    /// A stub user PGP armor that only has to pass the `BEGIN PGP PUBLIC KEY` gate on setRoutes rows.
    private func stubUserArmor() throws -> String { try tableArmor(0) }

    /// Writes one setRoutes-shaped peer row into the current session (memory only).
    private func installPeerRoute(eoa: String, routerArmor: String) throws {
        BeamioConetChatModule.currentSessionForTests()?.routes = [[
            "eoaAddress": eoa.lowercased(),
            "userPublicKeyArmored": try stubUserArmor(),
            "routerArmoredPublicKey": routerArmor,
        ]]
    }

    // MARK: - Fixtures

    /// Armors of the r7 infrastructure node table, in row order (the four relay rows, then the two mailbox rows).
    private func tableArmor(_ index: Int) throws -> String {
        let nodes = try VoiceV4R7RelayFixture.infrastructureNodes()
        return try XCTUnwrap(nodes.indices.contains(index) ? nodes[index].armoredPublicKey : nil)
    }

    /// A fresh PGP public key that is not in the table. Skipped where the native PGP layer is not linked.
    private func outsideArmor(_ name: String) throws -> (privateArmor: String, publicArmor: String) {
        guard case let .success(pair) = BeamioPGPNative.generateKeyPair(name: name) else {
            throw XCTSkip("X-19 is not linked in this build")
        }
        return pair
    }

    private func hex(_ digit: Character) -> String { String(repeating: String(digit), count: 32) }

    private func channel(_ role: String, sid: String, relayArmor: String, signer: [UInt8], owner: String,
                         callId: String, sessionId: String, expires: Int64) throws -> [String: Any] {
        var ch: [String: Any] = ["sid": sid, "key": "AAAA", "wk": "AAAA",
                                 "temp": "0x" + String(repeating: "d", count: 40), "tempPgpFpr": "", "relayArmor": relayArmor]
        var auth: [String: Any] = ["from": owner, "validUntil": expires]
        ch["auth"] = auth
        let canonical = try XCTUnwrap(BeamioVoiceV4.authCanonical(callId: callId, sessionId: sessionId, role: role, channel: ch))
        auth["sig"] = try XCTUnwrap(BeamioNativeEthSigner.signEip191(privateKey: signer, message: canonical))
        ch["auth"] = auth
        return ch
    }

    /// An offer from the caller to the callee, signed as the SDK signs one, with the given relay armors on cv and cV.
    private func offer(cvArmor: String, cVArmor: String) throws -> [String: Any] {
        let expires = nowMs + 120_000
        var offer: [String: Any] = [
            "type": "voice_call_offer_v1", "proto": 4, "callId": hex("1"), "sessionId": hex("2"),
            "from": caller, "to": callee, "codec": "opus", "createdAt": nowMs, "expiresAt": expires, "timestamp": nowMs,
            "cv": try channel("cv", sid: hex("3"), relayArmor: cvArmor, signer: callerKey, owner: caller,
                              callId: hex("1"), sessionId: hex("2"), expires: expires),
            "cV": try channel("cV", sid: hex("4"), relayArmor: cVArmor, signer: callerKey, owner: caller,
                              callId: hex("1"), sessionId: hex("2"), expires: expires),
        ]
        offer["sig"] = try XCTUnwrap(BeamioNativeEthSigner.signEip191(privateKey: callerKey,
                                                                      message: try XCTUnwrap(BeamioVoiceV4.offerCanonical(offer))))
        return offer
    }

    /// An accept from the callee to the caller for `offer`, signed as the SDK signs one, with the given relay armors on ev and eV.
    private func accept(for offer: [String: Any], evArmor: String, eVArmor: String) throws -> [String: Any] {
        let expires = try XCTUnwrap(offer["expiresAt"] as? Int64 ?? (offer["expiresAt"] as? NSNumber)?.int64Value)
        var accept: [String: Any] = [
            "type": "voice_call_accept_v1", "proto": 4, "callId": hex("1"), "sessionId": hex("2"),
            "from": callee, "to": caller, "createdAt": nowMs, "expiresAt": expires,
            "ev": try channel("ev", sid: hex("5"), relayArmor: evArmor, signer: calleeKey, owner: callee,
                              callId: hex("1"), sessionId: hex("2"), expires: expires),
            "eV": try channel("eV", sid: hex("6"), relayArmor: eVArmor, signer: calleeKey, owner: callee,
                              callId: hex("1"), sessionId: hex("2"), expires: expires),
        ]
        accept["sig"] = try XCTUnwrap(BeamioNativeEthSigner.signEip191(privateKey: calleeKey,
                                                                       message: try XCTUnwrap(BeamioVoiceV4.acceptCanonical(accept, offer: offer))))
        return accept
    }

    /// Two public keys joined into one armor block: two primary keys in one armor.
    private func joinedKeys(_ a: String, _ b: String) -> String {
        func body(_ armor: String) -> Data {
            let lines = armor.replacingOccurrences(of: "\r\n", with: "\n").components(separatedBy: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
            guard let begin = lines.firstIndex(of: "-----BEGIN PGP PUBLIC KEY BLOCK-----"),
                  let end = lines.firstIndex(of: "-----END PGP PUBLIC KEY BLOCK-----")
            else { return Data() }
            let text = lines[(begin + 1) ..< end].filter { !$0.isEmpty && !$0.contains(":") && !$0.hasPrefix("=") }.joined()
            return Data(base64Encoded: text) ?? Data()
        }
        var data = body(a)
        data.append(body(b))
        return "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n" + data.base64EncodedString() + "\n-----END PGP PUBLIC KEY BLOCK-----"
    }

    // MARK: - Offer (callee)

    func testOfferRelayInTheTableIsAccepted() throws {
        let offer = try offer(cvArmor: tableArmor(0), cVArmor: tableArmor(1))
        XCTAssertNil(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyOfferFailureCode(offer, recipient: callee, nowMs: nowMs))
        XCTAssertTrue(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyOffer(offer, recipient: callee, nowMs: nowMs))
    }

    func testOfferRelayOutsideTheTableIsRefusedWithTheCheckValue() throws {
        let outside = try outsideArmor("relay check outside table").publicArmor
        let offer = try offer(cvArmor: outside, cVArmor: try tableArmor(1))
        XCTAssertEqual(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyOfferFailureCode(offer, recipient: callee, nowMs: nowMs), "relay_key_check_failed")
        XCTAssertFalse(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyOffer(offer, recipient: callee, nowMs: nowMs))
    }

    func testOfferRelayEqualToTheCalleesOwnMailboxIsRefused() throws {
        // The callee's own mailbox route key is the table's mailbox row; a relay armor equal to it is the same node and is refused.
        let mailbox = try tableArmor(4)
        let owner = try outsideArmor("callee account")
        let secrets = BeamioChatPgpKeychain.Secrets(privateKeyArmor: owner.privateArmor, publicKeyArmor: owner.publicArmor, pgpKeyId: "k",
                                                    routePublicKeyArmor: mailbox, entryDomains: [], siNodes: [], mailboxIp: "", eoa: callee)
        XCTAssertTrue(BeamioChatPgpKeychain.save(secrets))
        let offer = try offer(cvArmor: mailbox, cVArmor: try tableArmor(1))
        XCTAssertEqual(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyOfferFailureCode(offer, recipient: callee, nowMs: nowMs), "relay_key_check_failed")
    }

    func testOfferRelayEqualToPeersMailboxFromSetRoutesIsRefused() throws {
        // Caller mailbox from setRoutes equals cv relayArmor → relay_key_check_failed (B6 §3 / 第 12(2) 条).
        let peerMailbox = try tableArmor(4)
        BeamioConetChatModule.setNativeGateForTests(account: callee, sessionReady: true)
        try installPeerRoute(eoa: caller, routerArmor: peerMailbox)
        let offer = try offer(cvArmor: peerMailbox, cVArmor: try tableArmor(1))
        XCTAssertEqual(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyOfferFailureCode(offer, recipient: callee, nowMs: nowMs), "relay_key_check_failed")
        XCTAssertFalse(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyOffer(offer, recipient: callee, nowMs: nowMs))
    }

    func testOfferWithoutPeerRouteKeepsTableRelayAccepted() throws {
        // No setRoutes peer entry: a table relay is still accepted (missing peer route does not fail alone).
        BeamioConetChatModule.setNativeGateForTests(account: callee, sessionReady: true)
        BeamioConetChatModule.currentSessionForTests()?.routes = []
        let offer = try offer(cvArmor: try tableArmor(0), cVArmor: try tableArmor(1))
        XCTAssertNil(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyOfferFailureCode(offer, recipient: callee, nowMs: nowMs))
    }

    func testOfferRelayFormatFailuresAreCheckFailures() throws {
        let pair = try outsideArmor("relay format")
        let noEncSubkey = try mutatedRelayArmor(id: "relayArmor-no-encryption-subkey")
        XCTAssertFalse(VoiceV4R7RelayFixture.verifier(nodeWatch).relayArmorFormatOK(noEncSubkey), "primary-only armor lacks an encryption subkey")
        let cases: [(String, String)] = [
            ("not a key", "plain text"),
            ("private key block", pair.privateArmor),
            ("two primary keys", joinedKeys(pair.publicArmor, try outsideArmor("relay format second").publicArmor)),
            ("over 8192 bytes", pair.publicArmor.replacingOccurrences(of: "-----BEGIN PGP PUBLIC KEY BLOCK-----\n",
                                                                       with: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nComment: " + String(repeating: "a", count: 8200) + "\n")),
            ("no encryption subkey", noEncSubkey),
        ]
        for (label, armor) in cases {
            let offer = try offer(cvArmor: armor, cVArmor: try tableArmor(1))
            XCTAssertEqual(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyOfferFailureCode(offer, recipient: callee, nowMs: nowMs), "relay_key_check_failed", label)
        }
    }

    /// `mutatedRelayArmor` for one negative row of the shared relay-announce vector.
    private func mutatedRelayArmor(id: String) throws -> String {
        let url = try XCTUnwrap(
            Bundle.module.url(
                forResource: "relay-announce",
                withExtension: "json",
                subdirectory: "voice-v4/vectors/wire"
            ),
            "bundled voice-v4/vectors/wire/relay-announce.json"
        )
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        let negative = try XCTUnwrap(root["negative"] as? [[String: Any]])
        let row = try XCTUnwrap(negative.first { ($0["id"] as? String) == id }, id)
        return try XCTUnwrap(row["mutatedRelayArmor"] as? String, "\(id).mutatedRelayArmor")
    }

    // MARK: - Accept (caller)

    func testAcceptRelayInTheTableIsAccepted() throws {
        let offer = try offer(cvArmor: tableArmor(0), cVArmor: tableArmor(1))
        let accept = try accept(for: offer, evArmor: tableArmor(2), eVArmor: tableArmor(3))
        XCTAssertTrue(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyAccept(accept, offer: offer, recipient: caller, nowMs: nowMs))
    }

    func testAcceptRelayOutsideTheTableIsRefused() throws {
        let offer = try offer(cvArmor: tableArmor(0), cVArmor: tableArmor(1))
        let outside = try outsideArmor("accept relay outside table").publicArmor
        let accept = try accept(for: offer, evArmor: outside, eVArmor: try tableArmor(3))
        XCTAssertFalse(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyAccept(accept, offer: offer, recipient: caller, nowMs: nowMs))
    }

    func testAcceptRelayEqualToPeersMailboxFromSetRoutesIsRefused() throws {
        // Callee mailbox from setRoutes equals ev relayArmor → relay_key_check_failed when the caller verifies the accept.
        let peerMailbox = try tableArmor(5)
        BeamioConetChatModule.setNativeGateForTests(account: caller, sessionReady: true)
        try installPeerRoute(eoa: callee, routerArmor: peerMailbox)
        let offer = try offer(cvArmor: try tableArmor(0), cVArmor: try tableArmor(1))
        let accept = try accept(for: offer, evArmor: peerMailbox, eVArmor: try tableArmor(3))
        XCTAssertEqual(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyAcceptFailureCode(accept, offer: offer, recipient: caller, nowMs: nowMs), "relay_key_check_failed")
        XCTAssertFalse(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyAccept(accept, offer: offer, recipient: caller, nowMs: nowMs))
    }

    func testAcceptRelayFormatFailureIsRefused() throws {
        let offer = try offer(cvArmor: tableArmor(0), cVArmor: tableArmor(1))
        let accept = try accept(for: offer, evArmor: "not a key", eVArmor: try tableArmor(3))
        XCTAssertFalse(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyAccept(accept, offer: offer, recipient: caller, nowMs: nowMs))
    }

    // MARK: - Failure values (A1-2)

    func testAcceptRelayOutsideTheTableGivesTheCheckValue() throws {
        let offer = try offer(cvArmor: tableArmor(0), cVArmor: tableArmor(1))
        let outside = try outsideArmor("accept value outside table").publicArmor
        let accept = try accept(for: offer, evArmor: outside, eVArmor: try tableArmor(3))
        XCTAssertEqual(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyAcceptFailureCode(accept, offer: offer, recipient: caller, nowMs: nowMs), "relay_key_check_failed")
    }

    func testAcceptWithRelaysInTheTableHasNoFailureCode() throws {
        let offer = try offer(cvArmor: tableArmor(0), cVArmor: tableArmor(1))
        let accept = try accept(for: offer, evArmor: tableArmor(2), eVArmor: tableArmor(3))
        XCTAssertNil(VoiceV4R7RelayFixture.verifier(nodeWatch).verifyAcceptFailureCode(accept, offer: offer, recipient: caller, nowMs: nowMs))
    }

    func testAForgedAcceptSignatureIsNotARelayCheckFailure() throws {
        let offer = try offer(cvArmor: tableArmor(0), cVArmor: tableArmor(1))
        var accept = try accept(for: offer, evArmor: try outsideArmor("forged accept").publicArmor, eVArmor: try tableArmor(3))
        accept["sig"] = try XCTUnwrap(BeamioNativeEthSigner.signEip191(privateKey: callerKey, message: "forged"))
        let code = VoiceV4R7RelayFixture.verifier(nodeWatch).verifyAcceptFailureCode(accept, offer: offer, recipient: caller, nowMs: nowMs)
        XCTAssertNotNil(code, "a refused accept carries a value")
        XCTAssertNotEqual(code, "relay_key_check_failed", "a signature failure is a silent drop, not the check value")
    }
}
