import Foundation
import XCTest
@testable import ConetChatSDK

/// U1: the cold path with no SDK session. An offer that the native call layer fetches is retained before the session
/// guard, so a cancel that arrives after the session is ready is admitted and handed over, not dropped as "session".
/// Synthetic keys and a generated PGP fixture only. Cases that need the PGP framework skip where it is not linked.
final class VoiceV4ColdCancelRetainTests: SecurityFakeTestCase {
	private let sessionId = String(repeating: "2", count: 32)
	private let callee = "0x" + String(repeating: "a", count: 40)
	override func setUp() {
		super.setUp()
		// verifyOffer's relay-key check needs the r7 infrastructure table; without it an on-demand refresh hits the network and fails retain.
		VoiceV4R7RelayFixture.install((try? VoiceV4R7RelayFixture.infrastructureNodes()) ?? [])
		BeamioVoiceV4CallStage.clear()
	}

	override func tearDown() {
		BeamioNativeAccountPointer.clear()
		_ = BeamioChatPgpKeychain.removeRecord(eoa: callee)
		BeamioVoiceV4CallStage.clear()
		VoiceV4R7RelayFixture.uninstall()
		super.tearDown()
	}

	private static func hex(_ digit: Character) -> String { String(repeating: String(digit), count: 32) }

	private static func nowMs() -> Int64 { Int64(Date().timeIntervalSince1970 * 1000) }

	private static func freshKey() -> [UInt8] {
		while true {
			let bytes = (0..<32).map { _ in UInt8.random(in: 0...255) }
			if BeamioNativeEthSigner.isValidKey(bytes) { return bytes }
		}
	}

	private static func address(of key: [UInt8]) -> String {
		BeamioNativeEthSigner.address(privateKey: key)!.lowercased()
	}

	private static func compact(_ value: Any) throws -> String {
		String(decoding: try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]), as: UTF8.self)
	}

	/// The announced relay armor of a self-built channel: one row of the r7 node table (the closed set needs the field present).
	private static let relayArmor: String = ((try? VoiceV4R7RelayFixture.infrastructureNodes())?.first?.armoredPublicKey) ?? ""

	/// An offer from `key` to `to`, signed with the SDK's canonical forms. It passes `BeamioVoiceV4.verifyOffer` at its creation time.
	private static func signedOffer(callId: String, sessionId: String, key: [UInt8], to: String, createdAt: Int64) -> [String: Any] {
		let from = address(of: key)
		let expires = createdAt + 120_000
		func channel(_ role: String, sid: String) -> [String: Any] {
			var ch: [String: Any] = ["sid": sid, "key": "AAAA", "wk": "AAAA", "temp": "0x" + String(repeating: "d", count: 40), "tempPgpFpr": "",
			                         "relayArmor": relayArmor]
			var auth: [String: Any] = ["from": from, "validUntil": expires]
			ch["auth"] = auth
			let canonical = BeamioVoiceV4.authCanonical(callId: callId, sessionId: sessionId, role: role, channel: ch)!
			auth["sig"] = BeamioNativeEthSigner.signEip191(privateKey: key, message: canonical)!
			ch["auth"] = auth
			return ch
		}
		var offer: [String: Any] = [
			"type": "voice_call_offer_v1", "proto": 4, "callId": callId, "sessionId": sessionId,
			"from": from, "to": to, "codec": "opus", "createdAt": createdAt, "expiresAt": expires,
			"timestamp": createdAt, "cv": channel("cv", sid: hex("3")), "cV": channel("cV", sid: hex("4")),
		]
		let canonical = BeamioVoiceV4.offerCanonical(offer)!
		offer["sig"] = BeamioNativeEthSigner.signEip191(privateKey: key, message: canonical)!
		return offer
	}

	/// Stores a generated PGP key for the callee account and sets the account pointer to it. Returns the public armor.
	private func fixtureCalleeKey() throws -> String {
		guard case let .success(pair) = BeamioPGPNative.generateKeyPair(name: "u1-callee") else {
			throw XCTSkip("X-19 is not linked in this build")
		}
		_ = BeamioChatPgpKeychain.removeRecord(eoa: callee)
		XCTAssertTrue(BeamioChatPgpKeychain.save(BeamioChatPgpKeychain.Secrets(
			privateKeyArmor: pair.privateArmor, publicKeyArmor: pair.publicArmor, pgpKeyId: "", routePublicKeyArmor: "",
			entryDomains: [], siNodes: [], mailboxIp: "", eoa: callee)))
		BeamioNativeAccountPointer.set(callee)
		return pair.publicArmor
	}

	/// The fetched row for an offer: the PGP armor of the envelope (encrypted to the callee) and its plaintext.
	private func fetchedRow(offer: [String: Any], callerKey: [UInt8], publicArmor: String) throws -> (armor: String, plaintext: String) {
		let caller = Self.address(of: callerKey)
		let plaintext = try Self.compact([
			"signMessage": "0x00", "from": caller, "text": try Self.compact(offer), "timestamp": 1,
		] as [String: Any])
		let armor = try XCTUnwrap(BeamioPGPNative.encryptArmored(publicArmor: publicArmor, plaintext: Data(plaintext.utf8)))
		return (armor, plaintext)
	}

	func test冷路径无会话取消到达响铃结束() throws {
		let publicArmor = try fixtureCalleeKey()
		let callerKey = Self.freshKey()
		let caller = Self.address(of: callerKey)
		let callId = Self.hex("5")
		let now = Self.nowMs()
		let offer = Self.signedOffer(callId: callId, sessionId: sessionId, key: callerKey, to: callee, createdAt: now)
		let row = try fetchedRow(offer: offer, callerKey: callerKey, publicArmor: publicArmor)

		// No session: the fetched offer is not admitted yet (returns false as before), but it is retained for its call.
		XCTAssertFalse(BeamioConetChatModule.admitFetchedVoiceOffer(
			armor: row.armor, plaintext: row.plaintext, eoa: callee, callId: callId, sessionId: sessionId))
		XCTAssertTrue(BeamioVoiceV4CallStage.hasRetained(callId: callId, sessionId: sessionId, nowMs: Self.nowMs()),
		              "the cold offer retains its call with no session")

		// The cancel arrives: the admission of the signed call signal passes and the cancel is handed over as call control.
		let cancel: [String: Any] = [
			"type": "voice_end_v1", "proto": 4, "callId": callId, "sessionId": sessionId, "from": caller, "to": callee,
			"createdAt": now, "expiresAt": now + 60_000, "timestamp": now,
		]
		let cancelPlaintext = try Self.compact(["signMessage": "0x00", "from": caller, "text": try Self.compact(cancel), "timestamp": 1] as [String: Any])
		let hit = try XCTUnwrap(BeamioConetChatModule.signedCallSignalHit(plaintext: cancelPlaintext), "the signed text holds the cancel")
		XCTAssertTrue(BeamioConetChatModule.admitsVerifiedVoiceInbound(
			hit: hit, recoveredFrom: caller, recipientEoa: callee, nowMs: Self.nowMs()), "the cancel is admitted for the retained call")
		switch BeamioConetChatCallControl.judge(plaintext: cancelPlaintext, signer: caller, hit: hit) {
		case .deliver(let type, _, _, _):
			XCTAssertEqual(type, "voice_end_v1")
		case .drop:
			XCTFail("the cancel is handed over as call control")
		}
	}

	/// Negative control: an offer already past its expiry is not retained, so a cancel for it is not admitted.
	func testNegativeControlExpiredOfferIsNotRetained() throws {
		let publicArmor = try fixtureCalleeKey()
		let callerKey = Self.freshKey()
		let callId = Self.hex("6")
		let now = Self.nowMs()
		let offer = Self.signedOffer(callId: callId, sessionId: sessionId, key: callerKey, to: callee, createdAt: now - 200_000)
		let row = try fetchedRow(offer: offer, callerKey: callerKey, publicArmor: publicArmor)

		XCTAssertFalse(BeamioConetChatModule.admitFetchedVoiceOffer(
			armor: row.armor, plaintext: row.plaintext, eoa: callee, callId: callId, sessionId: sessionId))
		XCTAssertFalse(BeamioVoiceV4CallStage.hasRetained(callId: callId, sessionId: sessionId, nowMs: Self.nowMs()),
		               "an expired offer is not retained")
	}
}
