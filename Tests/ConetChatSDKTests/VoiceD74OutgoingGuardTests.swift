import XCTest
@testable import ConetChatSDK

/// Outgoing voice guard parity with Android `VoiceV4OutgoingGuard`,
/// the four voice-bubble wire shapes, control and accept admission with a checksum outer address, and the init clear policy.
/// Synthetic addresses, and the shared offer/accept wire vector only.
final class VoiceD74OutgoingGuardTests: XCTestCase {
	private let local = "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"
	private let target = "0x1563915e194d8cfba1943570603f7606a3115508"
	private let stranger = "0x00000000000000000000000000000000000000f1"
	private let callId = String(repeating: "a", count: 32)
	private let sessionId = String(repeating: "b", count: 32)
	private let now: Int64 = 1_796_256_001_000
	private var nodeWatch: BeamioGuardianNodeWatch!

	override func setUp() {
		super.setUp()
		nodeWatch = VoiceV4R7RelayFixture.install((try? VoiceV4R7RelayFixture.infrastructureNodes()) ?? [])
		BeamioVoiceV4CallStage.clear()
	}

	override func tearDown() {
		BeamioVoiceV4CallStage.clear()
		nodeWatch = nil
		super.tearDown()
	}

	// MARK: - Builders

	private func json(_ object: [String: Any]) -> String {
		String(data: try! JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]), encoding: .utf8)!
	}

	/// The control body (ringing, reject, timeout, end) and the plain accept body, in the shape the admission tests use.
	private func control(type: String, reason: String? = nil, from: String, to: String) -> [String: Any] {
		var body: [String: Any] = [
			"type": type, "proto": 4, "callId": callId, "sessionId": sessionId,
			"from": from, "to": to, "createdAt": now - 1_000, "expiresAt": now + 1_000, "timestamp": now,
		]
		if let reason { body["reason"] = reason }
		return body
	}

	/// The voice bubble as PWA 331b9622 sends it (`chat.tsx` wirePayload): no top-level `type`, the manifest carries `voice_message_v1`.
	private var voiceBubbleNested: String {
		json([
			"sendId": "s-d74-2", "from": "me", "text": "", "createdAt": 1_796_256_001_000,
			"voiceMessage": [
				"type": "voice_message_v1", "key": "AQEBAQ==", "iv": "AgICAg==", "mime": "audio/webm",
				"durationMs": 1200, "sizeBytes": 3072, "fragmentHash": "0x" + String(repeating: "cd", count: 32),
			],
		])
	}

	/// Shape 1: the manifest itself at the top level, `type` = voice_message_v1 with exactly the seven manifest keys (voiceMessage.ts, the 157.3 manifest).
	private var voiceBubbleTopLevel: String {
		json([
			"type": "voice_message_v1", "key": "AQEBAQ==", "iv": "AgICAg==", "mime": "audio/webm",
			"durationMs": 1200, "sizeBytes": 3072, "fragmentHash": "0x" + String(repeating: "cd", count: 32),
		])
	}

	/// Shape 1 with extra envelope keys beside a top-level type. The 1:1 guard allows it; the group mailbox guard refuses it (its manifest rule
	/// wants exactly seven keys at the top level). Recorded as a finding in the receipt, not changed here.
	private var voiceBubbleTopLevelWithEnvelope: String {
		json([
			"type": "voice_message_v1", "sendId": "s-d74-1", "text": "", "createdAt": 1_796_256_001_000,
			"voiceMessage": ["key": "AQEBAQ==", "iv": "AgICAg==", "mime": "audio/webm", "durationMs": 1200, "sizeBytes": 3072],
		])
	}

	private func check(_ payload: String, from: String? = nil, to: String? = nil) -> String? {
		BeamioVoiceV4OutgoingGuard(verifier: VoiceV4R7RelayFixture.verifier(nodeWatch)).check(payload: payload, localEoa: from ?? local, targetEoa: to ?? target, nowMs: now)
	}

	private func vectorRoot() throws -> [String: Any] {
		let url = try XCTUnwrap(Bundle.module.url(forResource: "offer-accept", withExtension: "json", subdirectory: "voice-v4/vectors/wire"))
		return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
	}

	private func int64(_ value: Any?) -> Int64? {
		if let n = value as? Int64 { return n }
		if let n = value as? Int { return Int64(n) }
		if let n = value as? NSNumber { return n.int64Value }
		return nil
	}

	/// EIP-55 checksum form of a lower-case address (the form `ethers.verifyMessage` returns for the outer recovery).
	private func eip55(_ address: String) -> String {
		let lower = Array(address.lowercased().dropFirst(2).utf8)
		let hash = BeamioNativeEthSigner.keccak256(lower)
		var out = "0x"
		for (i, c) in lower.enumerated() {
			let nibble = (hash[i / 2] >> (i % 2 == 0 ? 4 : 0)) & 0x0f
			let isHexLetter = c >= UInt8(ascii: "a") && c <= UInt8(ascii: "f")
			out.append(isHexLetter && nibble >= 8 ? Character(UnicodeScalar(c - 32)) : Character(UnicodeScalar(c)))
		}
		return out
	}

	// MARK: - The four voice-bubble wire shapes (send path)

	/// Shape 1: top-level `type` = voice_message_v1. The guard allows it.
	func testShape1TopLevelVoiceMessageIsSent() {
		XCTAssertNil(check(voiceBubbleTopLevel))
	}

	/// Shape 2: the PWA form, `voiceMessage.type` = voice_message_v1 with no top-level type. The guard allows it.
	func testShape2NestedVoiceMessageIsSent() {
		XCTAssertNil(check(voiceBubbleNested))
	}

	/// Shape 3: the payload after a temporary PGP encryption is an armored message. The guard reads the text only; the armor carries no `"type":"voice`.
	/// Synthetic armor text, not a real OpenPGP message (no temporary key is generated in this test).
	func testShape3ArmoredPayloadIsSent() {
		let armor = "-----BEGIN PGP MESSAGE-----\n\nwcBMA0synthetic==\n=abcd\n-----END PGP MESSAGE-----"
		XCTAssertNil(check(armor))
		XCTAssertFalse(BeamioVoiceMailboxGuard.refusesChatText(armor), "the group path reads the armor text too")
	}

	/// Shape 4: the group path (`handleSendGroup`) does not call `BeamioVoiceV4OutgoingGuard`. It uses `BeamioVoiceMailboxGuard.refusesChatText`,
	/// so the voice bubble of shapes 1 and 2 must pass that guard too.
	func testShape4GroupPathVoiceBubblesAreNotRefusedByTheMailboxGuard() {
		XCTAssertFalse(BeamioVoiceMailboxGuard.refusesChatText(voiceBubbleTopLevel))
		XCTAssertFalse(BeamioVoiceMailboxGuard.refusesChatText(voiceBubbleNested))
	}

	/// Finding (current behaviour, not changed here): shape 1 with envelope keys beside the type is refused before the outgoing guard on both paths.
	/// `handleSend` runs `refusesChatText` first (it answers not_supported) and `handleSendGroup` runs it as well.
	/// The PWA sends shape 2 (nested), which passes both paths.
	func testMailboxGuardRefusesTheTopLevelShapeWithEnvelopeKeysOnBothPaths() {
		XCTAssertTrue(BeamioVoiceMailboxGuard.refusesChatText(voiceBubbleTopLevelWithEnvelope))
		XCTAssertFalse(BeamioVoiceMailboxGuard.refusesChatText(voiceBubbleNested))
	}

	// MARK: - Text pattern and other voice types

	func testPlainTextIsSent() {
		XCTAssertNil(check("hello"))
		XCTAssertNil(check(json(["type": "text", "text": "hi", "voiceMessage": ["type": "voice_message_v1"]])), "a nested voice bubble inside a text payload is sent")
	}

	func testAnotherVoiceTypeAtTheTopLevelIsRefused() {
		XCTAssertEqual(check(json(["type": "voice_call_busy_v1", "from": local, "to": target])), "bad_voice_signal")
		XCTAssertEqual(check(json(["type": "voiceFrame", "payload": "x"])), "bad_voice_signal")
	}

	/// Negative control: payloads that do not parse as a JSON object keep the text pattern (Android `malformedVoice`).
	func testUnparseableVoiceTextIsStillRefused() {
		XCTAssertEqual(check("{\"type\":\"voice_call_x_v1\","), "bad_voice_signal")
		XCTAssertEqual(check("{\"type\":\"voice_message_v1\", broken"), "bad_voice_signal")
	}

	// MARK: - Control frames and accept

	func testRetainedPreconnectRingingIsSent() {
		BeamioVoiceV4CallStage.retain(callId: callId, sessionId: sessionId, expiresAt: now + 60_000)
		XCTAssertNil(check(json(control(type: "voice_call_ringing_v1", from: local, to: target))))
	}

	func testUnretainedControlIsRefused() {
		XCTAssertEqual(check(json(control(type: "voice_call_ringing_v1", from: local, to: target))), "bad_voice_signal")
	}

	func testControlAfterMarkActiveIsRefused() {
		BeamioVoiceV4CallStage.retain(callId: callId, sessionId: sessionId, expiresAt: now + 60_000)
		BeamioVoiceV4CallStage.markActive(callId: callId, sessionId: sessionId)
		XCTAssertEqual(check(json(control(type: "voice_call_ringing_v1", from: local, to: target))), "bad_voice_signal")
	}

	/// A plain accept is refused even when the call is retained: the callback accept travels in the protected temporary-PGP message only.
	func testPlainAcceptIsRefusedEvenWhenRetained() {
		BeamioVoiceV4CallStage.retain(callId: callId, sessionId: sessionId, expiresAt: now + 60_000)
		XCTAssertEqual(check(json(control(type: "voice_call_accept_v1", from: local, to: target))), "bad_voice_signal")
	}

	/// An outbound offer that passes the guard writes its retained row, and a later control of that call is then sent.
	func testOutboundOfferThatVerifiesWritesTheRetainedRow() throws {
		let offer = try XCTUnwrap(try vectorRoot()["offer"] as? [String: Any])
		let dialer = try XCTUnwrap(offer["from"] as? String)
		let callee = try XCTUnwrap(offer["to"] as? String)
		let created = try XCTUnwrap(int64(offer["createdAt"]))
		let oid = try XCTUnwrap(offer["callId"] as? String)
		let osid = try XCTUnwrap(offer["sessionId"] as? String)
		let mid = created + 1_000
		XCTAssertNil(BeamioVoiceV4OutgoingGuard(verifier: VoiceV4R7RelayFixture.verifier(nodeWatch)).check(payload: json(offer), localEoa: dialer, targetEoa: callee, nowMs: mid))
		XCTAssertTrue(BeamioVoiceV4CallStage.isRetainedPreconnect(callId: oid, sessionId: osid, nowMs: mid))
	}

	// MARK: - checksum outer address, lower-case inner `from`

	func testChecksumOuterAcceptWithLowerCaseInnerIsAdmitted() throws {
		let accept = try XCTUnwrap(try vectorRoot()["accept"] as? [String: Any])
		let acceptFrom = try XCTUnwrap(accept["from"] as? String)
		let acceptTo = try XCTUnwrap(accept["to"] as? String)
		let created = try XCTUnwrap(int64(accept["createdAt"]))
		XCTAssertEqual(acceptFrom, acceptFrom.lowercased(), "the inner from of the vector is lower case")
		XCTAssertNotEqual(eip55(acceptFrom), acceptFrom, "the checksum form differs from the inner form")
		XCTAssertNil(BeamioVoiceV4InboundAdmission.admit(accept, outerFrom: eip55(acceptFrom), localEoa: acceptTo, nowMs: created + 1_000))
		XCTAssertEqual(BeamioVoiceV4InboundAdmission.admit(accept, outerFrom: eip55(stranger), localEoa: acceptTo, nowMs: created + 1_000), "inner_from_mismatch",
		               "a different signer is still refused")
	}

	func testChecksumOuterControlWithLowerCaseInnerIsAdmittedOnlyForTheSameSigner() {
		BeamioVoiceV4CallStage.retain(callId: callId, sessionId: sessionId, expiresAt: now + 60_000, owner: local)
		let body = control(type: "voice_call_ringing_v1", from: target, to: local)
		XCTAssertNil(BeamioVoiceV4InboundAdmission.admit(body, outerFrom: eip55(target), localEoa: local, nowMs: now))
		XCTAssertEqual(BeamioVoiceV4InboundAdmission.admit(body, outerFrom: eip55(stranger), localEoa: local, nowMs: now), "inner_from_mismatch")
	}

	/// Reserved slot (/): the shared "checksum outer" vector bytes come from Android and are checked by sha256 when they arrive.
	/// Until then this case only reserves the name and the assertion skeleton.
	func testChecksumOuterSharedVectorSlot() throws {
		throw XCTSkip("reserved slot: shared checksum-outer vector bytes pending from the Android side")
	}

	// MARK: - init clears the retained calls on an account change only

	func testSameAccountReInitKeepsTheRetainedCall() {
		BeamioVoiceV4CallStage.retain(callId: callId, sessionId: sessionId, expiresAt: now + 60_000)
		if BeamioConetChatModule.initClearsCallStage(previousEoa: local, nextEoa: eip55(local)) { BeamioVoiceV4CallStage.clear() }
		XCTAssertTrue(BeamioVoiceV4CallStage.hasRetained(callId: callId, sessionId: sessionId, nowMs: now), "the same account (checksum case) keeps the call")
		XCTAssertNil(check(json(control(type: "voice_call_ringing_v1", from: local, to: target))), "and a later control is still sent")
	}

	func testAccountChangeInitClearsTheRetainedCall() {
		BeamioVoiceV4CallStage.retain(callId: callId, sessionId: sessionId, expiresAt: now + 60_000)
		XCTAssertTrue(BeamioConetChatModule.initClearsCallStage(previousEoa: local, nextEoa: target))
		BeamioVoiceV4CallStage.clear()
		XCTAssertFalse(BeamioVoiceV4CallStage.hasRetained(callId: callId, sessionId: sessionId, nowMs: now))
	}

	func testFirstInitWithoutAPreviousSessionClearsNothing() {
		XCTAssertFalse(BeamioConetChatModule.initClearsCallStage(previousEoa: nil, nextEoa: local))
	}
}
