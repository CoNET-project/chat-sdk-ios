import Foundation
import XCTest
@testable import ConetChatSDK

/// Product `BeamioVoiceV4InboundAdmission` + retain registry (protocol §5A / Android D91c3).
final class VoiceV4InboundAdmissionTests: XCTestCase {
	private let from = "0x" + String(repeating: "1", count: 40)
	private let to = "0x" + String(repeating: "2", count: 40)
	private let callId = String(repeating: "a", count: 32)
	private let sessionId = String(repeating: "b", count: 32)
	private let now: Int64 = 1_796_256_001_000
	private let sig = "0x" + String(repeating: "ab", count: 65)

	override func setUp() {
		super.setUp()
		BeamioVoiceV4CallStage.clear()
	}

	override func tearDown() {
		BeamioVoiceV4CallStage.clear()
		super.tearDown()
	}

	private func envelope(_ body: [String: Any], recoveredFrom: String) throws -> String {
		let text = String(data: try JSONSerialization.data(withJSONObject: body), encoding: .utf8)!
		let outer: [String: Any] = [
			"from": recoveredFrom,
			"text": text,
			"signMessage": sig,
			"timestamp": 1,
		]
		return String(data: try JSONSerialization.data(withJSONObject: outer), encoding: .utf8)!
	}

	private func control(
		type: String,
		reason: String? = nil,
		from: String? = nil,
		to: String? = nil,
		callId: String? = nil,
		sessionId: String? = nil,
		extra: [String: Any] = [:]
	) -> [String: Any] {
		var body: [String: Any] = [
			"type": type,
			"proto": 4,
			"callId": callId ?? self.callId,
			"sessionId": sessionId ?? self.sessionId,
			"from": from ?? self.from,
			"to": to ?? self.to,
			"createdAt": now - 1_000,
			"expiresAt": now + 1_000,
			"timestamp": now,
		]
		if let reason { body["reason"] = reason }
		for (k, v) in extra { body[k] = v }
		return body
	}

	/// Retains the call for `owner`: the account that the control frames are admitted to (the recipient). Default: `to`.
	private func retainFixture(expiresAt: Int64? = nil, owner: String? = nil) {
		BeamioVoiceV4CallStage.retain(
			callId: callId, sessionId: sessionId, expiresAt: expiresAt ?? (now + 60_000), owner: owner ?? to
		)
	}

	private func admits(_ body: [String: Any], recoveredFrom: String, recipient: String) throws -> Bool {
		let line = try envelope(body, recoveredFrom: recoveredFrom)
		return BeamioConetChatModule.admitsVerifiedVoiceInbound(
			plaintext: line, recoveredFrom: recoveredFrom, recipientEoa: recipient, nowMs: now
		)
	}

	private func admitCode(_ body: [String: Any], recoveredFrom: String, recipient: String) -> String? {
		BeamioVoiceV4InboundAdmission.admit(
			body, outerFrom: recoveredFrom, localEoa: recipient, nowMs: now
		)
	}

	private func loadAccept() throws -> [String: Any] {
		let url = try XCTUnwrap(
			Bundle.module.url(
				forResource: "offer-accept",
				withExtension: "json",
				subdirectory: "voice-v4/vectors/wire"
			)
		)
		let root = try XCTUnwrap(
			JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any]
		)
		return try XCTUnwrap(root["accept"] as? [String: Any])
	}

	private func loadOffer() throws -> [String: Any] {
		let url = try XCTUnwrap(
			Bundle.module.url(
				forResource: "offer-accept",
				withExtension: "json",
				subdirectory: "voice-v4/vectors/wire"
			)
		)
		let root = try XCTUnwrap(
			JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any]
		)
		return try XCTUnwrap(root["offer"] as? [String: Any])
	}

	// MARK: - CallStage

	func testCallStagePreconnectEndsAfterActiveOrEnded() {
		XCTAssertTrue(BeamioVoiceV4CallStage.isPreconnect(callId: callId, sessionId: sessionId))
		BeamioVoiceV4CallStage.markActive(callId: callId, sessionId: sessionId)
		XCTAssertFalse(BeamioVoiceV4CallStage.isPreconnect(callId: callId, sessionId: sessionId))
		BeamioVoiceV4CallStage.markEnded(callId: callId, sessionId: sessionId)
		BeamioVoiceV4CallStage.markActive(callId: callId, sessionId: sessionId)
		XCTAssertFalse(BeamioVoiceV4CallStage.isPreconnect(callId: callId, sessionId: sessionId))
	}

	// MARK: - Retain required for controls

	func testControlWithoutRetainIsSessionReject() {
		let reject = control(type: "voice_call_reject_v1", reason: "declined", from: to, to: from)
		XCTAssertEqual(admitCode(reject, recoveredFrom: to, recipient: from), "session")
		XCTAssertFalse(try! admits(reject, recoveredFrom: to, recipient: from))
	}

	func testNeverRetainedControlsAreDropped() throws {
		for (type, reason) in [
			("voice_call_ringing_v1", nil as String?),
			("voice_call_reject_v1", "busy"),
			("voice_call_timeout_v1", "timeout"),
			("voice_end_v1", nil),
		] {
			XCTAssertFalse(
				try admits(control(type: type, reason: reason), recoveredFrom: from, recipient: to),
				type
			)
		}
	}

	func testPreconnectControlsAdmitWhenRetainedAndDropMutations() throws {
		retainFixture()
		let kinds: [(String, String?)] = [
			("voice_call_ringing_v1", nil),
			("voice_call_reject_v1", "busy"),
			("voice_call_timeout_v1", "timeout"),
			("voice_end_v1", nil),
		]
		for (type, reason) in kinds {
			XCTAssertTrue(
				try admits(control(type: type, reason: reason), recoveredFrom: from, recipient: to),
				type
			)
			XCTAssertFalse(
				try admits(control(type: type, reason: reason, extra: ["proto": 3]), recoveredFrom: from, recipient: to),
				"\(type) proto 3"
			)
			XCTAssertFalse(
				try admits(control(type: type, reason: reason, extra: ["payer": from]), recoveredFrom: from, recipient: to),
				"\(type) extra key"
			)
			XCTAssertFalse(
				try admits(control(type: type, reason: reason, from: to), recoveredFrom: from, recipient: to),
				"\(type) from mismatch"
			)
			XCTAssertFalse(
				try admits(
					control(type: type, reason: reason, extra: ["expiresAt": now - 1]),
					recoveredFrom: from,
					recipient: to
				),
				"\(type) expired"
			)
		}
		XCTAssertFalse(
			try admits(control(type: "voice_call_reject_v1", reason: "other"), recoveredFrom: from, recipient: to)
		)
	}

	func testChatEndAfterActiveIsNotPreconnect() throws {
		retainFixture(owner: from)
		BeamioConetChatModule.voiceV4MarkActive(callId: callId, sessionId: sessionId)
		let end = control(type: "voice_end_v1", from: to, to: from)
		XCTAssertEqual(admitCode(end, recoveredFrom: to, recipient: from), "not_preconnect")
		XCTAssertFalse(try admits(end, recoveredFrom: to, recipient: from))
	}

	func testPostConnectEndIsDropped() throws {
		retainFixture()
		let end = control(type: "voice_end_v1")
		XCTAssertTrue(try admits(end, recoveredFrom: from, recipient: to))
		BeamioConetChatModule.voiceV4MarkActive(callId: callId, sessionId: sessionId)
		XCTAssertFalse(try admits(end, recoveredFrom: from, recipient: to), "active → drop end")
		BeamioVoiceV4CallStage.clear()
		retainFixture()
		XCTAssertTrue(try admits(end, recoveredFrom: from, recipient: to))
		BeamioConetChatModule.voiceV4MarkEnded(callId: callId, sessionId: sessionId)
		XCTAssertFalse(try admits(end, recoveredFrom: from, recipient: to), "ended → drop end")
	}

	func testPostConnectRejectAndRingingAreDropped() throws {
		retainFixture()
		BeamioVoiceV4CallStage.markActive(callId: callId, sessionId: sessionId)
		XCTAssertFalse(
			try admits(control(type: "voice_call_reject_v1", reason: "declined"), recoveredFrom: from, recipient: to)
		)
		XCTAssertFalse(
			try admits(control(type: "voice_call_ringing_v1"), recoveredFrom: from, recipient: to)
		)
		XCTAssertFalse(
			try admits(control(type: "voice_call_timeout_v1", reason: "timeout"), recoveredFrom: from, recipient: to)
		)
	}

	// MARK: - Retain cap / expiry

	func testRetainCapEvictsOldest() {
		// expiresAt must outlive `now` used by admitCode / admit().
		let expiresAt = now + 60_000
		for i in 0..<1001 {
			let cid = String(format: "%032x", i)
			let sid = String(format: "%032x", i + 1)
			BeamioVoiceV4CallStage.retain(callId: cid, sessionId: sid, expiresAt: expiresAt, owner: to)
		}
		XCTAssertFalse(
			BeamioVoiceV4CallStage.hasRetained(
				callId: String(format: "%032x", 0), sessionId: String(format: "%032x", 1), nowMs: now
			)
		)
		XCTAssertFalse(
			BeamioVoiceV4CallStage.isRetainedPreconnect(
				callId: String(format: "%032x", 0), sessionId: String(format: "%032x", 1), nowMs: now
			)
		)
		XCTAssertTrue(
			BeamioVoiceV4CallStage.hasRetained(
				callId: String(format: "%032x", 1000), sessionId: String(format: "%032x", 1001), nowMs: now
			)
		)
		let rejectOldest = control(
			type: "voice_call_reject_v1",
			reason: "declined",
			callId: String(format: "%032x", 0),
			sessionId: String(format: "%032x", 1)
		)
		XCTAssertEqual(admitCode(rejectOldest, recoveredFrom: from, recipient: to), "session")
		let rejectNewest = control(
			type: "voice_call_reject_v1",
			reason: "declined",
			callId: String(format: "%032x", 1000),
			sessionId: String(format: "%032x", 1001)
		)
		XCTAssertNil(admitCode(rejectNewest, recoveredFrom: from, recipient: to))
	}

	func testRetainExpiresWithOfferExpiresAt() {
		BeamioVoiceV4CallStage.retain(callId: callId, sessionId: sessionId, expiresAt: 1000)
		XCTAssertTrue(BeamioVoiceV4CallStage.hasRetained(callId: callId, sessionId: sessionId, nowMs: 999))
		XCTAssertFalse(BeamioVoiceV4CallStage.hasRetained(callId: callId, sessionId: sessionId, nowMs: 1001))
		XCTAssertEqual(
			admitCode(
				control(type: "voice_call_reject_v1", reason: "declined", extra: ["expiresAt": Int64(2000)]),
				recoveredFrom: from,
				recipient: to
			),
			"session"
		)
	}

	func testInboundOfferRetainsCallForLaterControl() throws {
		let offer = try loadOffer()
		let callee = try XCTUnwrap(offer["to"] as? String)
		let dialer = try XCTUnwrap(offer["from"] as? String)
		func int64(_ value: Any?) -> Int64? {
			if let n = value as? Int64 { return n }
			if let n = value as? Int { return Int64(n) }
			if let n = value as? NSNumber { return n.int64Value }
			return nil
		}
		let created = try XCTUnwrap(int64(offer["createdAt"]))
		let mid = created + 1000
		XCTAssertNil(
			BeamioVoiceV4InboundAdmission.admit(offer, outerFrom: dialer, localEoa: callee, nowMs: mid)
		)
		let oid = try XCTUnwrap(offer["callId"] as? String)
		let osid = try XCTUnwrap(offer["sessionId"] as? String)
		XCTAssertTrue(BeamioVoiceV4CallStage.hasRetained(callId: oid, sessionId: osid, nowMs: mid))
		XCTAssertTrue(BeamioVoiceV4CallStage.isRetainedPreconnect(callId: oid, sessionId: osid, nowMs: mid))
	}

	// MARK: - Accept shape (no recover)

	func testAcceptShapePositiveAndNegatives() throws {
		let accept = try loadAccept()
		let acceptFrom = try XCTUnwrap(accept["from"] as? String)
		let acceptTo = try XCTUnwrap(accept["to"] as? String)
		func int64(_ value: Any?) -> Int64? {
			if let n = value as? Int64 { return n }
			if let n = value as? Int { return Int64(n) }
			if let n = value as? NSNumber { return n.int64Value }
			return nil
		}
		let created = try XCTUnwrap(int64(accept["createdAt"]))
		let expires = try XCTUnwrap(int64(accept["expiresAt"]))
		let mid = created + (expires - created) / 2
		XCTAssertTrue(BeamioVoiceV4.acceptShape(accept, localEoa: acceptTo, nowMs: mid))
		XCTAssertTrue(
			BeamioConetChatModule.admitsVerifiedVoiceInbound(
				plaintext: try envelope(accept, recoveredFrom: acceptFrom),
				recoveredFrom: acceptFrom,
				recipientEoa: acceptTo,
				nowMs: mid
			)
		)
		XCTAssertNil(
			BeamioVoiceV4InboundAdmission.admit(
				accept, outerFrom: acceptFrom, localEoa: acceptTo, nowMs: mid
			),
			"accept does not require retain"
		)
		XCTAssertFalse(
			BeamioConetChatModule.admitsVerifiedVoiceInbound(
				plaintext: try envelope(accept, recoveredFrom: acceptTo),
				recoveredFrom: acceptTo,
				recipientEoa: acceptTo,
				nowMs: mid
			),
			"inner from must equal outer recovered address"
		)
		XCTAssertFalse(BeamioVoiceV4.acceptShape(accept, localEoa: acceptFrom, nowMs: mid), "to must be local")
		var bad = accept
		bad["proto"] = 3
		XCTAssertFalse(BeamioVoiceV4.acceptShape(bad, localEoa: acceptTo, nowMs: mid))
		bad = accept
		bad["extra"] = 1
		XCTAssertFalse(BeamioVoiceV4.acceptShape(bad, localEoa: acceptTo, nowMs: mid))
		bad = accept
		bad["expiresAt"] = mid - 1
		XCTAssertFalse(BeamioVoiceV4.acceptShape(bad, localEoa: acceptTo, nowMs: mid))
	}

	func testNonVoicePlaintextStillPassesAdmission() throws {
		let line = try envelope(["hello": "world"], recoveredFrom: from)
		XCTAssertTrue(
			BeamioConetChatModule.admitsVerifiedVoiceInbound(
				plaintext: line, recoveredFrom: from, recipientEoa: to, nowMs: now
			)
		)
	}
}
