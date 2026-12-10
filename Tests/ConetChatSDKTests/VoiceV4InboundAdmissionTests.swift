import Foundation
import XCTest
@testable import ConetChatSDK

/// Product `BeamioVoiceV4InboundAdmission` + retain registry (protocol §5A / Android).
final class VoiceV4InboundAdmissionTests: XCTestCase {
	private let from = "0x" + String(repeating: "1", count: 40)
	private let to = "0x" + String(repeating: "2", count: 40)
	private let callId = String(repeating: "a", count: 32)
	private let sessionId = String(repeating: "b", count: 32)
	private let now: Int64 = 1_796_256_001_000
	private let sig = "0x" + String(repeating: "ab", count: 65)

	override func setUp() {
		super.setUp()
		VoiceV4R7RelayFixture.install((try? VoiceV4R7RelayFixture.infrastructureNodes()) ?? [])
		BeamioVoiceV4CallStage.clear()
	}

	override func tearDown() {
		BeamioVoiceV4CallStage.clear()
		VoiceV4R7RelayFixture.uninstall()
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
	/// `peer` is the other party of the call (F7 sender check). Default: `from`, the caller of the fixture.
	private func retainFixture(expiresAt: Int64? = nil, owner: String? = nil, peer: String? = nil) {
		BeamioVoiceV4CallStage.retain(
			callId: callId, sessionId: sessionId, expiresAt: expiresAt ?? (now + 60_000), owner: owner ?? to, peer: peer ?? from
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

	/// Protocol 5A F7: after connect, a voice_end_v1 from the other party (here `to`, the peer of this account `from`) is admitted.
	func testChatEndAfterActiveFromThePeerIsAdmitted() throws {
		retainFixture(owner: from, peer: to)
		BeamioConetChatModule.voiceV4MarkActive(callId: callId, sessionId: sessionId)
		let end = control(type: "voice_end_v1", from: to, to: from)
		XCTAssertNil(admitCode(end, recoveredFrom: to, recipient: from))
		XCTAssertTrue(try admits(end, recoveredFrom: to, recipient: from))
	}

	func testPostConnectEndIsDroppedAfterEnded() throws {
		retainFixture()
		let end = control(type: "voice_end_v1")
		XCTAssertTrue(try admits(end, recoveredFrom: from, recipient: to))
		BeamioConetChatModule.voiceV4MarkActive(callId: callId, sessionId: sessionId)
		XCTAssertTrue(try admits(end, recoveredFrom: from, recipient: to), "active → the F7 end of the peer is admitted")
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
		// expiresAt must outlive `now` used by admitCode / admit.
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

	// MARK: - F7 after connect (protocol 5A, Peter 2026-12-09)

	private let stranger = "0x" + String(repeating: "3", count: 40)

	/// A `voice_end_v1` frame of this call: nine keys, proto 4, the window around `at` (created 1 s before, expires 1 s after).
	private func endFrame(
		from sender: String? = nil, to recipient: String? = nil, at nowMs: Int64? = nil,
		extra: [String: Any] = [:], drop: [String] = []
	) -> [String: Any] {
		let t = nowMs ?? now
		var body = control(type: "voice_end_v1", from: sender, to: recipient, extra: [
			"createdAt": t - 1_000, "expiresAt": t + 1_000, "timestamp": t,
		])
		for (key, value) in extra { body[key] = value }
		for key in drop { body.removeValue(forKey: key) }
		return body
	}

	/// The admission code judged at `nowMs` for the account `recipient`, from the authenticated `sender`.
	private func admitAt(_ body: [String: Any], sender: String, recipient: String, nowMs: Int64) -> String? {
		BeamioVoiceV4InboundAdmission.admit(body, outerFrom: sender, localEoa: recipient, nowMs: nowMs)
	}

	/// The call is retained (owner `to`, peer `from`) and marked active.
	private func activeFixture(expiresAt: Int64? = nil) {
		retainFixture(expiresAt: expiresAt, owner: to, peer: from)
		BeamioVoiceV4CallStage.markActive(callId: callId, sessionId: sessionId)
	}

	func testF7EndFromThePeerIsHandedOverAfterActive() throws {
		activeFixture()
		XCTAssertNil(admitCode(endFrame(), recoveredFrom: from, recipient: to))
		XCTAssertTrue(try admits(endFrame(), recoveredFrom: from, recipient: to))
	}

	func testF7EndFromAStrangerIsRefusedAfterActive() {
		activeFixture()
		XCTAssertEqual(admitCode(endFrame(from: stranger), recoveredFrom: stranger, recipient: to), "not_preconnect")
	}

	func testF7EndToAnotherAccountIsRefusedAfterActive() {
		activeFixture()
		// Shared vector end_after_active_to_not_local → recipient (peer OK, to ≠ local).
		XCTAssertEqual(admitCode(endFrame(to: stranger), recoveredFrom: from, recipient: to), "recipient")
	}

	func testF7OutsideTheWindowIsRefusedAfterActive() {
		activeFixture()
		// Shared vector end_after_active_expired / ahead → time (peer + shape OK).
		XCTAssertEqual(
			admitCode(endFrame(at: now + 400_000), recoveredFrom: from, recipient: to), "time", "created more than 300 s ahead"
		)
		XCTAssertEqual(
			admitCode(endFrame(extra: ["expiresAt": now - 1]), recoveredFrom: from, recipient: to), "time", "expired"
		)
	}

	func testF7KeepsTheClosedShapeAfterActive() {
		activeFixture()
		let refused: [(String, [String: Any])] = [
			("proto 3", endFrame(extra: ["proto": 3])),
			("reason key", endFrame(extra: ["reason": "declined"])),
			("extra key", endFrame(extra: ["payer": from])),
			("no proto", endFrame(drop: ["proto"])),
			("no expiresAt", endFrame(drop: ["expiresAt"])),
		]
		for (label, body) in refused {
			// Shared vector end_after_active_* shape cases → shape (peer OK).
			XCTAssertEqual(admitCode(body, recoveredFrom: from, recipient: to), "shape", label)
		}
		XCTAssertNil(admitCode(endFrame(), recoveredFrom: from, recipient: to), "the nine-key frame of the peer is admitted")
	}

	func testF7RingingRejectAndTimeoutStayRefusedAfterActive() {
		activeFixture()
		XCTAssertEqual(admitCode(control(type: "voice_call_ringing_v1"), recoveredFrom: from, recipient: to), "not_preconnect")
		XCTAssertEqual(
			admitCode(control(type: "voice_call_reject_v1", reason: "declined"), recoveredFrom: from, recipient: to), "not_preconnect"
		)
		XCTAssertEqual(
			admitCode(control(type: "voice_call_timeout_v1", reason: "timeout"), recoveredFrom: from, recipient: to), "not_preconnect"
		)
	}

	/// The retained row of an active call outlives the offer expiresAt (the 15-minute bound no longer ends it).
	func testActiveRowOutlivesTheOfferExpiry() {
		activeFixture(expiresAt: now + 1_000)
		let later = now + 20 * 60_000
		XCTAssertNil(admitAt(endFrame(at: later), sender: from, recipient: to, nowMs: later))
		XCTAssertTrue(BeamioVoiceV4CallStage.hasRetained(callId: callId, sessionId: sessionId, nowMs: later))
	}

	/// Before connect the row still expires with the offer.
	func testPreconnectRowStillExpiresWithTheOffer() {
		retainFixture(expiresAt: now + 1_000, owner: to, peer: from)
		let later = now + 20 * 60_000
		XCTAssertEqual(admitAt(endFrame(at: later), sender: from, recipient: to, nowMs: later), "session")
	}

	func testF7AfterEndedIsRefused() {
		activeFixture()
		BeamioConetChatModule.voiceV4MarkEnded(callId: callId, sessionId: sessionId)
		XCTAssertEqual(admitCode(endFrame(), recoveredFrom: from, recipient: to), "session")
	}

	/// No peer recorded (a retain without the other party) refuses F7 for that call: fail closed.
	func testF7IsRefusedWhenNoPeerWasRecorded() {
		BeamioVoiceV4CallStage.retain(callId: callId, sessionId: sessionId, expiresAt: now + 60_000, owner: to)
		BeamioVoiceV4CallStage.markActive(callId: callId, sessionId: sessionId)
		XCTAssertEqual(admitCode(endFrame(), recoveredFrom: from, recipient: to), "not_preconnect")
	}

	/// The inbound offer records its sender as the peer when it is admitted, so the callee's F7 check uses the offer's caller.
	func testInboundOfferRecordsTheCallerAsPeerForF7() throws {
		let offer = try loadOffer()
		let callee = try XCTUnwrap(offer["to"] as? String)
		let dialer = try XCTUnwrap(offer["from"] as? String)
		let created = try XCTUnwrap((offer["createdAt"] as? NSNumber)?.int64Value)
		let mid = created + 1000
		XCTAssertNil(BeamioVoiceV4InboundAdmission.admit(offer, outerFrom: dialer, localEoa: callee, nowMs: mid))
		let oid = try XCTUnwrap(offer["callId"] as? String)
		let osid = try XCTUnwrap(offer["sessionId"] as? String)
		BeamioVoiceV4CallStage.markActive(callId: oid, sessionId: osid)
		var frame = endFrame(from: dialer, to: callee, at: mid)
		frame["callId"] = oid
		frame["sessionId"] = osid
		XCTAssertNil(admitAt(frame, sender: dialer, recipient: callee, nowMs: mid))
		var other = endFrame(from: stranger, to: callee, at: mid)
		other["callId"] = oid
		other["sessionId"] = osid
		XCTAssertEqual(admitAt(other, sender: stranger, recipient: callee, nowMs: mid), "not_preconnect")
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
