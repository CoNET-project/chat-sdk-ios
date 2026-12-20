import Foundation
import XCTest
@testable import ConetChatSDK

/// A refused call signal that is authentic, well formed, addressed to this account and has expired is confirmed to the mailbox, whatever this
/// device remembers of its call. Nothing else happens for it: it is not stored, not shown and not handed over, and the admission keeps its
/// verdict. Every other refused frame is left on the server.
/// The signals are the shared wire vectors. No network: the session has a route key but the wallet has no signer, so an attempted ack fails before
/// any POST and is seen as one entry of the retry book.
final class ExpiredSignalAckTests: XCTestCase {
	private let routeKey = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nsynthetic-route\n-----END PGP PUBLIC KEY BLOCK-----"
	private let armor = "-----BEGIN PGP MESSAGE-----\nsynthetic\n-----END PGP MESSAGE-----"
	private let stranger = "0x" + String(repeating: "3", count: 40)
	private let controls = [
		"positive_ringing_preconnect", "positive_reject_preconnect", "positive_timeout_preconnect", "positive_end_preconnect",
	]
	private var offer: [String: Any] = [:]
	private var rows: [String: [String: Any]] = [:]
	private var caller = ""
	private var callee = ""
	private var frameCount = 0
	private var observed: [String] = []
	private var messages = 0

	override func setUpWithError() throws {
		try super.setUpWithError()
		reset()
		offer = try XCTUnwrap(try vector("offer-accept")["offer"] as? [String: Any])
		for row in try XCTUnwrap(try vector("non-offer-admission-shared")["cases"] as? [[String: Any]]) {
			if let id = row["id"] as? String { rows[id] = row }
		}
		caller = try XCTUnwrap(offer["from"] as? String)
		callee = try XCTUnwrap(offer["to"] as? String)
		BeamioConetChatModule.callControlObserver = { type, _, _, _ in self.observed.append(type) }
		BeamioConetChatModule.nativeObserver = { out in
			if (out["event"] as? [String: Any])?["type"] as? String == "event:message" { self.messages += 1 }
		}
	}

	override func tearDown() {
		settle()
		reset()
		BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
		super.tearDown()
	}

	private func reset() {
		BeamioConetChatModule.callControlObserver = nil
		BeamioConetChatModule.nativeObserver = nil
		BeamioConetChatModule.gossipRetry.clear()
		BeamioConetChatSignBroker.clearSigner()
		_ = BeamioConetChatInboxStore.clear()
		BeamioConetChatCallLedger.clear()
		BeamioVoiceV4CallStage.clear()
		frameCount = 0
		observed = []
		messages = 0
	}

	// MARK: - helpers

	private func vector(_ name: String) throws -> [String: Any] {
		let url = try XCTUnwrap(Bundle.module.url(forResource: name, withExtension: "json", subdirectory: "voice-v4/vectors/wire"), name)
		return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any], name)
	}

	private func signal(_ id: String, _ changes: [String: Any?] = [:]) throws -> [String: Any] {
		let row = try XCTUnwrap(rows[id], id)
		return changed(try XCTUnwrap((row["signal"] as? [String: Any]) ?? (row["accept"] as? [String: Any]), id), changes)
	}

	/// `body` with the fields of `changes` set; a nil value removes the field.
	private func changed(_ body: [String: Any], _ changes: [String: Any?]) -> [String: Any] {
		var out = body
		for (key, value) in changes { out[key] = value }
		return out
	}

	private func ms(_ body: [String: Any], _ field: String) -> Int64 {
		(body[field] as? NSNumber)?.int64Value ?? 0
	}

	/// The call of the vectors, placed by this account (`caller`) to `peer`.
	private func retainCall(owner: String? = nil, peer: String? = nil) {
		BeamioVoiceV4CallStage.retain(
			callId: offer["callId"] as? String ?? "", sessionId: offer["sessionId"] as? String ?? "", expiresAt: ms(offer, "expiresAt"),
			owner: owner ?? caller, peer: peer ?? callee
		)
	}

	private func markActive() {
		BeamioVoiceV4CallStage.markActive(callId: offer["callId"] as? String ?? "", sessionId: offer["sessionId"] as? String ?? "")
	}

	private func compact(_ value: Any) throws -> String {
		String(decoding: try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]), as: UTF8.self)
	}

	private func envelope(_ body: [String: Any], from: String, _ changes: [String: Any?] = [:]) throws -> String {
		try compact(changed(["timestamp": 1, "text": try compact(body), "from": from, "signMessage": "0x00"], changes))
	}

	private func session(_ eoa: String, route: String? = nil) -> BeamioConetChatModule.Session {
		let s = BeamioConetChatModule.Session()
		s.eoa = eoa
		s.ready = true
		s.ownRouteArmoredPublicKey = route ?? routeKey
		return s
	}

	private func nextHash() -> String {
		frameCount += 1
		return "0x" + String(format: "%064x", 0xE0000 + frameCount)
	}

	/// Routes one frame whose outer signature recovered `signer`, and waits for its effects.
	@discardableResult
	private func route(
		_ body: [String: Any], signer: String, local: String, nowMs: Int64, envelopeFrom: String? = nil, envelopeChanges: [String: Any?] = [:],
		routeKey key: String? = nil, hash: String? = nil
	) throws -> String {
		let hash = hash ?? nextHash()
		BeamioConetChatModule.InboundRouter.live.routeVerifiedFrame(
			session: session(local, route: key), plaintext: try envelope(body, from: envelopeFrom ?? signer, envelopeChanges), from: signer,
			armorHash: hash, armor: armor, viaDomain: "d", generation: BeamioInboxIO.generation, nowMs: nowMs
		)
		settle()
		return hash
	}

	private func settle(rounds: Int = 6) {
		for _ in 0..<rounds {
			let done = expectation(description: "inbox IO round")
			BeamioInboxIO.perform(generation: BeamioInboxIO.generation, { true }) { _ in done.fulfill() }
			wait(for: [done], timeout: 10)
		}
	}

	private func ackAttempts(_ hash: String) -> Int {
		BeamioConetChatModule.gossipRetry.failures[hash] ?? 0
	}

	/// The frame left nothing behind on this device.
	private func assertNothingHandedOver(_ hash: String, _ label: String) {
		XCTAssertFalse(BeamioConetChatInboxStore.hasRecord(armorHash: hash), "\(label): not stored")
		XCTAssertEqual(messages, 0, "\(label): not shown")
		XCTAssertEqual(observed, [], "\(label): not handed to the call layer")
		let key = BeamioConetChatCallLedger.key(callId: offer["callId"] as? String ?? "", sessionId: offer["sessionId"] as? String ?? "")
		XCTAssertEqual(BeamioConetChatCallLedger.state(key), BeamioConetChatCallLedger.State.none, "\(label): the call ledger is untouched")
	}

	// MARK: - confirmed: authentic and expired

	func testAnExpiredOfferIsAckedAndNothingElse() throws {
		let late = ms(offer, "expiresAt") + 1
		let hash = try route(offer, signer: caller, local: callee, nowMs: late)
		XCTAssertEqual(ackAttempts(hash), 1, "the expired offer is confirmed to the mailbox")
		assertNothingHandedOver(hash, "expired offer")
		XCTAssertNil(
			BeamioVoiceV4CallStage.peer(callId: offer["callId"] as? String ?? "", sessionId: offer["sessionId"] as? String ?? ""),
			"an expired offer retains no call"
		)
		XCTAssertEqual(
			BeamioVoiceV4InboundAdmission.admit(offer, outerFrom: caller, localEoa: callee, nowMs: late), "time", "the verdict is unchanged"
		)
	}

	/// A cold start: the device remembers no call at all.
	func testExpiredControlsAndAcceptsAreAckedWithoutARetainedCall() throws {
		for id in controls + ["positive_accept_in_window"] {
			let body = try signal(id)
			let late = ms(body, "expiresAt") + 1
			let hash = try route(body, signer: callee, local: caller, nowMs: late)
			XCTAssertEqual(ackAttempts(hash), 1, "\(id): confirmed to the mailbox")
			assertNothingHandedOver(hash, id)
			XCTAssertNil(
				BeamioVoiceV4CallStage.peer(callId: body["callId"] as? String ?? "", sessionId: body["sessionId"] as? String ?? ""),
				"\(id): no call is retained for it"
			)
			XCTAssertEqual(
				BeamioVoiceV4InboundAdmission.admit(body, outerFrom: callee, localEoa: caller, nowMs: late),
				id == "positive_accept_in_window" ? "time" : "session", "\(id): the verdict is unchanged"
			)
		}
	}

	/// What the device remembers of the call plays no part. The admission refuses all of these, and its verdict is not asked.
	func testExpiredControlsAreAckedWhateverTheRetainedCallSays() throws {
		let states: [(String, () -> Void)] = [
			("retained", { self.retainCall() }),
			("ended", {
				self.retainCall()
				BeamioVoiceV4CallStage.markEnded(callId: self.offer["callId"] as? String ?? "", sessionId: self.offer["sessionId"] as? String ?? "")
			}),
			("answered", { self.retainCall(); self.markActive() }),
			("of another account", { self.retainCall(owner: self.stranger) }),
			("with no other party recorded", { self.retainCall(peer: "") }),
			("with another party recorded", { self.retainCall(peer: self.stranger) }),
		]
		for id in controls {
			let body = try signal(id)
			for (label, setUp) in states {
				BeamioVoiceV4CallStage.clear()
				setUp()
				let hash = try route(body, signer: callee, local: caller, nowMs: ms(body, "expiresAt") + 1)
				XCTAssertEqual(ackAttempts(hash), 1, "\(id), call \(label)")
				assertNothingHandedOver(hash, "\(id), call \(label)")
			}
		}
	}

	/// The control expires before its call: the retained call and its stage stay as they were, and so do the verdicts.
	func testAnExpiredControlOfALiveCallIsAckedAndTheCallIsKept() throws {
		let callId = try XCTUnwrap(offer["callId"] as? String), sessionId = try XCTUnwrap(offer["sessionId"] as? String)
		for (id, active, verdict) in [
			("reject_control_expired", false, "time"), ("reject_control_expired", true, "not_preconnect"), ("end_after_active_expired", true, "time"),
		] {
			BeamioVoiceV4CallStage.clear()
			retainCall()
			if active { markActive() }
			let body = try signal(id)
			let late = ms(body, "expiresAt") + 1
			let hash = try route(body, signer: callee, local: caller, nowMs: late)
			XCTAssertEqual(ackAttempts(hash), 1, "\(id), \(verdict)")
			assertNothingHandedOver(hash, "\(id), \(verdict)")
			XCTAssertEqual(BeamioVoiceV4InboundAdmission.admit(body, outerFrom: callee, localEoa: caller, nowMs: late), verdict, id)
			XCTAssertEqual(BeamioVoiceV4CallStage.peer(callId: callId, sessionId: sessionId), callee, "\(id): still retained")
			XCTAssertEqual(BeamioVoiceV4CallStage.isPreconnect(callId: callId, sessionId: sessionId), !active, "\(id): same stage")
		}
	}

	// MARK: - not confirmed

	func testARefusedOfferWithAnyOtherFaultIsNotAcked() throws {
		let late = ms(offer, "expiresAt") + 1
		let otherSig = "0x" + String(repeating: "ab", count: 65)
		var cv = try XCTUnwrap(offer["cv"] as? [String: Any])
		cv["wk"] = cv["key"]
		let cases: [(String, [String: Any], String, String, String?)] = [
			("inner signature", changed(offer, ["sig": otherSig]), caller, callee, nil),
			("channel changed after signing", changed(offer, ["cv": cv]), caller, callee, nil),
			("proto 3", changed(offer, ["proto": 3]), caller, callee, nil),
			("extra key", changed(offer, ["extra": 1]), caller, callee, nil),
			("another recipient", offer, caller, stranger, nil),
			("another signer", offer, stranger, callee, nil),
			("envelope from is not the signer", offer, caller, callee, stranger),
			("dated after its expiry", changed(offer, ["createdAt": late, "timestamp": late]), caller, callee, nil),
			("dated ahead of the clock", changed(offer, ["createdAt": late + 1, "timestamp": late + 1]), caller, callee, nil),
			("no expiresAt", changed(offer, ["expiresAt": nil]), caller, callee, nil),
			("expiresAt is text", changed(offer, ["expiresAt": "1"]), caller, callee, nil),
		]
		for (label, body, signer, local, envelopeFrom) in cases {
			let hash = try route(body, signer: signer, local: local, nowMs: late, envelopeFrom: envelopeFrom)
			XCTAssertEqual(ackAttempts(hash), 0, "\(label): left on the server")
			assertNothingHandedOver(hash, label)
		}
		// In its window, with a broken signature: the refusal has nothing to do with time.
		let hash = try route(changed(offer, ["sig": otherSig]), signer: caller, local: callee, nowMs: ms(offer, "createdAt") + 1_000)
		XCTAssertEqual(ackAttempts(hash), 0, "a bad signature in the window")
	}

	/// A control that is still valid and came before its call: it must stay on the server.
	func testAValidControlWithoutItsCallIsNotAcked() throws {
		for id in controls {
			let body = try signal(id)
			let inTime = try route(body, signer: callee, local: caller, nowMs: ms(body, "createdAt") + 1)
			XCTAssertEqual(ackAttempts(inTime), 0, "\(id): early, not expired")
			let lastMoment = try route(body, signer: callee, local: caller, nowMs: ms(body, "expiresAt"))
			XCTAssertEqual(ackAttempts(lastMoment), 0, "\(id): the last valid moment")
			assertNothingHandedOver(inTime, id)
		}
	}

	/// The call is retained in each of these, so nothing but the named fault stands against the signal.
	func testAnExpiredControlWithAnyFaultIsNotAcked() throws {
		for id in controls {
			let body = try signal(id)
			let late = ms(body, "expiresAt") + 1
			let hasReason = body["reason"] != nil
			let cases: [(String, [String: Any], String, String?)] = [
				("inner from is not the signer", body, stranger, nil),
				("envelope from is not the signer", body, callee, stranger),
				("another recipient", changed(body, ["to": stranger]), callee, nil),
				("proto 3", changed(body, ["proto": 3]), callee, nil),
				("extra key", changed(body, ["extra": 1]), callee, nil),
				("no sessionId", changed(body, ["sessionId": nil]), callee, nil),
				("callId is not hex", changed(body, ["callId": String(repeating: "z", count: 32)]), callee, nil),
				("a reason that is not allowed", changed(body, ["reason": hasReason ? "other" : "declined"]), callee, nil),
				("no timestamp", changed(body, ["timestamp": nil]), callee, nil),
				("a timestamp ahead of the clock", changed(body, ["timestamp": late + 1]), callee, nil),
				("dated after its expiry", changed(body, ["createdAt": late]), callee, nil),
				("dated ahead of the clock", changed(body, ["createdAt": late + 1]), callee, nil),
				("createdAt is not a whole number", changed(body, ["createdAt": Double(ms(body, "createdAt")) + 0.5]), callee, nil),
				("no expiresAt", changed(body, ["expiresAt": nil]), callee, nil),
			]
			for (label, frame, signer, envelopeFrom) in cases {
				BeamioVoiceV4CallStage.clear()
				retainCall()
				let hash = try route(frame, signer: signer, local: caller, nowMs: late, envelopeFrom: envelopeFrom)
				XCTAssertEqual(ackAttempts(hash), 0, "\(id), \(label): left on the server")
				assertNothingHandedOver(hash, "\(id), \(label)")
			}
		}
	}

	func testAnExpiredAcceptWithAnyFaultIsNotAcked() throws {
		let accept = try signal("positive_accept_in_window")
		let late = ms(accept, "expiresAt") + 1
		let cases: [(String, [String: Any], String)] = [
			("inner from is not the signer", accept, stranger),
			("another recipient", changed(accept, ["to": stranger]), callee),
			("proto 3", changed(accept, ["proto": 3]), callee),
			("extra key", changed(accept, ["timestamp": 1]), callee),
			("no video channel", changed(accept, ["eV": nil]), callee),
			("malformed signature", changed(accept, ["sig": "0x00"]), callee),
			("dated after its expiry", changed(accept, ["createdAt": late]), callee),
			("dated ahead of the clock", changed(accept, ["createdAt": late + 1]), callee),
		]
		for (label, body, signer) in cases {
			let hash = try route(body, signer: signer, local: caller, nowMs: late)
			XCTAssertEqual(ackAttempts(hash), 0, "\(label): left on the server")
			assertNothingHandedOver(hash, label)
		}
	}

	/// Only the signed `text` is the signal, as a whole: a signal further down in it, or a second one in an unsigned field, proves nothing.
	func testAnExpiredSignalInAnInconsistentEnvelopeIsNotAcked() throws {
		var frames = [(offer, caller, callee)]
		for id in controls + ["positive_accept_in_window"] { frames.append((try signal(id), callee, caller)) }
		for (body, signer, local) in frames {
			let type = body["type"] as? String ?? ""
			let late = ms(body, "expiresAt") + 1
			func proven(_ changes: [String: Any?], recovered: String? = nil) throws -> Bool {
				let line = try envelope(body, from: signer, changes)
				let hit = try XCTUnwrap(BeamioConetChatModule.signedCallSignalHit(plaintext: line), type)
				return BeamioConetChatModule.isAuthenticExpiredSignal(
					plaintext: line, hit: hit, recoveredFrom: recovered ?? signer, recipientEoa: local, nowMs: late
				)
			}
			XCTAssertTrue(try proven([:]), "\(type): the intact envelope")
			XCTAssertTrue(
				try proven([:], recovered: "0x" + signer.dropFirst(2).uppercased()), "\(type): the recovered signer in another letter case"
			)
			XCTAssertTrue(try proven(["extra": ["a": 1]]), "\(type): an unsigned field without a signal")
			let faults: [(String, [String: Any?])] = [
				("a signal nested in the text", ["text": try compact(["note": body])]),
				("a signal in a list", ["text": try compact([body])]),
				("a signal in an unsigned field", ["extra": try signal("positive_end_preconnect")]),
				("a blank signMessage", ["signMessage": " "]),
				("no signMessage", ["signMessage": nil]),
				("no envelope from", ["from": nil]),
			]
			for (label, changes) in faults {
				XCTAssertFalse(try proven(changes), "\(type), \(label)")
				let hash = try route(body, signer: signer, local: local, nowMs: late, envelopeChanges: changes)
				XCTAssertEqual(ackAttempts(hash), 0, "\(type), \(label): left on the server")
				assertNothingHandedOver(hash, "\(type), \(label)")
			}
		}
	}

	/// The outer signature did not verify (here it is missing): an expired offer that is valid in itself is still not confirmed.
	func testAnExpiredOfferWithoutAVerifiedEnvelopeIsNotAcked() throws {
		BeamioConetChatModule.setNativeGateForTests(account: callee, sessionReady: true)
		let s = try XCTUnwrap(BeamioConetChatModule.currentSessionForTests())
		s.ownRouteArmoredPublicKey = routeKey
		let hash = nextHash()
		let line = try compact(["timestamp": 1, "text": try compact(offer), "from": caller] as [String: Any])
		BeamioConetChatModule.handleInbound(origin: s, plaintext: line, armorHash: hash, viaDomain: "d", armor: armor)
		settle()
		XCTAssertEqual(ackAttempts(hash), 0)
		assertNothingHandedOver(hash, "unverified envelope")
	}

	// MARK: - the ack itself

	func testNoRouteKeyOrNoArmorHashQueuesNothing() throws {
		let late = ms(offer, "expiresAt") + 1
		let hash = try route(offer, signer: caller, local: callee, nowMs: late, routeKey: "")
		XCTAssertEqual(ackAttempts(hash), 0, "no route key: nothing is sent or queued")
		try route(offer, signer: caller, local: callee, nowMs: late, hash: "")
		XCTAssertTrue(BeamioConetChatModule.gossipRetry.failures.isEmpty, "no armorHash: nothing is sent or queued")
	}

	func testACopyWhileTheAckIsInFlightDoesNotStartASecondOne() throws {
		let hash = nextHash()
		XCTAssertTrue(BeamioConetChatModule.beginGossipAck(hash))
		defer { BeamioConetChatModule.endGossipAck(hash) }
		try route(offer, signer: caller, local: callee, nowMs: ms(offer, "expiresAt") + 1, hash: hash)
		XCTAssertEqual(ackAttempts(hash), 0, "the ack in flight answers for this copy")
	}

	/// The judgement itself records nothing: a retained call is still there for the admission, and an offer is not retained.
	func testTheJudgementChangesNoCallState() throws {
		let callId = try XCTUnwrap(offer["callId"] as? String), sessionId = try XCTUnwrap(offer["sessionId"] as? String)
		let late = ms(offer, "expiresAt") + 1
		XCTAssertTrue(BeamioVoiceV4InboundAdmission.isAuthenticExpiredSignal(offer, outerFrom: caller, localEoa: callee, nowMs: late))
		XCTAssertNil(BeamioVoiceV4CallStage.peer(callId: callId, sessionId: sessionId))
		retainCall()
		let end = try signal("positive_end_preconnect")
		XCTAssertTrue(BeamioVoiceV4InboundAdmission.isAuthenticExpiredSignal(end, outerFrom: callee, localEoa: caller, nowMs: late))
		XCTAssertEqual(BeamioVoiceV4CallStage.peer(callId: callId, sessionId: sessionId), callee)
		XCTAssertFalse(
			BeamioVoiceV4InboundAdmission.isAuthenticExpiredSignal(end, outerFrom: callee, localEoa: caller, nowMs: ms(end, "expiresAt")),
			"expiresAt itself is still valid"
		)
	}
}
