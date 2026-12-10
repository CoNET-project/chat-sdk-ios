import Foundation
import XCTest
@testable import ConetChatSDK

/// Inbound call-control signals: the object that admission judges is the object that is delivered (one parse of the signed text).
/// The complete, valid signals come from the shared non-offer vector (bundled, byte-identical to the Android file). Synthetic addresses only.
/// The negative cases are written to fail on the build before the change: they go through the same routing seam with the old semantics.
final class InboundControlSingleHitTests: XCTestCase {
	private struct Shared {
		let localEoa: String
		let nowMs: Int64
		let rows: [String: [String: Any]]
	}

	private var shared: Shared!
	private var session: BeamioConetChatModule.Session!
	private var frameCount = 0
	private var observed: [(type: String, callId: String, sessionId: String, from: String)] = []
	private let armor = "-----BEGIN PGP MESSAGE-----\nsynthetic\n-----END PGP MESSAGE-----"

	override func setUp() {
		super.setUp()
		BeamioConetChatModule.callControlObserver = nil
		_ = BeamioConetChatInboxStore.clear()
		BeamioConetChatCallLedger.clear()
		BeamioVoiceV4CallStage.clear()
		frameCount = 0
		observed = []
		shared = try! loadShared()
		session = BeamioConetChatModule.Session()
		session.eoa = shared.localEoa
		session.ready = true
		BeamioConetChatModule.callControlObserver = { type, callId, sessionId, from in
			self.observed.append((type, callId, sessionId, from))
		}
	}

	override func tearDown() {
		settle()
		BeamioConetChatModule.callControlObserver = nil
		_ = BeamioConetChatInboxStore.clear()
		BeamioConetChatCallLedger.clear()
		BeamioVoiceV4CallStage.clear()
		super.tearDown()
	}

	// MARK: - shared data and envelopes

	private func loadShared() throws -> Shared {
		let url = try XCTUnwrap(
			Bundle.module.url(forResource: "non-offer-admission-shared", withExtension: "json", subdirectory: "voice-v4/vectors/wire"),
			"bundled voice-v4/vectors/wire/non-offer-admission-shared.json"
		)
		let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
		var rows: [String: [String: Any]] = [:]
		for row in try XCTUnwrap(root["cases"] as? [[String: Any]]) {
			if let id = row["id"] as? String { rows[id] = row }
		}
		let localEoa = try XCTUnwrap(root["localEoa"] as? String)
		let nowMs = try XCTUnwrap((root["nowMs"] as? NSNumber)?.int64Value)
		return Shared(localEoa: localEoa, nowMs: nowMs, rows: rows)
	}

	/// The inner signal (or accept) of a shared row, as a dictionary.
	private func inner(_ id: String) throws -> [String: Any] {
		let row = try XCTUnwrap(shared.rows[id], id)
		return try XCTUnwrap((row["accept"] as? [String: Any]) ?? (row["signal"] as? [String: Any]), id)
	}

	/// The retained offer of the shared rows (callId a1…, sessionId b2…): the preconnect controls of this call are admitted.
	private func retainSharedCall() throws {
		let row = try XCTUnwrap(shared.rows["positive_end_preconnect"])
		let offer = try XCTUnwrap(row["offer"] as? [String: Any])
		let callId = try XCTUnwrap(offer["callId"] as? String)
		let sessionId = try XCTUnwrap(offer["sessionId"] as? String)
		let expiresAt = try XCTUnwrap((offer["expiresAt"] as? NSNumber)?.int64Value)
		BeamioVoiceV4CallStage.retain(callId: callId, sessionId: sessionId, expiresAt: expiresAt, owner: shared.localEoa)
	}

	private var peer: String {
		(try! inner("positive_end_preconnect")["from"] as? String) ?? ""
	}

	private func compact(_ value: Any) -> String {
		String(decoding: try! JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]), as: UTF8.self)
	}

	/// A verified envelope: the outer object the signature covers through `text`. The outer `from` is the signer.
	private func envelope(text: String, extra: [String: Any] = [:]) -> String {
		var outer: [String: Any] = ["timestamp": 1, "text": text, "from": peer, "signMessage": "0x00"]
		for (key, value) in extra { outer[key] = value }
		return compact(outer)
	}

	/// `text` wrapped `levels` times as `{"text": …}`: the innermost signal sits at walk depth 2·levels + 1 from the signed text.
	private func nested(_ text: String, levels: Int) -> String {
		var current = text
		for _ in 0..<levels { current = compact(["text": current]) }
		return current
	}

	private func insertAtMiddle(_ text: String, _ piece: String) -> String {
		let mid = text.index(text.startIndex, offsetBy: text.count / 2)
		return String(text[..<mid]) + piece + String(text[mid...])
	}

	/// Routes one verified frame through the routing seam (the whole-line guard, admission, accept path) and waits for its effects.
	@discardableResult
	private func route(_ plaintext: String) -> String {
		frameCount += 1
		let hash = "0x" + String(format: "%064x", frameCount)
		BeamioConetChatModule.InboundRouter.live.routeVerifiedFrame(
			session: session, plaintext: plaintext, from: peer, armorHash: hash, armor: armor, viaDomain: "d",
			generation: BeamioInboxIO.generation, nowMs: shared.nowMs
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

	private func stored(_ hash: String) -> Bool {
		BeamioConetChatInboxStore.hasRecord(armorHash: hash)
	}

	// MARK: - positive controls

	func testARetainedEndIsDeliveredOnceAndTheFrameIsStored() throws {
		try retainSharedCall()
		let hash = route(envelope(text: compact(try inner("positive_end_preconnect"))))
		XCTAssertEqual(observed.count, 1, "the retained end is delivered once")
		XCTAssertEqual(observed.first?.type, "voice_end_v1")
		XCTAssertEqual(observed.first?.callId, "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1")
		XCTAssertEqual(observed.first?.sessionId, "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2")
		XCTAssertEqual(observed.first?.from, peer)
		XCTAssertTrue(stored(hash), "the frame is stored as an ordinary line as well")
	}

	func testARetainedTimeoutIsDelivered() throws {
		try retainSharedCall()
		route(envelope(text: compact(try inner("positive_timeout_preconnect"))))
		XCTAssertEqual(observed.map { $0.type }, ["voice_call_timeout_v1"])
	}

	func testAnEndWithoutAnObserverWaitsAsPendingAndIsDeliveredOnRegistration() throws {
		try retainSharedCall()
		BeamioConetChatModule.callControlObserver = nil
		route(envelope(text: compact(try inner("positive_end_preconnect"))))
		let key = BeamioConetChatCallLedger.key(callId: "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1", sessionId: "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2")
		XCTAssertEqual(BeamioConetChatCallLedger.state(key), .pending, "no call layer: the signal waits as pending")
		XCTAssertTrue(observed.isEmpty)
		BeamioConetChatModule.callControlObserver = { type, callId, sessionId, from in self.observed.append((type, callId, sessionId, from)) }
		settle()
		XCTAssertEqual(observed.map { $0.type }, ["voice_end_v1"], "the pending signal is handed over once the call layer registers")
		XCTAssertEqual(BeamioConetChatCallLedger.state(key), .delivered)
	}

	/// The four sequences of one call: a control of each kind, in order. Legal signals are not refused by the change, and the end or timeout
	/// is handed over once per (callId, sessionId).
	func testFourSequencesOfOneCallDeliverTheEndOnce() throws {
		try retainSharedCall()
		let ringing = envelope(text: compact(try inner("positive_ringing_preconnect")))
		let reject = envelope(text: compact(try inner("positive_reject_preconnect")))
		let accept = envelope(text: compact(try inner("positive_accept_in_window")))
		let end = envelope(text: compact(try inner("positive_end_preconnect")))
		let timeout = envelope(text: compact(try inner("positive_timeout_preconnect")))

		// ringing, then end: the end is delivered once
		observed = []; BeamioConetChatCallLedger.clear()
		let ringingThenEnd = [route(ringing), route(end)]
		XCTAssertEqual(observed.map { $0.type }, ["voice_end_v1"], "ringing → end: end delivered once")
		XCTAssertTrue(ringingThenEnd.allSatisfy { stored($0) }, "ringing → end: both frames stored")

		// ringing, then reject: nothing reaches the call layer
		observed = []; BeamioConetChatCallLedger.clear()
		let ringingThenReject = [route(ringing), route(reject)]
		XCTAssertTrue(observed.isEmpty, "ringing → reject: no hand-over")
		XCTAssertTrue(ringingThenReject.allSatisfy { stored($0) }, "ringing → reject: both frames stored as ordinary lines")

		// accept, then end: the accept is an ordinary line, the end is delivered once
		observed = []; BeamioConetChatCallLedger.clear()
		let acceptThenEnd = [route(accept), route(end)]
		XCTAssertEqual(observed.map { $0.type }, ["voice_end_v1"], "accept → end: end delivered once")
		XCTAssertTrue(acceptThenEnd.allSatisfy { stored($0) })

		// end, then timeout: the same (callId, sessionId) is delivered once
		observed = []; BeamioConetChatCallLedger.clear()
		route(end)
		route(timeout)
		XCTAssertEqual(observed.map { $0.type }, ["voice_end_v1"], "end → timeout: the second signal of the same call is not handed over again")
	}

	/// A plain chat line is kept as an ordinary line and hands nothing over.
	func testAnOrdinaryChatLineIsKeptAndNothingIsHandedOver() {
		let hash = route("{\"text\":\"hello\"}")
		XCTAssertTrue(stored(hash))
		XCTAssertTrue(observed.isEmpty)
	}

	/// The delivery receipt of a legal control line is still excluded (the receipt path uses the same parse).
	func testALegalControlLineStillEarnsNoReceipt() throws {
		try retainSharedCall()
		let line = envelope(text: compact(try inner("positive_end_preconnect")))
		XCTAssertNil(BeamioConetChatModule.receiptEligibleSendId(plaintext: line))
	}

	// MARK: - negative controls (each fails on the build before the change)

	/// Shape D: the signed text is an array whose first object is a well-formed accept and whose second object is an end. Admission judges the
	/// accept; the end must not be handed over.
	func testArrayCarrierDeliversNoEndWhenAdmissionJudgedTheFirstObject() throws {
		try retainSharedCall()
		let carrier = try JSONSerialization.data(withJSONObject: [try inner("positive_accept_in_window"), try inner("positive_end_preconnect")], options: [.sortedKeys])
		let hash = route(envelope(text: String(decoding: carrier, as: UTF8.self)))
		XCTAssertTrue(observed.isEmpty, "the end in the second array item is not handed over")
		XCTAssertTrue(stored(hash), "the frame is judged as the accept it carries: an ordinary line")
	}

	/// Shape T: the end is nested so deep that the envelope walk of the old admission did not reach it, while the call layer did. The end is at
	/// walk depth 7 from the signed text, so admission judges the same object. This call is not retained: admission refuses it, so nothing is
	/// handed over and the whole frame is dropped.
	func testADeepEndOfAnUnretainedCallIsRefusedWithTheWholeFrame() throws {
		let deep = nested(compact(try inner("positive_end_preconnect")), levels: 3)
		let hash = route(envelope(text: deep))
		XCTAssertTrue(observed.isEmpty, "the deep end of an unretained call is not handed over")
		XCTAssertFalse(stored(hash), "the frame is dropped whole: its end was judged by admission and refused")
	}

	/// The same deep nesting for a retained call: admission judges the object at depth 7 and it is delivered once, as the admitted object.
	func testADeepEndOfARetainedCallIsDeliveredOnceAsTheAdmittedObject() throws {
		try retainSharedCall()
		let deep = nested(compact(try inner("positive_end_preconnect")), levels: 3)
		let hash = route(envelope(text: deep))
		XCTAssertEqual(observed.map { $0.type }, ["voice_end_v1"], "the admitted deep end is delivered once")
		XCTAssertEqual(observed.first?.callId, "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1")
		XCTAssertTrue(stored(hash))
	}

	/// Beyond the walk depth the signed text holds no call signal: the line is an ordinary line, and nothing is handed over.
	func testAnEndBeyondTheWalkDepthIsAnOrdinaryLine() throws {
		try retainSharedCall()
		let beyond = nested(compact(try inner("positive_end_preconnect")), levels: 5)
		let hash = route(envelope(text: beyond))
		XCTAssertTrue(observed.isEmpty)
		XCTAssertTrue(stored(hash), "a line beyond the walk depth is kept as an ordinary line")
	}

	/// Shape a standard base64 end with a dash inserted in the middle. The strict decode fails in admission; the call layer must not decode it.
	func testABase64EndWithADashInsertedIsNotDelivered() throws {
		try retainSharedCall()
		let encoded = Data(compact(try inner("positive_end_preconnect")).utf8).base64EncodedString()
		let hash = route(envelope(text: insertAtMiddle(encoded, "-")))
		XCTAssertTrue(observed.isEmpty, "an end whose base64 carries an extra character is not handed over")
		XCTAssertTrue(stored(hash), "it is kept as an ordinary line")
	}

	/// Shape a standard base64 end with a byte-order mark inserted in the middle.
	func testABase64EndWithAByteOrderMarkInsertedIsNotDelivered() throws {
		try retainSharedCall()
		let encoded = Data(compact(try inner("positive_end_preconnect")).utf8).base64EncodedString()
		let hash = route(envelope(text: insertAtMiddle(encoded, "\u{FEFF}")))
		XCTAssertTrue(observed.isEmpty)
		XCTAssertTrue(stored(hash))
	}

	/// A byte-order mark before a standard base64 end, after a space. Strict decoding does not accept it, so admission does not decode it and the
	/// call layer must not either. The real shape (the mark at the very start of the text) is pinned by the next test.
	func testAByteOrderMarkBeforeABase64EndIsNotDelivered() throws {
		try retainSharedCall()
		let encoded = Data(compact(try inner("positive_end_preconnect")).utf8).base64EncodedString()
		let hash = route(envelope(text: " \u{FEFF}" + encoded))
		XCTAssertTrue(observed.isEmpty, "a byte-order mark before the base64 text: not a call signal")
		XCTAssertTrue(stored(hash))
	}

	/// The real shape: a byte-order mark at the very start of the signed text, in front of a standard base64 end. The parse keeps it, as on
	/// Android, so the end is not a call signal and the frame is kept as an ordinary line.
	func testAByteOrderMarkAtTheStartOfABase64EndIsNotDelivered() throws {
		try retainSharedCall()
		let encoded = Data(compact(try inner("positive_end_preconnect")).utf8).base64EncodedString()
		let hash = route(envelope(text: "\u{FEFF}" + encoded))
		XCTAssertTrue(observed.isEmpty, "a byte-order mark at the start of the text: not a call signal")
		XCTAssertTrue(stored(hash), "it is kept as an ordinary line")
	}

	/// Shape C: an unsigned sibling of the text carries a retained control of this call, so admission passes for it. The end in the signed text is
	/// for another call that admission never retained: it must not be handed over.
	func testAnUnsignedSiblingDoesNotAdmitTheEndOfTheSignedText() throws {
		try retainSharedCall()
		var otherEnd = try inner("positive_end_preconnect")
		otherEnd["callId"] = "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1"
		otherEnd["sessionId"] = "d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1"
		let hash = route(envelope(text: nested(compact(otherEnd), levels: 3), extra: ["meta": try inner("positive_ringing_preconnect")]))
		XCTAssertTrue(observed.isEmpty, "the signed end of an unretained call is not handed over")
		XCTAssertFalse(stored(hash), "the frame is judged by its signed end, which admission refuses")
	}
}
