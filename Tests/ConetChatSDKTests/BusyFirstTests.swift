import Foundation
import XCTest
@testable import ConetChatSDK

/// The busy-first rules of an inbound call: a call that arrives while another call is unfinished is silent. The host's busy answer is a
/// test double (the provider). Synthetic ids and addresses only.
final class BusyFirstTests: XCTestCase {
	private let local = "0x1563915e194d8cfba1943570603f7606a3115508"
	private let session = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"
	private let callX = "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1"
	private let callA = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
	private let callB = "a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2"
	private let callC = "a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3"
	private let caller = "0x3333333333333333333333333333333333333333"
	private var host = BusyHost()
	private let nowMs: Int64 = 1_796_256_001_000
	private let chain = CallKeyChainMock()
	private var savedTransport: (URL, Data) -> Result<Data, Error> = { _, _ in .failure(AddressPGPChain.ReadError.unconfigured) }
	/// Set by `prepareRouting`: the routed-offer tests installed the chain mock and the verdict recorder, and tearDown undoes them.
	private var routing = false
	/// The callIds of the verdicts the observer received, in order.
	private var announced: [String] = []
	/// The verdict of each announced offer, in the same order.
	private var verdicts: [String] = []
	private var offerTemplate: [String: Any] = [:]
	private var hashCount = 0
	private var nodeWatch: BeamioGuardianNodeWatch!

	override func setUp() {
		super.setUp()
		savedTransport = AddressPGPChain.transport
		BeamioNativeBusyGate.forgetSilent()
		host = BusyHost()
		BeamioNativeBusyGate.register { [host] callId, sessionId in host.answer(excludingCallId: callId, excludingSessionId: sessionId) }
		_ = BeamioCallKeyStore.remove(eoa: local)
	}

	override func tearDown() {
		BeamioNativeBusyGate.register(nil)
		BeamioNativeBusyGate.forgetSilent()
		_ = BeamioCallKeyStore.remove(eoa: local)
		if routing { settle() }
		AddressPGPChain.transport = savedTransport
		BeamioConetChatModule.callKeyVerdictObserver = nil
		_ = BeamioInboxOwner.remove()
		BeamioCallerKeyJudge.forgetVerdicts()
		_ = BeamioConetChatInboxStore.clear()
		BeamioVoiceV4CallStage.clear()
		_ = BeamioConetChatCallLedger.clear()
		if routing { nodeWatch = nil }
		routing = false
		super.tearDown()
	}

	/// Routes one offer of `callId` through the gate and reports whether it was silent. `rang` and `silent` count the two outcomes.
	private func route(_ callId: String, _ counts: Counts) -> Bool {
		BeamioNativeBusyGate.routeOffer(
			localEoa: local, callId: callId, sessionId: session,
			silent: { counts.silent.add() }, judge: { counts.rang.add() }
		)
	}

	// MARK: - the provider and the decision

	func testBusyFirst_noProviderMeansNotBusy() {
		BeamioNativeBusyGate.register(nil)
		XCTAssertFalse(BeamioNativeBusyGate.isBusy(excludingCallId: callA, excludingSessionId: session), "no provider: nothing is busy")
		let counts = Counts()
		XCTAssertFalse(route(callA, counts), "no provider: the offer rings")
		XCTAssertEqual(counts.rang.value, 1)
		XCTAssertEqual(counts.silent.value, 0)
	}

	func testBusyFirst_sameCallerRedialAfterHangupRings() {
		let counts = Counts()
		XCTAssertFalse(route(callX, counts), "the first call rings")
		XCTAssertTrue(route(callA, counts), "a second call while the first rings is silent")
		host.end(callX)
		// the second call hangs up; the same caller redials at once with a new callId
		XCTAssertFalse(route(callB, counts), "the redial after the hangup rings: a silent memory of an earlier call does not hold it")
		XCTAssertEqual(counts.rang.value, 2, "the first call and the redial each ring once")
		XCTAssertEqual(counts.silent.value, 1)
	}

	func testBusyFirst_sameCallerNewCallWhileRingingIsSilentBusy() {
		let counts = Counts()
		XCTAssertFalse(route(callX, counts))
		XCTAssertTrue(route(callA, counts), "a new callId from the same caller while the first rings is silent")
		XCTAssertEqual(counts.silent.value, 1)
		XCTAssertEqual(counts.rang.value, 1, "the new call is not rung")
		XCTAssertEqual(host.lastAsk?.excludingCallId, callA, "the host is asked about the calls other than the new one")
		XCTAssertEqual(host.unfinishedCalls, [callX], "the first call is still unfinished: the new call did not replace it")
	}

	func testBusyFirst_twoNearlySimultaneousOffersOneRingsOneBusy() {
		host.gap = 0.05
		let counts = Counts()
		let start = DispatchSemaphore(value: 0)
		let group = DispatchGroup()
		for callId in [callA, callB] {
			group.enter()
			DispatchQueue.global().async {
				start.wait()
				_ = BeamioNativeBusyGate.routeOffer(
					localEoa: self.local, callId: callId, sessionId: self.session,
					silent: { counts.silent.add() }, judge: { counts.rang.add() }
				)
				group.leave()
			}
		}
		start.signal()
		start.signal()
		XCTAssertEqual(group.wait(timeout: .now() + 10), .success)
		XCTAssertEqual(counts.rang.value, 1, "exactly one of the two rings")
		XCTAssertEqual(counts.silent.value, 1, "exactly one of the two is busy")
	}

	func testBusyFirst_thirdCallRingsAfterFirstEnds() {
		let counts = Counts()
		XCTAssertFalse(route(callX, counts))
		XCTAssertTrue(route(callA, counts), "the second call is silent while the first rings")
		host.end(callX)
		XCTAssertFalse(route(callC, counts), "after the first call ends, the third call rings: the silent second call holds nothing")
		XCTAssertEqual(counts.rang.value, 2)
		XCTAssertEqual(counts.silent.value, 1)
	}

	func testBusyFirst_ringingCountsWithoutCallScreen() {
		let counts = Counts()
		XCTAssertFalse(route(callX, counts), "the first call rings")
		XCTAssertFalse(BeamioVoiceV4CallStage.hasRetained(callId: callX, sessionId: session, nowMs: 0), "the ringing call has no call stage entry")
		XCTAssertTrue(route(callA, counts), "a ringing call without a call screen still makes the next call silent")
		XCTAssertEqual(counts.silent.value, 1)
	}

	func testBusyFirst_alreadySilentKeyDoesNotAskTheProvider() {
		var asked = 0
		XCTAssertEqual(BeamioBusyDecision.decide(alreadySilent: true, providerBusy: { asked += 1; return false }), .silentBusy)
		XCTAssertEqual(asked, 0, "a key already silent is silent without asking the host")
		XCTAssertEqual(BeamioBusyDecision.decide(alreadySilent: false, providerBusy: { asked += 1; return false }), .ring)
		XCTAssertEqual(asked, 1)
	}

	func testBusyFirst_silentKeysAreCappedAt256() {
		// The cap is 256 (U2). The number is written here, not read from the constant, so a change of the constant is caught by this test.
		XCTAssertEqual(BeamioNativeBusyGate.silentLimit, 256)
		let counts = Counts()
		host.alwaysBusy = true
		// 257 silent calls: the first one is dropped past the cap
		let ids = (1...257).map { String(format: "%032x", $0) }
		for id in ids { XCTAssertTrue(route(id, counts)) }
		XCTAssertEqual(counts.silent.value, 257)
		host.alwaysBusy = false
		XCTAssertFalse(route(ids[0], counts), "the oldest silent key was dropped past the limit, so the offer is judged afresh")
		XCTAssertTrue(route(ids[256], counts), "the newest silent key is still kept")
		XCTAssertEqual(counts.rang.value, 1)
	}

	// MARK: - the pending notes and the busy record

	func testBusyFirst_pendingNoteKindRoundTrips() {
		let note = BeamioCallKeyStore.PendingNote(
			sendId: "phone:\(session):busy", peer: caller, createdAt: 1_796_256_000_000, failReason: "", kind: BeamioCallKeyStore.NoteKind.busy
		)
		XCTAssertTrue(BeamioCallKeyStore.save(BeamioCallKeyStore.Document(eoa: local, updatedAt: 1, contacts: [:], pendingNotes: [note])))
		XCTAssertEqual(savedNotes().first?.kind, "busy", "the kind is written and read back")
	}

	func testBusyFirst_pendingNoteSessionIdRoundTrips() {
		let note = BeamioCallKeyStore.PendingNote(
			sendId: "phone:\(session):busy", peer: caller, createdAt: 1_796_256_000_000, failReason: "", sessionId: session
		)
		XCTAssertTrue(BeamioCallKeyStore.save(BeamioCallKeyStore.Document(eoa: local, updatedAt: 1, contacts: [:], pendingNotes: [note])))
		XCTAssertEqual(savedNotes().first?.sessionId, session, "the sessionId is written and read back")
	}

	func testBusyFirst_pendingNoteCallIdRoundTrips() {
		let note = BeamioCallKeyStore.PendingNote(
			sendId: "phone:\(session):busy", peer: caller, createdAt: 1_796_256_000_000, failReason: "", callId: callA
		)
		XCTAssertTrue(BeamioCallKeyStore.save(BeamioCallKeyStore.Document(eoa: local, updatedAt: 1, contacts: [:], pendingNotes: [note])))
		XCTAssertEqual(savedNotes().first?.callId, callA, "the callId is written and read back")
	}

	func testBusyFirst_legacyPendingNoteWithoutNewFieldsReadsAsKeyjudge() throws {
		try writeLegacyFile(notes: legacyKeyjudgeNote())
		let note = try XCTUnwrap(savedNotes().first, "a file written before the new fields still reads")
		XCTAssertEqual(note.kind, "keyjudge", "a note without a kind is a key judgement note")
		XCTAssertEqual(note.sessionId, "")
		XCTAssertEqual(note.callId, "")
		XCTAssertEqual(note.createdAt, 1_796_256_000_000)
	}

	func testBusyFirst_busyRecordWritesOnceAndWaitsWithoutHistory() throws {
		// no history yet: the busy note waits in the account's file
		BeamioCallBusyNote.record(localEoa: local, peer: caller, callId: callA, sessionId: session, createdAt: 1_796_256_000_000, target: nil)
		let waiting = savedNotes()
		XCTAssertEqual(waiting.count, 1)
		XCTAssertEqual(waiting.first?.kind, "busy")
		XCTAssertEqual(waiting.first?.sendId, "phone:\(session):busy")
		XCTAssertEqual(waiting.first?.callId, callA, "the busy note keeps the callId it is written with")
		// the history becomes ready: the note is written once, and a further record of the same call writes nothing
		let log = AppendLog()
		BeamioCallBusyNote.record(localEoa: local, peer: caller, callId: callA, sessionId: session, createdAt: 1_796_256_000_000, target: readyHistory(log))
		BeamioCallBusyNote.record(localEoa: local, peer: caller, callId: callA, sessionId: session, createdAt: 1_796_256_000_000, target: readyHistory(log))
		XCTAssertEqual(log.entries.count, 1, "one busy row for the call")
		let row = try XCTUnwrap(log.entries.first)
		XCTAssertEqual(row["sendId"] as? String, "phone:\(session):busy")
		XCTAssertEqual(row["peer"] as? String, caller)
		XCTAssertEqual(row["dir"] as? String, "in")
		let body = try XCTUnwrap(row["body"] as? String)
		let message = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(body.utf8)) as? [String: Any])
		let record = try XCTUnwrap(message["callRecord"] as? [String: Any])
		XCTAssertEqual(record["status"] as? String, "busy")
		XCTAssertEqual(record["failReason"] as? String, "")
		XCTAssertEqual(record["createdAt"] as? Int, 1_796_256_000_000)
		XCTAssertEqual(record["callId"] as? String, callA)
		XCTAssertTrue(savedNotes().isEmpty, "the written busy note leaves the pending list")
	}

	func testBusyFirst_flushWritesALegacyKeyjudgeNoteAsBefore() throws {
		try writeLegacyFile(notes: legacyKeyjudgeNote())
		let log = AppendLog()
		BeamioCallKeyNotes.flush(localEoa: local, target: readyHistory(log))
		XCTAssertEqual(log.entries.count, 1)
		XCTAssertEqual(log.entries.first?["sendId"] as? String, "keyjudge:\(callX):\(session)")
		XCTAssertTrue(savedNotes().isEmpty, "the written key judgement note leaves the list")
	}

	func testBusyFirst_flushKeepsANoteOfAnUnknownKindAndDeletesNothing() throws {
		try writeLegacyFile(notes: "{\"sendId\":\"future:1\",\"peer\":\"\(caller)\",\"failReason\":\"\",\"kind\":\"future\",\"createdAt\":1796256000000}")
		let log = AppendLog()
		BeamioCallKeyNotes.flush(localEoa: local, target: readyHistory(log))
		XCTAssertEqual(log.entries.count, 0, "this build does not write a note of an unknown kind")
		XCTAssertEqual(savedNotes().map { $0.sendId }, ["future:1"], "the note of an unknown kind is kept")
	}

	func testBusyFirst_busyFloodDoesNotEvictKeyjudgeNotes() {
		var doc = BeamioCallKeyStore.Document(eoa: local, updatedAt: 0, contacts: [:], pendingNotes: [])
		doc = BeamioCallKeyStore.withPendingNote(doc, BeamioCallKeyStore.PendingNote(
			sendId: "keyjudge:\(callX):\(session)", peer: caller, createdAt: 1, failReason: "key_mismatch",
			kind: BeamioCallKeyStore.NoteKind.keyjudge, sessionId: session, callId: callX
		))
		for index in 0..<(BeamioCallKeyStore.pendingLimit + 1) {
			doc = BeamioCallKeyStore.withPendingNote(doc, BeamioCallKeyStore.PendingNote(
				sendId: "phone:s\(index):busy", peer: caller, createdAt: index + 2, failReason: "",
				kind: BeamioCallKeyStore.NoteKind.busy, sessionId: "s\(index)", callId: "c\(index)"
			))
		}
		XCTAssertEqual(doc.pendingNotes.filter { $0.kind == BeamioCallKeyStore.NoteKind.keyjudge }.count, 1,
		               "a flood of busy notes does not evict the key judgement note")
		XCTAssertEqual(doc.pendingNotes.filter { $0.kind == BeamioCallKeyStore.NoteKind.busy }.count, BeamioCallKeyStore.pendingLimit,
		               "busy notes keep their own limit")
	}

	// MARK: - the routed offer (the listen path)

	func testBusyFirst_silentOfferSkipsKeyJudgementAndWritesNoMismatchNote() throws {
		try prepareRouting()
		chain.exists = true   // the caller has a key on the chain: a judgement would read it
		_ = host.answer(excludingCallId: callX, excludingSessionId: session)   // X is ringing
		let hash = try routeFrame(callA)
		settle()
		XCTAssertTrue(chain.keysCalls.isEmpty, "a silent offer makes no key read")
		XCTAssertTrue(announced.isEmpty, "a silent offer announces no verdict")
		XCTAssertFalse(savedNotes().contains { $0.kind == BeamioCallKeyStore.NoteKind.keyjudge }, "a silent offer writes no mismatch note")
		XCTAssertTrue(BeamioConetChatInboxStore.hasRecord(armorHash: hash), "the silent offer is handed to the page")
	}

	func testBusyFirst_silentOfferWritesOneBusyRowOnceTheHistoryIsReady() throws {
		try prepareRouting()
		_ = host.answer(excludingCallId: callX, excludingSessionId: session)
		try routeFrame(callA)
		try routeFrame(callA)   // the same call again: still silent, and its busy row is not written twice
		settle()
		XCTAssertTrue(announced.isEmpty)
		let log = AppendLog()
		BeamioCallKeyNotes.flush(localEoa: local, target: readyHistory(log))
		XCTAssertEqual(log.entries.count, 1, "one busy row for the call")
		XCTAssertEqual(log.entries.first?["sendId"] as? String, "phone:\(session):busy")
		BeamioCallKeyNotes.flush(localEoa: local, target: readyHistory(log))
		XCTAssertEqual(log.entries.count, 1, "a later flush writes nothing more for the call")
	}

	func testBusyFirst_redeliveredSilentOfferStaysSilentAfterTheRingingCallEnds() throws {
		try prepareRouting()
		_ = host.answer(excludingCallId: callX, excludingSessionId: session)
		try routeFrame(callA)
		host.end(callX)
		try routeFrame(callA)   // redelivered after X ended: its silent key is still remembered
		settle()
		XCTAssertTrue(chain.keysCalls.isEmpty, "the redelivery is silent: no key read")
		XCTAssertTrue(announced.isEmpty, "the redelivery announces no verdict")
	}

	func testBusyFirst_silentOfferEndsItsCallStageSoALaterEndSignalIsRefused() throws {
		try prepareRouting()
		_ = host.answer(excludingCallId: callX, excludingSessionId: session)
		try routeFrame(callA)
		settle()
		XCTAssertFalse(BeamioVoiceV4CallStage.hasRetained(callId: callA, sessionId: session, nowMs: nowMs), "the silent call holds no call stage")
		let sender = try XCTUnwrap(offerTemplate["from"] as? String)
		let end: [String: Any] = ["type": "voice_end_v1", "from": sender, "callId": callA, "sessionId": session]
		XCTAssertNotNil(
			BeamioVoiceV4InboundAdmission.admit(end, outerFrom: sender, localEoa: local, nowMs: nowMs),
			"a later end signal for the silent call is refused"
		)
	}

	func testBusyFirst_routedNewCallWhileRingingIsSilentWithItsStageEndedAndABusyNote() throws {
		try prepareRouting()
		_ = host.answer(excludingCallId: callX, excludingSessionId: session)
		try routeFrame(callA)
		settle()
		XCTAssertEqual(host.unfinishedCalls, [callX], "the new call did not replace the ringing one")
		XCTAssertTrue(announced.isEmpty, "the new call is not judged")
		XCTAssertEqual(savedNotes().filter { $0.kind == BeamioCallKeyStore.NoteKind.busy }.map { $0.callId }, [callA], "one busy note for the new call")
		XCTAssertFalse(BeamioVoiceV4CallStage.hasRetained(callId: callA, sessionId: session, nowMs: nowMs), "the new call holds no call stage")
	}

	func testBusyFirst_coldStartSilentBusyWritesBusyRowAndSkipsKeyJudgement() throws {
		try prepareRouting()
		BeamioNativeAccountPointer.setRunAccountForTests(local)   // the synced account of this device
		chain.exists = true
		_ = host.answer(excludingCallId: callX, excludingSessionId: session)   // X is ringing
		let sender = try XCTUnwrap(offerTemplate["from"] as? String)
		BeamioConetChatModule.beginIncomingCallKeyJudgement(callId: callA, sessionId: session, callerEoa: sender)
		settle()
		XCTAssertTrue(chain.keysCalls.isEmpty, "a silent cold-start entry makes no key read")
		XCTAssertTrue(announced.isEmpty, "a silent cold-start entry announces no verdict")
		XCTAssertFalse(savedNotes().contains { $0.kind == BeamioCallKeyStore.NoteKind.keyjudge }, "no mismatch note")
		XCTAssertEqual(savedNotes().filter { $0.kind == BeamioCallKeyStore.NoteKind.busy }.map { $0.callId }, [callA], "one busy note for the call")
		XCTAssertFalse(BeamioVoiceV4CallStage.hasRetained(callId: callA, sessionId: session, nowMs: nowMs), "the silent call holds no call stage")
	}

	/// The fixtures hold one valid offer, the one of `callA`: a channel or signature bound to another callId fails admission. So this test routes
	/// that offer twice. The first routing arrives while `callX` rings and is silent. The second, once `callX` has ended and the silent memory and
	/// the call stage are cleared, rings: it is judged and handed over as an ordinary offer.
	func testBusyFirst_silentOfferCarriesSilentBusyAndOtherOffersDoNot() throws {
		try prepareRouting()
		let sink = EventSink()
		let saved = BeamioConetChatModule.emit
		BeamioConetChatModule.emit = { payload in sink.messages.append(payload) }
		defer { BeamioConetChatModule.emit = saved }
		recordCallerKey()
		_ = host.answer(excludingCallId: callX, excludingSessionId: session)   // X is ringing: the offer is silent
		let silentHash = try routeFrame(callA)
		waitFor { self.messageEvent(sink, armorHash: silentHash) != nil }
		let silent = try XCTUnwrap(messageEvent(sink, armorHash: silentHash), "the silent offer is handed to the page")
		XCTAssertEqual(silent["silentBusy"] as? Bool, true, "a silent offer carries silentBusy")
		XCTAssertTrue(announced.isEmpty, "the silent offer is not judged")
		host.end(callX)   // X ends: nothing rings now, so the offer rings
		BeamioNativeBusyGate.forgetSilent()
		BeamioVoiceV4CallStage.clear()
		let ringHash = try routeFrame(callA)
		waitFor { self.messageEvent(sink, armorHash: ringHash) != nil }
		XCTAssertEqual(announced, [callA], "the ringing offer is judged")
		XCTAssertEqual(verdicts, ["pass_first_contact"], "the ringing offer's caller key passes")
		XCTAssertTrue(BeamioConetChatInboxStore.hasRecord(armorHash: ringHash), "the ringing offer is stored")
		let rang = try XCTUnwrap(messageEvent(sink, armorHash: ringHash), "the offer that rings is handed to the page")
		XCTAssertNil(rang["silentBusy"], "an offer that rings carries no silentBusy")
	}

	func testBusyFirst_clearInboundStateForgetsSilentKeys() throws {
		try prepareRouting()
		_ = host.answer(excludingCallId: callX, excludingSessionId: session)   // X is ringing: the offer is silent
		let key = BeamioNativeBusyGate.silentKey(localEoa: local, callId: callA, sessionId: session)
		BeamioNativeBusyGate.routeOffer(localEoa: local, callId: callA, sessionId: session, silent: {}, judge: {})
		XCTAssertTrue(BeamioNativeBusyGate.isSilentKey(key), "the silent offer is remembered")
		let cleared = expectation(description: "inbound state cleared")
		BeamioConetChatModule.clearInboundState { _ in cleared.fulfill() }
		wait(for: [cleared], timeout: 10)
		XCTAssertFalse(BeamioNativeBusyGate.isSilentKey(key), "a clear of the inbound state forgets the silent keys")
	}

	func testBusyFirst_silentKeyOfOneAccountDoesNotSilenceAnother() {
		let other = "0x4444444444444444444444444444444444444444"
		BeamioNativeBusyGate.register { _, _ in true }   // X is ringing: the offer of `local` is silent
		BeamioNativeBusyGate.routeOffer(localEoa: local, callId: callA, sessionId: session, silent: {}, judge: {})
		BeamioNativeBusyGate.register { _, _ in false }  // nothing is busy any more
		var judged = 0
		let otherSilent = BeamioNativeBusyGate.routeOffer(localEoa: other, callId: callA, sessionId: session, silent: {}, judge: { judged += 1 })
		XCTAssertFalse(otherSilent, "the other account's offer rings: its key was never silent")
		XCTAssertEqual(judged, 1, "the other account's offer is judged")
		let localSilent = BeamioNativeBusyGate.routeOffer(localEoa: local, callId: callA, sessionId: session, silent: {}, judge: {})
		XCTAssertTrue(localSilent, "the silent key of this account stays with it")
	}

	func testBusyFirst_silentOfferKeepsSilentBusyWhenHandedOverAgainOnMount() throws {
		try prepareRouting()
		let sink = EventSink()
		let saved = BeamioConetChatModule.emit
		BeamioConetChatModule.emit = { payload in sink.messages.append(payload) }
		defer { BeamioConetChatModule.emit = saved }
		recordCallerKey()
		_ = host.answer(excludingCallId: callX, excludingSessionId: session)   // X is ringing: the offer is silent
		let silentHash = try routeFrame(callA)
		waitFor { self.messageEvent(sink, armorHash: silentHash) != nil }
		let record = try XCTUnwrap(BeamioConetChatInboxStore.list().first(where: { $0.armorHash == silentHash }), "the silent offer is stored")
		XCTAssertTrue(record.silentBusy, "the stored record keeps the silent mark")
		let line = try XCTUnwrap(messageEvent(sink, armorHash: silentHash)?["line"] as? String, "the stored line")
		let sender = try XCTUnwrap(offerTemplate["from"] as? String)
		let s = BeamioConetChatModule.Session()
		s.eoa = local
		s.ready = true
		// The page attaches again: the stored frame is handed over with the mark it was stored with.
		BeamioConetChatModule.handOverVerified(
			session: s, plaintext: line, from: sender, armorHash: silentHash, viaDomain: "d",
			generation: BeamioInboxIO.generation, silentBusy: record.silentBusy
		)
		waitFor { self.messagePayloads(sink, armorHash: silentHash).count == 2 }
		let again = try XCTUnwrap(messagePayloads(sink, armorHash: silentHash).last, "the frame is handed over again")
		XCTAssertEqual(again["silentBusy"] as? Bool, true, "a silent offer handed over again on mount keeps silentBusy")
	}

	/// Every payload of the page's message event for `armorHash`, in the order they were handed over.
	private func messagePayloads(_ sink: EventSink, armorHash: String) -> [[String: Any]] {
		sink.messages.compactMap { message -> [String: Any]? in
			guard let event = message["event"] as? [String: Any], event["type"] as? String == "event:message",
			      let payload = event["payload"] as? [String: Any], payload["armorHash"] as? String == armorHash
			else { return nil }
			return payload
		}
	}

	private final class EventSink {
		var messages: [[String: Any]] = []
	}

	/// The payload of the page's message event for `armorHash`, once the page has been handed that frame.
	private func messageEvent(_ sink: EventSink, armorHash: String) -> [String: Any]? {
		for message in sink.messages {
			guard let event = message["event"] as? [String: Any], event["type"] as? String == "event:message",
			      let payload = event["payload"] as? [String: Any], payload["armorHash"] as? String == armorHash
			else { continue }
			return payload
		}
		return nil
	}

	/// The chain record of the caller names the subkey of the synthetic key: the caller's key is confirmed, so an offer from it passes.
	private func recordCallerKey() {
		let key = CallKeySynthetic.singleSubkeyKey()
		chain.exists = true
		chain.armor = key.armor
		chain.keyID = String(key.subkeyFp.suffix(16))
	}

	/// Spins the run loop until `condition` holds or ten seconds pass: the page events are delivered on the main queue.
	private func waitFor(_ condition: @escaping () -> Bool) {
		let done = expectation(description: "condition holds")
		let deadline = Date().addingTimeInterval(10)
		func poll() {
			if condition() {
				done.fulfill()
				return
			}
			guard Date() < deadline else { return }
			DispatchQueue.main.asyncAfter(deadline: .now() + 0.02, execute: poll)
		}
		poll()
		wait(for: [done], timeout: 11)
	}

	/// Installs the chain mock and the verdict recorder, as the listen-path tests do, and loads the shared positive offer.
	private func prepareRouting() throws {
		routing = true
		nodeWatch = VoiceV4R7RelayFixture.install((try? VoiceV4R7RelayFixture.infrastructureNodes()) ?? [])
		chain.install()
		chain.readable = true
		chain.exists = false
		BeamioCallerKeyJudge.forgetVerdicts()
		BeamioNativeAccountPointer.setRunAccountForTests(nil)
		_ = BeamioInboxOwner.remove()
		BeamioVoiceV4CallStage.clear()
		_ = BeamioConetChatInboxStore.clear()
		_ = BeamioConetChatCallLedger.clear()
		BeamioConetChatModule.callControlObserver = nil
		BeamioConetChatModule.callKeyVerdictObserver = { [unowned self] callId, _, _, verdict in
			self.announced.append(callId)
			self.verdicts.append(verdict)
		}
		offerTemplate = try positiveOffer()
	}

	/// The shared positive offer of the voice-v4 wire vectors: a valid offer for the local account.
	private func positiveOffer() throws -> [String: Any] {
		let url = try XCTUnwrap(
			Bundle.module.url(forResource: "offer-admission-shared", withExtension: "json", subdirectory: "voice-v4/vectors/wire"),
			"bundled voice-v4/vectors/wire/offer-admission-shared.json"
		)
		let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
		let cases = try XCTUnwrap(root["cases"] as? [[String: Any]])
		let row = try XCTUnwrap(cases.first(where: { ($0["id"] as? String) == "positive_v4_offer" }))
		return try XCTUnwrap(row["offer"] as? [String: Any])
	}

	/// Routes one verified offer of `callId` through the routing seam, as the listen path receives it: the shared positive offer with its ids
	/// replaced. Returns the armor hash of the frame.
	@discardableResult
	private func routeFrame(_ callId: String) throws -> String {
		var offer = offerTemplate
		offer["callId"] = callId
		offer["sessionId"] = session
		let sender = try XCTUnwrap(offer["from"] as? String)
		hashCount += 1
		let hash = "0x" + String(format: "%064x", hashCount)
		let text = String(decoding: try JSONSerialization.data(withJSONObject: offer, options: [.sortedKeys]), as: UTF8.self)
		let envelope: [String: Any] = ["timestamp": 1, "text": text, "from": sender, "signMessage": "0x00"]
		let plaintext = String(decoding: try JSONSerialization.data(withJSONObject: envelope, options: [.sortedKeys]), as: UTF8.self)
		let s = BeamioConetChatModule.Session()
		s.eoa = local
		s.ready = true
		BeamioConetChatModule.InboundRouter(verifier: VoiceV4R7RelayFixture.verifier(nodeWatch)).routeVerifiedFrame(
			session: s, plaintext: plaintext, from: sender, armorHash: hash,
			armor: "-----BEGIN PGP MESSAGE-----\nsynthetic\(hashCount)\n-----END PGP MESSAGE-----", viaDomain: "d",
			generation: BeamioInboxIO.generation, nowMs: nowMs
		)
		return hash
	}

	/// Lets the inbox queue run the work queued so far: the accept path works on it.
	private func settle(rounds: Int = 6) {
		for _ in 0..<rounds {
			let done = expectation(description: "inbox IO round")
			BeamioInboxIO.perform(generation: BeamioInboxIO.generation, { true }) { _ in done.fulfill() }
			wait(for: [done], timeout: 10)
		}
	}

	// MARK: - helpers

	/// The history as a fake target: every entry written is recorded, and the write succeeds at once.
	private final class AppendLog {
		var entries: [[String: Any]] = []
	}

	private func readyHistory(_ log: AppendLog) -> BeamioCallKeyNotes.Target {
		BeamioCallKeyNotes.Target(ready: { true }, append: { entry, done in
			log.entries.append(entry)
			done(true)
		})
	}

	/// The pending notes of the account's caller key file, read back.
	private func savedNotes() -> [BeamioCallKeyStore.PendingNote] {
		guard case .loaded(let doc) = BeamioCallKeyStore.load(eoa: local) else { return [] }
		return doc.pendingNotes
	}

	/// Writes the account's file as it was before the new fields existed, or with a note of an unknown kind: `note` is one note object as JSON.
	private func writeLegacyFile(notes note: String) throws {
		let url = try XCTUnwrap(BeamioCallKeyStore.fileURL(eoa: local))
		let json = "{\"v\":1,\"eoa\":\"\(local)\",\"updatedAt\":1,\"contacts\":{},\"pendingNotes\":[\(note)]}"
		try Data(json.utf8).write(to: url, options: .atomic)
	}

	/// A key judgement note as the build before this change wrote it: no kind, sessionId or callId.
	private func legacyKeyjudgeNote() -> String {
		"{\"sendId\":\"keyjudge:\(callX):\(session)\",\"peer\":\"\(caller)\",\"failReason\":\"key_mismatch\",\"createdAt\":1796256000000}"
	}

	private final class Counts {
		let rang = Counter()
		let silent = Counter()
	}

	private final class Counter {
		private let lock = NSLock()
		private var count = 0
		func add() {
			lock.lock()
			count += 1
			lock.unlock()
		}
		var value: Int {
			lock.lock()
			defer { lock.unlock() }
			return count
		}
	}

	/// The host's busy answer as a test double. A call that rings is unfinished until `end`. `alwaysBusy` answers busy for every call.
	/// `gap` is the time the host takes between judging busy and recording the ringing call: the window a second caller would race into.
	private final class BusyHost {
		private let lock = NSLock()
		private var unfinished: Set<String> = []
		private var asks: [(excludingCallId: String, excludingSessionId: String)] = []
		var alwaysBusy = false
		var gap: TimeInterval = 0

		var lastAsk: (excludingCallId: String, excludingSessionId: String)? {
			lock.lock()
			defer { lock.unlock() }
			return asks.last
		}

		var unfinishedCalls: [String] {
			lock.lock()
			defer { lock.unlock() }
			return unfinished.sorted()
		}

		func answer(excludingCallId: String, excludingSessionId: String) -> Bool {
			lock.lock()
			asks.append((excludingCallId, excludingSessionId))
			let busy = alwaysBusy || unfinished.contains { $0 != excludingCallId }
			lock.unlock()
			if gap > 0 { Thread.sleep(forTimeInterval: gap) }
			if !busy {
				lock.lock()
				unfinished.insert(excludingCallId)
				lock.unlock()
			}
			return busy
		}

		func end(_ callId: String) {
			lock.lock()
			unfinished.remove(callId)
			lock.unlock()
		}
	}
}
