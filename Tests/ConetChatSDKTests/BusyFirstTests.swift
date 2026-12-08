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

	override func setUp() {
		super.setUp()
		BeamioNativeBusyGate.forgetSilent()
		host = BusyHost()
		BeamioNativeBusyGate.register { [host] callId, sessionId in host.answer(excludingCallId: callId, excludingSessionId: sessionId) }
		_ = BeamioCallKeyStore.remove(eoa: local)
	}

	override func tearDown() {
		BeamioNativeBusyGate.register(nil)
		BeamioNativeBusyGate.forgetSilent()
		_ = BeamioCallKeyStore.remove(eoa: local)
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
