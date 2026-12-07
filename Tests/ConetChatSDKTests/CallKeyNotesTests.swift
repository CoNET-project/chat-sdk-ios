import Foundation
import XCTest
@testable import ConetChatSDK

/// The history note of a denied call: one entry per sendId, written when the history is ready and has synced once, kept pending otherwise.
/// The history is a fake target: every entry the store is asked to write is recorded. Synthetic addresses only.
final class CallKeyNotesTests: XCTestCase {
	private let local = "0x2222222222222222222222222222222222222222"
	private let peer = "0x1111111111111111111111111111111111111111"
	private let callId = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
	private let sessionId = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"
	private let createdAt = 1_796_256_001_000

	private final class FakeHistory {
		var ready = false
		var accept = true
		var appended: [[String: Any]] = []

		var target: BeamioCallKeyNotes.Target {
			BeamioCallKeyNotes.Target(ready: { self.ready }, append: { entry, done in
				self.appended.append(entry)
				done(self.accept)
			})
		}
	}

	override func setUp() {
		super.setUp()
		_ = BeamioCallKeyStore.remove(eoa: local)
	}

	override func tearDown() {
		_ = BeamioCallKeyStore.remove(eoa: local)
		super.tearDown()
	}

	private func pendingCount() -> Int {
		guard case .loaded(let doc) = BeamioCallKeyStore.load(eoa: local) else { return 0 }
		return doc.pendingNotes.count
	}

	private func pendingNotes() -> [BeamioCallKeyStore.PendingNote] {
		guard case .loaded(let doc) = BeamioCallKeyStore.load(eoa: local) else { return [] }
		return doc.pendingNotes
	}

	/// The awaiting entries: the notes whose offer has not been seen (no createdAt).
	private func awaitingCount() -> Int {
		pendingNotes().filter { $0.createdAt == nil }.count
	}

	/// The notes that carry a createdAt.
	private func createdAtCount() -> Int {
		pendingNotes().filter { $0.createdAt != nil }.count
	}

	private func hexId(_ index: Int) -> String {
		String(repeating: String(format: "%02x", index), count: 16)
	}

	private func deny(_ target: BeamioCallKeyNotes.Target?) {
		BeamioCallKeyNotes.noteVerdict(.denyMismatch, localEoa: local, peer: peer, callId: callId, sessionId: sessionId, createdAt: createdAt, target: target)
	}

	func testADeniedCallWritesOneEntryWhenTheHistoryIsReadyAndSynced() throws {
		let history = FakeHistory()
		history.ready = true
		deny(history.target)
		XCTAssertEqual(history.appended.count, 1)
		let entry = try XCTUnwrap(history.appended.first)
		XCTAssertEqual(entry["peer"] as? String, peer)
		XCTAssertEqual(entry["dir"] as? String, "in")
		XCTAssertEqual(entry["sendId"] as? String, "keyjudge:\(callId):\(sessionId)")
		let raw = try XCTUnwrap(entry["body"] as? String)
		let body = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(raw.utf8)) as? [String: Any])
		XCTAssertEqual(body["from"] as? String, "them")
		XCTAssertEqual(body["text"] as? String, "")
		XCTAssertEqual(body["sendId"] as? String, "keyjudge:\(callId):\(sessionId)")
		let record = try XCTUnwrap(body["callRecord"] as? [String: Any])
		XCTAssertEqual(record["direction"] as? String, "incoming")
		XCTAssertEqual(record["status"] as? String, "failed")
		XCTAssertEqual(record["callId"] as? String, callId)
		XCTAssertEqual(record["sessionId"] as? String, sessionId)
		XCTAssertEqual(record["peerAddress"] as? String, peer)
		XCTAssertEqual(record["failReason"] as? String, "key_mismatch")
		XCTAssertEqual(pendingCount(), 0)
	}

	/// A deny whose offer has not been seen waits as an awaiting entry, and no clock drops it.
	func testAColdStartDenyWaitsForItsOfferWithoutATimeLimit() {
		BeamioCallKeyNotes.noteVerdict(.denyMismatch, localEoa: local, peer: peer, callId: callId, sessionId: sessionId, createdAt: nil, target: nil)
		XCTAssertEqual(pendingCount(), 1)
		BeamioCallKeyNotes.flush(localEoa: local, target: nil)
		XCTAssertEqual(pendingCount(), 1, "an awaiting entry waits for its offer; a clock reading does not drop it")
	}

	/// An offer that comes after the replay window still joins its awaiting entry, and is written at the offer's time.
	func testALateOfferJoinsItsAwaitingEntryAndIsWrittenAtTheOffersTime() throws {
		let history = FakeHistory()
		BeamioCallKeyNotes.noteVerdict(.denyMismatch, localEoa: local, peer: peer, callId: callId, sessionId: sessionId, createdAt: nil, target: nil)
		BeamioCallKeyNotes.flush(localEoa: local, target: history.target)
		XCTAssertEqual(awaitingCount(), 1, "nothing is written while the offer is not seen")
		deny(history.target)
		XCTAssertEqual(awaitingCount(), 0, "the offer replaces the awaiting entry")
		XCTAssertEqual(createdAtCount(), 1)
		history.ready = true
		BeamioCallKeyNotes.flush(localEoa: local, target: history.target)
		XCTAssertEqual(history.appended.count, 1)
		XCTAssertEqual(history.appended.first?["ts"] as? Int, createdAt)
		XCTAssertEqual(pendingCount(), 0)
	}

	/// The awaiting entries are capped at 32 per account: the oldest is dropped, the newest kept.
	func testAnAwaitingEntryIsCappedAt32AndTheOldestIsEvicted() {
		for index in 0 ..< 33 {
			BeamioCallKeyNotes.noteVerdict(.denyMismatch, localEoa: local, peer: peer, callId: hexId(index), sessionId: sessionId, createdAt: nil, target: nil)
		}
		XCTAssertEqual(awaitingCount(), 32)
		let sendIds = pendingNotes().map { $0.sendId }
		XCTAssertFalse(sendIds.contains("keyjudge:\(hexId(0)):\(sessionId)"))
		XCTAssertTrue(sendIds.contains("keyjudge:\(hexId(32)):\(sessionId)"))
	}

	/// The awaiting cap is apart: 32 awaiting entries do not evict the 50 notes that carry a createdAt, which keep their own cap.
	func testNotesWithACreatedAtKeepTheirOwnCapBesideAwaitingEntries() {
		let history = FakeHistory()
		for index in 0 ..< 32 {
			BeamioCallKeyNotes.noteVerdict(.denyMismatch, localEoa: local, peer: peer, callId: hexId(index), sessionId: sessionId, createdAt: nil,
			                               target: history.target)
		}
		for index in 0 ..< 50 {
			BeamioCallKeyNotes.noteVerdict(.denyMismatch, localEoa: local, peer: peer, callId: hexId(100 + index), sessionId: sessionId,
			                               createdAt: createdAt + index, target: history.target)
		}
		XCTAssertEqual(awaitingCount(), 32)
		XCTAssertEqual(createdAtCount(), 50)
		XCTAssertTrue(history.appended.isEmpty, "the history is not ready: nothing is written")
	}

	func testWhileTheHistoryIsNotReadyTheNoteWaitsAndNothingIsWritten() {
		let history = FakeHistory()
		deny(history.target)
		XCTAssertTrue(history.appended.isEmpty)
		XCTAssertEqual(pendingCount(), 1)
	}

	func testTheWaitingNoteIsWrittenOnceWhenTheHistoryIsReadyAndLeavesTheList() {
		let history = FakeHistory()
		deny(history.target)
		history.ready = true
		BeamioCallKeyNotes.flush(localEoa: local, target: history.target)
		XCTAssertEqual(history.appended.count, 1)
		XCTAssertEqual(pendingCount(), 0)
		BeamioCallKeyNotes.flush(localEoa: local, target: history.target)
		XCTAssertEqual(history.appended.count, 1, "a note that left the list is not written again")
	}

	func testTheSameCallWaitsAsOneNote() {
		let history = FakeHistory()
		deny(history.target)
		deny(history.target)
		XCTAssertEqual(pendingCount(), 1)
	}

	func testAFailedWriteKeepsTheNoteForTheNextReadyMoment() {
		let history = FakeHistory()
		history.ready = true
		history.accept = false
		deny(history.target)
		XCTAssertEqual(history.appended.count, 1)
		XCTAssertEqual(pendingCount(), 1)
		history.accept = true
		BeamioCallKeyNotes.flush(localEoa: local, target: history.target)
		XCTAssertEqual(history.appended.count, 2)
		XCTAssertEqual(pendingCount(), 0)
	}

	func testAnUnconfirmedCallWritesNothingAndWaitsForNothing() {
		let history = FakeHistory()
		history.ready = true
		BeamioCallKeyNotes.noteVerdict(.unconfirmed, localEoa: local, peer: peer, callId: callId, sessionId: sessionId, createdAt: createdAt, target: history.target)
		XCTAssertTrue(history.appended.isEmpty)
		history.ready = false
		BeamioCallKeyNotes.noteVerdict(.unconfirmed, localEoa: local, peer: peer, callId: callId, sessionId: sessionId, createdAt: createdAt, target: history.target)
		XCTAssertEqual(pendingCount(), 0)
	}

	/// A judgement replayed after a restart writes its note once. The file survives the restart and keeps the sendId as written; the process state does not.
	func testAReplayAfterARestartWritesTheNoteOnce() {
		let history = FakeHistory()
		history.ready = true
		deny(history.target)
		XCTAssertEqual(history.appended.count, 1)
		BeamioCallerKeyJudge.forgetVerdicts()
		deny(history.target)
		XCTAssertEqual(history.appended.count, 1, "the same sendId is not written again")
		XCTAssertEqual(pendingCount(), 0)
	}

	func testAPassingVerdictWritesNothing() {
		let history = FakeHistory()
		history.ready = true
		BeamioCallKeyNotes.noteVerdict(.passFirstContact, localEoa: local, peer: peer, callId: callId, sessionId: sessionId, createdAt: createdAt, target: history.target)
		XCTAssertTrue(history.appended.isEmpty)
		XCTAssertEqual(pendingCount(), 0)
	}
}
