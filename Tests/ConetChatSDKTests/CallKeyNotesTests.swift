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

	func testTheHintKeepUntilIsTheOffersCreatedAtPlusTheReplayWindow() {
		XCTAssertEqual(BeamioCallKeyNotes.hintKeepUntil(createdAtMs: createdAt), createdAt + 1_200_000)
	}

	func testAHintWithoutAnOffersCreatedAtHasNoExpiryAndInventsNoTime() {
		XCTAssertNil(BeamioCallKeyNotes.hintKeepUntil(createdAtMs: nil), "no time may stand in for an offer that is not seen")
	}

	func testAColdStartHintWithoutAnExpiryIsNotDroppedByTheClock() {
		BeamioCallKeyNotes.noteVerdict(.denyMismatch, localEoa: local, peer: peer, callId: callId, sessionId: sessionId, createdAt: nil,
		                               keepUntil: BeamioCallKeyNotes.hintKeepUntil(createdAtMs: nil), target: nil)
		XCTAssertEqual(pendingCount(), 1)
		BeamioCallKeyNotes.flush(localEoa: local, target: nil, now: 9_999_999_999_999)
		XCTAssertEqual(pendingCount(), 1, "a hint waits for its offer; a clock reading does not drop it")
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
