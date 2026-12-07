#if BEAMIO_TEST_HOOKS
import XCTest
@testable import ConetChatSDK

/// Every listen callback hands a frame over only to the session it was started for, and only while that session and the
/// identity generation are current. A frame whose session is gone, replaced or destroyed is dropped: nothing is written, shown or acked.
/// Synthetic data only.
final class ListenSourceSessionGuardTests: XCTestCase {
	private let account = "0x0000000000000000000000000000000000000003"
	private let other = "0x0000000000000000000000000000000000000004"

	override func setUp() {
		super.setUp()
		resetAll()
	}

	override func tearDown() {
		resetAll()
		BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
		super.tearDown()
	}

	private func resetAll() {
		BeamioConetChatModule.testHandledInboundCount = 0
		flushInboxIO()
		BeamioConetChatModule.nativeObserver = nil
		BeamioConetChatModule.callControlObserver = nil
		BeamioInboxOwner.remove()
		BeamioConetChatInboxStore.clear()
		BeamioConetChatModule.gossipRetry.clear()
		BeamioConetChatSignBroker.clearSigner()
	}

	private func flushInboxIO(rounds: Int = 4) {
		for _ in 0..<rounds {
			let e = expectation(description: "inbox IO round")
			BeamioInboxIO.perform(generation: BeamioInboxIO.generation, { true }) { _ in e.fulfill() }
			wait(for: [e], timeout: 10)
		}
	}

	private func drainMain() {
		flushInboxIO()
		let e = expectation(description: "main drained")
		DispatchQueue.main.async { e.fulfill() }
		wait(for: [e], timeout: 10)
		flushInboxIO()
	}

	private func startSession(_ eoa: String) -> BeamioConetChatModule.Session {
		BeamioConetChatModule.setNativeGateForTests(account: eoa, sessionReady: true)
		return BeamioConetChatModule.currentSessionForTests()!
	}

	/// A frame that the handler stores once it is current: a row that is not valid JSON is kept as a marker in the inbox.
	private let frame = "not json"

	/// The rows the inbox file holds: a frame that is handled writes its marker row here.
	private func storedCount() -> Int {
		let url = BeamioInboxFile.folder!.appendingPathComponent("inbox_v1.json")
		guard let data = try? Data(contentsOf: url) else { return 0 }
		return ((try? JSONSerialization.jsonObject(with: data)) as? [Any])?.count ?? 0
	}

	/// The positive control: a frame of the current session is stored, so the drop tests below are not vacuous.
	func testAFrameOfTheCurrentLiveSessionIsAdmitted() {
		let session = startSession(account)
		XCTAssertEqual(storedCount(), 0)
		BeamioConetChatModule.handleInbound(origin: session, plaintext: frame, armorHash: "0x01", viaDomain: "", armor: "")
		drainMain()
		XCTAssertEqual(BeamioConetChatModule.testHandledInboundCount, 1, "the current session's frame passes the guard")
		XCTAssertGreaterThan(storedCount(), 0, "the current session's frame is handled")
	}

	/// a listen callback of a replaced session does not hand its frame to the new session.
	func testEveryListenCallbackPassesItsOwnCapturedSession() {
		let first = startSession(account)
		let generation = BeamioInboxIO.generation
		let callback = BeamioConetChatModule.listenInbound(for: first, generation: generation)
		_ = startSession(account)
		callback(frame, "0x02", "", "")
		drainMain()
		XCTAssertEqual(BeamioConetChatModule.testHandledInboundCount, 0, "a frame of a replaced session does not pass the guard")
		XCTAssertEqual(storedCount(), 0, "a frame of a replaced session is dropped")
	}

	/// The same session, but the identity generation has moved on (a clear that keeps the session object): the callback's own
	/// generation check drops the frame. Only the factory's check is left for this case.
	func testAListenCallbackFromAnEarlierGenerationIsDropped() {
		let session = startSession(account)
		let callback = BeamioConetChatModule.listenInbound(for: session, generation: BeamioInboxIO.generation)
		BeamioInboxIO.wipeNow { true }
		XCTAssertTrue(BeamioConetChatModule.currentSessionForTests() === session)
		callback(frame, "0x07", "", "")
		drainMain()
		XCTAssertEqual(BeamioConetChatModule.testHandledInboundCount, 0, "a frame from before the identity clear does not pass the guard")
		XCTAssertEqual(storedCount(), 0)
	}

	/// The handler itself refuses an origin that is no longer the current session (a direct call, not through the callback).
	func testHandleInboundTakesItsOriginAndChecksItBeforeAnythingElse() {
		let first = startSession(account)
		_ = startSession(account)
		BeamioConetChatModule.handleInbound(origin: first, plaintext: frame, armorHash: "0x03", viaDomain: "", armor: "")
		drainMain()
		XCTAssertEqual(BeamioConetChatModule.testHandledInboundCount, 0, "a frame whose origin is no longer current never passes the guard")
		XCTAssertEqual(storedCount(), 0)
	}

	/// Another account's frame has no effect on the current account's inbox.
	func testAFrameOfAnotherAccountsSessionIsDropped() {
		let mine = startSession(account)
		BeamioConetChatModule.setNativeGateForTests(account: other, sessionReady: true)
		let theirs = BeamioConetChatModule.currentSessionForTests()!
		XCTAssertFalse(mine === theirs)
		BeamioConetChatModule.handleInbound(origin: mine, plaintext: frame, armorHash: "0x04", viaDomain: "", armor: "")
		drainMain()
		XCTAssertEqual(storedCount(), 0, "a frame decrypted for the previous account is not stored for the new one")
	}

	/// After the session is gone (destroyed), a frame of it writes nothing.
	func testAFrameWithNoCurrentSessionIsDropped() {
		let session = startSession(account)
		BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
		XCTAssertNil(BeamioConetChatModule.currentSessionForTests())
		BeamioConetChatModule.handleInbound(origin: session, plaintext: frame, armorHash: "0x05", viaDomain: "", armor: "")
		drainMain()
		XCTAssertEqual(storedCount(), 0)
	}

	/// resumeListen's callback is the same guarded factory as the other listens, so a resumed listen of a replaced session drops.
	func testResumeListenIsGuardedLikeTheOthers() {
		let first = startSession(account)
		let resumed = BeamioConetChatModule.listenInbound(for: first, generation: BeamioInboxIO.generation)
		_ = startSession(account)
		resumed(frame, "0x06", "", "")
		drainMain()
		XCTAssertEqual(storedCount(), 0, "the resumed listen's frame of a replaced session is dropped")
	}
}
#endif
