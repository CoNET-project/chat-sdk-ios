#if BEAMIO_TEST_HOOKS
import XCTest
@testable import ConetChatSDK

/// Protocol 3 session gates: T12 (the listen of one live session starts no second loop; the test builds no network loop) and T11 (the history
/// store of a session is built once, and an attach keeps it). Synthetic data; no chain, no server, no sockets.
final class HomeColdStartPGPSessionGateTests: XCTestCase {
	/// T12 (listen part): a session whose loop is alive is not started again: no new generation, no second loop, no orphan stream.
	func testT12ASecondStartOfTheSameLiveSessionStartsNoSecondLoop() {
		let listen = BeamioConetChatListenSession()
		let session = BeamioConetChatModule.Session()
		let before = listen.markRunningForTests(session: session)
		listen.start(session: session, onStatus: { _, _ in }, onInbound: { _, _, _, _ in })
		XCTAssertEqual(listen.generationForTests(), before, "no second loop was started for the same session")
		// the loop ends (its body returned): the same session may start again
		listen.stop()
	}

	/// T11: the history store of a session is built once; a second build (the page's attach, or the no-page start) keeps the same store.
	func testT11TheHistoryStoreIsBuiltOnceAndAnAttachKeepsIt() {
		let session = BeamioConetChatModule.Session()
		session.eoa = "0x00000000000000000000000000000000000000d1"
		// the local store is given a temporary root, so the build does not touch the application support directory
		let root = FileManager.default.temporaryDirectory.appendingPathComponent("home-t11-\(UUID().uuidString)")
		defer { try? FileManager.default.removeItem(at: root) }
		session.localStore = BeamioConetChatLocalStore(rootDirectory: root)
		BeamioConetChatModule.buildHistoryStore(session: session)
		let first = session.history
		XCTAssertNotNil(first)
		BeamioConetChatModule.buildHistoryStore(session: session)
		XCTAssertTrue(session.history === first, "the attach does not replace or destroy the store that the no-page start built")
	}
}
#endif
