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
}
