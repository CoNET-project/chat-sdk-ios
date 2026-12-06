import XCTest
@testable import ConetChatSDK

final class HomeColdStartPGPSessionGateTestsIndependent: XCTestCase {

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
