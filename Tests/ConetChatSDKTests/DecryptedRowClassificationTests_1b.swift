import XCTest
@testable import ConetChatSDK

final class DecryptedRowClassificationTestsIndependent: XCTestCase {
	private var events: [[String: Any]] = []

	override func setUp() {
		super.setUp()
		events = []
	}

	func testTheShapeOfADecryptedRow() {
		XCTAssertEqual(BeamioConetChatModule.inboundShape("not json"), .notJSON, "not JSON: the marker path")
		XCTAssertEqual(BeamioConetChatModule.inboundShape(""), .notJSON)
		XCTAssertEqual(BeamioConetChatModule.inboundShape("[1,2]"), .notObject, "a JSON array: a signature failure")
		XCTAssertEqual(BeamioConetChatModule.inboundShape("\"text\""), .notObject, "a JSON string: a signature failure")
		XCTAssertEqual(BeamioConetChatModule.inboundShape("42"), .notObject, "a JSON number: a signature failure")
		XCTAssertEqual(BeamioConetChatModule.inboundShape("true"), .notObject, "a JSON boolean: a signature failure")
		XCTAssertEqual(BeamioConetChatModule.inboundShape("{\"text\":\"x\"}"), .object)
	}
}
