import XCTest
@testable import ConetChatSDK

/// 0.1.15: `identity.first.status.v1` is declared in the shipped list (in every build, Release included). The two QA names stay out of the
/// Release hello. Hook-free: reads only the shipped capability list and the hello result of the main build.
final class ReleaseHelloCapabilityTests: XCTestCase {
	func testTheStatusCapabilityIsDeclaredInTheShippedListOnce() {
		XCTAssertEqual(BeamioConetChatProtocol.capabilities.filter { $0 == "identity.first.status.v1" }.count, 1)
		XCTAssertTrue(BeamioConetChatProtocol.capabilities.contains("identity.first.status.v1"), "a Release build declares it")
		XCTAssertTrue((BeamioConetChatProtocol.helloResult()["capabilities"] as? [String] ?? []).contains("identity.first.status.v1"))
	}

	func testTheQANamesStayOutOfAReleaseHello() {
		XCTAssertFalse(BeamioConetChatProtocol.capabilities.contains("identity.route-register.native.v1"))
		XCTAssertFalse(BeamioConetChatProtocol.capabilities.contains("wallet.credential.v1"))
		let hello = BeamioConetChatProtocol.helloResult()["capabilities"] as? [String] ?? []
		XCTAssertFalse(hello.contains("identity.route-register.native.v1"))
		XCTAssertFalse(hello.contains("wallet.credential.v1"))
	}
}
