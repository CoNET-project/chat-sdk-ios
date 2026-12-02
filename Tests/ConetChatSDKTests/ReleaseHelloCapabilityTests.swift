#if BEAMIO_TEST_HOOKS
import XCTest
@testable import ConetChatSDK

/// 0.1.15: `identity.first.status.v1` is declared in the shipped list (in every build, Release included). The other two QA names stay QA-only, and the QA
/// marker literal is compiled only inside the QA branch. The Release list is checked in a non-QA test build, which has the same list as a Release build.
final class ReleaseHelloCapabilityTests: XCTestCase {
	private func source(_ name: String) throws -> String {
		let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
		return try String(contentsOf: root.appendingPathComponent("Sources/ConetChatSDK/\(name)"), encoding: .utf8)
	}

	func testTheStatusCapabilityIsDeclaredInTheShippedListOnce() {
		XCTAssertEqual(BeamioConetChatProtocol.capabilities.filter { $0 == "identity.first.status.v1" }.count, 1)
		#if !BEAMIO_QA_BUILD
		XCTAssertTrue(BeamioConetChatProtocol.capabilities.contains("identity.first.status.v1"), "a Release build declares it")
		XCTAssertTrue((BeamioConetChatProtocol.helloResult()["capabilities"] as? [String] ?? []).contains("identity.first.status.v1"))
		#endif
	}

	func testTheQANamesStayOutOfAReleaseHello() {
		#if !BEAMIO_QA_BUILD
		XCTAssertEqual(BeamioConetChatProtocol.qaCapabilities, [], "a Release build declares no QA name")
		XCTAssertFalse(BeamioConetChatProtocol.capabilities.contains("identity.route-register.native.v1"))
		XCTAssertFalse(BeamioConetChatProtocol.capabilities.contains("wallet.credential.v1"))
		let hello = BeamioConetChatProtocol.helloResult()["capabilities"] as? [String] ?? []
		XCTAssertFalse(hello.contains("identity.route-register.native.v1"))
		XCTAssertFalse(hello.contains("wallet.credential.v1"))
		#endif
	}

	func testTheQAMarkerLiteralIsCompiledOnlyInsideTheQABranch() throws {
		let text = try source("BeamioConetChatProtocol.swift")
		let marker = try XCTUnwrap(text.range(of: "public static let qaBuildMarker"))
		let before = String(text[..<marker.lowerBound])
		let open = try XCTUnwrap(before.range(of: "#if BEAMIO_QA_BUILD", options: .backwards))
		XCTAssertFalse(before[open.upperBound...].contains("#endif"), "the marker sits inside the QA conditional block")
	}

	func testTheQAListKeepsItsTwoOtherNames() throws {
		let text = try source("BeamioConetChatProtocol.swift")
		XCTAssertTrue(text.contains("static let qaCapabilities: [String] = [\"identity.route-register.native.v1\", \"wallet.credential.v1\"]"))
	}
}
#endif
