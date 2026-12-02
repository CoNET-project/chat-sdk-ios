#if BEAMIO_TEST_HOOKS
import XCTest
@testable import ConetChatSDK

/// 0.1.15: the first identity is on in a Release build (the project's approval, 2026-12-02). There is no emergency switch and no quiet period, and the
/// status events are not behind the QA build flag. A test build cannot compile the Release branch, so the Release text is read from the source.
final class FirstIdentityReleaseEnabledTests: XCTestCase {
	private func source(_ name: String) throws -> String {
		let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
		return try String(contentsOf: root.appendingPathComponent("Sources/ConetChatSDK/\(name)"), encoding: .utf8)
	}

	func testTheReleaseBranchOfTheFirstIdentityGateIsOn() throws {
		let payload = try source("BeamioAccountRegisterPayload.swift")
		XCTAssertTrue(payload.contains("static var enabled: Bool {\n\t\t#if BEAMIO_TEST_HOOKS\n\t\treturn enabledForTests\n\t\t#else\n\t\treturn true\n\t\t#endif"),
		              "a Release build enables the first identity")
		XCTAssertFalse(payload.contains("static var enabled: Bool {\n\t\t#if BEAMIO_QA_BUILD"), "no QA-only gate any more")
	}

	func testThereIsNoEmergencyCloseSwitchAndNoQuietPeriod() throws {
		let texts = try [source("BeamioAccountRegisterPayload.swift"), source("BeamioFirstIdentityRegistration.swift")]
		for text in texts {
			let lower = text.lowercased()
			for word in ["emergency", "killswitch", "kill_switch", "kill switch", "quietperiod", "quiet_period", "quiet period"] {
				XCTAssertFalse(lower.contains(word), "no \(word) in the first-identity code")
			}
		}
	}

	func testTheStatusEventsAreNotBehindTheQABuildFlag() throws {
		let module = try source("BeamioConetChatModule.swift")
		let start = try XCTUnwrap(module.range(of: "static func emitFirstIdentityStatus("))
		let body = String(module[start.lowerBound...].prefix(1800))
		XCTAssertFalse(body.contains("BEAMIO_QA_BUILD"), "the status events are emitted in every build")
		XCTAssertTrue(body.contains("emitEvent(event)"))
		XCTAssertTrue(body.contains("pendingFirstIdentityTerminal"), "a terminal state is retained until the account sink reconnects")
	}
}
#endif
