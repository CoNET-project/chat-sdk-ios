import Foundation
import XCTest
@testable import ConetChatSDK

/// D74续6 / Peter J246: the five retired shell passcode write commands answer `unknown_command` (same path as any unknown name).
final class PasscodeCommandsUnknownCommandTests: XCTestCase {
	static let retiredNames = [
		"passcodeProvision", "passcodeUnlock", "passcodeChange", "passcodeDisable", "nativeRepairProvide", "passcodeStatus",
	]

	override func setUp() {
		super.setUp()
		BeamioShellPasscodeCommands.resetForTests()
	}

	func testRetiredPasscodeWriteCommandsAnswerUnknownCommand() {
		for (index, name) in Self.retiredNames.enumerated() {
			let reqId = 7_000_000_000_100 + index
			var ack: [String: Any]?
			let done = expectation(description: name)
			BeamioConetChatModule.handleCommand(
				["type": name, "reqId": reqId, "eoa": "0x1111111111111111111111111111111111111111"],
				emit: { payload in
					let inner = (payload["event"] as? [String: Any]) ?? payload
					if inner["type"] as? String == "ack" {
						ack = inner
						done.fulfill()
					}
				}
			)
			wait(for: [done], timeout: 5)
			XCTAssertEqual(ack?["ok"] as? Bool, false, name)
			XCTAssertEqual(ack?["error"] as? String, "unknown_command", name)
			XCTAssertEqual(ack?["reqId"] as? Int, reqId, name)
		}
	}

	func testHelloCapabilitiesOmitPasscodeAndKeepCredential() {
		XCTAssertFalse(BeamioConetChatProtocol.capabilities.contains(BeamioConetChatProtocol.passcodeCapability))
		XCTAssertTrue(BeamioConetChatProtocol.capabilities.contains(BeamioWindowWallet.walletCredentialCapability))
		XCTAssertEqual(BeamioConetChatProtocol.capabilities.count, 20)
	}
}
