import XCTest
@testable import ConetChatSDK

final class WalletLayerGateTestsIndependent: XCTestCase {
	/// The four names the bridge answers `unknown_command` and whose wallet answers are native: W2, W3, W4, and `signMessage` (W5).
	private let names = ["deriveLocalKeys", "protocolKeys", "fragmentKeys", "signMessage"]

	/// the native gate function answers `no_key` for each of the three names in G0.
	func testTheNativeGateAnswersNoKeyInG0() {
		for name in names {
			XCTAssertEqual(BeamioConetChatModule.gateRefusal(type: name, gate: .g0), "no_key", "\(name) in G0")
		}
	}

	/// the native gate function answers `not_ready` for each of the three names in G1 (a record, no session).
	func testTheNativeGateAnswersNotReadyInG1() {
		for name in names {
			XCTAssertEqual(BeamioConetChatModule.gateRefusal(type: name, gate: .g1), "not_ready", "\(name) in G1")
		}
	}

	/// The gate refuses nothing in G2 for these names: the wallet function then decides (none of them is a bridge name,).
	func testTheNativeGateRefusesNothingInG2() {
		for name in names {
			XCTAssertNil(BeamioConetChatModule.gateRefusal(type: name, gate: .g2), "\(name) in G2")
		}
	}
}
