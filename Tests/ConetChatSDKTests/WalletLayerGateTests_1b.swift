import XCTest
@testable import ConetChatSDK

final class WalletLayerGateTestsIndependent: XCTestCase {
	/// The four names the bridge answers `unknown_command` and whose wallet answers are native: W2, W3, W4, and `signMessage` (W5).
	private let names = ["deriveLocalKeys", "protocolKeys", "fragmentKeys", "signMessage"]
	private let account = PgpMigrationTestSupport.eoa

	/// A key store with no record: the G0 state of the device.
	private final class EmptyWalletStore: BeamioChatWalletKeyStoring {
		func enumerateKeyOwners() -> [String]? { [] }
		func enumerateMnemonicCreations() -> [BeamioChatKeyCreation]? { [] }   // the mnemonic ownership rule: an empty store lists no account
		func write(eoa: String, key: Data) -> Bool { false }
		func read(eoa: String) -> Data? { nil }
		func delete(eoa: String) {}
		func migrationMarkerExists(eoa: String) -> Bool { false }
		func setMigrationMarker(eoa: String) -> Bool { true }
	}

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

	/// The wallet functions answer nothing without a key (G0): `localSubkeys` (W2), `protocolValues` (W3), and `historyMaster` (the master from which
	/// W4 derives its fragment keys). The store is empty, so no value is derived and nothing is returned.
	func testTheWalletFunctionsReturnNothingWithoutAKey() {
		let savedStore = BeamioNativeWallet.keyStore
		NativeAccountPointerIsolation.begin()
		BeamioNativeWallet.keyStore = EmptyWalletStore()
		defer {
			BeamioNativeWallet.keyStore = savedStore
			NativeAccountPointerIsolation.end()
		}
		XCTAssertNil(BeamioConetChatModule.localSubkeys(account: account), "W2 without a key (G0)")
		XCTAssertNil(BeamioConetChatModule.protocolValues(account: account), "W3 without a key (G0)")
		XCTAssertNil(BeamioNativeWallet.historyMaster(eoa: account, chainId: 224422), "the W4 master without a key (G0)")
	}
}
