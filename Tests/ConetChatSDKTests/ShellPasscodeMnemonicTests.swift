import XCTest
@testable import ConetChatSDK

/// The mnemonic around the passcode record (frozen protocol §7): the item becomes a header, the phrase lives in the record,
/// a locked account gives no phrase, `walletStatus` says `passcode_required`, disable puts the phrase back. Production passcode store over the test
/// memory (never the Keychain); synthetic phrase.
final class ShellPasscodeMnemonicTests: XCTestCase {
	private let service = "com.beamio.beamio.chat-wallet"
	private let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	private let pass = "73920461"
	private var eoa = ""
	private var records: ShellPasscodeCoreTests.MemRecords!
	private var hardware: ShellPasscodeCoreTests.MemHardware!
	private var store: BeamioPasscodeWalletStore!
	private var savedMemory: [String: Data]?
	private var savedStore: BeamioChatWalletKeyStoring!
	private var savedVault: BeamioPasscodeVault?
	override func setUp() {
		super.setUp()
		// This class tests the withdrawn device and passcode record formats (never published). The production `write` and `delete` of the store are off
		//; the test seam turns the old behaviour on here only, so that the formats stay covered.
		BeamioPasscodeWalletStore.deviceRecordWritesForTests = true
		savedMemory = BeamioChatWalletTestMemory.items
		BeamioChatWalletTestMemory.items = [:]
		NativeAccountPointerIsolation.begin()
		guard case .key(var key) = BeamioMnemonicDerivation.derive(phrase: phrase) else { return XCTFail("fixture") }
		eoa = BeamioNativeEthSigner.address(privateKey: key)!.lowercased()
		BeamioNativeWallet.wipe(&key)
		records = ShellPasscodeCoreTests.MemRecords()
		hardware = ShellPasscodeCoreTests.MemHardware()
		savedVault = BeamioPasscodeSession.shared.vault
		BeamioPasscodeSession.shared.vault = BeamioPasscodeVault(records: records, hardware: hardware, staging: ShellPasscodeCoreTests.MemRecords())
		BeamioPasscodeSession.shared.lockAll()
		store = BeamioPasscodeWalletStore(records: records, hardware: hardware, legacy: BeamioChatWalletKeychainStore.standard, session: BeamioPasscodeSession.shared)
		savedStore = BeamioNativeWallet.keyStore
		BeamioNativeWallet.keyStore = store
		BeamioShellPasscodeCommands.resetForTests()
	}

	override func tearDown() {
		BeamioPasscodeWalletStore.deviceRecordWritesForTests = false
		BeamioPasscodeSession.shared.lockAll()
		BeamioPasscodeSession.shared.vault = savedVault
		BeamioNativeWallet.keyStore = savedStore
		BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
		NativeAccountPointerIsolation.end()
		BeamioChatWalletTestMemory.items = savedMemory
		super.tearDown()
	}

	/// The account as an import leaves it: a device key record and a device-bound phrase item.
	private func existingDeviceAccount() {
		guard case .key(let key) = BeamioMnemonicDerivation.derive(phrase: phrase) else { return XCTFail() }
		XCTAssertTrue(store.write(eoa: eoa, key: Data(key)))
		XCTAssertTrue(store.writeItem(.mnemonic, eoa: eoa, value: Data(phrase.utf8)))
		BeamioNativeAccountPointer.set(eoa)
	}

	private func rawItem() -> Data? { BeamioChatWalletTestMemory.get(service, "mnemonic:" + eoa) }

	func testTheHeaderIsNotWrittenOverWhileLockedAndAnOldItemSurvives() {
		existingDeviceAccount()
		let before = rawItem()
		XCTAssertFalse(store.writeMnemonicHeader(eoa: eoa), "no passcode record holds the phrase: the old item is the only copy")
		XCTAssertEqual(rawItem(), before)
		XCTAssertFalse(store.lockedMnemonicHeaderIsValid(owner: eoa))
	}

	func testRetiredPasscodeCommandsAreUnknown() {
		let names = ["passcodeProvision", "passcodeUnlock", "passcodeChange", "passcodeDisable", "nativeRepairProvide", "passcodeStatus"]
		for (index, name) in names.enumerated() {
			let req = 50 + index
			var answer: [String: Any]?
			BeamioConetChatModule.handleCommand(["type": name, "reqId": req, "eoa": eoa, "phrase": phrase, "passcode": pass], emit: { out in
				if let event = out["event"] as? [String: Any], event["reqId"] as? Int == req { answer = event }
			})
			let deadline = Date().addingTimeInterval(5)
			while answer == nil && Date() < deadline { RunLoop.current.run(until: Date().addingTimeInterval(0.02)) }
			XCTAssertEqual(answer?["ok"] as? Bool, false, name)
			XCTAssertEqual(answer?["error"] as? String, "unknown_command", name)
		}
	}

	func testWalletStatusAnswersPasscodeRequiredWhileLocked() throws {
		existingDeviceAccount()
		guard let vault = BeamioPasscodeSession.shared.vault else { return XCTFail("vault") }
		XCTAssertEqual(vault.shellProvision(eoa: eoa, phrase: Array(phrase.utf8), passcode: Array(pass.utf8)), .ok(address: eoa))
		BeamioPasscodeSession.shared.lockAll()
		BeamioConetChatModule.setNativeGateForTests(account: eoa, sessionReady: true)
		var answer: [String: Any]?
		BeamioConetChatModule.handleCommand(["type": "walletStatus", "reqId": 41], emit: { out in
			if let event = out["event"] as? [String: Any], event["reqId"] as? Int == 41 { answer = event["result"] as? [String: Any] }
		})
		let deadline = Date().addingTimeInterval(5)
		while answer == nil && Date() < deadline { RunLoop.current.run(until: Date().addingTimeInterval(0.05)) }
		// the real state, not an application lock
		XCTAssertEqual(answer?["status"] as? String, "not_ready")
		XCTAssertEqual(answer?["notReadyReason"] as? String, "passcode_not_provided")
		XCTAssertEqual(answer?["retryable"] as? Bool, true)
		XCTAssertNil(answer?["accountKey"], "this answer carries no accountKey")
	}
}
