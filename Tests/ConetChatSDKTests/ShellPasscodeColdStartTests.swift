import XCTest
@testable import ConetChatSDK

/// Cold-start preread after a recovery or a creation, and the retired passcode bridge names. Synthetic phrase only.
final class ShellPasscodeColdStartTests: XCTestCase {
	private let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	private let pass = "73920461"
	private var records: ShellPasscodeCoreTests.MemRecords!
	private var hardware: ShellPasscodeCoreTests.MemHardware!
	private var savedVault: BeamioPasscodeVault?
	private var savedStore: BeamioChatWalletKeyStoring!
	private var savedMarks: BeamioNativeMarkReading!
	private var savedPgpMemory: BeamioChatPgpKeychain.MemoryRecords?
	private var nextReq = 7_000_000_000_000
	private var chatReq = 8_000_000_000_000

	private var account: String {
		guard case .key(var key) = BeamioMnemonicDerivation.derive(phrase: phrase) else { fatalError() }
		defer { BeamioNativeWallet.wipe(&key) }
		return BeamioNativeEthSigner.address(privateKey: key)!.lowercased()
	}

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
		AdmittedCreationDevice.install()
		BeamioChatWalletTestMemory.items = [:]
		records = ShellPasscodeCoreTests.MemRecords()
		hardware = ShellPasscodeCoreTests.MemHardware()
		savedVault = BeamioPasscodeSession.shared.vault
		BeamioPasscodeSession.shared.vault = BeamioPasscodeVault(records: records, hardware: hardware, staging: ShellPasscodeCoreTests.MemRecords())
		BeamioPasscodeSession.shared.lockAll()
		savedStore = BeamioNativeWallet.keyStore
		BeamioNativeWallet.keyStore = BeamioPasscodeWalletStore(records: records, hardware: hardware, legacy: BeamioChatWalletKeychainStore.standard, session: BeamioPasscodeSession.shared)
		savedMarks = BeamioNativeKeySnapshot.markStore
		BeamioNativeKeySnapshot.markStore = BeamioChatWalletKeychainStore.standard
		BeamioShellPasscodeCommands.resetForTests()
		BeamioNativeKeyImport.resetStartupForTests()
		BeamioNativeKeySnapshot.invalidate()
		// no SI node roster from another test: init must stop at the node stage
		BeamioPwaWalletSync.restartForTests()   // forgets the published preread of an earlier test
		savedPgpMemory = BeamioChatPgpKeychain.memory
		BeamioChatPgpKeychain.memory = BeamioChatPgpKeychain.MemoryRecords()
	}

	override func tearDown() {
		BeamioChatPgpKeychain.memory = savedPgpMemory
		BeamioPasscodeSession.shared.lockAll()
		BeamioPasscodeSession.shared.vault = savedVault
		BeamioNativeKeySnapshot.markStore = savedMarks
		BeamioNativeWallet.keyStore = savedStore
		BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
		BeamioChatWalletTestMemory.items = [:]
		AdmittedCreationDevice.remove()
		NativeAccountPointerIsolation.end()
		super.tearDown()
	}

	private func command(_ type: String, _ extra: [String: Any] = [:]) -> [String: Any] {
		chatReq += 1
		var body: [String: Any] = ["type": type, "reqId": chatReq]
		for (k, v) in extra { body[k] = v }
		var answer: [String: Any]?
		let done = expectation(description: type)
		BeamioConetChatModule.handleCommand(body) { payload in
			guard answer == nil, let event = payload["event"] as? [String: Any], "\(event["reqId"] ?? "")" == "\(body["reqId"] ?? "")" else { return }
			answer = event; done.fulfill()
		}
		wait(for: [done], timeout: 10)
		return answer ?? [:]
	}

	func testRetiredPasscodeCommandsAreUnknown() {
		for name in ["passcodeProvision", "passcodeUnlock", "passcodeChange", "passcodeDisable", "nativeRepairProvide", "passcodeStatus"] {
			let ack = command(name, ["eoa": account, "phrase": phrase, "passcode": pass])
			XCTAssertEqual(ack["ok"] as? Bool, false, name)
			XCTAssertEqual(ack["error"] as? String, "unknown_command", name)
		}
	}

	// MARK: - a write moves the published preread on (the same process, no restart)

	/// The preread of the current epoch is cached. A write of the key records, the marks, the pointer or the passcode state must make the next preread read the store again, whichever path wrote.
	private func prereadNow() -> [String: Any] {
		BeamioNativeKeySnapshot.sessionStartIfNeeded()
		nextReq += 1
		return BeamioPwaWalletSyncEngine.nativeMnemonicPreread(reqId: 9_000_000 + Int(nextReq % 1000), seq: 400_000 + Int(nextReq % 100_000))["result"] as? [String: Any] ?? [:]
	}

	func testPrereadAfterARecoveryInTheSameProcessIsTheNewState() {
		XCTAssertEqual(prereadNow()["code"] as? String, "confirmed_missing", "before: nothing is stored (and this reading is cached)")
		XCTAssertEqual(BeamioNativeKeyImport.importRecoveryPhrase(text: phrase, expectedEoa: "", store: BeamioNativeWallet.keyStore), .imported)
		let after = prereadNow()
		XCTAssertEqual(after["code"] as? String, "ok", "after the recovery the preread reads the new account, not the cached absence: \(after)")
		XCTAssertEqual(after["eoa"] as? String, account)
		XCTAssertEqual(after["mnemonic"] as? String, phrase)
	}

	func testPrereadAfterACreationInTheSameProcessIsTheNewState() {
		XCTAssertEqual(prereadNow()["code"] as? String, "confirmed_missing")
		let made = BeamioNativeAccountCreate.makeAccount(store: BeamioNativeWallet.keyStore, entropy: [UInt8](repeating: 0x42, count: 16), userExplicit: true)
		guard case .made(let material) = made else { return XCTFail("the creation must succeed: \(made)") }
		let after = prereadNow()
		XCTAssertEqual(after["code"] as? String, "ok", "\(after)")
		XCTAssertEqual(after["eoa"] as? String, material.eoa)
	}

}
