import XCTest
@testable import ConetChatSDK

/// The key-level check (10633, handover item 1): the native key, the keychain's account attribute and the page copy's EOA must be one account.
/// A mismatch refuses the signing (`key_account_mismatch`): nothing is signed, created, deleted or changed. Synthetic keys only.
final class KeyAccountLevelCheckTests: XCTestCase {
	/// An in-memory store whose account attributes can be set apart from its keys (the attribute is what the keychain names).
	final class OwnerStore: BeamioChatWalletKeyStoring {
		var keys: [String: Data] = [:]
		var owners: [String]?
		/// true: the keychain cannot name its accounts (the listing fails, or a record has no attribute account).
		var unnamed = false
		/// The accounts whose key material was read. VR-19 ruling: the check never reads another account's key.
		var readAccounts: [String] = []
		func write(eoa: String, key: Data) -> Bool { keys[eoa.lowercased()] = key; return true }
		func read(eoa: String) -> Data? { readAccounts.append(eoa.lowercased()); return keys[eoa.lowercased()] }
		func delete(eoa: String) { keys[eoa.lowercased()] = nil }
		// Since the mnemonic ownership rule (Y.163 items 31 and 32) the account check lists mnemonic items; this double lists the accounts it names.
		func enumerateMnemonicCreations() -> [BeamioChatKeyCreation]? { enumerateKeyOwners()?.map { BeamioChatKeyCreation(owner: $0, created: nil) } }
		/// Accounts whose mnemonic item exists (valid) whatever the listing says: a record for the pointer's account that the listing does not name.
		var mnemonicStates: [String: BeamioMnemonicAccountState] = [:]
		func mnemonicAccountState(owner: String) -> BeamioMnemonicAccountState {
			if let forced = mnemonicStates[owner.lowercased()] { return forced }
			return (enumerateKeyOwners() ?? []).contains { $0.lowercased() == owner.lowercased() } ? .valid : .absent
		}
		func migrationMarkerExists(eoa: String) -> Bool { false }
		func setMigrationMarker(eoa: String) -> Bool { true }
		func enumerateKeyOwners() -> [String]? { unnamed ? nil : (owners ?? Array(keys.keys)) }
		/// Accounts whose key record is named but cannot be read (the storage-derived unreadable state).
		var unreadable: Set<String> = []
		/// The calls to keyRecordState. Each one may read the key record and wipe the bytes it read, so a walletStatus answer makes one call at most.
		var keyRecordStateCalls = 0
		func keyRecordState(eoa: String) -> BeamioChatWalletKeyRecordState {
			keyRecordStateCalls += 1
			let key = eoa.lowercased()
			if unreadable.contains(key) { return .unreadable }
			return keys[key] == nil ? .absent : .present
		}
	}

	private let eoa = "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"
	private let keyHex = String(repeating: "11", count: 32)
	private let otherKeyHex = String(repeating: "22", count: 32)
	private let other = "0x0000000000000000000000000000000000000abc"
	private var store: OwnerStore!
	private var savedStore: BeamioChatWalletKeyStoring!

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
		savedStore = BeamioNativeWallet.keyStore
		store = OwnerStore()
		BeamioNativeWallet.keyStore = store
		BeamioNativeAccountPointer.set(eoa)
		BeamioConetChatSignBroker.setSignerEoa(eoa)
		BeamioConetChatModule.setNativeGateForTests(account: eoa, sessionReady: true)
	}

	override func tearDown() {
		BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
		BeamioConetChatSignBroker.clearSigner()
		BeamioNativeWallet.keyStore = savedStore
		NativeAccountPointerIsolation.end()
		super.tearDown()
	}

	func testAMatchingKeyAccountSigns() {
		store.keys[eoa] = keyBytes(keyHex)
		XCTAssertEqual(BeamioNativeWallet.verifyKeyAccount(eoa: eoa), .matched)
		XCTAssertNotNil(try? BeamioNativeWallet.signEip191(eoa: eoa, message: "hello").get())
		// ro35 row 69 (passcode-less account): with no passcode record the account is not behind the UI gate, and it signs without one.
		let savedVault = BeamioPasscodeSession.shared.vault
		BeamioPasscodeSession.shared.vault = nil
		defer { BeamioPasscodeSession.shared.vault = savedVault }
		// H38 §5: a bare key record with no explicit no-passcode record is not proven passcode-less. The old default (no vault = NO_PASSCODE) is abolished: UNKNOWN, not signed behind a gate.
		XCTAssertEqual(BeamioPasscodeSession.shared.appState(eoa: eoa), .unknown, "no explicit record: not proven passcode-less (H38 §5)")
	}

	func testAKeyNamedForAnotherAccountRefusesSigning() {
		store.keys[eoa] = keyBytes(keyHex)
		store.owners = [other]                 // the listing names another account only
		store.mnemonicStates[eoa] = .valid     // while the pointer's account has a record: the device is G2 for it
		BeamioConetChatModule.setNativeGateForTests(account: eoa, sessionReady: true)
		XCTAssertEqual(BeamioConetChatModule.nativeGate(), .g2)
		XCTAssertEqual(BeamioNativeWallet.verifyKeyAccount(eoa: eoa), .mismatch)
		guard case .failure(.rejected("key_account_mismatch")) = BeamioNativeWallet.signEip191(eoa: eoa, message: "hello") else {
			return XCTFail("a key named for another account must be refused as key_account_mismatch")
		}
	}

	func testAKeyDerivingAnotherAddressRefusesSigning() {
		store.keys[eoa] = keyBytes(otherKeyHex)
		XCTAssertEqual(BeamioConetChatModule.nativeGate(), .g2, "the refusal is judged at G2, not for want of a record")
		XCTAssertEqual(BeamioNativeWallet.verifyKeyAccount(eoa: eoa), .mismatch)
		guard case .failure(.rejected("key_account_mismatch")) = BeamioNativeWallet.signEip191(eoa: eoa, message: "hello") else {
			return XCTFail("a key that derives another address must be refused as key_account_mismatch")
		}
	}

	func testAnUnnamedKeychainFailsClosed() {
		store.keys[eoa] = keyBytes(keyHex)
		store.unnamed = true
		store.mnemonicStates[eoa] = .valid     // the pointer's account has a record, the listing cannot be made: G2 for it, the check unknown
		BeamioConetChatModule.setNativeGateForTests(account: eoa, sessionReady: true)
		XCTAssertEqual(BeamioConetChatModule.nativeGate(), .g2)
		XCTAssertEqual(BeamioNativeWallet.verifyKeyAccount(eoa: eoa), .unknown)
		guard case .failure(.storageUnreadable) = BeamioNativeWallet.signEip191(eoa: eoa, message: "hello") else {
			return XCTFail("a keychain that cannot name its accounts must fail closed")
		}
	}

	func testNoKeyIsNotAMismatch() {
		store.owners = []
		XCTAssertEqual(BeamioNativeWallet.verifyKeyAccount(eoa: eoa), .noKey)
		guard case .failure(.walletKeyMissing) = BeamioNativeWallet.signEip191(eoa: eoa, message: "hello") else {
			return XCTFail("no key stays walletKeyMissing, not a mismatch")
		}
	}

	/// VR-19 ruling (25.52Y.114 第 5 项, 25.52Y.14 第 6 项 (a)): with the pointer set, the pointer's account decides while another account's key is on the device.
	/// The other key is named, never read, never deleted or overwritten.
	func testPointerAccountDecidesWhileAnotherAccountsKeyIsOnTheDevice() {
		store.keys[eoa] = keyBytes(keyHex)
		store.keys[other] = keyBytes(otherKeyHex)
		XCTAssertEqual(BeamioNativeWallet.verifyKeyAccount(eoa: eoa), .matched)
		XCTAssertNotNil(try? BeamioNativeWallet.signEip191(eoa: eoa, message: "hello").get())
		XCTAssertNil(BeamioNativeWallet.sessionStartRefusal(eoa: eoa, place: "test"))
		XCTAssertFalse(store.readAccounts.contains(other), "the other account's key is never read")
		XCTAssertNotNil(store.keys[other], "the other account's key is not deleted or overwritten")
	}

	/// VR-19 ruling: with the pointer empty, several keys stay unknown (GZ.3): init answers not_ready and writes no pointer.
	func testPointerEmptyWithSeveralKeysIsNotReadyAndWritesNoPointer() {
		BeamioNativeAccountPointer.clear()
		store.keys[eoa] = keyBytes(keyHex)
		store.keys[other] = keyBytes(otherKeyHex)
		XCTAssertEqual(BeamioNativeWallet.verifyKeyAccount(eoa: eoa), .unknown)
		XCTAssertEqual(BeamioNativeWallet.sessionStartRefusal(eoa: eoa, place: "test"), "not_ready")
		XCTAssertEqual(BeamioNativeAccountPointer.get(), "", "the check writes no pointer (GZ.3)")
	}

	/// VR-19 ruling: the pointer's own key missing fails closed (mismatch), and no other account's key is read to stand in for it.
	func testPointerAccountKeyMissingFailsClosed() {
		store.keys[other] = keyBytes(otherKeyHex)
		XCTAssertEqual(BeamioNativeWallet.verifyKeyAccount(eoa: eoa), .mismatch)
		XCTAssertEqual(BeamioNativeWallet.sessionStartRefusal(eoa: eoa, place: "test"), "needs_native_recovery")
		XCTAssertFalse(store.readAccounts.contains(other))
		XCTAssertNotNil(store.keys[other])
	}

	/// VR-19 ruling: the pointer's own key named but unreadable fails closed (unknown, not_ready, no signing).
	func testPointerAccountKeyUnreadableFailsClosed() {
		store.owners = [eoa, other]
		store.unreadable = [eoa]
		store.keys[other] = keyBytes(otherKeyHex)
		XCTAssertEqual(BeamioNativeWallet.verifyKeyAccount(eoa: eoa), .unknown)
		XCTAssertEqual(BeamioNativeWallet.sessionStartRefusal(eoa: eoa, place: "test"), "not_ready")
		guard case .failure(.storageUnreadable) = BeamioNativeWallet.signEip191(eoa: eoa, message: "hello") else {
			return XCTFail("an unreadable pointer key must fail closed")
		}
		XCTAssertFalse(store.readAccounts.contains(other))
	}

	/// Test helper: the bytes of a hex string (no prefix). The same shape as the helper of BeamioNativeWalletTests, which is private to that file.
	private func keyBytes(_ hex: String) -> Data {
		var out = Data()
		var i = hex.startIndex
		while i < hex.endIndex {
			let j = hex.index(i, offsetBy: 2)
			out.append(UInt8(hex[i ..< j], radix: 16)!)
			i = j
		}
		return out
	}

	/// The session-start decision (init and the no-page listen call this function). The init handler itself is not driven here.
	func testSessionStartRefusesAMismatchAsNativeRecovery() {
		store.keys[eoa] = keyBytes(keyHex)
		store.owners = [other]
		XCTAssertEqual(BeamioNativeWallet.sessionStartRefusal(eoa: eoa, place: "test"), "needs_native_recovery")
	}

	func testSessionStartFailsClosedWhenTheCheckIsUnknown() {
		store.keys[eoa] = keyBytes(keyHex)
		store.unnamed = true
		XCTAssertEqual(BeamioNativeWallet.sessionStartRefusal(eoa: eoa, place: "test"), "not_ready")
	}

	func testSessionStartProceedsOnAMatchAndWithNoKey() {
		store.keys[eoa] = keyBytes(keyHex)
		XCTAssertNil(BeamioNativeWallet.sessionStartRefusal(eoa: eoa, place: "test"))
		store.keys[eoa] = nil
		store.owners = []
		XCTAssertNil(BeamioNativeWallet.sessionStartRefusal(eoa: eoa, place: "test"))
	}

	/// The walletStatus answer of the pointer's account, read through the command entry (the answer event carries the result).
	private func walletStatusResult(reqId: Int) -> [String: Any]? {
		var events: [[String: Any]] = []
		BeamioConetChatModule.handleCommand(["type": "walletStatus", "reqId": reqId]) { payload in
			if let event = payload["event"] as? [String: Any] { events.append(event) }
		}
		let drained = expectation(description: "main queue drained")
		DispatchQueue.main.async { drained.fulfill() }
		wait(for: [drained], timeout: 2)
		return (events.first { $0["reqId"] as? Int == reqId })?["result"] as? [String: Any]
	}

	/// ro35 row 30 (25.52Y.118): `unlocked` always carries the accountKey of the pointer's account.
	func testAnUnlockedWalletStatusCarriesTheAccountKey() {
		store.keys[eoa] = keyBytes(keyHex)
		store.mnemonicStates[eoa] = .valid
		let result = walletStatusResult(reqId: 3001)
		XCTAssertEqual(result?["status"] as? String, "unlocked", "\(String(describing: result))")
		XCTAssertEqual(result?["accountKey"] as? String, eoa + ":default", "unlocked carries the accountKey")
	}

	/// ro35 row 33 (25.52Y.70 第 4 項): the G2 walletStatus answer equals the pre-change commit's canonical JSON (NativeKeySnapshotGateTests:153, its walletStatus part).
	/// The shellRecordRead part of that baseline needs the page-copy store fixture, which this target does not provide; it is not asserted here.
	func testG2WalletStatusAnswerIsUnchanged() {
		store.keys[eoa] = keyBytes(keyHex)
		store.mnemonicStates[eoa] = .valid
		XCTAssertEqual(BeamioConetChatModule.nativeGate(), .g2)
		var events: [[String: Any]] = []
		BeamioConetChatModule.handleCommand(["type": "walletStatus", "reqId": 9300]) { payload in
			if let event = payload["event"] as? [String: Any] { events.append(event) }
		}
		let drained = expectation(description: "main queue drained")
		DispatchQueue.main.async { drained.fulfill() }
		wait(for: [drained], timeout: 2)
		guard let ack = events.first(where: { $0["reqId"] as? Int == 9300 }),
		      let data = try? JSONSerialization.data(withJSONObject: ack, options: [.sortedKeys]) else {
			return XCTFail("no walletStatus ack for reqId 9300: \(events)")
		}
		XCTAssertEqual(String(decoding: data, as: UTF8.self),
		               #"{"ok":true,"reqId":9300,"result":{"accountKey":"\#(eoa):default","status":"unlocked"},"type":"ack"}"#)
	}

	/// ro35 row 35 (25.52Y.39 第 9 項 (b)): a damaged key record answers not_ready with notReadyReason unreadable, with no account key. It is not the
	/// mismatch refusal of testAKeyDerivingAnotherAddressRefusesSigning.
	func testDamagedRecordAnswersNotReadyWithUnreadableReason() {
		store.keys[eoa] = keyBytes(keyHex)
		store.unreadable = [eoa]
		store.mnemonicStates[eoa] = .valid
		let result = walletStatusResult(reqId: 3002)
		XCTAssertEqual(result?["status"] as? String, "not_ready", "\(String(describing: result))")
		XCTAssertEqual(result?["notReadyReason"] as? String, "unreadable", "a damaged record is unreadable")
		XCTAssertNil(result?["accountKey"], "an unreadable record carries no account key")
	}

	/// ro35 row 42: a gated command name is refused at G1 (not exempt, answered not_ready). The exempt lifecycle names are answered by no gate.
	func testTheNamesThatAreGatedWhenLockedAreNotExempt() {
		for name in ["walletTransfer", "walletSignUserOp", "walletSignMessage", "walletSendTransaction", "walletSignTypedData"] {
			XCTAssertEqual(BeamioConetChatModule.gateRefusal(type: name, gate: .g1), "not_ready", "\(name) is gated, so the gate refuses it")
		}
		for name in ["hello", "pause", "resume", "destroy"] {
			XCTAssertNil(BeamioConetChatModule.gateRefusal(type: name, gate: .g1), "\(name) is exempt")
		}
	}

	/// ro35 row 43: at G1 the five gated commands answer not_ready.
	func testTheFiveCommandsAnswerNotReadyAtG1() {
		for name in ["historySign", "gossipSign", "pgpDecryptInbound", "deriveSubkeys", "ephemeralSign"] {
			XCTAssertEqual(BeamioConetChatModule.gateRefusal(type: name, gate: .g1), "not_ready", name)
		}
	}

	/// ro35 row 53 (25.52Y.39 第 9 項 (b)): a passcode state that cannot be read carries neither `set` nor `locked` in the passcodeState payload.
	func testAStateThatCannotBeReadCarriesNeitherSetNorLocked() {
		let records = PasscodeMemRecords()
		records.unavailable = true
		let savedVault = BeamioPasscodeSession.shared.vault
		BeamioPasscodeSession.shared.vault = BeamioPasscodeVault(records: records, hardware: PasscodeMemHardware(), staging: PasscodeMemRecords())
		defer { BeamioPasscodeSession.shared.vault = savedVault }
		XCTAssertEqual(BeamioPasscodeSession.shared.appState(eoa: eoa), .unknown, "the state cannot be read")
		let payload = BeamioPasscodeSession.shared.statePayload(eoa: eoa, reason: nil)
		XCTAssertEqual(payload["type"] as? String, "passcodeState")
		XCTAssertNil(payload["set"], "a state that cannot be read carries no set")
		XCTAssertNil(payload["locked"], "a state that cannot be read carries no locked")
	}

	/// ro35 row 71: the native identity check is gated like any other command at G1.
	func testNativeIdentityCheckIsGatedLikeAnyOtherCommand() {
		XCTAssertEqual(BeamioConetChatModule.gateRefusal(type: "nativeIdentityCheck", gate: .g1),
		               BeamioConetChatModule.gateRefusal(type: "walletTransfer", gate: .g1))
		XCTAssertEqual(BeamioConetChatModule.gateRefusal(type: "nativeIdentityCheck", gate: .g1), "not_ready")
	}
}
