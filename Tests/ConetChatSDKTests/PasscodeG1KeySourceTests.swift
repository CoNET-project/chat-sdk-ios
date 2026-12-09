import CryptoKit
import Foundation
import XCTest
@testable import ConetChatSDK

/// G1 and key-source rules: only a mnemonic set (its phrase) or a v3 envelope is a key source. The published walletKey item alone is absent.
/// The old passcode layer is never read, so the key store makes zero calls to it (`PasscodeRecordSpy`). Each call site of the enumerations has a case
/// that locks its conclusion. Synthetic data only.
final class PasscodeG1KeySourceTests: SecurityFakeTestCase {
	private let oldService = "com.beamio.qa.d74c8-old.fixture"
	private let retiredPrefix = "__beamio_passcode_wallet_key__:"
	private let passcode = "135790"
	private var savedStore: BeamioChatWalletKeyStoring!
	private var savedPointer = ""
	private var savedVault: BeamioPasscodeVault?
	private var legacyService = ""
	private var legacy: BeamioChatWalletKeychainStore!
	private var spy: PasscodeRecordSpy!
	private var store: BeamioPasscodeWalletStore!
	private var hardware: PasscodeMemHardware!

	override func setUp() {
		super.setUp()
		savedStore = BeamioNativeWallet.keyStore
		savedPointer = BeamioNativeAccountPointer.get()
		savedVault = BeamioPasscodeSession.shared.vault
		BeamioPasscodeSession.shared.vault = nil
		legacyService = "com.beamio.qa.d74c8-legacy.\(UUID().uuidString.lowercased())"
		legacy = BeamioChatWalletKeychainStore(service: legacyService, mnemonicDirectory: ValidTestAccounts.makeTemporaryDirectory())
		spy = PasscodeRecordSpy()
		hardware = PasscodeMemHardware()
		store = BeamioPasscodeWalletStore(records: spy, hardware: hardware, legacy: legacy, session: BeamioPasscodeSession.shared)
		BeamioNativeWallet.keyStore = store
		BeamioNativeAccountPointer.set("")
	}

	override func tearDown() {
		BeamioCipherUnlock.clear()
		BeamioNativeWallet.keyStore = savedStore
		BeamioNativeAccountPointer.set(savedPointer)
		BeamioPasscodeSession.shared.vault = savedVault
		super.tearDown()
	}

	// MARK: - fixtures

	private func oldRecordBytes(mode: String = "passcode") -> Data {
		let record = mode == "device"
			? BeamioPasscodeRecord(mode: "device", salt: nil, blob: Data(repeating: 0x72, count: 48))
			: BeamioPasscodeRecord(mode: "passcode", salt: Data(repeating: 0x71, count: 16), blob: Data(repeating: 0x72, count: 48))
		return try! JSONEncoder().encode(record)
	}

	/// The account of a synthetic phrase: its lower-case EOA, the phrase and its private key.
	private func account() throws -> (eoa: String, phrase: String, key: Data) {
		let entropy = Array(UUID().uuidString.utf8.prefix(16))
		let phrase = try XCTUnwrap(BeamioNativeAccountCreate.phrase(entropy: entropy))
		let derived = try XCTUnwrap(BeamioPwaWalletSync.derivedAccount(phrase: phrase))
		return (derived.eoa, phrase, Data(derived.key))
	}

	/// The v3 envelope of `phrase` under `passcode` (a test-only seal; the product does not seal).
	private func seal(phrase: String, eoa: String) throws -> [String: Any] {
		let saltBytes = Data((0..<16).map { _ in UInt8.random(in: 0...255) })
		let ivBytes = Data((0..<12).map { _ in UInt8.random(in: 0...255) })
		guard case .success(var key) = BeamioArgon2id.deriveV3Key(passcode: Array(passcode.utf8), salt: Array(saltBytes)) else {
			throw XCTSkip("argon2 fixture")
		}
		defer { BeamioNativeWallet.wipe(&key) }
		let nonce = try AES.GCM.Nonce(data: ivBytes)
		let box = try AES.GCM.seal(BeamioPwaWalletSync.normalized(phrase), using: SymmetricKey(data: key), nonce: nonce,
		                           authenticating: Data((BeamioMnemonicCipherV3.aadPrefix + eoa.lowercased()).utf8))
		return [
			"v": BeamioMnemonicCipherV3.version, "mode": "passcode", "eoa": eoa.lowercased(), "kdf": BeamioMnemonicCipherV3.kdfLabel,
			"salt": saltBytes.base64EncodedString(), "iv": ivBytes.base64EncodedString(), "alg": BeamioMnemonicCipherV3.algorithm,
			"ct": (box.ciphertext + box.tag).base64EncodedString(),
		]
	}

	private func plaintextSync(_ phrase: String, eoa: String, reqId: Int) -> [String: Any] {
		BeamioPwaWalletSync.answer(
			["type": "pwaWalletSync", "reqId": reqId, "seq": reqId, "eoa": eoa, "phrase": phrase, "trustedOrigin": true],
			snapshotKnown: true, storageLocked: false)
	}

	private func derivesTo(_ key: Data?, eoa: String) -> Bool {
		guard let key else { return false }
		var bytes = [UInt8](key)
		defer { BeamioNativeWallet.wipe(&bytes) }
		return BeamioNativeEthSigner.address(privateKey: bytes)?.lowercased() == eoa.lowercased()
	}

	// MARK: - the spy: zero calls on every entry point

	/// Every entry of the store that reads, judges, names, writes or deletes a key, for an owner that has an old item, and the gate snapshot.
	/// None reaches the old layer.
	func testNoEntryReachesTheRetiredLayer() throws {
		let (eoa, _, _) = try account()
		XCTAssertEqual(PasscodeLayerPreset.write(service: oldService, account: eoa, bytes: oldRecordBytes()), errSecSuccess)
		defer { PasscodeLayerPreset.delete(service: oldService, account: eoa) }
		BeamioNativeAccountPointer.set(eoa)

		_ = store.keyRecordState(eoa: eoa)
		_ = store.read(eoa: eoa)
		_ = store.itemState(.key, eoa: eoa)
		XCTAssertTrue(store.deleteItem(.key, eoa: eoa), "an absent key has nothing to delete")
		XCTAssertFalse(store.hasAnyKeyRecord())
		XCTAssertEqual(store.enumerateKeyOwners(), [])
		XCTAssertEqual(store.enumerateKeyCreations()?.count, 0)
		XCTAssertEqual(store.enumerateKeyEntries()?.count, 0)
		let name = store.accountName(.key, eoa: eoa)
		XCTAssertFalse(name.hasPrefix("__beamio"), "a key is never named in the retired layer")
		_ = store.rawRead(account: retiredPrefix + eoa)
		XCTAssertFalse(store.rawWrite(account: retiredPrefix + eoa, bytes: Data([1])))
		XCTAssertFalse(store.rawDelete(account: retiredPrefix + eoa))
		BeamioNativeKeySnapshot.invalidate()
		_ = BeamioNativeKeySnapshot.current()
		XCTAssertTrue(spy.calls.isEmpty, "the retired layer was reached: \(spy.calls)")
	}

	/// A plaintext and a v3 pwaWalletSync rebuild the account while the old item stays. Neither reaches the old layer (F1).
	func testRebuiltAccountKeyIsReadableDespiteOldRecord_plaintext() throws {
		let (eoa, phrase, _) = try account()
		XCTAssertEqual(PasscodeLayerPreset.write(service: oldService, account: eoa, bytes: oldRecordBytes()), errSecSuccess)
		defer { PasscodeLayerPreset.delete(service: oldService, account: eoa) }
		let answer = plaintextSync(phrase, eoa: eoa, reqId: 7501)
		XCTAssertEqual(answer["ok"] as? Bool, true, "plaintext sync: \(answer)")
		XCTAssertEqual(store.keyRecordState(eoa: eoa), .present, "the rebuilt key is present")
		XCTAssertTrue(derivesTo(store.read(eoa: eoa), eoa: eoa), "the key derives to the owner's own address")
		XCTAssertTrue(spy.calls.isEmpty, "the retired layer was reached: \(spy.calls)")
	}

	func testRebuiltAccountKeyIsReadableDespiteOldRecord_cipher() throws {
		let (eoa, phrase, _) = try account()
		XCTAssertEqual(PasscodeLayerPreset.write(service: oldService, account: eoa, bytes: oldRecordBytes()), errSecSuccess)
		defer { PasscodeLayerPreset.delete(service: oldService, account: eoa) }
		let envelope = try seal(phrase: phrase, eoa: eoa)
		let answer = BeamioPwaWalletSync.answer(
			["type": "pwaWalletSync", "reqId": 7502, "seq": 2, "cipher": envelope, "passcode": passcode, "trustedOrigin": true],
			snapshotKnown: true, storageLocked: false)
		XCTAssertEqual(answer["ok"] as? Bool, true, "v3 sync with the passcode: \(answer)")
		XCTAssertEqual((answer["result"] as? [String: Any])?["sync"] as? String, "updated", "the cipher answer carries the sync word only")
		XCTAssertEqual(store.keyRecordState(eoa: eoa), .present)
		XCTAssertTrue(derivesTo(store.read(eoa: eoa), eoa: eoa))
		XCTAssertTrue(spy.calls.isEmpty, "the retired layer was reached: \(spy.calls)")
	}

	// MARK: - key sources

	/// A published walletKey alone is not a key source: absent, and the item is neither moved nor deleted.
	func testWalletKeyOnlyIsAbsentAndKeptAsItIs() throws {
		let (eoa, _, key) = try account()
		XCTAssertTrue(legacy.write(eoa: eoa, key: key))
		XCTAssertEqual(store.keyRecordState(eoa: eoa), .absent)
		XCTAssertNil(store.read(eoa: eoa))
		XCTAssertEqual(legacy.read(eoa: eoa), key, "the published item is not moved or deleted")
		XCTAssertTrue(spy.calls.isEmpty)
	}

	/// A walletKey beside a mnemonic set: the set decides. The key read is the set's key, not the walletKey item.
	func testWalletKeyBesideAMnemonicSetIsJudgedBySet() throws {
		let (eoa, phrase, _) = try account()
		let otherKey = Data(repeating: 0x42, count: 32)
		XCTAssertTrue(legacy.write(eoa: eoa, key: otherKey))
		let answer = plaintextSync(phrase, eoa: eoa, reqId: 7503)
		XCTAssertEqual(answer["ok"] as? Bool, true, "plaintext sync: \(answer)")
		XCTAssertEqual(store.keyRecordState(eoa: eoa), .present)
		XCTAssertTrue(derivesTo(store.read(eoa: eoa), eoa: eoa))
		XCTAssertNotEqual(store.read(eoa: eoa), otherKey, "the walletKey item is not read as the key")
			// ro35 row 10 (J1452(a), J1165, J1168): the published item is only read, never moved or deleted; a second read gives the same key; no hardware key is made.
			XCTAssertEqual(legacy.read(eoa: eoa), otherKey, "the published walletKey item stays as it is")
			let firstRead = store.read(eoa: eoa)
			XCTAssertEqual(store.read(eoa: eoa), firstRead, "a second read gives the same key")
			XCTAssertTrue(derivesTo(firstRead, eoa: eoa), "the key read is the set's own key")
			XCTAssertTrue(hardware.present.isEmpty, "no hardware key is made")
		XCTAssertTrue(spy.calls.isEmpty)
	}

	/// A device record alone is not a key: absent, and the record is not judged or opened.
	func testDeviceRecordAloneIsAbsent() throws {
		let (eoa, _, _) = try account()
		let records = PasscodeMemRecords()
		let original = oldRecordBytes(mode: "device")
		records.values[eoa] = original
		let s = BeamioPasscodeWalletStore(records: records, hardware: PasscodeMemHardware(), legacy: legacy, session: BeamioPasscodeSession.shared)
		XCTAssertEqual(s.keyRecordState(eoa: eoa), .absent)
		XCTAssertNil(s.read(eoa: eoa))
		XCTAssertEqual(records.values[eoa], original, "the device record bytes stay")
	}

	/// An old passcode record alone is absent. Deleting the key does not remove its bytes (not cleared).
	func testDeleteItemKeyLeavesTheOldRecordBytes() throws {
		let (eoa, _, _) = try account()
		let records = PasscodeMemRecords()
		let original = oldRecordBytes()
		records.values[eoa] = original
		let s = BeamioPasscodeWalletStore(records: records, hardware: PasscodeMemHardware(), legacy: legacy, session: BeamioPasscodeSession.shared)
		XCTAssertTrue(s.deleteItem(.key, eoa: eoa))
		XCTAssertEqual(records.values[eoa], original, "the old record is not deleted")
	}

	/// The enumerations (E1) do not count the old layer.
	func testEnumerationsIgnoreOldRecords() throws {
		let (eoa, _, _) = try account()
		let records = PasscodeMemRecords()
		records.values[eoa] = oldRecordBytes()
		let s = BeamioPasscodeWalletStore(records: records, hardware: PasscodeMemHardware(), legacy: legacy, session: BeamioPasscodeSession.shared)
		XCTAssertFalse(s.hasAnyKeyRecord())
		XCTAssertEqual(s.enumerateKeyOwners(), [])
		XCTAssertEqual(s.enumerateKeyEntries()?.count, 0)
	}

	/// The key's name is the legacy name, never the passcode prefix.
	func testAccountNameForKeyIsLegacyNameNotPasscodePrefix() throws {
		let (eoa, _, _) = try account()
		XCTAssertEqual(store.accountName(.key, eoa: eoa), legacy.accountName(.key, eoa: eoa))
		XCTAssertFalse(store.accountName(.key, eoa: eoa).hasPrefix("__beamio_passcode"))
	}

	/// A write to a retired-layer name is refused, and is not redirected to another layer.
	func testRawWriteToPasscodeAccountNameIsRefused() throws {
		let (eoa, _, _) = try account()
		let records = PasscodeMemRecords()
		let s = BeamioPasscodeWalletStore(records: records, hardware: PasscodeMemHardware(), legacy: legacy, session: BeamioPasscodeSession.shared)
		XCTAssertFalse(s.rawWrite(account: "__beamio_passcode_wallet_key__:" + eoa, bytes: Data([1, 2, 3])))
		XCTAssertNil(records.values[eoa])
	}

	/// The store refuses a write to a name it does not own, whatever the legacy layer would accept. The legacy layer alone writes any name it is given.
	func testRawWriteToAnUnknownNameIsRefusedByTheStore() {
		XCTAssertFalse(store.rawWrite(account: "unknown-name:\(UUID().uuidString)", bytes: Data([1])))
		XCTAssertTrue(spy.calls.isEmpty)
	}

	/// The key name that `PwaPhraseOverwrite` reads (its :116 and :472) is absent for an owner with no key source, with or without an old record.
	/// The old record changes that reading only by no longer being visible (G1).
	func testKeyNameReadsAbsentWithOrWithoutAnOldRecord() throws {
		let (eoa, _, _) = try account()
		XCTAssertEqual(store.rawRead(account: store.accountName(.key, eoa: eoa)), .absent)
		XCTAssertEqual(PasscodeLayerPreset.write(service: oldService, account: eoa, bytes: oldRecordBytes()), errSecSuccess)
		defer { PasscodeLayerPreset.delete(service: oldService, account: eoa) }
		XCTAssertEqual(store.rawRead(account: store.accountName(.key, eoa: eoa)), .absent)
		XCTAssertTrue(spy.calls.isEmpty)
	}

	/// The production cleanup has no passcode items: the old layer and the H layer are neither listed, counted nor deleted (plan A).
	func testProductionCleanupEnvironmentHasNoPasscodeItems() {
		XCTAssertNil(BeamioAccountCleanupProduction.environment().passcode)
	}

	// MARK: - call sites of the enumerations (each conclusion locked)

	/// `nativeKeyPresent` (BeamioShellRecord): an old-record-only account is not present; a mnemonic set is.
	func testNativeKeyPresentForAnOldRecordOnlyAccountIsFalse() throws {
		let (eoa, _, _) = try account()
		XCTAssertEqual(PasscodeLayerPreset.write(service: oldService, account: eoa, bytes: oldRecordBytes()), errSecSuccess)
		defer { PasscodeLayerPreset.delete(service: oldService, account: eoa) }
		XCTAssertFalse(BeamioShellRecord.nativeKeyPresent(account: eoa))
		XCTAssertFalse(BeamioShellRecord.nativeKeyPresent(account: nil))
		XCTAssertTrue(spy.calls.isEmpty)
	}

	func testNativeKeyPresentForAMnemonicSetIsTrue() throws {
		let (eoa, phrase, _) = try account()
		XCTAssertEqual(plaintextSync(phrase, eoa: eoa, reqId: 7504)["ok"] as? Bool, true)
		XCTAssertTrue(BeamioShellRecord.nativeKeyPresent(account: eoa))
		// With no account known, only listed key items count (a mnemonic set is not one). Unchanged by G1: before it, the same answer.
		XCTAssertFalse(BeamioShellRecord.nativeKeyPresent(account: nil))
	}

	/// `keyRecordsMayExist` (walletCredential with no account): an old-record-only device has no key record in the list, so the answer is no_key.
	func testWalletCredentialNoAccountForAnOldRecordOnlyDeviceListsNothing() throws {
		let (eoa, _, _) = try account()
		XCTAssertEqual(PasscodeLayerPreset.write(service: oldService, account: eoa, bytes: oldRecordBytes()), errSecSuccess)
		defer { PasscodeLayerPreset.delete(service: oldService, account: eoa) }
		XCTAssertFalse(store.hasAnyKeyRecord())
		XCTAssertEqual(store.enumerateKeyOwners(), [])
	}

	/// `keyRecordsMayExist` with a walletKey only: the listed item keeps the answer `unavailable`, as the spec comment at
	/// BeamioConetChatModule.walletCredentialOutcome says for a key record without a mnemonic.
	func testWalletCredentialNoAccountForAWalletKeyOnlyDeviceListsTheItem() throws {
		let (eoa, _, key) = try account()
		XCTAssertTrue(legacy.write(eoa: eoa, key: key))
		XCTAssertTrue(store.hasAnyKeyRecord())
		XCTAssertEqual(store.enumerateKeyOwners(), [eoa])
		XCTAssertEqual(store.keyRecordState(eoa: eoa), .absent, "the walletKey-only account has no key source")
	}

	/// `startupRedoIsSafe` reads the listed key owners and mnemonic creations: an old-record owner is not an unknown owner that blocks the redo.
	func testStartupRedoSeesNoOldRecordOwner() throws {
		let (eoa, _, _) = try account()
		XCTAssertEqual(PasscodeLayerPreset.write(service: oldService, account: eoa, bytes: oldRecordBytes()), errSecSuccess)
		defer { PasscodeLayerPreset.delete(service: oldService, account: eoa) }
		XCTAssertEqual(store.enumerateKeyOwners(), [])
		XCTAssertEqual(store.enumerateMnemonicCreations()?.count, 0)
		XCTAssertFalse(BeamioConetChatModule.startupRedoIsSafe(recorded: [eoa]), "no clear is pending, so the redo is not safe")
	}

	/// `accountsOnDevice` (BeamioIdentityCleared): the old layer is not an account of the device.
	func testIdentityClearedIgnoresOldRecords() throws {
		let (eoa, _, _) = try account()
		XCTAssertEqual(PasscodeLayerPreset.write(service: oldService, account: eoa, bytes: oldRecordBytes()), errSecSuccess)
		defer { PasscodeLayerPreset.delete(service: oldService, account: eoa) }
		XCTAssertFalse(BeamioIdentityCleared.accountsOnDevice(store: store, owners: []).contains(eoa))
		XCTAssertTrue(spy.calls.isEmpty)
	}

	/// `accountsOnDevice` lists a walletKey item (the legacy layer is still listed), so a clear marker covers it.
	func testIdentityClearedListsAWalletKeyOnlyAccount() throws {
		let (eoa, _, key) = try account()
		XCTAssertTrue(legacy.write(eoa: eoa, key: key))
		XCTAssertTrue(BeamioIdentityCleared.accountsOnDevice(store: store, owners: []).contains(eoa))
	}

	/// The pwaWalletSync inventory (`reading`): an enumeration of the old layer that would fail cannot make the answer unknown, because the layer is not enumerated.
	func testPwaInventoryIsNotMadeUnknownByTheOldLayer() throws {
		XCTAssertNotNil(store.enumerateKeyOwners())
		if case .unknown = BeamioPwaWalletSync.reading(snapshotKnown: true, storageLocked: false, store: store) {
			XCTFail("the retired layer, which cannot enumerate, must not make the inventory unknown")
		}
		XCTAssertTrue(spy.calls.isEmpty, "the retired layer was reached: \(spy.calls)")
	}
	// MARK: - ro35 additions (GAPS-29 rows 7, 32, 34, 77)

		/// Sends one command and returns its ack event for `reqId`, after the main queue has drained (the pattern of GateLockedStateTests).
		private func ackOf(_ body: [String: Any], reqId: Int) -> [String: Any]? {
			var events: [[String: Any]] = []
			BeamioConetChatModule.handleCommand(body) { payload in
				if let event = payload["event"] as? [String: Any] { events.append(event) }
			}
			let drained = expectation(description: "main queue drained")
			DispatchQueue.main.async { drained.fulfill() }
			wait(for: [drained], timeout: 5)
			return events.first { $0["reqId"] as? Int == reqId }
		}

		/// The canonical JSON of an ack event (sorted keys), compared as NativeKeySnapshotGateTests compares it.
		private func canonical(_ event: [String: Any]?) -> String {
			guard let event, let data = try? JSONSerialization.data(withJSONObject: event, options: [.sortedKeys]) else { return "none" }
			return String(decoding: data, as: UTF8.self)
		}

		/// A v3 envelope of `phrase` for `eoa` is stored through the sync (the session opens it), and then locked: the device holds the envelope and no bundle is open.
		private func storeEnvelopeThenLock(phrase: String, eoa: String) throws {
			let envelope = try seal(phrase: phrase, eoa: eoa)
			let answer = BeamioPwaWalletSync.answer(
				["type": "pwaWalletSync", "reqId": 7600, "seq": 2, "cipher": envelope, "passcode": passcode, "trustedOrigin": true],
				snapshotKnown: true, storageLocked: false)
			XCTAssertEqual(answer["ok"] as? Bool, true, "v3 sync with the passcode: \(answer)")
			BeamioCipherUnlock.clear()
		}

		/// ro35 row 7 (口令协议 §2, §5): a record is on the device and no bundle is open. No plaintext key is readable, and signing reports
		/// storageUnreadable, never walletKeyMissing: the record exists.
		func testSignWithTheRecordButNoBundleReportsUnreadableNotMissing() throws {
			let (eoa, phrase, _) = try account()
			try storeEnvelopeThenLock(phrase: phrase, eoa: eoa)
			XCTAssertEqual(store.keyRecordState(eoa: eoa), .unreadable, "the envelope is there and locked")
			// G2 for the account: G0 and G1 answer walletKeyMissing by design (BeamioNativeWallet.withAccountKey), so the record is judged at G2.
			BeamioNativeAccountPointer.set(eoa)
			BeamioConetChatModule.setNativeGateForTests(account: eoa, sessionReady: true)
			defer { BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false) }
			XCTAssertEqual(BeamioConetChatModule.nativeGate(), .g2)
			XCTAssertNil(store.read(eoa: eoa), "no plaintext key without the bundle")
			XCTAssertEqual(BeamioNativeWallet.signEip191(eoa: eoa, message: "x"), .failure(.storageUnreadable),
			               "a record that exists and gives no key is not walletKeyMissing")
			XCTAssertTrue(spy.calls.isEmpty)
		}

		/// ro35 row 32 (25.52Y.70 第 4 項): the G1 answers equal the pre-change commit's (NativeKeySnapshotGateTests:142). The pointer names the account, its
		/// mnemonic set is present, and no session init has completed.
		func testG1AnswersAreUnchanged() throws {
			let (eoa, phrase, _) = try account()
			XCTAssertEqual(plaintextSync(phrase, eoa: eoa, reqId: 7530)["ok"] as? Bool, true)
			BeamioNativeAccountPointer.set(eoa)
			BeamioConetChatModule.setNativeGateForTests(account: eoa, sessionReady: false)
			defer { BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false) }
			XCTAssertEqual(BeamioConetChatModule.nativeGate(), .g1)
			XCTAssertEqual(canonical(ackOf(["type": "walletStatus", "reqId": 9200], reqId: 9200)),
			               #"{"ok":true,"reqId":9200,"result":{"notReadyReason":"g1_uninitialized","status":"not_ready"},"type":"ack"}"#)
			XCTAssertEqual(canonical(ackOf(["type": "shellRecordRead", "reqId": 9201], reqId: 9201)),
			               #"{"ok":true,"reqId":9201,"result":{"code":"not_ready","notReadyReason":"g1_uninitialized","retryable":true},"type":"ack"}"#)
		}

		/// ro35 row 34 (25.52Y.118, 口令协议 §5): a passcode lock with the account's set present answers walletStatus and shellRecordRead with
		/// passcode_not_provided, retryable, and no accountKey (the canonical answers of NativeKeySnapshotGateTests:164). The lock is the vault's own record,
		/// injected through the public `vault` property; no Sources seam.
		func testPasscodeLockAnswersAreUnchanged() throws {
			// The state of the pre-change commit (NativeKeySnapshotGateTests:164): a memory key store holding the account, the walletKey judged by its own rules.
			// The passcode store's intent marker reads as unreadable in this host, so the walletStatus here is not its G2 answer.
			AdmittedCreationDevice.install()
			defer { AdmittedCreationDevice.remove() }
			let memory = MemoryNativeKeyStore()
			let eoa = ValidTestAccounts.install(memory).eoa
			BeamioNativeWallet.keyStore = memory
			BeamioNativeAccountPointer.set(eoa)
			let records = PasscodeMemRecords()
			records.values[eoa] = try JSONEncoder().encode(BeamioPasscodeRecord(mode: "passcode", salt: Data(repeating: 1, count: 16), blob: Data(repeating: 2, count: 32)))
			BeamioPasscodeSession.shared.vault = BeamioPasscodeVault(records: records, hardware: hardware)
			BeamioPasscodeSession.shared.lockAll()
			BeamioConetChatModule.setNativeGateForTests(account: eoa, sessionReady: true)
			defer { BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false) }
			XCTAssertEqual(BeamioPasscodeSession.shared.appState(eoa: eoa), .locked)
			XCTAssertEqual(canonical(ackOf(["type": "walletStatus", "reqId": 9400], reqId: 9400)),
			               #"{"ok":true,"reqId":9400,"result":{"notReadyReason":"passcode_not_provided","retryable":true,"status":"not_ready"},"type":"ack"}"#)
			XCTAssertEqual(canonical(ackOf(["type": "shellRecordRead", "reqId": 9401], reqId: 9401)),
			               #"{"ok":true,"reqId":9401,"result":{"code":"not_ready","notReadyReason":"passcode_not_provided","retryable":true},"type":"ack"}"#)
		}

		/// ro35 row 77 (25.52Y.118): a locked v3 envelope of the device answers walletStatus not_ready, passcode_not_provided, retryable, and no accountKey.
		func testWalletStatusAnswersPasscodeRequiredWhileLocked() throws {
			let (eoa, phrase, _) = try account()
			try storeEnvelopeThenLock(phrase: phrase, eoa: eoa)
			let result = ackOf(["type": "walletStatus", "reqId": 9700], reqId: 9700)?["result"] as? [String: Any]
			XCTAssertEqual(result?["status"] as? String, "not_ready", "\(String(describing: result))")
			XCTAssertEqual(result?["notReadyReason"] as? String, "passcode_not_provided")
			XCTAssertEqual(result?["retryable"] as? Bool, true)
			XCTAssertNil(result?["accountKey"], "a locked account carries no accountKey")
		}

// The walletKey-only class is a listed item and not a key source; see testWalletKeyOnlyIsAbsentAndKeptAsItIs.
}
