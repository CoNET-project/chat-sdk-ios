import CryptoKit
import Foundation
import XCTest
@testable import ConetChatSDK

/// Unknown and missing are different answers (G1). Each real case is paired with a control that really is missing and is reported as missing:
/// a damaged mnemonic set, a v3 account whose session is locked, a published walletKey that cannot be read (not a key source, so missing), and an old
/// passcode record, which is neither read nor judged. Synthetic data only.
final class HonestUnknownTests: SecurityFakeTestCase {
	private final class LegacyStub: BeamioChatWalletKeyStoring {
		var state: BeamioChatWalletKeyRecordState = .absent
		func write(eoa: String, key: Data) -> Bool { false }
		func read(eoa: String) -> Data? { nil }
		func keyRecordState(eoa: String) -> BeamioChatWalletKeyRecordState { state }
		func enumerateKeyOwners() -> [String]? { [] }
		func delete(eoa: String) {}
		func migrationMarkerExists(eoa: String) -> Bool { false }
		func setMigrationMarker(eoa: String) -> Bool { true }
	}

	private let eoa = "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"
	private let passcode = "135790"
	private var savedStore: BeamioChatWalletKeyStoring!
	private var savedPointer = ""
	private var savedVault: BeamioPasscodeVault?
	private var legacyService = ""
	private var legacy: BeamioChatWalletKeychainStore!
	private var spy: PasscodeRecordSpy!
	private var store: BeamioPasscodeWalletStore!

	override func setUp() {
		super.setUp()
		savedStore = BeamioNativeWallet.keyStore
		savedPointer = BeamioNativeAccountPointer.get()
		savedVault = BeamioPasscodeSession.shared.vault
		BeamioPasscodeSession.shared.vault = nil
		legacyService = "com.beamio.qa.d74c8-honest.\(UUID().uuidString.lowercased())"
		legacy = BeamioChatWalletKeychainStore(service: legacyService, mnemonicDirectory: ValidTestAccounts.makeTemporaryDirectory())
		spy = PasscodeRecordSpy()
		store = BeamioPasscodeWalletStore(records: spy, hardware: PasscodeMemHardware(), legacy: legacy, session: BeamioPasscodeSession.shared)
		BeamioNativeWallet.keyStore = store
	}

	override func tearDown() {
		BeamioCipherUnlock.clear()
		BeamioNativeWallet.keyStore = savedStore
		BeamioNativeAccountPointer.set(savedPointer)
		BeamioPasscodeSession.shared.vault = savedVault
		super.tearDown()
	}

	private func key() -> Result<Bool, BeamioNativeWallet.Failure> {
		BeamioNativeWallet.withAccountKeyUnchecked(eoa: eoa) { _ in true }
	}

	// MARK: - Read adapter: the file first; the device item only when the file is absent; an unknown file never falls back

	/// A key store over a fresh mnemonic directory. The cases below read set files only, so no Keychain write is needed.
	private func s2Keychain() -> (store: BeamioChatWalletKeychainStore, files: BeamioMnemonicFileStore) {
		let dir = ValidTestAccounts.makeTemporaryDirectory()
		let store = BeamioChatWalletKeychainStore(service: "com.beamio.qa.s2-read.\(UUID().uuidString.lowercased())", mnemonicDirectory: dir)
		return (store, BeamioMnemonicFileStore(dir: dir))
	}

	/// Branch "file ok": the set in use names the owner, so the phrase comes from the file. Another account reads as absent.
	func testS2FileOkAnswersFromTheFileForItsOwnerOnly() {
		let (store, files) = s2Keychain()
		let a = ValidTestAccounts.derived(ValidTestAccounts.phraseA)
		let b = ValidTestAccounts.derived(ValidTestAccounts.phraseB)
		guard case .stored = files.writePlain(eoa: a.eoa, phrase: ValidTestAccounts.phraseA) else { return XCTFail("the set file was not written") }
		XCTAssertEqual(store.readItem(.mnemonic, eoa: a.eoa), Data(ValidTestAccounts.phraseA.utf8), "the file's phrase is the answer")
		XCTAssertEqual(store.itemState(.mnemonic, eoa: a.eoa), .present)
		XCTAssertFalse(store.mnemonicReadFailureIsTransient(owner: a.eoa), "a readable file is deterministic")
		XCTAssertNil(store.readItem(.mnemonic, eoa: b.eoa), "another account is not the set in use")
		XCTAssertEqual(store.itemState(.mnemonic, eoa: b.eoa), .absent)
	}

	/// Branch "file unknown": a set file without its pointer is unknown. It is never read as absent, and the device item is never read in its place.
	func testS2UnknownFileIsUnreadableAndNeverFallsBack() throws {
		let (store, files) = s2Keychain()
		let a = ValidTestAccounts.derived(ValidTestAccounts.phraseA)
		guard case .stored = files.writePlain(eoa: a.eoa, phrase: ValidTestAccounts.phraseA) else { return XCTFail("the set file was not written") }
		try FileManager.default.removeItem(at: files.dir.appendingPathComponent(BeamioMnemonicFileStore.pointerName))
		XCTAssertEqual(files.current(), .unknown("pointer_missing"))
		XCTAssertNil(store.readItem(.mnemonic, eoa: a.eoa), "unknown: no phrase")
		XCTAssertEqual(store.itemState(.mnemonic, eoa: a.eoa), .unreadable, "unknown is unreadable, never absent")
		XCTAssertTrue(store.mnemonicReadFailureIsTransient(owner: a.eoa), "unknown is transient, never a deterministic absence")
	}

	/// Branch "unknown, device item present": with the device set item of the owner in place, an unknown file still answers unreadable (readSet) and a read
	/// error (current). The set item is not read.
	func testS2UnknownFileDoesNotReadTheDeviceSetItem() throws {
		let keyStore = MemoryNativeKeyStore()
		let a = ValidTestAccounts.derived(ValidTestAccounts.phraseA)
		XCTAssertEqual(BeamioMnemonicSets.save(phrase: ValidTestAccounts.phraseA, store: keyStore, utc: "2026-12-08T00:00:00Z"), .updated)
		let files = BeamioMnemonicFileStore(dir: keyStore.mnemonicDirectory)
		guard case .stored = files.writePlain(eoa: a.eoa, phrase: ValidTestAccounts.phraseA) else { return XCTFail("the set file was not written") }
		try FileManager.default.removeItem(at: files.dir.appendingPathComponent(BeamioMnemonicFileStore.pointerName))
		if case .unreadable = BeamioMnemonicSets.readSet(store: keyStore, eoa: a.eoa) {} else {
			XCTFail("unknown: readSet must answer unreadable, not the device set item")
		}
		XCTAssertEqual(BeamioMnemonicSets.current(store: keyStore), .readError, "the device set item is there but the unknown file wins")
	}

	/// Branch "file absent": with no set file, the owner's device set item answers as before (the adapter returns nil and the old reader runs).
	func testS2AbsentFileFallsBackToTheDeviceSetItem() {
		let keyStore = MemoryNativeKeyStore()
		let a = ValidTestAccounts.derived(ValidTestAccounts.phraseA)
		XCTAssertEqual(BeamioMnemonicSets.save(phrase: ValidTestAccounts.phraseA, store: keyStore, utc: "2026-12-08T00:00:00Z"), .updated)
		guard case .phrase(let phrase) = BeamioMnemonicSets.readSet(store: keyStore, eoa: a.eoa) else {
			return XCTFail("no set file: the device set item answers its phrase")
		}
		XCTAssertEqual(phrase, Data(ValidTestAccounts.phraseA.utf8))
		XCTAssertEqual(BeamioMnemonicSets.current(store: keyStore), .ok(eoa: a.eoa.lowercased(), phrase: ValidTestAccounts.phraseA))
	}

	/// Branch "file ok" at the facade: the set in use is another account (or a v3 record that does not read), so this owner has no plaintext set, though its
	/// device set item is there.
	func testS2FileNamingAnotherAccountOrAnUnreadableV3HidesTheOwnersPlainSet() {
		let keyStore = MemoryNativeKeyStore()
		let a = ValidTestAccounts.derived(ValidTestAccounts.phraseA)
		let b = ValidTestAccounts.derived(ValidTestAccounts.phraseB)
		XCTAssertEqual(BeamioMnemonicSets.save(phrase: ValidTestAccounts.phraseA, store: keyStore, utc: "2026-12-08T00:00:00Z"), .updated)
		let files = BeamioMnemonicFileStore(dir: keyStore.mnemonicDirectory)
		guard case .stored = files.writePlain(eoa: b.eoa, phrase: ValidTestAccounts.phraseB) else { return XCTFail("the set file was not written") }
		if case .absent = BeamioMnemonicSets.readSet(store: keyStore, eoa: a.eoa) {} else {
			XCTFail("the set in use is B: A's device set item is not read")
		}
		XCTAssertEqual(BeamioMnemonicSets.current(store: keyStore), .ok(eoa: b.eoa.lowercased(), phrase: ValidTestAccounts.phraseB))
		guard case .stored = files.writeCipher(eoa: a.eoa, canonical: Data("{}".utf8)) else { return XCTFail("the v3 file was not written") }
		if case .absent = BeamioMnemonicSets.readSet(store: keyStore, eoa: a.eoa) {} else {
			XCTFail("a v3 set in use has no plaintext")
		}
		XCTAssertEqual(BeamioMnemonicSets.current(store: keyStore), .verifyFailed, "a v3 record that does not parse is verify-failed, not absent")
	}

	/// Branch "unreadable before the first unlock": a pointer that cannot be read is a read failure, never absent and never a fallback. It is simulated by a
	/// directory in the pointer's place, which fails the read the same way a protected file does before the first unlock.
	func testS2UnreadablePointerIsUnreadableNotAbsent() throws {
		let (store, files) = s2Keychain()
		let a = ValidTestAccounts.derived(ValidTestAccounts.phraseA)
		guard case .stored = files.writePlain(eoa: a.eoa, phrase: ValidTestAccounts.phraseA) else { return XCTFail("the set file was not written") }
		let pointer = files.dir.appendingPathComponent(BeamioMnemonicFileStore.pointerName)
		try FileManager.default.removeItem(at: pointer)
		try FileManager.default.createDirectory(at: pointer, withIntermediateDirectories: false)
		guard case .unknown = files.current() else { return XCTFail("a pointer that cannot be read is unknown") }
		XCTAssertNil(store.readItem(.mnemonic, eoa: a.eoa))
		XCTAssertEqual(store.itemState(.mnemonic, eoa: a.eoa), .unreadable, "a read failure is unreadable, never absent")
		XCTAssertEqual(BeamioMnemonicSets.current(store: store), .readError, "the facade reads the failure as a read error, never confirmed missing")
	}

	/// Control: no item anywhere is a missing key, and only then.
	func testNoRecordAtAllIsReportedAsAMissingKey() {
		XCTAssertEqual(store.keyRecordState(eoa: eoa), .absent)
		XCTAssertEqual(key(), .failure(.walletKeyMissing))
		XCTAssertTrue(spy.calls.isEmpty)
	}

	/// 1. A published walletKey that cannot be read is not a key source: it neither makes the key unknown nor present. Missing.
	func testAPublishedWalletKeyThatCannotBeReadIsNotAKeySource() {
		let stub = LegacyStub()
		stub.state = .unreadable
		let s = BeamioPasscodeWalletStore(records: spy, hardware: PasscodeMemHardware(), legacy: stub, session: BeamioPasscodeSession.shared)
		BeamioNativeWallet.keyStore = s
		XCTAssertEqual(s.keyRecordState(eoa: eoa), .absent)
		XCTAssertEqual(key(), .failure(.walletKeyMissing))
		XCTAssertTrue(spy.calls.isEmpty)
	}

	/// 2. A v3 account whose session is locked: unknown and retryable, not missing. The envelope is stored by a sync without its passcode.
	func testAV3AccountThatIsNotUnlockedIsReportedUnreadableNotMissing() throws {
		let entropy = Array(UUID().uuidString.utf8.prefix(16))
		let phrase = try XCTUnwrap(BeamioNativeAccountCreate.phrase(entropy: entropy))
		let derived = try XCTUnwrap(BeamioPwaWalletSync.derivedAccount(phrase: phrase))
		let envelope = try seal(phrase: phrase, eoa: derived.eoa)
		let answer = BeamioPwaWalletSync.answer(
			["type": "pwaWalletSync", "reqId": 7601, "seq": 1, "cipher": envelope, "passcode": passcode, "trustedOrigin": true],
			snapshotKnown: true, storageLocked: false, openSession: { _, _ in true })
		XCTAssertEqual(answer["ok"] as? Bool, true, "the envelope is stored: \(answer)")
		// The sync opened the envelope in memory. A cold start holds no key, so the account is locked again: drop the held key.
		BeamioCipherUnlock.clear()
		XCTAssertEqual(store.keyRecordState(eoa: derived.eoa), .unreadable, "locked: the key is not readable yet")
		XCTAssertEqual(BeamioNativeWallet.withAccountKeyUnchecked(eoa: derived.eoa) { _ in true }, .failure(.storageUnreadable))
		XCTAssertTrue(spy.calls.isEmpty)
	}

	/// 3. A damaged mnemonic set: unknown, never a missing key. Control: with the set removed the account is missing.
	func testADamagedMnemonicSetIsReportedUnreadableNotMissing() {
		XCTAssertTrue(store.rawWrite(account: BeamioMnemonicSets.setName(eoa), bytes: Data("damaged set".utf8)))
		XCTAssertEqual(store.keyRecordState(eoa: eoa), .unreadable)
		XCTAssertEqual(key(), .failure(.storageUnreadable))
		XCTAssertTrue(legacy.rawDelete(account: BeamioMnemonicSets.setName(eoa)))
		XCTAssertEqual(store.keyRecordState(eoa: eoa), .absent, "control: with no set the account is missing")
		XCTAssertEqual(key(), .failure(.walletKeyMissing))
	}

	/// 4. An old passcode record is neither read nor judged: absent, and the layer is never reached.
	func testOldPasscodeRecordIsNeitherReadNorJudged() throws {
		let record = try JSONEncoder().encode(BeamioPasscodeRecord(mode: "passcode", salt: Data(repeating: 1, count: 16), blob: Data(repeating: 2, count: 48)))
		let oldService = "com.beamio.qa.d74c8-honest-old.fixture"
		XCTAssertEqual(PasscodeLayerPreset.write(service: oldService, account: eoa, bytes: record), errSecSuccess)
		defer { PasscodeLayerPreset.delete(service: oldService, account: eoa) }
		XCTAssertEqual(store.keyRecordState(eoa: eoa), .absent)
		XCTAssertNil(store.read(eoa: eoa))
		XCTAssertEqual(key(), .failure(.walletKeyMissing))
		XCTAssertTrue(spy.calls.isEmpty, "the retired layer was reached: \(spy.calls)")
	}

	/// 5 (②): a pointer that cannot be read names no envelope we can see, so the key is unreadable, never absent (fail closed).
	/// Control: once the pointer reads, with no set and no envelope, the account is absent again.
	func testAPointerThatCannotBeReadIsUnreadableNotAbsent() {
		SecurityFakeStore.armFailingRead("\(legacyService)|\(BeamioMnemonicSets.currentName)", from: 1)
		defer { SecurityFakeStore.failingReadsFrom.removeAll() }
		XCTAssertEqual(store.keyRecordState(eoa: eoa), .unreadable)
		XCTAssertEqual(key(), .failure(.storageUnreadable))
		SecurityFakeStore.failingReadsFrom.removeAll()
		XCTAssertEqual(store.keyRecordState(eoa: eoa), .absent, "control: the pointer reads and names nothing")
		XCTAssertTrue(spy.calls.isEmpty)
	}

	/// 5b: the pointer reads once and fails on its second read (a change between the two reads). The envelope it names is then unknown: unreadable,
	/// never absent. Without the second-read branch of `keyRecordState` this case reads as absent.
	func testAPointerThatFailsOnItsSecondReadIsUnreadableNotAbsent() throws {
		let entropy = Array(UUID().uuidString.utf8.prefix(16))
		let phrase = try XCTUnwrap(BeamioNativeAccountCreate.phrase(entropy: entropy))
		let derived = try XCTUnwrap(BeamioPwaWalletSync.derivedAccount(phrase: phrase))
		let envelope = try seal(phrase: phrase, eoa: derived.eoa)
		let answer = BeamioPwaWalletSync.answer(
			["type": "pwaWalletSync", "reqId": 7603, "seq": 1, "cipher": envelope, "passcode": passcode, "trustedOrigin": true],
			snapshotKnown: true, storageLocked: false, openSession: { _, _ in true })
		XCTAssertEqual(answer["ok"] as? Bool, true, "the envelope is stored: \(answer)")
		// The sync opened the envelope in memory. A cold start holds no key, so the account is locked again: drop the held key.
		BeamioCipherUnlock.clear()
		SecurityFakeStore.armFailingRead("\(legacyService)|\(BeamioMnemonicSets.currentName)", from: 2)
		defer { SecurityFakeStore.failingReadsFrom.removeAll() }
		XCTAssertEqual(store.keyRecordState(eoa: derived.eoa), .unreadable, "the second read of the pointer fails: unknown, never absent")
		SecurityFakeStore.failingReadsFrom.removeAll()
		XCTAssertEqual(store.keyRecordState(eoa: derived.eoa), .unreadable, "control: the locked envelope is unreadable as well")
		XCTAssertTrue(spy.calls.isEmpty)
	}

	/// 6 (②): a damaged envelope (its item bytes no longer open) is absent, and its bytes are kept: nothing is deleted or rewritten.
	/// Control: the intact envelope is unreadable while it is locked (case 2).
	func testADamagedV3EnvelopeIsAbsentAndItsBytesAreKept() throws {
		let entropy = Array(UUID().uuidString.utf8.prefix(16))
		let phrase = try XCTUnwrap(BeamioNativeAccountCreate.phrase(entropy: entropy))
		let derived = try XCTUnwrap(BeamioPwaWalletSync.derivedAccount(phrase: phrase))
		let envelope = try seal(phrase: phrase, eoa: derived.eoa)
		let answer = BeamioPwaWalletSync.answer(
			["type": "pwaWalletSync", "reqId": 7602, "seq": 1, "cipher": envelope, "passcode": passcode, "trustedOrigin": true],
			snapshotKnown: true, storageLocked: false, openSession: { _, _ in true })
		XCTAssertEqual(answer["ok"] as? Bool, true, "the envelope is stored: \(answer)")
		// The sync opened the envelope in memory. A cold start holds no key, so the account is locked again: drop the held key.
		BeamioCipherUnlock.clear()
		XCTAssertEqual(store.keyRecordState(eoa: derived.eoa), .unreadable, "control: the intact envelope is locked, so unreadable")
		guard case .present(let pointer) = legacy.rawRead(account: BeamioMnemonicSets.currentName),
		      let object = try JSONSerialization.jsonObject(with: pointer) as? [String: Any],
		      let item = object["item"] as? String
		else { return XCTFail("the pointer names the envelope item") }
		let damaged = Data("damaged envelope".utf8)
		XCTAssertTrue(legacy.rawWrite(account: item, bytes: damaged))
		XCTAssertEqual(store.keyRecordState(eoa: derived.eoa), .absent, "a damaged envelope is absent")
		XCTAssertEqual(legacy.rawRead(account: item), .present(damaged), "the damaged bytes are kept, nothing deleted or rewritten")
		XCTAssertEqual(legacy.rawRead(account: BeamioMnemonicSets.currentName), .present(pointer), "the pointer is kept")
		XCTAssertTrue(spy.calls.isEmpty)
	}

	/// The v3 envelope used by case 2 (a test-only seal; the product does not seal).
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
}
