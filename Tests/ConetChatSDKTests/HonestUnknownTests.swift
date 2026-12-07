import CryptoKit
import Foundation
import XCTest
@testable import ConetChatSDK

/// Unknown and missing are different answers (D74c8 G1). Each real case is paired with a control that really is missing and is reported as missing:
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
			snapshotKnown: true, storageLocked: false)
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

	/// 5 (D74c10, J294②): a pointer that cannot be read names no envelope we can see, so the key is unreadable, never absent (fail closed).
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

	/// 5b (D74c10): the pointer reads once and fails on its second read (a change between the two reads). The envelope it names is then unknown: unreadable,
	/// never absent. Without the second-read branch of `keyRecordState` this case reads as absent.
	func testAPointerThatFailsOnItsSecondReadIsUnreadableNotAbsent() throws {
		let entropy = Array(UUID().uuidString.utf8.prefix(16))
		let phrase = try XCTUnwrap(BeamioNativeAccountCreate.phrase(entropy: entropy))
		let derived = try XCTUnwrap(BeamioPwaWalletSync.derivedAccount(phrase: phrase))
		let envelope = try seal(phrase: phrase, eoa: derived.eoa)
		let answer = BeamioPwaWalletSync.answer(
			["type": "pwaWalletSync", "reqId": 7603, "seq": 1, "cipher": envelope, "passcode": passcode, "trustedOrigin": true],
			snapshotKnown: true, storageLocked: false)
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

	/// 6 (D74c10, J294②): a damaged envelope (its item bytes no longer open) is absent, and its bytes are kept: nothing is deleted or rewritten.
	/// Control: the intact envelope is unreadable while it is locked (case 2).
	func testADamagedV3EnvelopeIsAbsentAndItsBytesAreKept() throws {
		let entropy = Array(UUID().uuidString.utf8.prefix(16))
		let phrase = try XCTUnwrap(BeamioNativeAccountCreate.phrase(entropy: entropy))
		let derived = try XCTUnwrap(BeamioPwaWalletSync.derivedAccount(phrase: phrase))
		let envelope = try seal(phrase: phrase, eoa: derived.eoa)
		let answer = BeamioPwaWalletSync.answer(
			["type": "pwaWalletSync", "reqId": 7602, "seq": 1, "cipher": envelope, "passcode": passcode, "trustedOrigin": true],
			snapshotKnown: true, storageLocked: false)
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
