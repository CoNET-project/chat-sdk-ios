import CryptoKit
import Foundation
import XCTest
@testable import ConetChatSDK

/// D74c13 (J308 section C, J311 item 6): a damaged native record answers `read_error` to nativeMnemonicPreread and its bytes stay; a valid
/// pwaWalletSync of the same account afterwards gives `ok`, and the damaged plaintext bytes are kept under `mnemonic.kept.`. A transient read
/// failure (the pointer or the set cannot be read once) is never `absent` and never `confirmed_missing`, and the valid record answers `ok` again.
/// Synthetic accounts and phrases only. The preread answers the reading of the current epoch: each step that changes the store (or injects a
/// fault) starts a new epoch through the test seam BeamioPwaPreread.restartForTests, so every answer reads the store as it is now.
final class MnemonicDamagedRereadRegressionTests: SecurityFakeTestCase {
	private let passcode = "135790"
	private var savedStore: BeamioChatWalletKeyStoring!
	private var savedPointer = ""
	private var savedVault: BeamioPasscodeVault?
	private var legacyService = ""
	private var legacy: BeamioChatWalletKeychainStore!
	private var spy: PasscodeRecordSpy!
	private var store: BeamioPasscodeWalletStore!
	private var reqId = 9100

	override func setUp() {
		super.setUp()
		savedStore = BeamioNativeWallet.keyStore
		savedPointer = BeamioNativeAccountPointer.get()
		savedVault = BeamioPasscodeSession.shared.vault
		BeamioPasscodeSession.shared.vault = nil
		legacyService = "com.beamio.qa.d74c13-j308.\(UUID().uuidString.lowercased())"
		legacy = BeamioChatWalletKeychainStore(service: legacyService)
		spy = PasscodeRecordSpy()
		store = BeamioPasscodeWalletStore(records: spy, hardware: PasscodeMemHardware(), legacy: legacy, session: BeamioPasscodeSession.shared)
		BeamioNativeWallet.keyStore = store
	}

	override func tearDown() {
		// A valid pwaWalletSync starts the no-page session (warmAfterAccept). `destroy` ends it, and the main queue is drained, so no event of it
		// reaches a test that runs later in the same process.
		BeamioConetChatModule.handleCommand(["type": "destroy", "reqId": 9999], emit: { _ in })
		BeamioFirstIdentityScheduler.resetForTests()
		let drained = expectation(description: "main queue drained after destroy")
		DispatchQueue.main.async { drained.fulfill() }
		wait(for: [drained], timeout: 5)
		SecurityFakeStore.failingReadsFrom.removeAll()
		BeamioCipherUnlock.clear()
		BeamioNativeWallet.keyStore = savedStore
		BeamioNativeAccountPointer.set(savedPointer)
		BeamioPasscodeSession.shared.vault = savedVault
		super.tearDown()
	}

	// MARK: - helpers

	/// A valid account: its phrase and the address the phrase derives.
	private func account(seed: UInt8) throws -> (phrase: String, eoa: String) {
		let entropy = [UInt8](repeating: seed, count: 16)
		let phrase = try XCTUnwrap(BeamioNativeAccountCreate.phrase(entropy: entropy))
		let derived = try XCTUnwrap(BeamioPwaWalletSync.derivedAccount(phrase: phrase))
		return (phrase, derived.eoa)
	}

	private func nextReqId() -> Int {
		reqId += 1
		return reqId
	}

	/// The full answer of a plaintext pwaWalletSync of `phrase`.
	private func syncPlainAnswer(_ phrase: String) -> [String: Any] {
		let seq = nextReqId()
		return BeamioPwaWalletSync.answer(["type": "pwaWalletSync", "reqId": seq, "seq": seq, "phrase": phrase, "trustedOrigin": true],
		                                  snapshotKnown: true, storageLocked: false)
	}

	/// The result of one nativeMnemonicPreread on a new epoch (it reads the store now).
	private func preread() -> [String: Any] {
		BeamioPwaPreread.restartForTests()
		let answer = BeamioPwaWalletSync.answer(["type": "nativeMnemonicPreread", "reqId": nextReqId(), "trustedOrigin": true],
		                                        snapshotKnown: true, storageLocked: false)
		return (answer["result"] as? [String: Any]) ?? [:]
	}

	private func code(_ result: [String: Any]) -> String? {
		result["code"] as? String
	}

	/// The kept copies (`mnemonic.kept.<digest>`) whose bytes are `bytes`.
	private func keptCopies(holding bytes: Data) -> Int {
		let names = legacy.rawAccountNames() ?? []
		return names.filter { $0.hasPrefix(BeamioMnemonicSets.keptPrefix) && legacy.rawRead(account: $0) == .present(bytes) }.count
	}

	/// The v3 envelope of `phrase` for `eoa`, a test-only seal (the product does not seal).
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

	// MARK: - damaged records: read_error, bytes kept, a later valid sync is ok

	/// A plaintext set whose bytes no longer parse. The pointer still names it, so the answer is read_error, never confirmed_missing.
	/// The damaged bytes stay. The current build refuses a later valid sync over this set: the passcode store's owner whitelist does not name
	/// `mnemonic.kept.` (BeamioPasscodeSession.swift:555–559), so the keep-before-overwrite write is refused (:626–636; BeamioMnemonicSets.swift:415–428,
	/// :528) and the sync answers write_failed / storage_write. This is pinned as the current behaviour; the desired behaviour is the strict expected
	/// failure in testTheDesiredLaterSyncOverADamagedSetIsAcceptedAndKeepsTheBytes (D74c13 finding for PM).
	func testADamagedPlainSetAnswersReadErrorKeepsItsBytesAndTheLaterSyncIsRefusedAsBuilt() throws {
		let (phrase, eoa) = try account(seed: 0x21)
		let first = syncPlainAnswer(phrase)
		XCTAssertEqual(first["ok"] as? Bool, true, "the valid plaintext is written: \(first)")
		XCTAssertEqual(code(preread()), "ok", "control: the valid set answers ok")
		let damaged = Data("damaged plain set".utf8)
		XCTAssertTrue(legacy.rawWrite(account: BeamioMnemonicSets.setName(eoa), bytes: damaged))
		let answer = preread()
		XCTAssertEqual(code(answer), "read_error", "a damaged set is read_error, not confirmed_missing: \(answer)")
		XCTAssertEqual(legacy.rawRead(account: BeamioMnemonicSets.setName(eoa)), .present(damaged), "the damaged bytes are kept")
		XCTAssertTrue(spy.calls.isEmpty, "the retired passcode layer is not reached")
		let later = syncPlainAnswer(phrase)
		XCTAssertEqual(later["ok"] as? Bool, false, "as built: the later sync over the damaged set is refused: \(later)")
		XCTAssertEqual(later["reason"] as? String, "storage_write", "as built: the refusal is storage_write")
		XCTAssertEqual(legacy.rawRead(account: BeamioMnemonicSets.setName(eoa)), .present(damaged), "as built: the refused sync leaves the damaged bytes in place")
		XCTAssertEqual(keptCopies(holding: damaged), 0, "as built: no kept copy is written")
		XCTAssertEqual(code(preread()), "read_error", "as built: the record stays unreadable after the refused sync")
	}

	/// The desired behaviour (J308 section C): a valid sync over a damaged plaintext set is accepted, the damaged bytes are kept under `mnemonic.kept.`,
	/// and the current record is ok. Strict expected failure: the current build refuses the sync (see the pin above). When the defect is fixed this
	/// test turns red, and the pin above must be removed in the same change.
	func testTheDesiredLaterSyncOverADamagedSetIsAcceptedAndKeepsTheBytes() throws {
		let (phrase, eoa) = try account(seed: 0x26)
		XCTAssertEqual(syncPlainAnswer(phrase)["ok"] as? Bool, true)
		let damaged = Data("damaged plain set for the desired path".utf8)
		XCTAssertTrue(legacy.rawWrite(account: BeamioMnemonicSets.setName(eoa), bytes: damaged))
		XCTExpectFailure("D74c13 finding: the passcode store refuses mnemonic.kept. writes, so the current build refuses a valid sync over a damaged set", strict: true) {
			XCTAssertEqual(syncPlainAnswer(phrase)["ok"] as? Bool, true, "the valid sync over the damaged set is accepted")
			XCTAssertEqual(keptCopies(holding: damaged), 1, "the damaged bytes are kept under mnemonic.kept. exactly once")
			XCTAssertEqual(code(preread()), "ok", "after the sync the current record is ok")
		}
	}

	/// A v3 envelope whose item bytes no longer open. The pointer names the envelope: read_error, and the damaged item stays where it is.
	func testADamagedV3EnvelopeAnswersReadErrorKeepsItsBytesAndAcceptsALaterSync() throws {
		let (phrase, eoa) = try account(seed: 0x22)
		let envelope = try seal(phrase: phrase, eoa: eoa)
		let stored = BeamioPwaWalletSync.answer(["type": "pwaWalletSync", "reqId": nextReqId(), "seq": nextReqId(), "cipher": envelope, "trustedOrigin": true],
		                                        snapshotKnown: true, storageLocked: false)
		XCTAssertEqual(stored["ok"] as? Bool, true, "the envelope is stored: \(stored)")
		XCTAssertEqual(code(preread()), "ok", "control: the intact envelope answers ok with its ciphertext")
		guard case .present(let pointer) = legacy.rawRead(account: BeamioMnemonicSets.currentName) else {
			return XCTFail("the pointer is stored")
		}
		let object = try XCTUnwrap(JSONSerialization.jsonObject(with: pointer) as? [String: Any])
		let item = try XCTUnwrap(object["item"] as? String)
		let damaged = Data("damaged envelope".utf8)
		XCTAssertTrue(legacy.rawWrite(account: item, bytes: damaged))
		XCTAssertEqual(code(preread()), "read_error", "a damaged envelope is read_error, not confirmed_missing")
		XCTAssertEqual(legacy.rawRead(account: item), .present(damaged), "the damaged envelope bytes are kept")
		let later = syncPlainAnswer(phrase)
		XCTAssertEqual(later["ok"] as? Bool, true, "a valid plaintext of the same account is accepted: \(later)")
		XCTAssertEqual(code(preread()), "ok", "after the sync the current record is ok")
		XCTAssertEqual(legacy.rawRead(account: item), .present(damaged), "the damaged envelope item is not overwritten by the sync")
	}

	/// A pointer whose format is wrong: read_error, the pointer bytes stay until a sync writes a new pointer.
	func testAMalformedPointerAnswersReadErrorAndKeepsItsBytes() throws {
		let (phrase, _) = try account(seed: 0x23)
		XCTAssertEqual(syncPlainAnswer(phrase)["ok"] as? Bool, true)
		XCTAssertEqual(code(preread()), "ok", "control")
		let malformed = Data("{not a pointer".utf8)
		XCTAssertTrue(legacy.rawWrite(account: BeamioMnemonicSets.currentName, bytes: malformed))
		XCTAssertEqual(code(preread()), "read_error", "a malformed pointer is read_error, not confirmed_missing")
		XCTAssertEqual(legacy.rawRead(account: BeamioMnemonicSets.currentName), .present(malformed), "the pointer bytes stay until a sync")
		let later = syncPlainAnswer(phrase)
		XCTAssertEqual(later["ok"] as? Bool, true, "the later sync is accepted: \(later)")
		XCTAssertEqual(code(preread()), "ok", "after the sync the pointer names the set again")
	}

	// MARK: - transient read failures: never absent, never confirmed_missing; the valid record answers ok when the read works

	/// The pointer read fails once (a transient Keychain failure). The answer is read_error and the key is unreadable, not absent.
	func testATransientPointerReadFailureIsNotAbsentAndTheDataComesBack() throws {
		let (phrase, eoa) = try account(seed: 0x24)
		XCTAssertEqual(syncPlainAnswer(phrase)["ok"] as? Bool, true)
		let setBytes = legacy.rawRead(account: BeamioMnemonicSets.setName(eoa))
		SecurityFakeStore.armFailingRead("\(legacyService)|\(BeamioMnemonicSets.currentName)", from: 1)
		let transient = preread()
		XCTAssertEqual(code(transient), "read_error", "a transient failure is read_error: \(transient)")
		XCTAssertNotEqual(code(transient), "confirmed_missing", "a transient failure is never a confirmed absence")
		XCTAssertNotEqual(store.keyRecordState(eoa: eoa), .absent, "the key is unreadable while the read fails, not absent")
		SecurityFakeStore.failingReadsFrom.removeAll()
		XCTAssertEqual(code(preread()), "ok", "when the read works again the valid record answers ok")
		XCTAssertEqual(legacy.rawRead(account: BeamioMnemonicSets.setName(eoa)), setBytes, "the set bytes are unchanged by the transient failure")
	}

	/// The set read fails once. The same contract: read_error, never absent, and the valid record answers ok again.
	func testATransientSetReadFailureIsNotAbsentAndTheDataComesBack() throws {
		let (phrase, eoa) = try account(seed: 0x25)
		XCTAssertEqual(syncPlainAnswer(phrase)["ok"] as? Bool, true)
		SecurityFakeStore.armFailingRead("\(legacyService)|\(BeamioMnemonicSets.setName(eoa))", from: 1)
		let transient = preread()
		XCTAssertEqual(code(transient), "read_error", "a transient set failure is read_error: \(transient)")
		XCTAssertNotEqual(code(transient), "confirmed_missing", "a transient set failure is never a confirmed absence")
		XCTAssertNotEqual(store.keyRecordState(eoa: eoa), .absent, "the key is unreadable while the set read fails, not absent")
		SecurityFakeStore.failingReadsFrom.removeAll()
		XCTAssertEqual(code(preread()), "ok", "when the read works again the valid record answers ok")
	}
}
