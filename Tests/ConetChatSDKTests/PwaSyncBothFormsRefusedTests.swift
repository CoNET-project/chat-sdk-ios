import CryptoKit
import XCTest
@testable import ConetChatSDK

/// A pwaWalletSync request that carries a phrase and a cipher together is refused as bad_request, before anything is read or written. The six cases
/// cover the refusal and the writes it must not make. Synthetic phrases and passcodes only.
final class PwaSyncBothFormsRefusedTests: XCTestCase {
	private final class Recorder {
		var accounts: [String] = []
	}

	private var store = MemoryNativeKeyStore()
	private var savedStore: BeamioChatWalletKeyStoring?
	private let recorder = Recorder()
	private let phraseA = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	private let phraseB = "legal winner thank year wave sausage worth useful legal winner thank yellow"
	private let passcode = "482913"
	private let wrongPasscode = "135790"

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
		savedStore = BeamioNativeWallet.keyStore
		let made = MemoryNativeKeyStore()
		store = made
		BeamioNativeWallet.keyStore = made
		BeamioPwaWalletSync.restartForTests()
		BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
	}

	override func tearDown() {
		BeamioCipherUnlock.clear()
		BeamioNativeWallet.keyStore = savedStore ?? BeamioPasscodeWalletStore.standard
		NativeAccountPointerIsolation.end()
		BeamioPwaWalletSync.restartForTests()
		super.tearDown()
	}

	/// The start that the sync is given in these cases: it records the account (lower case) and builds no session.
	private func recordStart(_ reason: String, _ account: String) -> Bool {
		recorder.accounts.append(account.lowercased())
		return true
	}

	/// A V4 envelope of `plain` under `passcode`, the same layout as the product writes (no account field, the V4 AAD).
	private func v4(_ plain: String, passcode: String) throws -> [String: Any] {
		let salt = Data(repeating: 0x07, count: 16)
		let iv = Data(repeating: 0x09, count: 12)
		guard case .success(let key) = BeamioArgon2id.deriveV3Key(passcode: Array(passcode.utf8), salt: Array(salt)) else {
			XCTFail("argon2id derivation failed")
			return [:]
		}
		let sealed = try AES.GCM.seal(Data(plain.utf8), using: SymmetricKey(data: key), nonce: AES.GCM.Nonce(data: iv),
		                              authenticating: Data("beamio-mnemonic-cipher-v4|argon2id-aes256gcm".utf8))
		return ["v": 4, "mode": "passcode", "kdf": "argon2id/m=32768/t=3/p=1/dkLen=32", "salt": salt.base64EncodedString(),
		        "iv": iv.base64EncodedString(), "alg": "AES-256-GCM", "ct": (sealed.ciphertext + sealed.tag).base64EncodedString()]
	}

	private func eoa(of phrase: String) throws -> String {
		try XCTUnwrap(BeamioPwaWalletSync.derivedAccount(phrase: phrase)).eoa
	}

	/// One pwaWalletSync request that carries the cipher and the plaintext together, as a page with both would send them.
	private func bothForms(envelope: [String: Any], phrase: String, passcode: String) -> [String: Any] {
		BeamioPwaWalletSync.answer(["type": "pwaWalletSync", "reqId": 71, "trustedOrigin": true, "cipher": envelope, "phrase": phrase, "passcode": passcode],
		                           snapshotKnown: true, storageLocked: false, openSession: self.recordStart)
	}

	/// A pwaWalletSync request with the plaintext only (the control that writes).
	private func plainOnly(_ phrase: String) -> [String: Any] {
		BeamioPwaWalletSync.answer(["type": "pwaWalletSync", "reqId": 72, "trustedOrigin": true, "phrase": phrase], snapshotKnown: true, storageLocked: false,
		                           openSession: self.recordStart)
	}

	/// A pwaWalletSync request with the cipher only (the control that writes).
	private func cipherOnly(_ envelope: [String: Any], passcode: String) -> [String: Any] {
		BeamioPwaWalletSync.answer(["type": "pwaWalletSync", "reqId": 73, "trustedOrigin": true, "cipher": envelope, "passcode": passcode],
		                           snapshotKnown: true, storageLocked: false, openSession: self.recordStart)
	}

	/// The refusal: `ok` false and `error` bad_request, with no result.
	private func assertBadRequest(_ answer: [String: Any], file: StaticString = #filePath, line: UInt = #line) {
		XCTAssertEqual(answer["ok"] as? Bool, false, "the request is refused", file: file, line: line)
		XCTAssertEqual(answer["error"] as? String, "bad_request", file: file, line: line)
		XCTAssertNil(answer["result"], "the answer carries no result", file: file, line: line)
	}

	/// No stored record carries the bytes of the phrase.
	private func assertPhraseNotStored(_ phrase: String, file: StaticString = #filePath, line: UInt = #line) {
		let needle = Data(phrase.utf8)
		for (name, bytes) in store.rawAccounts {
			XCTAssertNil(bytes.range(of: needle), "the phrase is in the record \(name)", file: file, line: line)
		}
	}

	/// The answer carries no word of the phrase (every word of more than four letters).
	private func assertNotEchoed(_ answer: [String: Any], _ phrase: String, file: StaticString = #filePath, line: UInt = #line) {
		let text = String(describing: answer)
		for word in phrase.split(separator: " ") where word.count > 4 {
			XCTAssertFalse(text.contains(String(word)), "the answer echoes a word of the phrase", file: file, line: line)
		}
	}

	/// Empty store: the two forms are refused as bad_request; nothing is written, no pointer is set, no key is held and no session starts.
	func testACipherWithAPlaintextIsRefusedAsBadRequestOnAnEmptyStore() throws {
		let eoaA = try eoa(of: phraseA)
		let eoaB = try eoa(of: phraseB)
		let envelope = try v4(phraseA, passcode: passcode)
		assertBadRequest(bothForms(envelope: envelope, phrase: phraseB, passcode: passcode))
		XCTAssertTrue(store.rawAccounts.isEmpty, "nothing is written")
		XCTAssertEqual(BeamioNativeAccountPointer.get(), "", "no current pointer is written")
		XCTAssertFalse(BeamioCipherUnlock.isUnlocked(eoa: eoaA), "no key of the envelope is held")
		XCTAssertFalse(BeamioCipherUnlock.isUnlocked(eoa: eoaB), "no key of the plaintext is held")
		XCTAssertTrue(recorder.accounts.isEmpty, "no session start is made")
		assertPhraseNotStored(phraseB)
		assertPhraseNotStored(phraseA)
	}

	/// The shape is judged before the passcode: a wrong passcode gives bad_request, not unlock_failed, and nothing is written.
	func testACipherWithAPlaintextIsRefusedAsBadRequestEvenWithAWrongPasscode() throws {
		let eoaA = try eoa(of: phraseA)
		let envelope = try v4(phraseA, passcode: passcode)
		assertBadRequest(bothForms(envelope: envelope, phrase: phraseA, passcode: wrongPasscode))
		XCTAssertTrue(store.rawAccounts.isEmpty, "nothing is written")
		XCTAssertFalse(BeamioCipherUnlock.isUnlocked(eoa: eoaA), "no session is made from the plaintext")
		XCTAssertTrue(recorder.accounts.isEmpty, "no session start is made")
	}

	/// An existing plaintext set: the refused request leaves every stored record byte for byte, the pointer, and the session of the existing account.
	func testACipherWithAPlaintextIsRefusedAndAnExistingSetStaysByteForByte() throws {
		let eoaA = try eoa(of: phraseA)
		let eoaB = try eoa(of: phraseB)
		let first = plainOnly(phraseA)
		XCTAssertEqual(first["ok"] as? Bool, true, "the plaintext set is written first: \(first)")
		XCTAssertEqual((first["result"] as? [String: Any])?["sync"] as? String, "updated")
		let storeBefore = store.rawAccounts
		let pointerBefore = BeamioNativeAccountPointer.get()
		XCTAssertFalse(pointerBefore.isEmpty, "the existing account is the current one")
		XCTAssertTrue(BeamioCipherUnlock.isUnlocked(eoa: eoaA), "the existing account's session is held")
		recorder.accounts.removeAll()
		let envelope = try v4(phraseB, passcode: passcode)
		assertBadRequest(bothForms(envelope: envelope, phrase: phraseB, passcode: passcode))
		XCTAssertEqual(store.rawAccounts, storeBefore, "every stored record is byte-identical")
		XCTAssertEqual(BeamioNativeAccountPointer.get(), pointerBefore, "the current pointer does not move")
		XCTAssertTrue(BeamioCipherUnlock.isUnlocked(eoa: eoaA), "the session of the existing account is unchanged")
		XCTAssertFalse(BeamioCipherUnlock.isUnlocked(eoa: eoaB), "no key of the refused account is held")
		XCTAssertTrue(recorder.accounts.isEmpty, "no session start is made")
	}

	/// The answer never echoes the phrase, and the sync source writes no log line (the iOS SDK has no log channel a test can capture).
	func testACipherWithAPlaintextIsRefusedAndNeverEchoesThePhraseOrLogsIt() throws {
		let envelope = try v4(phraseA, passcode: passcode)
		let answer = bothForms(envelope: envelope, phrase: phraseB, passcode: passcode)
		assertBadRequest(answer)
		assertNotEchoed(answer, phraseB)
		assertPhraseNotStored(phraseB)
		let file = SdkSourcesRoot.url().appendingPathComponent("ConetChatSDK/BeamioPwaWalletSync.swift")
		let text = try String(contentsOf: file, encoding: .utf8)
		for marker in ["NSLog", "print(", "os_log", "Logger(", "debugPrint"] {
			XCTAssertFalse(text.contains(marker), "the sync source contains \(marker)")
		}
	}

	/// After a refused request and a process restart, nothing is stored, no pointer is set and no session is held.
	func testACipherWithAPlaintextIsRefusedAndNothingIsStoredAfterARestart() throws {
		let eoaA = try eoa(of: phraseA)
		let eoaB = try eoa(of: phraseB)
		let envelope = try v4(phraseA, passcode: passcode)
		assertBadRequest(bothForms(envelope: envelope, phrase: phraseB, passcode: passcode))
		BeamioCipherUnlock.clear()
		BeamioPwaWalletSync.restartForTests()
		XCTAssertTrue(store.rawAccounts.isEmpty, "nothing is stored after a restart")
		XCTAssertEqual(BeamioNativeAccountPointer.get(), "", "no pointer is set after a restart")
		XCTAssertFalse(BeamioCipherUnlock.isUnlocked(eoa: eoaA), "no session after a restart")
		XCTAssertFalse(BeamioCipherUnlock.isUnlocked(eoa: eoaB), "no session after a restart")
		assertPhraseNotStored(phraseB)
	}

	/// The envelope opens with this passcode, so the refusal is for the two forms, not for the envelope. The same envelope alone is accepted (the control).
	func testACipherThatAlsoCarriesAPlaintextIsRefusedAsBadRequestAndWritesNothing() throws {
		let eoaA = try eoa(of: phraseA)
		let envelope = try v4(phraseA, passcode: passcode)
		assertBadRequest(bothForms(envelope: envelope, phrase: phraseA, passcode: passcode))
		XCTAssertTrue(store.rawAccounts.isEmpty, "nothing is written")
		XCTAssertEqual(BeamioNativeAccountPointer.get(), "", "no current pointer is written")
		XCTAssertFalse(BeamioCipherUnlock.isUnlocked(eoa: eoaA), "no session is made")
		XCTAssertTrue(recorder.accounts.isEmpty, "no session start is made")
		let alone = cipherOnly(envelope, passcode: passcode)
		XCTAssertEqual((alone["result"] as? [String: Any])?["sync"] as? String, "updated", "the same envelope alone is written: \(alone)")
	}

	/// REQ-CIPHER-AND-PHRASE-16: a pwaWalletSync request that carries a phrase and a cipher in one request is refused as bad_request, and it writes nothing
	/// (no record, no pointer). The phrase and the envelope here belong to the same account, so the refusal is for the shape of the request, not for the account.
	func testREQ_CIPHER_AND_PHRASE_16_PhraseAndCipherInOneRequestAreBadRequestAndWriteNothing() throws {
		let envelope = try v4(phraseA, passcode: passcode)
		let answer = bothForms(envelope: envelope, phrase: phraseA, passcode: passcode)
		assertBadRequest(answer)
		XCTAssertTrue(store.rawAccounts.isEmpty, "written: false, nothing is stored")
		XCTAssertEqual(BeamioNativeAccountPointer.get(), "", "no current pointer is written")
	}
}
