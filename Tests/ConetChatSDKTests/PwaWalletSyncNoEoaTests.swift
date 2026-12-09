import CryptoKit
import XCTest
@testable import ConetChatSDK

/// A `pwaWalletSync` request carries no account. A request without `eoa` is answered and written like one that names the account the phrase or the
/// envelope derives. A named account that differs, is empty, or is not a string is not refused and is not used. Synthetic phrase and passcode only.
final class PwaWalletSyncNoEoaTests: XCTestCase {
	private var store = MemoryNativeKeyStore()
	private var savedStore: BeamioChatWalletKeyStoring?
	private var savedMarks: BeamioNativeMarkReading?
	private let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	private let passcode = "482913"
	private let otherEoa = "0x1111111111111111111111111111111111111111"

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
		savedStore = BeamioNativeWallet.keyStore
		savedMarks = BeamioNativeKeySnapshot.markStore
		store = MemoryNativeKeyStore()
		BeamioNativeWallet.keyStore = store
		BeamioNativeKeySnapshot.markStore = store
		BeamioPwaWalletSync.restartForTests()
		BeamioNativeKeyImport.resetStartupForTests()
		BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
	}

	override func tearDown() {
		BeamioNativeWallet.keyStore = savedStore ?? BeamioPasscodeWalletStore.standard
		if let savedMarks { BeamioNativeKeySnapshot.markStore = savedMarks }
		NativeAccountPointerIsolation.end()
		BeamioPwaWalletSync.restartForTests()
		BeamioNativeKeyImport.resetStartupForTests()
		BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
		super.tearDown()
	}

	/// A V4 envelope of `plain` under `passcode`, with no account field (synthetic).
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

	/// One `pwaWalletSync` with the given fields (no `eoa` unless the test puts one in).
	private func sync(_ fields: [String: Any], reqId: Int) -> [String: Any] {
		var body: [String: Any] = ["type": "pwaWalletSync", "reqId": reqId, "trustedOrigin": true]
		for (key, value) in fields { body[key] = value }
		return BeamioPwaWalletSync.answer(body, snapshotKnown: true, storageLocked: false)
	}

	/// The result of the preread: the read back of what the store holds for the device account.
	private func preread() -> [String: Any]? {
		let body: [String: Any] = ["type": "nativeMnemonicPreread", "reqId": 2, "trustedOrigin": true]
		return BeamioPwaWalletSync.answer(body, snapshotKnown: true, storageLocked: false)["result"] as? [String: Any]
	}

	/// Starts the store and the pointer again, as a fresh device with nothing written.
	private func freshDevice() {
		store = MemoryNativeKeyStore()
		BeamioNativeWallet.keyStore = store
		BeamioNativeKeySnapshot.markStore = store
		BeamioPwaWalletSync.restartForTests()
		BeamioNativeKeySnapshot.invalidate()
		BeamioNativeAccountPointer.clear()
	}

	private func canonical(_ value: Any?) -> String {
		guard let value, let data = try? JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]) else { return "nil" }
		return String(decoding: data, as: UTF8.self)
	}

	private func derivedEoa() throws -> String {
		try XCTUnwrap(BeamioPwaWalletSync.derivedAccount(phrase: phrase)).eoa
	}

	/// A plaintext sync without `eoa` is ok, writes the account the phrase derives, and the preread reads it back under that account.
	func testAPlainSyncWithoutAnEoaIsOkAndWritesTheAccountThePhraseDerives() throws {
		let eoa = try derivedEoa()
		let answer = sync(["phrase": phrase], reqId: 1)
		XCTAssertEqual(answer["ok"] as? Bool, true, "\(answer)")
		XCTAssertEqual((answer["result"] as? [String: Any])?["sync"] as? String, "updated")
		XCTAssertTrue(store.rawAccounts.keys.contains { $0.hasPrefix(BeamioMnemonicSets.setName(eoa)) }, "the record is named by the derived account")
		let read = try XCTUnwrap(preread())
		XCTAssertEqual(read["code"] as? String, "ok")
		XCTAssertEqual(read["eoa"] as? String, eoa)
		XCTAssertEqual(read["mnemonic"] as? String, phrase)
	}

	// Not asserted in this class: the walletStatus answer after a plaintext sync without `eoa`. Its absolute value is a real-device QA
	// acceptance item. In the test environment, the residue probe (which reads the real Keychain) and the session start that test builds skip
	// keep the answer from the product value, so no assertion on it is made here.

	/// A plaintext sync that names another account is ok, and the record is the one the phrase derives. The other account gets no record.
	func testAPlainSyncWithAnotherEoaIsOkAndWritesTheAccountThePhraseDerives() throws {
		let eoa = try derivedEoa()
		let answer = sync(["phrase": phrase, "eoa": otherEoa], reqId: 1)
		XCTAssertEqual(answer["ok"] as? Bool, true, "\(answer)")
		XCTAssertNil(answer["error"], "an account the request names is not refused")
		XCTAssertEqual(preread()?["eoa"] as? String, eoa)
		XCTAssertFalse(store.rawAccounts.keys.contains { $0.hasPrefix(BeamioMnemonicSets.setName(otherEoa)) })
	}

	/// An `eoa` that is empty, null, a number, or a list is not refused: the sync is ok and writes the derived account.
	func testAPlainSyncWithAnEmptyOrNonStringEoaIsOk() throws {
		let eoa = try derivedEoa()
		let values: [(name: String, value: Any)] = [("empty", ""), ("null", NSNull()), ("number", 1), ("list", ["x"])]
		for (index, item) in values.enumerated() {
			let answer = sync(["phrase": phrase, "eoa": item.value], reqId: 10 + index)
			XCTAssertEqual(answer["ok"] as? Bool, true, "\(item.name): \(answer)")
			XCTAssertNil(answer["error"], item.name)
		}
		XCTAssertEqual(preread()?["eoa"] as? String, eoa)
	}

	/// A cipher sync without `eoa` answers as one with an `eoa` does, and writes the same records under the envelope's account.
	func testACipherSyncWithoutAnEoaAnswersAsOneWithAnEoaDoes() throws {
		let envelope = try v4(phrase, passcode: passcode)
		let withEoa = sync(["cipher": envelope, "passcode": passcode, "eoa": otherEoa], reqId: 1)
		let keysWithEoa = Set(store.rawAccounts.keys)
		XCTAssertEqual(withEoa["ok"] as? Bool, true, "\(withEoa)")

		freshDevice()
		let withoutEoa = sync(["cipher": envelope, "passcode": passcode], reqId: 1)
		XCTAssertEqual(canonical(withoutEoa), canonical(withEoa), "the same answer with and without the field")
		XCTAssertEqual(Set(store.rawAccounts.keys), keysWithEoa, "the same records under the same account")
		XCTAssertEqual(canonical(preread()?["cipher"]), canonical(envelope), "the envelope reads back as it was sent")
	}

	/// The plaintext request body has no `eoa` key when no value is given (the engine builds it; the public entry sends it as is).
	func testTheEngineBodyHasNoEoaKeyWhenNoEoaIsGiven() {
		let plain = BeamioPwaWalletSyncEngine.plaintextBody(reqId: 1, eoa: nil, phrase: phrase)
		XCTAssertFalse(plain.keys.contains("eoa"), "plaintext keys: \(plain.keys.sorted())")
		let cipher = BeamioPwaWalletSyncEngine.cipherBody(reqId: 1, eoa: nil, cipher: ["v": 4], passcode: passcode)
		XCTAssertFalse(cipher.keys.contains("eoa"), "cipher keys: \(cipher.keys.sorted())")
	}

	/// A given `eoa` is carried in the request body, empty included; the engine does not judge it.
	func testTheEngineBodyCarriesAGivenEoa() {
		let plain = BeamioPwaWalletSyncEngine.plaintextBody(reqId: 1, eoa: otherEoa, phrase: phrase)
			XCTAssertEqual(plain["eoa"] as? String, otherEoa)
			XCTAssertNil(plain["seq"], "the plaintext body carries no seq key")
		let cipher = BeamioPwaWalletSyncEngine.cipherBody(reqId: 1, eoa: "", cipher: ["v": 4], passcode: passcode)
			XCTAssertEqual(cipher["eoa"] as? String, "")
			XCTAssertNil(cipher["seq"], "the cipher body carries no seq key")
	}

	/// The public plaintext entry: a given `eoa` is not read. The answer and the records are the same as without it.
	func testThePublicPlaintextEntryIgnoresAGivenEoa() throws {
		let eoa = try derivedEoa()
		let withEoa = BeamioPwaWalletSyncEngine.pwaWalletSync(reqId: 1, eoa: otherEoa, phrase: phrase)
		XCTAssertEqual(withEoa["ok"] as? Bool, true, "\(withEoa)")
		let keysWithEoa = Set(store.rawAccounts.keys)
		freshDevice()
		let withoutEoa = BeamioPwaWalletSyncEngine.pwaWalletSync(reqId: 1, phrase: phrase)
		XCTAssertEqual(canonical(withoutEoa), canonical(withEoa), "the same answer with and without the field")
		XCTAssertEqual(Set(store.rawAccounts.keys), keysWithEoa, "the same records under the same account")
		XCTAssertEqual(preread()?["eoa"] as? String, eoa)
	}

	/// The public cipher entry: an empty `eoa` is not read; the answer and the records are the same as without it.
	func testThePublicCipherEntryWithAnEmptyEoaAnswersAsWithoutOne() throws {
		let envelope = try v4(phrase, passcode: passcode)
		let withEmpty = BeamioPwaWalletSyncEngine.pwaWalletSync(reqId: 3, eoa: "", cipher: envelope, passcode: passcode)
		XCTAssertEqual(withEmpty["ok"] as? Bool, true, "\(withEmpty)")
		let keysWithEmpty = Set(store.rawAccounts.keys)
		freshDevice()
		let withoutEoa = BeamioPwaWalletSyncEngine.pwaWalletSync(reqId: 3, cipher: envelope, passcode: passcode)
		XCTAssertEqual(canonical(withoutEoa), canonical(withEmpty), "the same answer with and without the field")
		XCTAssertEqual(Set(store.rawAccounts.keys), keysWithEmpty, "the same records under the same account")
	}

	/// The cipher sync answer ignores an `eoa` that is empty, null, a number or a list: each is ok and writes the records of the envelope's account.
	func testTheCipherSyncAnswerIgnoresAnEmptyOrNonStringEoa() throws {
		let envelope = try v4(phrase, passcode: passcode)
		let reference = sync(["cipher": envelope, "passcode": passcode], reqId: 20)
		XCTAssertEqual(reference["ok"] as? Bool, true, "\(reference)")
		let referenceKeys = Set(store.rawAccounts.keys)
		let values: [(name: String, value: Any)] = [("empty", ""), ("null", NSNull()), ("number", 1), ("list", ["x"])]
		for (index, item) in values.enumerated() {
			freshDevice()
			let answer = sync(["cipher": envelope, "passcode": passcode, "eoa": item.value], reqId: 21 + index)
			XCTAssertEqual(answer["ok"] as? Bool, true, "\(item.name): \(answer)")
			XCTAssertNil(answer["error"], item.name)
			XCTAssertEqual(Set(store.rawAccounts.keys), referenceKeys, "\(item.name): the same records")
		}
	}
}

/// The test store answers the snapshot's mark reads as the product's mark store does: the same item states, the set fallback included.
extension MemoryNativeKeyStore: BeamioNativeMarkReading {}
