import CryptoKit
import XCTest
@testable import ConetChatSDK

/// D117, SPEC-v2 section 1.2, 1.3, section 2 steps 3 and 5, and the section 4 iOS items I2, I4 and I5. Synthetic phrase, passcode and salt only.
/// The V4 AAD is written out here as a literal, so the test checks the format on its own and does not read it from the code under test.
final class PwaCipherV4SyncTests: XCTestCase {
	private var store = MemoryNativeKeyStore()
	private var savedStore: BeamioChatWalletKeyStoring?
	private let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	private let passcode = "482913"
	private let otherEoa = "0x1111111111111111111111111111111111111111"

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
		savedStore = BeamioNativeWallet.keyStore
		store = MemoryNativeKeyStore()
		BeamioNativeWallet.keyStore = store
		BeamioPwaWalletSync.restartForTests()
		BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
	}

	override func tearDown() {
		BeamioNativeWallet.keyStore = savedStore ?? BeamioPasscodeWalletStore.standard
		NativeAccountPointerIsolation.end()
		BeamioPwaWalletSync.restartForTests()
		super.tearDown()
	}

	/// A V4 envelope of `plain` under `passcode`: the V3 KDF and cipher, the field set without `eoa`, and the AAD that names no account.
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

	/// The envelope with one byte of its ciphertext changed: the AES-GCM authentication must fail.
	private func tampered(_ envelope: [String: Any]) throws -> [String: Any] {
		var out = envelope
		var ct = try XCTUnwrap(Data(base64Encoded: try XCTUnwrap(envelope["ct"] as? String)))
		ct[0] ^= 0x01
		out["ct"] = ct.base64EncodedString()
		return out
	}

	private func sync(_ fields: [String: Any]) -> [String: Any] {
		var body: [String: Any] = ["type": "pwaWalletSync", "reqId": 1, "trustedOrigin": true]
		for (k, v) in fields { body[k] = v }
		return BeamioPwaWalletSync.answer(body, snapshotKnown: true, storageLocked: false)
	}

	private func preread() -> [String: Any]? {
		let body: [String: Any] = ["type": "nativeMnemonicPreread", "reqId": 2, "trustedOrigin": true]
		return BeamioPwaWalletSync.answer(body, snapshotKnown: true, storageLocked: false)["result"] as? [String: Any]
	}

	private func canonical(_ value: Any?) -> String {
		guard let value, let data = try? JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]) else { return "nil" }
		return String(decoding: data, as: UTF8.self)
	}

	private func errorOf(_ answer: [String: Any]) -> String? { answer["error"] as? String }

	private func derivedEoa() throws -> String {
		try XCTUnwrap(BeamioPwaWalletSync.derivedAccount(phrase: phrase)).eoa
	}

	/// 密文进密文出: a V4 envelope is stored as sent under the account its phrase derives; the answer carries `sync` only; the preread returns the saved
	/// envelope as it is, and no mnemonic.
	func testV4CipherIsStoredAsSentUnderTheDerivedAccountAndReadBackAsCipher() throws {
		let e = try v4(phrase, passcode: passcode)
		let answer = sync(["cipher": e, "passcode": passcode])
		XCTAssertEqual(answer["ok"] as? Bool, true)
		XCTAssertEqual(Set((answer["result"] as? [String: Any] ?? [:]).keys), ["sync"], "the answer carries the sync word and nothing else")
		XCTAssertEqual((answer["result"] as? [String: Any])?["sync"] as? String, "updated")
		let eoa = try derivedEoa()
		XCTAssertTrue(store.rawAccounts.keys.contains { $0.hasPrefix(BeamioMnemonicSets.setName(eoa) + ".c.") }, "named by the derived account")
		let pre = try XCTUnwrap(preread())
		XCTAssertNil(pre["mnemonic"], "the ciphertext state never returns a plaintext mnemonic")
		XCTAssertEqual(canonical(pre["cipher"]), canonical(e), "the saved envelope comes back as it was sent")
	}

	/// I2: the account a request names is not judged. A cipher or a plaintext request is named by the account its phrase derives.
	func testTheRequestAccountIsIgnoredForCipherAndPlaintext() throws {
		let eoa = try derivedEoa()
		let cipherAnswer = sync(["cipher": try v4(phrase, passcode: passcode), "passcode": passcode, "eoa": otherEoa])
		XCTAssertEqual(cipherAnswer["ok"] as? Bool, true)
		XCTAssertFalse(store.rawAccounts.keys.contains { $0.hasPrefix(BeamioMnemonicSets.setName(otherEoa) + ".c.") })
		XCTAssertTrue(store.rawAccounts.keys.contains { $0.hasPrefix(BeamioMnemonicSets.setName(eoa) + ".c.") })
		let plainAnswer = sync(["phrase": phrase, "eoa": otherEoa])
		XCTAssertEqual(plainAnswer["ok"] as? Bool, true)
		XCTAssertNil((plainAnswer["result"] as? [String: Any])?["eoa"], "the answer does not name an account")
		XCTAssertFalse(store.rawAccounts.keys.contains { $0.hasPrefix(BeamioMnemonicSets.setName(otherEoa)) })
	}

	/// I5, with 冷启动唯一变量 (Peter 2026-12-06): without a passcode the cipher is refused as bad_request, and no record changes.
	func testWithoutAPasscodeTheCipherIsBadRequestAndWritesNothing() throws {
		let before = store.rawAccounts
		let answer = sync(["cipher": try v4(phrase, passcode: passcode)])
		XCTAssertEqual(answer["ok"] as? Bool, false)
		XCTAssertEqual(errorOf(answer), "bad_request")
		XCTAssertEqual(store.rawAccounts, before)
	}

	/// I5: a wrong passcode is unlock_failed, and an existing record is not replaced.
	func testAWrongPasscodeIsUnlockFailedAndWritesNothing() throws {
		let before = store.rawAccounts
		let answer = sync(["cipher": try v4(phrase, passcode: passcode), "passcode": "000000"])
		XCTAssertEqual(errorOf(answer), "unlock_failed")
		XCTAssertEqual(store.rawAccounts, before)
	}

	/// I5: a tampered ciphertext is unlock_failed, and nothing is written.
	func testATamperedCipherIsUnlockFailedAndWritesNothing() throws {
		let before = store.rawAccounts
		let answer = sync(["cipher": try tampered(try v4(phrase, passcode: passcode)), "passcode": passcode])
		XCTAssertEqual(errorOf(answer), "unlock_failed")
		XCTAssertEqual(store.rawAccounts, before)
	}

	/// I5: a text that decrypts but is not a valid mnemonic is verify_failed, and nothing is written.
	func testADecryptedNonMnemonicIsVerifyFailedAndWritesNothing() throws {
		let before = store.rawAccounts
		let answer = sync(["cipher": try v4("this is not a recovery phrase at all", passcode: passcode), "passcode": passcode])
		XCTAssertEqual(errorOf(answer), "verify_failed")
		XCTAssertEqual(store.rawAccounts, before)
	}

	/// I5: an envelope of an unknown version is bad_request, and nothing is written.
	func testAnUnknownEnvelopeVersionIsBadRequestAndWritesNothing() throws {
		var e = try v4(phrase, passcode: passcode)
		e["v"] = 5
		let before = store.rawAccounts
		let answer = sync(["cipher": e, "passcode": passcode])
		XCTAssertEqual(errorOf(answer), "bad_request")
		XCTAssertEqual(store.rawAccounts, before)
	}

	/// I4: a plaintext phrase that is not a valid mnemonic is bad_request, and nothing is written.
	func testANonMnemonicPlaintextIsBadRequestAndWritesNothing() throws {
		let before = store.rawAccounts
		let answer = sync(["phrase": "not a valid phrase at all"])
		XCTAssertEqual(answer["ok"] as? Bool, false)
		XCTAssertEqual(errorOf(answer), "bad_request")
		XCTAssertEqual(store.rawAccounts, before)
	}
}
