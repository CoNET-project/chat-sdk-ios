import CryptoKit
import XCTest
@testable import ConetChatSDK

/// A `pwaWalletSync` request carries no account. A request without `eoa` is answered and written like one that names the account the phrase or the
/// envelope derives. A named account that differs, is empty, or is not a string is not refused and is not used. Synthetic phrase and passcode only.
final class PwaWalletSyncNoEoaTests: XCTestCase {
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
		BeamioNativeKeyImport.resetStartupForTests()
		BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
	}

	override func tearDown() {
		BeamioNativeWallet.keyStore = savedStore ?? BeamioPasscodeWalletStore.standard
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

	/// The `walletStatus` answer of the device account, read through the bridge command.
	private func walletStatus(reqId: Int) -> [String: Any] {
		BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
		BeamioNativeKeyImport.resetStartupForTests()
		var answers: [[String: Any]] = []
		BeamioConetChatModule.handleCommand(["type": "walletStatus", "reqId": reqId], emit: { answers.append($0) })
		let deadline = Date().addingTimeInterval(5)
		func ownAck() -> [String: Any]? {
			answers.compactMap { ($0["event"] as? [String: Any]) ?? $0 }
				.first { $0["type"] as? String == "ack" && $0["reqId"] as? Int == reqId }
		}
		while ownAck() == nil, Date() < deadline { RunLoop.current.run(until: Date().addingTimeInterval(0.05)) }
		return (ownAck()?["result"] as? [String: Any]) ?? [:]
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

	/// The `walletStatus` answer after a plaintext sync is the same with and without `eoa`. The absolute value is not asserted here: at this revision the answer
	/// after a plaintext sync is `not_ready` / `unreadable`, because the status reader does not see the record the sync wrote. That gap is outside this change.
	func testAfterAPlainSyncTheWalletStatusIsTheSameWithAndWithoutAnEoa() throws {
		let eoa = try derivedEoa()
		_ = sync(["phrase": phrase], reqId: 1)
		let withoutEoa = walletStatus(reqId: 2)
		let keysWithoutEoa = Set(store.rawAccounts.keys)
		store = MemoryNativeKeyStore()
		BeamioNativeWallet.keyStore = store
		BeamioPwaWalletSync.restartForTests()
		BeamioNativeKeySnapshot.invalidate()
		BeamioNativeAccountPointer.clear()
		_ = sync(["phrase": phrase, "eoa": eoa], reqId: 3)
		let withEoa = walletStatus(reqId: 4)
		XCTAssertEqual(canonical(withoutEoa), canonical(withEoa), "the request's eoa does not change the walletStatus answer")
		XCTAssertFalse(keysWithoutEoa.isEmpty, "the sync without eoa writes a record")
		XCTAssertEqual(keysWithoutEoa, Set(store.rawAccounts.keys), "the same records under the same account")
	}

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

		store = MemoryNativeKeyStore()
		BeamioNativeWallet.keyStore = store
		BeamioPwaWalletSync.restartForTests()
		let withoutEoa = sync(["cipher": envelope, "passcode": passcode], reqId: 1)
		XCTAssertEqual(canonical(withoutEoa), canonical(withEoa), "the same answer with and without the field")
		XCTAssertEqual(Set(store.rawAccounts.keys), keysWithEoa, "the same records under the same account")
		XCTAssertEqual(canonical(preread()?["cipher"]), canonical(envelope), "the envelope reads back as it was sent")
	}
}
