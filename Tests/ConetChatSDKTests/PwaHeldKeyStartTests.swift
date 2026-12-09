import CryptoKit
import XCTest
@testable import ConetChatSDK

/// The same sync starts the session from the key it holds, whatever its write result is, and that start
/// writes nothing. Synthetic phrase and passcode only. The cases above inject the start (`openSession`), so no session is built there.
/// The last case takes the default start, the production one, and checks the session it makes.
final class PwaHeldKeyStartTests: XCTestCase {
	private final class Recorder {
		var accounts: [String] = []
		var reasons: [String] = []
		var writesAtCall: [Int] = []
	}

	private var store = MemoryNativeKeyStore()
	private var savedStore: BeamioChatWalletKeyStoring?
	private let recorder = Recorder()
	private let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	private let passcode = "482913"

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

	/// The start that the sync is given in these cases: it records the account (lower case), the reason and the write count, and builds no session.
	private func recordStart(_ reason: String, _ account: String) -> Bool {
		recorder.accounts.append(account.lowercased())
		recorder.reasons.append(reason)
		recorder.writesAtCall.append(store.mutationCount)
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

	private func sync(_ fields: [String: Any]) -> [String: Any] {
		var body: [String: Any] = ["type": "pwaWalletSync", "reqId": 51, "trustedOrigin": true]
		for (k, v) in fields { body[k] = v }
		return BeamioPwaWalletSync.answer(body, snapshotKnown: true, storageLocked: false, openSession: self.recordStart)
	}

	private func derivedEoa() throws -> String {
		try XCTUnwrap(BeamioPwaWalletSync.derivedAccount(phrase: phrase)).eoa
	}

	/// The start ran once, for `eoa`, with the reason of the sync, and it wrote nothing: the write count is the same as when it was called.
	private func assertStartedOnceWithoutWrites(for eoa: String, file: StaticString = #filePath, line: UInt = #line) {
		XCTAssertEqual(recorder.accounts, [eoa], "the same sync starts the session once, for the derived account", file: file, line: line)
		XCTAssertEqual(recorder.reasons, ["pwaWalletSync"], file: file, line: line)
		XCTAssertEqual(store.mutationCount, recorder.writesAtCall.first, "the start writes nothing", file: file, line: line)
	}

	/// I3, the write goes through: the start runs once, after the write, and the key is held.
	func testACipherSyncStartsTheSessionOnceFromTheHeldKeyWhenTheWriteGoesThrough() throws {
		let eoa = try derivedEoa()
		let answer = sync(["cipher": try v4(phrase, passcode: passcode), "passcode": passcode])
		XCTAssertEqual(answer["ok"] as? Bool, true, "\(answer)")
		XCTAssertEqual((answer["result"] as? [String: Any])?["sync"] as? String, "updated")
		assertStartedOnceWithoutWrites(for: eoa)
		XCTAssertTrue(BeamioCipherUnlock.isUnlocked(eoa: eoa), "the opened key is held for the session")
	}

	/// I3, the envelope cannot be written (storage_write): the start still runs once, the key is still held, and nothing is stored.
	func testACipherSyncStillStartsTheSessionWhenTheStorageWriteFails() throws {
		let eoa = try derivedEoa()
		store.failRawWriteContaining = "\"mode\":\"cipher\""
		let answer = sync(["cipher": try v4(phrase, passcode: passcode), "passcode": passcode])
		XCTAssertEqual(answer["ok"] as? Bool, false)
		XCTAssertEqual(answer["error"] as? String, "write_failed")
		XCTAssertEqual(answer["reason"] as? String, "storage_write")
		assertStartedOnceWithoutWrites(for: eoa)
		XCTAssertTrue(BeamioCipherUnlock.isUnlocked(eoa: eoa), "the opened key is held for the session in memory")
		XCTAssertFalse(store.rawAccounts.keys.contains { $0.hasPrefix(BeamioMnemonicSets.setName(eoa) + ".c.") }, "nothing was stored")
	}

	/// I3, the plaintext write goes through: the start runs once, and the key is held.
	func testAPlainSyncStartsTheSessionOnceWhenTheWriteGoesThrough() throws {
		let eoa = try derivedEoa()
		let answer = sync(["phrase": phrase])
		XCTAssertEqual(answer["ok"] as? Bool, true, "\(answer)")
		XCTAssertEqual((answer["result"] as? [String: Any])?["sync"] as? String, "updated")
		assertStartedOnceWithoutWrites(for: eoa)
		XCTAssertTrue(BeamioCipherUnlock.isUnlocked(eoa: eoa), "the phrase's key is held for the session")
	}

	/// I3, the plaintext write fails: the start still runs once, and the key is still held.
	func testAPlainSyncStillStartsTheSessionWhenTheStorageWriteFails() throws {
		let eoa = try derivedEoa()
		store.failRawWriteContaining = "\"mode\":\"keychain\""
		let answer = sync(["phrase": phrase])
		XCTAssertEqual(answer["ok"] as? Bool, false)
		XCTAssertEqual(answer["error"] as? String, "write_failed")
		assertStartedOnceWithoutWrites(for: eoa)
		XCTAssertTrue(BeamioCipherUnlock.isUnlocked(eoa: eoa), "the phrase's key is held for the session in memory")
	}

	/// A refused envelope (a wrong passcode) starts nothing and holds nothing.
	func testARefusedEnvelopeStartsNothing() throws {
		let answer = sync(["cipher": try v4(phrase, passcode: passcode), "passcode": "000000"])
		XCTAssertEqual(answer["error"] as? String, "unlock_failed")
		XCTAssertTrue(recorder.accounts.isEmpty, "no start for a refused envelope")
		let eoa = try derivedEoa()
		XCTAssertFalse(BeamioCipherUnlock.isUnlocked(eoa: eoa), "no key is held for a refused envelope")
	}

	/// The default start: a sync that is given no start takes the production one, which sets the signer of the account and makes the account's session.
	/// The signer and the session are cleared at the end of the case.
	func testADefaultSyncWithoutAnInjectedStartMakesTheAccountSession() throws {
		let eoa = try derivedEoa()
		defer {
			BeamioConetChatSignBroker.clearSigner()
			BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
		}
		let answer = BeamioPwaWalletSync.answer(["type": "pwaWalletSync", "reqId": 52, "trustedOrigin": true, "phrase": phrase],
		                                        snapshotKnown: true, storageLocked: false)
		XCTAssertEqual(answer["ok"] as? Bool, true, "\(answer)")
		XCTAssertEqual(BeamioConetChatSignBroker.currentSignerEoa(), eoa.lowercased(), "the production start sets the signer of the account")
		XCTAssertEqual(BeamioConetChatModule.currentSessionForTests()?.eoa.lowercased(), eoa.lowercased(), "the production start makes the session of the account")
		XCTAssertTrue(BeamioCipherUnlock.isUnlocked(eoa: eoa), "the phrase's key is held for the session")
	}
}
