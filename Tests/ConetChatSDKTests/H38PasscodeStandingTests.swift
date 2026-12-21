import XCTest
@testable import ConetChatSDK

/// H38 §5: the persisted passcode standing (confirmedNoPasscode / locked / unknown) of an account, with no injected vault.
/// Cold start means no in-memory bundle. The store is the in-memory native key double (no Keychain). Synthetic phrases and envelopes only.
final class H38PasscodeStandingTests: XCTestCase {
	private let phrase = ValidTestAccounts.phraseA
	private var eoa: String { ValidTestAccounts.accountA.eoa.lowercased() }
	private var memory: MemoryNativeKeyStore!
	private var savedStore: BeamioChatWalletKeyStoring?
	private var savedVault: BeamioPasscodeVault?

	override func setUpWithError() throws {
		try super.setUpWithError()
		NativeAccountPointerIsolation.begin()
		BeamioNativeAccountPointer.clear()
		savedStore = BeamioNativeWallet.keyStore
		savedVault = BeamioPasscodeSession.shared.vault
		// production shape: no injected vault
		BeamioPasscodeSession.shared.vault = nil
		memory = MemoryNativeKeyStore()
		BeamioNativeWallet.keyStore = memory
		BeamioCipherUnlock.clear()
		BeamioNativeKeySnapshot.invalidate()
	}

	override func tearDown() {
		BeamioCipherUnlock.clear()
		if let savedStore { BeamioNativeWallet.keyStore = savedStore }
		BeamioPasscodeSession.shared.vault = savedVault
		NativeAccountPointerIsolation.end()
		super.tearDown()
	}

	private var raw: BeamioChatRawItemStoring { memory }
	private var utc: String { "2026-12-21T00:00:00Z" }
	private var session: BeamioPasscodeSession { BeamioPasscodeSession.shared }

	private func savePlain(_ text: String = ValidTestAccounts.phraseA) {
		XCTAssertEqual(BeamioMnemonicSets.save(phrase: text, store: raw, utc: utc), .updated)
	}

	/// A structurally valid v3 record of `eoa` as the store keeps it, with the pointer naming it. Nothing is decrypted here: the parser checks shapes only.
	private func writePasscodeRecord(for account: String) throws {
		let item = BeamioMnemonicSets.setName(account) + ".c.1"
		let envelope: [String: Any] = [
			"v": 3, "mode": "passcode", "eoa": account, "kdf": "argon2id/m=32768/t=3/p=1/dkLen=32",
			"salt": Data(repeating: 1, count: 16).base64EncodedString(), "iv": Data(repeating: 2, count: 12).base64EncodedString(),
			"alg": "AES-256-GCM", "ct": Data(repeating: 3, count: 32).base64EncodedString(),
		]
		let record: [String: Any] = ["v": 1, "mode": "cipher", "eoa": account, "envelope": envelope]
		let pointer: [String: Any] = ["v": 1, "eoa": account, "kind": "cipher", "item": item]
		XCTAssertTrue(raw.rawWrite(account: item, bytes: try JSONSerialization.data(withJSONObject: record)))
		XCTAssertTrue(raw.rawWrite(account: BeamioMnemonicSets.currentName, bytes: try JSONSerialization.data(withJSONObject: pointer)))
	}

	// MARK: - cold start with no record: never NO_PASSCODE by default

	func testColdStartWithNoRecordIsUnknownNotNoPasscode() {
		XCTAssertEqual(session.persistedStanding(eoa: eoa), .unknown)
		XCTAssertEqual(session.appState(eoa: eoa), .unknown, "the old default (no vault = NO_PASSCODE) is gone")
		XCTAssertFalse(session.mayAcceptWithoutPage(eoa: eoa))
		XCTAssertTrue(session.isLocked(eoa: eoa), "an unknown standing is refused, as a locked one")
	}

	func testNoStoreAtAllIsUnknown() {
		XCTAssertEqual(BeamioPasscodeStandingResolver.resolve(eoa: eoa, store: nil), .unknown)
	}

	// MARK: - confirmed no passcode needs the explicit plaintext set (read back, derived to the account)

	func testExplicitPlainSetIsConfirmedNoPasscode() {
		savePlain()
		XCTAssertEqual(session.persistedStanding(eoa: eoa), .confirmedNoPasscode)
		XCTAssertEqual(session.appState(eoa: eoa), .noPasscode)
		XCTAssertTrue(session.mayAcceptWithoutPage(eoa: eoa))
		XCTAssertFalse(session.isLocked(eoa: eoa))
	}

	func testConfirmationIsPerAccount() {
		savePlain()
		let other = ValidTestAccounts.accountB.eoa.lowercased()
		XCTAssertNotEqual(other, eoa)
		XCTAssertEqual(session.persistedStanding(eoa: other), .unknown, "a plaintext set of one account confirms no other account")
		XCTAssertFalse(session.mayAcceptWithoutPage(eoa: other))
	}

	func testPlainSetThatDoesNotDeriveTheAccountIsUnknown() throws {
		// the record names the account, but its phrase derives another address: the address the record names is not enough
		let record: [String: Any] = ["v": 1, "mode": "keychain", "eoa": eoa, "phrase": ValidTestAccounts.phraseB, "utc": utc]
		XCTAssertTrue(raw.rawWrite(account: BeamioMnemonicSets.setName(eoa), bytes: try JSONSerialization.data(withJSONObject: record)))
		XCTAssertEqual(session.persistedStanding(eoa: eoa), .unknown)
		XCTAssertFalse(session.mayAcceptWithoutPage(eoa: eoa))
	}

	func testDamagedPlainSetIsUnknown() {
		XCTAssertTrue(raw.rawWrite(account: BeamioMnemonicSets.setName(eoa), bytes: Data("not json".utf8)))
		XCTAssertEqual(session.persistedStanding(eoa: eoa), .unknown)
		XCTAssertFalse(session.mayAcceptWithoutPage(eoa: eoa))
	}

	// MARK: - passcode state: locked, and a passcode record invalidates the plaintext confirmation

	func testPasscodeRecordIsLockedAndInvalidatesThePlainConfirmation() throws {
		savePlain()
		XCTAssertEqual(session.persistedStanding(eoa: eoa), .confirmedNoPasscode)
		try writePasscodeRecord(for: eoa)
		// the plaintext set is still stored, but the passcode record replaced it: the record decides
		XCTAssertNotNil(raw.rawRead(account: BeamioMnemonicSets.setName(eoa)).present)
		XCTAssertEqual(session.persistedStanding(eoa: eoa), .locked)
		XCTAssertEqual(session.appState(eoa: eoa), .locked)
		XCTAssertFalse(session.mayAcceptWithoutPage(eoa: eoa))
		XCTAssertTrue(session.isLocked(eoa: eoa))
	}

	func testPasscodeRecordAloneIsLocked() throws {
		try writePasscodeRecord(for: eoa)
		XCTAssertEqual(session.persistedStanding(eoa: eoa), .locked)
		XCTAssertFalse(session.mayAcceptWithoutPage(eoa: eoa))
	}

}

private extension BeamioChatRawItem {
	/// The bytes of a present item, or nil.
	var present: Data? {
		if case .present(let bytes) = self { return bytes }
		return nil
	}
}
