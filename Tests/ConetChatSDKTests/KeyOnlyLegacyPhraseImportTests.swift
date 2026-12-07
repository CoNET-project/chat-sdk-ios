import XCTest
@testable import ConetChatSDK

/// The production shape is a passcode store over the legacy layer (`BeamioNativeWallet.keyStore`). Its key record state comes from the phrase set, not from a
/// legacy `walletKey` item, so a lone legacy key item does not block the import of its phrase. A private key without a phrase is refused by the store's key
/// write and leaves the legacy item as it was: it is skipped, never deleted. Synthetic phrase only; the legacy layer is a memory double, so no Keychain is touched.
final class KeyOnlyLegacyPhraseImportTests: XCTestCase {
	private let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	private var eoa = ""
	private var key = Data()
	private var raw = MemoryNativeKeyStore()
	private var store: BeamioPasscodeWalletStore!

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
		let derived = BeamioPwaWalletSync.derivedAccount(phrase: phrase)
		eoa = derived?.eoa ?? ""
		key = derived?.key ?? Data()
		raw = MemoryNativeKeyStore()
		store = BeamioPasscodeWalletStore(records: PasscodeMemRecords(), hardware: PasscodeMemHardware(), legacy: raw, session: BeamioPasscodeSession())
	}

	override func tearDown() {
		store = nil
		NativeAccountPointerIsolation.end()
		super.tearDown()
	}

	/// A lone legacy key item on the account of a phrase does not block the phrase import: the import imports the phrase, the key item is byte-identical,
	/// and no mnemonic item is written.
	func testALoneLegacyKeyItemDoesNotBlockThePhraseImport() throws {
		XCTAssertFalse(eoa.isEmpty, "the phrase derives an account")
		XCTAssertTrue(raw.rawWrite(account: raw.accountName(.key, eoa: eoa), bytes: key), "the legacy key item is written")
		XCTAssertEqual(store.itemState(.key, eoa: eoa), .absent, "the store judges the key from the phrase set, not from the legacy item")
		let report = BeamioNativeKeyImport.importRecoveryPhraseReport(text: phrase, expectedEoa: eoa, store: store)
		XCTAssertEqual(report.outcome, .imported, "a lone legacy key does not answer already_exists")
		XCTAssertEqual(raw.keys[eoa.lowercased()], key, "the legacy key item is byte-identical")
		XCTAssertEqual(raw.mnemonic.itemState(.mnemonic, eoa: eoa), .absent, "no mnemonic:<eoa> item is written at item level: the phrase goes to the set")
		guard case .phrase(let stored) = BeamioMnemonicSets.readSet(store: raw, eoa: eoa) else {
			XCTFail("the phrase set of the account is readable after the import")
			return
		}
		XCTAssertEqual(stored, Data(phrase.utf8), "the set holds the imported phrase")
	}

	/// A private key without a phrase is not an account. The store refuses the key write, so the import answers write_failed, writes nothing that stays,
	/// and the legacy key item is byte-identical.
	func testAPrivateKeyWithoutAPhraseIsRefusedAndTheLegacyKeyItemStaysByteForByte() throws {
		XCTAssertFalse(eoa.isEmpty, "the phrase derives an account")
		XCTAssertTrue(raw.rawWrite(account: raw.accountName(.key, eoa: eoa), bytes: key), "the legacy key item is written")
		let before = raw.rawAccounts
		let hex = key.map { String(format: "%02x", $0) }.joined()
		let report = BeamioNativeKeyImport.importPrivateKeyReport(text: hex, expectedEoa: eoa, store: store)
		XCTAssertEqual(report.outcome, .writeFailed, "the store refuses the key-only write, so the import answers write_failed")
		XCTAssertEqual(raw.keys[eoa.lowercased()], key, "the legacy key item stays byte-identical")
		XCTAssertEqual(raw.rawAccounts, before, "no raw record is written or left behind")
		XCTAssertEqual(raw.itemState(.mnemonic, eoa: eoa), .absent, "no mnemonic item is left behind")
	}
}
