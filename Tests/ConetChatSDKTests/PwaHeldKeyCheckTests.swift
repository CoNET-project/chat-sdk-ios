import XCTest
@testable import ConetChatSDK

/// D117c3, task J396: the page's init key check (`identityKeyCheckWithReason`). Under the cold-start unique-variable rule only a qualifying key decides the
/// account, so an account whose key the session holds (the sync has just opened it in memory) is never answered as "no key" (absent), even when its
/// stored records are missing. An account with neither a stored record nor a held key stays absent. Synthetic test phrase only; nothing here logs a phrase or a key.
final class PwaHeldKeyCheckTests: SecurityFakeTestCase {
	private let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	private var savedStore: BeamioChatWalletKeyStoring?

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
		savedStore = BeamioNativeWallet.keyStore
		// The product store over a memory legacy layer: the held key is its last key source, as in the product (BeamioPasscodeWalletStore.read).
		let suffix = UUID().uuidString.lowercased()
		BeamioNativeWallet.keyStore = BeamioPasscodeWalletStore(
			records: BeamioPasscodeKeychainRecords(service: "com.beamio.qa.d117c3.records.\(suffix)"),
			hardware: BeamioPasscodeKeychainHardware(seTagPrefix: "com.beamio.qa.d117c3.h.\(suffix).",
			                                         fallbackService: "com.beamio.qa.d117c3.hf.\(suffix)"),
			legacy: BeamioChatWalletKeychainStore(service: "com.beamio.qa.d117c3.legacy.\(suffix)", mnemonicDirectory: ValidTestAccounts.makeTemporaryDirectory()),
			session: BeamioPasscodeSession.shared)
		BeamioCipherUnlock.clear()
	}

	override func tearDown() {
		BeamioCipherUnlock.clear()
		BeamioNativeWallet.keyStore = savedStore ?? BeamioPasscodeWalletStore.standard
		NativeAccountPointerIsolation.end()
		super.tearDown()
	}

	/// A held account with no stored record is `ready` (the held key derives the account), not `absent` (no_key).
	func testAHeldAccountWithoutAStoredRecordIsNotNoKey() throws {
		let derived = try XCTUnwrap(BeamioPwaWalletSync.derivedAccount(phrase: phrase))
		BeamioCipherUnlock.hold(eoa: derived.eoa, key: [UInt8](derived.key))
		let check = BeamioConetChatModule.identityKeyCheckWithReason(eoa: derived.eoa).check
		XCTAssertEqual(check, .ready, "a held account is not no_key")
	}

	/// No stored record and no held key: the account has no qualifying key, so the check stays absent (no_key).
	func testAnAccountWithoutAStoredRecordOrHeldKeyStaysNoKey() throws {
		let derived = try XCTUnwrap(BeamioPwaWalletSync.derivedAccount(phrase: phrase))
		let check = BeamioConetChatModule.identityKeyCheckWithReason(eoa: derived.eoa).check
		XCTAssertEqual(check, .absent, "no record and no held key is still no_key")
	}
}
