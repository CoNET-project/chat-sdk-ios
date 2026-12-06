import XCTest
@testable import ConetChatSDK

/// M-5: a per-entry read failure keeps the `unavailable` contract, never `locked`. Startup stays undetermined, creation and
/// overwrite are blocked, and a later readable read resolves the state (retry). The storage-derived lock is not touched here.
final class MnemonicPerEntryUnreadableTests: XCTestCase {
	private let phraseA = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	private let phraseB = "legal winner thank year wave sausage worth useful legal winner thank yellow"
	private var store = MemoryNativeKeyStore()
	private var savedStore: BeamioChatWalletKeyStoring?
	private var accountA = ""
	private var accountB = ""

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
		savedStore = BeamioNativeWallet.keyStore
		store = MemoryNativeKeyStore()
		BeamioNativeWallet.keyStore = store
		accountA = account(phraseA)
		accountB = account(phraseB)
		XCTAssertEqual(BeamioNativeRestore.restoreWrite(phrase: phraseA, userExplicit: true, sessionIsG2: false, store: store), .ok(eoa: accountA))
		XCTAssertEqual(BeamioNativeRestore.restoreWrite(phrase: phraseB, userExplicit: true, sessionIsG2: false, store: store), .ok(eoa: accountB))
	}

	override func tearDown() {
		BeamioNativeWallet.keyStore = savedStore ?? BeamioPasscodeWalletStore.standard
		NativeAccountPointerIsolation.end()
		super.tearDown()
	}

	private func account(_ phrase: String) -> String {
		guard let derived = BeamioPwaWalletSync.derivedAccount(phrase: phrase) else { preconditionFailure("the test phrase derives an account") }
		return derived.eoa.lowercased()
	}

	private func resolved(pointer: String) -> (state: BeamioNativeWalletState, account: String?) {
		let inventory = BeamioNativeMnemonicInventory.read(store: store)
		return BeamioNativeWalletStateResolver.resolve(pointer: pointer, entries: inventory.entries)
	}
}
