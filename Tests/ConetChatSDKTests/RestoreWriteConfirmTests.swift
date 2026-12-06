import XCTest
@testable import ConetChatSDK

/// The explicit restore (25.52Y.163 r2.5.19, 第 28、29 项): `restoreWrite` appends an entry and never changes the pointer; `restoreConfirm` points
/// the account at the restored EOA after the user's mark. The phrases are the BIP-39 test phrases; no key bytes are asserted in text.
final class RestoreWriteConfirmTests: XCTestCase {
	private let phraseA = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	private let phraseB = "legal winner thank year wave sausage worth useful legal winner thank yellow"
	private var store = MemoryNativeKeyStore()
	private var savedStore: BeamioChatWalletKeyStoring?

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
		savedStore = BeamioNativeWallet.keyStore
		store = MemoryNativeKeyStore()
		BeamioNativeWallet.keyStore = store
	}

	override func tearDown() {
		BeamioNativeWallet.keyStore = savedStore ?? BeamioPasscodeWalletStore.standard
		NativeAccountPointerIsolation.end()
		super.tearDown()
	}

	private func eoa(_ phrase: String) -> String {
		guard let derived = BeamioPwaWalletSync.derivedAccount(phrase: phrase) else {
			preconditionFailure("the test phrase derives an account")
		}
		return derived.eoa
	}

	private func restoreWrite(_ phrase: String, explicit: Bool = true, g2: Bool = false) -> BeamioNativeRestore.Answer {
		BeamioNativeRestore.restoreWrite(phrase: phrase, userExplicit: explicit, sessionIsG2: g2, store: store)
	}

	private func marker(_ phrase: String) -> BeamioChatRawItem {
		store.rawRead(account: BeamioNativeRestore.unconfirmedAccount(eoa(phrase)))
	}
}
