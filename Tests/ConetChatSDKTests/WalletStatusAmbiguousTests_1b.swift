import XCTest
@testable import ConetChatSDK

final class WalletStatusAmbiguousTestsIndependent: XCTestCase {
	private var savedStore: BeamioChatWalletKeyStoring?
	private var keyStore = MemoryNativeKeyStore()

	override func setUp() {
		super.setUp()
		AdmittedCreationDevice.install()
		NativeAccountPointerIsolation.begin()
		savedStore = BeamioNativeWallet.keyStore
		BeamioNativeAccountPointer.clear()
	}

	override func tearDown() {
		BeamioNativeWallet.keyStore = savedStore ?? BeamioPasscodeWalletStore.standard
		BeamioNativeAccountPointer.clear()
		BeamioNativeKeySnapshot.invalidate()
		NativeAccountPointerIsolation.end()
		AdmittedCreationDevice.remove()
		super.tearDown()
	}

	private func flush() {
		let until = Date().addingTimeInterval(0.1)
		while Date() < until { RunLoop.main.run(until: Date().addingTimeInterval(0.02)) }
	}

	/// Two valid mnemonic accounts (their keys and the mnemonics that derive them): the ambiguity is between accounts since Y.163 items 31 and 32, not between bare keys.
	private func useTwoAccounts() {
		keyStore = MemoryNativeKeyStore()
		ValidTestAccounts.install(keyStore, phrase: ValidTestAccounts.phraseA)
		ValidTestAccounts.install(keyStore, phrase: ValidTestAccounts.phraseB)
		BeamioNativeWallet.keyStore = keyStore
		BeamioNativeKeySnapshot.invalidate()
	}

	private func ack(_ type: String) -> [String: Any] {
		var sent: [[String: Any]] = []
		BeamioConetChatModule.handleCommand(["type": type, "reqId": 1], emit: { sent.append(($0["event"] as? [String: Any]) ?? $0) })
		flush()
		return sent.first { $0["type"] as? String == "ack" } ?? [:]
	}

	func testSeveralKeysWithoutPointerAnswerNotReadyUnreadable() {
		useTwoAccounts()
		let result = ack("walletStatus")["result"] as? [String: Any] ?? [:]
		XCTAssertEqual(result["status"] as? String, "not_ready")
		XCTAssertEqual(result["notReadyReason"] as? String, "unreadable")
		XCTAssertEqual(keyStore.keys.count, 2, "no key is deleted")
		XCTAssertEqual(keyStore.mnemonic.items.count, 2, "no mnemonic is deleted")
		XCTAssertTrue(BeamioNativeAccountPointer.get().isEmpty, "nothing is chosen")
	}

	func testPasscodeStatusWalletStateIsNotReadyWithSeveralKeys() {
		useTwoAccounts()
		let result = ack("passcodeStatus")["result"] as? [String: Any] ?? [:]
		XCTAssertEqual(result["walletState"] as? String, "not_ready")
	}
}
