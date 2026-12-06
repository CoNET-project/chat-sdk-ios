import XCTest
@testable import ConetChatSDK

/// 第 2 至 4 项、第 12 至 13 项: the mnemonic, intent and commit items of an import, the rollback, and the
/// start-up reconciliation. Synthetic data only: the phrases are the BIP-39 test vectors, the keys derive from them.
final class MnemonicIntentStorageTests: XCTestCase {
	/// In-memory store with the four items of an account. `failWrite` and `failDelete` inject the faults of (e).
	final class MemStore: BeamioChatMnemonicKeyStoring {
		var items: [String: Data] = [:]
		var failWrite: Set<BeamioChatWalletItemKind> = []
		var failDelete: Set<BeamioChatWalletItemKind> = []
		/// Present items whose value cannot be read (itemState stays present, readItem returns nil).
		var failRead: Set<BeamioChatWalletItemKind> = []
		private func name(_ kind: BeamioChatWalletItemKind, _ eoa: String) -> String { kind.rawValue + ":" + eoa.lowercased() }

		func write(eoa: String, key: Data) -> Bool { writeItem(.key, eoa: eoa, value: key) }
		func read(eoa: String) -> Data? { readItem(.key, eoa: eoa) }
		func enumerateKeyEntries() -> [BeamioChatKeyEntryCheck]? {
			(enumerateKeyOwners() ?? []).map { .valid(eoa: $0) }
		}
		func enumerateKeyOwners() -> [String]? {
			let prefix = BeamioChatWalletItemKind.key.rawValue + ":"
			return items.keys.filter { $0.hasPrefix(prefix) }.map { String($0.dropFirst(prefix.count)) }
		}
		/// The mnemonic ownership rule (Y.163 items 31 and 32): the store lists its mnemonic accounts.
		func mnemonicRecordCreations() -> [BeamioChatKeyCreation]? {
			let prefix = BeamioChatWalletItemKind.mnemonic.rawValue + ":"
			return items.keys.filter { $0.hasPrefix(prefix) }.map { BeamioChatKeyCreation(owner: String($0.dropFirst(prefix.count)), created: nil) }
		}
		func delete(eoa: String) { _ = deleteItem(.key, eoa: eoa) }
		func migrationMarkerExists(eoa: String) -> Bool { false }
		func setMigrationMarker(eoa: String) -> Bool { true }
		func migrationPhase(eoa: String) -> BeamioChatMigrationPhase { .none }
		func setMigrationPhase(eoa: String, _ phase: BeamioChatMigrationPhase) -> Bool { true }

		func itemState(_ kind: BeamioChatWalletItemKind, eoa: String) -> BeamioChatItemState {
			items[name(kind, eoa)] == nil ? .absent : .present
		}
		func writeItem(_ kind: BeamioChatWalletItemKind, eoa: String, value: Data) -> Bool {
			if failWrite.contains(kind) { return false }
			items[name(kind, eoa)] = value
			return true
		}
		func readItem(_ kind: BeamioChatWalletItemKind, eoa: String) -> Data? { failRead.contains(kind) ? nil : items[name(kind, eoa)] }
		func deleteItem(_ kind: BeamioChatWalletItemKind, eoa: String) -> Bool {
			if failDelete.contains(kind) { return false }
			items[name(kind, eoa)] = nil
			return true
		}
		func intentOwners() -> [String]? {
			items.keys.filter { $0.hasPrefix("intent:") }.map { String($0.dropFirst("intent:".count)) }
		}
	}

	/// BIP-39 test vector (12 words): the phrase and the account it derives.
	private let phraseA = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	private let phraseB = "legal winner thank year wave sausage worth useful legal winner thank yellow"

	private func account(_ phrase: String) -> (eoa: String, key: [UInt8]) {
		guard case .key(let key) = BeamioMnemonicDerivation.derive(phrase: phrase),
		      let eoa = BeamioNativeEthSigner.address(privateKey: key)
		else { fatalError("the test vector does not derive") }
		return (eoa.lowercased(), key)
	}

	override func setUp() {
		super.setUp()
		BeamioNativeKeyImport.clearIntentMarksForTests()
	}

	/// Probe: the production store can write one item in this test host. False: the production-store tests are skipped, with the reason.
	private func keychainWritable(_ store: BeamioChatWalletKeychainStore) -> Bool {
		let probe = "0x00000000000000000000000000000000000000ff"
		let written = store.writeItem(.intent, eoa: probe, value: Data("{}".utf8))
		_ = store.deleteItem(.intent, eoa: probe)
		return written
	}

	/// Runs one walletCredential for the account (the gate G1) and returns its ack (the answer with this reqId).
	private func credentialAnswer(_ store: MemStore, eoa: String, reqId: Int) -> [String: Any] {
		let saved = BeamioNativeWallet.keyStore
		defer {
			BeamioNativeWallet.keyStore = saved
			BeamioNativeKeyImport.resetStartupForTests()
			BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
		}
		BeamioNativeWallet.keyStore = store
		BeamioNativeKeyImport.resetStartupForTests()
		BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
		BeamioConetChatModule.setNativeGateForTests(account: eoa, sessionReady: false)
		var answers: [[String: Any]] = []
		BeamioConetChatModule.nativeObserver = { answers.append($0) }
		defer { BeamioConetChatModule.nativeObserver = nil }
		BeamioConetChatModule.walletCredentialForTests(["type": "walletCredential", "reqId": reqId])
		let deadline = Date().addingTimeInterval(5)
		func ownAck() -> [String: Any]? {
			answers.compactMap { ($0["event"] as? [String: Any]) ?? $0 }
				.first { $0["type"] as? String == "ack" && $0["reqId"] as? Int == reqId }
		}
		while ownAck() == nil, Date() < deadline { RunLoop.current.run(until: Date().addingTimeInterval(0.05)) }
		return ownAck() ?? [:]
	}
}
