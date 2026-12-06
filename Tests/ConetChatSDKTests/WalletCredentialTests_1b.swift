import XCTest
@testable import ConetChatSDK

/// D34 (outline 2026-12-06): walletCredential through the window route, with the negative controls of the outline that need no Sources seam.
/// The Keychain is the Security fake (generic-password items, reset per test), so the blob key K is the product code on a fake store. The record
/// store is `MnemonicIntentStorageTestsIndependent.MemStore`; its `accesses` counter is the vault-access spy. Synthetic data only.
/// Not in this file: the failure injections of the K write and of the clear (they need seams the strip branch does not carry; those seams are out of this file), and the
/// locked-vault stage (`locked`), see the batch receipt.
final class WalletCredentialTestsIndependent: SecurityFakeTestCase {
	/// Two BIP-39 test vectors: the phrase and the account it derives.
	private let phraseA = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	private let phraseB = "legal winner thank year wave sausage worth useful legal winner thank yellow"
	private var accountA = ""
	private var accountB = ""
	private var keyA: [UInt8] = []
	private var keyB: [UInt8] = []
	private var store: MnemonicIntentStorageTestsIndependent.MemStore!
	private var savedStore: BeamioChatWalletKeyStoring!

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
		savedStore = BeamioNativeWallet.keyStore
		store = MnemonicIntentStorageTestsIndependent.MemStore()
		(accountA, keyA) = derive(phraseA)
		(accountB, keyB) = derive(phraseB)
		putRecords(phraseA, eoa: accountA, key: keyA)
		BeamioNativeWallet.keyStore = store
		BeamioNativeAccountPointer.set(accountA)
	}

	override func tearDown() {
		BeamioNativeAccountPointer.clear()
		BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
		BeamioNativeWallet.keyStore = savedStore
		NativeAccountPointerIsolation.end()
		super.tearDown()
	}

	private func derive(_ phrase: String) -> (eoa: String, key: [UInt8]) {
		guard case .key(let key) = BeamioMnemonicDerivation.derive(phrase: phrase),
		      let eoa = BeamioNativeEthSigner.address(privateKey: key)
		else { fatalError("the test vector does not derive") }
		return (eoa.lowercased(), key)
	}

	/// The records of a mnemonic account: the key, the mnemonic and its commit (a mnemonic without its commit is a corruption).
	private func putRecords(_ phrase: String, eoa: String, key: [UInt8]) {
		_ = store.writeItem(.key, eoa: eoa, value: Data(key))
		_ = store.writeItem(.mnemonic, eoa: eoa, value: Data(phrase.utf8))
		_ = store.writeItem(.commit, eoa: eoa, value: Data("{\"v\":1,\"eoa\":\"\(eoa)\",\"committedAt\":\"2026-11-15T06:00:00Z\"}".utf8))
	}

	/// The window route: `BeamioWindowWallet.walletCredential`, the product entry, with the declaration of the build unless the control gives one.
	private func call(_ body: [String: Any], trust: WindowTrust = .trusted, declared: Bool? = nil) -> [String: Any] {
		var out: [String: Any] = [:]
		if let declared {
			BeamioWindowWallet.walletCredential(body, trust: trust, declared: declared) { out = $0 }
		} else {
			BeamioWindowWallet.walletCredential(body, trust: trust) { out = $0 }
		}
		return out
	}

	/// The vault-access spy: how many times the record store and the Security fake were touched so far.
	private func accessMarks() -> (store: Int, keychain: Int) {
		(store.accesses, SecurityFakeStore.calls().count)
	}

	/// Whether the blob key K of the account is in the Security fake (the generic-password item of the wallet blob service).
	private func blobKeyPresent(_ eoa: String) -> Bool {
		SecurityFakeStore.genericItems(service: BeamioWalletCredentialBlob.service).contains { $0.key == "blobKey:" + eoa }
	}

	/// The get answer through the window route: the ack carries the eoa, credentialKind mnemonic, the phrase and a hex blob, and no private key.
	func testTheGetAnswerCarriesThePhraseAndAHexBlobAndNoPrivateKey() {
		let out = call(["type": "walletCredential", "reqId": 9501])
		XCTAssertEqual(out["type"] as? String, "ack")
		XCTAssertEqual(out["ok"] as? Bool, true, "error: \(out["error"] as? String ?? "-")")
		let result = out["result"] as? [String: Any] ?? [:]
		XCTAssertEqual(result["eoa"] as? String, accountA)
		XCTAssertEqual(result["credentialKind"] as? String, "mnemonic")
		XCTAssertEqual(result["mnemonic"] as? String, phraseA)
		XCTAssertNotNil(BeamioWalletCredentialBlob.dataFromHex(result["blob"] as? String ?? ""), "the blob is hex")
		XCTAssertNil(result["eoaPrivateKey"], "no private key field")
		XCTAssertFalse(String(describing: out).contains(keyA.map { String(format: "%02x", $0) }.joined()), "the private key does not appear")
		XCTAssertTrue(blobKeyPresent(accountA), "the first read creates the blob key K")
	}

	/// Unseal through the window route returns the phrase of the same account, and no blob.
	func testUnsealReturnsThePhraseOfTheSameAccountWithoutABlob() {
		let blob = (call(["type": "walletCredential", "reqId": 9502])["result"] as? [String: Any])?["blob"] as? String ?? ""
		XCTAssertFalse(blob.isEmpty)
		let out = call(["type": "walletCredential", "reqId": 9503, "mode": "unseal", "blob": blob])
		XCTAssertEqual(out["ok"] as? Bool, true)
		let result = out["result"] as? [String: Any] ?? [:]
		XCTAssertEqual(result["mnemonic"] as? String, phraseA)
		XCTAssertEqual(result["eoa"] as? String, accountA)
		XCTAssertNil(result["blob"], "an unseal answer carries no blob")
	}

	/// Negative control (AAD and eoa binding): a blob of another account does not open for this one, and a tampered blob does not open.
	/// Both are unavailable with no result.
	func testABlobOfAnotherAccountOrATamperedBlobIsUnavailable() {
		putRecords(phraseB, eoa: accountB, key: keyB)
		BeamioNativeAccountPointer.set(accountB)
		let foreign = (call(["type": "walletCredential", "reqId": 9504])["result"] as? [String: Any])?["blob"] as? String ?? ""
		XCTAssertFalse(foreign.isEmpty, "the other account's blob exists")
		BeamioNativeAccountPointer.set(accountA)
		let other = call(["type": "walletCredential", "reqId": 9505, "mode": "unseal", "blob": foreign])
		XCTAssertEqual(other["error"] as? String, "unavailable", "a blob of another account is unavailable")
		XCTAssertNil(other["result"])

		let own = (call(["type": "walletCredential", "reqId": 9506])["result"] as? [String: Any])?["blob"] as? String ?? ""
		var tampered = Array(own)
		tampered[tampered.count - 1] = tampered.last == "0" ? "1" : "0"
		let bad = call(["type": "walletCredential", "reqId": 9507, "mode": "unseal", "blob": String(tampered)])
		XCTAssertEqual(bad["error"] as? String, "unavailable", "a tampered blob is unavailable")
		XCTAssertNil(bad["result"])
	}

	/// Negative control (the declared precondition): with the declaration withdrawn, the answer is not_trusted, and neither the record store nor the
	/// Keychain is touched. The same request with the product declaration answers ok, so the refusal comes from the declaration alone.
	func testWithoutTheDeclarationItIsNotTrustedAndTouchesNoVault() {
		let before = accessMarks()
		let refused = call(["type": "walletCredential", "reqId": 9508], declared: false)
		XCTAssertEqual(refused["error"] as? String, "not_trusted")
		XCTAssertNil(refused["result"])
		XCTAssertEqual(accessMarks().store, before.store, "no vault record is read")
		XCTAssertEqual(accessMarks().keychain, before.keychain, "no Keychain item is touched")
		XCTAssertFalse(blobKeyPresent(accountA), "no K is created")
		XCTAssertEqual(call(["type": "walletCredential", "reqId": 9509])["ok"] as? Bool, true)
	}

	/// Negative control (trust order): an origin mismatch is origin_refused and a failed package check is not_trusted, both before any read.
	func testAnUntrustedCallIsRefusedBeforeAnyVaultOrKeychainRead() {
		let before = accessMarks()
		XCTAssertEqual(call(["type": "walletCredential", "reqId": 9510], trust: .originRefused)["error"] as? String, "origin_refused")
		XCTAssertEqual(call(["type": "walletCredential", "reqId": 9511], trust: .notTrusted)["error"] as? String, "not_trusted")
		XCTAssertEqual(accessMarks().store, before.store, "no vault record is read")
		XCTAssertEqual(accessMarks().keychain, before.keychain, "no Keychain item is touched")
	}

	/// Negative control (reqId): a reqId that is not legal is bad_request with reqId null, and nothing is read.
	func testAnIllegalReqIdIsBadRequestWithNullReqIdAndNoRead() {
		let before = accessMarks()
		let out = call(["type": "walletCredential"])
		XCTAssertEqual(out["error"] as? String, "bad_request")
		XCTAssertTrue(out["reqId"] is NSNull)
		XCTAssertEqual(accessMarks().store, before.store)
	}

	/// Negative control (key-shaped field): a key-shaped field name is key_over_bridge_refused, before any other check and without a read.
	func testAKeyShapedFieldIsRefusedWithoutAnyRead() {
		let before = accessMarks()
		for name in ["mnemonic", "mnemonicPhrase", "privateKeyArmor", "eoaPrivateKey", "pgpPassphrase"] {
			XCTAssertEqual(call(["type": "walletCredential", "reqId": 9512, name: "x"])["error"] as? String, "key_over_bridge_refused", name)
		}
		XCTAssertEqual(accessMarks().store, before.store)
	}

	/// Negative control (field set): another field, a mode other than "unseal", a mode without a blob and a blob without a mode are bad_request.
	func testOtherFieldsAndAnInvalidModeOrPairingAreBadRequest() {
		XCTAssertEqual(call(["type": "walletCredential", "reqId": 9513, "extra": 1])["error"] as? String, "bad_request")
		XCTAssertEqual(call(["type": "walletCredential", "reqId": 9514, "mode": "seal", "blob": "00"])["error"] as? String, "bad_request")
		XCTAssertEqual(call(["type": "walletCredential", "reqId": 9515, "mode": "unseal"])["error"] as? String, "bad_request")
		XCTAssertEqual(call(["type": "walletCredential", "reqId": 9516, "blob": "00"])["error"] as? String, "bad_request")
		XCTAssertEqual(call(["type": "walletCredential", "reqId": 9517, "mode": "unseal", "blob": 5])["error"] as? String, "bad_request")
	}

	/// Negative control (G0): with no record on the device, the answer is no_key, and no phrase or blob is returned.
	func testNoRecordOnTheDeviceIsNoKey() {
		BeamioNativeAccountPointer.clear()
		BeamioNativeWallet.keyStore = MnemonicIntentStorageTestsIndependent.MemStore()
		let out = call(["type": "walletCredential", "reqId": 9518])
		XCTAssertEqual(out["ok"] as? Bool, false)
		XCTAssertEqual(out["error"] as? String, "no_key")
		XCTAssertNil(out["result"])
	}

	/// Negative control (key without mnemonic): the account answers unavailable with no result, and no blob key is created.
	func testAKeyOnlyAccountIsUnavailableAndCreatesNoBlobKey() {
		XCTAssertTrue(store.deleteItem(.mnemonic, eoa: accountA))
		XCTAssertTrue(store.deleteItem(.commit, eoa: accountA))
		let out = call(["type": "walletCredential", "reqId": 9519])
		XCTAssertEqual(out["error"] as? String, "unavailable")
		XCTAssertNil(out["result"])
		XCTAssertFalse(blobKeyPresent(accountA), "no K without a mnemonic record")
	}

	/// Negative control (not on the chat command table): through the chat channel walletCredential is unknown_command. The first chat command of a
	/// test makes one store read whatever its name (observed: a warm-up effect), so the control first sends one unknown name as a warm-up, then
	/// compares walletCredential with another unknown name, both in the steady state: walletCredential reads no more of the store than that.
	func testTheChatChannelAnswersWalletCredentialAsUnknownCommand() {
		BeamioConetChatModule.setNativeGateForTests(account: accountA, sessionReady: false)
		func chat(_ type: String, _ reqId: Int) -> (error: String?, storeReads: Int) {
			let before = store.accesses
			var events: [[String: Any]] = []
			BeamioConetChatModule.handleCommand(["type": type, "reqId": reqId]) { payload in
				if let event = payload["event"] as? [String: Any] { events.append(event) }
			}
			let drained = expectation(description: "main queue drained")
			DispatchQueue.main.async { drained.fulfill() }
			wait(for: [drained], timeout: 2)
			return (events.compactMap { $0["error"] as? String }.first, store.accesses - before)
		}
		_ = chat("noSuchCommandForD34", 9522)
		let unknown = chat("noSuchCommandForD34", 9521)
		let wallet = chat("walletCredential", 9520)
		XCTAssertEqual(unknown.error, "unknown_command")
		XCTAssertEqual(wallet.error, "unknown_command", "walletCredential is not on the chat command table")
		XCTAssertEqual(wallet.storeReads, unknown.storeReads, "walletCredential reads no more of the store than any unknown command")
	}
}
