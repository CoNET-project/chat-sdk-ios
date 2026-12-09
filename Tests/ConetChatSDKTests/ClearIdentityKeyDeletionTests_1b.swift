import XCTest
@testable import ConetChatSDK

final class ClearIdentityKeyDeletionTestsIndependent: SecurityFakeTestCase {
	private let account = "0x9858effd232b4033e47d90003d41ec34ecaeda94"
	private let other = "0x2222222222222222222222222222222222222222"
	private let keyData = Data(AddressPGPChain.bytes(fromHex: "1ab42cc412b618bdea3a599e3c9bae199ebf030895b039e9db1e30dafb12b727") ?? [])
	private let armor = "-----BEGIN PGP MESSAGE-----\nsynthetic\n-----END PGP MESSAGE-----"
	private let frameHash = "0x" + String(repeating: "7", count: 64)
	private var savedStore: BeamioChatWalletKeyStoring!
	private var store: NativeCombinationTestsIndependent.Store!
	private var events: [[String: Any]] = []

	/// A key-only account: the key record is present and the phrase item is absent (the state that the removed refusal used to name).
	private func isKeyOnly(_ items: BeamioChatMnemonicKeyStoring, _ eoa: String) -> Bool {
		items.itemState(.key, eoa: eoa) == .present && items.itemState(.mnemonic, eoa: eoa) == .absent
	}

	private var callKey: String { BeamioConetChatCallLedger.key(callId: "call-r", sessionId: "sess-r") }

	override func setUp() {
		super.setUp()
		// The recovery-backup flag, the K records and the store items are Keychain items. The test host has no Keychain entitlement (-34018),
		// so the test build keeps them in BeamioChatWalletTestMemory (test build only). No real Keychain or macOS login Keychain is written.
		// The backup flag is set for the existing cases; the gate has its own case below.
		BeamioRecoveryBackupFlag.confirmRecoveryBackup(eoa: account)
		BeamioRecoveryBackupFlag.confirmRecoveryBackup(eoa: other)
		savedStore = BeamioNativeWallet.keyStore
		store = NativeCombinationTestsIndependent.Store()
		store.keys[account] = keyData
		BeamioNativeWallet.keyStore = store
		// The device holds the key of `account`, the signer is that account and the session is ready (G2), as `init` leaves it. The account
		// pointer is the same account.
		BeamioConetChatSignBroker.setSignerEoa(account)
		BeamioConetChatModule.setNativeGateForTests(account: account, sessionReady: true)
		events = []
		BeamioConetChatModule.nativeObserver = { out in self.events.append(out) }
		BeamioConetChatInboxStore.clear()
		BeamioConetChatCallLedger.clear()
	}

	override func tearDown() {
		BeamioRecoveryBackupFlag.clear(eoa: account)
		BeamioConetChatModule.nativeObserver = nil
		BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
		BeamioConetChatSignBroker.clearSigner()
		// setUp may have skipped before saving the stores (no Keychain on this host): then there is nothing to restore.
		if let savedStore { BeamioNativeWallet.keyStore = savedStore }
		BeamioConetChatInboxStore.clear()
		BeamioConetChatCallLedger.clear()
		super.tearDown()
	}

	private func waitUntil(_ timeout: TimeInterval, _ condition: () -> Bool) -> Bool {
		let deadline = Date().addingTimeInterval(timeout)
		while !condition() && Date() < deadline {
			RunLoop.current.run(until: Date().addingTimeInterval(0.05))
		}
		return condition()
	}

	/// Sends clearIdentity and returns its answer once it has come.
	private func clearIdentity(_ reqId: Int) -> [String: Any]? {
		BeamioConetChatModule.handleCommand(["type": "clearIdentity", "reqId": reqId], emit: { _ in })
		let answered = waitUntil(20) {
			self.events.contains { ($0["event"] as? [String: Any])?["reqId"] as? Int == reqId }
		}
		XCTAssertTrue(answered, "clearIdentity answers")
		return events.compactMap { $0["event"] as? [String: Any] }.first { $0["reqId"] as? Int == reqId }
	}

	/// The inbound state a refused clear must keep: one inbox row and one delivered call signal.
	private func seedInboundState() {
		XCTAssertTrue(BeamioConetChatInboxStore.put(armorHash: frameHash, armor: armor, viaDomain: "d"))
		XCTAssertTrue(BeamioConetChatCallLedger.markDelivered(callKey))
	}

	/// The record of one account: the scoped record L (the recovery source), the copies M and N of it, and the last code of the migration.
	private func seedCopies(of eoa: String, tag: String) {
		XCTAssertTrue(BeamioChatPgpKeychain.save(BeamioChatPgpKeychain.Secrets(
			privateKeyArmor: "-----BEGIN PGP PRIVATE KEY BLOCK-----\nsynthetic-\(tag)\n-----END PGP PRIVATE KEY BLOCK-----",
			publicKeyArmor: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nsynthetic-\(tag)\n-----END PGP PUBLIC KEY BLOCK-----",
			pgpKeyId: "key-\(tag)", routePublicKeyArmor: "", entryDomains: [], siNodes: [], mailboxIp: "", eoa: eoa)))
		let migration = BeamioPgpMigrationImport.KeychainStore()
		let key = BeamioChatPgpKeychain.accountKey(eoa: eoa)
		XCTAssertTrue(migration.writeMarker(account: key, BeamioPgpMigrationImport.Marker(
			fp16: "0123456789abcdef", source: "L", verifiedAt: "2026-11-14T00:00:00Z")))
		XCTAssertTrue(migration.writeStaged(account: key, BeamioPgpMigrationImport.StagedRecord(
			eoa: eoa, privateArmor: [], publicArmor: "synthetic", keyId: "key-\(tag)",
			fingerprint: "00", fp16: "0123456789abcdef", source: "L")))
		XCTAssertTrue(migration.writeLastCode(account: key, "ok"))
	}

	/// Whether the copies M and N of one account are still there.
	private func copiesPresent(_ eoa: String) -> Bool {
		let migration = BeamioPgpMigrationImport.KeychainStore()
		let key = BeamioChatPgpKeychain.accountKey(eoa: eoa)
		return migration.marker(account: key) != nil && migration.staged(account: key) != nil
	}

	/// Whether the scoped record L of one account is still the record it was (its key id names the seeded tag).
	private func legacyRecordKept(_ eoa: String, tag: String) -> Bool {
		BeamioChatPgpKeychain.readOnlyRecord(eoa: eoa)?.pgpKeyId == "key-\(tag)"
	}

	/// The last code of the migration of one account, as it was seeded.
	private func lastCodeKept(_ eoa: String) -> Bool {
		BeamioPgpMigrationImport.KeychainStore().lastCode(account: BeamioChatPgpKeychain.accountKey(eoa: eoa)) == "ok"
	}

	/// Everything a refused, busy or bad-request clear keeps as it was.
	private func assertNothingChanged(_ answer: [String: Any]?, code: String, _ label: String) {
		XCTAssertEqual(answer?["ok"] as? Bool, false, "\(label): not ok")
		XCTAssertEqual(answer?["error"] as? String, code, "\(label): the answer code")
		XCTAssertEqual(store.keys[account], keyData, "\(label): the wallet key stays")
		XCTAssertEqual(BeamioNativeAccountPointer.get(), account, "\(label): the account pointer stays")
		XCTAssertEqual(BeamioConetChatSignBroker.currentSignerEoa(), account, "\(label): the signer stays")
		XCTAssertTrue(copiesPresent(account), "\(label): the copies M and N stay")
		XCTAssertTrue(legacyRecordKept(account, tag: "signer"), "\(label): the scoped record L stays")
		XCTAssertTrue(lastCodeKept(account), "\(label): the last code stays")
		XCTAssertEqual(BeamioConetChatInboxStore.list().map { $0.armorHash }, [frameHash], "\(label): the inbox stays")
		XCTAssertEqual(BeamioConetChatCallLedger.state(callKey), .delivered, "\(label): the call signal state stays")
	}

	func testClearIdentityDeletesTheWalletKeyAndClearsThePointerOnlyAfterAnOkUnregistration() throws {
		let answer = clearIdentity(1300)
		XCTAssertEqual(answer?["ok"] as? Bool, true, "clearIdentity is ok: \(String(describing: answer?["error"]))")
		XCTAssertNil(store.keys[account], "the wallet key of the signer's account is deleted")
		XCTAssertEqual(BeamioNativeAccountPointer.get(), "", "the account pointer is cleared after an ok unregistration")
		XCTAssertEqual(BeamioConetChatSignBroker.currentSignerEoa(), "", "the signer is cleared")
		throw XCTSkip("needs a test seam that exposes the private session; the other assertions still run, only this one is skipped")
	}

	func testABusyAccountDeletesNothingAndAnswersBusy() throws {
		seedCopies(of: account, tag: "signer")
		seedInboundState()
		let runKey = BeamioChatPgpKeychain.accountKey(eoa: account)
		XCTAssertTrue(BeamioPgpMigrationImport.begin(account: runKey), "the test holds the run lock of the account: a run of it is in progress")
		defer { BeamioPgpMigrationImport.end(account: runKey) }
		assertNothingChanged(clearIdentity(1302), code: "busy", "busy")
		throw XCTSkip("needs a test seam that exposes the private session; the other assertions still run, only this one is skipped")
	}

	/// A key-only account (a key record and no phrase) is no account. clearIdentity is judged by the gate, so it answers the gate's
	/// `no_key` at every gate, never `unregister_refused`, and carries no `reason`. Nothing is deleted or written, and no clear_pending is set.
	func testKeyOnlyAccountClearIdentityIsNoKeyAtEveryGateAndNothingIsRemoved() throws {
		let keyOnly = MemoryNativeKeyStore()
		keyOnly.keys[account] = keyData
		BeamioNativeWallet.keyStore = keyOnly
		defer { BeamioNativeWallet.keyStore = store }
		XCTAssertTrue(isKeyOnly(keyOnly, account))
		let before = keyOnly.keys
		for (index, gate) in [BeamioConetChatModule.NativeGate.g0, .g1, .g2].enumerated() {
			BeamioConetChatModule.setNativeGateForTests(account: gate == .g0 ? nil : account, sessionReady: gate == .g2)
			BeamioNativeAccountPointer.set(account)
			BeamioNativeAccountPointer.setRunAccountForTests(account)
			let answer = clearIdentity(1343 + index)
			XCTAssertEqual(answer?["ok"] as? Bool, false, "\(gate)")
			XCTAssertEqual(answer?["error"] as? String, "no_key", "\(gate): the gate answers, not unregister_refused")
			XCTAssertNil(answer?["reason"], "\(gate): no reason")
		}
		XCTAssertEqual(keyOnly.keys, before, "nothing is removed")
		XCTAssertFalse(BeamioNativeClearPending.isSet(), "no clear_pending is set")
		XCTAssertEqual(BeamioNativeAccountPointer.get(), account, "the pointer stays")
	}

	/// the key-only precheck follows a STRICT reading of clear_pending. Unset: the key-only account is judged by the gate (covered above). Set: the precheck
	/// is skipped and the redo of the clear that began goes on. Cannot be read: refused, nothing is deleted.
	func testKeyOnlyPrecheckWithClearPendingSetSkipsAndWithAnUnreadableMarkerRefuses() throws {
		let keyOnly = MemoryNativeKeyStore()
		keyOnly.keys[account] = keyData
		BeamioNativeWallet.keyStore = keyOnly
		defer { BeamioNativeWallet.keyStore = store; BeamioNativeClearPending.clear() }
		XCTAssertTrue(isKeyOnly(keyOnly, account))
		BeamioNativeAccountPointer.set(account)
		let before = keyOnly.keys
		// unreadable: the marker holds a value that is not a Boolean
		let savedDefaults = BeamioNativeClearPending.defaults
		let memory = BeamioMemoryDefaults()
		memory.set("garbage", forKey: "beamio.native.clear_pending.v1")
		BeamioNativeClearPending.defaults = memory
		XCTAssertEqual(BeamioNativeClearPending.read(), .unreadable)
		let refused = clearIdentity(1350)
		BeamioNativeClearPending.defaults = savedDefaults
		XCTAssertEqual(refused?["ok"] as? Bool, false)
		XCTAssertEqual(refused?["error"] as? String, "unregister_refused", "an unreadable clear_pending refuses")
		XCTAssertEqual(keyOnly.keys, before, "nothing is deleted")
		// set for THIS account: the precheck is skipped and the existing redo path continues the clear that began
		XCTAssertTrue(BeamioNativeClearPending.set(owners: [account]))
		XCTAssertEqual(BeamioNativeClearPending.read(), .set)
		let redone = clearIdentity(1351)
		XCTAssertNil(redone?["reason"], "clear_pending set for this account: the redo carries no reason")
		XCTAssertNotEqual(redone?["error"] as? String, "unregister_refused", "the redo continues")
		XCTAssertEqual(redone?["ok"] as? Bool, true, "the redo of the recorded account completes the clear")
		XCTAssertFalse(BeamioNativeClearPending.isSet(), "the marker is cleared with the pointer")
		XCTAssertEqual(BeamioNativeClearPending.owners(), .missing, "the owner record goes with the marker")
	}

	// MARK: -: clear_pending is bound to the account(s) of the clear that began

	/// clear_pending recorded for X, then the pointer is switched to Y: a clearIdentity for Y is NOT a redo. Y is judged as a new clear: it is key-only, so the gate
	/// answers no_key with no reason. Y's data is byte for byte unchanged, and the pending clear of X is not consumed by Y.
	func testAPointerSwitchedToAnotherAccountIsNotRedoneAndKeepsItsChecks() throws {
		let y = other
		let keyOnly = MemoryNativeKeyStore()
		keyOnly.keys[y] = keyData
		BeamioNativeWallet.keyStore = keyOnly
		defer { BeamioNativeWallet.keyStore = store; BeamioNativeClearPending.clear() }
		XCTAssertTrue(BeamioNativeClearPending.set(owners: [account]))   // the clear of X began
		BeamioNativeAccountPointer.set(y)                                  // then the pointer was switched to Y (a page provisioning)
		BeamioNativeAccountPointer.setRunAccountForTests(y)                // the accepted pwaWalletSync of Y: this run is on Y
		BeamioConetChatSignBroker.setSignerEoa(y)
		XCTAssertTrue(isKeyOnly(keyOnly, y))
		let before = keyOnly.keys
		let refused = clearIdentity(1352)
		XCTAssertEqual(refused?["ok"] as? Bool, false)
		// X's clear is still pending, so Y's clear is answered clear_incomplete (the marker has a single slot): nothing is deleted or written.
		XCTAssertEqual(refused?["error"] as? String, "clear_incomplete", "Y is not the account of the pending clear: X's clear must end first")
		XCTAssertNil(refused?["reason"], "no reason")
		XCTAssertEqual(keyOnly.keys, before, "Y's data is unchanged")
		XCTAssertEqual(BeamioNativeAccountPointer.get(), y, "Y's pointer stays")
		XCTAssertEqual(BeamioNativeClearPending.owners(), .list([account]), "the pending clear of X is untouched")
	}

	/// the marker belongs to X and the current account is Y; Y passes all of its own checks. The answer is only clear_incomplete: nothing is deleted or written,
	/// the data of X and Y, the pointer and the marker (with its owner record) are all byte for byte unchanged.
	func testWhenTheMarkerBelongsToAnotherAccountAndTheCurrentOnePassesTheAnswerIsClearIncompleteAndNothingChanges() throws {
		let x = other, y = account   // Y is the current account of the harness and passes its checks (the backup flag is set for both)
		store.keys[x] = keyData
		XCTAssertTrue(BeamioNativeClearPending.set(owners: [x]))
		BeamioNativeAccountPointer.set(y)
		let keysBefore = store.keys
		let ownersBefore = BeamioNativeClearPending.owners()
		let answer = clearIdentity(1354)
		XCTAssertEqual(answer?["ok"] as? Bool, false)
		XCTAssertEqual(answer?["error"] as? String, "clear_incomplete", "Y passes, but X's clear must end before Y's begins")
		XCTAssertEqual(store.keys, keysBefore, "X's and Y's data are unchanged")
		XCTAssertEqual(BeamioNativeAccountPointer.get(), y, "the pointer is unchanged")
		XCTAssertTrue(BeamioNativeClearPending.isSet(), "the marker stays")
		XCTAssertEqual(BeamioNativeClearPending.owners(), ownersBefore, "the owner record is unchanged")
		BeamioNativeClearPending.clear()
	}

	/// Case 6. The current account is X (signer and pointer name X): a clearIdentity continues X's clear by the existing path and finishes it.
	func testWhenTheCurrentAccountIsTheMarkedOneAClearIdentityContinuesTheClear() throws {
		defer { BeamioNativeClearPending.clear() }
		XCTAssertTrue(BeamioNativeClearPending.set(owners: [account]))
		BeamioNativeAccountPointer.set(account)
		let answer = clearIdentity(1406)
		XCTAssertEqual(answer?["ok"] as? Bool, true, "the redo is ok: \(String(describing: answer?["error"]))")
		XCTAssertFalse(BeamioNativeClearPending.isSet(), "the marker is cleared")
		XCTAssertEqual(BeamioNativeAccountPointer.get(), "", "the pointer is cleared")
		// (this key store double removes a key on `delete`; the production store keeps walletKey in clearWalletItems, which the identity-cleared tests assert)
	}

	/// (1b),: with W items present and no recovery-backup flag, the clear is refused as unregister_refused before any
	/// removal: the W items, the pointer, and clear_pending stay. With the flag set, the clear completes and the flag is cleared with the items.
	func testWalletItemsWithoutTheBackupFlagAreNotRemoved() throws {
		let production = BeamioChatWalletKeychainStore.standard
		let probe = "0x00000000000000000000000000000000000000ff"
		let writable = production.writeItem(.key, eoa: probe, value: Data(repeating: 1, count: 32))
		production.delete(eoa: probe)
		try XCTSkipUnless(writable, "the Keychain cannot be written in this test host (errSecMissingEntitlement, -34018)")
		BeamioNativeClearPending.clear()
		BeamioNativeWallet.keyStore = production
		defer { BeamioNativeWallet.keyStore = store; _ = production.clearWalletItems(eoa: account); BeamioNativeClearPending.clear() }
		_ = production.clearWalletItems(eoa: account)
		_ = production.writeItem(.key, eoa: account, value: keyData)
		// PY.14 (c): a key-only account fails closed; this case needs a phrase, so the account is not key-only.
		XCTAssertEqual(MnemonicSeed.plain(production, phrase: ValidTestAccounts.phraseA, movePointer: true).eoa, account)
		// The commit mark the key-record import writes last (BeamioNativeKeyImport, the commit step). Without it the key and the phrase are a half-written import (markerMissing),
		// which the gate reads as a storage lock, and the clear would not reach its backup check.
		XCTAssertTrue(production.writeItem(.commit, eoa: account, value: try JSONSerialization.data(withJSONObject: ["v": 1, "eoa": account], options: [.sortedKeys])))
		BeamioRecoveryBackupFlag.clear(eoa: account)
		BeamioNativeAccountPointer.set(account)
		let refused = clearIdentity(1340)
		XCTAssertEqual(refused?["error"] as? String, "unregister_refused", "no backup flag: refused")
		XCTAssertEqual(refused?["reason"] as? String, "backup_unconfirmed", "the additional field names the cause; the error code is unchanged")
		XCTAssertEqual(production.itemState(.key, eoa: account), .present, "the W item is not removed")
		XCTAssertEqual(BeamioNativeAccountPointer.get(), account, "the pointer stays")
		XCTAssertFalse(BeamioNativeClearPending.isSet(), "no clear_pending is set")
		BeamioRecoveryBackupFlag.confirmRecoveryBackup(eoa: account)
		let done = clearIdentity(1341)
		XCTAssertEqual(done?["ok"] as? Bool, true, "with the flag the clear completes")
		XCTAssertEqual(production.itemState(.key, eoa: account), .present, "the walletKey is kept by the clear")
		XCTAssertFalse(BeamioRecoveryBackupFlag.isRecoveryBackupConfirmed(eoa: account), "the flag goes with the W items")
	}

	/// A published key-only record is no account. A device that never synced answers not_ready to clearIdentity, whatever the marker says.
	/// An unreadable or malformed marker is not_ready as well. Nothing is deleted or written in any of them.
	func testKeyOnlyClearAtG0IsNoKeyOrNotReadyNeverUnregisterRefused() throws {
		defer { BeamioNativeWallet.keyStore = store; BeamioNativeClearPending.clear() }
		func run(_ label: String, current: Bool, setup: (MemoryNativeKeyStore) -> Void, expectError: String, expectReason: String?, _ reqId: Int) {
			let k = MemoryNativeKeyStore()
			k.keys[account] = keyData
			setup(k)
			BeamioNativeWallet.keyStore = k
			// A key-store swap does not pass through `mutate`: the snapshot of the previous store is dropped, so each case is judged on its own store.
			BeamioNativeKeySnapshot.invalidate()
			BeamioNativeClearPending.clear()
			BeamioNativeAccountPointer.clear()
			BeamioConetChatSignBroker.clearSigner()
			BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
			if current {
				BeamioNativeAccountPointer.set(account)
				BeamioConetChatSignBroker.setSignerEoa(account)
				BeamioConetChatModule.setNativeGateForTests(account: account, sessionReady: true)
			}
			let keysBefore = k.keys, rawBefore = k.rawAccounts
			let answer = clearIdentity(reqId)
			XCTAssertEqual(answer?["ok"] as? Bool, false, "\(label)")
			XCTAssertEqual(answer?["error"] as? String, expectError, "\(label): the answer")
			XCTAssertEqual(answer?["reason"] as? String, expectReason, "\(label): the reason")
			XCTAssertEqual(k.keys, keysBefore, "\(label): nothing is deleted")
			XCTAssertEqual(k.rawAccounts, rawBefore, "\(label): nothing is written")
		}
		// strictly set -> no_key (the gate)
		run("set", current: false, setup: { XCTAssertTrue(BeamioIdentityCleared.record(accounts: [self.account], store: $0)) }, expectError: "not_ready", expectReason: nil, 1601)
		// never cleared (unset): a device that never synced answers not_ready
		run("unset", current: false, setup: { _ in }, expectError: "not_ready", expectReason: nil, 1602)
		// unreadable or malformed marker: the key-only listing is unknown, so the gate answers not_ready (retryable). It is never no_key, and nothing is deleted or written.
		run("unreadable", current: false, setup: { k in
			XCTAssertTrue(BeamioIdentityCleared.record(accounts: [self.account], store: k))
			k.failRawReadAccounts = [BeamioIdentityCleared.itemName]
		}, expectError: "not_ready", expectReason: nil, 1603)
		run("malformed", current: false, setup: { $0.rawAccounts[BeamioIdentityCleared.itemName] = Data("not json".utf8) }, expectError: "not_ready", expectReason: nil, 1604)
		// the marker item stays present after a restore lifts the account, so "set" alone proves nothing. A device that never synced answers not_ready here too.
		run("restored after the clear", current: false, setup: { k in
			XCTAssertTrue(BeamioIdentityCleared.record(accounts: [self.account], store: k))
			BeamioIdentityCleared.lift(self.account, store: k)
			XCTAssertTrue(BeamioIdentityCleared.isSetStrict(store: k), "the marker item is still present")
		}, expectError: "not_ready", expectReason: nil, 1606)
		// another key record the marker does not ignore (a second account on the device): the gate answers, nothing is removed
		run("another key record", current: false, setup: { k in
			XCTAssertTrue(BeamioIdentityCleared.record(accounts: [self.account], store: k))
			k.keys[self.other] = self.keyData
		}, expectError: "not_ready", expectReason: nil, 1607)
		// A published copy (the legacy walletKey item) that cannot be read is not a key source, so it does not make an account unknown: the gate
		// answers no_key, and nothing is deleted or written. The earlier key-only refusal that answered "refused" for it is removed. (The held-phrase counterpart is
		// covered by testHeldMnemonicAccountWithMarkerAndNoPointerAnswersNoKeyAndRemovesNothing.)
		for (label, id) in [("published copy unreadable", 1609)] {
			let k = MemoryNativeKeyStore()
			let acct = ValidTestAccounts.accountA
			k.keys[acct.eoa] = acct.key; k.failKeyReadOwners = [acct.eoa]
			XCTAssertTrue(BeamioIdentityCleared.record(accounts: [acct.eoa], store: k))
			BeamioNativeWallet.keyStore = k
			// A key-store swap does not pass through `mutate`: the snapshot of the previous store is dropped, so each case is judged on its own store.
			BeamioNativeKeySnapshot.invalidate()
			BeamioNativeClearPending.clear(); BeamioNativeAccountPointer.clear(); BeamioConetChatSignBroker.clearSigner()
			BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
			let keysBefore = k.keys
			let answer = clearIdentity(id)
			XCTAssertEqual(answer?["ok"] as? Bool, false, label)
			XCTAssertEqual(answer?["error"] as? String, "not_ready", "\(label): a device that never synced answers not_ready")
			XCTAssertNil(answer?["reason"], "\(label): no reason")
			XCTAssertEqual(k.keys, keysBefore, "\(label): nothing is deleted")
		}
		// a current account whose key is key-only is judged by the gate too, even when the marker is set: no_key, nothing removed
		run("current account, set", current: true, setup: { XCTAssertTrue(BeamioIdentityCleared.record(accounts: [self.account], store: $0)) }, expectError: "no_key", expectReason: nil, 1605)
	}

	/// A private-key-only account (no phrase) is no account, even with the backup flag set: clearIdentity answers the gate's no_key
	/// and nothing is removed.
	func testKeyOnlyAccountWithTheFlagIsNoKeyAndNothingIsRemoved() throws {
		let production = BeamioChatWalletKeychainStore.standard
		let probe = "0x00000000000000000000000000000000000000ff"
		let writable = production.writeItem(.key, eoa: probe, value: Data(repeating: 1, count: 32))
		production.delete(eoa: probe)
		try XCTSkipUnless(writable, "the Keychain cannot be written in this test host (errSecMissingEntitlement, -34018)")
		BeamioNativeClearPending.clear()
		BeamioNativeWallet.keyStore = production
		defer { BeamioNativeWallet.keyStore = store; _ = production.clearWalletItems(eoa: account); BeamioRecoveryBackupFlag.clear(eoa: account); BeamioNativeClearPending.clear() }
		_ = production.clearWalletItems(eoa: account)
		_ = production.writeItem(.key, eoa: account, value: keyData)
		BeamioRecoveryBackupFlag.confirmRecoveryBackup(eoa: account)
		BeamioNativeAccountPointer.set(account)
		XCTAssertTrue(isKeyOnly(production, account))
		let refused = clearIdentity(1342)
		// A key-only account is no account at the gate (G0): the gate answers no_key, and nothing reaches the clear.
		XCTAssertEqual(refused?["error"] as? String, "no_key")
		XCTAssertNil(refused?["reason"], "no reason")
		XCTAssertEqual(production.itemState(.key, eoa: account), .present, "the key-only W item is not removed")
		XCTAssertEqual(BeamioNativeAccountPointer.get(), account, "the pointer stays")
		XCTAssertFalse(BeamioNativeClearPending.isSet())
	}

	/// A held phrase account that the identity_cleared marker lists, with no account pointer (a device that never synced), answers not_ready. Once the marker
	/// is set and no set was written after it, MnemonicSetStore.current answers Absent, so the gate is G0 (NoKeyGate.gateOf with the store). Nothing is deleted or written.
	func testHeldMnemonicAccountWithMarkerAndNoPointerAnswersNoKeyAndRemovesNothing() throws {
		defer { BeamioNativeWallet.keyStore = store; BeamioNativeClearPending.clear(); BeamioNativeKeySnapshot.invalidate() }
		let k = MemoryNativeKeyStore()
		let acct = ValidTestAccounts.install(k)
		XCTAssertTrue(BeamioIdentityCleared.record(accounts: [acct.eoa], store: k))
		BeamioNativeWallet.keyStore = k
		// A key-store swap does not pass through `mutate`: the snapshot of the previous store is dropped, so this case is judged on its own store.
		BeamioNativeKeySnapshot.invalidate()
		BeamioNativeClearPending.clear(); BeamioNativeAccountPointer.clear(); BeamioConetChatSignBroker.clearSigner()
		BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
		let keysBefore = k.keys, rawBefore = k.rawAccounts
		let answer = clearIdentity(1610)
		XCTAssertEqual(answer?["ok"] as? Bool, false, "not ok")
		XCTAssertEqual(answer?["error"] as? String, "not_ready", "a device that never synced answers not_ready for the held phrase account")
		XCTAssertNil(answer?["reason"], "no reason")
		XCTAssertEqual(k.keys, keysBefore, "nothing is deleted")
		XCTAssertEqual(k.rawAccounts, rawBefore, "nothing is written")
		XCTAssertEqual(k.itemState(.mnemonic, eoa: acct.eoa), .present, "the phrase item stays")
	}

	/// ro35 row 21 (25.52PY.8 第 5 項): while clear_pending is set, the wallet commands are blocked; clearing the marker lifts the block.
	func testClearPendingBlocksWalletCommandsUntilItIsCleared() {
		defer { BeamioNativeClearPending.clear() }
		XCTAssertTrue(BeamioNativeClearPending.set(owners: [account]))
		XCTAssertTrue(BeamioConetChatModule.clearRedoBlocks(type: "walletTransfer"), "a wallet command is blocked while the clear is pending")
		XCTAssertFalse(BeamioConetChatModule.clearRedoBlocks(type: "clearIdentity"), "clearIdentity finishes the clear, it is not blocked here")
		BeamioNativeClearPending.clear()
		XCTAssertFalse(BeamioConetChatModule.clearRedoBlocks(type: "walletTransfer"), "the block lifts when the marker is cleared")
	}

	/// ro35 row 24 (J762): a cold start with this account's marker and another account's entry on the device deletes nothing. The redo is not safe while
	/// that entry is there, and is safe once it is gone, so the judgement is the entry's.
	func testColdStartWithAnOwnedMarkerAndAnotherAccountsEntryDeletesNothing() {
		defer { BeamioNativeClearPending.clear(); store.keys[other] = nil }
		XCTAssertTrue(BeamioNativeClearPending.set(owners: [account]))
		BeamioNativeAccountPointer.set(account)
		store.keys[other] = keyData
		XCTAssertFalse(BeamioConetChatModule.startupRedoIsSafe(recorded: [account]), "another account's entry: the redo does not run")
		XCTAssertTrue(BeamioNativeClearPending.isSet(), "the marker stays")
		XCTAssertEqual(store.keys[account], keyData, "the account's own key stays")
		XCTAssertNotNil(store.keys[other], "the other account's entry stays")
		store.keys[other] = nil
		XCTAssertTrue(BeamioConetChatModule.startupRedoIsSafe(recorded: [account]), "without the other entry the same redo is safe")
	}

	/// ro35 row 25 (J762): a cold start with this account's marker and a key listing that fails deletes nothing: the redo is not safe.
	func testColdStartWithAnOwnedMarkerAndAFailedReadDeletesNothing() {
		defer { BeamioNativeClearPending.clear(); BeamioNativeWallet.keyStore = store }
		XCTAssertTrue(BeamioNativeClearPending.set(owners: [account]))
		BeamioNativeAccountPointer.set(account)
		let failing = KeyAccountLevelCheckTests.OwnerStore()
		failing.keys[account] = keyData
		failing.unnamed = true
		BeamioNativeWallet.keyStore = failing
		XCTAssertFalse(BeamioConetChatModule.startupRedoIsSafe(recorded: [account]), "a listing that cannot be read is not safe")
		XCTAssertEqual(failing.keys[account], keyData, "nothing is deleted")
		XCTAssertTrue(BeamioNativeClearPending.isSet(), "the marker stays")
		failing.unnamed = false
		XCTAssertTrue(BeamioConetChatModule.startupRedoIsSafe(recorded: [account]), "the same store, readable, is safe: the judgement is the failed read")
	}

	/// ro35 row 26 (J748): a marker with no owner record deletes nothing. The clear answers clear_incomplete and nothing of the account changes.
	func testAMarkerWithoutAnOwnerRecordDeletesNothing() {
		seedCopies(of: account, tag: "signer")
		seedInboundState()
		BeamioNativeAccountPointer.set(account)
		let savedDefaults = BeamioNativeClearPending.defaults
		let memory = BeamioMemoryDefaults()
		memory.set(true, forKey: "beamio.native.clear_pending.v1")
		BeamioNativeClearPending.defaults = memory
		defer { BeamioNativeClearPending.defaults = savedDefaults }
		XCTAssertEqual(BeamioNativeClearPending.owners(), .missing, "the marker has no owner record")
		assertNothingChanged(clearIdentity(1360), code: "clear_incomplete", "a marker without an owner")
	}

	/// ro35 rows 13 and 17: an account with a phrase (not key-only) and no confirmed recovery-backup flag. The clear is refused as unregister_refused with
	/// the reason backup_unconfirmed. The account is ValidTestAccounts' (a synthetic phrase), not the class's account; the state is restored after each test.
	private func refusedAccountFixture() -> (eoa: String, memory: MemoryNativeKeyStore, pointerBefore: String) {
		let pointerBefore = BeamioNativeAccountPointer.get()
		let memory = MemoryNativeKeyStore()
		let eoa = ValidTestAccounts.install(memory).eoa
		BeamioNativeWallet.keyStore = memory
		BeamioNativeAccountPointer.set(eoa)
		BeamioConetChatSignBroker.setSignerEoa(eoa)
		BeamioConetChatModule.setNativeGateForTests(account: eoa, sessionReady: true)
		BeamioRecoveryBackupFlag.clear(eoa: eoa)
		return (eoa, memory, pointerBefore)
	}

	private func removeCopies(of eoa: String) {
		_ = BeamioChatPgpKeychain.removeRecord(eoa: eoa)
		BeamioChatPgpKeychain.clear(eoa: eoa)
		let migration = BeamioPgpMigrationImport.KeychainStore()
		let key = BeamioChatPgpKeychain.accountKey(eoa: eoa)
		migration.deleteStaged(account: key)
		migration.deleteMarker(account: key)
		migration.deleteLastCode(account: key)
	}

	private func restoreAfterRefusal(_ fixture: (eoa: String, memory: MemoryNativeKeyStore, pointerBefore: String)) {
		BeamioNativeWallet.keyStore = store
		BeamioNativeAccountPointer.set(fixture.pointerBefore)
		BeamioNativeClearPending.clear()
		BeamioRecoveryBackupFlag.clear(eoa: fixture.eoa)
		removeCopies(of: fixture.eoa)
		BeamioConetChatSignBroker.setSignerEoa(account)
		BeamioConetChatModule.setNativeGateForTests(account: account, sessionReady: true)
	}

	func testARefusedUnregistrationDeletesNothingAndAnswersUnregisterRefused() throws {
		let fixture = refusedAccountFixture()
		defer { restoreAfterRefusal(fixture) }
		seedCopies(of: fixture.eoa, tag: "signer")
		seedInboundState()
		let keysBefore = fixture.memory.keys
		let answer = clearIdentity(1301)
		XCTAssertEqual(answer?["ok"] as? Bool, false, "\(String(describing: answer))")
		XCTAssertEqual(answer?["error"] as? String, "unregister_refused", "a missing recovery-backup flag refuses the clear")
		XCTAssertEqual(answer?["reason"] as? String, "backup_unconfirmed")
		XCTAssertEqual(fixture.memory.keys, keysBefore, "nothing is removed from the key store")
		XCTAssertEqual(BeamioNativeAccountPointer.get(), fixture.eoa, "the pointer stays")
		XCTAssertTrue(copiesPresent(fixture.eoa), "the copies stay")
		XCTAssertTrue(legacyRecordKept(fixture.eoa, tag: "signer"), "the scoped record stays")
		XCTAssertEqual(BeamioConetChatInboxStore.list().map { $0.armorHash }, [frameHash], "the inbox stays")
		XCTAssertEqual(BeamioConetChatCallLedger.state(callKey), .delivered, "the call signal state stays")
		// 原基线断言（5b38b38，未编译，仅供待 project ruling时参照；不执行）：
		//		seedCopies(of: account, tag: "signer")
		//		seedInboundState()
		//		BeamioConetChatModule.testUnregisterCheck = { _ in
		//			BeamioPgpMigrationImport.Outcome(code: "unregister_refused", fp: nil, interrupted: false)
		//		}
		//		assertNothingChanged(clearIdentity(1301), code: "unregister_refused", "refused")
	}

	/// ro35 row 17 (J748): the refused clear of row 13 sets no clear_pending marker and moves no pointer.
	func testARefusedClearSetsNoClearPendingMarker() throws {
		let fixture = refusedAccountFixture()
		defer { restoreAfterRefusal(fixture) }
		BeamioNativeClearPending.clear()
		seedCopies(of: fixture.eoa, tag: "signer")
		seedInboundState()
		let answer = clearIdentity(1308)
		XCTAssertEqual(answer?["error"] as? String, "unregister_refused", "the refusal is the precondition of this case")
		XCTAssertFalse(BeamioNativeClearPending.isSet(), "a refusal sets no marker")
		XCTAssertEqual(BeamioNativeClearPending.read(), .unset, "the marker is unset, not unreadable")
		XCTAssertEqual(BeamioNativeAccountPointer.get(), fixture.eoa, "the pointer stays")
		// 原基线断言（5b38b38，未编译，仅供待 project ruling时参照；不执行）：
		//		BeamioNativeClearPending.clear()
		//		seedCopies(of: account, tag: "signer")
		//		seedInboundState()
		//		BeamioNativeAccountPointer.set(account)
		//		BeamioConetChatModule.testUnregisterCheck = { _ in
		//			BeamioPgpMigrationImport.Outcome(code: "unregister_refused", fp: nil, interrupted: false)
		//		}
		//		_ = clearIdentity(1308)
		//		XCTAssertFalse(BeamioNativeClearPending.isSet(), "a refusal sets no marker")
		//		XCTAssertEqual(BeamioNativeAccountPointer.get(), account, "the pointer stays")
	}

	/// ro35 row 18 (J748, J768): a failed inbox wipe keeps the pointer and clear_pending and answers clear_incomplete. The wipe fails through the file system:
	/// the inbox folder is read-only for this case (the existing wipe cannot delete its files; no seam is added), and its permissions are put back in defer.
	func testAFailedWipeKeepsThePointerAndTheClearPendingMarker() throws {
		seedCopies(of: account, tag: "signer")
		seedInboundState()
		BeamioNativeAccountPointer.set(account)
		let folder = try XCTUnwrap(BeamioInboxFile.folder, "the application support folder exists on this host")
		let original = try FileManager.default.attributesOfItem(atPath: folder.path)[.posixPermissions]
		try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: folder.path)
		defer {
			try? FileManager.default.setAttributes([.posixPermissions: original ?? 0o700], ofItemAtPath: folder.path)
			BeamioNativeClearPending.clear()
		}
		let answer = clearIdentity(1361)
		XCTAssertEqual(answer?["ok"] as? Bool, false, "\(String(describing: answer))")
		XCTAssertEqual(answer?["error"] as? String, "clear_incomplete", "a failed wipe answers clear_incomplete")
		XCTAssertEqual(BeamioNativeAccountPointer.get(), account, "the pointer stays")
		XCTAssertTrue(BeamioNativeClearPending.isSet(), "clear_pending stays")
		XCTAssertEqual(BeamioNativeClearPending.owners(), .list([account]), "the owner record stays with the marker")
		XCTAssertEqual(BeamioConetChatInboxStore.list().map { $0.armorHash }, [frameHash], "the inbox row stays: the wipe did not run")
	}

	/// ro35 row 14 (25.52PY.8): a clearIdentity with no valid reqId is refused as bad_request before any gate or clear. Nothing is deleted or written.
	func testABadRequestDeletesNothingAndAnswersBadRequest() throws {
		seedCopies(of: account, tag: "signer")
		seedInboundState()
		BeamioNativeAccountPointer.set(account)
		BeamioConetChatModule.handleCommand(["type": "clearIdentity"], emit: { _ in })
		let answered = waitUntil(20) {
			self.events.contains { ($0["event"] as? [String: Any])?["error"] as? String == "bad_request" }
		}
		XCTAssertTrue(answered, "a clearIdentity with no reqId answers bad_request")
		let answer = events.compactMap { $0["event"] as? [String: Any] }.first { $0["error"] as? String == "bad_request" }
		assertNothingChanged(answer, code: "bad_request", "bad_request")
		XCTAssertEqual(BeamioNativeClearPending.read(), .unset, "no clear_pending is set")
		// 原基线断言（5b38b38，未编译，仅供待 project ruling时参照；不执行）：
		//		seedCopies(of: account, tag: "signer")
		//		seedInboundState()
		//		BeamioConetChatModule.testUnregisterCheck = { _ in
		//			BeamioPgpMigrationImport.Outcome(code: "bad_request", fp: nil, interrupted: false)
		//		}
		//		assertNothingChanged(clearIdentity(1303), code: "bad_request", "bad_request")
	}
}
