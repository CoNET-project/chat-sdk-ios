import XCTest
@testable import ConetChatSDK

/// Plain-item records (the layout before per-account storage) are never used for an account by a label alone, and a tap never copies one
/// into K (Vault 冷启动协议第 10 条; 25.52Y.62). Runs on the Security fake through `PgpKeychainFake`, with no test-only seam.
/// Synthetic data only: the armor text is a marker or a placeholder, or a key of the migration fixtures.
final class PGPLegacyPlainTapTests: SecurityFakeTestCase {
	private let eoa = "0x2222222222222222222222222222222222222222"
	private let otherEoa = "0x3333333333333333333333333333333333333333"
	private let privateA = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nsynthetic-alice\n-----END PGP PRIVATE KEY BLOCK-----"
	private let publicA = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nsynthetic-alice\n-----END PGP PUBLIC KEY BLOCK-----"
	private let routeA = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nsynthetic-route-alice\n-----END PGP PUBLIC KEY BLOCK-----"
	private let placeholder = "-----BEGIN PGP PRIVATE KEY BLOCK-----placeholder"

	/// The plain item names of the layout before per-account storage, with an owner label when `owner` is given.
	private func seedPlain(owner: String?, privateArmor: String, publicArmor: String? = nil, keyId: String = "legacy-keyA") {
		PgpKeychainFake.set("userPgpPrivateArmor", privateArmor)
		PgpKeychainFake.set("userPgpPublicArmor", publicArmor ?? publicA)
		PgpKeychainFake.set("userPgpKeyId", keyId)
		if let owner { PgpKeychainFake.set("recipientEoa", owner) }
	}

	/// The plain items only (scoped items of an account carry `|` in their names).
	private func plainItems() -> [String: Data] {
		PgpKeychainFake.values().filter { !$0.key.contains("|") }
	}

	private func record(_ privateArmor: String, _ publicArmor: String, keyId: String, eoa: String) -> BeamioChatPgpKeychain.Secrets {
		BeamioChatPgpKeychain.Secrets(
			privateKeyArmor: privateArmor, publicKeyArmor: publicArmor, pgpKeyId: keyId,
			routePublicKeyArmor: "", entryDomains: [], siNodes: [], mailboxIp: "", eoa: eoa)
	}

	// MARK: - The restore write with a plain record of the same key only

	/// A plain record of the account with the same key as the chain: the restore answers `ok` and writes the account's own record only. The plain
	/// items stay as they were (no copy, no delete). Before this change the write copied the plain record first and answered `already_exists`.
	func testWriteLocalWithOnlyASameKeyPlainRecordAnswersOkAndLeavesThePlainItems() throws {
		try PgpMigrationTestSupport.requireX19()
		let key = PgpMigrationTestSupport.key("A")
		seedPlain(owner: eoa, privateArmor: key.privateArmor, publicArmor: key.publicArmor, keyId: key.keyId)
		let plainBefore = plainItems()
		let evaluation = BeamioPGPRestoreCommands.Evaluation(
			state: "ok", failureClass: nil, code: nil, offerEntry: false, uiKey: nil,
			armor: key.privateArmor, chainPublicArmor: key.publicArmor, chainSubkeyKeyID: key.keyId, restoredSubkeyKeyID: nil
		)

		XCTAssertEqual(BeamioPGPRestoreCommands.writeLocal(eoa: eoa, evaluation: evaluation).code, "ok")
		XCTAssertEqual(BeamioChatPgpKeychain.load(eoa: eoa)?.privateKeyArmor, key.privateArmor, "the record is written to the account's own group")
		XCTAssertEqual(plainItems(), plainBefore, "the plain items are unchanged")
	}

	// MARK: - A user-click tap (pgpUpgradeRetry)

	/// A plain record that names the account, with a valid key pair, is not taken by a tap: no K item is written, the plain items stay,
	/// and the answer is `pgp_migration_retry`, never `upgraded_from_L`.
	func testATapOnATaggedPlainRecordWritesNoKeyAndAnswersMigrationRetry() throws {
		try PgpMigrationTestSupport.requireX19()
		let key = PgpMigrationTestSupport.key("A")
		seedPlain(owner: eoa, privateArmor: key.privateArmor, publicArmor: key.publicArmor, keyId: key.keyId)
		let before = PgpKeychainFake.values()

		XCTAssertEqual(BeamioPGPUpgradeRetry.decide(eoa: eoa), .migrationRetry)
		XCTAssertEqual(BeamioChatPgpKeychain.readK(eoa: eoa), .absent, "no K item is written")
		XCTAssertEqual(PgpKeychainFake.values(), before, "the plain items are unchanged")
	}

	/// The same tap on a plain record, with a valid key pair, that names another account: nothing is written for the account asking.
	func testATapOnAPlainRecordOfAnotherAccountWritesNothing() throws {
		try PgpMigrationTestSupport.requireX19()
		let key = PgpMigrationTestSupport.key("A")
		seedPlain(owner: otherEoa, privateArmor: key.privateArmor, publicArmor: key.publicArmor, keyId: key.keyId)
		let before = PgpKeychainFake.values()

		XCTAssertEqual(BeamioPGPUpgradeRetry.decide(eoa: eoa), .migrationRetry)
		XCTAssertEqual(BeamioChatPgpKeychain.readK(eoa: eoa), .absent, "no K item is written")
		XCTAssertEqual(PgpKeychainFake.values(), before, "the plain items are unchanged")
	}

	// MARK: - Reads for an account (R1 to R4)

	/// R1: a plain record that names the account is not adopted by it, and another account never reads it. The reads write nothing.
	func testR1LegacyRecordIsNeitherAdoptedNorReadAndTheReadsWriteNothing() {
		seedPlain(owner: eoa, privateArmor: privateA)
		let before = PgpKeychainFake.values()

		XCTAssertNil(BeamioChatPgpKeychain.load(eoa: eoa), "the named account does not adopt the plain record")
		XCTAssertNil(BeamioChatPgpKeychain.load(eoa: otherEoa), "another account never reads it")
		XCTAssertEqual(PgpKeychainFake.values(), before, "the plain items stay byte for byte")
	}

	/// R2: a plain record gives no route, and the route read writes nothing.
	func testR2LegacyRecordGivesNoRouteAndWritesNothing() {
		seedPlain(owner: eoa, privateArmor: privateA)
		PgpKeychainFake.set("mailboxRoutePublicArmor", routeA)
		let before = PgpKeychainFake.values()

		XCTAssertEqual(BeamioChatPgpKeychain.loadRoutePublicArmor(eoa: eoa), "")
		XCTAssertEqual(PgpKeychainFake.values(), before)
	}

	/// R3: a plain record that names another account, or names none, is never read for the account asking.
	func testR3LegacyRecordNamingAnotherAccountOrNoneIsIgnored() {
		seedPlain(owner: otherEoa, privateArmor: privateA)
		var before = PgpKeychainFake.values()
		XCTAssertNil(BeamioChatPgpKeychain.load(eoa: eoa))
		XCTAssertEqual(BeamioChatPgpKeychain.loadRoutePublicArmor(eoa: eoa), "")
		XCTAssertEqual(PgpKeychainFake.values(), before)

		PgpKeychainFake.remove("recipientEoa")
		before = PgpKeychainFake.values()
		XCTAssertNil(BeamioChatPgpKeychain.load(eoa: eoa), "no owner label, no account")
		XCTAssertNil(BeamioChatPgpKeychain.load(eoa: otherEoa), "no owner label, no account")
		XCTAssertEqual(PgpKeychainFake.values(), before)
	}

	/// R4: an account group that holds its own record is read as it is; a plain record that names the account does not replace it.
	func testR4AccountGroupRecordIsUnchangedByALegacyRecord() {
		XCTAssertTrue(BeamioChatPgpKeychain.save(record(privateA, publicA, keyId: "keyA", eoa: eoa)))
		seedPlain(owner: eoa, privateArmor: placeholder)

		let loaded = BeamioChatPgpKeychain.load(eoa: eoa)
		XCTAssertEqual(loaded?.privateKeyArmor, privateA, "the account's own record is the one read")
		XCTAssertEqual(loaded?.pgpKeyId, "keyA")
	}

	// MARK: - Clearing an account

	/// Clearing an account removes its own record and the plain residue whose owner names it.
	func testClearingAnAccountRemovesItsOwnPlainResidue() {
		XCTAssertTrue(BeamioChatPgpKeychain.save(record(privateA, publicA, keyId: "keyA", eoa: eoa)))
		seedPlain(owner: eoa, privateArmor: privateA)
		let plainBefore = plainItems()

		BeamioChatPgpKeychain.clear(eoa: eoa)

		XCTAssertNil(BeamioChatPgpKeychain.load(eoa: eoa), "the account's own record is gone")
		XCTAssertFalse(plainBefore.isEmpty, "the residue was seeded before the clear")
		XCTAssertNil(PgpKeychainFake.values()["userPgpPrivateArmor"], "the plain residue of the account is removed")
		XCTAssertNil(PgpKeychainFake.values()["recipientEoa"], "the plain owner item of the account is removed")
	}

	// MARK: - Clearing an account keeps another account's residue

	/// Clearing an account keeps a plain record that names another account, byte for byte.
	func testClearingAnAccountKeepsAnotherAccountsPlainResidue() {
		seedPlain(owner: otherEoa, privateArmor: privateA)
		let plainBefore = plainItems()

		BeamioChatPgpKeychain.clear(eoa: eoa)

		XCTAssertEqual(plainItems(), plainBefore, "the plain record of another account is kept byte for byte")
	}

	// MARK: - The migration checks before any write (kept as it is)

	private func runMigration(
		_ store: PgpMigrationTestSupport.MemoryStore,
		registered: String? = PgpMigrationTestSupport.key("A").publicArmor
	) -> BeamioPgpMigrationImport.Outcome {
		let env = PgpMigrationTestSupport.environment(
			store: store,
			crypto: PgpMigrationTestSupport.Crypto(),
			registeredArmor: registered,
			chainUnavailable: false,
			x19Approved: true,
			interrupt: nil
		)
		return BeamioPgpMigrationImport.runInternal(eoa: PgpMigrationTestSupport.eoa, workspace: BeamioChatPgpKeychain.defaultWorkspace, env: env)
	}

	/// An L whose private and public keys do not pair is refused before any write: L and the copy are left as they are.
	func testAnUnpairedLegacyRecordIsRefusedBeforeAnyWrite() throws {
		try PgpMigrationTestSupport.requireX19()
		let store = PgpMigrationTestSupport.MemoryStore()
		let a = PgpMigrationTestSupport.key("A")
		let b = PgpMigrationTestSupport.key("B")
		store.legacyRecords[PgpMigrationTestSupport.eoa] = PgpMigrationTestSupport.legacy(privateKey: a, publicKey: b)
		let before = PgpMigrationTestSupport.snapshot(store)

		XCTAssertEqual(runMigration(store).code, "fingerprint_mismatch")
		XCTAssertEqual(PgpMigrationTestSupport.snapshot(store), before, "L is unchanged and nothing is written")
		XCTAssertEqual(store.stagedWrites, 0)
		XCTAssertNil(store.stagedRecords[PgpMigrationTestSupport.account])
	}

	/// An L that names another account is refused before any write: nothing changes.
	func testLegacyRecordNamingAnotherAccountIsRefusedBeforeAnyWrite() throws {
		try PgpMigrationTestSupport.requireX19()
		let store = PgpMigrationTestSupport.MemoryStore()
		let a = PgpMigrationTestSupport.key("A")
		store.legacyRecords[PgpMigrationTestSupport.eoa] = PgpMigrationTestSupport.legacy(
			privateKey: a, publicKey: a, eoa: PgpMigrationTestSupport.otherEoa
		)
		let before = PgpMigrationTestSupport.snapshot(store)

		XCTAssertEqual(runMigration(store).code, "account_mismatch")
		XCTAssertEqual(PgpMigrationTestSupport.snapshot(store), before, "L is unchanged and nothing is written")
		XCTAssertEqual(store.stagedWrites, 0)
	}

	/// A chain that registers another key than L's is refused before any write: nothing changes.
	func testChainThatRegistersAnotherKeyIsRefusedBeforeAnyWrite() throws {
		try PgpMigrationTestSupport.requireX19()
		let store = PgpMigrationTestSupport.MemoryStore()
		let a = PgpMigrationTestSupport.key("A")
		store.legacyRecords[PgpMigrationTestSupport.eoa] = PgpMigrationTestSupport.legacy(privateKey: a, publicKey: a)
		let before = PgpMigrationTestSupport.snapshot(store)

		XCTAssertEqual(runMigration(store, registered: PgpMigrationTestSupport.key("B").publicArmor).code, "fingerprint_mismatch")
		XCTAssertEqual(PgpMigrationTestSupport.snapshot(store), before, "L is unchanged and nothing is written")
		XCTAssertEqual(store.stagedWrites, 0)
		XCTAssertNil(store.stagedRecords[PgpMigrationTestSupport.account])
	}
}
