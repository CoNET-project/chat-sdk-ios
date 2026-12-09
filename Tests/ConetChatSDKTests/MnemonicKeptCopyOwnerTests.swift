import Foundation
import XCTest
@testable import ConetChatSDK

/// A mnemonic record that is about to be overwritten is kept first, under a name that carries the owner of that record. The passcode store
/// applies its owner check to that name: a locked owner gets neither a copy nor an overwrite, and no account reader takes a copy for an
/// account. Synthetic accounts and phrases only.
final class MnemonicKeptCopyOwnerTests: SecurityFakeTestCase {
	private final class MemoryRecords: BeamioPasscodeRecordStoring {
		var data: [String: Data] = [:]
		func readRecord(eoa: String) -> Data? { data[eoa.lowercased()] }
		func enumerateRecordOwners() -> [String]? { Array(data.keys) }
		func writeRecord(eoa: String, _ value: Data) -> Bool { data[eoa.lowercased()] = value; return true }
		func deleteRecord(eoa: String) { data[eoa.lowercased()] = nil }
	}

	private var savedStore: BeamioChatWalletKeyStoring!
	private var savedPointer = ""
	private var savedVault: BeamioPasscodeVault?
	private var legacyService = ""
	private var legacy: BeamioChatWalletKeychainStore!
	private var spy: PasscodeRecordSpy!
	private var store: BeamioPasscodeWalletStore!
	private var records: MemoryRecords!
	private var reqId = 7100

	override func setUp() {
		super.setUp()
		savedStore = BeamioNativeWallet.keyStore
		savedPointer = BeamioNativeAccountPointer.get()
		savedVault = BeamioPasscodeSession.shared.vault
		BeamioPasscodeSession.shared.vault = nil
		legacyService = "com.beamio.test.kept-owner.\(UUID().uuidString.lowercased())"
		legacy = BeamioChatWalletKeychainStore(service: legacyService, mnemonicDirectory: ValidTestAccounts.makeTemporaryDirectory())
		spy = PasscodeRecordSpy()
		records = MemoryRecords()
		store = BeamioPasscodeWalletStore(records: spy, hardware: PasscodeMemHardware(), legacy: legacy, session: BeamioPasscodeSession.shared)
		BeamioNativeWallet.keyStore = store
	}

	override func tearDown() {
		// A valid sync starts the no-page session. `destroy` ends it, and the main queue is drained before the next test.
		BeamioConetChatModule.handleCommand(["type": "destroy", "reqId": 9999], emit: { _ in })
		BeamioFirstIdentityScheduler.resetForTests()
		let drained = expectation(description: "main queue drained after destroy")
		DispatchQueue.main.async { drained.fulfill() }
		wait(for: [drained], timeout: 5)
		SecurityFakeStore.failingReadsFrom.removeAll()
		BeamioPasscodeSession.shared.lockAll()
		BeamioCipherUnlock.clear()
		BeamioNativeWallet.keyStore = savedStore
		BeamioNativeAccountPointer.set(savedPointer)
		BeamioPasscodeSession.shared.vault = savedVault
		super.tearDown()
	}

	// MARK: - helpers

	/// A valid account: its phrase and the address the phrase derives.
	private func account(seed: UInt8) throws -> (phrase: String, eoa: String) {
		let entropy = [UInt8](repeating: seed, count: 16)
		let phrase = try XCTUnwrap(BeamioNativeAccountCreate.phrase(entropy: entropy))
		let derived = try XCTUnwrap(BeamioPwaWalletSync.derivedAccount(phrase: phrase))
		return (phrase, derived.eoa)
	}

	private func nextReqId() -> Int {
		reqId += 1
		return reqId
	}

	/// The full answer of a plaintext pwaWalletSync of `phrase`.
	private func syncPlainAnswer(_ phrase: String) -> [String: Any] {
		let seq = nextReqId()
		return BeamioPwaWalletSync.answer(["type": "pwaWalletSync", "reqId": seq, "seq": seq, "phrase": phrase, "trustedOrigin": true],
		                                  snapshotKnown: true, storageLocked: false)
	}

	/// The result of one nativeMnemonicPreread on a new epoch (it reads the store now).
	private func preread() -> [String: Any] {
		BeamioPwaPreread.advance(pending: false)
		let answer = BeamioPwaWalletSync.answer(["type": "nativeMnemonicPreread", "reqId": nextReqId(), "trustedOrigin": true],
		                                        snapshotKnown: true, storageLocked: false)
		return (answer["result"] as? [String: Any]) ?? [:]
	}

	private func code(_ result: [String: Any]) -> String? {
		result["code"] as? String
	}

	/// The names of the copies kept for `owner` (any digest).
	private func keptNames(of owner: String) -> [String] {
		let prefix = BeamioMnemonicSets.keptPrefix + owner.lowercased() + "."
		return (legacy.rawAccountNames() ?? []).filter { $0.hasPrefix(prefix) }
	}

	/// The copies kept for `owner` whose bytes are `bytes`.
	private func keptCopies(of owner: String, holding bytes: Data) -> [String] {
		keptNames(of: owner).filter { legacy.rawRead(account: $0) == .present(bytes) }
	}

	/// A copy name of `owner` in the current format, with a fixed digest.
	private func keptName(of owner: String, digest: String = String(repeating: "a", count: 32)) -> String {
		BeamioMnemonicSets.keptPrefix + owner.lowercased() + "." + digest
	}

	/// Locks `eoa`: a passcode record is set for it and no unlocked bundle is held, so its state is locked. Other accounts stay without a record.
	private func lock(_ eoa: String) {
		let record = BeamioPasscodeRecord(mode: "passcode", salt: Data(repeating: 1, count: 16), blob: Data(repeating: 2, count: 32))
		records.data[eoa.lowercased()] = (try? JSONEncoder().encode(record)) ?? Data()
		BeamioPasscodeSession.shared.vault = BeamioPasscodeVault(records: records, hardware: PasscodeMemHardware())
		BeamioPasscodeSession.shared.lockAll()
		XCTAssertTrue(BeamioPasscodeSession.shared.isLocked(eoa: eoa), "the account is locked")
	}

	// MARK: - a damaged set is kept under its owner and a valid sync is accepted

	func testAValidPlainSyncOverADamagedSetKeepsTheBytesUnderTheOwnerAndTheNewSetIsUsable() throws {
		let (phrase, eoa) = try account(seed: 0x31)
		XCTAssertEqual(syncPlainAnswer(phrase)["ok"] as? Bool, true, "the valid plaintext is written")
		XCTAssertEqual(code(preread()), "ok", "control: the valid set answers ok")
		let damaged = Data("damaged plain set".utf8)
		XCTAssertTrue(legacy.rawWrite(account: BeamioMnemonicSets.setName(eoa), bytes: damaged))
		XCTAssertEqual(code(preread()), "read_error", "a damaged set is read_error, not confirmed_missing")

		let later = syncPlainAnswer(phrase)
		XCTAssertEqual(later["ok"] as? Bool, true, "the valid sync over the damaged set is accepted: \(later)")
		let copy = try XCTUnwrap(keptNames(of: eoa).first, "the damaged bytes are kept under the owner's name")
		XCTAssertEqual(keptNames(of: eoa).count, 1, "exactly one copy is kept")
		XCTAssertEqual(legacy.rawRead(account: copy), .present(damaged), "the kept bytes read back unchanged")
		XCTAssertEqual(store.rawRead(account: copy), .present(damaged), "the owner, unlocked, reads its own copy through the store")
		XCTAssertEqual(code(preread()), "ok", "after the sync the current record is ok")
		guard case .phrase(let read) = BeamioMnemonicSets.readSet(store: store, eoa: eoa) else {
			return XCTFail("the new set is readable")
		}
		XCTAssertEqual(read, BeamioPwaWalletSync.normalized(phrase), "the new set holds the synced phrase")
	}

	func testARepeatedSyncDoesNotKeepAnotherCopy() throws {
		let (phrase, eoa) = try account(seed: 0x32)
		XCTAssertEqual(syncPlainAnswer(phrase)["ok"] as? Bool, true)
		let damaged = Data("damaged for a repeated sync".utf8)
		XCTAssertTrue(legacy.rawWrite(account: BeamioMnemonicSets.setName(eoa), bytes: damaged))
		XCTAssertEqual(syncPlainAnswer(phrase)["ok"] as? Bool, true)
		XCTAssertEqual(syncPlainAnswer(phrase)["ok"] as? Bool, true, "the same phrase is accepted again")
		XCTAssertEqual(keptNames(of: eoa).count, 1, "the second sync keeps nothing new")
	}

	func testAnOldFormatCopyIsLeftUntouchedByANewOverwrite() throws {
		let (phrase, eoa) = try account(seed: 0x33)
		XCTAssertEqual(syncPlainAnswer(phrase)["ok"] as? Bool, true)
		let old = BeamioMnemonicSets.keptPrefix + String(repeating: "b", count: 32)
		let oldBytes = Data("copy written by an earlier build".utf8)
		XCTAssertTrue(legacy.rawWrite(account: old, bytes: oldBytes))
		let damaged = Data("damaged plain set beside an old copy".utf8)
		XCTAssertTrue(legacy.rawWrite(account: BeamioMnemonicSets.setName(eoa), bytes: damaged))
		XCTAssertEqual(syncPlainAnswer(phrase)["ok"] as? Bool, true)
		XCTAssertEqual(legacy.rawRead(account: old), .present(oldBytes), "the earlier copy is neither changed nor deleted")
		XCTAssertEqual(keptCopies(of: eoa, holding: damaged).count, 1, "the new copy is kept under the owner's name")
		let copy = try XCTUnwrap(keptNames(of: eoa).first)
		XCTAssertFalse(store.rawDelete(account: copy), "a kept copy is not deleted through the store")
		XCTAssertEqual(legacy.rawRead(account: copy), .present(damaged), "the kept copy stays")
	}

	// MARK: - the keep step

	func testKeepingTheSameBytesTwiceWritesOneCopy() throws {
		let (_, eoa) = try account(seed: 0x34)
		let name = BeamioMnemonicSets.setName(eoa)
		let bytes = Data("bytes for the keep step".utf8)
		XCTAssertTrue(legacy.rawWrite(account: name, bytes: bytes))
		XCTAssertTrue(BeamioMnemonicSets.keepBeforeOverwrite(name: name, bytes: bytes, owner: eoa, store: store))
		XCTAssertTrue(BeamioMnemonicSets.keepBeforeOverwrite(name: name, bytes: bytes, owner: eoa, store: store), "the same copy is already there")
		XCTAssertEqual(keptNames(of: eoa).count, 1)
	}

	func testAKeptCopyHoldingOtherBytesIsNotReplaced() throws {
		let (_, eoa) = try account(seed: 0x35)
		let name = BeamioMnemonicSets.setName(eoa)
		let bytes = Data("bytes for a copy that is changed".utf8)
		XCTAssertTrue(legacy.rawWrite(account: name, bytes: bytes))
		XCTAssertTrue(BeamioMnemonicSets.keepBeforeOverwrite(name: name, bytes: bytes, owner: eoa, store: store))
		let copy = try XCTUnwrap(keptNames(of: eoa).first)
		let other = Data("other bytes under the same name".utf8)
		XCTAssertTrue(legacy.rawWrite(account: copy, bytes: other))
		XCTAssertFalse(BeamioMnemonicSets.keepBeforeOverwrite(name: name, bytes: bytes, owner: eoa, store: store),
		               "a copy of the same name with other bytes is not kept")
		XCTAssertEqual(legacy.rawRead(account: copy), .present(other), "the other bytes stay")
	}

	// MARK: - locked owners and other accounts' names

	func testACopyCannotBeWrittenOrOverwrittenWhileItsOwnerIsLocked() throws {
		let (phrase, eoa) = try account(seed: 0x36)
		XCTAssertEqual(syncPlainAnswer(phrase)["ok"] as? Bool, true)
		let damaged = Data("damaged while the owner is locked".utf8)
		XCTAssertTrue(legacy.rawWrite(account: BeamioMnemonicSets.setName(eoa), bytes: damaged))
		lock(eoa)
		XCTAssertFalse(store.rawWrite(account: keptName(of: eoa), bytes: damaged), "a copy under a locked owner's name is not written")
		XCTAssertFalse(BeamioMnemonicSets.keepBeforeOverwrite(name: BeamioMnemonicSets.setName(eoa), bytes: damaged, owner: eoa, store: store),
		               "the keep step refuses")
		XCTAssertEqual(BeamioMnemonicSets.save(phrase: phrase, store: store, utc: "2026-12-06T16:00:00Z"), .failed("storage_write"),
		               "the overwrite is refused")
		XCTAssertEqual(legacy.rawRead(account: BeamioMnemonicSets.setName(eoa)), .present(damaged), "the damaged bytes stay")
		XCTAssertTrue(keptNames(of: eoa).isEmpty, "no copy is written for the locked owner")
	}

	/// A damaged set whose copy name already holds other bytes cannot be kept; the save still writes the set (the envelope rule).
	func testADamagedSetIsWrittenWhenItsCopyNameHoldsOtherBytes() throws {
		let (phrase, eoa) = try account(seed: 0x3A)
		XCTAssertEqual(syncPlainAnswer(phrase)["ok"] as? Bool, true)
		let name = BeamioMnemonicSets.setName(eoa)
		let damaged = Data("damaged set with a kept copy of other bytes".utf8)
		XCTAssertTrue(legacy.rawWrite(account: name, bytes: damaged))
		XCTAssertTrue(BeamioMnemonicSets.keepBeforeOverwrite(name: name, bytes: damaged, owner: eoa, store: store))
		let copy = try XCTUnwrap(keptNames(of: eoa).first)
		XCTAssertTrue(legacy.rawWrite(account: copy, bytes: Data("other bytes under the copy name".utf8)))
		XCTAssertFalse(BeamioMnemonicSets.keepBeforeOverwrite(name: name, bytes: damaged, owner: eoa, store: store))
		XCTAssertEqual(BeamioMnemonicSets.save(phrase: phrase, store: store, utc: "2026-12-06T16:00:00Z"), .updated,
		               "a copy that cannot be kept does not refuse the write")
		XCTAssertNotEqual(legacy.rawRead(account: name), .present(damaged), "the write replaces the damaged set")
		XCTAssertEqual(BeamioMnemonicSets.save(phrase: phrase, store: store, utc: "2026-12-06T16:00:00Z"), .idempotent,
		               "the second save writes nothing")
	}

	func testACopyNamedForALockedAccountCannotBeBorrowedByAnotherAccount() throws {
		let (_, locked) = try account(seed: 0x37)
		let (_, other) = try account(seed: 0x38)
		lock(locked)
		let bytes = Data("copy of a locked account".utf8)
		XCTAssertFalse(store.rawWrite(account: keptName(of: locked), bytes: bytes), "a copy named for a locked account is refused")
		XCTAssertTrue(store.rawWrite(account: keptName(of: other), bytes: bytes), "a copy named for an account without a lock is written")
		XCTAssertEqual(legacy.rawRead(account: keptName(of: other)), .present(bytes))
	}

	func testACopyOfALockedAccountIsNotReadThroughTheStore() throws {
		let (phrase, eoa) = try account(seed: 0x39)
		XCTAssertEqual(syncPlainAnswer(phrase)["ok"] as? Bool, true)
		let bytes = Data("copy kept before the lock".utf8)
		XCTAssertTrue(legacy.rawWrite(account: keptName(of: eoa), bytes: bytes))
		lock(eoa)
		XCTAssertEqual(store.rawRead(account: keptName(of: eoa)), .unreadable, "a locked owner's copy is unreadable, not present")
	}

	func testMalformedCopyNamesAreRefusedWithoutAnOwner() {
		let bytes = Data("copy".utf8)
		let owner = "0x" + String(repeating: "1", count: 40)
		XCTAssertFalse(store.rawWrite(account: BeamioMnemonicSets.keptPrefix + String(repeating: "c", count: 32), bytes: bytes),
		               "an old-format name has no owner")
		XCTAssertFalse(store.rawWrite(account: BeamioMnemonicSets.keptPrefix + "0x1234." + String(repeating: "c", count: 32), bytes: bytes),
		               "a name whose owner is not an address is refused")
		XCTAssertFalse(store.rawWrite(account: BeamioMnemonicSets.keptPrefix + owner + "." + String(repeating: "C", count: 32), bytes: bytes),
		               "a name whose digest is not lower-case hex is refused")
		XCTAssertFalse(store.rawWrite(account: BeamioMnemonicSets.keptPrefix + owner + "." + String(repeating: "c", count: 32) + ".x", bytes: bytes),
		               "a name with an extra segment is refused")
	}

	// MARK: - the owner of a copy name

	func testTheOwnerOfACopyNameIsTheAccountItNames() {
		let owner = "0x" + String(repeating: "a", count: 40)
		XCTAssertEqual(BeamioMnemonicSets.keptOwner(inAccount: keptName(of: owner)), owner)
	}

	func testAnOldFormatCopyNameHasNoOwner() {
		XCTAssertNil(BeamioMnemonicSets.keptOwner(inAccount: BeamioMnemonicSets.keptPrefix + String(repeating: "a", count: 32)),
		             "the digest of an old-format name is not an owner")
	}

	func testAMalformedCopyNameHasNoOwner() {
		let owner = "0x" + String(repeating: "a", count: 40)
		XCTAssertNil(BeamioMnemonicSets.keptOwner(inAccount: BeamioMnemonicSets.keptPrefix + "0x12." + String(repeating: "a", count: 32)))
		XCTAssertNil(BeamioMnemonicSets.keptOwner(inAccount: BeamioMnemonicSets.keptPrefix + owner + "." + String(repeating: "A", count: 32)))
		XCTAssertNil(BeamioMnemonicSets.keptOwner(inAccount: BeamioMnemonicSets.keptPrefix + owner + "." + String(repeating: "a", count: 31)))
		XCTAssertNil(BeamioMnemonicSets.keptOwner(inAccount: BeamioMnemonicSets.keptPrefix + "." + String(repeating: "a", count: 32)))
		XCTAssertNil(BeamioMnemonicSets.keptOwner(inAccount: BeamioMnemonicSets.setPrefix + owner))
	}

	// MARK: - no account reader takes a copy for an account

	func testACopyNamedForAnAccountWithNoRecordIsSeenByNoReader() throws {
		let (phrase, eoa) = try account(seed: 0x3a)
		let (_, ghost) = try account(seed: 0x3b)
		XCTAssertEqual(syncPlainAnswer(phrase)["ok"] as? Bool, true)
		let inventoryBefore = BeamioNativeMnemonicInventory.read(store: store).accounts
		let creationsBefore = store.enumerateMnemonicCreations()?.map { $0.owner }
		let ownersBefore = store.enumerateKeyOwners()
		let before = preread()
		XCTAssertEqual(code(before), "ok", "control: the account with a set answers ok")

		XCTAssertTrue(store.rawWrite(account: keptName(of: ghost), bytes: Data("copy of an account with no record".utf8)),
		              "the copy is written under the name of its owner")

		let after = preread()
		XCTAssertEqual(code(after), "ok", "the preread still answers for the current record")
		XCTAssertEqual(after["mnemonic"] as? String, before["mnemonic"] as? String, "the preread does not answer with the copy")
		XCTAssertEqual(after["mnemonic"] as? String, phrase)
		XCTAssertEqual(BeamioNativeMnemonicInventory.read(store: store).accounts, inventoryBefore, "the account selection lists the same accounts")
		XCTAssertFalse(BeamioNativeMnemonicInventory.read(store: store).accounts.contains { $0.eoa == ghost })
		XCTAssertEqual(store.enumerateMnemonicCreations()?.map { $0.owner }, creationsBefore, "the mnemonic listing is unchanged")
		XCTAssertEqual(store.enumerateKeyOwners(), ownersBefore, "the key owners are unchanged")
		guard case .absent = BeamioMnemonicSets.readSet(store: store, eoa: ghost) else {
			return XCTFail("the account with no record has no set")
		}
		XCTAssertNotEqual(BeamioMnemonicSets.orphanVersionsBlock(store: store), true, "a copy is not an orphan version")
		XCTAssertFalse(BeamioResidueProbe.hasResidue(in: [keptName(of: ghost)], prefixes: ["mnemonic:", "commit:", "intent:"]),
		               "a copy is not a residue")
		XCTAssertNil(BeamioMnemonicSets.setOwner(inAccount: keptName(of: ghost)), "a copy is not a set item")
		XCTAssertNil(BeamioMnemonicSets.cipherVersionOwner(inAccount: keptName(of: ghost)), "a copy is not a cipher version")
		XCTAssertEqual(keptNames(of: eoa).count, 0, "the account with the set has no copy")
	}
}
