import XCTest
@testable import ConetChatSDK

/// B-1: the shell-record empty-store answer. `absent` opens the write gate, so it is answered only when this device
/// holds no native wallet record for the account. With a native record present, an empty shell record is `error` (`account_record_missing`), and the
/// write gate stays closed. Synthetic values only.
final class ShellEmptyStoreGuardTests: XCTestCase {
	private final class Store: BeamioShellRecord.ShellRecordStore {
		var records: [String: [String: Any]] = [:]

		func read(account: String) -> BeamioShellRecord.ShellRecordRead {
			records[account].map { .record($0) } ?? .absent
		}

		@discardableResult
		func write(account: String, _ record: [String: Any]) -> Bool {
			records[account] = record
			return true
		}

		func hasAnyRecord() -> Bool { !records.isEmpty }
	}

	/// An in-memory key storage for the encrypted store.
	private final class KeysStore: BeamioShellRecord.KeyStorage {
		var keys: [String: Data] = [:]

		func readKey(account: String) -> BeamioShellRecord.KeyRead {
			keys[account].map { .found($0) } ?? .notFound
		}

		func writeKey(account: String, _ key: Data) -> Bool {
			keys[account] = key
			return true
		}
	}

	private final class Device: BeamioShellRecord.DeviceStateStore {
		var state = BeamioShellRecord.DeviceState()
		func load() -> BeamioShellRecord.DeviceState { state }
		@discardableResult func update(_ change: (inout BeamioShellRecord.DeviceState) -> Void) -> Bool { change(&state); return true }
	}

	private let account = "0x9858effd232b4033e47d90003d41ec34ecaeda94"
	private let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	private var savedKeyStore: BeamioChatWalletKeyStoring!
	private var keyStore = MemoryNativeKeyStore()
	private var device = Device()

	override func setUp() {
		NativeAccountPointerIsolation.begin()
		super.setUp()
		savedKeyStore = BeamioNativeWallet.keyStore
		keyStore = MemoryNativeKeyStore()
		device = Device()
		BeamioNativeWallet.keyStore = keyStore
		// The first-run state is process state: each test starts with none for the account.
		BeamioShellRecord.setFirstRunState(account, .notRun)
	}

	override func tearDown() {
		NativeAccountPointerIsolation.end()
		BeamioShellRecord.setFirstRunState(account, .notRun)
		BeamioNativeWallet.keyStore = savedKeyStore
		super.tearDown()
	}

	private func environment(accountPointer: Bool = true, firstRun: BeamioShellRecord.FirstRunState = .notRun) -> BeamioShellRecord.Environment {
		let pointer = accountPointer ? account : nil
		return BeamioShellRecord.Environment(
			account: { pointer },
			store: Store(),
			device: device,
			originAllowed: true,
			migrating: { _ in false },
			firstRun: { _ in firstRun },
			locked: { _ in false },
			walletCopyApproved: BeamioShellRecord.walletCopyApproved
		)
	}

	private func read(_ env: BeamioShellRecord.Environment) -> [String: Any] {
		BeamioShellRecord.answer(["type": "shellRecordRead", "reqId": "b1"], env: env)
	}

	/// The fixture key is not the account's key (it does not derive), so the key record is unreadable: the normal read answers needs_native_recovery.
	private func assertNeedsNativeRecovery(_ answer: [String: Any], file: StaticString = #filePath, line: UInt = #line) {
		XCTAssertEqual(answer["sub"] as? String, "needs_native_recovery", file: file, line: line)
	}

	/// A second synthetic phrase (BIP-39 entropy ff…ff) and the EOA the product derives from it: the record of another account.
	private let otherPhrase = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong"

	private func otherAccountEoa() -> String? {
		guard case .key(let key) = BeamioMnemonicDerivation.derive(phrase: otherPhrase) else { return nil }
		return BeamioNativeEthSigner.address(privateKey: key)?.lowercased()
	}

	private func putNativeRecord() {
		_ = keyStore.writeItem(.mnemonic, eoa: account, value: Data(phrase.utf8))
	}

	/// The environment with no account pointer and the store given.
	private func pointerEmptyEnvironment(store: BeamioShellRecord.ShellRecordStore, firstRun: BeamioShellRecord.FirstRunState = .notRun) -> BeamioShellRecord.Environment {
		BeamioShellRecord.Environment(
			account: { nil },
			store: store,
			device: device,
			originAllowed: true,
			migrating: { _ in false },
			firstRun: { _ in firstRun },
			locked: { _ in false },
			walletCopyApproved: BeamioShellRecord.walletCopyApproved
		)
	}
	/// A store whose enumeration of the page copies fails.
	private final class FailingStore: BeamioShellRecord.ShellRecordStore {
		func read(account: String) -> BeamioShellRecord.ShellRecordRead { .unreadable }
		@discardableResult func write(account: String, _ record: [String: Any]) -> Bool { false }
		func hasAnyRecord() -> Bool { true }
		func pageCopyEnumeration() -> BeamioShellRecord.PageCopyEnumeration { .failed }
	}
}
