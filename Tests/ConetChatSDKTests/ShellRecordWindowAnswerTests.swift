import XCTest
@testable import ConetChatSDK

/// 第 8 項 with: the window entries `BeamioWindowWallet.shellRecordRead` and `shellRecordWrite` answer the
/// split of. Status answers (`absent`, `migrating`, `too_large`) and storage errors (`storage_locked`, `record_unreadable`) are
/// `ok:true` with `result.code` (`error` plus `result.sub` for the storage errors). Envelope failures are `ok:false` with `error`.
/// The production environment is replaced by an environment passed to the window entries (`env:`, test builds only); nothing reaches the Keychain.
/// Synthetic data only.
final class ShellRecordWindowAnswerTests: XCTestCase {
	/// The record environment of this test (test builds only). The window entries receive it as an argument.
	private var recordEnv: BeamioShellRecord.Environment?
	private final class Store: BeamioShellRecord.ShellRecordStore {
		var records: [String: [String: Any]] = [:]
		var unreadable = false

		func read(account: String) -> BeamioShellRecord.ShellRecordRead {
			if unreadable { return .unreadable }
			return records[account].map { .record($0) } ?? .absent
		}

		@discardableResult
		func write(account: String, _ record: [String: Any]) -> Bool {
			records[account] = record
			return true
		}
	}

	private final class Device: BeamioShellRecord.DeviceStateStore {
		var state = BeamioShellRecord.DeviceState()
		func load() -> BeamioShellRecord.DeviceState { state }
		@discardableResult func update(_ change: (inout BeamioShellRecord.DeviceState) -> Void) -> Bool { change(&state); return true }
	}

	private let account = PgpMigrationTestSupport.eoa
	private var store = Store()
	private var savedNativeStore: BeamioChatWalletKeyStoring?

	override func setUp() {
		NativeAccountPointerIsolation.begin()
		super.setUp()
		store = Store()
		savedNativeStore = BeamioNativeWallet.keyStore
		BeamioNativeWallet.keyStore = MemoryNativeKeyStore()
	}

	override func tearDown() {
		NativeAccountPointerIsolation.end()
		recordEnv = nil
		BeamioNativeWallet.keyStore = savedNativeStore ?? BeamioPasscodeWalletStore.standard
		super.tearDown()
	}

	/// The record environment for the window entries: the account is established (`confirmedAbsent`), the store is locked or migrating as the
	/// test says. The origin inside the entries is the shell's `trusted`, so the environment's own origin flag is irrelevant here.
	private func install(locked: Bool = false, migrating: Bool = false) {
		let device = Device()
		device.state.legacyConfirmedAbsent = true
		recordEnv = BeamioShellRecord.Environment(
			account: { self.account },
			store: store,
			device: device,
			originAllowed: false,
			migrating: { _ in migrating },
			firstRun: { _ in .confirmedAbsent },
			locked: { _ in locked },
			walletCopyApproved: BeamioShellRecord.walletCopyApproved
		)
	}

	/// One answer of the window entry. The entries answer synchronously.
	private func windowRead(_ body: [String: Any]) -> [String: Any] {
		var out: [String: Any] = [:]
		BeamioWindowWallet.shellRecordRead(body, trust: .trusted, env: recordEnv) {out = $0 }
		return out
	}

	private func windowWrite(_ body: [String: Any]) -> [String: Any] {
		var out: [String: Any] = [:]
		BeamioWindowWallet.shellRecordWrite(body, trust: .trusted, env: recordEnv) {out = $0 }
		return out
	}
}
