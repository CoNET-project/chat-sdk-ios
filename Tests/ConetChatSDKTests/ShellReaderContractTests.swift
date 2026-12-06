import XCTest
@testable import ConetChatSDK

/// The reader contract of the shell: at start the reader reports `found`, `absent` or `unreadable` through the
/// device-level entry (`reportLegacyStore`), before the WebView. One case for each report. The native key store is an empty memory store: the simulator has
/// no Keychain entitlement, and a Keychain that cannot answer is fail closed (any key record counts).
final class ShellReaderContractTests: XCTestCase {
	private final class Device: BeamioShellRecord.DeviceStateStore {
		var state = BeamioShellRecord.DeviceState()
		func load() -> BeamioShellRecord.DeviceState { state }
		@discardableResult func update(_ change: (inout BeamioShellRecord.DeviceState) -> Void) -> Bool { change(&state); return true }
	}

	private final class Store: BeamioShellRecord.ShellRecordStore {
		var records: [String: [String: Any]] = [:]
		func read(account: String) -> BeamioShellRecord.ShellRecordRead {
			records[account].map { .record($0) } ?? .absent
		}
		@discardableResult func write(account: String, _ record: [String: Any]) -> Bool {
			records[account] = record
			return true
		}
		func hasAnyRecord() -> Bool { !records.isEmpty }
	}

	private var device: Device!
	private var savedKeyStore: BeamioChatWalletKeyStoring!

	override func setUp() {
		NativeAccountPointerIsolation.begin()
		super.setUp()
		device = Device()
		savedKeyStore = BeamioNativeWallet.keyStore
		BeamioNativeWallet.keyStore = MemoryNativeKeyStore()
	}

	override func tearDown() {
		NativeAccountPointerIsolation.end()
		BeamioNativeWallet.keyStore = savedKeyStore
		super.tearDown()
	}

	/// A read with no account known, no pointer and no key: the answer that the reported state gives.
	private func read(_ store: Store) -> [String: Any] {
		let env = BeamioShellRecord.Environment(
			account: { nil },
			store: store,
			device: device,
			originAllowed: true,
			migrating: { _ in false },
			firstRun: { _ in .notRun },
			locked: { _ in false },
			walletCopyApproved: BeamioShellRecord.walletCopyApproved
		)
		return BeamioShellRecord.answer(["type": "shellRecordRead", "reqId": "r"], env: env)
	}
}
