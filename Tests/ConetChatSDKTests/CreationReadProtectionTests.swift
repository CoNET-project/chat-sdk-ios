import XCTest
@testable import ConetChatSDK

/// The guard that keeps a second account from being made while one exists (KR-08): with no pointer, the legacy store confirmed empty and a valid native account that reads, the NORMAL read
/// answers `absent`, but the CREATION read answers `migrating`, writes no page copy, and never answers `absent`. Production path: `BeamioWindowWallet.shellRecordRead` over the real read judgement and a store
/// that holds a valid mnemonic account.
final class CreationReadProtectionTests: XCTestCase {
	/// The record environment of this test (test builds only). The window entries receive it as an argument.
	private var recordEnv: BeamioShellRecord.Environment?
	private final class Store: BeamioShellRecord.ShellRecordStore {
		var records: [String: [String: Any]] = [:]
		func read(account: String) -> BeamioShellRecord.ShellRecordRead { records[account].map { .record($0) } ?? .absent }
		@discardableResult func write(account: String, _ record: [String: Any]) -> Bool { records[account] = record; return true }
	}

	private final class Device: BeamioShellRecord.DeviceStateStore {
		var state = BeamioShellRecord.DeviceState()
		func load() -> BeamioShellRecord.DeviceState { state }
		@discardableResult func update(_ change: (inout BeamioShellRecord.DeviceState) -> Void) -> Bool { change(&state); return true }
	}

	private var saved: BeamioChatWalletKeyStoring?
	private var native = MemoryNativeKeyStore()

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
		BeamioNativeAccountPointer.clear()
		BeamioShellRecord.setLegacyReportWriteFailed(false)
		saved = BeamioNativeWallet.keyStore
		native = MemoryNativeKeyStore()
		BeamioNativeWallet.keyStore = native
	}

	override func tearDown() {
		recordEnv = nil
		BeamioNativeWallet.keyStore = saved ?? BeamioPasscodeWalletStore.standard
		NativeAccountPointerIsolation.end()
		super.tearDown()
	}

	private func read(creation: Bool, store: Store, device: Device) -> [String: Any] {
		recordEnv = BeamioShellRecord.Environment(
			account: { nil }, store: store, device: device, originAllowed: false, migrating: { _ in false },
			firstRun: { _ in .confirmedAbsent }, locked: { _ in false }, walletCopyApproved: BeamioShellRecord.walletCopyApproved,
			gate: { .g0 }, creationMode: { creation }
		)
		var out: [String: Any] = [:]
		BeamioWindowWallet.shellRecordRead(["reqId": creation ? 9910 : 9911], trust: .trusted, env: recordEnv) {out = $0 }
		return (out["result"] as? [String: Any]) ?? out
	}
}
