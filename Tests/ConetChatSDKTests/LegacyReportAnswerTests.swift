import Foundation
import XCTest
@testable import ConetChatSDK

/// E9.11.29 r2 (LEG-1..4) and the fresh-install fix: the device state file beside the page copies is not a page copy, and an unreadable
/// legacy store answers a read `error legacy_store_unreadable` (§25.52K.3), never `absent` and never a new wallet. Synthetic values only.
final class LegacyReportAnswerTests: XCTestCase {
	private final class Device: BeamioShellRecord.DeviceStateStore {
		var state = BeamioShellRecord.DeviceState()
		func load() -> BeamioShellRecord.DeviceState { state }
		@discardableResult func update(_ change: (inout BeamioShellRecord.DeviceState) -> Void) -> Bool { change(&state); return true }
	}

	private final class Keys: BeamioShellRecord.KeyStorage {
		var keys: [String: Data] = [:]
		func readKey(account: String) -> BeamioShellRecord.KeyRead {
			keys[account].map { .found($0) } ?? .notFound
		}
		@discardableResult func writeKey(account: String, _ key: Data) -> Bool {
			keys[account] = key
			return true
		}
	}

	private final class EmptyStore: BeamioShellRecord.ShellRecordStore {
		func read(account: String) -> BeamioShellRecord.ShellRecordRead { .absent }
		@discardableResult func write(account: String, _ record: [String: Any]) -> Bool { false }
		func hasAnyRecord() -> Bool { false }
	}

	private var directory: URL?
	private var device = Device()
	private var savedKeyStore: BeamioChatWalletKeyStoring!
	private var keyStore = MemoryNativeKeyStore()

	override func setUp() {
		NativeAccountPointerIsolation.begin()
		super.setUp()
		savedKeyStore = BeamioNativeWallet.keyStore
		keyStore = MemoryNativeKeyStore()
		BeamioNativeWallet.keyStore = keyStore
		device = Device()
		directory = FileManager.default.temporaryDirectory.appendingPathComponent("leg-\(UUID().uuidString)", isDirectory: true)
		try? FileManager.default.createDirectory(at: directory!, withIntermediateDirectories: true)
	}

	override func tearDown() {
		BeamioNativeWallet.keyStore = savedKeyStore
		NativeAccountPointerIsolation.end()
		if let directory { try? FileManager.default.removeItem(at: directory) }
		super.tearDown()
	}

	private func productionShapedStore() -> BeamioShellRecord.EncryptedShellRecordStore {
		BeamioShellRecord.EncryptedShellRecordStore(directory: directory, keys: Keys())
	}

	private func environment(store: BeamioShellRecord.ShellRecordStore) -> BeamioShellRecord.Environment {
		BeamioShellRecord.Environment(
			account: { nil }, store: store, device: device, originAllowed: true,
			migrating: { _ in false }, firstRun: { _ in .notRun },
			locked: { _ in false }, walletCopyApproved: BeamioShellRecord.walletCopyApproved
		)
	}

	private func read(_ env: BeamioShellRecord.Environment) -> [String: Any] {
		BeamioShellRecord.answer(["type": "shellRecordRead", "reqId": "l1"], env: env)
	}

	/// The device state file of the device (135 bytes in production) sits in the page-copy directory.
	private func placeDeviceState() {
		guard let directory else { return }
		let state = Data(repeating: 0x7b, count: 135)
		try? state.write(to: directory.appendingPathComponent(BeamioShellRecord.deviceStateFileName))
	}
}
