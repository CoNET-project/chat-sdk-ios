import XCTest
@testable import ConetChatSDK

final class PGPRestoreCommandTestsIndependent: XCTestCase {
	private let account = "0x9858effd232b4033e47d90003d41ec34ecaeda94"

	final class MemoryKeyStore: BeamioChatWalletKeyStoring {
		var keys: [String: Data] = [:]
		var phases: [String: BeamioChatMigrationPhase] = [:]
		private(set) var writes = 0
		func write(eoa: String, key: Data) -> Bool {
			writes += 1
			keys[eoa.lowercased()] = key
			return true
		}
		func read(eoa: String) -> Data? { keys[eoa.lowercased()] }
		func enumerateKeyOwners() -> [String]? { Array(keys.keys) }
		func delete(eoa: String) { keys[eoa.lowercased()] = nil }
		// Since the mnemonic ownership rule (Y.163 items 31 and 32) the account check lists mnemonic items; this double holds each key's account as a valid one.
		func enumerateMnemonicCreations() -> [BeamioChatKeyCreation]? { enumerateKeyOwners()?.map { BeamioChatKeyCreation(owner: $0, created: nil) } }
		func mnemonicAccountState(owner: String) -> BeamioMnemonicAccountState { (enumerateKeyOwners() ?? []).contains { $0.lowercased() == owner.lowercased() } ? .valid : .absent }
		func migrationMarkerExists(eoa: String) -> Bool { migrationPhase(eoa: eoa) == .complete }
		func setMigrationMarker(eoa: String) -> Bool { setMigrationPhase(eoa: eoa, .complete) }
		func migrationPhase(eoa: String) -> BeamioChatMigrationPhase { phases[eoa.lowercased()] ?? .none }
		func setMigrationPhase(eoa: String, _ phase: BeamioChatMigrationPhase) -> Bool {
			phases[eoa.lowercased()] = phase == .none ? nil : phase
			return true
		}
	}

	private var savedStore: BeamioChatWalletKeyStoring!
	private var store: MemoryKeyStore!

	override func setUp() {
		super.setUp()
		store = MemoryKeyStore()
		savedStore = BeamioNativeWallet.keyStore
		BeamioNativeWallet.keyStore = store
		NativeAccountPointerIsolation.begin()
	}

	override func tearDown() {
		NativeAccountPointerIsolation.end()
		BeamioNativeWallet.keyStore = savedStore
		super.tearDown()
	}

	/// Acks and results are emitted on the main queue, some after a background read: run the main loop until one arrives.
	private func dispatch(_ body: [String: Any]) -> [[String: Any]] {
		var events: [[String: Any]] = []
		BeamioConetChatModule.handleCommand(body, emit: { event in
			events.append((event["event"] as? [String: Any]) ?? event)
		})
		let deadline = Date().addingTimeInterval(10)
		while events.isEmpty, Date() < deadline {
			RunLoop.main.run(until: Date().addingTimeInterval(0.05))
		}
		RunLoop.main.run(until: Date().addingTimeInterval(0.05))
		return events
	}

	private func command(_ type: String, reqId: String, extra: [String: Any] = [:]) -> [String: Any] {
		var body: [String: Any] = ["type": type, "reqId": reqId, "accountKey": account + ":default"]
		for (k, v) in extra { body[k] = v }
		return body
	}

	// No record on a device that never synced: not_ready. A record without a session: not_ready. Acks echo the string reqId.

	func testWithoutARecordTheCommandsAreNoKey() {
		for (type, id) in [("pgpRestoreEvaluate", "c3-c-05"), ("pgpIdentityCreate", "c3-c-24")] {
			let events = dispatch(command(type, reqId: id))
			XCTAssertEqual(events.count, 1, type)
			XCTAssertEqual(events.first?["reqId"] as? String, id, type)
			XCTAssertEqual(events.first?["error"] as? String, "not_ready", type)
		}
	}
}
