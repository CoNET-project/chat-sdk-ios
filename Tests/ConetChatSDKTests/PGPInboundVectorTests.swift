import XCTest
@testable import ConetChatSDK

/// Group A of `pgp-bridge-command-vectors.v1.json` (spec, T-210 to T-212) through the bridge entry point, with the
/// native decrypt and the synthetic key P-1 (from `pgp-restore-acceptance-vectors.v1.json`). Runs only where the X-19
/// framework is linked (iOS builds with Vendor/X19.xcframework); skipped without the two vector paths:
/// PGP_BRIDGE_VECTORS=<pgp-bridge-command-vectors.v1.json> PGP_RESTORE_VECTORS=<pgp-restore-acceptance-vectors.v1.json>
/// Synthetic values only. The key is read from the vector file at run time and is not printed.
final class PGPInboundVectorTests: XCTestCase {
	private var savedStore: BeamioChatWalletKeyStoring!
	private var store: PGPInboundTestStore!

	final class PGPInboundTestStore: BeamioChatWalletKeyStoring {
		var keys: [String: Data] = [:]
		var phases: [String: BeamioChatMigrationPhase] = [:]
		func write(eoa: String, key: Data) -> Bool { keys[eoa.lowercased()] = key; return true }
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

	override func setUp() {
		super.setUp()
		BeamioChatPgpKeychain.memory = BeamioChatPgpKeychain.MemoryRecords()
		store = PGPInboundTestStore()
		savedStore = BeamioNativeWallet.keyStore
		BeamioNativeWallet.keyStore = store
		NativeAccountPointerIsolation.begin()
		BeamioConetChatSignBroker.clearSigner()
	}

	override func tearDown() {
		NativeAccountPointerIsolation.end()
		BeamioNativeWallet.keyStore = savedStore
		BeamioChatPgpKeychain.memory = nil
		BeamioConetChatSignBroker.clearSigner()
		super.tearDown()
	}

	private func json(_ env: String) throws -> [String: Any] {
		let path = try XCTUnwrap(try VectorFileResolver.path(env), "set \(env)")
		let data = try Data(contentsOf: URL(fileURLWithPath: path))
		return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
	}

	private func dispatch(_ body: [String: Any]) -> [[String: Any]] {
		var events: [[String: Any]] = []
		BeamioConetChatModule.handleCommand(body, emit: { event in
			events.append((event["event"] as? [String: Any]) ?? event)
		})
		let drained = expectation(description: "main queue drained")
		DispatchQueue.main.async { drained.fulfill() }
		wait(for: [drained], timeout: 10)
		return events
	}

	/// The P-1 key as the account's PGP record, the account's wallet key present, and the gate set by the case's gate.
	private func arrange(gate: String, account: String, privateArmor: String) {
		BeamioChatPgpKeychain.memory = BeamioChatPgpKeychain.MemoryRecords()
		store.keys = [:]
		switch gate {
		case "G0":
			BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
		case "G1":
			XCTAssertTrue(store.write(eoa: account, key: Data(repeating: 0x33, count: 32)))
			BeamioConetChatModule.setNativeGateForTests(account: account, sessionReady: false)
		default:
			XCTAssertTrue(store.write(eoa: account, key: Data(repeating: 0x33, count: 32)))
			XCTAssertTrue(BeamioChatPgpKeychain.save(BeamioChatPgpKeychain.Secrets(
				privateKeyArmor: privateArmor, publicKeyArmor: privateArmor, pgpKeyId: "syn-p1",
				routePublicKeyArmor: "", entryDomains: [], siNodes: [], mailboxIp: "", eoa: account
			)))
			BeamioConetChatModule.setNativeGateForTests(account: account, sessionReady: true)
		}
	}
}
