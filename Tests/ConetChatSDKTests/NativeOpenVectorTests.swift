import CryptoKit
import XCTest
@testable import ConetChatSDK

/// The page commands `nativeImportOpen`, `nativeRecoveryOpen` and `nativeAccountCreateOpen` (spec,): the 42 cases
/// of `native-open-vectors.v1.json` through the bridge entry point, with the host states and the key state (G0, G1, G2) of
/// each case.
/// The `recoveryResult` steps are the page's result, sent with `BeamioNativeRecovery.finish`. The Android-shell cases (N-09, N-26) are not run
/// here: 40 of the 42 cases execute. Reads NATIVE_OPEN_VECTORS when set, else the bundled copy; the file must be the pinned 49ceb083 (r2.5.19). No credential.
final class NativeOpenVectorTests: XCTestCase {
	private var savedStore: BeamioChatWalletKeyStoring?
	private let account = "0x9858effd232b4033e47d90003d41ec34ecaeda94"
	/// The completion of the binding query held in flight by a `queryStart` step.
	private var pendingQuery: ((BeamioAccountBindingLookup.Outcome) -> Void)?

	/// An in-memory key store for the key states G1 and G2 (the gate reads whether a record exists for the pointer account).
	final class OpenKeyStore: BeamioChatWalletKeyStoring {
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
		AdmittedCreationDevice.install()
		NativeAccountPointerIsolation.begin()
		savedStore = BeamioNativeWallet.keyStore
		BeamioNativeWallet.keyStore = OpenKeyStore()
		// The binding lookup is not under test here: it answers no binding (its own vectors cover it).
		BeamioAccountBindingLookup.override = { _ in .noBinding }
	}

	override func tearDown() {
		BeamioAccountBindingLookup.override = nil
		resetHosts()
		BeamioNativeWallet.keyStore = savedStore ?? BeamioPasscodeWalletStore.standard
		NativeAccountPointerIsolation.end()
		AdmittedCreationDevice.remove()
		super.tearDown()
	}

	private func resetHosts() {
		BeamioNativeRecovery.onRecoveryRequired = nil
		BeamioNativeAccountCreate.onCreateRequired = nil
		_ = BeamioNativeRecovery.finish(.cancelled)
	}

	/// G0: no record on the device. G1: a record, and the session has not run `init`. G2: a record, and `init` is done.
	private func applyKeyState(_ state: String?) {
		let store = BeamioNativeWallet.keyStore as? OpenKeyStore
		store?.keys = [:]
		BeamioNativeAccountPointer.clear()
		switch state {
		case "G1", "G2":
			store?.keys[account] = Data(repeating: 0x11, count: 32)
			BeamioNativeAccountPointer.set(account)
			BeamioConetChatModule.setNativeGateForTests(account: account, sessionReady: state == "G2")
		default:
			BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
		}
	}

	private func accountHostAnswer(_ state: String?) -> (() -> Bool)? {
		switch state {
		case "open": return { true }
		case "refuse": return { false }
		default: return nil
		}
	}

	/// The binding lookup's answer for the case: none is no binding, and the lookup is not under test here beyond it.
	private func bindingOverride(_ state: String?) -> (BeamioAccountBindingLookup.Account) -> BeamioAccountBindingLookup.Outcome {
		switch state {
		case "already_bound": return { _ in .alreadyBound }
		case "lookup_unavailable": return { _ in .unavailable("rpc") }
		default: return { _ in .noBinding }
		}
	}

	/// The recovery host's answer for the case: open answers true, refuse answers false, none leaves the host unset.
	private func hostAnswer(_ state: String?) -> ((String) -> Bool)? {
		switch state {
		case "open": return { _ in true }
		case "refuse": return { _ in false }
		default: return nil
		}
	}

	private func canonical(_ value: Any) -> String {
		let data = try! JSONSerialization.data(withJSONObject: value, options: [.sortedKeys])
		return String(data: data, encoding: .utf8)!
	}

	/// Collects the events of one case. The emit closure keeps the sink, not a local, so it outlives the call.
	final class Sink {
		var events: [[String: Any]] = []
	}

	/// Sends one command and waits until the sink holds `count` events (acks and results are posted on the main queue).
	private func send(_ body: [String: Any], count: Int, sink: Sink) {
		BeamioConetChatModule.handleCommand(body, emit: { event in
			sink.events.append((event["event"] as? [String: Any]) ?? event)
		})
		let deadline = Date().addingTimeInterval(5)
		while sink.events.count < count, Date() < deadline {
			RunLoop.main.run(until: Date().addingTimeInterval(0.02))
		}
	}
}
