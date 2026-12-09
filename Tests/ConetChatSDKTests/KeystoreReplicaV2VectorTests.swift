import XCTest
@testable import ConetChatSDK

/// keystore-replica-vectors.v2.1 (KR-01..KR-08; v227 section 247.2, v228/v229; KR-02, KR-04 and KR-08 were changed in the product; KR-05 is the PWA baseline error legacy_store_unreadable (v2.1)): each state of the file is built on the production read path (the shell record read in the normal and in the creation mode,
/// and the replica builder). The file's states are synthetic: `readable` is read as a valid mnemonic account (the only account since Y.163 items 31 and 32), `key_only_orphan` as a key with no mnemonic.
/// The expected words map: read `absent` / `migrating` / `error:<sub>`; `create_write` is the creation-mode read: `allowed` and `allowed_append_only` answer absent (the page may create, appending only),
/// `migrating` answers migrating; `replica` is `ok_same_eoa` (the replica builder answers ok with the account's EOA) or `not_applied` (no page copy was written).
final class KeystoreReplicaV2VectorTests: XCTestCase {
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

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
		BeamioNativeAccountPointer.clear()
		BeamioShellRecord.setLegacyReportWriteFailed(false)
		saved = BeamioNativeWallet.keyStore
	}

	override func tearDown() {
		recordEnv = nil
		BeamioNativeWallet.keyStore = saved ?? BeamioPasscodeWalletStore.standard
		NativeAccountPointerIsolation.end()
		super.tearDown()
	}

	private func environment(store: Store, device: Device, account: String?, creation: Bool) -> BeamioShellRecord.Environment {
		BeamioShellRecord.Environment(
			account: { account }, store: store, device: device, originAllowed: false, migrating: { _ in false },
			firstRun: { _ in .confirmedAbsent }, locked: { _ in false }, walletCopyApproved: BeamioShellRecord.walletCopyApproved,
			gate: { account == nil ? .g0 : .g2 }, creationMode: { creation }
		)
	}

	private func word(_ answer: [String: Any]) -> String {
		let result = (answer["result"] as? [String: Any]) ?? answer
		let code = result["code"] as? String ?? (answer["error"] as? String ?? "?")
		return code == "error" ? "error:" + (result["sub"] as? String ?? "?") : code
	}

	private func read(_ env: BeamioShellRecord.Environment, _ reqId: Int) -> String {
		recordEnv = env
		var out: [String: Any] = [:]
		BeamioWindowWallet.shellRecordRead(["reqId": reqId], trust: .trusted, env: recordEnv) {out = $0 }
		return word(out)
	}

	/// KR-04 `create_write`: the page write inside a creation transaction, for the pending account, in the state of the file.
	private func creationWrite(store: Store, device: Device, account: String, _ reqId: Int) -> String {
		var env = environment(store: store, device: device, account: account, creation: true)
		env.creationTransaction = { _ in true }
		env.originAllowed = true
		recordEnv = env
		let answer = BeamioShellRecord.answer(["type": "shellRecordWrite", "reqId": reqId, "record": ["rev": 0, "schemaVersion": 1]], env: env, nativeWrite: false)
		return word(answer)
	}
}
