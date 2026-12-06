import CryptoKit
import XCTest
@testable import ConetChatSDK

/// The `storageLocked` group of `negative-tests-v1.json` (, to). A storage-derived Locked: the key record exists and
/// the native side cannot read it (the session is ready for the account). The family commands, the C4 function, `walletStatus` and the route
/// registration answer `not_ready`, once, before the parameters; `no_key` is only for a record that is confirmed absent; `locked` is for the passcode
/// lock. The registered digest is `86b836ef…aaef`. The test store reports the record as unreadable. Synthetic data only.
final class StorageLockedVectorTests: XCTestCase {
	/// A store whose record exists and cannot be read: `read` gives nothing, and the state says unreadable.
	private final class UnreadableStore: BeamioChatWalletKeyStoring {
		func enumerateKeyOwners() -> [String]? { nil }
		func write(eoa: String, key: Data) -> Bool { false }
		func read(eoa: String) -> Data? { nil }
		func delete(eoa: String) {}
		func migrationMarkerExists(eoa: String) -> Bool { false }
		func setMigrationMarker(eoa: String) -> Bool { true }
		func keyRecordState(eoa: String) -> BeamioChatWalletKeyRecordState { .unreadable }
	}

	private let account = PgpMigrationTestSupport.eoa

	private func vectorRoot() throws -> [String: Any] {
		guard let path = try VectorFileResolver.path("NEGATIVE_TESTS") else {
			throw XCTSkip("set NEGATIVE_TESTS to interface/protocol/negative-tests-v1.json")
		}
		let data = try Data(contentsOf: URL(fileURLWithPath: path))
		XCTAssertTrue(SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() == "86b836ef90586a665acfe1d935e5b3e10236a4cad07e7f93ef252ef4ef82aaef",
		              "the negative-tests file differs from the registered digest (the digest is not printed)")
		return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
	}

	/// G2 for the account, with the key record unreadable. Returns the restore closure.
	private func arrangeStorageLocked() -> () -> Void {
		let savedStore = BeamioNativeWallet.keyStore
		NativeAccountPointerIsolation.begin()
		BeamioNativeWallet.keyStore = UnreadableStore()
		BeamioConetChatSignBroker.setSignerEoa(account)
		BeamioConetChatModule.setNativeGateForTests(account: account, sessionReady: true)
		return {
			BeamioNativeWallet.keyStore = savedStore
			BeamioConetChatSignBroker.clearSigner()
			BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
			NativeAccountPointerIsolation.end()
		}
	}

	private func dispatch(_ body: [String: Any]) -> [[String: Any]] {
		var events: [[String: Any]] = []
		BeamioConetChatModule.handleCommand(body) { payload in
			if let event = payload["event"] as? [String: Any] { events.append(event) }
		}
		let drained = expectation(description: "main queue drained")
		DispatchQueue.main.async { drained.fulfill() }
		wait(for: [drained], timeout: 5)
		return events
	}

	/// T-133-C4: the native C4 function answers `not_ready` with no signature while the record is unreadable. `pgp_locked` is for the
	/// passcode lock only.
	func testTheC4FunctionAnswersNotReadyWhenTheRecordIsUnreadable() throws {
		let section = try vectorUnwrap { try vectorRoot()["storageLocked"] as? [String: Any] }
		let nativeOnly = try XCTUnwrap(section["nativeOnly"] as? [[String: Any]])
		XCTAssertEqual(nativeOnly.count, 1, "one native-only row")
		let savedStore = BeamioNativeWallet.keyStore
		BeamioNativeWallet.keyStore = UnreadableStore()
		defer { BeamioNativeWallet.keyStore = savedStore }
		let result = BeamioNativeWallet.pgpSign(eoa: account, purposeId: "chatEnvelope", sigType: 0x00, data: Data([1]))
		if case .success = result { XCTFail("C4 signed with an unreadable record") }
		XCTAssertEqual(result.failureRefusalCode, "not_ready", "T-133-C4: the refusal is not_ready, not pgp_locked")
	}
}

private extension Result where Success == Data, Failure == BeamioNativeWallet.Failure {
	/// The refusal code of a failed C4 call (nil when it signed or has no code).
	var failureRefusalCode: String? {
		if case .failure(let f) = self { return f.refusalCode }
		return nil
	}
}
