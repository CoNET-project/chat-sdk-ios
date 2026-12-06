import XCTest
import CryptoKit
@testable import ConetChatSDK

final class ShellRecordWritePgpRefusalTestsIndependent: XCTestCase {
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

	private let eoa = "0x5e5e000000000000000000000000000000000002"

	private func environment(origin: Bool = true, store: Store = Store()) -> BeamioShellRecord.Environment {
		BeamioShellRecord.Environment(
			account: { self.eoa }, store: store, device: Device(), originAllowed: origin,
			migrating: { _ in false }, firstRun: { _ in .confirmedAbsent }, locked: { _ in false },
			walletCopyApproved: BeamioShellRecord.walletCopyApproved, gate: { .g2 }
		)
	}

	private func write(_ record: [String: Any], reqId: String, env: BeamioShellRecord.Environment) -> [String: Any] {
		BeamioShellRecord.ackEnvelope(for: BeamioShellRecord.answer(["type": "shellRecordWrite", "reqId": reqId, "record": record], env: env))
	}

	private func assertRefusedWithoutEcho(_ ack: [String: Any], reqId: String, error: String, file: StaticString = #filePath, line: UInt = #line) {
		XCTAssertEqual(ack["ok"] as? Bool, false, file: file, line: line)
		XCTAssertEqual(ack["error"] as? String, error, file: file, line: line)
		XCTAssertEqual(ack["reqId"] as? String, reqId, file: file, line: line)
		XCTAssertEqual(Set(ack.keys), ["type", "reqId", "ok", "error"], "no record, field name, value or path is echoed", file: file, line: line)
	}

	func testTheFourCasesOfThePgpPrivateRefusalVector() throws {
		let data = try BundledVectorFile.data(resource: "shellrecordwrite-pgp-private-refusal.v1")
		let root = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
		XCTAssertEqual((root["cases"] as? [[String: Any]])?.count, 4)
		// the vector's placeholders are replaced by synthetic values here; the file itself holds none
		let armor = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nsynthetic\n-----END PGP PRIVATE KEY BLOCK-----"
		// SWP-01: the forbidden field name
		assertRefusedWithoutEcho(write(["profiles": [["keyID": eoa, "pgpPrivateKeyArmored": armor]]], reqId: "r-0001", env: environment()), reqId: "r-0001", error: "pgp_private_in_payload")
		// SWP-02: the header alone, in an ordinary string; the path is not returned
		assertRefusedWithoutEcho(write(["note": "x " + armor], reqId: "r-0002", env: environment()), reqId: "r-0002", error: "pgp_private_in_payload")
		// SWP-03: the origin comes first and is answered once
		assertRefusedWithoutEcho(write(["pgpPrivateKeyArmored": armor], reqId: "r-0003", env: environment(origin: false)), reqId: "r-0003", error: "origin_refused")
		// SWP-04: a clean write is ok:true, code ok, rev next (the SDK keeps rev inside the record)
		let store = Store()
		store.records[eoa] = ["rev": 3, "schemaVersion": 1, "profiles": [["keyID": eoa]]]
		let ok = write(["rev": 3, "schemaVersion": 1, "profiles": [["keyID": eoa]]], reqId: "r-0004", env: environment(store: store))
		XCTAssertEqual(ok["ok"] as? Bool, true)
		XCTAssertEqual((ok["result"] as? [String: Any])?["code"] as? String, "ok")
		XCTAssertEqual((ok["result"] as? [String: Any])?["rev"] as? Int, 4)
	}

	func testAPrivateKeyWithoutRevIsStillRefusedAsAPrivateKey() {
		let armor = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nsynthetic\n-----END PGP PRIVATE KEY BLOCK-----"
		assertRefusedWithoutEcho(write(["note": armor], reqId: "r-0005", env: environment()), reqId: "r-0005", error: "pgp_private_in_payload")
	}

	func testWriteStatusAnswersAreResults() {
		// a stale rev: conflict inside result with currentRev
		let store = Store()
		store.records[eoa] = ["rev": 5, "schemaVersion": 1, "profiles": [["keyID": eoa]]]
		let conflict = write(["rev": 3, "schemaVersion": 1, "profiles": [["keyID": eoa]]], reqId: "r-0006", env: environment(store: store))
		XCTAssertEqual(conflict["ok"] as? Bool, true)
		XCTAssertEqual((conflict["result"] as? [String: Any])?["code"] as? String, "conflict")
		XCTAssertEqual((conflict["result"] as? [String: Any])?["currentRev"] as? Int, 5)
	}

	func testTheRecordCommandsRefuseEveryUntrustedSourceAsOriginRefused() {
		for trust in [WindowTrust.originRefused, .notTrusted] {
			for command in ["shellRecordRead", "shellRecordWrite"] {
				var events: [[String: Any]] = []
				let body: [String: Any] = ["reqId": "r-9"]
				if command == "shellRecordRead" { BeamioWindowWallet.shellRecordRead(body, trust: trust) { events.append($0) } }
				else { BeamioWindowWallet.shellRecordWrite(body, trust: trust) { events.append($0) } }
				XCTAssertEqual(events.count, 1, "\(command) \(trust)")
				XCTAssertEqual(events.first?["error"] as? String, "origin_refused", "\(command) \(trust)")
				XCTAssertEqual(events.first?["ok"] as? Bool, false)
			}
		}
	}
}
