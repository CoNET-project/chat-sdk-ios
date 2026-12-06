import CryptoKit
import XCTest
@testable import ConetChatSDK

final class PublishedDataPreservedTestsIndependent: XCTestCase {
	private let eoa = "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"

	private final class Legacy: BeamioChatWalletKeyStoring {
		var keys: [String: Data] = [:]
		var deletes = 0
		var writes = 0
		func write(eoa: String, key: Data) -> Bool { writes += 1; keys[eoa.lowercased()] = key; return true }
		func read(eoa: String) -> Data? { keys[eoa.lowercased()] }
		func enumerateKeyOwners() -> [String]? { Array(keys.keys) }
		func delete(eoa: String) { deletes += 1; keys[eoa.lowercased()] = nil }
		func migrationMarkerExists(eoa: String) -> Bool { false }
		func setMigrationMarker(eoa: String) -> Bool { true }
	}

	func testTheProductionWriteAnswersFalseAndCreatesNothingForAnyAccount() {
		let records = ShellPasscodeCoreTests.MemRecords()
		let hardware = ShellPasscodeCoreTests.MemHardware()
		let store = BeamioPasscodeWalletStore(records: records, hardware: hardware, legacy: Legacy(), session: BeamioPasscodeSession())
		XCTAssertFalse(store.write(eoa: eoa, key: Data(repeating: 0x11, count: 32)))
		XCTAssertTrue(records.values.isEmpty)
		XCTAssertTrue(hardware.present.isEmpty)
		XCTAssertEqual(store.keyRecordState(eoa: eoa), .absent, "and the account still has no record")
	}
}
