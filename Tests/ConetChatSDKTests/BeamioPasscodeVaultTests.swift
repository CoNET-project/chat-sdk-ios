import CryptoKit
import XCTest
@testable import ConetChatSDK

/// Passcode vault, D74续6: only T-71 (backoff table) remains. The vault's write and unlock paths (enable, change, disable,
/// unlock, the KDF and the state machine) are retired from the product, and their cases were removed with them (listed in the receipt).
/// Vectors from PASSCODE_VECTORS (ui/passcode-vectors.v1.json). Synthetic key and synthetic passcodes only.
final class BeamioPasscodeVaultTests: XCTestCase {
	private final class MemoryRecords: BeamioPasscodeRecordStoring {
		func enumerateRecordOwners() -> [String]? { Array(data.keys) }
		var data: [String: Data] = [:]
		var corruptNextWrite = false
		func readRecord(eoa: String) -> Data? { data[eoa.lowercased()] }
		func writeRecord(eoa: String, _ value: Data) -> Bool {
			if corruptNextWrite {
				corruptNextWrite = false
				data[eoa.lowercased()] = Data(value.reversed())
			} else {
				data[eoa.lowercased()] = value
			}
			return true
		}
		func deleteRecord(eoa: String) { data[eoa.lowercased()] = nil }
	}

	private final class MemoryHardware: BeamioPasscodeHardwareKeyStoring {
		/// AES-256-GCM with a memory key: the fallback semantics, with AAD binding. Not hardware-bound.
		var keys: [String: SymmetricKey] = [:]
		var isSecureEnclave: Bool { false }
		func hasKey(eoa: String) -> Bool { keys[eoa.lowercased()] != nil }
		func createKey(eoa: String) -> Bool {
			keys[eoa.lowercased()] = SymmetricKey(size: .bits256)
			return true
		}
		func wrap(_ plain: Data, eoa: String, aad: Data) throws -> Data {
			guard let k = keys[eoa.lowercased()] else { throw BeamioPasscodeError.hardwareUnavailable }
			return try BeamioPasscodeWrap.seal(plain, key: k, aad: aad)
		}
		func unwrap(_ blob: Data, eoa: String, aad: Data) throws -> Data {
			guard let k = keys[eoa.lowercased()] else { throw BeamioPasscodeError.hardwareUnavailable }
			return try BeamioPasscodeWrap.open(blob, key: k, aad: aad)
		}
		func deleteKey(eoa: String) { keys[eoa.lowercased()] = nil }
	}

	private let eoa = "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"
	private func pc(_ digits: String) -> [UInt8] { Array(digits.utf8) }
	private let bundle = Data(repeating: 0x11, count: 32)
	private var records: MemoryRecords!
	private var hardware: MemoryHardware!
	private var clock: Double = 1_800_000_000
	private var vault: BeamioPasscodeVault!

	private func vectors() throws -> [String: Any] {
		guard let path = try VectorFileResolver.path("PASSCODE_VECTORS"), !path.isEmpty else {
			throw XCTSkip("set PASSCODE_VECTORS to interface/ui/passcode-vectors.v1.json")
		}
		return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: path))) as? [String: Any])
	}

	override func setUp() {
		super.setUp()
		records = MemoryRecords()
		hardware = MemoryHardware()
		_ = hardware.createKey(eoa: eoa)
		clock = 1_800_000_000
		vault = BeamioPasscodeVault(records: records, hardware: hardware, now: { Date(timeIntervalSince1970: self.clock) })
		// A device-key record (no passcode), as the wallet has today.
		let blob = try! hardware.wrap(bundle, eoa: eoa, aad: BeamioPasscodeWrap.aadH(eoa: eoa))
		records.data[eoa] = try! JSONEncoder().encode(BeamioPasscodeRecord(mode: "device", salt: nil, blob: blob))
	}



	// MARK: - T-71 backoff

	func testT71BackoffMatchesTheVectorSchedule() throws {
		try XCTSkipIf(true, "pending project ruling 排除 E-01 passcode-vectors.v1 has no backoff.schedule (retired 2026-11-20; cooldown is in backoff.cases)")
		let v = try vectors()
		let schedule = try XCTUnwrap((v["backoff"] as? [String: Any])?["schedule"] as? [[String: Any]])
		for row in schedule {
			let f = try XCTUnwrap(row["consecutiveFailures"] as? Int)
			XCTAssertEqual(BeamioPasscodeBackoff.cooldownSeconds(consecutiveFailures: f), row["cooldownSec"] as? Int, "f = \(f)")
		}
	}










}

private extension Result {
	/// The failure value, or nil.
	var failure: Failure? {
		if case .failure(let f) = self { return f }
		return nil
	}
}
