import CryptoKit
import XCTest
@testable import ConetChatSDK

/// Memory records and hardware for the bridge tests.
final class BeamioPasscodeFlowRecords: BeamioPasscodeRecordStoring {
		func enumerateRecordOwners() -> [String]? { Array(data.keys) }
	var data: [String: Data] = [:]
	func readRecord(eoa: String) -> Data? { data[eoa.lowercased()] }
	func writeRecord(eoa: String, _ value: Data) -> Bool { data[eoa.lowercased()] = value; return true }
	func deleteRecord(eoa: String) { data[eoa.lowercased()] = nil }
}
