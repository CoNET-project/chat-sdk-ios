import XCTest
@testable import ConetChatSDK

/// Batch 4 (part 2), test target only. In-memory passcode vault doubles for tests that need a vault in place of the standard
/// Keychain-backed vault, which the test host cannot use (-34018). Synthetic data only. The hardware layer is the identity:
/// it is a test substitute, not a security control. Used through the public `BeamioPasscodeSession.shared.vault` property.
final class SupportPasscodeRecords: BeamioPasscodeRecordStoring {
	var data: [String: Data] = [:]
	func enumerateRecordOwners() -> [String]? { Array(data.keys) }
	func readRecord(eoa: String) -> Data? { data[eoa.lowercased()] }
	func writeRecord(eoa: String, _ value: Data) -> Bool { data[eoa.lowercased()] = value; return true }
	func deleteRecord(eoa: String) { data[eoa.lowercased()] = nil }
}

final class SupportPasscodeHardware: BeamioPasscodeHardwareKeyStoring {
	var isSecureEnclave: Bool { false }
	func hasKey(eoa: String) -> Bool { true }
	func createKey(eoa: String) -> Bool { true }
	func wrap(_ plain: Data, eoa: String, aad: Data) throws -> Data { plain }
	func unwrap(_ blob: Data, eoa: String, aad: Data) throws -> Data { blob }
	func deleteKey(eoa: String) {}
}

/// Installs an in-memory vault for the duration of one test class; returns the vault to restore in tearDown.
enum SupportPasscodeVault {
	static func install() -> BeamioPasscodeVault? {
		let saved = BeamioPasscodeSession.shared.vault
		BeamioPasscodeSession.shared.vault = BeamioPasscodeVault(records: SupportPasscodeRecords(), hardware: SupportPasscodeHardware())
		return saved
	}
	static func restore(_ saved: BeamioPasscodeVault?) {
		BeamioPasscodeSession.shared.vault = saved
	}
}
