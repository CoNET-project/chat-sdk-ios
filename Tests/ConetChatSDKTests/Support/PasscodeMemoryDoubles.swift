import XCTest
@testable import ConetChatSDK

/// In-memory doubles for the passcode record and hardware layers (test target only). Moved from the retired
/// ShellPasscodeCoreTests with the same behaviour (D74续6). Synthetic data only; no Keychain.
final class PasscodeMemRecords: BeamioPasscodeRecordStoring {
	var values: [String: Data] = [:]
	var failWrites = false
	var unavailable = false
	var corruptNextReadOf: Data?
	func readRecord(eoa: String) -> Data? { if case .present(let d) = readRecordState(eoa: eoa) { return d }; return nil }
	func readRecordState(eoa: String) -> BeamioPasscodeRecordRead {
		if unavailable { return .unavailable }
		guard let d = values[eoa.lowercased()] else { return .absent }
		return .present(d)
	}
	func writeRecord(eoa: String, _ data: Data) -> Bool {
		if failWrites { return false }
		values[eoa.lowercased()] = data
		return true
	}
	func deleteRecord(eoa: String) { values[eoa.lowercased()] = nil }
	func enumerateRecordOwners() -> [String]? { Array(values.keys) }
}

/// Synthetic hardware layer: a tagged copy, bound to the AAD. Not a security control.
final class PasscodeMemHardware: BeamioPasscodeHardwareKeyStoring {
	var present = Set<String>()
	var state: BeamioPasscodeHardwareKeyState?
	var isSecureEnclave: Bool { false }
	func hasKey(eoa: String) -> Bool { present.contains(eoa.lowercased()) }
	func createKey(eoa: String) -> Bool { present.insert(eoa.lowercased()); return true }
	func keyState(eoa: String) -> BeamioPasscodeHardwareKeyState { state ?? (hasKey(eoa: eoa) ? .present : .absent) }
	func wrap(_ plain: Data, eoa: String, aad: Data) throws -> Data {
		guard hasKey(eoa: eoa) else { throw BeamioPasscodeError.hardwareUnavailable }
		return aad + Data([0xFF]) + plain
	}
	func unwrap(_ blob: Data, eoa: String, aad: Data) throws -> Data {
		guard hasKey(eoa: eoa) else { throw BeamioPasscodeError.hardwareUnavailable }
		guard blob.starts(with: aad + Data([0xFF])) else { throw BeamioPasscodeError.recordInvalid }
		return blob.dropFirst(aad.count + 1)
	}
	func deleteKey(eoa: String) { present.remove(eoa.lowercased()) }
}
