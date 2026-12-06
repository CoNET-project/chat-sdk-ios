import XCTest
@testable import ConetChatSDK

/// D74c8 G1: a passcode-layer store that the key store must never touch. Every call is recorded and fails the test. The answers are the
/// safe ones ("unavailable" or nothing), so a regression shows as a red test and cannot pass silently. Synthetic data only.
final class PasscodeRecordSpy: BeamioPasscodeRecordStoring {
	private(set) var calls: [String] = []

	private func touched(_ name: String) {
		calls.append(name)
		XCTFail("the retired passcode layer was touched: \(name)")
	}

	func readRecord(eoa: String) -> Data? { touched("readRecord"); return nil }
	func readRecordState(eoa: String) -> BeamioPasscodeRecordRead { touched("readRecordState"); return .unavailable }
	func deleteRecord(eoa: String) { touched("deleteRecord") }
	func hasAnyRecord() -> Bool { touched("hasAnyRecord"); return true }
	func enumerateRecordOwners() -> [String]? { touched("enumerateRecordOwners"); return nil }
	func enumerateRecordCreations() -> [BeamioChatKeyCreation]? { touched("enumerateRecordCreations"); return nil }
}
