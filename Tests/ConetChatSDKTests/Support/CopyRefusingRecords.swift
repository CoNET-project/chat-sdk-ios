import XCTest
@testable import ConetChatSDK

/// Test store: delegates everything, but a retained copy is always refused (a failed copy write).
final class CopyRefusingRecords: BeamioPasscodeRecordStoring {
	let inner: BeamioPasscodeKeychainRecords
	init(inner: BeamioPasscodeKeychainRecords) { self.inner = inner }
	func readRecord(eoa: String) -> Data? { inner.readRecord(eoa: eoa) }
	func readRecordState(eoa: String) -> BeamioPasscodeRecordRead { inner.readRecordState(eoa: eoa) }
	func writeRecord(eoa: String, _ data: Data) -> Bool { inner.writeRecord(eoa: eoa, data) }
	func deleteRecord(eoa: String) { inner.deleteRecord(eoa: eoa) }
	func hasAnyRecord() -> Bool { inner.hasAnyRecord() }
	func enumerateRecordOwners() -> [String]? { inner.enumerateRecordOwners() }
	func enumerateRecordCreations() -> [BeamioChatKeyCreation]? { inner.enumerateRecordCreations() }
	func appendRetainedCopy(eoa: String, _ data: Data) -> Bool { false }
}
