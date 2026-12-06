import Foundation
@testable import ConetChatSDK

/// The `getAccount` answer of the registry ABI: the dynamic tuple of 12 fields, with `accountName` at field 0 and `exists` at field 9. The
/// other fields take their defaults. Shared by the mock registry and the transport tests.
func bindingAccountAnswer(name: String, exists: Bool) -> [UInt8] {
	let values: [Any] = [name, "", false, false, false, false, "", "", 0, exists, "", ""]
	var head: [[UInt8]] = []
	var tail: [UInt8] = []
	for value in values {
		if let text = value as? String {
			head.append(BeamioAccountBindingLookup.uintWord(12 * 32 + tail.count))
			let bytes = Array(text.utf8)
			let padding = (32 - bytes.count % 32) % 32
			tail += BeamioAccountBindingLookup.uintWord(bytes.count) + bytes + [UInt8](repeating: 0, count: padding)
		} else if let flag = value as? Bool {
			head.append(BeamioAccountBindingLookup.uintWord(flag ? 1 : 0))
		} else if let number = value as? Int {
			head.append(BeamioAccountBindingLookup.uintWord(number))
		}
	}
	return BeamioAccountBindingLookup.uintWord(32) + head.flatMap { $0 } + tail
}
