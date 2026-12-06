import Foundation
@testable import ConetChatSDK

// TK replacement (stage 2, batch 1). The class below is the text removed from Sources in 182da35 (the BEAMIO_TEST_HOOKS guard is dropped; the body is unchanged).
// It is test-only: it has no suite, no domain and no file.
final class BeamioMemoryDefaults: BeamioDefaultsStoring {
	private var values: [String: Any] = [:]
	private let lock = NSLock()

	func object(forKey key: String) -> Any? { lock.lock(); defer { lock.unlock() }; return values[key] }
	func string(forKey key: String) -> String? { object(forKey: key) as? String }
	func dictionary(forKey key: String) -> [String: Any]? { object(forKey: key) as? [String: Any] }
	func integer(forKey key: String) -> Int { (object(forKey: key) as? NSNumber)?.intValue ?? 0 }
	func double(forKey key: String) -> Double { (object(forKey: key) as? NSNumber)?.doubleValue ?? 0 }
	func bool(forKey key: String) -> Bool { (object(forKey: key) as? NSNumber)?.boolValue ?? false }
	func set(_ value: Any?, forKey key: String) {
		lock.lock(); defer { lock.unlock() }
		if let value { values[key] = value } else { values[key] = nil }
	}
	func removeObject(forKey key: String) { set(nil, forKey: key) }
}
