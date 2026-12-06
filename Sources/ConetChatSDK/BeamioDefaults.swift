import Foundation

/// The key-value calls that the SDK makes on its defaults. `UserDefaults` conforms (the product); a test build uses `BeamioMemoryDefaults`, which is an independent
/// implementation that does not inherit from `UserDefaults`, so no call, covered or not, can reach the machine's real defaults domain.
public protocol BeamioDefaultsStoring: AnyObject {
	func object(forKey key: String) -> Any?
	func string(forKey key: String) -> String?
	func dictionary(forKey key: String) -> [String: Any]?
	func integer(forKey key: String) -> Int
	func double(forKey key: String) -> Double
	func bool(forKey key: String) -> Bool
	func set(_ value: Any?, forKey key: String)
	func removeObject(forKey key: String)
}

extension UserDefaults: BeamioDefaultsStoring {}

/// The defaults that the SDK's own settings use (the entry pool cache, the guardian watch's read marks, the native-recovery PIN counter, the native account pointer, the clear-pending
/// marker). The product uses the standard defaults; a test build uses an in-memory object of its own (the same principle as the isolated file roots and the in-memory Keychain stand-in).
enum BeamioDefaults {
	static var standard: BeamioDefaultsStoring {
		return UserDefaults.standard
	}

}

