import Foundation
import Security

/// Test-only raw access to an item of the retired passcode layer (service, account = lower-case EOA, the query shape the layer used).
/// The product never writes this layer any more (D74c8 G1). Tests preset old items through here and clean them up. Synthetic data only.
enum PasscodeLayerPreset {
	@discardableResult
	static func write(service: String, account: String, bytes: Data) -> OSStatus {
		let query = baseQuery(service: service, account: account)
		SecItemDelete(query as CFDictionary)
		var add = query
		add[kSecValueData as String] = bytes
		add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
		add[kSecAttrSynchronizable as String] = kCFBooleanFalse
		return SecItemAdd(add as CFDictionary, nil)
	}

	static func read(service: String, account: String) -> Data? {
		var query = baseQuery(service: service, account: account)
		query[kSecReturnData as String] = true
		query[kSecMatchLimit as String] = kSecMatchLimitOne
		var item: CFTypeRef?
		guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess else { return nil }
		return item as? Data
	}

	static func delete(service: String, account: String) {
		SecItemDelete(baseQuery(service: service, account: account) as CFDictionary)
	}

	private static func baseQuery(service: String, account: String) -> [String: Any] {
		[
			kSecClass as String: kSecClassGenericPassword,
			kSecAttrService as String: service,
			kSecAttrAccount as String: account.lowercased(),
		]
	}
}
