import Foundation
import Security
@testable import ConetChatSDK

/// In-memory generic-password store for the PGP keychain injection point (`BeamioChatPgpKeychain.keyStore`). Test target only; nothing here is
/// compiled into the product. It answers the four Keychain calls for the query shapes the PGP keychain uses: one item by service and account
/// (kSecReturnData, kSecMatchLimitOne), every item of a service with its attributes (kSecMatchLimitAll), add, update and delete. Nothing reaches Security.
final class MemoryBeamioChatPgpKeyStore: BeamioChatPgpKeyStoring {
	private struct Key: Hashable {
		let service: String
		let account: String
	}

	private var items: [Key: Data] = [:]
	private let lock = NSLock()

	/// The account names held under one service, for the assertions of a test.
	func accounts(service: String) -> [String] {
		lock.lock()
		defer { lock.unlock() }
		return items.keys.filter { $0.service == service }.map(\.account).sorted()
	}

	/// The value held for one service and account, or nil.
	func value(service: String, account: String) -> Data? {
		lock.lock()
		defer { lock.unlock() }
		return items[Key(service: service, account: account)]
	}

	private static func dictionary(_ raw: CFDictionary) -> [String: Any] {
		(raw as NSDictionary) as? [String: Any] ?? [:]
	}

	private static func key(_ query: [String: Any]) -> Key? {
		guard let service = query[kSecAttrService as String] as? String,
		      let account = query[kSecAttrAccount as String] as? String else { return nil }
		return Key(service: service, account: account)
	}

	func add(_ attributes: CFDictionary, _ result: UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus {
		let attrs = Self.dictionary(attributes)
		guard let key = Self.key(attrs), let data = attrs[kSecValueData as String] as? Data else { return errSecParam }
		lock.lock()
		defer { lock.unlock() }
		if items[key] != nil { return errSecDuplicateItem }
		items[key] = data
		return errSecSuccess
	}

	func copyMatching(_ query: CFDictionary, _ result: UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus {
		let q = Self.dictionary(query)
		lock.lock()
		defer { lock.unlock() }
		if (q[kSecMatchLimit as String] as? String) == (kSecMatchLimitAll as String) {
			let service = q[kSecAttrService as String] as? String
			let account = q[kSecAttrAccount as String] as? String
			let rows = items.keys.filter { (service == nil || $0.service == service) && (account == nil || $0.account == account) }
			guard !rows.isEmpty else { return errSecItemNotFound }
			let attributes: [[String: Any]] = rows.map {
				[kSecAttrService as String: $0.service, kSecAttrAccount as String: $0.account]
			}
			result?.pointee = attributes as NSArray
			return errSecSuccess
		}
		guard let key = Self.key(q) else { return errSecParam }
		guard let data = items[key] else { return errSecItemNotFound }
		result?.pointee = data as NSData
		return errSecSuccess
	}

	func update(_ query: CFDictionary, _ attributesToUpdate: CFDictionary) -> OSStatus {
		guard let key = Self.key(Self.dictionary(query)) else { return errSecParam }
		let attrs = Self.dictionary(attributesToUpdate)
		lock.lock()
		defer { lock.unlock() }
		guard items[key] != nil else { return errSecItemNotFound }
		guard let data = attrs[kSecValueData as String] as? Data else { return errSecParam }
		items[key] = data
		return errSecSuccess
	}

	func delete(_ query: CFDictionary) -> OSStatus {
		guard let key = Self.key(Self.dictionary(query)) else { return errSecParam }
		lock.lock()
		defer { lock.unlock() }
		guard items.removeValue(forKey: key) != nil else { return errSecItemNotFound }
		return errSecSuccess
	}
}
