import Foundation
import Security

/// In-memory fake of the Security item functions the SDK calls (generic passwords), and of SecKeyCreateRandomKey.
/// The fake store is process-wide for the test host; `SecurityFakeTestCase` resets it for every test.
/// Requests the fake does not model (other item classes) are logged as "<op>.unsupportedClass" and answered with an error,
/// so a gap in the fake shows up in the call log instead of passing silently.
enum SecurityFakeStore {
	private static let lock = NSLock()
	private static var items: [String: Data] = [:]
	private static var log: [String] = []
	/// D74c10: "service|account" name -> the read number (1-based, per name) from which the single-item read fails (errSecInteractionNotAllowed),
	/// as a locked or damaged Keychain item does. Test-only.
	static var failingReadsFrom: [String: Int] = [:]
	private static var readCounts: [String: Int] = [:]

	/// Arms the failure of `key` from its `from`-th read counted after this call (the count restarts here).
	static func armFailingRead(_ key: String, from: Int) {
		lock.lock(); defer { lock.unlock() }
		failingReadsFrom[key] = from
		readCounts[key] = 0
	}

	/// Counts one single-item read of `key`; true when that read is set to fail.
	fileprivate static func readFails(_ key: String) -> Bool {
		lock.lock(); defer { lock.unlock() }
		let n = (readCounts[key] ?? 0) + 1
		readCounts[key] = n
		guard let from = failingReadsFrom[key] else { return false }
		return n >= from
	}

	static func reset() {
		lock.lock(); defer { lock.unlock() }
		items.removeAll()
		log.removeAll()
		failingReadsFrom.removeAll()
		readCounts.removeAll()
	}

	static func calls() -> [String] {
		lock.lock(); defer { lock.unlock() }
		return log
	}

	static func count(_ prefix: String) -> Int {
		lock.lock(); defer { lock.unlock() }
		return log.filter { $0 == prefix }.count
	}

	static func record(_ event: String) {
		lock.lock(); defer { lock.unlock() }
		log.append(event)
	}

	static func storedCount() -> Int {
		lock.lock(); defer { lock.unlock() }
		return items.count
	}

	fileprivate static func key(_ d: NSDictionary) -> String {
		"\(d[kSecAttrService as String] ?? "")|\(d[kSecAttrAccount as String] ?? "")"
	}

	fileprivate static func isGeneric(_ d: NSDictionary) -> Bool {
		(d[kSecClass as String] as? String) == (kSecClassGenericPassword as String)
	}

	fileprivate static func withItems<T>(_ body: (inout [String: Data]) -> T) -> T {
		lock.lock(); defer { lock.unlock() }
		return body(&items)
	}
}

typealias SecKeyCreateRandomKeyFunction = @convention(c) (CFDictionary, UnsafeMutablePointer<Unmanaged<CFError>?>?) -> SecKey?

/// The replacement functions. Each one is a C-convention closure without captures, as the rebinding requires.
enum SecurityFakeFunctions {
	/// Batch 3c: the enumeration query (kSecMatchLimitAll) of one generic-password service, as the product lists its items. Rows carry the
	/// account (kSecReturnAttributes) or the bytes (kSecReturnData). An empty listing is errSecItemNotFound, as in the Keychain.
	/// Fidelity (batch 3c, see stage2/fidelity-notes-3c.txt): only kSecMatchLimitAll enumeration of a service (optional kSecAttrAccount filter);
	/// kSecUseAuthenticationUI and sync attributes are ignored. Every SecurityFakeTestCase case sees this listing.
	static func listMatching(_ d: NSDictionary, _ result: UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus {
		let service = "\(d[kSecAttrService as String] ?? "")"
		let account = d[kSecAttrAccount as String] as? String
		let matches: [(account: String, value: Data)] = SecurityFakeStore.withItems { items in
			items.compactMap { k, v -> (account: String, value: Data)? in
				guard k.hasPrefix(service + "|") else { return nil }
				let acct = String(k.dropFirst(service.count + 1))
				if let account, acct != account { return nil }
				return (account: acct, value: v)
			}
		}.sorted { $0.account < $1.account }
		guard !matches.isEmpty else {
			SecurityFakeStore.record("copy.miss")
			return errSecItemNotFound
		}
		SecurityFakeStore.record("list")
		guard let out = result else { return errSecSuccess }
		if (d[kSecReturnData as String] as? Bool) ?? false {
			let blobs: [NSData] = matches.map { $0.value as NSData }
			out.pointee = blobs as NSArray as CFArray
		} else {
			let rows: [NSDictionary] = matches.map { [kSecAttrService as String: service, kSecAttrAccount as String: $0.account] as NSDictionary }
			out.pointee = rows as NSArray as CFArray
		}
		return errSecSuccess
	}

	static let secItemAdd: @convention(c) (CFDictionary, UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus = { attributes, _ in
		let d = attributes as NSDictionary
		guard SecurityFakeStore.isGeneric(d) else {
			SecurityFakeStore.record("add.unsupportedClass")
			return errSecUnimplemented
		}
		let k = SecurityFakeStore.key(d)
		let value = (d[kSecValueData as String] as? Data) ?? Data()
		let stored: OSStatus = SecurityFakeStore.withItems { items in
			if items[k] != nil { return errSecDuplicateItem }
			items[k] = value
			return errSecSuccess
		}
		SecurityFakeStore.record(stored == errSecSuccess ? "add" : "add.duplicate")
		return stored
	}

	static let secItemCopyMatching: @convention(c) (CFDictionary, UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus = { query, result in
		let d = query as NSDictionary
		guard SecurityFakeStore.isGeneric(d) else {
			SecurityFakeStore.record("copy.unsupportedClass")
			return errSecItemNotFound
		}
		if (d[kSecMatchLimit as String] as? String) == (kSecMatchLimitAll as String) {
			return SecurityFakeFunctions.listMatching(d, result)
		}
		let k = SecurityFakeStore.key(d)
		if SecurityFakeStore.readFails(k) {
			SecurityFakeStore.record("copy.failed")
			return errSecInteractionNotAllowed
		}
		let found: Data? = SecurityFakeStore.withItems { $0[k] }
		guard let value = found else {
			SecurityFakeStore.record("copy.miss")
			return errSecItemNotFound
		}
		SecurityFakeStore.record("copy")
		if let out = result {
			let wantsData = (d[kSecReturnData as String] as? Bool) ?? false
			if wantsData {
				out.pointee = value as CFData
			} else {
				out.pointee = nil
			}
		}
		return errSecSuccess
	}

	static let secItemUpdate: @convention(c) (CFDictionary, CFDictionary) -> OSStatus = { query, attributes in
		let d = query as NSDictionary
		guard SecurityFakeStore.isGeneric(d) else {
			SecurityFakeStore.record("update.unsupportedClass")
			return errSecItemNotFound
		}
		let k = SecurityFakeStore.key(d)
		let newValue = (attributes as NSDictionary)[kSecValueData as String] as? Data
		let updated: Bool = SecurityFakeStore.withItems { items in
			guard items[k] != nil, let v = newValue else { return false }
			items[k] = v
			return true
		}
		SecurityFakeStore.record(updated ? "update" : "update.miss")
		return updated ? errSecSuccess : errSecItemNotFound
	}

	static let secItemDelete: @convention(c) (CFDictionary) -> OSStatus = { query in
		let d = query as NSDictionary
		guard SecurityFakeStore.isGeneric(d) else {
			SecurityFakeStore.record("delete.unsupportedClass")
			return errSecItemNotFound
		}
		let k = SecurityFakeStore.key(d)
		let removed: Bool = SecurityFakeStore.withItems { items in items.removeValue(forKey: k) != nil }
		SecurityFakeStore.record(removed ? "delete" : "delete.miss")
		return removed ? errSecSuccess : errSecItemNotFound
	}

	/// Secure Enclave requests are refused (the simulator and the test host have no Secure Enclave); every other request
	/// goes to the real function, so software keys are still real keys.
	static let secKeyCreateRandomKey: SecKeyCreateRandomKeyFunction = { parameters, error in
		let d = parameters as NSDictionary
		let token = d[kSecAttrTokenID as String] as? String
		if token == (kSecAttrTokenIDSecureEnclave as String) {
			SecurityFakeStore.record("createRandomKey.se")
			return nil
		}
		SecurityFakeStore.record("createRandomKey.passthrough")
		return SecurityRealSymbols.createRandomKey(parameters, error)
	}
}

/// The real functions, resolved by name (not through the rebound slots), used for pass-through.
enum SecurityRealSymbols {
	static let createRandomKey: SecKeyCreateRandomKeyFunction = {
		guard let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "SecKeyCreateRandomKey") else {
			fatalError("SecKeyCreateRandomKey not found by dlsym")
		}
		return unsafeBitCast(sym, to: SecKeyCreateRandomKeyFunction.self)
	}()
}

/// Installs and removes the fake for the five Security symbols the SDK uses.
enum SecurityFakes {
	static let symbols = ["SecItemAdd", "SecItemCopyMatching", "SecItemUpdate", "SecItemDelete", "SecKeyCreateRandomKey"]

	/// Returns the number of slots rebound per symbol. Every symbol should have at least one slot in the SDK image.
	@discardableResult
	static func install() -> [String: Int] {
		SecurityRebinder.rebind([
			"SecItemAdd": unsafeBitCast(SecurityFakeFunctions.secItemAdd, to: UnsafeMutableRawPointer.self),
			"SecItemCopyMatching": unsafeBitCast(SecurityFakeFunctions.secItemCopyMatching, to: UnsafeMutableRawPointer.self),
			"SecItemUpdate": unsafeBitCast(SecurityFakeFunctions.secItemUpdate, to: UnsafeMutableRawPointer.self),
			"SecItemDelete": unsafeBitCast(SecurityFakeFunctions.secItemDelete, to: UnsafeMutableRawPointer.self),
			"SecKeyCreateRandomKey": unsafeBitCast(SecurityFakeFunctions.secKeyCreateRandomKey, to: UnsafeMutableRawPointer.self),
		])
	}

	static func uninstall() {
		SecurityRebinder.restore()
	}
}

extension SecurityFakeStore {
	/// Tests only (batch 3c): the generic-password items of one service, as account -> value, read from the fake store.
	static func genericItems(service: String) -> [(key: String, value: Data)] {
		withItems { items in
			items.compactMap { k, v -> (key: String, value: Data)? in
				guard k.hasPrefix(service + "|") else { return nil }
				return (key: String(k.dropFirst(service.count + 1)), value: v)
			}
		}
	}
}

extension SecurityFakeStore {
	/// Batch 4 part 2 (tests only): writes one generic-password item of the fake store (the product's `service|account` key).
	static func putGeneric(service: String, account: String, value: Data) {
		withItems { items in items["\(service)|\(account)"] = value }
	}

	/// Batch 4 part 2 (tests only): removes one generic-password item of the fake store.
	static func removeGeneric(service: String, account: String) {
		withItems { items in items["\(service)|\(account)"] = nil }
	}
}
