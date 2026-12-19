import XCTest
@testable import ConetChatSDK

/// The roster read is served from memory: once a read has filled the cache, neither the roster file nor the
/// Keychain item is read again until a roster write invalidates it. Synthetic nodes only.
final class SiRosterCacheWiringTests: XCTestCase {
	/// In-memory Keychain for the roster item. Items are keyed by account; the roster uses one account.
	private final class InMemoryPgpStore: BeamioChatPgpKeyStoring {
		private(set) var items: [String: Data] = [:]

		func add(_ attributes: CFDictionary, _ result: UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus {
			let row = attributes as NSDictionary
			guard let account = row[kSecAttrAccount as String] as? String,
			      let data = row[kSecValueData as String] as? Data else { return errSecParam }
			if items[account] != nil { return errSecDuplicateItem }
			items[account] = data
			return errSecSuccess
		}

		func copyMatching(_ query: CFDictionary, _ result: UnsafeMutablePointer<CFTypeRef?>?) -> OSStatus {
			let row = query as NSDictionary
			guard let account = row[kSecAttrAccount as String] as? String, let data = items[account] else {
				return errSecItemNotFound
			}
			result?.pointee = data as CFData
			return errSecSuccess
		}

		func update(_ query: CFDictionary, _ attributesToUpdate: CFDictionary) -> OSStatus {
			let row = query as NSDictionary
			let values = attributesToUpdate as NSDictionary
			guard let account = row[kSecAttrAccount as String] as? String, items[account] != nil,
			      let data = values[kSecValueData as String] as? Data else { return errSecItemNotFound }
			items[account] = data
			return errSecSuccess
		}

		func delete(_ query: CFDictionary) -> OSStatus {
			let row = query as NSDictionary
			guard let account = row[kSecAttrAccount as String] as? String, items[account] != nil else {
				return errSecItemNotFound
			}
			items[account] = nil
			return errSecSuccess
		}

		func removeAll() { items.removeAll() }
	}

	private let first: [BeamioChatPgpKeychain.SiNode] = [
		.init(ip: "203.0.113.7", domain: "a.example.test", region: "T1", armoredPublicKey: "synthetic-armor-1"),
	]
	private let second: [BeamioChatPgpKeychain.SiNode] = [
		.init(ip: "203.0.113.8", domain: "b.example.test", region: "T2", armoredPublicKey: "synthetic-armor-2"),
	]
	private let account = "siNodesJson"
	private var savedStore: BeamioChatPgpKeyStoring?
	private var keychain: InMemoryPgpStore!

	override func setUp() {
		super.setUp()
		keychain = InMemoryPgpStore()
		savedStore = BeamioChatPgpKeychain.keyStore
		BeamioChatPgpKeychain.keyStore = keychain
		invalidate()
	}

	override func tearDown() {
		BeamioChatPgpKeychain.keyStore = savedStore ?? BeamioChatPgpSecItemStore()
		keychain = nil
		super.tearDown()
	}

	/// Any roster write path invalidates the cache; an empty store does exactly that and writes nothing.
	private func invalidate() {
		_ = BeamioChatPgpKeychain.storeChainRoster(nodes: [], mailboxIp: nil)
	}

	private func store(_ nodes: [BeamioChatPgpKeychain.SiNode]) {
		XCTAssertTrue(BeamioChatPgpKeychain.storeChainRoster(nodes: nodes, mailboxIp: nil))
	}

	/// Removes the roster file(s) and every Keychain item: a read that does not come from memory comes back empty.
	private func dropBacking() {
		if let folder = BeamioInboxFile.folder,
		   let names = try? FileManager.default.contentsOfDirectory(atPath: folder.path) {
			for name in names where name.hasPrefix("si_roster") {
				try? FileManager.default.removeItem(at: folder.appendingPathComponent(name))
			}
		}
		keychain.removeAll()
	}

	private func legacyKeychainRoster(_ nodes: [BeamioChatPgpKeychain.SiNode]) {
		let rows = nodes.map { ["ip": $0.ip, "domain": $0.domain, "region": $0.region, "armoredPublicKey": $0.armoredPublicKey] }
		let json = String(data: try! JSONSerialization.data(withJSONObject: rows), encoding: .utf8)!
		let attributes = [kSecAttrAccount as String: account, kSecValueData as String: Data(json.utf8)] as NSDictionary
		XCTAssertEqual(keychain.add(attributes as CFDictionary, nil), errSecSuccess)
	}

	func testReadsAfterTheFirstAreServedFromMemory() {
		store(first)
		XCTAssertEqual(BeamioChatPgpKeychain.loadSiNodes(), first)
		dropBacking()
		for _ in 0 ..< 100 {
			XCTAssertEqual(BeamioChatPgpKeychain.loadSiNodes(), first, "a cached roster does not reach the file or the Keychain")
		}
	}

	func testAStoredTableIsReadRightAfterTheWrite() {
		store(first)
		XCTAssertEqual(BeamioChatPgpKeychain.loadSiNodes(), first)
		store(second)
		XCTAssertEqual(BeamioChatPgpKeychain.loadSiNodes(), second)
	}

	func testTheReadThatMovesAKeychainRosterToTheFileFillsTheCache() {
		legacyKeychainRoster(first)
		XCTAssertEqual(BeamioChatPgpKeychain.loadSiNodes(), first)
		XCTAssertNil(keychain.items[account], "the move completed: the Keychain item is gone")
		dropBacking()
		XCTAssertEqual(BeamioChatPgpKeychain.loadSiNodes(), first, "the next read after the move is a cache hit")
	}

	/// An empty first read (the file not readable yet) is not kept: the next read loads again and a non-empty table is kept.
	func testAnEmptyFirstReadIsNotKept() {
		var loads = 0
		let node = BeamioChatPgpKeychain.SiNode(ip: "203.0.113.7", domain: "a.example.test", region: "T1", armoredPublicKey: "synthetic-armor-1")
		let cache = BeamioRosterCache(load: {
			loads += 1
			return loads == 1 ? [] : [node]
		})
		XCTAssertEqual(cache.nodes(), [])
		XCTAssertEqual(cache.nodes(), [node], "the empty first read is not served again")
		XCTAssertEqual(cache.nodes(), [node])
		XCTAssertEqual(loads, 2, "once a non-empty table is kept, nothing is loaded again")
	}
}
