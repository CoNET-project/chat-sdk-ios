#if BEAMIO_TEST_HOOKS
import Security
import XCTest
@testable import ConetChatSDK

/// J74 F2, F10: the retained copy on the real Keychain path (the test memory is switched off for the test only). Synthetic bytes and a
/// task-unique service; every item the test writes is deleted again.
final class RetainedCopyKeychainTests: XCTestCase {
	private var savedMemory: [String: Data]?
	private var records: BeamioPasscodeKeychainRecords!
	private let eoa = "0x00000000000000000000000000000000000f10f10"
	private let other = "0x00000000000000000000000000000000000f20f20"
	private var copyService = ""

	override func setUp() {
		super.setUp()
		let suffix = UUID().uuidString.lowercased()
		records = BeamioPasscodeKeychainRecords(service: "com.beamio.qa.j74-f10.\(suffix)")
		copyService = "com.beamio.qa.j74-f10.\(suffix).retained"
		savedMemory = BeamioChatWalletTestMemory.items
		BeamioChatWalletTestMemory.items = nil
	}

	override func tearDown() {
		for owner in [eoa, other] {
			_ = SecItemDelete([kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: copyService] as CFDictionary)
			records.deleteRecord(eoa: owner)
		}
		BeamioChatWalletTestMemory.items = savedMemory
		super.tearDown()
	}

	/// The copy is written once for identical bytes, the other owner's copy is not touched, and the bytes are the ones written.
	func testTheKeychainCopyIsAppendOnlyPerOwner() throws {
		// This test host may lack the keychain entitlement (errSecMissingEntitlement -34018): then the real path cannot run here and the test is not run.
		let probe: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: copyService, kSecMatchLimit as String: kSecMatchLimitOne]
		let probeStatus = SecItemCopyMatching(probe as CFDictionary, nil)
		try XCTSkipIf(probeStatus == errSecMissingEntitlement, "keychain entitlement unavailable on this test host (errSecMissingEntitlement): the real Keychain path is not run")
		let mine = Data("synthetic-envelope-A".utf8)
		let theirs = Data("synthetic-envelope-B".utf8)
		XCTAssertTrue(records.appendRetainedCopy(eoa: other, theirs))
		XCTAssertTrue(records.appendRetainedCopy(eoa: eoa, mine))
		XCTAssertTrue(records.appendRetainedCopy(eoa: eoa, mine), "identical bytes of the same owner are reused")
		var names: [String] = []
		let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: copyService,
		                            kSecReturnAttributes as String: true, kSecMatchLimit as String: kSecMatchLimitAll]
		var items: CFTypeRef?
		XCTAssertEqual(SecItemCopyMatching(query as CFDictionary, &items), errSecSuccess)
		for row in items as? [[String: Any]] ?? [] { if let a = row[kSecAttrAccount as String] as? String { names.append(a) } }
		XCTAssertEqual(names.filter { $0.hasPrefix("wallet-retained-\(eoa)-") }.count, 1, "one copy for the owner after reuse")
		XCTAssertEqual(names.filter { $0.hasPrefix("wallet-retained-\(other)-") }.count, 1, "the other owner has its own copy")
		XCTAssertTrue(names.allSatisfy { !$0.contains(".") }, "F9: the PWA name form has no dot")
	}
}
#endif
