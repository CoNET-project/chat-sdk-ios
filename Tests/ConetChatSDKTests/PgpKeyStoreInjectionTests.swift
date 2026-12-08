import XCTest
@testable import ConetChatSDK

/// The injection point of the PGP keychain (`BeamioChatPgpKeychain.keyStore`). The default is the Security store; a test injects the
/// in-memory store. With the memory store injected, a save lands in the store and a load reads it back from there. A write that goes around
/// the store (a direct Security call) leaves the store empty, which this test catches.
final class PgpKeyStoreInjectionTests: XCTestCase {
	private let eoa = "0x2222222222222222222222222222222222222222"
	private var defaultStore: BeamioChatPgpKeyStoring!
	private var memory: MemoryBeamioChatPgpKeyStore!

	override func setUp() {
		super.setUp()
		defaultStore = BeamioChatPgpKeychain.keyStore
		memory = MemoryBeamioChatPgpKeyStore()
		BeamioChatPgpKeychain.keyStore = memory
	}

	override func tearDown() {
		BeamioChatPgpKeychain.keyStore = defaultStore
		super.tearDown()
	}

	/// The product default is the Security store, unchanged.
	func testTheDefaultStoreIsTheSecurityStore() {
		XCTAssertTrue(defaultStore is BeamioChatPgpSecItemStore)
	}

	/// With the memory store injected, the record of the account is written into the store, and a load reads it back from the store.
	func testASaveLandsInTheInjectedStoreAndALoadReadsItBack() {
		let privateArmor = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nsynthetic private"
		let secrets = BeamioChatPgpKeychain.Secrets(
			privateKeyArmor: privateArmor, publicKeyArmor: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nsynthetic public",
			pgpKeyId: "AAAAAAAAAAAAAAAA", routePublicKeyArmor: "", entryDomains: [], siNodes: [], mailboxIp: "", eoa: eoa
		)
		XCTAssertTrue(BeamioChatPgpKeychain.save(secrets))
		// The record of the account is its K item (the service of the K records, one item per account).
		let kService = "com.beamio.beamio.chat-pgp-k"
		let kAccount = BeamioChatPgpKeychain.kAccount(eoa: eoa)
		XCTAssertTrue(memory.accounts(service: kService).contains(kAccount), "the K item is written through the injected store")
		let stored = memory.value(service: kService, account: kAccount).flatMap { String(data: $0, encoding: .utf8) } ?? ""
		XCTAssertTrue(stored.contains("synthetic private"), "the stored K item holds the private armor")
		XCTAssertEqual(BeamioChatPgpKeychain.load(eoa: eoa)?.privateKeyArmor, privateArmor, "the load reads the record back from the injected store")
	}
}
