#if BEAMIO_TEST_HOOKS
import XCTest
@testable import ConetChatSDK

/// 0.1.15: an account that already has its identity on this device (the same key on the chain) is reconciled silently: no `registered` event, no
/// `registering` event, no submission. Only an identity that this run activates is reported as `registered`, once.
final class ExistingAccountNoRegisteredEventTests: XCTestCase {
	private var world: FirstIdentityWorld!
	private var savedKeyStoreForFixture: BeamioChatWalletKeyStoring?

	override func setUp() {
		super.setUp()
		world = FirstIdentityWorld()
		BeamioConetChatModule.firstIdentityStatusForTests = []
		// the account is ready in this test (G2): the gate is open, the run is the real one
		BeamioFirstIdentityScheduler.gate = { _ in true }
		// a live session of the account (J72): kick captures its owner only with one (captureFirstIdentityOwner)
		NativeAccountPointerIsolation.begin()
		BeamioConetChatSignBroker.setSignerEoa(FirstIdentityWorld.eoa)
		// the account must have a mnemonic record (recordAccount, hasRecord reads the item only): a placeholder item in a memory store (J72)
		savedKeyStoreForFixture = BeamioNativeWallet.keyStore
		let fixtureStore = MemoryNativeKeyStore()
		XCTAssertTrue(fixtureStore.writeItem(.mnemonic, eoa: FirstIdentityWorld.eoa, value: Data("synthetic-placeholder".utf8)))
		BeamioNativeWallet.keyStore = fixtureStore
		BeamioConetChatModule.setNativeGateForTests(account: FirstIdentityWorld.eoa, sessionReady: true)
	}

	override func tearDown() {
		BeamioConetChatSignBroker.clearSigner()
		BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
		if let saved = savedKeyStoreForFixture { BeamioNativeWallet.keyStore = saved }
		NativeAccountPointerIsolation.end()
		world.restore()
		world = nil
		BeamioConetChatModule.firstIdentityStatusForTests = []
		super.tearDown()
	}

	private func states() -> [String] {
		BeamioConetChatModule.firstIdentityStatusForTests.compactMap { $0["state"] as? String }
	}

	func testTheSameKeyOnTheChainIsReconciledWithoutAnyEvent() {
		world.seedRecord(privateArmor: FirstIdentityWorld.privateA, publicArmor: FirstIdentityWorld.publicA)
		world.onChain = FirstIdentityWorld.registered(FirstIdentityWorld.publicA)
		XCTAssertEqual(BeamioFirstIdentityCoordinator.run(eoa: FirstIdentityWorld.eoa), .active)
		XCTAssertTrue(world.posts.isEmpty)
		XCTAssertEqual(world.generated, 0)
	}

	func testTheSchedulerEmitsNothingForAnExistingAccount() {
		world.seedRecord(privateArmor: FirstIdentityWorld.privateA, publicArmor: FirstIdentityWorld.publicA)
		world.onChain = FirstIdentityWorld.registered(FirstIdentityWorld.publicA)
		BeamioFirstIdentityScheduler.synchronous = true
		BeamioFirstIdentityScheduler.kick(eoa: FirstIdentityWorld.eoa)
		XCTAssertTrue(BeamioConetChatModule.firstIdentityStatusForTests.isEmpty, "no registering, no registered, no pending")
		XCTAssertFalse(states().contains("registered"))
	}

	func testANewIdentityIsReportedAsRegisteredExactlyOnce() {
		BeamioFirstIdentityScheduler.synchronous = true
		BeamioFirstIdentityScheduler.kick(eoa: FirstIdentityWorld.eoa)
		XCTAssertEqual(states().filter { $0 == "registered" }.count, 1)
		XCTAssertEqual(states().last, "registered")
		XCTAssertEqual(world.posts.count, 1)
	}
}
#endif
