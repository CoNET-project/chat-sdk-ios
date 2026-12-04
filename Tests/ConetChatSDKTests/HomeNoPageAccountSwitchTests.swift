#if BEAMIO_TEST_HOOKS
import XCTest
@testable import ConetChatSDK

/// Account switch of a no-page start (CS-1, T8), history in parallel with the first-identity run (T5), and the format of the kept chain endpoint
/// (endpoint keep rule). Synthetic accounts and the test seams only: no chain, no network, no real keychain (the test key store and the memory records).
final class HomeNoPageAccountSwitchTests: XCTestCase {
	// The old account (A) has a session; B holds the key of the pair 1ab42… (the address 0x9858…, as the key-account check needs); C holds nothing.
	private let accountA = "0x2222222222222222222222222222222222222222"
	private let accountB = "0x9858effd232b4033e47d90003d41ec34ecaeda94"
	private let accountC = "0x3333333333333333333333333333333333333333"
	private let keyB = Data(AddressPGPChain.bytes(fromHex: "1ab42cc412b618bdea3a599e3c9bae199ebf030895b039e9db1e30dafb12b727") ?? [])
	private var runCount = 0
	private var savedStore: BeamioChatWalletKeyStoring!
	private var savedMemory: BeamioChatPgpKeychain.MemoryRecords!
	private var savedWalletMemory: [String: Data]? = nil
	private var savedPointer = ""
	private var savedRun: ((String, @escaping (String?) -> Void, @escaping () -> Bool) -> BeamioFirstIdentityCoordinator.Outcome)!
	private var savedGate: ((String) -> Bool)!
	private var savedCapture: ((String) -> (() -> Bool)?)!
	private var savedDelays: [TimeInterval]!
	private var savedSynchronous = false
	private var savedConfiguration: AddressPGPChain.Configuration?
	private var savedShellEndpoint: URL?
	private var savedChainDefaults: Any?
	private var store: NativeCombinationTests.Store!

	override func setUp() {
		super.setUp()
		savedStore = BeamioNativeWallet.keyStore
		store = NativeCombinationTests.Store()
		store.keys[accountB] = keyB
		BeamioNativeWallet.keyStore = store
		savedWalletMemory = BeamioChatWalletTestMemory.items
		BeamioChatWalletTestMemory.items = [:]
		savedMemory = BeamioChatPgpKeychain.memory
		BeamioChatPgpKeychain.memory = BeamioChatPgpKeychain.MemoryRecords()
		savedPointer = BeamioNativeAccountPointer.get()
		_ = BeamioRecoveryBackupFlag.confirmRecoveryBackup(eoa: accountA)
		_ = BeamioRecoveryBackupFlag.confirmRecoveryBackup(eoa: accountB)
		savedRun = BeamioFirstIdentityScheduler.run
		savedGate = BeamioFirstIdentityScheduler.gate
		savedCapture = BeamioFirstIdentityScheduler.captureOwner
		savedDelays = BeamioFirstIdentityScheduler.delays
		savedSynchronous = BeamioFirstIdentityScheduler.synchronous
		savedConfiguration = AddressPGPChain.configuration
		savedShellEndpoint = AddressPGPChain.shellEndpoint
		savedChainDefaults = UserDefaults.standard.object(forKey: BeamioConetChatModule.addressPgpChainKey)
		AddressPGPChain.configuration = .init(contract: "0x1111111111111111111111111111111111111111", chainId: 224422,
		                                      rpcURL: URL(string: "https://rpc.invalid")!)
		// The first-identity run is a stub: it counts its calls and answers a retry, so no chain or server is reached.
		BeamioFirstIdentityScheduler.run = { [weak self] _, _, _ in
			self?.runCount += 1
			return .retryLater("test")
		}
		BeamioFirstIdentityScheduler.gate = { _ in true }
		BeamioFirstIdentityScheduler.captureOwner = { _ in { true } }
		BeamioFirstIdentityScheduler.delays = [0]
		BeamioFirstIdentityScheduler.synchronous = true
	}

	override func tearDown() {
		BeamioConetChatModule.dropSessionForTests()
		BeamioFirstIdentityScheduler.run = savedRun
		BeamioFirstIdentityScheduler.gate = savedGate
		BeamioFirstIdentityScheduler.captureOwner = savedCapture
		BeamioFirstIdentityScheduler.delays = savedDelays
		BeamioFirstIdentityScheduler.synchronous = savedSynchronous
		AddressPGPChain.configuration = savedConfiguration
		AddressPGPChain.shellEndpoint = savedShellEndpoint
		UserDefaults.standard.set(savedChainDefaults, forKey: BeamioConetChatModule.addressPgpChainKey)
		if savedChainDefaults == nil { UserDefaults.standard.removeObject(forKey: BeamioConetChatModule.addressPgpChainKey) }
		let drained = expectation(description: "late events drained")
		DispatchQueue.main.async { drained.fulfill() }
		wait(for: [drained], timeout: 5)
		BeamioConetChatModule.detachFirstIdentitySinkForTests()
		BeamioFirstIdentityScheduler.resetForTests()
		BeamioNativeWallet.keyStore = savedStore
		BeamioChatWalletTestMemory.items = savedWalletMemory ?? [:]
		BeamioChatPgpKeychain.memory = savedMemory
		if savedPointer.isEmpty { BeamioNativeAccountPointer.clear() } else { BeamioNativeAccountPointer.set(savedPointer) }
		super.tearDown()
	}

	/// A ready session of A that owns a running listen (no network): the state before an account switch.
	private func startSessionOfA() -> BeamioConetChatModule.Session {
		BeamioConetChatModule.setNativeGateForTests(account: accountA, sessionReady: true)
		guard let sessionA = BeamioConetChatModule.testCurrentSession() else {
			XCTFail("session of A is missing")
			return BeamioConetChatModule.Session()
		}
		BeamioConetChatModule.markListenRunningForTests(for: sessionA)
		XCTAssertTrue(BeamioConetChatModule.listenOwnerForTests() === sessionA, "A owns the listen before the switch")
		return sessionA
	}

	/// T8 (A→B, B holds a local key): the pointer moves to B, B's session takes the process session, and A's listen and history stop. A owns nothing.
	func testT8SwitchToAccountWithLocalKeyStopsAAndTakesOverForB() {
		let sessionA = startSessionOfA()
		BeamioNativeAccountPointer.set(accountB)
		XCTAssertTrue(BeamioConetChatModule.startFromStore(reason: "t8-with-key"))
		XCTAssertEqual(BeamioConetChatModule.testCurrentSession()?.eoa, accountB)
		XCTAssertFalse(BeamioConetChatModule.testCurrentSession() === sessionA, "A is no longer the process session")
		XCTAssertNil(BeamioConetChatModule.listenOwnerForTests(), "A's listen is stopped and nothing of A keeps listening")
		XCTAssertNil(sessionA.history, "A's history is destroyed")
	}

	/// T8 (A→B, B holds no local key): F-A. The pointer moves to B; the start is refused, but A's session and listen are stopped before the refusal,
	/// so A keeps nothing and no session is left running.
	func testT8SwitchToAccountWithoutLocalKeyStopsAAndStartsNothing() {
		let sessionA = startSessionOfA()
		BeamioNativeAccountPointer.set(accountC)
		XCTAssertFalse(BeamioConetChatModule.startFromStore(reason: "t8-no-key"))
		XCTAssertNil(BeamioConetChatModule.testCurrentSession(), "no session is left after the refused start")
		XCTAssertNil(BeamioConetChatModule.listenOwnerForTests(), "A's listen is stopped before the refusal")
		XCTAssertNil(sessionA.history, "A's history is destroyed before the refusal")
		XCTAssertEqual(runCount, 0, "no first-identity run starts for B without a wallet")
	}

	/// T5 (history and PGP in parallel): an account without a PGP record gets its history opened at the no-page start; the first-identity run is
	/// attempted and answers retry, and the history is still there. This checks the session's history object, not its content.
	func testT5NoPGPRecordHistoryOpensWhileTheRunRetries() {
		BeamioNativeAccountPointer.set(accountB)
		XCTAssertNil(BeamioChatPgpKeychain.load(eoa: accountB), "premise: B has no PGP record")
		XCTAssertTrue(BeamioConetChatModule.startFromStore(reason: "t5"))
		XCTAssertEqual(BeamioConetChatModule.testCurrentSession()?.eoa, accountB)
		XCTAssertNotNil(BeamioConetChatModule.testCurrentSession()?.history, "the history opens without a PGP record")
		XCTAssertEqual(runCount, 1, "the first-identity run was attempted once and answered retry")
	}

	/// Checklist ⑫ (no-page start): a kept key with no mailbox route does not block the start. The session opens, its history is prepared, and the
	/// first-identity run is attempted once. Only the no-page path is run here; the init path's `ready` (finishInit) is not exercised by a unit test.
	func testRouteMissingDoesNotBlockTheNoPageStartOrHistory() {
		let kept = BeamioChatPgpKeychain.Secrets(
			privateKeyArmor: FirstIdentityWorld.privateA, publicKeyArmor: FirstIdentityWorld.publicA, pgpKeyId: "", routePublicKeyArmor: "",
			entryDomains: [], siNodes: [], mailboxIp: "", eoa: accountB
		)
		XCTAssertTrue(BeamioChatPgpKeychain.save(kept), "premise: the kept key without a route is stored")
		BeamioNativeAccountPointer.set(accountB)
		XCTAssertTrue(BeamioConetChatModule.startFromStore(reason: "route-missing"))
		XCTAssertEqual(BeamioConetChatModule.testCurrentSession()?.eoa, accountB)
		XCTAssertNotNil(BeamioConetChatModule.testCurrentSession()?.history, "the history is prepared while the route is missing")
		XCTAssertEqual(runCount, 1, "the first-identity run is attempted once and nothing waits for the route")
		XCTAssertEqual(BeamioChatPgpKeychain.load(eoa: accountB)?.privateKeyArmor, FirstIdentityWorld.privateA, "the kept key is still readable")
	}

	/// Item 7: a kept chain endpoint is written only when it is https with a host and no userinfo, query or fragment; an endpoint that is not keepable
	/// does not replace an earlier value and is not stored.
	func testKeptChainEndpointWritesOnlyHTTPSWithoutUserinfoQueryOrFragment() {
		let payload: [String: Any] = ["addressPgpContractAddress": "0x2222222222222222222222222222222222222222", "chainId": 224422]
		UserDefaults.standard.removeObject(forKey: BeamioConetChatModule.addressPgpChainKey)
		let before = AddressPGPChain.configuration
		for unsafe in ["https://user:secret@rpc.invalid", "https://rpc.invalid/?key=1", "https://rpc.invalid/#frag", "http://rpc.invalid"] {
			AddressPGPChain.shellEndpoint = URL(string: unsafe)
			XCTAssertFalse(BeamioConetChatModule.configureAddressPGPChain(from: payload), "not keepable: \(unsafe)")
			XCTAssertEqual(AddressPGPChain.configuration, before, "an unsafe endpoint does not replace the configuration")
			XCTAssertNil(UserDefaults.standard.dictionary(forKey: BeamioConetChatModule.addressPgpChainKey), "nothing is stored for \(unsafe)")
		}
		AddressPGPChain.shellEndpoint = URL(string: "https://rpc.invalid")
		XCTAssertTrue(BeamioConetChatModule.configureAddressPGPChain(from: payload))
		XCTAssertEqual(UserDefaults.standard.dictionary(forKey: BeamioConetChatModule.addressPgpChainKey)?["rpc"] as? String, "https://rpc.invalid")
	}

	/// Item 7 (read side): a stored endpoint that is not keepable is not restored at a no-page start; a keepable one is.
	func testStoredChainEndpointRestoresOnlyWhenKeepable() {
		let contract = "0x2222222222222222222222222222222222222222"
		AddressPGPChain.configuration = nil
		for unsafe in ["https://user:secret@rpc.invalid", "https://rpc.invalid/?key=1", "https://rpc.invalid/#frag"] {
			UserDefaults.standard.set(["contract": contract, "chainId": 224422, "rpc": unsafe], forKey: BeamioConetChatModule.addressPgpChainKey)
			BeamioConetChatModule.restoreAddressPGPChainIfNeeded()
			XCTAssertNil(AddressPGPChain.configuration, "not restored: \(unsafe)")
		}
		UserDefaults.standard.set(["contract": contract, "chainId": 224422, "rpc": "https://rpc.invalid"], forKey: BeamioConetChatModule.addressPgpChainKey)
		BeamioConetChatModule.restoreAddressPGPChainIfNeeded()
		XCTAssertEqual(AddressPGPChain.configuration?.rpcURL.absoluteString, "https://rpc.invalid")
	}
}
#endif
