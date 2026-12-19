import XCTest
@testable import ConetChatSDK

/// An `init` that finds this session already ready for its own account answers `ready` and then announces the current inbound
/// generation, as `finishInit` does. A reloaded page waits for that generation before it sends, so without it the page fails after 35 s.
/// Synthetic data only: the account is the one the derivation vector uses; no key is read from the Keychain.
final class InitIdempotentGenerationTests: XCTestCase {
	private let account = "0x9858effd232b4033e47d90003d41ec34ecaeda94"
	private let other = "0x2222222222222222222222222222222222222222"
	private var savedStore: BeamioChatWalletKeyStoring!
	private var pageA: [[String: Any]] = []
	private var pageB: [[String: Any]] = []

	override func setUp() {
		super.setUp()
		savedStore = BeamioNativeWallet.keyStore
		BeamioNativeWallet.keyStore = InitIgnoresRequestAccountTests.Store()
		NativeAccountPointerIsolation.begin()
		pageA = []
		pageB = []
	}

	override func tearDown() {
		BeamioConetChatModule.setNativeGateForTests(account: nil, sessionReady: false)
		BeamioConetChatSignBroker.clearSigner()
		NativeAccountPointerIsolation.end()
		BeamioNativeWallet.keyStore = savedStore
		super.tearDown()
	}

	/// Lets the main queue run, so the events the module queued are in the sink.
	private func drain() {
		let drained = expectation(description: "main queue drained")
		DispatchQueue.main.async { drained.fulfill() }
		wait(for: [drained], timeout: 2)
	}

	/// The events one page received, in arrival order.
	private func events(_ sink: [[String: Any]]) -> [[String: Any]] {
		sink.compactMap { $0["event"] as? [String: Any] }
	}

	private func index(of type: String, reqId: Int? = nil, in list: [[String: Any]]) -> Int? {
		list.firstIndex { ($0["type"] as? String) == type && (reqId == nil || $0["reqId"] as? Int == reqId) }
	}

	private func initPayload(_ eoa: String) -> [String: Any] {
		["identity": ["eoaAddress": eoa] as [String: Any]]
	}

	/// Same account, session already ready (G2): the init answers `ready`, then the current generation, once each, in that order.
	func testIdempotentInitAnswersReadyThenCurrentGeneration() {
		BeamioConetChatModule.setNativeGateForTests(account: account, sessionReady: true)
		let reqId = 9301
		BeamioConetChatModule.handleCommand(["type": "init", "reqId": reqId, "payload": initPayload(account)], emit: { out in
			self.pageA.append(out)
		})
		drain()
		let list = events(pageA)
		let ready = index(of: "ready", reqId: reqId, in: list)
		let generation = index(of: "inboundGeneration", in: list)
		XCTAssertNotNil(ready, "the idempotent init answers ready: \(list)")
		XCTAssertNotNil(generation, "the idempotent init announces the current generation: \(list)")
		if let ready, let generation {
			XCTAssertLessThan(ready, generation, "ready comes before the generation")
		}
		XCTAssertEqual(list.filter { ($0["type"] as? String) == "inboundGeneration" }.count, 1, "announced once")
		XCTAssertEqual(list[generation ?? 0]["generation"] as? Int, BeamioInboxIO.generation, "the generation is the current one")
	}

	/// A page that sends its own `hello` first, then the idempotent `init`: the generation reaches the page that sent `init`, and the
	/// `hello` page gets only its own `hello` answer. The page awaits `hello` before `init`, so the answer is never raced.
	func testHelloThenInitDeliversGenerationToTheInitPage() {
		BeamioConetChatModule.setNativeGateForTests(account: account, sessionReady: true)
		BeamioConetChatModule.handleCommand(["type": "hello", "reqId": 9302], emit: { out in self.pageA.append(out) })
		BeamioConetChatModule.handleCommand(["type": "init", "reqId": 9303, "payload": initPayload(account)], emit: { out in
			self.pageB.append(out)
		})
		drain()
		let initList = events(pageB)
		XCTAssertNotNil(index(of: "ready", reqId: 9303, in: initList), "ready reaches the init page: \(initList)")
		XCTAssertNotNil(index(of: "inboundGeneration", in: initList), "the generation reaches the init page: \(initList)")
		XCTAssertNil(index(of: "inboundGeneration", in: events(pageA)), "the hello page gets no generation")
		XCTAssertNil(index(of: "ready", reqId: 9303, in: events(pageA)), "the hello page gets no ready of the init")
	}

	/// No `hello` at all (the answer never reached the page): the init still answers ready and then the generation.
	func testInitWithoutHelloStillDeliversGeneration() {
		BeamioConetChatModule.setNativeGateForTests(account: account, sessionReady: true)
		BeamioConetChatModule.handleCommand(["type": "init", "reqId": 9304, "payload": initPayload(account)], emit: { out in
			self.pageB.append(out)
		})
		drain()
		let list = events(pageB)
		guard let ready = index(of: "ready", reqId: 9304, in: list), let generation = index(of: "inboundGeneration", in: list) else {
			return XCTFail("ready and generation must both arrive: \(list)")
		}
		XCTAssertLessThan(ready, generation)
	}

	/// Control, unchanged before and after the fix: a ready session of another account is not answered as idempotent. With no key the
	/// init fails, so neither `ready` nor a generation is sent for it.
	func testSessionOfAnotherAccountIsNotAnsweredAsIdempotent() {
		BeamioConetChatModule.setNativeGateForTests(account: other, sessionReady: true)
		BeamioNativeAccountPointer.set(account)
		BeamioNativeAccountPointer.acceptRun(account)
		let reqId = 9305
		BeamioConetChatModule.handleCommand(["type": "init", "reqId": reqId, "payload": initPayload(account)], emit: { out in
			self.pageA.append(out)
		})
		drain()
		let list = events(pageA)
		XCTAssertNil(index(of: "ready", reqId: reqId, in: list), "no idempotent ready: \(list)")
		XCTAssertNil(index(of: "inboundGeneration", in: list), "no generation without a finished init: \(list)")
	}

	/// Control, unchanged before and after the fix: with no ready session and no key, init sends neither `ready` nor a generation.
	func testNotReadySessionWithoutKeyStaysSilent() {
		BeamioConetChatModule.setNativeGateForTests(account: account, sessionReady: false)
		let reqId = 9306
		BeamioConetChatModule.handleCommand(["type": "init", "reqId": reqId, "payload": initPayload(account)], emit: { out in
			self.pageA.append(out)
		})
		drain()
		let list = events(pageA)
		XCTAssertNil(index(of: "ready", reqId: reqId, in: list), "no ready without a key: \(list)")
		XCTAssertNil(index(of: "inboundGeneration", in: list), "no generation without a finished init: \(list)")
	}
}
