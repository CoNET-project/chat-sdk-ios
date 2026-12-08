import Foundation
import XCTest
@testable import ConetChatSDK

/// The busy-first rules of an inbound call: a call that arrives while another call is unfinished is silent. The host's busy answer is a
/// test double (the provider). Synthetic ids and addresses only.
final class BusyFirstTests: XCTestCase {
	private let local = "0x1563915e194d8cfba1943570603f7606a3115508"
	private let session = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"
	private let callX = "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1"
	private let callA = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
	private let callB = "a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2"
	private let callC = "a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3"
	private var host = BusyHost()

	override func setUp() {
		super.setUp()
		BeamioNativeBusyGate.forgetSilent()
		host = BusyHost()
		BeamioNativeBusyGate.register { [host] callId, sessionId in host.answer(excludingCallId: callId, excludingSessionId: sessionId) }
	}

	override func tearDown() {
		BeamioNativeBusyGate.register(nil)
		BeamioNativeBusyGate.forgetSilent()
		super.tearDown()
	}

	/// Routes one offer of `callId` through the gate and reports whether it was silent. `rang` and `silent` count the two outcomes.
	private func route(_ callId: String, _ counts: Counts) -> Bool {
		BeamioNativeBusyGate.routeOffer(
			localEoa: local, callId: callId, sessionId: session,
			silent: { counts.silent.add() }, judge: { counts.rang.add() }
		)
	}

	// MARK: - the provider and the decision

	func testBusyFirst_noProviderMeansNotBusy() {
		BeamioNativeBusyGate.register(nil)
		XCTAssertFalse(BeamioNativeBusyGate.isBusy(excludingCallId: callA, excludingSessionId: session), "no provider: nothing is busy")
		let counts = Counts()
		XCTAssertFalse(route(callA, counts), "no provider: the offer rings")
		XCTAssertEqual(counts.rang.value, 1)
		XCTAssertEqual(counts.silent.value, 0)
	}

	func testBusyFirst_sameCallerRedialAfterHangupRings() {
		let counts = Counts()
		XCTAssertFalse(route(callX, counts), "the first call rings")
		XCTAssertTrue(route(callA, counts), "a second call while the first rings is silent")
		host.end(callX)
		// the second call hangs up; the same caller redials at once with a new callId
		XCTAssertFalse(route(callB, counts), "the redial after the hangup rings: a silent memory of an earlier call does not hold it")
		XCTAssertEqual(counts.rang.value, 2, "the first call and the redial each ring once")
		XCTAssertEqual(counts.silent.value, 1)
	}

	func testBusyFirst_sameCallerNewCallWhileRingingIsSilentBusy() {
		let counts = Counts()
		XCTAssertFalse(route(callX, counts))
		XCTAssertTrue(route(callA, counts), "a new callId from the same caller while the first rings is silent")
		XCTAssertEqual(counts.silent.value, 1)
		XCTAssertEqual(counts.rang.value, 1, "the new call is not rung")
		XCTAssertEqual(host.lastAsk?.excludingCallId, callA, "the host is asked about the calls other than the new one")
		XCTAssertEqual(host.unfinishedCalls, [callX], "the first call is still unfinished: the new call did not replace it")
	}

	func testBusyFirst_twoNearlySimultaneousOffersOneRingsOneBusy() {
		host.gap = 0.05
		let counts = Counts()
		let start = DispatchSemaphore(value: 0)
		let group = DispatchGroup()
		for callId in [callA, callB] {
			group.enter()
			DispatchQueue.global().async {
				start.wait()
				_ = BeamioNativeBusyGate.routeOffer(
					localEoa: self.local, callId: callId, sessionId: self.session,
					silent: { counts.silent.add() }, judge: { counts.rang.add() }
				)
				group.leave()
			}
		}
		start.signal()
		start.signal()
		XCTAssertEqual(group.wait(timeout: .now() + 10), .success)
		XCTAssertEqual(counts.rang.value, 1, "exactly one of the two rings")
		XCTAssertEqual(counts.silent.value, 1, "exactly one of the two is busy")
	}

	func testBusyFirst_thirdCallRingsAfterFirstEnds() {
		let counts = Counts()
		XCTAssertFalse(route(callX, counts))
		XCTAssertTrue(route(callA, counts), "the second call is silent while the first rings")
		host.end(callX)
		XCTAssertFalse(route(callC, counts), "after the first call ends, the third call rings: the silent second call holds nothing")
		XCTAssertEqual(counts.rang.value, 2)
		XCTAssertEqual(counts.silent.value, 1)
	}

	func testBusyFirst_ringingCountsWithoutCallScreen() {
		let counts = Counts()
		XCTAssertFalse(route(callX, counts), "the first call rings")
		XCTAssertFalse(BeamioVoiceV4CallStage.hasRetained(callId: callX, sessionId: session, nowMs: 0), "the ringing call has no call stage entry")
		XCTAssertTrue(route(callA, counts), "a ringing call without a call screen still makes the next call silent")
		XCTAssertEqual(counts.silent.value, 1)
	}

	func testBusyFirst_alreadySilentKeyDoesNotAskTheProvider() {
		var asked = 0
		XCTAssertEqual(BeamioBusyDecision.decide(alreadySilent: true, providerBusy: { asked += 1; return false }), .silentBusy)
		XCTAssertEqual(asked, 0, "a key already silent is silent without asking the host")
		XCTAssertEqual(BeamioBusyDecision.decide(alreadySilent: false, providerBusy: { asked += 1; return false }), .ring)
		XCTAssertEqual(asked, 1)
	}

	func testBusyFirst_silentKeysAreCappedAt256() {
		// The cap is 256 (U2). The number is written here, not read from the constant, so a change of the constant is caught by this test.
		XCTAssertEqual(BeamioNativeBusyGate.silentLimit, 256)
		let counts = Counts()
		host.alwaysBusy = true
		// 257 silent calls: the first one is dropped past the cap
		let ids = (1...257).map { String(format: "%032x", $0) }
		for id in ids { XCTAssertTrue(route(id, counts)) }
		XCTAssertEqual(counts.silent.value, 257)
		host.alwaysBusy = false
		XCTAssertFalse(route(ids[0], counts), "the oldest silent key was dropped past the limit, so the offer is judged afresh")
		XCTAssertTrue(route(ids[256], counts), "the newest silent key is still kept")
		XCTAssertEqual(counts.rang.value, 1)
	}

	// MARK: - helpers

	private final class Counts {
		let rang = Counter()
		let silent = Counter()
	}

	private final class Counter {
		private let lock = NSLock()
		private var count = 0
		func add() {
			lock.lock()
			count += 1
			lock.unlock()
		}
		var value: Int {
			lock.lock()
			defer { lock.unlock() }
			return count
		}
	}

	/// The host's busy answer as a test double. A call that rings is unfinished until `end`. `alwaysBusy` answers busy for every call.
	/// `gap` is the time the host takes between judging busy and recording the ringing call: the window a second caller would race into.
	private final class BusyHost {
		private let lock = NSLock()
		private var unfinished: Set<String> = []
		private var asks: [(excludingCallId: String, excludingSessionId: String)] = []
		var alwaysBusy = false
		var gap: TimeInterval = 0

		var lastAsk: (excludingCallId: String, excludingSessionId: String)? {
			lock.lock()
			defer { lock.unlock() }
			return asks.last
		}

		var unfinishedCalls: [String] {
			lock.lock()
			defer { lock.unlock() }
			return unfinished.sorted()
		}

		func answer(excludingCallId: String, excludingSessionId: String) -> Bool {
			lock.lock()
			asks.append((excludingCallId, excludingSessionId))
			let busy = alwaysBusy || unfinished.contains { $0 != excludingCallId }
			lock.unlock()
			if gap > 0 { Thread.sleep(forTimeInterval: gap) }
			if !busy {
				lock.lock()
				unfinished.insert(excludingCallId)
				lock.unlock()
			}
			return busy
		}

		func end(_ callId: String) {
			lock.lock()
			unfinished.remove(callId)
			lock.unlock()
		}
	}
}
