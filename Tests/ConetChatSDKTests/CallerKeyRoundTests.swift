import Foundation
import XCTest
@testable import ConetChatSDK

/// The judgement rounds of the caller key verdict (H46, commit two). One round per key: a request for a key being judged joins it. Only pass and deny are
/// kept; an unconfirmed verdict is never kept. A round ended by an account change answers unconfirmed and writes nothing. The accept entry rechecks an
/// unconfirmed call once, off the main thread, within 4 seconds. The chain is the shared mock transport; synthetic addresses only.
final class CallerKeyRoundTests: XCTestCase {
	private let local = "0x2222222222222222222222222222222222222222"
	private let caller = "0x1111111111111111111111111111111111111111"
	private let now = Date(timeIntervalSince1970: 1_800_000_000)
	private let chain = CallKeyChainMock()
	private let probe = TransportProbe()
	private var savedTransport: (URL, Data) -> Result<Data, Error> = { _, _ in .failure(AddressPGPChain.ReadError.unconfigured) }
	/// The injected clock: every read of the clock moves it 0.1 s, every sleep moves it by the sleep. No real waiting in the retry driver.
	private var fakeNow: TimeInterval = 1_000
	private var savedClock: () -> TimeInterval = { Date().timeIntervalSince1970 }
	private var savedSleep: (TimeInterval) -> Void = { _ in }

	override func setUp() {
		super.setUp()
		savedTransport = AddressPGPChain.transport
		savedClock = AddressPGPChain.retryClock
		savedSleep = AddressPGPChain.retrySleep
		AddressPGPChain.retryClock = { [unowned self] in self.fakeNow += 0.1; return self.fakeNow }
		AddressPGPChain.retrySleep = { [unowned self] seconds in self.fakeNow += seconds }
		chain.install()
		AddressPGPChain.transport = probe.wrap(AddressPGPChain.transport)
		chain.exists = false
		chain.readable = true
		chain.chainIdHex = "0x36ca6"
		BeamioCallerKeyJudge.forgetVerdicts()
		_ = BeamioCallKeyStore.remove(eoa: local)
	}

	override func tearDown() {
		probe.openGate()
		AddressPGPChain.transport = savedTransport
		AddressPGPChain.retryClock = savedClock
		AddressPGPChain.retrySleep = savedSleep
		_ = BeamioCallKeyStore.remove(eoa: local)
		BeamioCallerKeyJudge.forgetVerdicts()
		super.tearDown()
	}

	/// Runs `judgeAsync` and waits for its completion on the main queue; returns the verdict.
	private func judgeOnce(callId: String) -> BeamioCallerKeyJudge.Verdict? {
		let done = expectation(description: "judged")
		var got: BeamioCallerKeyJudge.Verdict?
		BeamioCallerKeyJudge.judgeAsync(callerEoa: caller, localEoa: local, callId: callId, sessionId: "s1") { verdict in
			got = verdict
			done.fulfill()
		}
		wait(for: [done], timeout: 20)
		return got
	}

	/// The accept gate, called off the main thread as the live entry does. The test waits without blocking the main queue.
	private func admitsOffMain(_ offer: [String: Any]) -> Bool {
		let done = expectation(description: "accept gate")
		var result = true
		DispatchQueue.global(qos: .userInitiated).async {
			result = BeamioCallerKeyJudge.admitsAccept(localEoa: self.local, offer: offer)
			done.fulfill()
		}
		wait(for: [done], timeout: 30)
		return result
	}

	// MARK: - what is kept

	func testUnconfirmedIsNotKeptSoTheNextJudgementReadsAgain() {
		chain.readable = false
		let callId = UUID().uuidString
		XCTAssertEqual(BeamioCallerKeyJudge.judge(callerEoa: caller, localEoa: local, callId: callId, sessionId: "s1", now: now), .unconfirmed)
		let afterFirst = probe.count
		XCTAssertEqual(BeamioCallerKeyJudge.judge(callerEoa: caller, localEoa: local, callId: callId, sessionId: "s1", now: now), .unconfirmed)
		XCTAssertGreaterThan(probe.count, afterFirst, "an unconfirmed verdict is not cached, so the chain is read again")
	}

	func testDenyIsKeptAndNotReadAgain() {
		let callId = UUID().uuidString
		XCTAssertEqual(BeamioCallerKeyJudge.judge(callerEoa: caller, localEoa: local, callId: callId, sessionId: "s1", now: now), .denyMismatch)
		let afterFirst = probe.count
		XCTAssertEqual(BeamioCallerKeyJudge.judge(callerEoa: caller, localEoa: local, callId: callId, sessionId: "s1", now: now), .denyMismatch)
		XCTAssertEqual(probe.count, afterFirst, "a kept deny answers without a chain read")
	}

	// MARK: - one round per key

	func testSameKeyRequestsJoinOneRound() {
		let before = probe.count
		XCTAssertNotNil(judgeOnce(callId: UUID().uuidString))
		let oneRound = probe.count - before
		XCTAssertGreaterThan(oneRound, 0)

		let callId = UUID().uuidString
		let start = probe.count
		probe.closeGate()
		let both = expectation(description: "both answered")
		both.expectedFulfillmentCount = 2
		BeamioCallerKeyJudge.judgeAsync(callerEoa: caller, localEoa: local, callId: callId, sessionId: "s1") { _ in both.fulfill() }
		BeamioCallerKeyJudge.judgeAsync(callerEoa: caller, localEoa: local, callId: callId, sessionId: "s1") { _ in both.fulfill() }
		probe.openGate()
		wait(for: [both], timeout: 20)
		XCTAssertEqual(probe.count - start, oneRound, "the second request joined the running round and read nothing of its own")
	}

	func testForgetAnswersARunningRoundUnconfirmedAndKeepsNothing() {
		let callId = UUID().uuidString
		probe.closeGate()
		let done = expectation(description: "answered")
		var got: BeamioCallerKeyJudge.Verdict?
		BeamioCallerKeyJudge.judgeAsync(callerEoa: caller, localEoa: local, callId: callId, sessionId: "s1") { verdict in
			got = verdict
			done.fulfill()
		}
		BeamioCallerKeyJudge.forgetVerdicts()
		probe.openGate()
		wait(for: [done], timeout: 20)
		XCTAssertEqual(got, .unconfirmed)
		let afterForget = probe.count
		_ = BeamioCallerKeyJudge.judge(callerEoa: caller, localEoa: local, callId: callId, sessionId: "s1", now: now)
		XCTAssertGreaterThan(probe.count, afterForget, "nothing from the closed round was kept")
	}

	// MARK: - the accept gate

	func testAcceptRechecksAnUnconfirmedCallOnce() {
		chain.readable = false
		let callId = UUID().uuidString
		XCTAssertEqual(BeamioCallerKeyJudge.judge(callerEoa: caller, localEoa: local, callId: callId, sessionId: "s1", now: now), .unconfirmed)
		let offer: [String: Any] = ["callId": callId, "sessionId": "s1", "from": caller]
		let before = probe.count
		XCTAssertFalse(admitsOffMain(offer))
		let afterFirst = probe.count
		XCTAssertGreaterThan(afterFirst, before, "the first accept rechecks the chain")
		XCTAssertFalse(admitsOffMain(offer))
		XCTAssertEqual(probe.count, afterFirst, "the second accept does not recheck again")
	}

	func testAcceptRefusesACallNeverJudgedWithoutReading() {
		let callId = UUID().uuidString
		let offer: [String: Any] = ["callId": callId, "sessionId": "s1", "from": caller]
		let before = probe.count
		XCTAssertFalse(admitsOffMain(offer))
		XCTAssertEqual(probe.count, before, "a call never judged is refused, with no chain read")
	}

	/// The recheck (read and wait together) gives up within 4 seconds of the injected clock, even when the node never answers (H46 r4).
	func testAcceptRecheckReturnsWithinFourSecondsOnTheInjectedClock() {
		chain.readable = false
		let callId = UUID().uuidString
		XCTAssertEqual(BeamioCallerKeyJudge.judge(callerEoa: caller, localEoa: local, callId: callId, sessionId: "s1", now: now), .unconfirmed)
		probe.closeGate()
		let offer: [String: Any] = ["callId": callId, "sessionId": "s1", "from": caller]
		let started = AddressPGPChain.retryClock()
		XCTAssertFalse(admitsOffMain(offer))
		let elapsed = AddressPGPChain.retryClock() - started
		XCTAssertLessThanOrEqual(elapsed, 4.5, "the accept recheck gives up at its 4 second limit on the injected clock")
	}
}

/// Counts the chain requests and can hold them at a gate, so a test can overlap two requests for one key. Test only.
private final class TransportProbe {
	private let condition = NSCondition()
	private var gated = false
	private var calls = 0

	func wrap(_ inner: @escaping (URL, Data) -> Result<Data, Error>) -> (URL, Data) -> Result<Data, Error> {
		return { [self] url, body in
			condition.lock()
			calls += 1
			while gated { condition.wait() }
			condition.unlock()
			return inner(url, body)
		}
	}

	var count: Int {
		condition.lock()
		defer { condition.unlock() }
		return calls
	}

	func closeGate() {
		condition.lock()
		gated = true
		condition.unlock()
	}

	func openGate() {
		condition.lock()
		gated = false
		condition.broadcast()
		condition.unlock()
	}
}
