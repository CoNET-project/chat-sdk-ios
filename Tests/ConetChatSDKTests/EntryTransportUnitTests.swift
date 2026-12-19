import XCTest
import Network
@testable import ConetChatSDK

/// Pure units: roster read cache, transport epoch tracker, SSE attempt plan, plain connect deadline,
/// and the window of plain-HTTP failures in the transport book. No network, no keychain.
final class EntryTransportUnitTests: XCTestCase {
	private typealias Node = BeamioChatPgpKeychain.SiNode

	/// The roster is parsed once and served from memory until a write path invalidates it.
	func testRosterIsParsedOnceForManyReads() {
		var loads = 0
		let node = Node(ip: "1.1.1.1", domain: "entry0", region: "t", armoredPublicKey: "a")
		let cache = BeamioRosterCache(load: { loads += 1; return [node] })
		for _ in 0 ..< 100 { _ = cache.nodes() }
		XCTAssertEqual(loads, 1, "the roster must be parsed once and served from memory")
		cache.invalidate()
		_ = cache.nodes()
		XCTAssertEqual(loads, 2, "a write path invalidates the cache")
	}

	/// A table written by a write path is read after invalidation, and not before.
	func testCachedTableIsServedUntilInvalidated() {
		var table = [Node(ip: "1.1.1.1", domain: "entry0", region: "t", armoredPublicKey: "a")]
		let cache = BeamioRosterCache(load: { table })
		XCTAssertEqual(cache.nodes().first?.ip, "1.1.1.1")
		table = [Node(ip: "2.2.2.2", domain: "entry0", region: "t", armoredPublicKey: "a")]
		XCTAssertEqual(cache.nodes().first?.ip, "1.1.1.1", "cached until a write path invalidates it")
		cache.invalidate()
		XCTAssertEqual(cache.nodes().first?.ip, "2.2.2.2", "the new table is read right after invalidation")
	}

	/// The tracker reports a change once per transition, per domain.
	func testEpochChangeIsReportedOncePerTransition() {
		var tracker = TransportEpochTracker()
		XCTAssertFalse(tracker.observe("entry0", epoch: 1), "the first observation is not a change")
		XCTAssertFalse(tracker.observe("entry0", epoch: 1))
		XCTAssertTrue(tracker.observe("entry0", epoch: 2))
		XCTAssertFalse(tracker.observe("entry0", epoch: 2))
		XCTAssertFalse(tracker.observe("entry1", epoch: 7), "domains are tracked separately")
	}

	/// A plain attempt that fails before the 2xx header falls back to https once; https never falls back.
	func testSsePlainAttemptFallsBackToHttpsOnlyOnce() {
		XCTAssertEqual(SseAttemptPlan.afterPreOpenFailure(transport: .httpIp, alreadyFellBack: false), .fallbackHttps)
		XCTAssertEqual(SseAttemptPlan.afterPreOpenFailure(transport: .httpIp, alreadyFellBack: true), .finish)
		XCTAssertEqual(SseAttemptPlan.afterPreOpenFailure(transport: .httpsDomain, alreadyFellBack: false), .finish)
	}

	/// A plain connect that may fall back is capped at max(0.5, min(2, timeout - 1.5)); https keeps the caller's timeout.
	func testSsePlainConnectLeavesHttpsItsMinimumWindow() {
		XCTAssertEqual(SseAttemptPlan.connectCap(transport: .httpIp, connectTimeout: 12), 2)
		XCTAssertEqual(SseAttemptPlan.connectCap(transport: .httpIp, connectTimeout: 3), 1.5)
		XCTAssertEqual(SseAttemptPlan.connectCap(transport: .httpIp, connectTimeout: 1), 0.5)
		XCTAssertEqual(SseAttemptPlan.connectCap(transport: .httpsDomain, connectTimeout: 12), 12)
	}

	/// A single attempt has no second protocol to leave room for: its plain connect is capped at 2 s.
	func testSingleAttemptPlainConnectIsCappedAtTwoSeconds() {
		let now = Date(timeIntervalSince1970: 0)
		var plainCaps: [TimeInterval] = []
		let target = EntryNode(ip: "8.8.8.8", domain: "entry0", armoredPublicKey: "k", transport: .httpIp, latencyMs: 10)
		let d = EntryPoolDependencies(
			clock: { now },
			roster: { [] },
			plain: { _, _, _, _, _, _, _, cap in
				plainCaps.append(cap)
				return EntryWireReply(status: 0, error: "connect_timeout", connected: false, sent: false)
			},
			tls: { _, _, _, _, _, _, _ in EntryWireReply(status: 0, error: "unused", connected: false, sent: false) },
			openHot: { _, _, _, _ in nil },
			tableVerified: { true },
			monitorNetwork: false
		)
		_ = EntrySender.send(node: target, body: Data("{}".utf8), uncertainResend: false, singleAttempt: true, timeout: 12, deps: d)
		XCTAssertEqual(plainCaps, [2])
	}

	/// A plain failure older than 120 s does not count toward the global degrade when https answers later.
	func testExpiredPlainFailureDoesNotCountTowardGlobalDegrade() {
		let book = EntryTransportBook()
		let t0 = Date(timeIntervalSince1970: 1_800_000_000)
		for ip in ["1.1.1.1", "2.2.2.2", "3.3.3.3"] { book.httpFailed(ip, now: t0) }
		let late = t0.addingTimeInterval(121)
		for ip in ["1.1.1.1", "2.2.2.2", "3.3.3.3"] { book.httpsSucceeded(ip, now: late) }
		XCTAssertFalse(book.isDegraded("9.9.9.9", now: late), "an expired plain failure must not feed the global count")
	}

	/// Three confirmed plain failures inside the window still degrade the whole table.
	func testThreeConfirmedPlainFailuresInsideTheWindowDegradeGlobally() {
		let book = EntryTransportBook()
		let t0 = Date(timeIntervalSince1970: 1_800_000_000)
		for ip in ["1.1.1.1", "2.2.2.2", "3.3.3.3"] { book.httpFailed(ip, now: t0) }
		let soon = t0.addingTimeInterval(10)
		for ip in ["1.1.1.1", "2.2.2.2", "3.3.3.3"] { book.httpsSucceeded(ip, now: soon) }
		XCTAssertTrue(book.isDegraded("9.9.9.9", now: soon.addingTimeInterval(1)))
	}


	/// Nothing of a fallen-back plain attempt is carried into the https head that follows.
	func testPlainRedirectBodyIsNotCarriedIntoTheHttpsAttempt() {
		var parser = SseHeadParser()
		parser.begin(plain: true)
		let plainStep = parser.feed(Data("HTTP/1.1 302 Found\r\nLocation: http://elsewhere.test/\r\n\r\nSTALE-302-BODY".utf8), plain: true)
		XCTAssertEqual(plainStep, .preOpenFailure("HTTP 302"))
		parser.begin(plain: false)
		let step = parser.feed(Data("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: 1\n\n".utf8), plain: false)
		XCTAssertEqual(step, .open(chunked: false))
		XCTAssertEqual(parser.buffer, Data("data: 1\n\n".utf8), "no byte of the plain attempt is left in the https body")
	}

	func testPlainTwoHundredWithoutEventStreamIsAnInterception() {
		var parser = SseHeadParser()
		parser.begin(plain: true)
		let step = parser.feed(Data("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>".utf8), plain: true)
		XCTAssertEqual(step, .preOpenFailure("intercepted"))
	}

	func testHttpsRedirectIsRejectedWithoutAFallback() {
		var parser = SseHeadParser()
		parser.begin(plain: false)
		let step = parser.feed(Data("HTTP/1.1 302 Found\r\nLocation: x\r\n\r\n".utf8), plain: false)
		XCTAssertEqual(step, .rejected("redirect_refused"))
	}

	func testHeadWithoutTerminatorFailsPastTheBufferLimit() {
		var parser = SseHeadParser()
		parser.begin(plain: false)
		let step = parser.feed(Data(repeating: 0x61, count: 64 * 1024 + 1), plain: false)
		XCTAssertEqual(step, .preOpenFailure("connect:bad_response"))
	}

	func testChunkedFramingIsReadFromTheHead() {
		var parser = SseHeadParser()
		parser.begin(plain: false)
		let step = parser.feed(Data("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n".utf8), plain: false)
		XCTAssertEqual(step, .open(chunked: true))
	}
}
