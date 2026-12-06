import WebKit
import XCTest
@testable import ConetChatSDK

/// The OpenPGP host must not hang when its WebView content process dies without
/// telling us: every JS call has a watchdog that rebuilds the page and runs the
/// call once more, while normal (also large, also queued) work never trips it.
/// Real WKWebView; run with `swift test` on a Mac or on an iOS simulator.
final class OpenPgpHostWatchdogTests: XCTestCase {
	private typealias Host = BeamioOpenPgpHost
	private var host: Host { .shared }

	private static let keys: [String: [String: String]] = {
		let url = Bundle.module.url(forResource: "chat-daemon-vectors.v1", withExtension: "json")!
		let obj = try! JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
		return obj["keys"] as! [String: [String: String]]
	}()
	private var publicKey: String { Self.keys["userPgp"]!["publicArmored"]! }
	private var privateKey: String { Self.keys["userPgp"]!["privateArmored"]! }

	// MARK: - Helpers (log only sizes and times, never content or keys)

	@discardableResult
	private func timed<T>(
		_ label: String, timeout: TimeInterval = 60,
		_ body: (@escaping (Result<T, Error>) -> Void) -> Void
	) -> (value: T?, ms: Int) {
		let e = expectation(description: label)
		var value: T?
		let t0 = Date()
		var ms = 0
		body { r in
			ms = Int(Date().timeIntervalSince(t0) * 1000)
			if case .success(let v) = r { value = v } else { XCTFail("\(label) failed") }
			e.fulfill()
		}
		wait(for: [e], timeout: timeout)
		return (value, ms)
	}

	private func encrypt(_ text: String, _ label: String) -> (String?, Int) {
		let r: (value: String?, ms: Int) = timed(label) { host.encrypt(plaintext: text, publicKeyArmor: publicKey, completion: $0) }
		return (r.value, r.ms)
	}

	private func killContentProcess(alsoNotify: Bool = false) {
		let e = expectation(description: "kill")
		DispatchQueue.main.async {
			if let wv = self.host.webView {
				_ = wv.perform(Selector(("_killWebContentProcess")))
				if alsoNotify { self.host.webViewWebContentProcessDidTerminate(wv) }
			}
			e.fulfill()
		}
		wait(for: [e], timeout: 5)
	}

	/// Random base64 text (no shortcut from repeated input).
	private func payload(bytes: Int) -> String {
		var raw = [UInt8](repeating: 0, count: bytes * 3 / 4 + 3)
		for i in raw.indices { raw[i] = UInt8.random(in: 0...255) }
		return String(Data(raw).base64EncodedString().prefix(bytes))
	}

	override func tearDown() {
		Host.timeScale = 1
		super.tearDown()
	}

	/// Content process killed with no callback at all: the next call is rescued
	/// by the watchdog (rebuild + one retry) within its window.
	///
	/// The kill (`_killWebContentProcess`, a private selector) is asynchronous and, in a loaded run, can fail to take effect at all: a call answered in about a
	/// millisecond by the still-running old process, and no termination callback within seconds (seen once in a full run: "1 ms", resetCount unchanged for
	/// 5 s). Then the property under test, recovery after the process dies, is not exercised. So the test first proves that a kill took effect (a termination or a
	/// watchdog rescue happened); it tries up to three times, and only when the platform never killed the process is the test skipped, by name and with the
	/// reason. When a kill did take effect, every assertion below holds as before: a real regression of the recovery still fails here.
	func testCallRecoversAfterSilentProcessKill() throws {
		_ = encrypt("warm", "warm")
		for attempt in 1 ... 3 {
			let terminations = host.terminationCount
			let watchdogs = host.watchdogCount
			killContentProcess()
			let (armor, ms) = encrypt("after kill", "after kill")
			print("[watchdog] attempt \(attempt): call after the kill answered in \(ms) ms")
			// the kill took effect when the content process was reported terminated or the watchdog had to rescue the call; wait up to 3 s for either.
			// `resetCount` is not the evidence: it also moves for a boot timeout, a foreground probe, a teardown or a failed call, so a rebuild from
			// another cause could pass for a kill. `terminationCount` moves only for a terminated content process, `watchdogCount` only for a rescue.
			let deadline = Date().addingTimeInterval(3)
			while host.terminationCount <= terminations, host.watchdogCount <= watchdogs, Date() < deadline {
				let tick = expectation(description: "tick")
				DispatchQueue.main.asyncAfter(deadline: .now() + 0.05) { tick.fulfill() }
				wait(for: [tick], timeout: 2)
			}
			guard host.terminationCount > terminations || host.watchdogCount > watchdogs else { continue }
			// the premise holds: the call must have recovered, within its window, and the host must be steady afterwards
			XCTAssertTrue(armor?.contains("BEGIN PGP MESSAGE") == true)
			XCTAssertLessThan(Double(ms) / 1000, Host.timeout(for: .crypto(bytes: 100)) + Host.bootTimeout(foreground: false))
			let (_, again) = encrypt("steady", "steady")
			XCTAssertLessThan(Double(again) / 1000, 2)
			return
		}
		throw XCTSkip("the platform did not kill the content process in 3 attempts (no termination and no watchdog rescue): recovery was not exercised")
	}

	/// The evidence of a kill is only a termination: a teardown rebuilds the host (resetCount moves) and leaves terminationCount alone, a reported termination
	/// moves both. This is why the premise of the silent-kill test is not resetCount.
	func testTerminationCountMovesOnlyForATermination() {
		_ = encrypt("warm", "warm")
		var resets = host.resetCount, terminations = host.terminationCount
		// `tearDown` is asynchronous (it hops to the main queue), so the check waits for a second hop behind it
		let torn = expectation(description: "teardown")
		DispatchQueue.main.async {
			self.host.tearDown(reason: "test")
			DispatchQueue.main.async { torn.fulfill() }
		}
		wait(for: [torn], timeout: 5)
		XCTAssertEqual(host.resetCount, resets + 1, "a teardown is a rebuild")
		XCTAssertEqual(host.terminationCount, terminations, "and not a termination")
		_ = encrypt("warm again", "warm again")
		resets = host.resetCount; terminations = host.terminationCount
		let notified = expectation(description: "terminated")
		DispatchQueue.main.async {
			if let wv = self.host.webView { self.host.webViewWebContentProcessDidTerminate(wv) }
			notified.fulfill()
		}
		wait(for: [notified], timeout: 5)
		XCTAssertEqual(host.terminationCount, terminations + 1, "a reported termination moves it")
		XCTAssertEqual(host.resetCount, resets + 1, "and rebuilds the host")
		_ = encrypt("steady", "steady")
	}
}
