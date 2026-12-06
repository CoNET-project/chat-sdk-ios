import XCTest
@testable import ConetChatSDK

final class HostFailureClassTestsIndependent: XCTestCase {
	private func error(_ domain: String, _ code: Int) -> NSError { NSError(domain: domain, code: code, userInfo: [NSLocalizedDescriptionKey: "x"]) }

	func testOnlyABootTimeoutOrAStuckPageIsUnavailable() {
		XCTAssertTrue(BeamioOpenPgpHost.isHostUnavailable(error("BeamioOpenPgp", -1)), "boot timeout")
		XCTAssertTrue(BeamioOpenPgpHost.isHostUnavailable(error("BeamioOpenPgp", -7)), "stuck")
		XCTAssertFalse(BeamioOpenPgpHost.isHostUnavailable(error("BeamioOpenPgp", -8)), "teardown: the account is changing")
		for code in [-2, -3, -4, -5, -6, 0, 1, -9, 7] { XCTAssertFalse(BeamioOpenPgpHost.isHostUnavailable(error("BeamioOpenPgp", code)), "code \(code)") }
		XCTAssertFalse(BeamioOpenPgpHost.isHostUnavailable(error("WKErrorDomain", -1)), "another domain with the same code")
		XCTAssertFalse(BeamioOpenPgpHost.isHostUnavailable(error("WKErrorDomain", -7)))
		XCTAssertFalse(BeamioOpenPgpHost.isHostUnavailable(error("", -1)))
		struct Plain: Error {}
		XCTAssertFalse(BeamioOpenPgpHost.isHostUnavailable(Plain()), "a Swift error with no domain of ours")
	}

	func testTheDiagnosticLineCarriesOnlyCodeTimeAndRetry() {
		let line = BeamioOpenPgpHost.verifyFailureDiagnostic(error("BeamioOpenPgp", -1), elapsedMs: 8123, retried: true)
		XCTAssertEqual(line, "domain=BeamioOpenPgp code=-1 ms=8123 retried=true")
		// the error text is not in it
		XCTAssertFalse(line.contains("x"), line)
	}
}
