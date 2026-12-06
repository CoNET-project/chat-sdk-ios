import Foundation
import XCTest
@testable import ConetChatSDK

final class BeamioAccountBindingTransportTestsIndependent: XCTestCase {
	private let eoa = "0x9858effd232b4033e47d90003d41ec34ecaeda94"

	enum Mode {
		case status(Int, Data)
		case failure(URLError.Code)
		case hang
	}

	final class StubProtocol: URLProtocol {
		static var mode: Mode?
		static var requests = 0

		override class func canInit(with request: URLRequest) -> Bool {
			mode != nil && request.url?.host == BeamioRecoveryRegistry.endpoint.host
		}

		override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

		override func startLoading() {
			StubProtocol.requests += 1
			switch StubProtocol.mode {
			case .status(let code, let body)?:
				let response = HTTPURLResponse(url: request.url!, statusCode: code, httpVersion: "HTTP/1.1", headerFields: nil)!
				client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
				client?.urlProtocol(self, didLoad: body)
				client?.urlProtocolDidFinishLoading(self)
			case .failure(let code)?:
				client?.urlProtocol(self, didFailWithError: URLError(code))
			case .hang?, nil:
				break
			}
		}

		override func stopLoading() {}
	}

	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
		BeamioAccountBindingLookup.transport = BeamioAccountBindingLookup.defaultTransport
		BeamioAccountBindingLookup.localState = { _ in (present: false, unreadable: false) }
		StubProtocol.mode = nil
		StubProtocol.requests = 0
		URLProtocol.registerClass(StubProtocol.self)
	}

	override func tearDown() {
		URLProtocol.unregisterClass(StubProtocol.self)
		StubProtocol.mode = nil
		BeamioAccountBindingLookup.localState = BeamioAccountBindingLookup.defaultLocalState
		NativeAccountPointerIsolation.end()
		super.tearDown()
	}

	private func body(_ object: [String: Any]) -> Data {
		(try? JSONSerialization.data(withJSONObject: object)) ?? Data()
	}

	/// A JSON-RPC revert with AccountNotFound data, over the real transport: no binding.
	func testRealTransportAccountNotFoundIsNoBinding() {
		StubProtocol.mode = .status(200, body(["jsonrpc": "2.0", "id": 1,
		                                       "error": ["code": 3, "message": "execution reverted", "data": "0xfaba8ebe"]]))
		XCTAssertEqual(BeamioAccountBindingLookup.lookup(.eoa(eoa)), .noBinding)
		XCTAssertEqual(StubProtocol.requests, 1, "one request, and no second endpoint")
	}

	/// HTTP 503 is a failure, never a no-record answer.
	func testRealTransportHTTP503IsUnavailable() {
		StubProtocol.mode = .status(503, Data())
		XCTAssertEqual(BeamioAccountBindingLookup.lookup(.eoa(eoa)), .unavailable("http"))
		XCTAssertEqual(StubProtocol.requests, 1)
	}

	/// Connection refused is a failure, never a no-record answer.
	func testRealTransportConnectionRefusedIsUnavailable() {
		StubProtocol.mode = .failure(.cannotConnectToHost)
		XCTAssertEqual(BeamioAccountBindingLookup.lookup(.eoa(eoa)), .unavailable("transport"))
	}

	/// A request that never completes is cut at the total budget: unavailable, and not after more than the budget plus a margin.
	func testRealTransportTimeoutIsUnavailableWithinTheBudget() {
		StubProtocol.mode = .hang
		let started = Date()
		XCTAssertEqual(BeamioAccountBindingLookup.lookup(.eoa(eoa)), .unavailable("timeout"))
		XCTAssertLessThan(Date().timeIntervalSince(started), BeamioAccountBindingLookup.totalBudget + 1.5)
	}
}
