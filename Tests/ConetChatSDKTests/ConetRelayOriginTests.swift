import Foundation
import XCTest
@testable import ConetChatSDK

final class ConetRelayOriginTests: XCTestCase {
	func testRelayURLIsBuiltFromOneASCIIEntryLabel() {
		XCTAssertEqual(BeamioConetOrigin.relayURL(routeID: "aBcD-123")?.absoluteString,
		               "https://abcd-123.conet.network/post")
		for invalid in ["outside.example/collect?", "entry@outside.example", "entry:443", "entry:80",
		                "entry.conet.network", "entry.", "entry/collect", "entry\\collect", "%65ntry",
		                "entry\r\n", " entry", "nodé", "ｅntry", "xn--nod-dma", "-entry", "entry-", ""] {
			XCTAssertNil(BeamioConetOrigin.relayURL(routeID: invalid), invalid)
		}
	}

	func testParsedOriginRequiresHTTPSAndConetSubdomain() {
		XCTAssertEqual(BeamioConetOrigin.httpsURL("HTTPS://N1.CoNET.Network/post").flatMap(BeamioConetOrigin.httpsHost), "n1.conet.network")
		for invalid in ["https://outside.example/collect?", "https://conet.network/post",
		                "https://evilconet.network/post", "https://entry.conet.network.outside.example/post",
		                "https://entry.conet.network@outside.example/post",
		                "https://outside.example@entry.conet.network/post",
		                "https://entry.conet.network:443/post", "https://entry.conet.network:/post",
		                "https://entry.conet.network:8443/post", "https://entry.conet.network./post",
		                "https://entry。conet.network/post", "https://nodé.conet.network/post",
		                "https://xn--nod-dma.conet.network/post", "https://entry%2econet.network/post",
		                "http://entry.conet.network/post", "//entry.conet.network/post"] {
			XCTAssertNil(BeamioConetOrigin.httpsURL(invalid), invalid)
		}
	}

	func testInvalidOriginsDoNotCreateRequestsOrStreams() throws {
		let url = try XCTUnwrap(URL(string: "https://outside.example/collect?"))
		XCTAssertNil(BeamioConetOrigin.dataTask(with: URLRequest(url: url)) { _, _, _ in
			XCTFail("no network task")
		})
		let result = BeamioSiCipherPost.relayPost(routeID: "outside.example/collect?", armor: "unused", timeout: 0.1)
		XCTAssertEqual(result.status, 0)
		XCTAssertEqual(result.error, "invalid_origin")
		var reason: String?
		XCTAssertNil(BeamioSiCipherPost.postSse(url: url, armor: "-----BEGIN PGP MESSAGE-----",
		                                      onEvent: { _ in XCTFail("no event") }, onClosed: { reason = $0 }))
		XCTAssertEqual(reason, "invalid_origin")
	}

	func testRPCDelegateRejectsEveryRedirect() throws {
		let origin = try XCTUnwrap(URL(string: "https://rpc1.conet.network/"))
		let task = BeamioConetOrigin.session.dataTask(with: origin)
		defer { task.cancel() }
		let delegate = BeamioConetOrigin.NoRedirect()
		for target in ["https://outside.example/collect?", "https://rpc2.conet.network/",
		               "https://rpc1.conet.network:8443/", "https://rpc1.conet.network/other"] {
			let url = try XCTUnwrap(URL(string: target))
			let response = try XCTUnwrap(HTTPURLResponse(url: origin, statusCode: 307, httpVersion: nil,
			                                          headerFields: ["Location": target]))
			delegate.urlSession(BeamioConetOrigin.session, task: task, willPerformHTTPRedirection: response,
			                    newRequest: URLRequest(url: url)) { XCTAssertNil($0, target) }
		}
	}
}
