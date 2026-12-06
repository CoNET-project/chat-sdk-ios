import XCTest
@testable import ConetChatSDK

/// ChatDaemon protocol v1 conformance (iOS). Reads the shared vectors
/// `Resources/chat-daemon-vectors.v1.json` — a copy of the spec's file in
/// `@conet.project/chat-sdk` (`scripts/sync-protocol-vectors.sh`), the same
/// vectors the TS Worker and chat-sdk-android test against.
///
/// Run on a simulator (crypto runs in WKWebView):
/// xcodebuild test -scheme ConetChatSDK -destination 'platform=iOS Simulator,name=iPhone 17'
@MainActor
final class ChatDaemonConformanceTests: XCTestCase {
	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
	}

	private static var cached: [String: Any]?

	private var vectors: [String: Any] {
		get throws {
			if let v = Self.cached { return v }
			let url = try XCTUnwrap(Bundle.module.url(forResource: "chat-daemon-vectors.v1", withExtension: "json"))
			let obj = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
			Self.cached = obj
			return obj
		}
	}

	private var host: BeamioOpenPgpHost { BeamioOpenPgpHost.shared }

	private func keys() throws -> [String: [String: String]] {
		try XCTUnwrap(try vectors["keys"] as? [String: [String: String]])
	}

	private func call<T>(_ body: (@escaping (Result<T, Error>) -> Void) -> Void) async throws -> T {
		try await withCheckedThrowingContinuation { cont in
			body { cont.resume(with: $0) }
		}
	}

	private func json(_ text: String) throws -> Any {
		try JSONSerialization.jsonObject(with: Data(text.utf8))
	}

	private func assertJsonEqual(_ a: Any?, _ b: Any?, _ message: String, file: StaticString = #filePath, line: UInt = #line) {
		let lhs = a.map { NSArray(object: $0) }
		let rhs = b.map { NSArray(object: $0) }
		XCTAssertEqual(lhs, rhs, message, file: file, line: line)
	}

	// MARK: - hello

	func testHelloMatchesVectors() throws {
		let hello = try XCTUnwrap(try vectors["hello"] as? [String: Any])
		let all = try XCTUnwrap(hello["capabilities"] as? [String])
		let ios = try XCTUnwrap((hello["implementations"] as? [String: Any])?["ios"] as? [String: Any])
		let v4URL = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
			.appendingPathComponent("Resources/voice-v4/vectors/hello/capability.json")
		let v4 = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: v4URL)) as? [String: Any])
		let v4Ios = try XCTUnwrap((v4["platforms"] as? [String: Any])?["ios"] as? [String: Any])
		let v4Release = try XCTUnwrap(v4Ios["release"] as? [String])
		let v4Qa = try XCTUnwrap(v4Ios["qa"] as? [String])
		let result = BeamioConetChatProtocol.helloResult()
		XCTAssertEqual(try vectors["protocolVersion"] as? Int, BeamioConetChatProtocol.protocolVersion)
		XCTAssertEqual(result["protocolVersion"] as? Int, ios["protocolVersion"] as? Int)
		XCTAssertEqual(result["minProtocolVersion"] as? Int, ios["minProtocolVersion"] as? Int)
		XCTAssertEqual(result["implementation"] as? String, "ios")
		let oldIos = try XCTUnwrap(ios["capabilities"] as? [String])
		XCTAssertEqual(Array(v4Release.prefix(oldIos.count)), oldIos)
		XCTAssertTrue(oldIos.allSatisfy { all.contains($0) })
		#if BEAMIO_QA_BUILD
		XCTAssertEqual(result["capabilities"] as? [String], v4Qa)
		#else
		XCTAssertEqual(result["capabilities"] as? [String], v4Release)
		#endif
		let version = try XCTUnwrap(result["sdkVersion"] as? String)
		XCTAssertNotNil(version.range(of: #"^\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$"#, options: .regularExpression), "X.Y.Z with an optional release suffix")
	}

	/// Decrypts an envelope with the native OpenPGP layer (X-19, gopenpgp v3.5.2): the production decrypt of this branch (25.52 r3). The
	/// private armor is the vector's own test key, read from the vector file, never from storage and never from a WebView. Nothing is logged.
	/// macOS test builds do not link X-19: the case is skipped there; the iOS simulator runs it.
	private func decrypt(_ armor: String, with which: String) async throws -> (text: String, armorHash: String) {
		try XCTSkipUnless(BeamioPGPNative.linked, "X-19 is not linked in this build (macOS test build); the iOS simulator runs this case")
		let privateArmor = try XCTUnwrap(try keys()[which]?["privateArmored"], "the vector key \(which)")
		switch BeamioPGPNative.decryptArmoredText(privateArmor: privateArmor, armoredMessage: armor) {
		case .plain(let plain):
			return (String(decoding: plain, as: UTF8.self), BeamioConetChatListenSession.armorHash(armor))
		case .notUTF8, .failed:
			XCTFail("the native decrypt of \(which) failed")
			throw NSError(domain: "ChatDaemonConformanceTests", code: 1, userInfo: [NSLocalizedDescriptionKey: "native decrypt failed"])
		}
	}

	private func decodeLiteral(_ text: String, _ encoding: String) throws -> Any {
		if encoding == "base64-json" {
			let data = try XCTUnwrap(Data(base64Encoded: text))
			return try JSONSerialization.jsonObject(with: data)
		}
		return try json(text)
	}

	override func tearDown() {
		NativeAccountPointerIsolation.end()
		super.tearDown()
	}

}
