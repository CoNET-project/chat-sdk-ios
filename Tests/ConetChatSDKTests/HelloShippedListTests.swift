import CryptoKit
import Foundation
import XCTest
@testable import ConetChatSDK

	/// The shipped `hello` list preserves parent capabilities in order, then adds V4 and the window wallet credential capability.
	/// `shell.chat.local-first.v1` is not in the iOS list; tests assert that marker is absent.
final class HelloShippedListTests: XCTestCase {
	static let shippedIosList: [String] = [
		"identity.provision",
		"signing.local",
		"lifecycle.daemon",
		"inbound.deferAck",
		"inbound.generation.v1",
		"history.v2",
		"call.control",
		"voice.delegated",
		"presence.query",
		"mailbox.command",
		"mailbox.probe.sign.v1",
		"chat.imageUpload.v1",
		"chat.fileUpload.v1",
		"chat.voiceUpload.v1",
		"send.mailboxWrap",
		"history.local.v1",
		"history.page.v1",
		"layout.cache.v1",
		"identity.kpresent.v1",
		"identity.native-keys.v1",
		"receipt.delivery.v1",
		"identity.first.status.v1",
		"voiceCallV4",
		"wallet.credential.v1",
	]

	private static let registeredVectorSha = "ce5fad6366743c706d7213e83175e6b9fee9a2b1f327ddc177b9dc7797cee88f"

	func testTheShippedIosListPreservesParentOrderAndAddsV4() throws {
		#if !BEAMIO_QA_BUILD
		XCTAssertEqual(BeamioConetChatProtocol.capabilities, Self.shippedIosList)
		XCTAssertEqual(BeamioConetChatProtocol.helloResult()["capabilities"] as? [String], Self.shippedIosList)
		XCTAssertEqual(Self.shippedIosList.count, 24)
		XCTAssertFalse(BeamioConetChatProtocol.capabilities.contains("shell.chat.local-first.v1"))
		XCTAssertFalse(Self.shippedIosList.contains("shell.chat.local-first.v1"))
		XCTAssertFalse(BeamioConetChatProtocol.capabilities.contains("wallet.passcode.v1"))
		XCTAssertFalse(Self.shippedIosList.contains("wallet.passcode.v1"))
		#else
		XCTAssertEqual(Array(BeamioConetChatProtocol.capabilities.prefix(Self.shippedIosList.count)), Self.shippedIosList)
		XCTAssertFalse(BeamioConetChatProtocol.capabilities.contains("shell.chat.local-first.v1"))
		XCTAssertFalse(BeamioConetChatProtocol.capabilities.contains("wallet.passcode.v1"))
		#endif
	}

	func testTheSharedVectorFileIsTheRegisteredOneAndItsIosListIsTheShippedList() throws {
		let url = try XCTUnwrap(Bundle.module.url(forResource: "chat-daemon-vectors.v1", withExtension: "json"))
		let data = try Data(contentsOf: url)
		let digest = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
		XCTAssertEqual(digest, Self.registeredVectorSha, "the original chat daemon vector has the registered digest")
		let root = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
		let hello = try XCTUnwrap(root["hello"] as? [String: Any])
		let ios = try XCTUnwrap((hello["implementations"] as? [String: Any])?["ios"] as? [String: Any])
 // Parent chat-daemon baseline (frozen SHA above) still lists wallet.passcode.v1; shipped iOS hello no longer does.
		let chatDaemonIosBaseline: [String] = [
			"identity.provision", "signing.local", "lifecycle.daemon", "inbound.deferAck", "inbound.generation.v1",
			"history.v2", "call.control", "voice.delegated", "presence.query", "mailbox.command", "send.mailboxWrap",
			"history.local.v1", "history.page.v1", "layout.cache.v1", "identity.kpresent.v1", "identity.native-keys.v1",
			"wallet.passcode.v1", "receipt.delivery.v1",
		]
		XCTAssertEqual(ios["capabilities"] as? [String], chatDaemonIosBaseline, "the chat daemon vector stays at its own baseline")
	}

	/// Pins the frozen hello capability vector: iOS release omits shell.chat.local-first.v1 by product decision and matches releaseCount.
	func testCapabilityJsonIosReleaseOmitsLocalFirst() throws {
		// Bundle.module — sim host cannot read #filePath under Downloads (sandbox Code=257).
		let url = try XCTUnwrap(
			Bundle.module.url(
				forResource: "capability",
				withExtension: "json",
				subdirectory: "voice-v4/vectors/hello"
			),
			"bundled voice-v4/vectors/hello/capability.json"
		)
		let root = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
		let platforms = try XCTUnwrap(root["platforms"] as? [String: Any])
		let ios = try XCTUnwrap(platforms["ios"] as? [String: Any])
		let release = try XCTUnwrap(ios["release"] as? [String])
		let releaseCount = try XCTUnwrap(ios["releaseCount"] as? Int)
		XCTAssertFalse(release.contains("shell.chat.local-first.v1"), "capability.json must omit local-first (product decision)")
		XCTAssertEqual(release.count, releaseCount)
		XCTAssertEqual(release, Self.shippedIosList)
	}

	/// A Release build reports the formal version and no qa suffix; a QA build keeps its qa suffix.
	func testTheReleaseSdkVersionCarriesNoQASuffix() {
		#if !BEAMIO_QA_BUILD
		XCTAssertEqual(BeamioConetChatProtocol.sdkVersion, "0.2.3")
		XCTAssertFalse(BeamioConetChatProtocol.sdkVersion.contains("qa"), "a Release sdkVersion carries no qa")
		XCTAssertEqual(BeamioConetChatProtocol.helloResult()["sdkVersion"] as? String, "0.2.3")
		#else
		XCTAssertTrue(BeamioConetChatProtocol.sdkVersion.contains("qa"), "a QA build keeps its qa suffix")
		#endif
	}

	/// Writes the raw `hello` answer of this build to HELLO_DUMP_PATH when that variable is set (receipt evidence; no effect otherwise).
	func testWriteTheHelloAnswerWhenAPathIsGiven() throws {
		guard let path = ProcessInfo.processInfo.environment["HELLO_DUMP_PATH"], !path.isEmpty else {
			throw XCTSkip("set HELLO_DUMP_PATH to write the raw hello answer")
		}
		// The answer as the bridge emits it: the module's own `hello` ack, not a re-built dictionary.
		var ack: [String: Any]?
		let done = expectation(description: "hello ack")
		BeamioConetChatModule.handleCommand(["type": "hello", "reqId": 1, "protocolVersion": 1], emit: { payload in
			let inner = (payload["event"] as? [String: Any]) ?? payload
			if inner["type"] as? String == "ack" {
				ack = inner
				done.fulfill()
			}
		})
		wait(for: [done], timeout: 5)
		let data = try JSONSerialization.data(withJSONObject: try XCTUnwrap(ack), options: [.sortedKeys])
		try data.write(to: URL(fileURLWithPath: path))
	}
}
