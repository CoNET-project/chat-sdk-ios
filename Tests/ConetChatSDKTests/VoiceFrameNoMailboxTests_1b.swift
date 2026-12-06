import XCTest
@testable import ConetChatSDK

final class VoiceFrameNoMailboxTestsIndependent: XCTestCase {

	private func sourceText(_ name: String) throws -> String {
		let here = URL(fileURLWithPath: #filePath)
		let url = here.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
			.appendingPathComponent("Sources/ConetChatSDK/\(name)")
		guard let data = try? Data(contentsOf: url), let text = String(data: data, encoding: .utf8) else {
			throw XCTSkip("the SDK sources are not readable from this test run (\(name))")
		}
		return text
	}

	/// Source guard: the handler neither builds nor posts a voice command, and it answers not_supported; no `voice_uplink` command is built anywhere.
	func testTheHandlerSourceDoesNotPostToTheMailbox() throws {
		let text = try sourceText("BeamioConetChatModule.swift")
		let start = try XCTUnwrap(text.range(of: "private static func handleVoiceFrame("))
		let tail = text[start.lowerBound...]
		let end = try XCTUnwrap(tail.range(of: "\n\t}\n"))
		let body = String(tail[..<end.upperBound])
		for forbidden in ["postOpaqueVoiceCommand", "postToEntries", "encrypt(", "voice_uplink", "voice_frame_v1", "currentSession"] {
			XCTAssertFalse(body.contains(forbidden), "handleVoiceFrame must not contain \(forbidden)")
		}
		XCTAssertTrue(body.contains("not_supported"))
		var built: [String] = []
		for name in ["BeamioConetChatModule.swift", "BeamioSiCipherPost.swift", "BeamioNativeVoiceBridge.swift"] {
			guard let t = try? sourceText(name) else { continue }
			if t.contains("\"command\": \"voice_uplink\"") || t.contains("\"voice_frame_v1\"") { built.append(name) }
		}
		XCTAssertTrue(built.isEmpty, "no voice_uplink command is built in \(built)")
	}
}
