import Foundation
import XCTest
@testable import ConetChatSDK

/// D74c8 rule (b): the chat-line walk refuses by depth only at 32 layers (the whole plaintext is layer 0, as Android). A router command keeps 8.
/// Only a `voice*` name that is not a call-signal type, at any layer, refuses. Strict base64 and a leading BOM are handled as Android does.
/// Synthetic payloads only.
final class VoiceMailboxDepthTests: XCTestCase {
	private func json(_ object: [String: Any]) -> String {
		String(data: try! JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]), encoding: .utf8)!
	}

	/// `levels` nested JSON objects; the innermost (layer `levels`) is `innermost`. The outermost object is layer 1.
	private func nested(_ levels: Int, innermost: String = "{\"ok\":true}") -> String {
		var text = innermost
		for _ in 1..<levels { text = "{\"n\":" + text + "}" }
		return text
	}

	/// The same nesting as a command dictionary: the outermost dictionary is depth 0, so the innermost is depth `levels - 1`.
	private func nestedDictionary(_ levels: Int) -> [String: Any] {
		var value: [String: Any] = ["ok": true]
		for _ in 1..<levels { value = ["n": value] }
		return value
	}

	private let busy = "{\"type\":\"voice_call_busy_v1\"}"

	// MARK: - depth in the chat line

	func testUserJsonDeepInsideAChatLineIsKept() {
		XCTAssertFalse(BeamioVoiceMailboxGuard.refusesChatText(nested(20)), "depth 20 of plain user JSON is not a refusal reason")
	}

	func testThirtyOneLayersAreKept() {
		XCTAssertFalse(BeamioVoiceMailboxGuard.refusesChatText(nested(31)))
	}

	func testThirtyTwoLayersAreRefused() {
		XCTAssertTrue(BeamioVoiceMailboxGuard.refusesChatText(nested(32)), "the hard cap refuses the whole line")
	}

	func testUnknownVoiceTypeAtDepthTwentyIsRefused() {
		XCTAssertTrue(BeamioVoiceMailboxGuard.refusesChatText(nested(20, innermost: busy)))
	}

	func testUnknownVoiceCommandAtDepthIsRefused() {
		XCTAssertTrue(BeamioVoiceMailboxGuard.refusesChatText(nested(20, innermost: "{\"command\":\"voice_relay_v1\"}")))
	}

	// MARK: - router commands keep 8

	func testCommandNestedEightLevelsIsKept() {
		XCTAssertFalse(BeamioVoiceMailboxGuard.refusesCommand(nestedDictionary(8)))
	}

	func testCommandNestedNineLevelsIsRefused() {
		XCTAssertTrue(BeamioVoiceMailboxGuard.refusesCommand(nestedDictionary(9)))
	}

	// MARK: - leading byte order mark (D102)

	/// Probe (macOS Foundation, D74c8 task folder): JSONSerialization accepts one leading BOM but rejects two (NSCocoaErrorDomain 3840). Trimming does not
	/// remove a BOM. Two BOMs are the regression case: without the strip the line parses as nothing and is not refused.
	func testDoubleBOMBeforeUnknownVoiceTypeIsRefused() {
		XCTAssertTrue(BeamioVoiceMailboxGuard.refusesChatText("\u{FEFF}\u{FEFF}" + busy), "two BOMs must not hide the voice type")
	}

	func testSingleBOMBeforeUnknownVoiceTypeIsRefused() {
		XCTAssertTrue(BeamioVoiceMailboxGuard.refusesChatText("\u{FEFF}" + busy))
	}

	func testBOMBeforeUserJsonIsKept() {
		XCTAssertFalse(BeamioVoiceMailboxGuard.refusesChatText("\u{FEFF}" + json(["text": "hi"])))
	}

	func testBOMInsideAStrictBase64PayloadIsRefused() {
		let encoded = Data(("\u{FEFF}" + busy).utf8).base64EncodedString()
		let doubled = Data(("\u{FEFF}\u{FEFF}" + busy).utf8).base64EncodedString()
		XCTAssertTrue(BeamioVoiceMailboxGuard.refusesChatText(encoded), "the decoded text has a BOM and must still be parsed")
		XCTAssertTrue(BeamioVoiceMailboxGuard.refusesChatText(doubled), "the decoded text with two BOMs must still be parsed")
	}

	// MARK: - base64 forms (Android strict form only)

	/// A busy payload whose standard base64 contains `+` or `/` and ends with `=` padding, so that the URL-safe and unpadded forms differ.
	private func base64Fixture() -> String {
		for pad in 0..<400 {
			let text = json(["type": "voice_call_busy_v1", "p": String(repeating: "~", count: pad)])
			let standard = Data(text.utf8).base64EncodedString()
			if (standard.contains("+") || standard.contains("/")) && standard.hasSuffix("=") { return standard }
		}
		XCTFail("no fixture with +, / and padding")
		return ""
	}

	func testStandardBase64OfAnUnknownVoiceTypeIsRefused() {
		XCTAssertTrue(BeamioVoiceMailboxGuard.refusesChatText(base64Fixture()))
	}

	func testURLSafeBase64IsNotDecoded() {
		let standard = base64Fixture()
		let urlSafe = standard.replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
		XCTAssertFalse(BeamioVoiceMailboxGuard.refusesChatText(urlSafe), "the URL-safe alphabet is not decoded, as Android")
	}

	func testUnpaddedBase64IsNotDecoded() {
		let standard = base64Fixture()
		let unpadded = String(standard.prefix { $0 != "=" })
		XCTAssertFalse(BeamioVoiceMailboxGuard.refusesChatText(unpadded), "an unpadded base64 string is not decoded, as Android")
	}

	// MARK: - strict base64 as Android (D74c10): MIME line wraps, the ASCII whitespace set, a BOM before base64, non-decodable strings

	/// The standard base64 of a busy payload long enough to wrap at 76 characters.
	private func longBase64Fixture() -> String {
		Data(json(["type": "voice_call_busy_v1", "p": String(repeating: "x", count: 200)]).utf8).base64EncodedString()
	}

	/// `text` with `separator` after every `width` characters (not after the last).
	private func wrapped(_ text: String, every width: Int, separator: String) -> String {
		var out = ""
		var index = text.startIndex
		while index < text.endIndex {
			let end = text.index(index, offsetBy: width, limitedBy: text.endIndex) ?? text.endIndex
			out += text[index..<end]
			if end < text.endIndex { out += separator }
			index = end
		}
		return out
	}

	/// `text` with `piece` inserted in the middle.
	private func inserted(_ text: String, _ piece: String) -> String {
		let mid = text.index(text.startIndex, offsetBy: text.count / 2)
		return String(text[..<mid]) + piece + String(text[mid...])
	}

	func testBase64WrappedEvery76WithLFIsDecodedAndRefused() {
		let lines = wrapped(longBase64Fixture(), every: 76, separator: "\n")
		XCTAssertTrue(lines.contains("\n"), "the fixture is wrapped")
		XCTAssertTrue(BeamioVoiceMailboxGuard.refusesChatText(lines))
	}

	func testBase64WrappedEvery76WithCRLFIsDecodedAndRefused() {
		let lines = wrapped(longBase64Fixture(), every: 76, separator: "\r\n")
		XCTAssertTrue(lines.contains("\r\n"), "the fixture is wrapped")
		XCTAssertTrue(BeamioVoiceMailboxGuard.refusesChatText(lines))
	}

	func testBase64WithASpaceOrATabInTheMiddleIsDecodedAndRefused() {
		XCTAssertTrue(BeamioVoiceMailboxGuard.refusesChatText(inserted(longBase64Fixture(), " ")))
		XCTAssertTrue(BeamioVoiceMailboxGuard.refusesChatText(inserted(longBase64Fixture(), "\t")))
	}

	/// The whitespace removed before the decode includes the ASCII set U+0009–U+000D and U+0020 (space, tab, LF, VT, FF, CR). U+001C is not whitespace,
	/// so a string with it in the middle is not base64 and is kept as plain text.
	func testTheASCIIWhitespaceSetIsRemovedBeforeDecode() {
		for scalar in [UInt32(0x09), 0x0A, 0x0B, 0x0C, 0x0D, 0x20] {
			let piece = String(UnicodeScalar(scalar)!)
			XCTAssertTrue(BeamioVoiceMailboxGuard.refusesChatText(inserted(longBase64Fixture(), piece)), "U+\(String(scalar, radix: 16)) is removed before decode")
		}
		XCTAssertFalse(BeamioVoiceMailboxGuard.refusesChatText(inserted(longBase64Fixture(), "\u{1C}")), "U+001C is not whitespace: not base64, kept")
	}

	/// A leading BOM before the base64 text is removed before the base64 test (SDK, D102). Android keeps it and does not decode; this divergence is
	/// reported to the PM and not aligned here (aligning would stop refusing these lines).
	func testBOMBeforeBase64OfAnUnknownVoiceTypeIsRefused() {
		XCTAssertTrue(BeamioVoiceMailboxGuard.refusesChatText("\u{FEFF}" + longBase64Fixture()))
	}

	/// A string that is neither JSON nor strict base64 is plain text: nothing is drilled into and the whole line is kept.
	func testANonDecodableStringIsPlainTextAndKeepsTheLine() {
		XCTAssertFalse(BeamioVoiceMailboxGuard.refusesChatText(json(["text": "voice-note: not base64, not json!"])))
		XCTAssertFalse(BeamioVoiceMailboxGuard.refusesChatText("voice_call_busy_v1 hello world"))
	}
}
