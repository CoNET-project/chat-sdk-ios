import Foundation
import XCTest
@testable import ConetChatSDK

/// The stand-in scanner of the strict call-signal parse. It changes only the first character of a string literal that is a U+FEFF (raw or escaped),
/// keeps quotes and escapes as they are, and uses a private-use scalar that the text does not contain as the stand-in. These tests use the internal
/// seams directly; they were added with the change (the seams did not exist before it), and the red evidence is the mutation run.
final class VoiceV4CallSignalBomScannerTests: XCTestCase {
	private let bom = "\u{FEFF}"

	func testTheScannerReplacesOnlyALeadingBomOfAStringLiteral() {
		let raw = "{\"a\":\"\(bom)x\",\"b\":\"y\(bom)z\"}"
		XCTAssertEqual(BeamioConetChatCallSignal.standInLeadingBoms(raw)?.text, "{\"a\":\"\u{E000}x\",\"b\":\"y\(bom)z\"}")
	}

	func testAnEscapedLeadingBomIsReplacedToo() {
		XCTAssertEqual(
			BeamioConetChatCallSignal.standInLeadingBoms("{\"a\":\"\\ufeffx\"}")?.text,
			"{\"a\":\"\u{E000}x\"}"
		)
	}

	/// The scanner must not take the escaped quote for the end of a literal, nor an escaped backslash for an escape of the next quote.
	func testTheScannerKeepsEscapedQuotesAndBackslashes() {
		let raw = "{\"a\":\"q\\\\\",\"b\":\"\(bom)k\",\"c\":\"x\\\"\(bom)\"}"
		XCTAssertEqual(
			BeamioConetChatCallSignal.standInLeadingBoms(raw)?.text,
			"{\"a\":\"q\\\\\",\"b\":\"\u{E000}k\",\"c\":\"x\\\"\(bom)\"}"
		)
		let parsed = BeamioConetChatCallSignal.parseStrict(raw) as? [String: Any]
		XCTAssertEqual(parsed?["a"] as? String, "q\\")
		XCTAssertEqual(parsed?["b"] as? String, bom + "k")
		XCTAssertEqual(parsed?["c"] as? String, "x\"" + bom)
	}

	func testALeadingBomOfAKeyIsKept() {
		let parsed = BeamioConetChatCallSignal.parseStrict("{\"\(bom)k\":\"v\"}") as? [String: Any]
		XCTAssertEqual(parsed?[bom + "k"] as? String, "v")
		XCTAssertNil(parsed?["k"])
	}

	/// A stand-in character inside a literal is an ordinary character, and parses as one.
	func testAStandInInTheMiddleIsAnOrdinaryCharacter() {
		let parsed = BeamioConetChatCallSignal.parseStrict("{\"a\":\"x\u{E000}\"}") as? [String: Any]
		XCTAssertEqual(parsed?["a"] as? String, "x\u{E000}")
	}

	/// A private-use character in the text, raw or escaped, is not taken for the stand-in: the stand-in is another scalar, so a BOM still restores
	/// and the private-use character stays as it is. The key with the character at its start is read as the key.
	func testAPrivateUseCharacterIsNotTheStandIn() {
		let raw = "{\"a\":\"\u{E000}x\",\"b\":\"\(bom)k\",\"c\":\"\\ue001y\",\"\u{E000}k\":1}"
		let parsed = BeamioConetChatCallSignal.parseStrict(raw) as? [String: Any]
		XCTAssertEqual(parsed?["a"] as? String, "\u{E000}x")
		XCTAssertEqual(parsed?["b"] as? String, bom + "k")
		XCTAssertEqual(parsed?["c"] as? String, "\u{E001}y")
		XCTAssertEqual(parsed?["\u{E000}k"] as? Int, 1)
	}

	func testInvalidJsonIsNotParsed() {
		XCTAssertNil(BeamioConetChatCallSignal.parseStrict("{\"a\":\"\(bom)x"))
		XCTAssertNil(BeamioConetChatCallSignal.parseStrict("{bad"))
	}
}
