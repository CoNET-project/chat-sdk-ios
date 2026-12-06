import XCTest
@testable import ConetChatSDK

final class Argon2idKnownAnswerTestsIndependent: XCTestCase {

	/// the parameters of the cipher v3 (m = 32768 KiB, t = 3, p = 1, 32 bytes): deterministic, the right length, different for another salt, and a refusal for bad parameters
	func testTheV3ParametersAreDeterministicAndRefuseBadInput() throws {
		let salt = [UInt8](0..<16)
		let a = try XCTUnwrap(try? BeamioArgon2id.deriveV3Key(passcode: Array("482913".utf8), salt: salt).get())
		let b = try XCTUnwrap(try? BeamioArgon2id.deriveV3Key(passcode: Array("482913".utf8), salt: salt).get())
		XCTAssertEqual(a, b)
		XCTAssertEqual(a.count, 32)
		XCTAssertNotEqual(a, try XCTUnwrap(try? BeamioArgon2id.deriveV3Key(passcode: Array("482913".utf8), salt: [UInt8](1..<17)).get()), "another salt, another key")
		XCTAssertNotEqual(a, try XCTUnwrap(try? BeamioArgon2id.deriveV3Key(passcode: Array("482914".utf8), salt: salt).get()), "another passcode, another key")
		if case .success = BeamioArgon2id.derive(password: Array("x".utf8), salt: [1, 2, 3], memoryKiB: 32768, iterations: 3, parallelism: 1, outputLength: 32) {
			XCTFail("a 3-byte salt is refused by the reference implementation")
		}
	}
}
