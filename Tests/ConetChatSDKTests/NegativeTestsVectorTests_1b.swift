import CryptoKit
import XCTest
@testable import ConetChatSDK

final class NegativeTestsVectorTestsIndependent: XCTestCase {
	/// The digest of the file as registered in (spec; the nativeOnly refusal is the fixed code pgp_locked).
	static let expectedSHA256 = "86b836ef90586a665acfe1d935e5b3e10236a4cad07e7f93ef252ef4ef82aaef"  // negative-tests-v2.json, the interface spec's current value

	private let account = PgpMigrationTestSupport.eoa

	private func vectorRoot() throws -> [String: Any] {
		guard let path = ProcessInfo.processInfo.environment["NEGATIVE_TESTS"] else {
			throw XCTSkip("set NEGATIVE_TESTS to interface/protocol/negative-tests-v1.json")
		}
		let data = try Data(contentsOf: URL(fileURLWithPath: path))
		// The digest is compared without printing it: XCTAssertEqual would print both digests into the log (LS-G1).
		XCTAssertTrue(SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() == Self.expectedSHA256,
		              "the negative-tests file differs from the registered digest (the digest is not printed)")
		return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
	}

	private func section(_ root: [String: Any], _ name: String) throws -> [String: Any] {
		try XCTUnwrap(root[name] as? [String: Any], name)
	}

	// MARK: - pgpFixedDomain (T-125, T-126, T-126b; T-control-sign)

	func testPgpFixedDomainRefusals() throws {
		let section = try section(try vectorRoot(), "pgpFixedDomain")
		for case_ in try XCTUnwrap(section["cases"] as? [[String: Any]]) {
			let id = case_["id"] as? String ?? "?"
			guard case_["expect"] as? Bool == false else { continue }
			let req = case_["req"] as? [String: Any] ?? [:]
			let sigType = UInt8(String((req["sigType"] as? String ?? "0x00").dropFirst(2)), radix: 16) ?? 0xFF
			let result = BeamioNativeWallet.pgpSign(eoa: account, purposeId: req["purposeId"] as? String ?? "", sigType: sigType, data: Data([1]))
			if case .success = result { XCTFail("\(id): a signature was produced, the vector expects a refusal") }
		}
	}

	/// T-control-sign (vector: expect null, domainTagCheck true; 25.52Y.135). Not skipped. The domain tag bytes are checked and must match, the
	/// vector's domain tag check is true, and the refusal matrix applies to the unregistered purpose: the signature is refused, so no signing
	/// output is produced. Only the signing-output assertion is not made, because the vector expects null there (signing output not applicable).
	func testPgpControlSignDomainTagIsCheckedAndSigningIsNotApplicable() throws {
		let section = try section(try vectorRoot(), "pgpFixedDomain")
		let control = try XCTUnwrap((section["cases"] as? [[String: Any]])?.first { $0["id"] as? String == "T-control-sign" })
		XCTAssertEqual(control["domainTag"] as? String, BeamioPGPPurpose.candidateDomainTags["chatEnvelope"], "the domain tag bytes match the vector")
		XCTAssertEqual(control["domainTagCheck"] as? Bool, true, "the vector's domain tag check is true")
		XCTAssertTrue(control["expect"] == nil || control["expect"] is NSNull, "the vector expects no signing output (null)")
		let req = control["req"] as? [String: Any] ?? [:]
		let sigType = UInt8(String((req["sigType"] as? String ?? "0x00").dropFirst(2)), radix: 16) ?? 0xFF
		let result = BeamioNativeWallet.pgpSign(eoa: account, purposeId: req["purposeId"] as? String ?? "", sigType: sigType, data: Data([1]))
		if case .success = result { XCTFail("T-control-sign: a signature was produced for an unregistered purpose") }
	}
}
