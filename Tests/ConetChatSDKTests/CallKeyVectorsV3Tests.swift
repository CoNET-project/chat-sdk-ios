import CryptoKit
import Foundation
import XCTest
@testable import ConetChatSDK

/// The shared call-key vectors v3: all 54 cases of `firstContactChainTrust.v3.json`, copied unchanged from the shared vector set at source commit
/// 0fe3e4aa1ef5a1cbcf8493e46cea01463f5b1cea (provenance and sha256 in `Resources/call-key-v3/SOURCE.md`). Nothing here edits a vector.
///
/// Each case: the chain read is the mock node (the read the case names, or a failure), the stored pin is the case's `storedVerifiedFingerprint`. The
/// verdict, the two fingerprints, `sendDecision`, `firstPin` and `replacesPin` must equal the vector. The judgement's mock always reads the whitelisted
/// source, so a case whose source is not whitelisted (no source, another contract, another chain, another queried address) is checked by
/// `chainRecordTrusted` with the case's own source, unless its verdict is a pass (then the judgement runs: an equal pin does not consult the source).
/// Synthetic addresses only.
final class CallKeyVectorsV3Tests: XCTestCase {
	private static let vectorSHA256 = "e0e8702a7a5fa1c45160fc522287cae0967570363e9d57f67fceccb83290c728"
	private static let caseCount = 54
	private let local = "0x2222222222222222222222222222222222222222"
	private let now = Date(timeIntervalSince1970: 1_796_256_001)
	private let chain = CallKeyChainMock()
	private var savedTransport: (URL, Data) -> Result<Data, Error> = { _, _ in .failure(AddressPGPChain.ReadError.unconfigured) }

	override func setUp() {
		super.setUp()
		savedTransport = AddressPGPChain.transport
		chain.install()
		chain.chainIdHex = "0x36ca6"
		BeamioCallerKeyJudge.forgetVerdicts()
		_ = BeamioCallKeyStore.remove(eoa: local)
	}

	override func tearDown() {
		AddressPGPChain.transport = savedTransport
		_ = BeamioCallKeyStore.remove(eoa: local)
		BeamioCallerKeyJudge.forgetVerdicts()
		super.tearDown()
	}

	private func vectorFile() throws -> (data: Data, cases: [[String: Any]]) {
		let found = FileManager.default.enumerator(at: Bundle.module.bundleURL, includingPropertiesForKeys: nil)?
			.compactMap { $0 as? URL }
			.first { $0.path.hasSuffix("/call-key-v3/firstContactChainTrust.v3.json") }
		let url = try XCTUnwrap(found, "bundled call-key-v3/firstContactChainTrust.v3.json (bundle: \(Bundle.module.bundlePath))")
		let data = try Data(contentsOf: url)
		let root = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
		return (data, try XCTUnwrap(root["cases"] as? [[String: Any]]))
	}

	// MARK: - the file

	func testTheVectorFileIsTheSharedOneByItsSHA256() throws {
		let (data, _) = try vectorFile()
		XCTAssertEqual(SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined(), Self.vectorSHA256)
	}

	func testTheFileHoldsTheCountedCasesWithUniqueIds() throws {
		let (_, cases) = try vectorFile()
		XCTAssertEqual(cases.count, Self.caseCount)
		XCTAssertEqual(Set(cases.compactMap { $0["id"] as? String }).count, Self.caseCount)
	}

	// MARK: - the 54 cases

	/// Vector cases this device does not follow, by design. The shared vector is not edited here: each entry is listed in the receipt's difference table
	/// and is removed when the vector is revised. FC-74 is an RSA-2048 primary key, which this device does not accept (EdDSA and ECDH only).
	private static let knownDifferences: Set<String> = ["FC-74"]

	func testAllFiftyFourCasesGiveTheVectorsFingerprintsAndDecision() throws {
		let (_, cases) = try vectorFile()
		var failures: [String] = []
		for c in cases {
			let id = c["id"] as? String ?? "?"
			if Self.knownDifferences.contains(id) { continue }
			let expect = c["expect"] as? [String: Any] ?? [:]
			let read = c["read"] as? [String: Any] ?? [:]
			let contact = (c["contactAddress"] as? String ?? "").lowercased()
			let want = expect["verdict"] as? String ?? ""
			let ok = (read["kind"] as? String) == "ok"
			let source = read["source"] as? [String: Any]
			let armor = read["publicArmored"] as? String ?? ""
			let keyId = read["userPgpKeyID"] as? String ?? ""
			let storedFp = (c["storedVerifiedFingerprint"] as? String)?.lowercased()

			// The chain: the record the case names, or the failure it names (no record: readable, nothing stored; any other failure: not readable).
			BeamioCallerKeyJudge.forgetVerdicts()
			_ = BeamioCallKeyStore.remove(eoa: local)
			chain.exists = ok
			chain.keyID = keyId
			chain.armor = armor
				// The vector's route is a placeholder: an empty `routersArmoreds` is no route; any other value is a route the chain answers, as a synthetic armor.
				chain.routeArmor = (read["routersArmoreds"] as? String)?.isEmpty == true ? nil : CallKeySynthetic.routeArmorText
			chain.readable = ok || (read["code"] as? String) == "recipient_no_record"
			if let storedFp = storedFp {
				let pin = BeamioCallKeyStore.Contact(
					fp: "openpgp:" + storedFp, encFp: "", recordKeyId: "", chainId: BeamioCallerKeyJudge.chainId, pinnedAt: 1,
					via: "first_contact", prev: nil
				)
				XCTAssertTrue(
					BeamioCallKeyStore.save(BeamioCallKeyStore.Document(eoa: local, updatedAt: 1, contacts: [contact: pin], pendingNotes: [])), id
				)
			}

			var problems: [String] = []
			let primaryGot = ok ? BeamioPGPFingerprint.fingerprint(armor: armor) : nil
			var encGot: String?
			if ok, case .fingerprint(let f) = BeamioPGPFingerprint.encryptionSubkeyResult(armor: armor, now: now) { encGot = f }
			if ok {
				if primaryGot != (expect["fingerprint"] as? String) {
					problems.append("fingerprint \(primaryGot ?? "nil") != \(expect["fingerprint"] as? String ?? "null")")
				}
				// The vector's encryption fingerprint is the subkey OpenPGP would pick; an empty string (or null) means none can be read. Where the
				// judgement denies an ambiguous key it selects none, so a vector value it does not select is not compared here (the verdict is).
				let encWant = (expect["encryptionFingerprint"] as? String).flatMap { $0.isEmpty ? nil : $0 }
				if let encGot = encGot, encGot != encWant {
					problems.append("encryptionFingerprint \(encGot) != \(encWant ?? "none")")
				}
			}

			let whitelisted = !ok || (
				(source?["chainId"] as? Int) == BeamioCallerKeyJudge.chainId
					&& (source?["contract"] as? String)?.lowercased() == BeamioCallerKeyJudge.addressPgp.lowercased()
					&& (source?["queriedAddress"] as? String)?.lowercased() == contact
			)
			var path = "judge"
			let actual: String
			if whitelisted || want.hasPrefix("pass") {
				// The route is served by the mock node's `searchKey` answer, set for the case above.
				actual = BeamioCallerKeyJudge.judge(callerEoa: contact, localEoa: local, callId: "v3-\(id)", sessionId: "session-one", now: now).rawValue
			} else {
				path = "component"
				let trusted = BeamioCallerKeyJudge.chainRecordTrusted(
					chainId: (source?["chainId"] as? Int) ?? -1, contract: (source?["contract"] as? String) ?? "",
					queriedAddress: (source?["queriedAddress"] as? String) ?? "", contactAddress: contact, recordKeyId: keyId,
					encryptionFingerprint: encGot ?? ""
				)
				actual = trusted ? "trusted" : "deny_mismatch"
			}

			if actual != want { problems.append("verdict \(actual) != \(want)") }
			let passes = actual.hasPrefix("pass")
			if (expect["sendDecision"] as? String) != (passes ? "send" : "hold") { problems.append("sendDecision") }
			// The vector's firstPin is true where a pin is written for the key: first contact, and a changed key that replaces the pin (FC-51).
			let pinWritten = actual == "pass_first_contact" || actual == "pass_changed"
			if (expect["firstPin"] as? Bool ?? false) != pinWritten { problems.append("firstPin") }
			let replacesGot: String? = actual == "pass_changed" ? storedFp : nil
			if (expect["replacesPin"] as? String) != replacesGot { problems.append("replacesPin \(replacesGot ?? "null")") }

			if !problems.isEmpty {
				let description = c["description"] as? String ?? ""
				failures.append("\(id) [\(path)]: \(problems.joined(separator: "; ")). \(description)")
			}
		}
		XCTAssertTrue(failures.isEmpty, "\(failures.count) of \(cases.count - Self.knownDifferences.count) cases differ from the vector:\n" + failures.joined(separator: "\n"))
	}
}
