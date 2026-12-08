import CryptoKit
import Foundation
import XCTest
@testable import ConetChatSDK

/// The encryption subkey of a caller key is ECDH (18) on Curve25519, OID 1.3.6.1.4.1.3029.1.5.1 (RFC 6637 §9), on both the first-contact path and the
/// pinned path. Any other curve, an OID of another length or value, and a body too short to hold the OID are not usable (deny_mismatch).
/// FC-75 is copied as read from the shared vector `firstContactChainTrust.v3`: its subkey is ECDH on NIST P-256, and its expectation is deny_mismatch.
/// The positive control is the real Curve25519 fixture `cv`. The other keys are synthetic, and their binding signatures are real.
final class CallKeySubkeyCurveTests: XCTestCase {
	private let local = "0x2222222222222222222222222222222222222222"
	private let caller = "0x1111111111111111111111111111111111111111"
	private let now = Date(timeIntervalSince1970: 1_800_000_000)
	private let chain = CallKeyChainMock()
	private var savedTransport: (URL, Data) -> Result<Data, Error> = { _, _ in .failure(AddressPGPChain.ReadError.unconfigured) }
	/// The OID of Curve25519 as an ECDH key packet writes it, after its length octet (10).
	private let curve25519Oid: [UInt8] = [0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01]

	override func setUp() {
		super.setUp()
		savedTransport = AddressPGPChain.transport
		chain.install()
		chain.exists = false
		chain.readable = true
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

	private func result(_ text: String) -> BeamioPGPFingerprint.EncryptionSubkeyResult {
		BeamioPGPFingerprint.encryptionSubkeyResult(armor: text, now: now)
	}

	private func pinned(_ text: String) -> BeamioPGPFingerprint.PinnedBindingResult {
		BeamioPGPFingerprint.pinnedBindingResult(armor: text, now: now)
	}

	/// An ECDH (18) subkey body: version 4, the creation time, algorithm 18, then `oidField` (the OID length octet and the OID), the point as an MPI
	/// with the 0x40 prefix, and the KDF parameters (RFC 6637 §9).
	private func ecdhSubkey(oidField: [UInt8]) -> [UInt8] {
		var body: [UInt8] = [4]
		body += CallKeySynthetic.be32(1_700_000_000)
		body += [18]
		body += oidField
		body += [0x01, 0x07, 0x40]
		body += [UInt8](CallKeySynthetic.publicKey(material: 9).rawRepresentation)
		body += [0x03, 0x01, 0x08, 0x07]
		return body
	}

	/// An armored key: an Ed25519 primary (seed material 3) and one subkey with `subkey` as its body, bound by a real binding signature (0x18) with the
	/// encryption flags.
	private func armor(subkey: [UInt8]) -> String {
		let primary = CallKeySynthetic.keyBody(creation: 1_700_000_000, material: 3)
		let binding = CallKeySynthetic.signedBinding(flags: 0x0C, primaryMaterial: 3, primary: primary, subkey: subkey)
		let packets = CallKeySynthetic.packet(6, primary) + CallKeySynthetic.packet(14, subkey) + CallKeySynthetic.packet(2, binding)
		return "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n" + Data(packets).base64EncodedString() + "\n=AAAA\n-----END PGP PUBLIC KEY BLOCK-----\n"
	}

	// MARK: - FC-75: a P-256 ECDH subkey is not usable on either path

	/// Both paths deny FC-75. The judgement on the first-contact path denies it as deny_mismatch.
	func testFC75P256EncryptionSubkeyIsNotUsableOnFirstContact() {
		XCTAssertEqual(BeamioPGPFingerprint.fingerprint(armor: fc75ArmorText)?.lowercased(), "a342bc767a6b0a9d3aff082aa827221295c0c677", "primary of the transcribed FC-75 key")
		XCTAssertEqual(result(fc75ArmorText), .notUsable, "encryption subkey choice, first contact")
		chain.exists = true
		chain.armor = fc75ArmorText
		chain.keyID = "31F6A532A695D977"
		XCTAssertEqual(BeamioCallerKeyJudge.judge(callerEoa: caller, localEoa: local, callId: UUID().uuidString, sessionId: "s1", now: now), .denyMismatch, "judgement")
	}

	/// A pinned primary does not make the P-256 subkey usable: the pinned check denies it too.
	func testFC75P256EncryptionSubkeyIsNotUsableOnThePinnedPath() {
		XCTAssertEqual(pinned(fc75ArmorText), .notUsable, "pinned binding check")
	}

	// MARK: - positive controls: Curve25519 is usable on both paths

	/// The real fixture `cv` (ECDH on Curve25519, bound by a real signature) is usable on both paths.
	func testACurve25519FixtureSubkeyIsUsableOnBothPaths() throws {
		let cv = try CallKeyRealFixtures.publicArmor(role: "cv")
		XCTAssertNotNil(BeamioPGPFingerprint.encryptionSubkeyFingerprint(armor: cv, now: now), "first contact")
		XCTAssertEqual(pinned(cv), .verified, "pinned")
	}

	/// A synthetic ECDH subkey with the Curve25519 OID is usable on both paths: the same builder as the rejected cases below, with the right OID.
	func testASyntheticCurve25519SubkeyIsUsableOnBothPaths() {
		let subkey = ecdhSubkey(oidField: [10] + curve25519Oid)
		let text = armor(subkey: subkey)
		XCTAssertEqual(result(text), .fingerprint(CallKeySynthetic.fingerprint(subkey)), "first contact")
		XCTAssertEqual(pinned(text), .verified, "pinned")
	}

	// MARK: - negative controls: an OID that is not Curve25519 is not usable on either path

	/// The OID length octet says 9, and the 9 octets are the Curve25519 OID cut short. An OID of another length is not Curve25519.
	func testAnOIDOfAnotherLengthIsNotUsableOnBothPaths() {
		let text = armor(subkey: ecdhSubkey(oidField: [9] + Array(curve25519Oid.prefix(9))))
		XCTAssertEqual(result(text), .notUsable, "first contact")
		XCTAssertEqual(pinned(text), .notUsable, "pinned")
	}

	/// The subkey body ends inside the OID: it is too short to hold a Curve25519 OID, so it is not usable.
	func testASubkeyBodyTruncatedInsideTheOIDIsNotUsableOnBothPaths() {
		var subkey: [UInt8] = [4]
		subkey += CallKeySynthetic.be32(1_700_000_000)
		subkey += [18, 10]
		subkey += Array(curve25519Oid.prefix(6))
		let text = armor(subkey: subkey)
		XCTAssertEqual(result(text), .notUsable, "first contact")
		XCTAssertEqual(pinned(text), .notUsable, "pinned")
	}

	/// An OID of the same length as Curve25519's, with another last octet: the value is checked, not only the length.
	func testAnOIDOfTheSameLengthButAnotherValueIsNotUsableOnBothPaths() {
		var oid = curve25519Oid
		oid[9] = 0x02
		let text = armor(subkey: ecdhSubkey(oidField: [10] + oid))
		XCTAssertEqual(result(text), .notUsable, "first contact")
		XCTAssertEqual(pinned(text), .notUsable, "pinned")
	}
}

/// FC-75 of the shared vector `firstContactChainTrust.v3`, copied as read from the PWA working tree. The primary is
/// `a342bc767a6b0a9d3aff082aa827221295c0c677`; the subkey is ECDH on NIST P-256, fingerprint `17dc2e72f7a8055ef4330a6731f6a532a695d977`.
private let fc75ArmorText = """
-----BEGIN PGP PUBLIC KEY BLOCK-----

xjMEahzLgBYJKwYBBAHaRw8BAQdAfjSm1gCQguENifOef5m8l9csTb8r84uj
yShEXHB2AHjNEnZlY3RvciBwMjU2IHN1YmtlecLAEwQTFgoAhQWCahzLgAML
CQcJEKgnIhKVwMZ3RRQAAAAAABwAIHNhbHRAbm90YXRpb25zLm9wZW5wZ3Bq
cy5vcme6MLuLfDYmRHTyCJWzGUnBU+Az5q/+LhHAgT4ZLLrtDAUVCggODAQW
AAIBAhkBApsDAh4BFiEEo0K8dnprCp06/wgqqCciEpXAxncAAAk2AP44z4OH
K3SIJk6tF9BZ3KDorI6LgYgYczqAoGgEJEYSlwEAqaxVrp2yl/AL9m5DRw2h
A5ffPUkXLjAQfrLosmu+oQLOVgRqHMuAEggqhkjOPQMBBwIDBC/P8zInKvz+
ZZ1u+gdlgRcUFw0olcofW73K0lrGGUJQ9FLaDn/seQ4xud+Gri7fH2FNt9rX
kjvmPef7MHty1gYDAQgHwr4EGBYKAHAFgmocy4AJEKgnIhKVwMZ3RRQAAAAA
ABwAIHNhbHRAbm90YXRpb25zLm9wZW5wZ3Bqcy5vcmdpYwcKXvEf1GBbsWOH
NuD5wZFsbqBeyCEZbJR9K3txYAKbDBYhBKNCvHZ6awqdOv8IKqgnIhKVwMZ3
AADQWAEA0jMuePMb2KNxOWoF1AAQTikZa2JmwRu7hLfWfaBrXnkBAOp98Go+
BTMuCL44bimqEB40SEjM0UCXIsZPYBSCF9sF
=DKiO
-----END PGP PUBLIC KEY BLOCK-----
"""
