import XCTest
@testable import ConetChatSDK

final class RouteSupplementGateTests: XCTestCase {
	private let owner = "0x1111111111111111111111111111111111111111"
	private let identity = BeamioRouteSupplementGate.Identity(fingerprint: String(repeating: "A", count: 40), encryptionSubkeyID: "1234567890ABCDEF")
	private let target = BeamioRouteSupplementGate.Route(keyID: "ABCDEF0123456789", armor: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nsynthetic\n-----END PGP PUBLIC KEY BLOCK-----",
		identity: .init(fingerprint: String(repeating: "C", count: 40), encryptionSubkeyID: "ABCDEF0123456789"), guardianValidated: true)

	private func local(_ eoa: String? = nil, privateParsed: Bool = true, privateID: BeamioRouteSupplementGate.Identity? = nil,
	                   publicID: BeamioRouteSupplementGate.Identity? = nil) -> BeamioRouteSupplementGate.LocalKey {
		.init(owner: eoa ?? owner, privateKeyParsed: privateParsed,
		      privateIdentity: privateID ?? identity, publicIdentity: publicID ?? identity)
	}

	private func chain(_ eoa: String? = nil, routeSlot: String? = nil,
	                   chainID: BeamioRouteSupplementGate.Identity? = nil) -> BeamioRouteSupplementGate.ChainRead {
		.init(owner: eoa ?? owner, identityBlockNumber: "0x100", identityBlockHash: "0x" + String(repeating: "b", count: 64),
		      routeBlockNumber: "0x100", routeBlockHash: "0x" + String(repeating: "b", count: 64),
		      identity: chainID ?? identity, routeSlot: routeSlot ?? "0x" + String(repeating: "0", count: 64))
	}

	func testOnlyExplicitZeroSlotWithMatchingExistingPrivateIdentityIsEligibleButCannotWrite() {
		XCTAssertEqual(BeamioRouteSupplementGate.classify(owner: owner, local: local(), chain: chain(), target: target), .routeMissingAtLatestNoWrite)
	}

	func testFinalizedZeroSlotConfirmsAbsenceButStillCannotWrite() {
		let latest = chain()
		let finalized = BeamioRouteSupplementGate.ChainRead(owner: latest.owner,
			identityBlockNumber: latest.identityBlockNumber, identityBlockHash: latest.identityBlockHash,
			routeBlockNumber: latest.routeBlockNumber, routeBlockHash: latest.routeBlockHash,
			evidence: .finalizedPinned, identity: latest.identity, routeSlot: latest.routeSlot)
		XCTAssertEqual(BeamioRouteSupplementGate.classify(owner: owner, local: local(), chain: finalized), .routeMissingAtFinalizedNoWrite)
	}

	func testExistingExactRouteIsIdempotentAndDifferentRouteConflicts() {
		let word = "0x" + BeamioNativeEthSigner.keccak256(Array(target.keyID.utf8)).map { String(format: "%02x", $0) }.joined()
		XCTAssertEqual(BeamioRouteSupplementGate.classify(owner: owner, local: local(), chain: chain(routeSlot: word), target: target), .routeAlreadyMatches)
		XCTAssertEqual(BeamioRouteSupplementGate.classify(owner: owner, local: local(), chain: chain(routeSlot: "0x" + String(repeating: "c", count: 64)), target: target), .conflict)
	}

	func testWrongOwnerOrDifferentChainIdentityConflicts() {
		XCTAssertEqual(BeamioRouteSupplementGate.classify(owner: owner, local: local("0x2222222222222222222222222222222222222222"), chain: chain(), target: target), .conflict)
		let other = BeamioRouteSupplementGate.Identity(fingerprint: String(repeating: "D", count: 40), encryptionSubkeyID: "FEDCBA0987654321")
		XCTAssertEqual(BeamioRouteSupplementGate.classify(owner: owner, local: local(), chain: chain(chainID: other), target: target), .conflict)
	}

	func testUnreadableKeyMalformedSlotOrUnverifiedRouteIsUnknown() {
		XCTAssertEqual(BeamioRouteSupplementGate.classify(owner: owner, local: nil, chain: chain(), target: target), .unknown)
		XCTAssertEqual(BeamioRouteSupplementGate.classify(owner: owner, local: local(privateParsed: false), chain: chain(), target: target), .unknown)
		XCTAssertEqual(BeamioRouteSupplementGate.classify(owner: owner, local: local(), chain: chain(routeSlot: ""), target: target), .unknown)
		let unverified = BeamioRouteSupplementGate.Route(keyID: target.keyID, armor: target.armor, identity: target.identity, guardianValidated: false)
		let nonzero = chain(routeSlot: "0x" + String(repeating: "c", count: 64))
		XCTAssertEqual(BeamioRouteSupplementGate.classify(owner: owner, local: local(), chain: nonzero, target: unverified), .unknown)
	}

	func testIdentityAndRouteReadsMustShareAValidatedBlock() {
		var split = chain()
		split = .init(owner: split.owner, identityBlockNumber: split.identityBlockNumber, identityBlockHash: split.identityBlockHash,
		              routeBlockNumber: "0x101", routeBlockHash: split.routeBlockHash, identity: split.identity, routeSlot: split.routeSlot)
		XCTAssertEqual(BeamioRouteSupplementGate.classify(owner: owner, local: local(), chain: split, target: target), .unknown)
	}
}
