import XCTest
@testable import ConetChatSDK

/// J751 / I1 (supervisor J781 ④): the stale-owner abort of the first-identity run is held by a compiled test. It does not depend on the excluded
/// NewAccountRegistrationTests. The owner changes after the signature and before the POST: nothing is posted, nothing is activated, and the key made
/// for the run is kept as the pending key, not replaced. The hooks replace the chain, the API, the signature and the OpenPGP identity. Synthetic data only.
/// The SDK's Keychain paths run against the Security fake (SecurityFakeTestCase), as the other chain-record tests do.
final class StaleOwnerAbortGuardTests: SecurityFakeTestCase {
	private let eoa = "0x00000000000000000000000000000000000000c3"
	private let privateA = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nsynthetic-guard\n-----END PGP PRIVATE KEY BLOCK-----"
	private let publicA = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nsynthetic-guard\n-----END PGP PUBLIC KEY BLOCK-----"
	private let routeArmor = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nsynthetic-guard-route\n-----END PGP PUBLIC KEY BLOCK-----"

	/// What one run counts, and the owner of the account. The owner changes inside the signing hook, the step before the POST.
	private final class Probe {
		var owner = true
		var posts = 0
		var generated = 0
	}

	/// Replaces the hooks for one run and returns the restore closure.
	private func arrange(_ probe: Probe) -> () -> Void {
		// The keychain of the SDK is the real one on the test simulator; the account is synthetic and unique, and it is cleared before and after the run.
		let account = eoa
		_ = BeamioChatPgpKeychain.clearPending(eoa: account)
		BeamioChatPgpKeychain.clear(eoa: account)
		let savedApiBase = BeamioPGPRegistrar.apiBase
		let savedPollDelays = BeamioPGPRegistrar.pollDelays
		let savedSleep = BeamioPGPRegistrar.sleep
		let savedReadChain = BeamioPGPRegistrar.readChain
		let savedReadRoute = BeamioPGPRegistrar.readRegisteredRoute
		let savedIdentityOf = BeamioPGPRegistrar.identityOf
		let savedChooseRoute = BeamioPGPRegistrar.chooseRoute
		let savedSign = BeamioPGPRegistrar.sign
		let savedPost = BeamioPGPRegistrar.post
		let savedCoordinatorRead = BeamioFirstIdentityCoordinator.readChain
		let savedLegacy = BeamioFirstIdentityCoordinator.legacy
		let savedGenerate = BeamioPGPIdentityCreate.generateKeyPair

		let snapshot = AddressPGPChain.Snapshot(exists: false, publicArmor: "", backupBase64: "")
		let keyPair = (privateArmor: privateA, publicArmor: publicA)
		let route = routeArmor
		BeamioPGPRegistrar.apiBase = URL(string: "https://api.test.invalid")
		BeamioPGPRegistrar.pollDelays = [0, 0, 0]
		BeamioPGPRegistrar.sleep = { _ in }
		BeamioPGPRegistrar.readChain = { _ in .success(AddressPGPChain.Single(snapshot: snapshot, block: "0x10")) }
		BeamioPGPRegistrar.readRegisteredRoute = { _ in .success(nil) }
		BeamioPGPRegistrar.identityOf = { armor in (String(armor.hashValue.magnitude, radix: 16).uppercased(), "AAAAAAAAAAAAAAAA") }
		BeamioPGPRegistrar.chooseRoute = { ("node1.test", route) }
		BeamioPGPRegistrar.sign = { account, _, request, _, _, nonce in
			probe.owner = false
			return .success(["wallet": account, "keyID": request.keyID, "publicKeyArmored": request.publicKeyArmored, "encrypKeyArmored": "backup",
			                 "routeKeyID": request.routeKeyID, "timestamp": 1, "nonce": "0x" + nonce.map { String(format: "%02x", $0) }.joined(), "signature": "0xsig"])
		}
		BeamioPGPRegistrar.post = { _, _ in probe.posts += 1; return 200 }
		BeamioFirstIdentityCoordinator.readChain = { _ in .success(AddressPGPChain.Single(snapshot: snapshot, block: "0x10")) }
		BeamioFirstIdentityCoordinator.legacy = { _ in .absent }
		BeamioPGPIdentityCreate.generateKeyPair = { _ in probe.generated += 1; return .success(keyPair) }
		BeamioPGPIdentityCreate.resetInFlightIdentities()
		return {
			_ = BeamioChatPgpKeychain.clearPending(eoa: account)
			BeamioChatPgpKeychain.clear(eoa: account)
			BeamioPGPRegistrar.apiBase = savedApiBase
			BeamioPGPRegistrar.pollDelays = savedPollDelays
			BeamioPGPRegistrar.sleep = savedSleep
			BeamioPGPRegistrar.readChain = savedReadChain
			BeamioPGPRegistrar.readRegisteredRoute = savedReadRoute
			BeamioPGPRegistrar.identityOf = savedIdentityOf
			BeamioPGPRegistrar.chooseRoute = savedChooseRoute
			BeamioPGPRegistrar.sign = savedSign
			BeamioPGPRegistrar.post = savedPost
			BeamioFirstIdentityCoordinator.readChain = savedCoordinatorRead
			BeamioFirstIdentityCoordinator.legacy = savedLegacy
			BeamioPGPIdentityCreate.generateKeyPair = savedGenerate
			BeamioPGPIdentityCreate.resetInFlightIdentities()
		}
	}

	/// I1: the owner changes after the signature and before the POST. The run stops with `stale_owner`: nothing is posted, nothing is activated, and the
	/// held key is the one made for the run (not replaced).
	func testAnOwnerChangeAfterTheSignatureStopsTheRunBeforeThePost() throws {
		let probe = Probe()
		let restore = arrange(probe)
		defer { restore() }
		let outcome = BeamioFirstIdentityCoordinator.run(eoa: eoa, isCurrent: { probe.owner })
		XCTAssertEqual(outcome, .retryLater("stale_owner"))
		XCTAssertEqual(probe.generated, 1, "one key is made for the run")
		XCTAssertEqual(probe.posts, 0, "stale_owner: nothing is posted to the chain")
		XCTAssertNil(BeamioChatPgpKeychain.load(eoa: eoa), "stale_owner: nothing is activated")
		let pending = try XCTUnwrap(BeamioChatPgpKeychain.loadPending(eoa: eoa))
		XCTAssertEqual(pending.privateArmor, privateA, "the held key is kept, not replaced")
		XCTAssertEqual(pending.publicArmor, publicA)
	}
}
