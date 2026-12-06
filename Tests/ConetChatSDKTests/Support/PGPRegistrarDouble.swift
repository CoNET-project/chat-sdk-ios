import Foundation
@testable import ConetChatSDK

/// Test double for the write path of `pgpIdentityCreate` (batch 5, sub-batch C). The product registrar runs unchanged: the signed
/// registration, the read back of the chain and the route check (`BeamioPGPRegistrar.submitAndVerify`, `readBack`). Only the points that
/// the test host cannot reach are replaced, through the registrar's own injection points: the network post, the route signature, the
/// route choice and the route read. The accepted key is shown to the test's mock node through `onAccepted`, so the read back sees it.
/// Test code only. Sources untouched.
final class PGPRegistrarDouble {
	/// One chain write the registrar sent (the former `FakeRegistration.calls` shape).
	struct Call {
		let eoa: String
		let publicArmor: String
		let idempotencyKey: String
		let seen: String
	}

	/// The answer of the next chain write. `.success` is accepted (200); `.failure` is a server failure (500): nothing is registered
	/// and the pending key stays for the retry (the former `FakeRegistration.result`).
	var result: Result<Void, Error> = .success(())
	/// The chain writes sent, in order (the former `FakeRegistration.calls`).
	private(set) var calls: [Call] = []
	/// Called when a write is accepted, with the public armor that write carried. The test's mock node records it.
	var onAccepted: (String) -> Void = { _ in }

	private var lastArmor = ""
	private var accepted = false
	private var route: (routeKeyID: String, armor: String)?
	private var saved: Saved?

	private struct Saved {
		let apiBase: URL?
		let post: (URL, Data) -> Int?
		let sign: (String, String, BeamioChatRouteRegister.Request, Int64, [UInt8], [UInt8]) -> Result<[String: Any], BeamioChatRouteRegister.RouteRegisterRefusal>
		let chooseRoute: () -> (routeKeyID: String, armor: String)?
		let readRegisteredRoute: (String) -> Result<BeamioMailboxRouteReadiness.VerifiedRoute?, Error>
		let pollDelays: [TimeInterval]
		let sleep: (TimeInterval) -> Void
	}

	/// Installs the doubles. The route key is a real generated key, so the route check runs on a real armor.
	func install() {
		saved = Saved(
			apiBase: BeamioPGPRegistrar.apiBase, post: BeamioPGPRegistrar.post, sign: BeamioPGPRegistrar.sign,
			chooseRoute: BeamioPGPRegistrar.chooseRoute, readRegisteredRoute: BeamioPGPRegistrar.readRegisteredRoute,
			pollDelays: BeamioPGPRegistrar.pollDelays, sleep: BeamioPGPRegistrar.sleep
		)
		guard case .success(let pair) = BeamioPGPNative.generateKeyPair(name: "route-double"),
		      let identity = BeamioMailboxRouteReadiness.keyIdentity(pair.publicArmor)
		else { fatalError("PGPRegistrarDouble: no route key could be generated") }
		route = (routeKeyID: identity.subkeyKeyID, armor: pair.publicArmor)
		BeamioPGPRegistrar.post = { [unowned self] _, _ in
			switch self.result {
			case .success:
				self.accepted = true
				self.onAccepted(self.lastArmor)
				return 200
			case .failure:
				self.accepted = false
				return 500
			}
		}
		BeamioPGPRegistrar.sign = { [unowned self] eoa, _, request, _, _, _ in
			let armor = Data(base64Encoded: request.publicKeyArmored).flatMap { String(data: $0, encoding: .utf8) } ?? ""
			self.lastArmor = armor
			self.accepted = false
			let idempotencyKey = BeamioChatPgpKeychain.loadPending(eoa: eoa)?.idempotencyKey ?? ""
			self.calls.append(Call(eoa: eoa, publicArmor: armor, idempotencyKey: idempotencyKey, seen: ""))
			return .success(["keyID": request.keyID, "signed": "double"])
		}
		BeamioPGPRegistrar.chooseRoute = { [unowned self] in self.route }
		BeamioPGPRegistrar.readRegisteredRoute = { [unowned self] eoa in
			guard self.accepted, let route = self.route, let identity = BeamioPGPBackup.keyIdentity(armor: self.lastArmor) else {
				return .success(nil)
			}
			return .success(BeamioMailboxRouteReadiness.VerifiedRoute(
				eoa: eoa, userFingerprint: identity.fingerprint, userSubkeyID: identity.subkeyKeyID,
				routeKeyID: route.routeKeyID, routeArmor: route.armor
			))
		}
		BeamioPGPRegistrar.pollDelays = [0]
		BeamioPGPRegistrar.sleep = { _ in }
	}

	/// Puts back every injection point the install changed.
	func restore() {
		guard let saved else { return }
		BeamioPGPRegistrar.apiBase = saved.apiBase
		BeamioPGPRegistrar.post = saved.post
		BeamioPGPRegistrar.sign = saved.sign
		BeamioPGPRegistrar.chooseRoute = saved.chooseRoute
		BeamioPGPRegistrar.readRegisteredRoute = saved.readRegisteredRoute
		BeamioPGPRegistrar.pollDelays = saved.pollDelays
		BeamioPGPRegistrar.sleep = saved.sleep
		self.saved = nil
	}
}
