import XCTest
import Security
@testable import ConetChatSDK

/// The world of one first-identity test (0.1.15): one on-chain record that the test moves, and the seams of the coordinator and the registrar.
/// The keychain is the Security fake (`SecurityFakeTestCase`); the test class must derive from it. Synthetic keys only. No test reaches a chain or a server: every read is the single `readChain` of this world, and a
/// registration POST makes the signed key visible on the chain when `visibleAfterPost` is set (the server's write).
final class FirstIdentityWorld {
	static let eoa = "0x00000000000000000000000000000000000000a1"
	static let publicA = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nsynthetic-a\n-----END PGP PUBLIC KEY BLOCK-----"
	static let privateA = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nsynthetic-a\n-----END PGP PRIVATE KEY BLOCK-----"
	static let publicB = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nsynthetic-b\n-----END PGP PUBLIC KEY BLOCK-----"
	static let privateB = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nsynthetic-b\n-----END PGP PRIVATE KEY BLOCK-----"
	static let routeArmor = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nsynthetic-route\n-----END PGP PUBLIC KEY BLOCK-----"

	/// What the chain says now. Moved by the test, and by a POST when `visibleAfterPost` is set.
	var onChain = AddressPGPChain.Snapshot(exists: false, publicArmor: "", backupBase64: "")
	/// Every single read fails (RPC error, timeout, malformed answer): the state is unknown, never "not registered".
	var chainFails = false
	/// A POST makes the signed key visible on the chain.
	var visibleAfterPost = true
	var postStatus: Int? = 200
	/// The answer of the recovery (the restore evaluation). Replaced by the test.
	var recovery = BeamioPGPRestoreCommands.Evaluation(state: "failed", failureClass: "backup_missing", code: "pgp_backup_missing", offerEntry: true,
	                                           uiKey: nil, armor: nil, chainPublicArmor: nil, chainSubkeyKeyID: nil, restoredSubkeyKeyID: nil)
	/// The ordered steps of the run: `read`, `generate`, `recover`, `post`.
	var steps: [String] = []
	var reads = 0
	var posts: [[String: Any]] = []
	var generated = 0
	var recoveries = 0
	/// The key that the next key generation returns (the device's new key). Replaced by a test that needs another key.
	var nextKey = (privateArmor: FirstIdentityWorld.privateA, publicArmor: FirstIdentityWorld.publicA)
	/// The public key of the last signed request (set by the sign seam, read by the POST seam).
	private var signedPublic = FirstIdentityWorld.publicA

	private var saved: (configuration: AddressPGPChain.Configuration?, second: URL?, api: URL?,
	                    generate: ((String) -> Result<(privateArmor: String, publicArmor: String), Error>)?, readChain: ((String) -> Result<AddressPGPChain.Single, Error>)?,
	                    legacy: ((String) -> BeamioFirstIdentity.Legacy)?, recover: ((String, AddressPGPChain.Snapshot) -> BeamioPGPRestoreCommands.Evaluation)?,
	                    readChainCoordinator: ((String) -> Result<AddressPGPChain.Single, Error>)?)?

	init() {
		saved = (AddressPGPChain.configuration, AddressPGPChain.shellEndpointSecond, BeamioPGPRegistrar.apiBase,
		         BeamioPGPIdentityCreate.generateKeyPair, BeamioPGPRegistrar.readChain, BeamioFirstIdentityCoordinator.legacy, BeamioFirstIdentityCoordinator.recover,
		         BeamioFirstIdentityCoordinator.readChain)
		install()
	}

	/// Puts the seams back. Every test that builds a world calls it in tearDown.
	func restore() {
		guard let saved else { return }
		AddressPGPChain.configuration = saved.configuration
		AddressPGPChain.shellEndpointSecond = saved.second
		BeamioPGPRegistrar.apiBase = saved.api
		if let generate = saved.generate { BeamioPGPIdentityCreate.generateKeyPair = generate }
		if let read = saved.readChain { BeamioPGPRegistrar.readChain = read }
		if let legacy = saved.legacy { BeamioFirstIdentityCoordinator.legacy = legacy }
		if let recover = saved.recover { BeamioFirstIdentityCoordinator.recover = recover }
		if let read = saved.readChainCoordinator { BeamioFirstIdentityCoordinator.readChain = read }
		BeamioPGPRegistrar.post = BeamioPGPRegistrar.defaultPost
		BeamioPGPRegistrar.readRegisteredRoute = { BeamioMailboxRouteReadiness.read(eoa: $0) }
		BeamioPGPRegistrar.sign = { BeamioChatRouteRegister.signedRegistration(account: $0, privateArmor: $1, request: $2, timestamp: $3, iv: $4, nonce: $5) }
		BeamioPGPRegistrar.identityOf = { BeamioPGPBackup.keyIdentity(armor: $0) }
		BeamioPGPRegistrar.chooseRoute = BeamioPGPRegistrar.defaultChooseRoute
		BeamioPGPRegistrar.pollDelays = [2, 4, 8, 16, 32]
		BeamioPGPRegistrar.sleep = { Thread.sleep(forTimeInterval: $0) }
		BeamioPGPIdentityCreate.resetInFlightIdentities()
		BeamioPGPIdentityCreate.resetCompletedIdentities()
		BeamioFirstIdentityScheduler.resetForTests()
		self.saved = nil
	}

	private func install() {
		AddressPGPChain.configuration = AddressPGPChain.Configuration(contract: "0x" + String(repeating: "1", count: 40), chainId: 224422,
		                                                              rpcURL: URL(string: "https://rpc1.test.invalid")!)
		AddressPGPChain.shellEndpointSecond = nil
		BeamioPGPRegistrar.apiBase = URL(string: "https://api.test.invalid")
		BeamioPGPRegistrar.pollDelays = [0, 0, 0]
		BeamioPGPRegistrar.sleep = { _ in }
		BeamioPGPRegistrar.readChain = { [unowned self] in self.read($0) }
		BeamioFirstIdentityCoordinator.readChain = { [unowned self] in self.read($0) }
		BeamioFirstIdentityCoordinator.legacy = { _ in .absent }
		BeamioFirstIdentityCoordinator.recover = { [unowned self] _, _ in
			self.recoveries += 1
			self.steps.append("recover")
			return self.recovery
		}
		BeamioPGPIdentityCreate.generateKeyPair = { [unowned self] _ in
			self.generated += 1
			self.steps.append("generate")
			return .success((self.nextKey.privateArmor, self.nextKey.publicArmor))
		}
		BeamioPGPRegistrar.identityOf = { armor in
			// A real armor (a key generated in the test) is read by the product parser, the same as the local side; a synthetic armor keeps the hash.
			if let parsed = BeamioPGPBackup.keyIdentity(armor: armor) { return parsed }
			let publicForm = armor.replacingOccurrences(of: "PRIVATE KEY", with: "PUBLIC KEY")
			return (String(BeamioChatRouteRegister.normalizedArmor(publicForm).hashValue.magnitude, radix: 16).uppercased(), "AAAAAAAAAAAAAAAA")
		}
		BeamioPGPRegistrar.readRegisteredRoute = { [unowned self] eoa in
			guard let user = BeamioPGPRegistrar.identityOf(self.onChain.publicArmor) else { return .success(nil) }
			return .success(.init(eoa: eoa, userFingerprint: user.fingerprint, userSubkeyID: user.subkeyKeyID,
			                      routeKeyID: "AAAAAAAAAAAAAAAA", routeArmor: FirstIdentityWorld.routeArmor))
		}
		BeamioPGPRegistrar.chooseRoute = { ("AAAAAAAAAAAAAAAA", FirstIdentityWorld.routeArmor) }
		BeamioPGPRegistrar.sign = { [unowned self] account, privateArmor, request, _, _, nonce in
			self.signedPublic = String(decoding: Data(base64Encoded: request.publicKeyArmored) ?? Data(), as: UTF8.self)  // the request carries base64 of the armor
			return .success(["wallet": account, "keyID": request.keyID, "publicKeyArmored": request.publicKeyArmored, "encrypKeyArmored": "backup",
			                 "routeKeyID": request.routeKeyID, "timestamp": 1, "nonce": "0x" + nonce.map { String(format: "%02x", $0) }.joined(),
			                 "signature": "0xsig"])
		}
		BeamioPGPRegistrar.post = { [unowned self] _, body in
			self.steps.append("post")
			if let object = try? JSONSerialization.jsonObject(with: body) as? [String: Any] { self.posts.append(object) }
			if self.visibleAfterPost, self.postStatus == 200 || self.postStatus == nil {
				self.onChain = FirstIdentityWorld.registered(self.signedPublic)
			}
			return self.postStatus
		}
		BeamioPGPIdentityCreate.resetInFlightIdentities()
		BeamioPGPIdentityCreate.resetCompletedIdentities()
		BeamioFirstIdentityScheduler.resetForTests()
	}

	/// One single read of the configured endpoint (the seam of the coordinator and of the registrar).
	private func read(_ rawEoa: String) -> Result<AddressPGPChain.Single, Error> {
		reads += 1
		steps.append("read")
		if chainFails { return .failure(AddressPGPChain.ReadError.transport("down")) }
		return .success(AddressPGPChain.Single(snapshot: onChain, block: "0x10"))
	}

	static func registered(_ armor: String) -> AddressPGPChain.Snapshot {
		AddressPGPChain.Snapshot(exists: true, publicArmor: armor, backupBase64: "QUJD")
	}

	static let unregistered = AddressPGPChain.Snapshot(exists: false, publicArmor: "", backupBase64: "")

	/// The local record of the account: a key with its route (a record that was active before).
	func seedRecord(privateArmor: String, publicArmor: String, route: String = FirstIdentityWorld.routeArmor) {
		XCTAssertTrue(BeamioChatPgpKeychain.save(BeamioChatPgpKeychain.Secrets(
			privateKeyArmor: privateArmor, publicKeyArmor: publicArmor, pgpKeyId: "AAAAAAAAAAAAAAAA", routePublicKeyArmor: route,
			entryDomains: [], siNodes: [], mailboxIp: "", eoa: FirstIdentityWorld.eoa
		)))
	}

	/// A prepared identity of this account, as the flow keeps it (the private key may be empty: the key was lost).
	func seedPending(privateArmor: String, publicArmor: String, mode: String = "first", routeArmor: String = "") {
		XCTAssertTrue(BeamioChatPgpKeychain.savePending(eoa: FirstIdentityWorld.eoa, .init(
			privateArmor: privateArmor, publicArmor: publicArmor, idempotencyKey: "seed", seen: "seed", mode: mode, routeKeyID: routeArmor.isEmpty ? "" : "node1.test",
			routeArmor: routeArmor
		)))
	}

	var record: BeamioChatPgpKeychain.Secrets? { BeamioChatPgpKeychain.load(eoa: FirstIdentityWorld.eoa) }
	var pending: BeamioChatPgpKeychain.PendingIdentity? { BeamioChatPgpKeychain.loadPending(eoa: FirstIdentityWorld.eoa) }

	/// The service and account of the keychain items of this account (the layout of `BeamioChatPgpKeychain`: service
	/// `com.beamio.beamio.chat-pgp`, account `<accountKey>|<field>`; the service constant is private in the SDK).
	static let keychainService = "com.beamio.beamio.chat-pgp"
	static func keychainAccount(_ field: String) -> String {
		BeamioChatPgpKeychain.accountKey(eoa: eoa) + "|" + field
	}

	/// Adds one generic-password item through the Security fake (the rebound SecItemAdd).
	static func addKeychainItem(account: String, value: String) -> Bool {
		let item: [String: Any] = [
			kSecClass as String: kSecClassGenericPassword,
			kSecAttrService as String: keychainService,
			kSecAttrAccount as String: account,
			kSecValueData as String: Data(value.utf8),
		]
		return SecItemAdd(item as CFDictionary, nil) == errSecSuccess
	}

	/// The value of one generic-password item through the Security fake (the rebound SecItemCopyMatching), or nil when absent.
	static func keychainItem(account: String) -> String? {
		let query: [String: Any] = [
			kSecClass as String: kSecClassGenericPassword,
			kSecAttrService as String: keychainService,
			kSecAttrAccount as String: account,
			kSecReturnData as String: true,
			kSecMatchLimit as String: kSecMatchLimitOne,
		]
		var out: CFTypeRef?
		guard SecItemCopyMatching(query as CFDictionary, &out) == errSecSuccess, let data = out as? Data else { return nil }
		return String(decoding: data, as: UTF8.self)
	}
}
