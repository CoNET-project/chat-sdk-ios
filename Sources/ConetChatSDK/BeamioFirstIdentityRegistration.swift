import Foundation

/// The registration of a chat identity on the chain: the signed eight-line message (`BeamioChatRouteRegister.signedRegistration`), the POST to the Beamio API
/// (`/api/regiestChatRoute`, which the Cluster verifies and the Master writes with addPublicPGPByAdmin), and the read back from the chain.
///
/// The POST is not the proof: the server may answer before the chain write is final. The registration counts only when the read back of the one configured
/// CoNET node (0.1.15: one node, not two) shows this very key with its backup. A 4xx other than 409 is refused and not sent again at once; 409, 5xx and no answer go to the read back.
public enum BeamioPGPRegistrar {
	/// The origin of the Beamio API (https), set once from the shell's native build configuration, never from a page payload. The default is the public origin
	/// (0.1.15). Nil: nothing is sent.
	public static var apiBase: URL? = defaultApiBase
	public static let defaultApiBase = URL(string: "https://beamio.ca")!

	/// The first identity can run when it is enabled, the API origin is https, and the chain source is usable. One chain node is enough (0.1.15).
	static var isConfigured: Bool {
		guard BeamioNewAccountFeature.enabled, let apiBase, apiBase.scheme?.lowercased() == "https", let configuration = AddressPGPChain.configuration,
		      configuration.isUsable else { return false }
		return true
	}

	public enum PostOutcome: Equatable {
		case accepted
		case conflict
		case refused(Int)
		case server(Int)
		case network
	}

	/// POSTs one JSON body. Replaced in tests. The status, or nil when there was no answer.
	static var post: (URL, Data) -> Int? = defaultPost

	static let postTimeoutSeconds: TimeInterval = 15

	static func defaultPost(_ url: URL, _ body: Data) -> Int? {
		guard url.scheme?.lowercased() == "https" else { return nil }
		var request = URLRequest(url: url, timeoutInterval: postTimeoutSeconds)
		request.httpMethod = "POST"
		request.setValue("application/json", forHTTPHeaderField: "Content-Type")
		request.httpBody = body
		let done = DispatchSemaphore(value: 0)
		var status: Int?
		URLSession.shared.dataTask(with: request) { _, response, _ in
			status = (response as? HTTPURLResponse)?.statusCode
			done.signal()
		}.resume()
		if done.wait(timeout: .now() + postTimeoutSeconds + 1) == .timedOut { return nil }
		return status
	}

	static func classify(_ status: Int?) -> PostOutcome {
		guard let status else { return .network }
		if (200 ..< 300).contains(status) { return .accepted }
		if status == 409 { return .conflict }
		if (400 ..< 500).contains(status) { return .refused(status) }
		if (500 ..< 600).contains(status) { return .server(status) }
		return .network
	}

	/// The read back schedule after a POST: seconds to wait before each read (2, 4, 8, 16, 32: about a minute in all, plus the reads).
	static var pollDelays: [TimeInterval] = [2, 4, 8, 16, 32]
	/// The wait. Replaced in tests.
	static var sleep: (TimeInterval) -> Void = { Thread.sleep(forTimeInterval: $0) }
	/// The read of the one configured node. Replaced in tests.
	static var readChain: (String) -> Result<AddressPGPChain.Single, Error> = { AddressPGPChain.readSingle(eoa: $0) }
	/// A PGP key + backup read does not prove that the selected mailbox route was registered.
	static var readRegisteredRoute: (String) -> Result<BeamioMailboxRouteReadiness.VerifiedRoute?, Error> = { BeamioMailboxRouteReadiness.read(eoa: $0) }
	/// The identity of an armored key: primary fingerprint and subkey key ID. Replaced in tests (the OpenPGP wrapper is linked on iOS builds only).
	static var identityOf: (String) -> (fingerprint: String, subkeyKeyID: String)? = { BeamioPGPBackup.keyIdentity(armor: $0) }
	/// The signing stage. Replaced in tests.
	static var sign: (String, String, BeamioChatRouteRegister.Request, Int64, [UInt8], [UInt8]) -> Result<[String: Any], BeamioChatRouteRegister.RouteRegisterRefusal> = {
		BeamioChatRouteRegister.signedRegistration(account: $0, privateArmor: $1, request: $2, timestamp: $3, iv: $4, nonce: $5)
	}
	/// The choice of the mailbox route. Replaced in tests.
	static var chooseRoute: () -> (routeKeyID: String, armor: String)? = defaultChooseRoute

	/// A node of the roster that has a domain and a route public key, taken at random. Nil when the roster has none.
	static func defaultChooseRoute() -> (routeKeyID: String, armor: String)? {
		let usable = BeamioChatPgpKeychain.loadSiNodes().filter { !$0.domain.isEmpty && $0.armoredPublicKey.contains("BEGIN PGP PUBLIC KEY") }
		guard !usable.isEmpty else { return nil }
		let pick = usable[Int.random(in: 0 ..< usable.count)]
		return (pick.domain, pick.armoredPublicKey)
	}

	/// Whether two armored public keys are the same key: by primary fingerprint when the OpenPGP wrapper is linked, else by the normalized text.
	static func sameKey(_ a: String, _ b: String) -> Bool {
		if let x = identityOf(a), let y = identityOf(b) {
			return x.fingerprint == y.fingerprint && x.subkeyKeyID == y.subkeyKeyID
		}
		return BeamioChatRouteRegister.normalizedArmor(a) == BeamioChatRouteRegister.normalizedArmor(b)
	}

	/// What the registration of one pending identity came to.
	public enum Outcome: Equatable {
		/// The chain shows this key; the route it was sent with.
		case verified(routeArmor: String)
		/// The chain shows another key for the account: nothing more is sent, the pending key stays.
		case conflict
		/// The server refused the request (4xx but 409): not sent again at once.
		case refused(Int)
		/// No registration is visible after the read back window: the pending key stays, a later call signs again (new nonce, same key). The reason: `submit_5xx` (the server failed
		/// or did not answer) or `readback_timeout`.
		case retryLater(String)
		case locked
		/// A step before the chain: no route, no API, the signature, the chain endpoints.
		case notReady(String)
	}

	/// The route chosen for the pending identity: the one it already has, else a new choice, kept with the pending identity.
	enum RouteFailure: Error { case unavailable, write }
	static func routeFor(eoa: String, pending: inout BeamioChatPgpKeychain.PendingIdentity,
	                     isCurrent: () -> Bool = { true }) -> Result<(routeKeyID: String, armor: String), RouteFailure> {
		if !pending.routeKeyID.isEmpty, !pending.routeArmor.isEmpty {
			guard BeamioChatPgpKeychain.loadPending(eoa: eoa) == pending else { return .failure(.write) }
			return .success((pending.routeKeyID, pending.routeArmor))
		}
		guard let route = chooseRoute(), !route.routeKeyID.isEmpty, !route.armor.isEmpty else { return .failure(.unavailable) }
		pending.routeKeyID = route.routeKeyID
		pending.routeArmor = route.armor
		guard isCurrent() else { return .failure(.write) }
		guard BeamioChatPgpKeychain.savePending(eoa: eoa, pending), BeamioChatPgpKeychain.loadPending(eoa: eoa) == pending else { return .failure(.write) }
		return .success(route)
	}

	/// Signs, posts and reads back the registration of `pending` (the private key is never sent: only the backup under the account key goes out). Single flight is the caller's.
	/// `replacing` (0.1.15 rotation): another key on the chain is not a conflict; the read back waits for this key only.
	static func submitAndVerify(eoa rawEoa: String, pending startPending: BeamioChatPgpKeychain.PendingIdentity, sendTransaction: Bool = true,
	                            replacing: Bool = false, isCurrent: () -> Bool = { true }) -> Outcome {
		let eoa = rawEoa.lowercased()
		if BeamioFirstIdentityCoordinator.readOnlyQAPreflight() {
#if BEAMIO_QA
			BeamioMailboxRouteQAScope.readOnlyGateHit()
#endif
			return .retryLater("qa_registration_suppressed")
		}
		var pending = startPending
		guard isCurrent() else { return .retryLater("stale_owner") }
		// r3 (decision 15): a passcode lock does not stop the submission; the signature below needs the key, and that is the refusal
		guard let apiBase, apiBase.scheme?.lowercased() == "https" else { return .notReady("api") }
		let route: (routeKeyID: String, armor: String)
		switch routeFor(eoa: eoa, pending: &pending, isCurrent: isCurrent) {
		case .success(let value): route = value
		case .failure(.unavailable): return .notReady("route")
		case .failure(.write): return .notReady("route_write")
		}
		guard let identity = identityOf(pending.publicArmor) else { return .notReady("openpgp") }
		guard isCurrent() else { return .retryLater("stale_owner") }
		let request = BeamioChatRouteRegister.Request(
			keyID: identity.subkeyKeyID.uppercased(), publicKeyArmored: Data(pending.publicArmor.utf8).base64EncodedString(), routeKeyID: route.routeKeyID
		)
		let signed = sign(
			eoa, pending.privateArmor, request, Int64(Date().timeIntervalSince1970 * 1000),
			BeamioChatRouteRegister.randomBytes(12), BeamioChatRouteRegister.randomBytes(16)
		)
		let fields: [String: Any]
		switch signed {
		case .failure(let refusal):
			return refusal.code == "locked" ? .locked : .notReady("sign_" + refusal.code)
		case .success(let value): fields = value
		}
		guard let body = try? JSONSerialization.data(withJSONObject: fields) else { return .notReady("body") }
		guard isCurrent() else { return .retryLater("stale_owner") }
		let outcome = classify(post(apiBase.appendingPathComponent("api/regiestChatRoute"), body))
		guard isCurrent() else { return .retryLater("stale_owner") }
		if case .refused(let status) = outcome { return .refused(status) }
		// accepted, conflict, a server failure or no answer: the chain decides
		var serverFailed = false
		switch outcome {
		case .server, .network: serverFailed = true
		default: break
		}
		return readBack(
			eoa: eoa, pending: pending, route: route, reasonIfNotVisible: serverFailed ? "submit_5xx" : "readback_timeout", replacing: replacing,
			isCurrent: isCurrent
		)
	}

	/// The read back: the chain key and backup must match, and `searchKey` must prove this account's exact selected route for the same PGP fingerprint/subkey.
	static func readBack(eoa: String, pending: BeamioChatPgpKeychain.PendingIdentity, route: (routeKeyID: String, armor: String),
	                     reasonIfNotVisible: String = "readback_timeout", replacing: Bool = false,
	                     isCurrent: () -> Bool = { true }) -> Outcome {
		for delay in pollDelays {
			sleep(delay)
			guard isCurrent() else { return .retryLater("stale_owner") }
			guard case .success(let read) = readChain(eoa) else { continue }
			let chain = read.snapshot
			guard chain.exists, !chain.publicArmor.isEmpty else { continue }
			guard sameKey(chain.publicArmor, pending.publicArmor), !chain.backupBase64.isEmpty else {
				// another key on the chain: a rotation waits for its own key, any other registration is a conflict
				if !replacing { return .conflict }
				continue
			}
			guard let expected = identityOf(pending.publicArmor) else { continue }
			let routeResult = readRegisteredRoute(eoa)
			guard isCurrent() else { return .retryLater("stale_owner") }
			guard case .success(let routeProof?) = routeResult,
			      routeProof.eoa == eoa,
			      routeProof.userFingerprint == expected.fingerprint,
			      routeProof.userSubkeyID == expected.subkeyKeyID,
			      sameKey(routeProof.routeArmor, route.armor),
			      BeamioMailboxRouteReadiness.keyIdentity(routeProof.routeArmor)?.subkeyKeyID == routeProof.routeKeyID
			else { continue }
			return .verified(routeArmor: routeProof.routeArmor)
		}
		return .retryLater(reasonIfNotVisible)
	}

	/// The product `Registering` of `BeamioPGPIdentityCreate.confirm`: the pending key of the account is signed, posted and read back.
	static let production = ProductRegistration()

	final class ProductRegistration: BeamioPGPIdentityCreate.Registering {
		private let lock = NSLock()
		private var routes: [String: String] = [:]

		func register(eoa rawEoa: String, publicArmor: String, idempotencyKey: String, seen: String) -> Result<Void, Error> {
			let eoa = rawEoa.lowercased()
			guard let pending = BeamioChatPgpKeychain.loadPending(eoa: eoa), pending.idempotencyKey == idempotencyKey, !pending.privateArmor.isEmpty else {
				return .failure(RegisterError.notPrepared)
			}
			switch submitAndVerify(eoa: eoa, pending: pending) {
			case .verified(let armor):
				lock.lock(); routes[eoa] = armor; lock.unlock()
				return .success(())
			case .conflict: return .failure(RegisterError.conflict)
			case .refused: return .failure(RegisterError.refused)
			case .retryLater, .locked, .notReady: return .failure(RegisterError.notVerified)
			}
		}

		func routeArmor(registered eoa: String) -> String {
			lock.lock(); defer { lock.unlock() }
			return routes[eoa.lowercased()] ?? ""
		}
	}

	enum RegisterError: Error, Equatable { case notPrepared, conflict, refused, notVerified }
}

/// The first identity of a new account, made by the SDK on its own once the account is unlocked and the chain shows no identity for it (0.1.15).
///
/// S0 the local state (an unreadable key is never overwritten); S1 one read of the chain: the same key is the identity already (no event); a registration of
/// another key is recovered from the chain backup under the account key when its original route is known. Explicit missing backup, authenticated
/// decryption failure, invalid private key or fingerprint mismatch may authorize one replacement after a fresh chain read. A local key is retained
/// even if the chain says unregistered. A trusted absence with no local key makes one key; S2 the prepared key is kept; S3 the chain is read again before the
/// submission; S4 sign and post; S5 read back the key; S6 activate. A recovery that cannot be decided now (the read fails, the key is not available) rotates nothing.
/// The lock of the passcode does not stop the run (r3, decision 15): the key of the account is the one the SDK holds.
public enum BeamioFirstIdentityCoordinator {
	public enum Outcome: Equatable {
		/// The device holds the key that the chain shows: an identity that already exists. Nothing is made, sent or reported.
		case active
		/// The identity is registered now: a new one (nil), a recovered one (nil), or a rotated one (`rotated`).
		case activated(String?)
		/// This account holds an old chat key or an account-scoped record cannot be read: not a first identity.
		case notFirst
		/// The server refused the request (4xx but 409): not sent again at once.
		case refused(Int)
		/// Not finished now: the reason is the step that did not finish (a read, a window, a recovery that cannot be decided).
		case retryLater(String)
		/// A step before the chain: no route, no API, the signature, the generation, a write.
		case notReady(String)
	}

	/// The single read of the configured chain node. Replaced in tests.
	static var readChain: (String) -> Result<AddressPGPChain.Single, Error> = { AddressPGPChain.readSingle(eoa: $0) }
	/// Debug/QA-only startup guard. It permits reads but forbids pending-key creation, identity registration, recovery activation and rotation.
	static var readOnlyQAPreflight: () -> Bool = {
		#if DEBUG
		ProcessInfo.processInfo.environment["BEAMIO_PGP_REGISTRATION_READONLY_QA"] == "1"
		#else
		false
		#endif
	}
	static var readRouteSupplementSnapshot: (String) -> Swift.Result<BeamioRouteSupplementGate.ChainRead, Error> = { BeamioRouteSupplementGate.read(owner: $0) }
	/// Whether this device holds an old chat key. Replaced in tests.
	static var legacy: (String) -> BeamioFirstIdentity.Legacy = { BeamioFirstIdentity.legacy(eoa: $0) }
	/// The recovery of the chain registration: its backup, opened with the account key, checked against the chain key. Replaced in tests.
	static var recover: (String, AddressPGPChain.Snapshot) -> BeamioPGPRestoreCommands.Evaluation = { BeamioPGPRestoreCommands.evaluate(eoa: $0, snapshot: $1) }

	private static func isRegistered(_ chain: AddressPGPChain.Snapshot) -> Bool {
		chain.exists || !chain.backupBase64.isEmpty || !chain.publicArmor.isEmpty
	}

	/// The run. `onWork` is called once, before the first step that makes or sends a key: `no_record_confirmed` for a new identity made from nothing, nil otherwise.
	@discardableResult
	public static func run(eoa rawEoa: String, onWork: @escaping (String?) -> Void = { _ in }, isCurrent: @escaping () -> Bool = { true }) -> Outcome {
		let eoa = rawEoa.lowercased()
		let readOnlyQA = readOnlyQAPreflight()
		guard !eoa.isEmpty else { return .notReady("eoa") }
		guard isCurrent() else { return .retryLater("stale_owner") }
		guard BeamioPGPIdentityCreate.beginWrite(eoa: eoa) else { return .retryLater("busy") }
		defer { BeamioPGPIdentityCreate.endWrite(eoa: eoa) }
		if !readOnlyQA {
			guard BeamioPGPIdentityCreate.recoverActivation(eoa: eoa) else { return .retryLater("activation_recovery") }
			// an erase that was left behind comes first
			guard BeamioChatPgpKeychain.retryCleanup(eoa: eoa) else { return .retryLater("cleanup") }
		}
		guard !BeamioChatPgpKeychain.pendingUnreadable(eoa: eoa) else { return .retryLater("pending_unreadable") }
		var announced = false
		let announce: (String?) -> Void = { reason in
			guard !announced else { return }
			announced = true
			onWork(reason)
		}

		// S0: the local state. A key that cannot be read is neither used nor replaced.
		if BeamioChatPgpKeychain.recordState(eoa: eoa) == .unreadable { return .retryLater("local_key_unreadable") }
		let record = (readOnlyQA ? BeamioChatPgpKeychain.readOnlyRecord(eoa: eoa) : BeamioChatPgpKeychain.load(eoa: eoa))
			.flatMap { $0.hasUserPrivate ? $0 : nil }
		var pending = BeamioChatPgpKeychain.loadPending(eoa: eoa)
		// a prepared identity whose private key is lost: it is not used; the chain is read before anything is made (S1)
		if let lost = pending, lost.privateArmor.isEmpty { pending = nil }

		// S1: one read of the chain. A kept prepared key with no local record is not read here: its chain read is S3, before the submission (one read fewer).
		var firstRead: AddressPGPChain.Single?
		if record != nil || pending == nil {
			guard case .success(let read) = readChain(eoa) else { return .retryLater("chain_read") }
			firstRead = read
			let chain = read.snapshot
			if isRegistered(chain) {
				if let record, chain.exists, BeamioPGPRegistrar.sameKey(chain.publicArmor, record.publicKeyArmor) {
					if record.hasRoutePublic { return .active }
					if let held = pending, BeamioPGPRegistrar.sameKey(chain.publicArmor, held.publicArmor), !held.routeArmor.isEmpty {
						if readOnlyQA { return .retryLater("qa_registration_suppressed") }
						return activated(eoa: eoa, pending: held, routeArmor: held.routeArmor, reason: nil, isCurrent: isCurrent)
					}
					if readOnlyQA { return preflightMissingRoute(eoa: eoa, record: record, chain: chain, isCurrent: isCurrent) }
					return .retryLater("route_unknown")
				}
				if let held = pending, !held.privateArmor.isEmpty, chain.exists, BeamioPGPRegistrar.sameKey(chain.publicArmor, held.publicArmor) {
					if readOnlyQA { return .retryLater("qa_registration_suppressed") }
					// the very key that was submitted: its activation, with the route it was sent with (a route is never guessed)
					return activated(eoa: eoa, pending: held, routeArmor: held.routeArmor, reason: nil, isCurrent: isCurrent)
				}
				if readOnlyQA { return .retryLater("qa_registration_suppressed") }
				return recoverOrRotate(eoa: eoa, chain: chain, record: record, pending: pending, announce: announce, isCurrent: isCurrent)
			}
			// A local private key remains useful for historical ciphertext even without a mailbox route.
			if record != nil { return .retryLater("record_unregistered") }
		}

		// S2: the prepared key is kept and submitted; without one, one key is made
		let held: BeamioChatPgpKeychain.PendingIdentity
		if let kept = pending {
			held = kept
		} else {
			guard let firstRead else { return .notReady("chain") }
			guard legacy(eoa) == .absent else { return .notFirst }
			if readOnlyQA { return .retryLater("qa_registration_suppressed") }
			guard isCurrent() else { return .retryLater("stale_owner") }
			announce("no_record_confirmed")
			guard case .success(let pair) = BeamioPGPIdentityCreate.generateKeyPair(eoa) else { return .notReady("generation") }
			let created = BeamioChatPgpKeychain.PendingIdentity(
				privateArmor: pair.privateArmor, publicArmor: pair.publicArmor, idempotencyKey: UUID().uuidString,
				seen: BeamioPGPIdentityCreate.seenToken(firstRead.snapshot) + "|block=" + firstRead.block, mode: BeamioPGPIdentityCreate.Mode.first.rawValue
			)
			guard isCurrent(), BeamioChatPgpKeychain.savePending(eoa: eoa, created), let back = BeamioChatPgpKeychain.loadPending(eoa: eoa), back == created else {
				_ = BeamioChatPgpKeychain.clearPending(eoa: eoa)
				return .notReady("pending_write")
			}
			held = created
		}

		// S3: the chain again, before the submission
		guard case .success(let again) = readChain(eoa) else { return .retryLater("chain_read") }
		guard isCurrent() else { return .retryLater("stale_owner") }
		let before = again.snapshot
		if isRegistered(before) {
			if before.exists, BeamioPGPRegistrar.sameKey(before.publicArmor, held.publicArmor) {
				if readOnlyQA { return .retryLater("qa_registration_suppressed") }
				return activated(eoa: eoa, pending: held, routeArmor: held.routeArmor, reason: nil, isCurrent: isCurrent)
			}
			if readOnlyQA { return .retryLater("qa_registration_suppressed") }
			return recoverOrRotate(eoa: eoa, chain: before, record: record, pending: held, announce: announce, isCurrent: isCurrent)
		}

		// S4 and S5: sign, post, read back
		if readOnlyQA { return .retryLater("qa_registration_suppressed") }
		announce(nil)
		switch BeamioPGPRegistrar.submitAndVerify(eoa: eoa, pending: held, isCurrent: isCurrent) {
		case .verified(let armor):
			return activated(eoa: eoa, pending: BeamioChatPgpKeychain.loadPending(eoa: eoa) ?? held, routeArmor: armor, reason: nil, isCurrent: isCurrent)
		case .conflict:
			// another key is on the chain now: the recovery of that registration, or a rotation
			guard case .success(let after) = readChain(eoa) else { return .retryLater("chain_read") }
			return recoverOrRotate(eoa: eoa, chain: after.snapshot, record: record, pending: held, announce: announce, isCurrent: isCurrent)
		case .refused(let status): return .refused(status)
		case .retryLater(let why): return .retryLater(why)
		case .locked: return .notReady("locked")
		case .notReady(let why): return .notReady(why)
		}
	}

	private static func preflightMissingRoute(eoa: String, record: BeamioChatPgpKeychain.Secrets,
	                                         chain: AddressPGPChain.Snapshot, isCurrent: () -> Bool) -> Outcome {
		guard isCurrent(),
		      let privateKey = BeamioPGPRegistrar.identityOf(record.privateKeyArmor),
		      let localPublic = BeamioPGPRegistrar.identityOf(record.publicKeyArmor),
		      privateKey.fingerprint == localPublic.fingerprint,
		      privateKey.subkeyKeyID == localPublic.subkeyKeyID,
	      BeamioPGPRegistrar.sameKey(chain.publicArmor, record.publicKeyArmor) else { return .retryLater("route_preflight_unknown") }
		let local = BeamioRouteSupplementGate.LocalKey(
			owner: eoa, privateKeyParsed: true,
			privateIdentity: .init(fingerprint: privateKey.fingerprint, encryptionSubkeyID: privateKey.subkeyKeyID),
			publicIdentity: .init(fingerprint: localPublic.fingerprint, encryptionSubkeyID: localPublic.subkeyKeyID)
		)
		guard case .success(let read) = readRouteSupplementSnapshot(eoa), isCurrent() else { return .retryLater("route_preflight_unknown") }
		switch BeamioRouteSupplementGate.classify(owner: eoa, local: local, chain: read) {
		case .routeMissingAtLatestNoWrite, .routeMissingAtFinalizedNoWrite: return .retryLater("route_writer_unavailable")
		case .routeAlreadyMatches: return .retryLater("route_local_sync_pending")
		case .conflict: return .retryLater("route_conflict")
		case .unknown: return .retryLater("route_preflight_unknown")
		}
	}

	/// How a key without a known mailbox route is kept: `kept` (stored as the prepared identity, or the local record, or both), `otherKeyHeld` (only another
	/// key is held locally, so this key is not stored and nothing is replaced), `failed` (a write or its read-back did not hold).
	private enum KeepWithoutRoute { case kept, otherKeyHeld, failed }

	/// Ruling r4 (route-only): a key that the chain confirms (a recovered one, or a held one) is kept locally when no mailbox route is known, so it is not
	/// lost. It is written as the prepared identity (no route) unless another key is held there, and as the local record (no route) unless a record that
	/// holds a key is there; each write is read back before it counts. The route is never guessed and nothing is activated; the answer stays route_unknown.
	private static func keepKeyWithoutRoute(eoa: String, privateArmor: String, publicArmor: String, seen: String,
	                                        pending: BeamioChatPgpKeychain.PendingIdentity?, isCurrent: () -> Bool) -> KeepWithoutRoute {
		guard isCurrent(), !privateArmor.isEmpty, !publicArmor.isEmpty,
		      let identity = BeamioPGPRegistrar.identityOf(publicArmor), !identity.subkeyKeyID.isEmpty else { return .failed }
		// the prepared identity: already held for this key, or written; another key held there is never replaced
		var stored = false
		let heldPrivate = !(pending?.privateArmor.isEmpty ?? true)
		let heldSameKey = heldPrivate && BeamioPGPRegistrar.sameKey(pending?.publicArmor ?? "", publicArmor)
		if heldSameKey && pending?.privateArmor == privateArmor {
			stored = true
		} else if !(heldPrivate && !heldSameKey) {
			let kept = BeamioChatPgpKeychain.PendingIdentity(
				privateArmor: privateArmor, publicArmor: publicArmor, idempotencyKey: pending?.idempotencyKey ?? UUID().uuidString,
				seen: seen, mode: "recover", routeKeyID: pending?.routeKeyID ?? "", routeArmor: ""
			)
			guard isCurrent(), BeamioChatPgpKeychain.savePending(eoa: eoa, kept), BeamioChatPgpKeychain.loadPending(eoa: eoa) == kept else { return .failed }
			stored = true
		}
		// the local record: written when none is held, or only a public record of this same key is held (its entry domains are kept). A record that holds
		// a key is never replaced.
		let current = BeamioChatPgpKeychain.load(eoa: eoa)
		let recordFree = current == nil || (current?.hasUserPrivate == false && BeamioPGPRegistrar.sameKey(current?.publicKeyArmor ?? "", publicArmor))
		// Review r7 (5): a pending migration of the account keeps its own copy: no formal record is written here, the prepared identity stays.
		if recordFree, !BeamioPGPRestoreCommands.migrationPending(eoa: eoa) {
			let record = BeamioChatPgpKeychain.Secrets(
				privateKeyArmor: privateArmor, publicKeyArmor: publicArmor, pgpKeyId: identity.subkeyKeyID,
				routePublicKeyArmor: "", entryDomains: current?.entryDomains ?? [], siNodes: [], mailboxIp: "", eoa: eoa
			)
			guard isCurrent(), BeamioChatPgpKeychain.save(record), let back = BeamioChatPgpKeychain.load(eoa: eoa),
			      back.privateKeyArmor == privateArmor, back.publicKeyArmor == publicArmor, !back.hasRoutePublic else { return .failed }
			return .kept
		}
		if let current, current.hasUserPrivate, BeamioPGPRegistrar.sameKey(current.publicKeyArmor, publicArmor) { return .kept }
		return stored ? .kept : .otherKeyHeld
	}

	/// The chain holds a registration that is not the local key (or the local key is missing). Its backup is opened with the account key and checked against
	/// the chain key: that key is recovered. A backup that cannot be used rotates to one new key. An answer that cannot be decided now changes nothing.
	private static func recoverOrRotate(eoa: String, chain: AddressPGPChain.Snapshot, record: BeamioChatPgpKeychain.Secrets?,
	                                    pending: BeamioChatPgpKeychain.PendingIdentity?, announce: (String?) -> Void, depth: Int = 0,
	                                    isCurrent: @escaping () -> Bool = { true }) -> Outcome {
		guard isCurrent() else { return .retryLater("stale_owner") }
		guard depth < 3 else { return .retryLater("chain_changed") }
		guard chain.exists, !chain.publicArmor.isEmpty,
		      let onChainIdentity = BeamioPGPRegistrar.identityOf(chain.publicArmor),
		      !onChainIdentity.fingerprint.isEmpty, !onChainIdentity.subkeyKeyID.isEmpty
		else { return .retryLater("recovery_required") }
		let evaluation = recover(eoa, chain)
		switch evaluation.state {
		case "ok":
			guard let armor = evaluation.armor, let chainPublic = evaluation.chainPublicArmor,
			      BeamioPGPRegistrar.sameKey(chainPublic, chain.publicArmor),
			      let restoredIdentity = BeamioPGPRegistrar.identityOf(armor),
			      let chainIdentity = BeamioPGPRegistrar.identityOf(chainPublic),
			      restoredIdentity.fingerprint == chainIdentity.fingerprint,
			      restoredIdentity.subkeyKeyID == chainIdentity.subkeyKeyID else { return .retryLater("recovery_required") }
			// Only a route known for this identity may be restored. The chain does not prove a newly chosen route is registered.
			let route: String
			if let record, record.hasRoutePublic, BeamioPGPRegistrar.sameKey(record.publicKeyArmor, chainPublic) {
				route = record.routePublicKeyArmor
			} else if let pending, BeamioPGPRegistrar.sameKey(pending.publicArmor, chainPublic) {
				route = pending.routeArmor
			} else { route = "" }
			// Ruling (route-only, r4): a recovered key whose route is unknown is kept as the prepared key, so it is not lost. The route is never guessed and
			// nothing is activated; the route-only upgrade stays out of this change. Its answer is route_unknown, which blocks neither Home nor history.
			// Review r7 (e): the chain is read again before a key is kept without a route, so a key is written only while the chain still says what was read.
			guard case .success(let latest) = readChain(eoa) else { return .retryLater("chain_read") }
			if latest.snapshot != chain { return recoverOrRotate(eoa: eoa, chain: latest.snapshot, record: record, pending: pending, announce: announce, depth: depth + 1, isCurrent: isCurrent) }
			guard !route.isEmpty else {
				guard keepKeyWithoutRoute(eoa: eoa, privateArmor: armor, publicArmor: chainPublic, seen: BeamioPGPIdentityCreate.seenToken(chain),
				                           pending: pending, isCurrent: isCurrent) != .failed
				else { return .notReady("pending_write") }
				return .retryLater("route_unknown")
			}
			announce(nil)
			let restored = BeamioChatPgpKeychain.PendingIdentity(privateArmor: armor, publicArmor: chainPublic, idempotencyKey: UUID().uuidString,
				seen: BeamioPGPIdentityCreate.seenToken(chain), mode: "recover", routeKeyID: pending?.routeKeyID ?? "", routeArmor: route)
			guard BeamioChatPgpKeychain.savePending(eoa: eoa, restored), BeamioChatPgpKeychain.loadPending(eoa: eoa) == restored else { return .notReady("pending_write") }
			return activated(eoa: eoa, pending: restored, routeArmor: route, reason: nil, isCurrent: isCurrent)
		case "undetermined":
			// no local key at all (neither the record nor a kept key): `local_key_missing`; a local key that is not the chain's: `recovery_required`
			let hasLocalKey = record != nil || (pending.map { !$0.privateArmor.isEmpty } ?? false)
			return .retryLater(hasLocalKey ? "recovery_required" : "local_key_missing")
		case "failed":
			guard let failure = evaluation.internalFailure ?? evaluation.failureClass,
			      ["backup_missing", "authentication_failed", "invalid_private", "fingerprint_mismatch"].contains(failure) else {
				return .retryLater("recovery_required")
			}
			return rotate(eoa: eoa, chain: chain, record: record, pending: pending, announce: announce, depth: depth, isCurrent: isCurrent)
		default: return .retryLater("recovery_required")
		}
	}

	/// Rotation: one key (the pending key when one is kept, else a new one) is posted with the replacement rule and read back for that key only.
	private static func rotate(eoa: String, chain: AddressPGPChain.Snapshot, record: BeamioChatPgpKeychain.Secrets?,
	                           pending: BeamioChatPgpKeychain.PendingIdentity?, announce: (String?) -> Void, depth: Int,
	                           isCurrent: @escaping () -> Bool = { true }) -> Outcome {
		guard isCurrent() else { return .retryLater("stale_owner") }
		let seen = BeamioPGPIdentityCreate.seenToken(chain)
		if let pending, pending.mode == "rotate", pending.seen != seen { return .retryLater("chain_changed") }
		let fresh: BeamioChatPgpKeychain.PendingIdentity
		if let kept = pending, !kept.privateArmor.isEmpty {
			fresh = BeamioChatPgpKeychain.PendingIdentity(
				privateArmor: kept.privateArmor, publicArmor: kept.publicArmor, idempotencyKey: kept.idempotencyKey, seen: seen, mode: "rotate",
				routeKeyID: kept.routeKeyID, routeArmor: kept.routeArmor
			)
		} else {
			announce(nil)
			guard case .success(let pair) = BeamioPGPIdentityCreate.generateKeyPair(eoa) else { return .notReady("generation") }
			fresh = BeamioChatPgpKeychain.PendingIdentity(
				privateArmor: pair.privateArmor, publicArmor: pair.publicArmor, idempotencyKey: UUID().uuidString, seen: seen, mode: "rotate"
			)
		}
		guard BeamioChatPgpKeychain.savePending(eoa: eoa, fresh), let back = BeamioChatPgpKeychain.loadPending(eoa: eoa), back == fresh else {
			return .notReady("pending_write")
		}
		guard case .success(let latest) = readChain(eoa) else { return .retryLater("chain_read") }
		if latest.snapshot != chain { return recoverOrRotate(eoa: eoa, chain: latest.snapshot, record: record, pending: fresh, announce: announce, depth: depth + 1, isCurrent: isCurrent) }
		announce(nil)
		switch BeamioPGPRegistrar.submitAndVerify(eoa: eoa, pending: fresh, replacing: true, isCurrent: isCurrent) {
		case .verified(let armor):
			return activated(eoa: eoa, pending: BeamioChatPgpKeychain.loadPending(eoa: eoa) ?? fresh, routeArmor: armor, reason: "rotated", isCurrent: isCurrent)
		case .refused(let status): return .refused(status)
		case .retryLater(let why): return .retryLater(why)
		case .notReady(let why): return .notReady(why)
		case .conflict: return .retryLater("readback_timeout")
		case .locked: return .notReady("locked")
		}
	}

	/// S6: the registered key becomes the local record with the route it was registered with.
	private static func activated(eoa: String, pending: BeamioChatPgpKeychain.PendingIdentity, routeArmor: String, reason: String?,
	                              isCurrent: () -> Bool = { true }) -> Outcome {
		// a route that was never chosen (the key was found on the chain after a restart without it) is not guessed, and nothing is activated. The held key is
		// kept, not dropped: it is stored locally without a route (ruling r4); the answer stays route_unknown.
		guard !routeArmor.isEmpty else {
			guard isCurrent() else { return .retryLater("stale_owner") }
			return keepKeyWithoutRoute(eoa: eoa, privateArmor: pending.privateArmor, publicArmor: pending.publicArmor, seen: pending.seen,
			                           pending: pending, isCurrent: isCurrent) == .failed ? .notReady("pending_write") : .retryLater("route_unknown")
		}
		guard isCurrent() else { return .retryLater("stale_owner") }
		switch BeamioPGPIdentityCreate.activate(eoa: eoa, pending: pending, routeArmor: routeArmor, isCurrent: isCurrent) {
		case .ok: return .activated(reason)
		default: return .retryLater("activate")
		}
	}
}

/// Runs the first identity in the background after an init: the first run at once, then again after 30 s, 60 s, 120 s and 300 s while the run says it is not
/// finished. One schedule per account. It does nothing unless the registration is configured (the API origin and the chain node).
///
/// The events (0.1.15, the Android 0.2.34 alignment): `registering` before the first step that makes or sends a key; `registered` once an identity is
/// activated (terminal for the account in this process); `failed` only for a refusal or a conflict (terminal); `retry_later` for a step that did not finish;
/// `identity_pending` at most once per schedule: after three windows that are stuck (not ready, or submitted and not visible), after four minutes without
/// an event, when the plan is used up, when the account is not unlocked, and for a chain key the device does not hold (not a first identity).
enum BeamioFirstIdentityScheduler {
	static let defaultDelays: [TimeInterval] = [0, 30, 60, 120, 300]
	static var delays: [TimeInterval] = defaultDelays
	/// Four minutes without an event: `identity_pending` (Android 0.2.34).
	static let silenceLimit: TimeInterval = 240
	/// The windows that are stuck before `identity_pending` (Android IDENTITY_PENDING_AFTER).
	static let identityPendingAfter = 3
	static var sleep: (TimeInterval) -> Void = { Thread.sleep(forTimeInterval: $0) }
	static var now: () -> Date = { Date() }
	/// Whether the account is ready in this session (G2). Replaced in tests.
	static var gate: (String) -> Bool = { BeamioConetChatModule.firstIdentityGate(eoa: $0) }
	/// One run of the coordinator. Replaced in tests.
	static var run: (String, @escaping (String?) -> Void, @escaping () -> Bool) -> BeamioFirstIdentityCoordinator.Outcome = {
		BeamioFirstIdentityCoordinator.run(eoa: $0, onWork: $1, isCurrent: $2)
	}
	static var captureOwner: (String) -> (() -> Bool)? = { BeamioConetChatModule.captureFirstIdentityOwner(eoa: $0) }
	/// Runs the schedule where it is called, instead of on a queue. Tests only.
	static var synchronous = false
#if BEAMIO_TEST_HOOKS
	/// Test build only: a background run reads the test keychain from its own queue while the test runs (a data race in the test memory). Tests run
	/// the schedule synchronously, or not at all, unless a test allows background runs.
	static var backgroundRunsAllowedForTests = false
#endif
	/// Whether a run of the account is in flight in this process (the page restore answers busy while it is).
	static func isRunning(eoa rawEoa: String) -> Bool {
		lock.lock(); defer { lock.unlock() }
		return running[rawEoa.lowercased()] != nil
	}

	private static let lock = NSLock()
	/// The run of each account: the token of the session that started it. A run of the same session is merged; a run of an older session is
	/// replaced, and it stops at its next owner check (its `isCurrent` is false once the session is gone).
	private static var running: [String: String] = [:]
	/// The accounts whose `registered` or `failed` was reported in this process: nothing is reported for them again.
	private static var terminal: Set<String> = []
	private static let queue = DispatchQueue(label: "beamio.first-identity", qos: .utility)

	static func kick(eoa rawEoa: String, token: String = "") {
		let eoa = rawEoa.lowercased()
		guard !eoa.isEmpty, BeamioPGPRegistrar.isConfigured else { return }
#if BEAMIO_TEST_HOOKS
		guard synchronous || backgroundRunsAllowedForTests else { return }
#endif
		guard let isCurrent = captureOwner(eoa) else { return }
		lock.lock()
		// R1 (addendum-4 S5): the run is no longer dropped. The same token is already running: merged, nothing starts.
		if running[eoa] == token {
			lock.unlock()
			return
		}
		running[eoa] = token
		lock.unlock()
		let work = { runSchedule(eoa: eoa, token: token, isCurrent: isCurrent) }
		if synchronous { work() } else { queue.async(execute: work) }
	}

	/// The reasons that the page may see (the whitelist of the event; any other value is not sent).
	static let reasons: Set<String> = [
		"no_record_confirmed", "read_unavailable", "submit_5xx", "submit_4xx", "conflict_other_key", "readback_timeout",
		"local_key_missing", "local_key_unreadable", "recovery_required", "awaiting_unlock", "rotated",
	]

	/// The reason that a step which did not finish shows the page (nil: no reason).
	static func reason(forRetry why: String) -> String? {
		switch why {
		case "chain_read", "recovery_read": return "read_unavailable"
		case "submit_5xx": return "submit_5xx"
		case "readback_timeout": return "readback_timeout"
		case "local_key_missing", "local_key_unreadable", "recovery_required": return why
		default: return nil
		}
	}

	private static func isTerminal(_ eoa: String) -> Bool {
		lock.lock(); defer { lock.unlock() }
		return terminal.contains(eoa)
	}

	private static func markTerminal(_ eoa: String) {
		lock.lock(); terminal.insert(eoa); lock.unlock()
	}

	/// One schedule: what it reported, and when it last reported.
	private final class Schedule {
		let eoa: String
		var pendingReported = false
		var submitted = false
		/// The windows that did not finish (a retry, a stuck run): the count to `identityPendingAfter`.
		var windows = 0
		var lastReason: String?
		var lastEventAt: Date

		init(eoa: String) {
			self.eoa = eoa
			lastEventAt = now()
		}

		/// Reports one event, bounded: a terminal state once per account in this process; `identity_pending` once per schedule, and nothing else after it
		/// (a page is never moved back from it), except a terminal state.
		func report(_ state: String, reason: String? = nil, attempt: Int? = nil, retryAfterMs: Int? = nil) {
			if isTerminal(eoa) { return }
			let terminalState = state == "registered" || state == "failed"
			if pendingReported, !terminalState { return }
			if state == "identity_pending" { pendingReported = true }
			if terminalState { markTerminal(eoa) }
			BeamioConetChatModule.emitFirstIdentityStatus(state: state, reason: reason, attempt: attempt, retryAfterMs: retryAfterMs, account: eoa)
			lastEventAt = now()
		}

		/// The wait before the next window. Four minutes of silence during the wait are reported as `identity_pending` before the window runs.
		func wait(_ delay: TimeInterval) {
			let remaining = silenceLimit - now().timeIntervalSince(lastEventAt)
			if delay <= remaining {
				sleep(delay)
				return
			}
			let until = max(0, remaining)
			sleep(until)
			report("identity_pending", reason: lastReason)
			sleep(delay - until)
		}
	}

	static func runSchedule(eoa: String, token: String = "", isCurrent: @escaping () -> Bool) {
		// only the run that still owns the account's entry clears it: a replaced run leaves the newer entry alone
		defer {
			lock.lock()
			if running[eoa] == token { running[eoa] = nil }
			lock.unlock()
		}
		let schedule = Schedule(eoa: eoa)
		for (index, delay) in delays.enumerated() {
			if delay > 0 { schedule.wait(delay) }
			let attempt = index + 1
			let next: Int? = index + 1 < delays.count ? Int(delays[index + 1] * 1000) : nil
			guard isCurrent() else { return }
			// the account must still be the ready session of the account (r3, decision 15: a passcode lock is not a stop)
			guard gate(eoa) else {
				schedule.report("identity_pending", reason: "awaiting_unlock")
				return
			}
			let outcome = run(eoa, { reason in
				schedule.report("registering", reason: reason, attempt: attempt)
			}, isCurrent)
			switch outcome {
			case .active:
				// an identity that already exists: nothing is reported. The session takes its record (S6) when it has no route yet.
				BeamioConetChatModule.adoptFirstIdentityRecord(eoa: eoa, isCurrent: isCurrent)
				return
			case .activated(let reason):
				// S6: the session takes the new record's route and mailbox, and its listen starts when it can (the roster is there)
				BeamioConetChatModule.adoptFirstIdentityRecord(eoa: eoa, isCurrent: isCurrent)
				schedule.report("registered", reason: reason)
				return
			case .notFirst:
				schedule.report("identity_pending")
				return
			case .refused:
				schedule.report("failed", reason: "submit_4xx")
				return
			case .notReady:
				// a route, a key or a write that is not ready yet: a window, and identity_pending once it is stuck
				schedule.windows += 1
				if schedule.windows >= identityPendingAfter {
					schedule.report("identity_pending", attempt: attempt)
				} else {
					schedule.report("retry_later", attempt: attempt, retryAfterMs: next)
				}
			case .retryLater(let why):
				// another run of this account is in flight: nothing to report, the schedule goes on
				if why == "busy" { break }
				if why == "submit_5xx" || why == "readback_timeout" { schedule.submitted = true }
				let reason = reason(forRetry: why)
				schedule.lastReason = reason ?? schedule.lastReason
				schedule.windows += 1
				if why == "readback_timeout", schedule.windows >= identityPendingAfter {
					schedule.report("identity_pending", reason: reason, attempt: attempt)
				} else {
					schedule.report("retry_later", reason: reason, attempt: attempt, retryAfterMs: next)
				}
			}
		}
		// the plan is used up without a registration: the page is told that the identity is pending (nothing is made again by this schedule)
		schedule.report("identity_pending", reason: schedule.lastReason == "submit_5xx" ? "readback_timeout" :
			(schedule.lastReason ?? (schedule.submitted ? "readback_timeout" : "read_unavailable")))
	}

	/// Forgets the accounts of this process (the running set and the terminal latch), so that one test's `registered` does not silence the next (tests only).
	static func forgetAccountsForTests() {
		lock.lock()
		running = [:]
		terminal = []
		lock.unlock()
	}

	/// Puts the seams and the per-process state back to the production values (tests only).
	static func resetForTests() {
		forgetAccountsForTests()
		delays = defaultDelays
		sleep = { Thread.sleep(forTimeInterval: $0) }
		now = { Date() }
		gate = { _ in BeamioConetChatModule.nativeGate() == .g2 }
		run = { BeamioFirstIdentityCoordinator.run(eoa: $0, onWork: $1, isCurrent: $2) }
		captureOwner = { BeamioConetChatModule.captureFirstIdentityOwner(eoa: $0) }
		synchronous = false
	}
}
