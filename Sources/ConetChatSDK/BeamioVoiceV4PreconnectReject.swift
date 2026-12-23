import Foundation

/// The sealed pre-connect reject of an inbound V4 call. The host signs and posts `text`. `text` is the OpenPGP armor of the inner
/// `voice_call_reject_v1` JSON, encrypted to the caller's temporary channel key (`offer.cv.tempPgpArmor`). No private key is in it.
public struct VoiceV4PreparedReject {
	public let text: String
	public let localEoa: String
	public let callerUserPgp: String
	public let callerRoute: String
}

/// The reasons a pre-connect reject may carry. Any other reason prepares nothing.
private let preconnectRejectReasons: Set<String> = ["declined", "busy"]

extension BeamioConetChatModule {
	/// Prepares the reject of an inbound V4 offer that is not connected. The result is nil when any check fails: the active account is not the
	/// offer's `to`, the offer does not verify or has expired, the caller key judgement does not pass, the caller's chain record cannot be read
	/// or does not match the judged key, or the reason is outside `declined` and `busy`. Nothing is sent here.
	/// The chain read and the encryption run on a background queue. `completion` runs on the main queue.
	public static func voiceV4PreparePreconnectReject(
		offer: [String: Any], reason: String, completion: @escaping (VoiceV4PreparedReject?) -> Void
	) {
		preparePreconnectReject(offer: offer, reason: reason, local: BeamioNativeAccountPointer.get(), now: Date(),
			verifier: .live, completion: completion)
	}

	/// The same preparation with the account and the clock supplied by the caller. Internal, so the tests can fix the time.
	static func preparePreconnectReject(
		offer: [String: Any], reason: String, local: String, now: Date,
		verifier: BeamioVoiceV4Verifier,
		completion: @escaping (VoiceV4PreparedReject?) -> Void
	) {
		DispatchQueue.global(qos: .userInitiated).async {
			let prepared = buildPreconnectReject(offer: offer, reason: reason, local: local, now: now, verifier: verifier)
			DispatchQueue.main.async { completion(prepared) }
		}
	}

	/// The synchronous body. It blocks on the chain read, so it never runs on the main queue.
	private static func buildPreconnectReject(
		offer: [String: Any], reason: String, local rawLocal: String, now: Date, verifier: BeamioVoiceV4Verifier
	) -> VoiceV4PreparedReject? {
		// The whole preparation (the judgement and the caller's record) shares one 8 s budget (CONFIRM-r1 item 1).
		let timing = verifier.judgementTiming
		let started = timing.clock()
		guard preconnectRejectReasons.contains(reason) else { return nil }
		let local = rawLocal.lowercased()
		guard !local.isEmpty,
		      let to = offer["to"] as? String, to.lowercased() == local,
		      let from = offer["from"] as? String,
		      let callId = offer["callId"] as? String,
		      let sessionId = offer["sessionId"] as? String,
		      let createdMs = int64Value(offer["createdAt"]),
		      let expiresMs = int64Value(offer["expiresAt"]),
		      let cv = offer["cv"] as? [String: Any],
		      let peerArmor = cv["tempPgpArmor"] as? String,
		      let peerFingerprint = cv["tempPgpFpr"] as? String
		else { return nil }
		let nowMs = Int64(now.timeIntervalSince1970 * 1000)
		// Offer must verify on wire. A relay-key failure still prepares the sealed reject (A1-1 declined / busy).
		let offerFailure = verifier.verifyOfferFailureCode(offer, recipient: to, nowMs: nowMs)
		guard offerFailure == nil || offerFailure == BeamioVoiceV4.relayKeyCheckFailed else { return nil }

		var profile = AddressPGPChain.rejectProfile(budget: 8)
		profile.timing = timing
		let verdict = BeamioCallerKeyJudge.judge(
			callerEoa: from, localEoa: local, callId: callId, sessionId: sessionId,
			offerExpiresAt: Date(timeIntervalSince1970: Double(expiresMs) / 1000),
			offerCreatedAt: Date(timeIntervalSince1970: Double(createdMs) / 1000),
			now: now, profile: profile
		)
		// A mismatch first found here is told to the shell and noted, like one found by any other round.
		if verdict == .denyMismatch {
			DispatchQueue.main.async {
				BeamioConetChatModule.announceCallKeyVerdict(
					verdict, localEoa: local, callId: callId, sessionId: sessionId, from: from, offerCreatedAt: Int(createdMs))
			}
		}
		guard verdict.passes else { return nil }
		let left = max(0, 8 - (timing.clock() - started))
		guard let record = callerRecord(caller: from, local: local, profile: profile.withBudget(left)) else { return nil }

		let inner: [String: Any] = [
			"type": "voice_call_reject_v1",
			"proto": 4,
			"callId": callId,
			"sessionId": sessionId,
			"from": local,
			"to": from.lowercased(),
			"createdAt": nowMs,
			"expiresAt": expiresMs,
			"timestamp": nowMs,
			"reason": reason,
		]
		guard let plaintext = try? JSONSerialization.data(withJSONObject: inner, options: [.sortedKeys]),
		      case .success(let text) = BeamioVoiceEphemeral.encryptInner(
		          plaintext: String(decoding: plaintext, as: UTF8.self), peerArmor: peerArmor, peerFingerprint: peerFingerprint)
		else { return nil }
		return VoiceV4PreparedReject(text: text, localEoa: local, callerUserPgp: record.userPgp, callerRoute: record.route)
	}

	/// The caller's AddressPGP record and route, read at one block. The record's armor must be the key the judgement pinned for this caller, so
	/// the key returned is the key that was judged. Nil on any read failure, a missing record, an unreadable armor, or a mismatch.
	private static func callerRecord(caller rawCaller: String, local: String, profile: AddressPGPChain.JudgementProfile) -> (userPgp: String, route: String)? {
		let caller = rawCaller.lowercased()
		let config = AddressPGPChain.Configuration(
			contract: BeamioCallerKeyJudge.addressPgp, chainId: BeamioCallerKeyJudge.chainId,
			rpcURL: AddressPGPChain.shellEndpoint ?? AddressPGPChain.defaultShellEndpoint
		)
		guard config.isUsable,
		      case .success(let read) = AddressPGPChain.judgementRead(eoa: caller, using: config, profile: profile),
		      case let stored = read.stored,
		      stored.exists,
		      let armor = AddressPGPChain.bareArmor(fromStored: stored.storedArmor), !armor.isEmpty,
		      let primary = BeamioPGPFingerprint.fingerprint(armor: armor),
		      case .ok(_, let routeArmor) = stored.route, !routeArmor.isEmpty
		else { return nil }

		BeamioCallerKeyJudge.storeLock.lock()
		defer { BeamioCallerKeyJudge.storeLock.unlock() }
		guard case .loaded(let document) = BeamioCallKeyStore.load(eoa: local),
		      document.contacts[caller]?.fp == "openpgp:" + primary
		else { return nil }
		return (armor, routeArmor)
	}

	private static func int64Value(_ value: Any?) -> Int64? {
		if let number = value as? Int64 { return number }
		if let number = value as? Int { return Int64(number) }
		if let number = value as? NSNumber { return number.int64Value }
		return nil
	}
}
