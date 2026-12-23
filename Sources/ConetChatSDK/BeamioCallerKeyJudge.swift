import CryptoKit
import Foundation

/// The caller key judgement of an inbound call, on the native side. The same rule as the PWA's `decideTrustedRoute` for
/// the first contact (`chainRecordTrust`), with the SDK's own fingerprint store. It runs before the call is handed to the page.
///
/// 1. One node reads the caller's AddressPGP record at one block (chain 224422, the whitelisted contract). A failed or timed-out read is `unconfirmed`.
///    The caller's own route (`searchKey`, the same block) must be readable and non-empty: otherwise `unconfirmed`.
/// 2. The primary fingerprint is computed from that armor. When the chain was read but the key cannot be read, or there is no record: `deny_mismatch`.
/// 3. The local pin equals the primary fingerprint: every subkey binding under that primary must verify, then `pass_same`, with no record check (the PWA's rule).
///    A binding that does not verify is `deny_mismatch`; one this device cannot verify is `unconfirmed`. The chain is read before this step.
/// 4. Otherwise the encryption subkey is chosen. The subkey choice is not unambiguous (no usable encryption subkey, several, a primary key alone, revoked,
///    expired): `deny_mismatch`. A binding this device cannot verify: `unconfirmed`.
/// 5. No pin, or a different pin: the three chain conditions. All hold: `pass_first_contact` (no pin) or `pass_changed` (the new fingerprint is pinned, the old kept as `prev`).
/// 6. Any condition fails: `deny_mismatch`.
///
/// `unconfirmed` is not a proven mismatch: the call is closed like a missed call, and no "certificate mismatch" note is written. Only `deny_mismatch`
/// is written to the chat, by the caller of this judgement. Passing and denying verdicts are cached per (account, caller, callId, sessionId) until the offer's createdAt plus the replay window, or the offer's expiry when that is later. An unconfirmed verdict is never cached.
/// Without the offer's createdAt the window starts at the judgement time.
enum BeamioCallerKeyJudge {
	enum Verdict: String, Equatable {
		case passSame = "pass_same"
		case passFirstContact = "pass_first_contact"
		case passChanged = "pass_changed"
		case denyMismatch = "deny_mismatch"
		case unconfirmed

		var passes: Bool {
			switch self {
			case .passSame, .passFirstContact, .passChanged: return true
			case .denyMismatch, .unconfirmed: return false
			}
		}
	}

	/// The AddressPGP contract on the whitelist (chain 224422), the same one the PWA reads.
	static let addressPgp = "0x684b0ac760cEE9c9b85de36d69746420648Cf9e2"
	static let chainId = 224422
	/// The replay window of an offer (seconds): a verdict is kept at least this long, so a replayed offer is not judged again.
	static let replayWindow: TimeInterval = 1200


	private static let cacheLock = NSLock()
	/// Only a passing or a denying verdict is kept here (replay window). An unconfirmed verdict is never kept.
	private static var cache: [String: (verdict: Verdict, until: Date)] = [:]
	/// Keys whose last judgement was unconfirmed. Only the accept entry reads this, to allow one recheck.
	private static var unconfirmedSeen: Set<String> = []
	/// Bumped by `forgetVerdicts`. A round that started under an older value writes nothing.
	private static var generation = 0
	/// The judgement running for one key. A later request for the same key waits on it instead of reading the chain again.
	private final class Round {
		let id: Int
		var waiters: [(Verdict) -> Void] = []
		init(id: Int) { self.id = id }
	}
	private static var rounds: [String: Round] = [:]
	private static var roundSequence = 0
	/// One recheck per call on each path. The cold pull and the accept entry keep separate marks.
	private static var coldRechecked: Set<String> = []
	private static var acceptRechecked: Set<String> = []
	/// Serializes every read and write of the account's caller key file (verdicts and history notes).
	static let storeLock = NSLock()

	/// The end of the window a verdict is kept: the offer's createdAt plus the replay window, or the offer's expiry when that is later. Without the
	/// offer's createdAt (the I-2 cold start) the base is the judgement time, `now`.
	static func keepUntil(offerCreatedAt: Date?, offerExpiresAt: Date?, now: Date) -> Date {
		let base = offerCreatedAt ?? now
		return max(base.addingTimeInterval(replayWindow), offerExpiresAt ?? base)
	}

	/// The cache key of one judged offer. The caller is part of it: a verdict answers only the caller it was judged for.
	private static func cacheKey(localEoa: String, callerEoa: String, callId: String, sessionId: String) -> String {
		"\(localEoa.lowercased())|\(callerEoa.lowercased())|\(callId)|\(sessionId)"
	}

	/// The verdict for an inbound offer from `callerEoa` to `localEoa`, judged on the calling thread. `offerExpiresAt` is the offer's own expiry, when it has one.
	static func judge(callerEoa: String, localEoa: String, callId: String, sessionId: String, offerExpiresAt: Date? = nil, offerCreatedAt: Date? = nil,
	                  now: Date = Date(), profile: AddressPGPChain.JudgementProfile = AddressPGPChain.standardProfile,
	                  offlineAllowed: Bool = false) -> Verdict {
		let key = cacheKey(localEoa: localEoa, callerEoa: callerEoa, callId: callId, sessionId: sessionId)
		cacheLock.lock()
		cache = cache.filter { $0.value.until > now }
		if let hit = cache[key] {
			cacheLock.unlock()
			return hit.verdict
		}
		let started = generation
		cacheLock.unlock()
		let verdict = decide(callerEoa: callerEoa, localEoa: localEoa, now: now, profile: profile,
		                     deadline: profile.timing.clock() + profile.budget, generation: started, offlineAllowed: offlineAllowed)
		store(key: key, verdict: verdict, until: keepUntil(offerCreatedAt: offerCreatedAt, offerExpiresAt: offerExpiresAt, now: now), generation: started)
		return verdict
	}

	/// Keeps a passing or denying verdict for the replay window. An unconfirmed verdict is only marked as seen. Nothing from a round that started under
	/// an older generation is kept (the account was cleared or switched meanwhile).
	private static func store(key: String, verdict: Verdict, until: Date, generation started: Int) {
		cacheLock.lock()
		defer { cacheLock.unlock() }
		guard started == generation else { return }
		if verdict == .unconfirmed {
			unconfirmedSeen.insert(key)
			return
		}
		if verdict.passes || verdict == .denyMismatch {
			cache[key] = (verdict, until)
		}
	}

	/// The verdict of `judge` for this call, while it is kept (the same window as the cache). Nil when none is kept.
	static func keptVerdict(localEoa: String, callerEoa: String, callId: String, sessionId: String, now: Date = Date()) -> Verdict? {
		let key = cacheKey(localEoa: localEoa, callerEoa: callerEoa, callId: callId, sessionId: sessionId)
		cacheLock.lock()
		defer { cacheLock.unlock() }
		guard let hit = cache[key], hit.until > now else { return nil }
		return hit.verdict
	}

	/// The gate of the accept entry: true only when this call has a passing verdict for the account and the offer's own caller (`from`).
	/// A call whose last judgement was unconfirmed is rechecked once here (on a background thread only). Anything else refuses the accept.
	static func admitsAccept(localEoa: String, offer: [String: Any], now: Date = Date()) -> Bool {
		guard let callId = offer["callId"] as? String, let sessionId = offer["sessionId"] as? String,
		      let callerEoa = offer["from"] as? String
		else { return false }
		if let verdict = keptVerdict(localEoa: localEoa, callerEoa: callerEoa, callId: callId, sessionId: sessionId, now: now) {
			return verdict.passes
		}
		guard !Thread.isMainThread,
		      claimRecheck(accept: true, localEoa: localEoa, callerEoa: callerEoa, callId: callId, sessionId: sessionId)
		else { return false }
		let expiresAt = (offer["expiresAt"] as? NSNumber).map { Date(timeIntervalSince1970: $0.doubleValue / 1000) }
		let createdAt = (offer["createdAt"] as? NSNumber).map { Date(timeIntervalSince1970: $0.doubleValue / 1000) }
		let box = VerdictBox()
		let done = DispatchSemaphore(value: 0)
		judgeAsync(callerEoa: callerEoa, localEoa: localEoa, callId: callId, sessionId: sessionId, offerExpiresAt: expiresAt, offerCreatedAt: createdAt,
		           profile: AddressPGPChain.acceptRecheckProfile) { verdict in
			box.verdict = verdict
			done.signal()
		}
		// The wait is on the injected clock, polled, so a test can fix the time. The limit is the accept recheck's budget, the wait included.
		let timing = AddressPGPChain.acceptRecheckProfile.timing
		let end = timing.clock() + AddressPGPChain.acceptRecheckProfile.budget
		while done.wait(timeout: .now() + 0.05) != .success {
			if timing.clock() >= end { return false }
		}
		return box.verdict.passes
	}

	private final class VerdictBox {
		var verdict: Verdict = .unconfirmed
	}

	/// True once per call and path. The accept recheck also needs an earlier unconfirmed verdict for the call: a call never judged is refused (r2 §5.2).
	static func claimRecheck(accept: Bool, localEoa: String, callerEoa: String, callId: String, sessionId: String) -> Bool {
		let key = cacheKey(localEoa: localEoa, callerEoa: callerEoa, callId: callId, sessionId: sessionId)
		cacheLock.lock()
		defer { cacheLock.unlock() }
		if accept {
			guard unconfirmedSeen.contains(key), !acceptRechecked.contains(key) else { return false }
			acceptRechecked.insert(key)
			return true
		}
		guard !coldRechecked.contains(key) else { return false }
		coldRechecked.insert(key)
		return true
	}

	/// `judge` on a background queue; `completion` runs on the main queue. A request for a key already being judged joins that round and is not judged again.
	static func judgeAsync(callerEoa: String, localEoa: String, callId: String, sessionId: String, offerExpiresAt: Date? = nil, offerCreatedAt: Date? = nil,
	                       profile: AddressPGPChain.JudgementProfile = AddressPGPChain.standardProfile, offlineAllowed: Bool = false,
	                       completion: @escaping (Verdict) -> Void) {
		let key = cacheKey(localEoa: localEoa, callerEoa: callerEoa, callId: callId, sessionId: sessionId)
		cacheLock.lock()
		cache = cache.filter { $0.value.until > Date() }
		if let hit = cache[key] {
			cacheLock.unlock()
			DispatchQueue.main.async { completion(hit.verdict) }
			return
		}
		if let running = rounds[key] {
			running.waiters.append(completion)
			cacheLock.unlock()
			return
		}
		roundSequence += 1
		let round = Round(id: roundSequence)
		round.waiters.append(completion)
		rounds[key] = round
		let started = generation
		cacheLock.unlock()
		DispatchQueue.global(qos: .userInitiated).async {
			let now = Date()
			let verdict = decide(callerEoa: callerEoa, localEoa: localEoa, now: now, profile: profile,
			                     deadline: profile.timing.clock() + profile.budget, generation: started, offlineAllowed: offlineAllowed)
			store(key: key, verdict: verdict, until: keepUntil(offerCreatedAt: offerCreatedAt, offerExpiresAt: offerExpiresAt, now: now), generation: started)
			cacheLock.lock()
			let waiters = round.waiters
			round.waiters = []
			if rounds[key]?.id == round.id { rounds[key] = nil }
			cacheLock.unlock()
			DispatchQueue.main.async { waiters.forEach { $0(verdict) } }
		}
	}

	/// Drops every kept verdict and ends every running round. Called when the identity is cleared or the account switches. A round that was running
	/// is answered unconfirmed at once, and writes nothing when it finishes.
	static func forgetVerdicts() {
		cacheLock.lock()
		generation += 1
		cache.removeAll()
		unconfirmedSeen.removeAll()
		coldRechecked.removeAll()
		acceptRechecked.removeAll()
		var pending: [(Verdict) -> Void] = []
		for round in rounds.values {
			pending += round.waiters
			round.waiters = []
		}
		rounds.removeAll()
		BeamioCallKeyVerdictQueue.forget()
		cacheLock.unlock()
		if !pending.isEmpty {
			DispatchQueue.main.async { pending.forEach { $0(.unconfirmed) } }
		}
	}

	/// The offline pass (H46 r5): the caller's pinned fingerprint is a readable `openpgp:` fingerprint of 40 hex digits, pinned on chain 224422. Nothing is written
	/// and nothing is updated. Any other state (no pin, a broken pin, another chain) is unconfirmed.
	private static func offlinePass(localEoa: String, callerEoa: String) -> Verdict {
		storeLock.lock()
		defer { storeLock.unlock() }
		guard case .loaded(let doc) = BeamioCallKeyStore.load(eoa: localEoa), let pin = doc.contacts[callerEoa] else { return .unconfirmed }
		let prefix = "openpgp:"
		guard pin.chainId == chainId, pin.fp.hasPrefix(prefix), pin.fp.count == prefix.count + 40,
		      isHex(String(pin.fp.dropFirst(prefix.count)))
		else { return .unconfirmed }
		return .passSame
	}

	/// The three conditions of the first contact (`chainRecordTrust`): the source is the whitelisted contract on chain 224422 and answered for the contact,
	/// the record names a key ID, and that key ID is the ID of the encryption subkey in use.
	static func chainRecordTrusted(chainId: Int, contract: String, queriedAddress: String, contactAddress: String, recordKeyId: String, encryptionFingerprint: String) -> Bool {
		guard chainId == BeamioCallerKeyJudge.chainId, contract.lowercased() == addressPgp.lowercased(),
		      queriedAddress.lowercased() == contactAddress.lowercased(), !recordKeyId.isEmpty
		else { return false }
		return keyIdMatchesFingerprint(recordKeyId, encryptionFingerprint)
	}

	/// True when the key ID is the low 64 bits of the 40-hex fingerprint, or the full fingerprint. Case and a 0x prefix are ignored.
	static func keyIdMatchesFingerprint(_ recordKeyId: String, _ fingerprint: String) -> Bool {
		let id = normalizedHex(recordKeyId)
		let fp = normalizedHex(fingerprint)
		guard isHex(id), fp.count == 40, isHex(fp) else { return false }
		return id == fp || (id.count == 16 && fp.hasSuffix(id))
	}

	private static func normalizedHex(_ value: String) -> String {
		var text = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
		if text.hasPrefix("0x") { text.removeFirst(2) }
		return text
	}

	private static func isHex(_ text: String) -> Bool {
		!text.isEmpty && text.allSatisfy { $0.isHexDigit && $0.isASCII }
	}

	private static func decide(callerEoa: String, localEoa: String, now: Date, profile: AddressPGPChain.JudgementProfile, deadline: TimeInterval, generation started: Int,
	                           offlineAllowed: Bool) -> Verdict {
		let caller = callerEoa.lowercased()
		let local = localEoa.lowercased()
		let config = AddressPGPChain.Configuration(contract: addressPgp, chainId: chainId,
		                                           rpcURL: AddressPGPChain.shellEndpoint ?? AddressPGPChain.defaultShellEndpoint)
		guard config.isUsable else { return .unconfirmed }
		let report = AddressPGPChain.judgementReadReport(eoa: caller, using: config, profile: profile)
		guard case .success(let read) = report.result else {
			// Offline pass (H46 r5, PLAN r2 §4.1): only the verified incoming call path allows it, and only when the whole schedule was used up on both nodes.
			if offlineAllowed, report.offlineBasis { return offlinePass(localEoa: local, callerEoa: caller) }
			return .unconfirmed
		}
		let chain = read.stored
		// The chain was read, so the answer is final: no record is a proven mismatch, before the route is looked at.
		guard chain.exists else { return .denyMismatch }
		// A stored text that is not a readable public key armor is an answer the chain gave: a key that cannot be read (deny_mismatch).
		guard let armor = AddressPGPChain.bareArmor(fromStored: chain.storedArmor), let primary = BeamioPGPFingerprint.fingerprint(armor: armor)
		else { return .denyMismatch }
		// The caller's route on chain: an empty route, or one that cannot be read, is unconfirmed, before any pin is compared; nothing is written.
		guard case .ok = chain.route else { return .unconfirmed }

		storeLock.lock()
		defer { storeLock.unlock() }
		let doc: BeamioCallKeyStore.Document
		switch BeamioCallKeyStore.load(eoa: local) {
		case .loaded(let loaded):
			doc = loaded
		case .missing, .unusable:
			doc = BeamioCallKeyStore.Document(eoa: local, updatedAt: millis(now), contacts: [:], pendingNotes: [])
		}
		// A pin that equals the primary fingerprint is pass_same without a record check, once every subkey binding verifies (§2.5 step 1).
		let pinned = doc.contacts[caller]
		let pinnedValue = "openpgp:" + primary
		if pinned?.fp == pinnedValue {
			switch BeamioPGPFingerprint.pinnedBindingResult(armor: armor, now: now) {
			case .verified: return .passSame
			case .notUsable: return .denyMismatch
			}
		}

		// The encryption subkey is chosen and its binding verified; a binding that does not verify is a proven mismatch (deny).
		let encryption: String
		switch BeamioPGPFingerprint.encryptionSubkeyResult(armor: armor, now: now) {
		case .fingerprint(let fingerprint): encryption = fingerprint
		case .notUsable: return .denyMismatch
		}

		let trusted = chainRecordTrusted(chainId: chainId, contract: addressPgp, queriedAddress: caller, contactAddress: caller,
		                                 recordKeyId: chain.pgpKeyID, encryptionFingerprint: encryption)
		guard trusted else { return .denyMismatch }
		let contact = BeamioCallKeyStore.Contact(fp: pinnedValue, encFp: encryption, recordKeyId: chain.pgpKeyID, chainId: chainId,
		                                         pinnedAt: millis(now), via: pinned == nil ? "first_contact" : "changed", prev: pinned?.fp)
		// A pin that cannot be written does not change the verdict: the chain conditions held. The next judgement will run them again.
		guard roundIsCurrent(started: started, deadline: deadline, timing: profile.timing) else { return .unconfirmed }
		_ = BeamioCallKeyStore.save(BeamioCallKeyStore.withPinned(doc, peer: caller, contact: contact))
		return pinned == nil ? .passFirstContact : .passChanged
	}

	/// A round writes its pin only while no account change has happened and its wall-clock limit has not passed.
	private static func roundIsCurrent(started: Int, deadline: TimeInterval, timing: AddressPGPChain.JudgementTiming) -> Bool {
		cacheLock.lock()
		defer { cacheLock.unlock() }
		return started == generation && timing.clock() < deadline
	}

	private static func millis(_ date: Date) -> Int {
		Int(date.timeIntervalSince1970 * 1000)
	}
}
