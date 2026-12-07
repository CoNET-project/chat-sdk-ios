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
/// is written to the chat, by the caller of this judgement. Verdicts are cached per (account, caller, callId, sessionId) until the offer's createdAt plus the replay window, or the offer's expiry when that is later.
/// Without the offer's createdAt a verdict is answered but not kept: there is no time base for its window, so the accept gate refuses until the offer is judged.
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
	private static var cache: [String: (verdict: Verdict, until: Date)] = [:]
	/// Serializes every read and write of the account's caller key file (verdicts and history notes).
	static let storeLock = NSLock()

	/// The end of the window a verdict is kept: the offer's createdAt plus the replay window, or the offer's expiry when that is later. Nil without the
	/// offer's createdAt (the I-2 cold start): no clock stands in for it, so nothing is kept.
	static func keepUntil(offerCreatedAt: Date?, offerExpiresAt: Date?) -> Date? {
		guard let created = offerCreatedAt else { return nil }
		return max(created.addingTimeInterval(replayWindow), offerExpiresAt ?? created)
	}

	/// The cache key of one judged offer. The caller is part of it: a verdict answers only the caller it was judged for.
	private static func cacheKey(localEoa: String, callerEoa: String, callId: String, sessionId: String) -> String {
		"\(localEoa.lowercased())|\(callerEoa.lowercased())|\(callId)|\(sessionId)"
	}

	/// The verdict for an inbound offer from `callerEoa` to `localEoa`. `offerExpiresAt` is the offer's own expiry, when it has one. The route is the
	/// caller's own `searchKey` route, read by the judgement at the record's block.
	static func judge(callerEoa: String, localEoa: String, callId: String, sessionId: String, offerExpiresAt: Date? = nil, offerCreatedAt: Date? = nil,
	                  now: Date = Date()) -> Verdict {
		let key = cacheKey(localEoa: localEoa, callerEoa: callerEoa, callId: callId, sessionId: sessionId)
		cacheLock.lock()
		cache = cache.filter { $0.value.until > now }
		if let hit = cache[key] {
			cacheLock.unlock()
			return hit.verdict
		}
		cacheLock.unlock()
		let verdict = decide(callerEoa: callerEoa, localEoa: localEoa, now: now)
		if let until = keepUntil(offerCreatedAt: offerCreatedAt, offerExpiresAt: offerExpiresAt) {
			cacheLock.lock()
			cache[key] = (verdict, until)
			cacheLock.unlock()
		}
		return verdict
	}

	/// The verdict of `judge` for this call, while it is kept (the same window as the cache). Nil when none is kept.
	static func keptVerdict(localEoa: String, callerEoa: String, callId: String, sessionId: String, now: Date = Date()) -> Verdict? {
		let key = cacheKey(localEoa: localEoa, callerEoa: callerEoa, callId: callId, sessionId: sessionId)
		cacheLock.lock()
		defer { cacheLock.unlock() }
		guard let hit = cache[key], hit.until > now else { return nil }
		return hit.verdict
	}

	/// The gate of the accept entry: true only when this call has a kept passing verdict for the account and the offer's own caller (`from`).
	/// Anything else refuses the accept.
	static func admitsAccept(localEoa: String, offer: [String: Any], now: Date = Date()) -> Bool {
		guard let callId = offer["callId"] as? String, let sessionId = offer["sessionId"] as? String,
		      let callerEoa = offer["from"] as? String,
		      let verdict = keptVerdict(localEoa: localEoa, callerEoa: callerEoa, callId: callId, sessionId: sessionId, now: now)
		else { return false }
		return verdict.passes
	}

	/// `judge` on a background queue; `completion` runs on the main queue. The judgement reads the chain, so it never runs on the caller's queue.
	static func judgeAsync(callerEoa: String, localEoa: String, callId: String, sessionId: String, offerExpiresAt: Date? = nil, offerCreatedAt: Date? = nil,
	                       completion: @escaping (Verdict) -> Void) {
		DispatchQueue.global(qos: .userInitiated).async {
			let verdict = judge(callerEoa: callerEoa, localEoa: localEoa, callId: callId, sessionId: sessionId, offerExpiresAt: offerExpiresAt, offerCreatedAt: offerCreatedAt)
			DispatchQueue.main.async { completion(verdict) }
		}
	}

	/// Drops every kept verdict. Called when the identity is cleared or the account switches: a verdict of a cleared account must not outlive it.
	static func forgetVerdicts() {
		cacheLock.lock()
		cache.removeAll()
		BeamioCallKeyVerdictQueue.forget()
		cacheLock.unlock()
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

	private static func decide(callerEoa: String, localEoa: String, now: Date) -> Verdict {
		let caller = callerEoa.lowercased()
		let local = localEoa.lowercased()
		let config = AddressPGPChain.Configuration(contract: addressPgp, chainId: chainId,
		                                           rpcURL: AddressPGPChain.shellEndpoint ?? AddressPGPChain.defaultShellEndpoint)
		guard config.isUsable,
		      case .success(let block) = AddressPGPChain.validatedBlock(using: config),
		      case .success(let chain) = AddressPGPChain.readStored(eoa: caller, at: block, using: config)
		else { return .unconfirmed }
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
			case .unsupported: return .unconfirmed
			}
		}

		// The encryption subkey is chosen and its binding verified; a binding this device cannot verify is unconfirmed, not a proven mismatch.
		let encryption: String
		switch BeamioPGPFingerprint.encryptionSubkeyResult(armor: armor, now: now) {
		case .fingerprint(let fingerprint): encryption = fingerprint
		case .notUsable: return .denyMismatch
		case .unsupported: return .unconfirmed
		}

		let trusted = chainRecordTrusted(chainId: chainId, contract: addressPgp, queriedAddress: caller, contactAddress: caller,
		                                 recordKeyId: chain.pgpKeyID, encryptionFingerprint: encryption)
		guard trusted else { return .denyMismatch }
		let contact = BeamioCallKeyStore.Contact(fp: pinnedValue, encFp: encryption, recordKeyId: chain.pgpKeyID, chainId: chainId,
		                                         pinnedAt: millis(now), via: pinned == nil ? "first_contact" : "changed", prev: pinned?.fp)
		// A pin that cannot be written does not change the verdict: the chain conditions held. The next judgement will run them again.
		_ = BeamioCallKeyStore.save(BeamioCallKeyStore.withPinned(doc, peer: caller, contact: contact))
		return pinned == nil ? .passFirstContact : .passChanged
	}

	private static func millis(_ date: Date) -> Int {
		Int(date.timeIntervalSince1970 * 1000)
	}
}
