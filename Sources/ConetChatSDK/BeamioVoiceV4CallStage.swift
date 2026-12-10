import Foundation

/// Host-owned lifecycle marker plus SDK-internal retained-call registry (protocol 5A).
///
/// Retained entries come from an outbound offer that passed `BeamioVoiceV4OutgoingGuard`,
/// or an inbound offer that passed `BeamioVoiceV4.verifyOffer`. Control-frame admission
/// requires a live retained preconnect row for the same callId/sessionId
/// (Android `VoiceV4CallStage`). Each entry records the account it belongs to, and
/// admission only hands a control frame to the account that owns the entry.
public enum BeamioVoiceV4CallStage {
	private static let lock = NSLock()
	private static var active = Set<String>()
	private static var ended = [String]()
	/// callId:sessionId → offer expiresAt (ms). Insertion order for cap eviction.
	private static var retained: [String: Int64] = [:]
	/// callId:sessionId → lowercased account (EOA) the entry belongs to.
	private static var owners: [String: String] = [:]
	/// callId:sessionId → lowercased other party of the call (after-connect end sender check).
	private static var peers: [String: String] = [:]
	private static var retainedOrder = [String]()
	private static let sid = try! NSRegularExpression(pattern: "^[0-9a-f]{32}$")
	private static let maxRetained = 1000
	private static let maxEnded = 1000
	/// Accept-relay seed: callId:sessionId → accept ev/eV relay identifiers and their expiry (ms). Identifiers only, never keys.
	private static var acceptRelays: [String: (voice: String, video: String, callee: String, expiresAt: Int64)] = [:]
	/// Test seam for the lookup clock. Default: wall clock.
	internal static var clockMs: () -> Int64 = { Int64(Date().timeIntervalSince1970 * 1000) }
	/// The relay seed lives 60 s, the same as the connect deadline.
	private static let acceptRelayTTLms: Int64 = 60_000

	private static func key(callId: String, sessionId: String) -> String? {
		guard matches(sid, callId), matches(sid, sessionId) else { return nil }
		return "\(callId):\(sessionId)"
	}

	private static func matches(_ regex: NSRegularExpression, _ text: String) -> Bool {
		let range = NSRange(text.startIndex..<text.endIndex, in: text)
		return regex.firstMatch(in: text, range: range)?.range.length == text.utf16.count
	}

	/// Drops one retained entry together with its owner mark and its accept relay seed.
	private static func dropRetainedLocked(_ k: String) {
		retained.removeValue(forKey: k)
		owners.removeValue(forKey: k)
		peers.removeValue(forKey: k)
		acceptRelays.removeValue(forKey: k)
		if let idx = retainedOrder.firstIndex(of: k) {
			retainedOrder.remove(at: idx)
		}
	}

	/// Record a verified offer (outbound or inbound). Expiry follows offer `expiresAt`. `owner` is the account the call belongs to.
	public static func retain(callId: String, sessionId: String, expiresAt: Int64, owner: String = "") {
		retain(callId: callId, sessionId: sessionId, expiresAt: expiresAt, owner: owner, peer: "")
	}

	/// The same record, with the other party of the call. Internal: the product call sites pass `peer`, so after-connect end
	/// can check the sender. A retain without a peer refuses after-connect end for that call (fail closed).
	static func retain(callId: String, sessionId: String, expiresAt: Int64, owner: String, peer: String) {
		lock.lock()
		defer { lock.unlock() }
		guard let k = key(callId: callId, sessionId: sessionId), !ended.contains(k) else { return }
		if let idx = retainedOrder.firstIndex(of: k) {
			retainedOrder.remove(at: idx)
		}
		retained[k] = expiresAt
		owners[k] = owner.lowercased()
		peers[k] = peer.lowercased()
		retainedOrder.append(k)
		while retainedOrder.count > maxRetained {
			let first = retainedOrder.removeFirst()
			retained.removeValue(forKey: first)
			owners.removeValue(forKey: first)
			peers.removeValue(forKey: first)
		}
	}

	/// True when this call/session is retained and its offer expiresAt has not passed.
	public static func hasRetained(callId: String, sessionId: String, nowMs: Int64) -> Bool {
		lock.lock()
		defer { lock.unlock() }
		return hasRetainedLocked(callId: callId, sessionId: sessionId, nowMs: nowMs)
	}

	/// True when the retained entry of this call/session belongs to `eoa` (case-insensitive). An entry with no owner belongs to no account.
	static func isOwned(callId: String, sessionId: String, by eoa: String) -> Bool {
		lock.lock()
		defer { lock.unlock() }
		guard let k = key(callId: callId, sessionId: sessionId), let owner = owners[k], !owner.isEmpty else { return false }
		return owner == eoa.lowercased()
	}

	/// Retained and still preconnect (not active, not ended). Used by inbound control
	/// admission and outbound preconnect control sends.
	public static func isRetainedPreconnect(callId: String, sessionId: String, nowMs: Int64) -> Bool {
		lock.lock()
		defer { lock.unlock() }
		guard hasRetainedLocked(callId: callId, sessionId: sessionId, nowMs: nowMs),
		      let k = key(callId: callId, sessionId: sessionId)
		else { return false }
		return !active.contains(k) && !ended.contains(k)
	}

	private static func hasRetainedLocked(callId: String, sessionId: String, nowMs: Int64) -> Bool {
		guard let k = key(callId: callId, sessionId: sessionId),
		      let expiresAt = retained[k]
		else { return false }
		// An active call keeps its entry until markEnded or clear: the offer expiresAt bounds only the preconnect window.
		if nowMs > expiresAt, !active.contains(k) {
			dropRetainedLocked(k)
			return false
		}
		return true
	}

	/// True when the call is marked active (media authenticated) and not ended.
	static func isActive(callId: String, sessionId: String) -> Bool {
		lock.lock()
		defer { lock.unlock() }
		guard let k = key(callId: callId, sessionId: sessionId) else { return false }
		return active.contains(k) && !ended.contains(k)
	}

	/// The other party recorded for this call (lowercased), nil when the call is not retained.
	static func peer(callId: String, sessionId: String) -> String? {
		lock.lock()
		defer { lock.unlock() }
		guard let k = key(callId: callId, sessionId: sessionId), retained[k] != nil else { return nil }
		return peers[k]
	}

	public static func markActive(callId: String, sessionId: String) {
		lock.lock()
		defer { lock.unlock() }
		guard let k = key(callId: callId, sessionId: sessionId), !ended.contains(k) else { return }
		active.insert(k)
	}

	public static func markEnded(callId: String, sessionId: String) {
		lock.lock()
		if let k = key(callId: callId, sessionId: sessionId) {
			active.remove(k)
			dropRetainedLocked(k)
			ended.removeAll { $0 == k }
			ended.append(k)
			while ended.count > maxEnded { ended.removeFirst() }
		}
		lock.unlock()
		BeamioVoiceV4.clearUnsignedMediaControlCall(callId: callId, nowMs: clockMs())
	}

	/// Lifecycle only: not active and not ended. Unknown ids are true for valid hex
	/// (legacy callers). Prefer `isRetainedPreconnect` for preconnect gates.
	public static func isPreconnect(callId: String, sessionId: String) -> Bool {
		lock.lock()
		defer { lock.unlock() }
		guard let k = key(callId: callId, sessionId: sessionId) else { return false }
		return !active.contains(k) && !ended.contains(k)
	}

	/// Record the relay identifiers of a verified accept (internal: no public surface).
	static func retainAcceptRelays(callId: String, sessionId: String, voice: String, video: String, callee: String, nowMs: Int64) {
		lock.lock()
		defer { lock.unlock() }
		guard let k = key(callId: callId, sessionId: sessionId) else { return }
		acceptRelays = acceptRelays.filter { $0.value.expiresAt >= nowMs }
		acceptRelays[k] = (voice, video, callee.lowercased(), nowMs + acceptRelayTTLms)
	}

	/// The retained accept relays for this call/session while the 60 s window is open; nil otherwise.
	static func acceptRelays(callId: String, sessionId: String, peer: String) -> (voice: String, video: String)? {
		lock.lock()
		defer { lock.unlock() }
		guard let k = key(callId: callId, sessionId: sessionId), let entry = acceptRelays[k] else { return nil }
		if clockMs() > entry.expiresAt {
			acceptRelays.removeValue(forKey: k)
			return nil
		}
		guard !entry.callee.isEmpty, peer.lowercased() == entry.callee else { return nil }
		return (entry.voice, entry.video)
	}

	/// Session reset / account switch / clearIdentity: wipe active, ended, retained, and accept relay seeds.
	public static func clear() {
		lock.lock()
		active.removeAll()
		ended.removeAll()
		retained.removeAll()
		owners.removeAll()
		peers.removeAll()
		retainedOrder.removeAll()
		acceptRelays.removeAll()
		lock.unlock()
		BeamioVoiceV4.clearAllUnsignedMediaControlCalls()
	}
}
