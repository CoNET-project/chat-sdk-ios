import Foundation

/// The busy-first gate of an inbound offer. A call that arrives while another call of this device is unfinished is silent: it is not
/// rung, not key-judged, and its key is remembered so a copy of the same offer stays silent after the first call ends. The busy answer
/// belongs to the host (contract G1, `BeamioConetChatModule.setNativeBusyProvider`); without a provider no call is busy.
enum BeamioNativeBusyGate {
	/// The most silent keys kept. The oldest is dropped past the limit (the same limit as the Android gate).
	static let silentLimit = 256

	/// The host's busy answer for a call other than the excluded one. Set by the shell; nil until it is.
	private static var provider: ((_ excludingCallId: String, _ excludingSessionId: String) -> Bool)?
	/// The silent keys, oldest first, with a set for the membership test. Guarded by `stateLock`.
	private static var silentKeys: [String] = []
	private static var silentSet: Set<String> = []
	/// Guards `provider`, `silentKeys` and `silentSet`. Never held while a closure of a caller runs.
	private static let stateLock = NSLock()
	/// Held from the busy answer of one offer to the silent memory of that offer. Two offers that arrive together therefore get one
	/// decision each, in order: the second one sees the first one's answer.
	private static let decisionLock = NSLock()

	/// Registers the host's busy answer, or clears it with nil. The provider is called on a background queue and must be thread safe.
	static func register(_ next: ((_ excludingCallId: String, _ excludingSessionId: String) -> Bool)?) {
		stateLock.lock()
		defer { stateLock.unlock() }
		provider = next
	}

	/// The host's answer for the calls other than the excluded one. Without a provider nothing is busy.
	static func isBusy(excludingCallId: String, excludingSessionId: String) -> Bool {
		stateLock.lock()
		let current = provider
		stateLock.unlock()
		guard let current else { return false }
		return current(excludingCallId, excludingSessionId)
	}

	/// The silent key of one call on one account. The account is part of the key, so an account only ever meets its own silent calls.
	static func silentKey(localEoa: String, callId: String, sessionId: String) -> String {
		localEoa.lowercased() + "|" + callId + ":" + sessionId
	}

	static func isSilentKey(_ key: String) -> Bool {
		stateLock.lock()
		defer { stateLock.unlock() }
		return silentSet.contains(key)
	}

	/// Remembers a silent key. A key already kept keeps its place; the oldest is dropped past `silentLimit`.
	private static func rememberKey(_ key: String) {
		stateLock.lock()
		defer { stateLock.unlock() }
		guard silentSet.insert(key).inserted else { return }
		silentKeys.append(key)
		while silentKeys.count > silentLimit {
			silentSet.remove(silentKeys.removeFirst())
		}
	}

	/// Clears the silent memory. Called on a user clear of the inbound state. An account switch does not call it: the keys carry the account.
	static func forgetSilent() {
		stateLock.lock()
		defer { stateLock.unlock() }
		silentKeys.removeAll()
		silentSet.removeAll()
	}

	/// Routes one offer by its busy decision. A silent offer runs `silent` and the judgement does not run; any other offer runs `judge`.
	/// Returns true for a silent offer. The decision and the silent memory are made in one critical section; the closures run after it.
	@discardableResult
	static func routeOffer(localEoa: String, callId: String, sessionId: String, silent: () -> Void, judge: () -> Void) -> Bool {
		let key = silentKey(localEoa: localEoa, callId: callId, sessionId: sessionId)
		decisionLock.lock()
		let decision = BeamioBusyDecision.decide(alreadySilent: isSilentKey(key), providerBusy: {
			isBusy(excludingCallId: callId, excludingSessionId: sessionId)
		})
		if decision == .silentBusy { rememberKey(key) }
		decisionLock.unlock()
		switch decision {
		case .silentBusy:
			silent()
			return true
		case .ring:
			judge()
			return false
		}
	}
}

/// The decision for one offer: ring, or silent busy. Pure, so the rule is stated without the chain or the page.
/// A "same call" (the same callId and sessionId arriving again) is not a second call: the host excludes the asking call, so it rings as before.
enum BeamioBusyDecision: Equatable {
	case ring
	case silentBusy

	/// A key already silent stays silent without asking the host. Any other offer is silent when the host reports another unfinished call.
	static func decide(alreadySilent: Bool, providerBusy: () -> Bool) -> BeamioBusyDecision {
		if alreadySilent { return .silentBusy }
		return providerBusy() ? .silentBusy : .ring
	}
}
