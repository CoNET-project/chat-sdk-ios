import CryptoKit
import Foundation

/// App state for the passcode. Unknown storage state must never be treated as NO_PASSCODE.
///
/// Production leaves `vault` nil. A nil vault is NO_PASSCODE (or UNLOCKED while an in-memory bundle is held).
/// `appState` does not open a leftover Keychain passcode record, and that record does not lock. An injected vault still
/// reports protectionState (tests of the old lock). The unlocked bundle (the EOA key) is held here, in memory only.
public enum BeamioPasscodeAppState: String, Equatable {
	case noPasscode = "NO_PASSCODE"
	case locked = "LOCKED"
	case unlocked = "UNLOCKED"
	case unknown = "UNKNOWN"
}

/// The persisted passcode standing of one account (H38 §5). It is read from the stored records only: never from an absence, an address match alone or the UI state.
public enum BeamioPasscodeStanding: String, Equatable {
	/// The account's plaintext mnemonic set is stored, reads back, derives the account, and has not been replaced by a passcode record.
	case confirmedNoPasscode = "CONFIRMED_NO_PASSCODE"
	/// A passcode record (v3 envelope) is the account's record, or the plaintext set was replaced by one.
	case locked = "LOCKED"
	/// Missing, unreadable, damaged or not provable. Never allowed through.
	case unknown = "UNKNOWN"
}

/// Judges the persisted standing from a raw store. Pure apart from the store reads; returns no key material and writes nothing.
enum BeamioPasscodeStandingResolver {
	static func resolve(eoa rawEoa: String, store: BeamioChatRawItemStoring?) -> BeamioPasscodeStanding {
		let eoa = rawEoa.lowercased()
		guard let store else { return .unknown }
		switch BeamioMnemonicSets.plainRetirement(store: store, eoa: eoa) {
		case .yes: return .locked
		case .unknown: return .unknown
		case .no: break
		}
		if case .cipher(let owner, _) = BeamioMnemonicSets.current(store: store), owner == eoa { return .locked }
		guard case .phrase(var phrase) = BeamioMnemonicSets.readSet(store: store, eoa: eoa) else { return .unknown }
		defer { BeamioNativeWallet.wipe(&phrase) }
		guard var derived = BeamioPwaWalletSync.derivedAccountUnchecked(phrase: String(decoding: phrase, as: UTF8.self)), derived.eoa == eoa else {
			return .unknown
		}
		BeamioNativeWallet.wipe(&derived.key)
		return .confirmedNoPasscode
	}
}

public final class BeamioPasscodeSession {
	public static let shared = BeamioPasscodeSession()

	private let lock = NSLock()
	private var bundles: [String: [UInt8]] = [:]
	/// The P key of an unlocked passcode record, kept in memory with the bundle and wiped with it, so the phrase can be read again without
	/// asking for the passcode (frozen protocol §7).
	private var mnemonicKeys: [String: [UInt8]] = [:]
	/// A monotonic count per account: an unlock does not move it; a lock, a logout and an account switch do, inside the same critical section that wipes
	/// the keys. A signature that was prepared under generation g0 is made only while the count is still g0 (checked by the caller before signing).
	private var generations: [String: Int] = [:]
	/// accounts whose passcode state is being superseded by a plaintext mnemonic sync. Guarded by `lock`.
	private var supersedingAccounts: Set<String> = []

	/// The vault that tells whether a passcode is set. Production leaves this nil: `appState` does not read the Keychain passcode layer.
	/// A test may inject a vault; that injected vault still drives `protectionState`.
	public var vault: BeamioPasscodeVault? = nil

	public init() {}

	public func appState(eoa rawEoa: String) -> BeamioPasscodeAppState {
		let eoa = rawEoa.lowercased()
		guard let vault else {
			// H38 §5: no injected vault (production). An unlocked bundle held in memory is UNLOCKED. Otherwise the answer comes from the stored records only:
			// a missing, unreadable or unproven state is UNKNOWN, never NO_PASSCODE by default.
			lock.lock()
			let held = bundles[eoa] != nil
			lock.unlock()
			if held { return .unlocked }
			switch persistedStanding(eoa: eoa) {
			case .confirmedNoPasscode: return .noPasscode
			case .locked: return .locked
			case .unknown: return .unknown
			}
		}
		switch vault.protectionState(eoa: eoa) {
		case .absent, .device:
			return .noPasscode
		case .unavailable:
			return .unknown
		case .passcode:
			break
		}
		lock.lock()
		defer { lock.unlock() }
		return bundles[eoa] == nil ? .locked : .unlocked
	}

	/// The persisted standing of the account, read from the native store (H38 §5). Independent of the in-memory bundle and of any injected vault.
	public func persistedStanding(eoa rawEoa: String) -> BeamioPasscodeStanding {
		BeamioPasscodeStandingResolver.resolve(eoa: rawEoa, store: BeamioNativeWallet.keyStore as? BeamioChatRawItemStoring)
	}

	/// The only precondition of a cold-start background accept without the page (H38 §7.1): confirmedNoPasscode. Locked and unknown are false.
	public func mayAcceptWithoutPage(eoa rawEoa: String) -> Bool {
		persistedStanding(eoa: rawEoa) == .confirmedNoPasscode
	}

	/// The lock the product store's own guards use (keep copies, reads, writes, judgements). Only an injected vault holds an account locked for them, exactly as
	/// before H38. Production (no vault) answers false, so the store's mechanics are unchanged; the persisted standing gates the commands (`isLocked`, `appState`).
	func isLockedForStore(eoa rawEoa: String) -> Bool {
		guard vault != nil else { return false }
		return isLocked(eoa: rawEoa)
	}

	/// Marks the account so a plaintext `pwaWalletSync` is not held by an injected lock. The mark does not read,
	/// copy, or delete a Keychain passcode record. Always succeeds. Pair with `endSupersede`.
	@discardableResult
	func beginSupersede(eoa rawEoa: String) -> Bool {
		let eoa = rawEoa.lowercased()
		lock.lock()
		defer { lock.unlock() }
		supersedingAccounts.insert(eoa)
		return true
	}

	/// Ends the mark. A committed write drops the held bundles. It does not read or delete a Keychain passcode record.
	func endSupersede(eoa rawEoa: String, committed: Bool) {
		let eoa = rawEoa.lowercased()
		lock.lock()
		supersedingAccounts.remove(eoa)
		if committed {
			if var b = bundles.removeValue(forKey: eoa) { for i in b.indices { b[i] = 0 } }
			if var m = mnemonicKeys.removeValue(forKey: eoa) { for i in m.indices { m[i] = 0 } }
		}
		lock.unlock()
		if committed {
			// A committed supersede is an unlock event for the LOCKED waits. The Keychain passcode record is left untouched.
			BeamioConetChatModule.drainHistoryWaits()
		}
	}

	/// True when a passcode is set and the account is not unlocked. Wallet and chat commands are refused then (T-77).
	public func isLocked(eoa rawEoa: String) -> Bool {
 // a plaintext mnemonic sync that supersedes the old passcode state is not held back by that state (see beginSupersede).
		lock.lock()
		let superseding = supersedingAccounts.contains(rawEoa.lowercased())
		lock.unlock()
		if superseding { return false }
		switch appState(eoa: rawEoa) {
		case .locked, .unknown: return true
		case .noPasscode, .unlocked: return false
		}
	}

	/// Keeps an unlocked bundle for the account. The caller has its own copy, which it wipes.
	public func install(eoa rawEoa: String, bundle: [UInt8], mnemonicKey: [UInt8]? = nil) {
		// an unlock refreshes the native-key snapshot (25.52Y.70 第 4 項): the refresh runs after this lock is released.
		BeamioNativeKeySnapshot.mutate {
			let eoa = rawEoa.lowercased()
			lock.lock()
			defer { lock.unlock() }
			BeamioNativeWallet.wipe(&bundles[eoa, default: []])
			// the session holds its own storage (never the caller's buffer), so a later wipe overwrites these very bytes and not a copy
			bundles[eoa] = Self.ownedCopy(bundle)
			BeamioNativeWallet.wipe(&mnemonicKeys[eoa, default: []])
			mnemonicKeys[eoa] = mnemonicKey.map { Self.ownedCopy($0) }
		}
 // /an unlock event for the LOCKED history waits
		BeamioConetChatModule.drainHistoryWaits()
	}

	/// A byte array in storage that nothing else references.
	private static func ownedCopy(_ bytes: [UInt8]) -> [UInt8] {
		[UInt8](unsafeUninitializedCapacity: bytes.count) { buffer, count in
			bytes.withUnsafeBufferPointer { source in
				if let from = source.baseAddress, let to = buffer.baseAddress { to.update(from: from, count: bytes.count) }
			}
			count = bytes.count
		}
	}

	// MARK: - Incoming calls (addenda 13, 14): the call the shell fulfilled, per account and generation. The shell calls these natively; they are not bridge commands.

	private var incomingCalls: [String: (eoa: String, gen: Int)] = [:]
	/// Accounts whose UI is locked (the native session is not). Set by `uiLock`, cleared by a passcode unlock of that account.
	private var uiLocked: Set<String> = []
	/// Calls whose UI lock was opened by a `passcodeUnlock` that carried the call (supplement 2.3 B iii).
	private var callUiUnlocked: Set<String> = []

	/// The shell fulfilled an incoming call for `eoa`: the call is remembered with the generation of that moment.
	/// Returns false, and registers nothing, for a call id outside 8 to 128 characters of `[A-Za-z0-9_-]` (addendum 25) or an account that is not an
	/// address: the shell ends that call as `cancelled`, so a registered call is never one that an unlock would discard for its format.
	public func bindIncomingCall(callId: String, eoa rawEoa: String) -> Bool {
		guard BeamioShellPasscodeCommands.validCallId(callId) != nil, let eoa = BeamioShellPasscodeCommands.normalizedEoa(rawEoa) else { return false }
		lock.lock(); defer { lock.unlock() }
		incomingCalls[callId] = (eoa, generations[eoa, default: 0])
		return true
	}

	/// The call ended or reached a terminal code: forgotten. An unknown call is a no-op.
	public func unbindIncomingCall(callId: String) {
		lock.lock(); defer { lock.unlock() }
		incomingCalls[callId] = nil
		callUiUnlocked.remove(callId)
	}

	public enum AnswerAuthorization: String { case allow, deny }

	/// Native, not a bridge command (addendum 22): the shell asks before it signs the answer of an incoming call.: the SDK keeps no
	/// UI lock, no unlock mark and no generation rule. `allow` only when the call is still bound and the current native account is the bound account;
	/// anything else, an unreadable pointer included, is `deny`. Whether the UI may answer is the UI's own rule.
	public func incomingCallAuthorizeAnswer(callId: String) -> AnswerAuthorization {
		lock.lock()
		let bound = incomingCalls[callId]
		lock.unlock()
		guard let bound, case .value(let pointed) = BeamioNativeAccountPointer.read(), pointed == bound.eoa else { return .deny }
		return .allow
	}

	/// Kept for the shell's calls only.: the SDK keeps no UI lock; this does nothing and sends no event.
	public func uiLock() {}

	/// Kept for the callers of an unlock only; nothing is recorded.
	func markUiUnlocked(eoa rawEoa: String, callId: String?) {}

	/// The SDK keeps no UI lock.
	func isUiLocked(eoa: String) -> Bool { false }

	/// The account and generation a call was bound with, or nil when the call is not bound.
	public func incomingCall(callId: String) -> (eoa: String, gen: Int)? {
		lock.lock(); defer { lock.unlock() }
		return incomingCalls[callId]
	}


	/// A copy of the unlocked bundle, or nil while locked. The caller wipes the copy after use.
	public func bundle(eoa rawEoa: String) -> Data? {
		lock.lock()
		defer { lock.unlock() }
		guard let b = bundles[rawEoa.lowercased()] else { return nil }
		return Data(b)
	}

	/// The generation of an account (0 until its first lock, logout or switch).
	public func generation(eoa rawEoa: String) -> Int {
		lock.lock()
		defer { lock.unlock() }
		return generations[rawEoa.lowercased(), default: 0]
	}

	/// A copy of the P key of an unlocked passcode record, or nil. The caller wipes the copy.
	func mnemonicKey(eoa rawEoa: String) -> Data? {
		lock.lock()
		defer { lock.unlock() }
		guard let k = mnemonicKeys[rawEoa.lowercased()] else { return nil }
		return Data(k)
	}

	/// Why the sessions end (and, for `uiLock`, why they do not). Since the project owner's rule "the native unlock lasts until the next cold start"
	/// `uiLock` is the UI locking itself. It changes nothing in the native session (no wipe, no generation) and only
	/// records that the UI is locked, for the answer authorization. `lock` stays as the native session end (a process end, and the tests that build a
	/// locked wallet); the shell calls `uiLock` for the UI lock, never `lockAll`.
	///
	/// Threat note: the unlocked key bundle, the mnemonic key and the keys derived from it (local library, history master) now stay in process memory
	/// until the process ends (or a logout, account switch, passcode change or disable), not until the UI locks. This is the owner's decision; the
	/// exposure window moves from "until the UI lock" to "until the process ends". A cold start inherits nothing.
	///
	/// Earlier text for `lock`: (the same account, the pointer unchanged, an unlocked session turns locked) wipes only the secrets of the wallet and
	/// of the passcode session; a call that is ringing keeps its voice registration and the listen (project owner). The registration,
	/// the OpenPGP page and the listen go only with `accountSwitch` and `logout`. `passcodeChange` and `passcodeDisable` replace the session keys and
	/// end nothing else.
	public enum LockReason {
		case lock, uiLock, accountSwitch, logout, passcodeChange, passcodeDisable

		var endsCallResources: Bool { self == .accountSwitch || self == .logout }

		/// The value of `reason` in the `passcodeState` event.
		public var eventValue: String {
			switch self {
			case .lock: return "lock"
			case .uiLock: return "ui_lock"
			case .accountSwitch: return "account_switch"
			case .logout: return "logout"
			case .passcodeChange: return "passcode_change"
			case .passcodeDisable: return "passcode_disable"
			}
		}
	}

	/// The `passcodeState` payload for `eoa`. `set` and `locked` are carried only when the state is known (no value stands in for an unknown one: a state
	/// that cannot be read leaves both out). `reason` only for the end of a session.
	func statePayload(eoa: String?, reason: LockReason?) -> [String: Any] {
		var payload: [String: Any] = ["type": "passcodeState"]
		if let eoa, !eoa.isEmpty {
			switch appState(eoa: eoa) {
			case .noPasscode: payload["set"] = false; payload["locked"] = false
			case .locked: payload["set"] = true; payload["locked"] = true
			case .unlocked: payload["set"] = true; payload["locked"] = false
			case .unknown: break
			}
		}
		if let reason { payload["reason"] = reason.eventValue }
		return payload
	}

	/// Locks every account: the unlocked bundles are overwritten with zeros, then dropped. The keys are wiped first and the event is sent after, inside
	/// the same critical section of the native-key snapshot, so nothing can observe the event while a key is still held. `lock` is sent only when an
	/// unlocked session turned locked (never at a cold start); the other reasons are sent whenever the call is made.
	public func lockAll(reason: LockReason = .lock) {
		if reason == .uiLock { uiLock(); return }
		// method Y: a lock, a logout and a passcode change drop every held key; an account switch drops those of the accounts left behind (the pointer is already the new one)
		if reason == .accountSwitch { BeamioCipherUnlock.clear(keeping: BeamioNativeAccountPointer.get()) } else { BeamioCipherUnlock.clear() }
		// a lock refreshes the native-key snapshot (25.52Y.70 第 4 項), after the bundles are gone.
		BeamioNativeKeySnapshot.mutate {
			var hadSession = false
			do {
				lock.lock()
				defer { lock.unlock() }
				hadSession = !bundles.isEmpty
				if reason == .logout || reason == .accountSwitch || (reason == .lock && hadSession) {
					// every account that held a session, and the account the pointer names (its session may already be gone)
					var accounts = Set(bundles.keys).union(mnemonicKeys.keys).union(generations.keys)
					if case .value(let pointed) = BeamioNativeAccountPointer.read() { accounts.insert(pointed) }
					for account in accounts { generations[account, default: 0] += 1 }
				}
				for key in Array(bundles.keys) {
					BeamioNativeWallet.wipe(&bundles[key, default: []])
				}
				// a logout or an account switch ends every bound incoming call (addendum 13); a plain lock keeps them
				if reason == .logout || reason == .accountSwitch { incomingCalls.removeAll(); callUiUnlocked.removeAll(); uiLocked.removeAll() }
				bundles.removeAll()
				for key in Array(mnemonicKeys.keys) { BeamioNativeWallet.wipe(&mnemonicKeys[key, default: []]) }
				mnemonicKeys.removeAll()
			}
			// the keys that were derived from the wallet key and sit in memory (local library, history master) are wiped with the session.
			BeamioConetChatModule.lockDerivedKeys()
			// the event, after the keys are gone
			if reason != .lock || hadSession {
				var pointed: String?
				if case .value(let p) = BeamioNativeAccountPointer.read() { pointed = p }
				if reason != .lock || pointed != nil {
					BeamioConetChatModule.emitPasscodeStateEvent(statePayload(eoa: pointed, reason: reason))
				}
			}
			guard reason.endsCallResources else { return }
			// an account switch or a logout ends every voice registration,
			BeamioVoiceEphemeral.clearAll()
			// the OpenPGP page goes with it (asynchronous, so the lock held here is not needed by it),
			BeamioOpenPgpHost.shared.tearDown(reason: "lock")
			// and the running listen loop ends too (asynchronous as well).
			BeamioConetChatModule.stopListenForLock()
		}
	}
}

/// The wallet key store (BeamioChatWalletKeyStoring) over the passcode vault.
///
/// - A device record (no passcode): the key is wrapped by H only. Reads unwrap it.
/// - the old passcode layer is never read, and the published `walletKey` item is not a key source. The key comes from a mnemonic set
/// (the phrase) or from a v3 envelope held unlocked by the session. Nothing is written, moved or deleted.
/// - Writes never downgrade: while a passcode is set, a write is refused.
/// - Migration phases (X-21) stay in the legacy store.
public final class BeamioPasscodeWalletStore: BeamioChatWalletKeyStoring {
	public static let standard = BeamioPasscodeWalletStore(
		records: BeamioPasscodeKeychainRecords.standard,
		hardware: BeamioPasscodeKeychainHardware.standard,
		legacy: BeamioChatWalletKeychainStore.standard,
		session: BeamioPasscodeSession.shared
	)

	private let records: BeamioPasscodeRecordStoring
	private let hardware: BeamioPasscodeHardwareKeyStoring
	private let legacy: BeamioChatWalletKeyStoring
	private let session: BeamioPasscodeSession

	public init(records: BeamioPasscodeRecordStoring, hardware: BeamioPasscodeHardwareKeyStoring,
	            legacy: BeamioChatWalletKeyStoring, session: BeamioPasscodeSession) {
		self.records = records
		self.hardware = hardware
		self.legacy = legacy
		self.session = session
	}

	/// The state of the key of this account. A key source is a mnemonic set (its phrase) or a v3 envelope (method Y). The published
	/// `walletKey` item is not a key source: an owner with only that item is absent. The old passcode layer is never read.
	/// An account whose key the session holds (the phrase a sync has just opened in memory) is present, whatever the stored
	/// records say. The stored state is read only when nothing is held. Nothing is written.
	public func keyRecordState(eoa rawEoa: String) -> BeamioChatWalletKeyRecordState {
		let state = storedKeyRecordState(eoa: rawEoa)
		if state != .present, BeamioCipherUnlock.isUnlocked(eoa: rawEoa) { return .present }
		return state
	}

	private func storedKeyRecordState(eoa rawEoa: String) -> BeamioChatWalletKeyRecordState {
		let eoa = rawEoa.lowercased()
		guard let raw = rawLegacyStore else { return .absent }
		switch BeamioMnemonicSets.readSet(store: raw, eoa: eoa) {
		case .absent:
			// method Y: the account of a v3 envelope has a key only while its session is unlocked; locked, the key cannot be read yet (never "absent")
			switch BeamioMnemonicSets.current(store: raw) {
			case .cipher(let held, _) where held == eoa:
				return BeamioCipherUnlock.isUnlocked(eoa: eoa) ? .present : .unreadable
			case .readError:
 // the pointer cannot be read, so the envelope it may name is unknown. A read failure is unreadable, never absent (fail closed).
				return .unreadable
			default:
				// no pointer, or a damaged or unopenable envelope (verifyFailed, unknown): absent; the stored bytes are kept, nothing is deleted
				return .absent
			}
		case .unreadable, .damaged: return .unreadable
		case .phrase: return BeamioMnemonicSets.derivedKey(store: raw, eoa: eoa) == nil ? .unreadable : .present
		}
	}

	/// Any legacy key item of this store, for any account (E1, G1): the physical listing of the published `walletKey` items. The old passcode layer is not counted.
	/// A listed item is not a key source (see `keyRecordState`).
	/// Fail closed: a layer that cannot enumerate answers true.
	public func hasAnyKeyRecord() -> Bool {
		// S2: the file first (see `BeamioMnemonicSets.s2FileFirst`). A file that answers (a set in use, or unknown) counts as a key record; unknown is true (fail closed).
		if let raw = rawLegacyStore, let answer = BeamioMnemonicSets.s2FileFirst(store: raw) {
			switch answer {
			case .found, .unknown: return true
			case .absent: break
			}
		}
		return legacy.hasAnyKeyRecord()
	}

	/// The owners of the published key records (E1, G1). The old passcode layer is not listed. nil when the legacy layer cannot list.
	public func enumerateKeyOwners() -> [String]? {
		// S2: the file first (see `BeamioMnemonicSets.s2FileFirst`). The owner of the set in use is listed (a v3 envelope too, locked or not); unknown is nil.
		if let raw = rawLegacyStore, let answer = BeamioMnemonicSets.s2FileFirst(store: raw) {
			switch answer {
			case .found(let owner, _, _, _): return [owner]
			case .unknown: return nil
			case .absent: break
			}
		}
		return legacy.enumerateKeyOwners()?.map { $0.lowercased() }
	}

	/// The creation time of every published key record (E1, G1). nil when the legacy layer cannot list.
	public func enumerateKeyCreations() -> [BeamioChatKeyCreation]? {
		// S2: the file first (see `BeamioMnemonicSets.s2FileFirst`). The set file has no creation time, so the owner of the set in use is listed with nil.
		if let raw = rawLegacyStore, let answer = BeamioMnemonicSets.s2FileFirst(store: raw) {
			switch answer {
			case .found(let owner, _, _, _): return [BeamioChatKeyCreation(owner: owner, created: nil)]
			case .unknown: return nil
			case .absent: break
			}
		}
		return legacy.enumerateKeyCreations()?.map { BeamioChatKeyCreation(owner: $0.owner.lowercased(), created: $0.created) }
	}

	/// Every published key record of this store (E1, G1). The old passcode layer is not checked. nil when the legacy layer cannot enumerate.
	public func enumerateKeyEntries() -> [BeamioChatKeyEntryCheck]? {
		// S2: the file first (see `BeamioMnemonicSets.s2FileFirst`). The set in use is judged as its record is: a plain phrase by its derivation, a v3 envelope
		// as locked unless the session holds it. Unknown is nil.
		if let raw = rawLegacyStore, let answer = BeamioMnemonicSets.s2FileFirst(store: raw) {
			switch answer {
			case .found(let owner, .plain, let value, _):
				guard var derived = BeamioPwaWalletSync.derivedAccountUnchecked(phrase: value) else { return [.corrupt] }
				defer { BeamioNativeWallet.wipe(&derived.key) }
				return [derived.eoa == owner ? .valid(eoa: owner) : .corrupt]
			case .found(let owner, .v3, _, _):
				return [BeamioCipherUnlock.isUnlocked(eoa: owner) ? .valid(eoa: owner) : .locked(eoa: owner)]
			case .unknown: return nil
			case .absent: break
			}
		}
		return legacy.enumerateKeyEntries()
	}


	/// The key of this account. The mnemonic set first, then the v3 envelope held unlocked by the session (method Y). The published `walletKey`
	/// item is never read here, and the old passcode layer is never read. Nothing is written.
	public func read(eoa rawEoa: String) -> Data? {
		let eoa = rawEoa.lowercased()
		guard let raw = rawLegacyStore else { return nil }
		if let derived = BeamioMnemonicSets.derivedKey(store: raw, eoa: eoa) { return derived }
 // The key the session holds is the last source, whatever the pointer names.
		return BeamioCipherUnlock.key(eoa: eoa)
	}


	/// project requirement (v281 section 301): a wallet key is no longer written as a device record, because that format was never
	/// published and has been withdrawn. New records go only into the collection format of v269 (keychain, AfterFirstUnlockThisDeviceOnly, new name prefix);
	/// until that storage exists this answers `false`, an honest "not writable now", and never falls back to a device record. The published `walletKey`
	/// item is not overwritten.
	public func write(eoa rawEoa: String, key: Data) -> Bool {
		_ = (rawEoa, key)
		return false
	}

	/// The delete path stays disabled: nothing in any store is removed, the published `walletKey` item included. Only the unlocked
	/// bundles in memory are forgotten (a logout).
	public func delete(eoa rawEoa: String) {
		_ = rawEoa
		BeamioNativeKeySnapshot.mutate {
			session.lockAll(reason: .logout)
		}
	}

	public func migrationMarkerExists(eoa: String) -> Bool { legacy.migrationMarkerExists(eoa: eoa) }
	public func setMigrationMarker(eoa: String) -> Bool { legacy.setMigrationMarker(eoa: eoa) }
	public func migrationPhase(eoa: String) -> BeamioChatMigrationPhase { legacy.migrationPhase(eoa: eoa) }
	public func setMigrationPhase(eoa: String, _ phase: BeamioChatMigrationPhase) -> Bool {
		legacy.setMigrationPhase(eoa: eoa, phase)
	}

	// MARK: - Private


}

// MARK: - Mnemonic, intent and commit items of the production store (25.52Y.96 第 1 条, 25.52Y.42 第 3、4 项)

/// A store that can judge a locked account by the header of its passcode record (frozen protocol §7.3).
public protocol BeamioLockedMnemonicHeaderJudging {
	func lockedMnemonicHeaderIsValid(owner: String) -> Bool
}

extension BeamioPasscodeWalletStore: BeamioLockedMnemonicHeaderJudging {}

/// The item view of the passcode store, for the import, the creation and the backup display.
/// - `key` is this store's key record: a write, a read, and a record-only delete for a rollback. The hardware key stays (25.52Y.80 第 3 项 (a)).
/// - `mnemonic`, `intent` and `commit` are the chat-wallet items of the legacy layer (`com.beamio.beamio.chat-wallet`, `mnemonic:<eoa>`), wrapped
/// like the key record. A phrase of an account whose passcode is locked is neither read nor returned (25.52CO.4).
extension BeamioPasscodeWalletStore: BeamioChatMnemonicKeyStoring {
	private var mnemonicItems: BeamioChatMnemonicKeyStoring? { legacy as? BeamioChatMnemonicKeyStoring }

	public func itemState(_ kind: BeamioChatWalletItemKind, eoa rawEoa: String) -> BeamioChatItemState {
		let eoa = rawEoa.lowercased()
		switch kind {
		case .key:
			switch keyRecordState(eoa: eoa) {
			case .absent: return .absent
			case .present: return .present
			case .unreadable: return .unreadable
			}
		case .mnemonic:
			// A locked account's phrase is not read at all: its state is unknown, not absent. Except the header of a passcode record: the account is
			// valid and locked (frozen protocol §7.3), its item is present.
			if session.isLockedForStore(eoa: eoa) { return lockedMnemonicHeaderIsValid(owner: eoa) ? .present : .unreadable }
			return mnemonicItems?.itemState(kind, eoa: eoa) ?? .unreadable
		case .intent, .commit:
			return mnemonicItems?.itemState(kind, eoa: eoa) ?? .unreadable
		}
	}

	public func writeItem(_ kind: BeamioChatWalletItemKind, eoa rawEoa: String, value: Data) -> Bool {
		let eoa = rawEoa.lowercased()
		switch kind {
		case .key:
			return write(eoa: eoa, key: value)
		case .mnemonic:
			if session.isLockedForStore(eoa: eoa) { return false }
			// A passcode account keeps its phrase in the record; a write here would put a second, device-bound copy beside the header.
			if mnemonicHeaderPresent(eoa: eoa) { return false }
			return mnemonicItems?.writeItem(kind, eoa: eoa, value: value) ?? false
		case .intent, .commit:
			return mnemonicItems?.writeItem(kind, eoa: eoa, value: value) ?? false
		}
	}

	public func readItem(_ kind: BeamioChatWalletItemKind, eoa rawEoa: String) -> Data? {
		let eoa = rawEoa.lowercased()
		switch kind {
		case .key:
			return read(eoa: eoa)
		case .mnemonic:
			// 25.52CO.4: a locked account's phrase is neither read nor returned.
			if session.isLockedForStore(eoa: eoa) { return nil }
			// The header: the phrase is in the passcode record, opened with the P key that the unlock kept in the session.
			if mnemonicHeaderPresent(eoa: eoa) { return phraseFromRecord(eoa: eoa) }
			return mnemonicItems?.readItem(kind, eoa: eoa)
		case .intent, .commit:
			return mnemonicItems?.readItem(kind, eoa: eoa)
		}
	}

	/// G1: the passcode record is not read, so no header of a passcode record is judged valid here.
	public func lockedMnemonicHeaderIsValid(owner rawOwner: String) -> Bool {
		_ = rawOwner
		return false
	}

	/// The `mnemonic:<eoa>` item is the passcode header (no secret in it).
	func mnemonicHeaderPresent(eoa: String) -> Bool {
		guard let raw = rawLegacyStoreForShell else { return false }
		guard case .present(let data) = raw.rawRead(account: raw.accountName(.mnemonic, eoa: eoa)) else { return false }
		return BeamioShellMnemonicItem.isHeader(data, owner: eoa)
	}

	/// G1: the phrase of an old passcode record is never read or opened. nil.
	func phraseFromRecord(eoa rawEoa: String) -> Data? {
		_ = rawEoa
		return nil
	}

	/// Replaces the device-bound item by the header (frozen protocol §7.4 step 5). The blob key K of the walletCredential is made first when it is missing.
	func writeMnemonicHeader(eoa rawEoa: String) -> Bool {
		let eoa = rawEoa.lowercased()
		guard let raw = rawLegacyStoreForShell, !session.isLockedForStore(eoa: eoa) else { return false }
		// The header is written only when the passcode record holds the phrase and opens it now: otherwise the old item is the only copy.
		guard phraseFromRecord(eoa: eoa) != nil else { return false }
		let name = raw.accountName(.mnemonic, eoa: eoa)
		if case .unreadable = raw.rawRead(account: name) { return false }
		guard BeamioWalletCredentialBlob.createIfMissing(eoa: eoa) else { return false }
		let header = BeamioShellMnemonicItem.header(eoa: eoa)
		guard raw.rawWrite(account: name, bytes: header), case .present(let back) = raw.rawRead(account: name), back == header else { return false }
		return true
	}

	/// Disable: the phrase goes back into the device-bound item, and reads back as written.
	func writeDeviceBoundMnemonic(eoa rawEoa: String, phrase: Data) -> Bool {
		let eoa = rawEoa.lowercased()
		guard let items = mnemonicItems, !session.isLockedForStore(eoa: eoa) else { return false }
		guard items.writeItem(.mnemonic, eoa: eoa, value: phrase), let back = items.readItem(.mnemonic, eoa: eoa) else { return false }
		return back == phrase
	}

	public func deleteItem(_ kind: BeamioChatWalletItemKind, eoa rawEoa: String) -> Bool {
		let eoa = rawEoa.lowercased()
		switch kind {
		case .key:
			// G1: nothing is removed from the old passcode layer. A rollback of the key has no record to remove here.
			return keyRecordState(eoa: eoa) == .absent
		case .mnemonic, .intent, .commit:
			return mnemonicItems?.deleteItem(kind, eoa: eoa) ?? false
		}
	}

	public func intentOwners() -> [String]? {
		mnemonicItems?.intentOwners()
	}

	/// The mnemonic items of the legacy layer, with their creation times (attributes only). The key records are not mnemonics and are not listed here.
	public func mnemonicRecordCreations() -> [BeamioChatKeyCreation]? {
		mnemonicItems?.mnemonicRecordCreations()
	}
}

// MARK: - Raw-item view used by the journaled PWA overwrite

/// The passcode store keeps wrapped key records in its own record service, while mnemonic/intent/commit payloads remain
/// in the legacy wallet service. This adapter exposes the stored bytes without unwrapping them so the overwrite journal
/// can isolate and restore each exact payload. It refuses raw access to a passcode account while that account is locked.
extension BeamioPasscodeWalletStore: BeamioChatRawItemStoring {
	/// The name prefix of the retired passcode layer. No product path reads, writes or deletes a name with this prefix.
	private static let retiredPasscodeRawPrefix = "__beamio_passcode_wallet_key__:"

	private var rawLegacyStore: BeamioChatRawItemStoring? {
		legacy as? BeamioChatRawItemStoring
	}

	var rawLegacyStoreForShell: BeamioChatRawItemStoring? { rawLegacyStore }

	private static func owner(inRawAccount account: String) -> String? {
		for prefix in ["mnemonic:", "intent:", "commit:", "walletKey:", BeamioMnemonicSets.retirePrefix, BeamioMnemonicSets.legacyRetirePrefix] where account.hasPrefix(prefix) {
			return String(account.dropFirst(prefix.count)).lowercased()
		}
		// a copy of a record about to be written over is named for the owner of that record (not a prefix of its own: the digest is never an owner)
		if let kept = BeamioMnemonicSets.keptOwner(inAccount: account) { return kept }
		return setItemOwner(inRawAccount: account)
	}

	/// The owner of a mnemonic set item: `mnemonic.set.<eoa>` (the plaintext set) or `mnemonic.set.<eoa>.c.<digest>` (the cipher version). Any other name that
	/// starts with the set prefix has no owner here (it stays refused by the writer).
	private static func setItemOwner(inRawAccount account: String) -> String? {
		let prefix = BeamioMnemonicSets.setPrefix
		guard account.hasPrefix(prefix) else { return nil }
		let rest = String(account.dropFirst(prefix.count))
		let owner: String
		if let dot = rest.firstIndex(of: ".") {
			let tail = rest[rest.index(after: dot)...]
			guard tail.hasPrefix("c."), tail.count > 2, tail.dropFirst(2).allSatisfy({ $0.isHexDigit }) else { return nil }
			owner = String(rest[..<dot])
		} else {
			owner = rest
		}
		return owner.isEmpty ? nil : owner.lowercased()
	}

	/// Whether the name is a mnemonic set item (plaintext or cipher version). The sets are never deleted through this store (the delete path stays disabled).
	private static func isSetItem(_ account: String) -> Bool { setItemOwner(inRawAccount: account) != nil }

	/// The owner a write of `mnemonic.current` names: the `eoa` of the record being written. nil when the bytes do not name an owner.
	private static func currentRecordOwner(_ bytes: Data) -> String? {
		guard let object = try? JSONSerialization.jsonObject(with: bytes) as? [String: Any], let eoa = object["eoa"] as? String, !eoa.isEmpty else { return nil }
		return eoa.lowercased()
	}


	/// The name of an item in the legacy layer (G1). A key is never named in the old passcode layer.
	public func accountName(_ kind: BeamioChatWalletItemKind, eoa rawEoa: String) -> String {
		let eoa = rawEoa.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
		guard !eoa.isEmpty else { return "" }
		return rawLegacyStore?.accountName(kind, eoa: eoa) ?? ""
	}

	public func rawAccountNames() -> [String]? { rawLegacyStore?.rawAccountNames() }

	/// The one deletion of a set item that this store allows: the plaintext set of an account whose cleanup record exists (`mnemonic.retire.<eoa>`, written before this call). It never deletes a v3 version or
	/// the pointer, and nothing without the record.
	public func deleteRetiredPlainSet(eoa rawEoa: String) -> Bool {
		let eoa = rawEoa.lowercased()
		guard let rawLegacyStore, case .present = rawLegacyStore.rawRead(account: BeamioMnemonicSets.retireName(eoa)),
		      !session.isLockedForStore(eoa: eoa) else { return false }
		return rawLegacyStore.rawDelete(account: BeamioMnemonicSets.setName(eoa))
	}

	/// The deletion of the older device copies of an account whose cleanup record exists: `mnemonic:<eoa>` (with its credential key) and `walletKey:<eoa>`. Nothing without the record, and never
	/// a passcode record, a v3 version or the pointer.
	public func deleteRetiredLegacyItems(eoa rawEoa: String) -> Bool {
		let eoa = rawEoa.lowercased()
		guard let rawLegacyStore, case .present = rawLegacyStore.rawRead(account: BeamioMnemonicSets.legacyRetireName(eoa)),
		      !session.isLockedForStore(eoa: eoa) else { return false }
		return rawLegacyStore.deleteRetiredLegacyItems(eoa: eoa)
	}

	/// G1: a name of the retired passcode layer is never read; it answers unreadable, not absent.
	public func rawRead(account: String) -> BeamioChatRawItem {
		if account.hasPrefix(Self.retiredPasscodeRawPrefix) { return .unreadable }
		if let eoa = Self.owner(inRawAccount: account), session.isLockedForStore(eoa: eoa) {
			return .unreadable
		}
		guard let rawLegacyStore else { return .unreadable }
		return rawLegacyStore.rawRead(account: account)
	}

	public func rawWrite(account: String, bytes: Data) -> Bool {
		if account == BeamioMnemonicSets.currentName {
			// the device-level pointer of the sets: it names its owner inside the record, and that owner must not be locked
			guard !bytes.isEmpty, let owner = Self.currentRecordOwner(bytes), !session.isLockedForStore(eoa: owner), let rawLegacyStore else { return false }
			return rawLegacyStore.rawWrite(account: account, bytes: bytes)
		}
 // G1: a write to a name of the retired passcode layer is refused. It is not redirected to another layer.
		if account.hasPrefix(Self.retiredPasscodeRawPrefix) { return false }
		guard !bytes.isEmpty,
		      let owner = Self.owner(inRawAccount: account),
		      !session.isLockedForStore(eoa: owner) else { return false }
		guard let rawLegacyStore else { return false }
		return rawLegacyStore.rawWrite(account: account, bytes: bytes)
	}

	public func rawDelete(account: String) -> Bool {
		// the sets are not deleted here: the delete path of `mnemonic.set.*` and `mnemonic.current` stays disabled
		if Self.isSetItem(account) || account == BeamioMnemonicSets.currentName { return false }
		// a copy of an overwritten record is never deleted through this store
		if BeamioMnemonicSets.keptOwner(inAccount: account) != nil { return false }
		// G1: a name of the retired passcode layer is never deleted.
		if account.hasPrefix(Self.retiredPasscodeRawPrefix) { return false }
		guard let owner = Self.owner(inRawAccount: account), !session.isLockedForStore(eoa: owner) else { return false }
		guard let rawLegacyStore else { return false }
		return rawLegacyStore.rawDelete(account: account)
	}

	public func judgeMnemonicPayload(_ bytes: Data, owner rawOwner: String) -> (state: BeamioMnemonicAccountState, phrase: Data?) {
		let owner = rawOwner.lowercased()
		guard !session.isLockedForStore(eoa: owner), let rawLegacyStore else { return (.unreadable, nil) }
		if BeamioShellMnemonicItem.isHeader(bytes, owner: owner) {
			// The header holds no phrase: the phrase of the unlocked record is judged the same way as an item's.
			guard var phrase = phraseFromRecord(eoa: owner) else { return (.unreadable, nil) }
			guard case .key(var key) = BeamioMnemonicDerivation.derive(phrase: String(decoding: phrase, as: UTF8.self)) else {
				BeamioNativeWallet.wipe(&phrase)
				return (.invalid, nil)
			}
			defer { BeamioNativeWallet.wipe(&key) }
			guard BeamioNativeEthSigner.address(privateKey: key)?.lowercased() == owner else {
				BeamioNativeWallet.wipe(&phrase)
				return (.invalid, nil)
			}
			return (.valid, phrase)
		}
		return rawLegacyStore.judgeMnemonicPayload(bytes, owner: owner)
	}
}
