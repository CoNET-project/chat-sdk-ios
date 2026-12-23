import CryptoKit
import CoreFoundation
import Foundation
import Network

/// Native Conet Chat Module — WorkerCommand / WorkerOutbound parity; 1B signing via PWA.
public enum BeamioConetChatModule {
	public typealias WebEmit = (_ payload: [String: Any]) -> Void

	/// Entry / mailbox node with optional route PGP (from PWA setNodes).
	public struct Node {
		public var ip: String
		public var domain: String
		public var region: String
		public var armoredPublicKey: String
		public init(ip: String, domain: String, region: String, armoredPublicKey: String) {
			self.ip = ip
			self.domain = domain
			self.region = region
			self.armoredPublicKey = armoredPublicKey
		}

		public func asKeychainNode() -> BeamioChatPgpKeychain.SiNode {
			BeamioChatPgpKeychain.SiNode(ip: ip, domain: domain, region: region, armoredPublicKey: armoredPublicKey)
		}
	}

	/// The API base of the init payload: the page's `apiBaseUrl` wins when it is given; without it, or when it is empty or blank, the current value stays. The default is `https://beamio.ca/api`.
	static func resolvedApiBaseUrl(payload: [String: Any], current: String) -> String {
		let given = (payload["apiBaseUrl"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
		// An empty or blank value keeps the current one, as the Android side does (ifBlank); it never becomes a relative request base.
		return given.isEmpty ? current : given
	}

	public final class Session {
		public init() {}
		/// Set when `init` completes for `eoa` (spec, G2).
		public var ready = false
		/// A session started without a page (wake, call push, pwaWalletSync): its wallet is usable, so the first-identity run may go on. G2 is not granted.
		var noPageWalletReady = false
 /// The identity of this session for the first-identity schedule: a new session is a new token. Internal: no host reads it (F-B).
		let token = UUID().uuidString
		/// The first-identity run may act for this session: it is ready (G2), or a no-page session with a usable wallet.
		var firstIdentityUsable: Bool { ready || noPageWalletReady }
		public var eoa: String = ""
		public var pgpPublicKeyArmored: String = ""
		public var ownRouteArmoredPublicKey: String = ""
		public var mailboxIp: String = ""
		/// Route key ID the running listen sent its last `mailbox_listen` to (log + handoff check).
		public var listenRouteKeyId: String = ""
		fileprivate var mailboxRouteRetry: MailboxRouteRetry?
		public var nodes: [Node] = []
		/// The peers' routes the page handed over by `setRoutes` (memory only). Read and written under `routesLock`.
		public var routes: [[String: Any]] {
			get { routesLock.lock(); defer { routesLock.unlock() }; return routesStorage }
			set { routesLock.lock(); routesStorage = newValue; routesLock.unlock() }
		}
		private var routesStorage: [[String: Any]] = []
		private let routesLock = NSLock()
		/// Receipts that waited for a route (from, sendId, armorHash, queued at, generation); and the armorHashes already receipted or queued.
		/// Memory only, no plaintext. Guarded by `receiptLock`.
		var receiptQueue: [(from: String, sendId: String, armorHash: String, at: Date, generation: Int)] = []
		var receiptedHashes: [String] = []
		/// (from, sendId) already receipted or queued, oldest first; at most 1024.
		var receiptedKeys: [String] = []
		/// Receipts ready to post but waiting for one of the two in-flight places (shares the 128 limit with `receiptQueue`).
		var receiptOutbox: [(route: [String: Any], sendId: String, armorHash: String)] = []
		var receiptInFlight = 0
		let receiptLock = NSLock()
		/// Drops the routes and the queued receipts (identity clear, account switch, session end, init rebuild).
		func clearReceiptState() {
			routes = []
			receiptLock.lock()
			receiptQueue = []
			receiptedHashes = []
			receiptedKeys = []
			receiptOutbox = []
			receiptInFlight = 0
			receiptLock.unlock()
		}
		public var conetRpcUrl: String = "https://rpc1.conet.network"
		public var ipfsBaseUrl: String = "https://ipfs.conet.network/api"
		public var ipfsWriteBaseUrl: String = ""
		public var apiBaseUrl: String = "https://beamio.ca/api"
		public var chatIndexRegistryAddress: String = "0x1511Caa71081C84d8a591490D1b83879088EED72"
		public var chainId: Int = 224422
		public var history: BeamioConetChatHistoryStore?
		/// Local chat library (spec v1.0). Unlocked with the history master; locked on destroy.
		public var localStore: BeamioConetChatLocalStore?
		public var destroyed = false
		/// The app confirms each inbound message with `ackInbound` after it has
		/// stored it. Until then the mailbox keeps its offline copy, so a message
		/// is not lost when the page is starting, suspended or killed.
		public var deferAck = false
		/// armorHash → message waiting for the app's `ackInbound`. Guarded by `pendingLock`.
		var pendingAcks: [String: (plaintext: String, from: String, at: Date)] = [:]
		let pendingLock = NSLock()

		/// a send by its sendId, in this session. In flight: the answers of the retries that wait on it. Done: the answer
		/// it got, kept so that a retry is answered from it and never posted again.
		enum SendState {
			case inFlight([(Bool, [String: Any]?, String?) -> Void])
			case done(Bool, [String: Any]?, String?)
		}

		/// What a send with a sendId finds: it starts, it joins a send in flight, or it is answered from the stored result.
		enum SendJoin {
			case started
			case joined
			case replayed(Bool, [String: Any]?, String?)
		}

		private var sendStates: [String: SendState] = [:]
		private let sendLock = NSLock()

		func joinSend(_ sendId: String, answer: @escaping (Bool, [String: Any]?, String?) -> Void) -> SendJoin {
			sendLock.lock()
			defer { sendLock.unlock() }
			switch sendStates[sendId] {
			case nil:
				sendStates[sendId] = .inFlight([])
				return .started
			case .inFlight(let waiters)?:
				sendStates[sendId] = .inFlight(waiters + [answer])
				return .joined
			case .done(let ok, let result, let error)?:
				return .replayed(ok, result, error)
			}
		}

		/// The request has its answer. `posted`: its POST was made, so the result is kept for the retries. The requests waiting on it get the
		/// same answer, once each.
		func finishSend(_ sendId: String, ok: Bool, result: [String: Any]?, error: String?, posted: Bool) {
			sendLock.lock()
			var waiters: [(Bool, [String: Any]?, String?) -> Void] = []
			if case .inFlight(let w)? = sendStates[sendId] {
				waiters = w
			}
			sendStates[sendId] = posted ? .done(ok, result, error) : nil
			sendLock.unlock()
			for waiter in waiters {
				waiter(ok, result, error)
			}
		}

		/// The request ended silently before any POST (its generation expired): nothing is kept, and a retry starts again.
		func forgetSend(_ sendId: String) {
			sendLock.lock()
			defer { sendLock.unlock() }
			sendStates[sendId] = nil
		}
	}

	struct InboundRouter {
		let verifier: BeamioVoiceV4Verifier
		static let live = InboundRouter(verifier: .live)

		func routeVerifiedFrame(session: Session, plaintext: String, from: String, armorHash: String, armor: String,
		                        viaDomain: String, generation: Int, nowMs: Int64) {
			BeamioConetChatModule.routeVerifiedFrameImpl(session: session, plaintext: plaintext, from: from,
				armorHash: armorHash, armor: armor, viaDomain: viaDomain, generation: generation, nowMs: nowMs,
				verifier: verifier)
		}
	}

	struct CommandDispatcher {
		struct Dependencies {
			var shellRecord: BeamioShellRecord.Environment?
			var pgpMigration: BeamioPgpMigrationImport.Environment
			static let live = Dependencies(shellRecord: nil, pgpMigration: BeamioPgpMigrationImport.production)
		}

		let dependencies: Dependencies
		static let live = CommandDispatcher(dependencies: .live)

		func handle(_ body: [String: Any], emit: @escaping WebEmit, restoreReply: @escaping WebEmit) {
			BeamioConetChatModule.dispatchCommand(body, emit: emit, restoreReply: restoreReply, dependencies: dependencies)
		}
	}


	private static let lock = NSLock()
	private static var session: Session?
	static var emit: WebEmit?
	private static var pendingFirstIdentityTerminal: [String: [String: Any]] = [:]
	private static let listen = BeamioConetChatListenSession()
	private static var voiceSessions = Set<String>()

	/// Shell hook: sees every module event (messages included) even when no
	/// page is attached, so the shell can act on a caller's cancel natively.
	/// Called on the main queue.
	public static var nativeObserver: WebEmit?

	/// Shell hook: `true` while a call rings or is up. The page's `pause` is
	/// then deferred: the mailbox listen stays connected until the call ends.
	/// Called on the main queue.
	public static var keepListenWhile: (() -> Bool)?

	/// Shell call layer: the caller key verdict of an inbound call (callId, sessionId, the caller, verdict: `pass_same`, `pass_first_contact`,
	/// `pass_changed`, `deny_mismatch` or `unconfirmed`). A deny has already ended the call in the SDK. On either verdict that does not pass the shell
	/// closes its system call UI and sends no decline. Called on the main queue.
	public static var callKeyVerdictObserver: ((_ callId: String, _ sessionId: String, _ from: String, _ verdict: String) -> Void)? {
		didSet {
			// A registration delivers the verdicts that waited for an observer, each once; a registration again delivers nothing new.
			if let observer = callKeyVerdictObserver { BeamioCallKeyVerdictQueue.flush(to: observer) }
		}
	}

	/// Shell hook (contract G1): whether another unfinished call of this device exists, for the calls other than the excluded one (the
	/// inbound call asking). Called on a background queue during an inbound offer, so it must be thread safe and must not wait for the main
	/// queue. Without a provider no call is busy.
	public static func setNativeBusyProvider(_ provider: ((_ excludingCallId: String, _ excludingSessionId: String) -> Bool)?) {
		BeamioNativeBusyGate.register(provider)
	}

	/// Shell call layer: a verified peer call-control message arrived over Chat
	/// (type, callId, sessionId, recovered signer). Called on the main queue.
	public static var callControlObserver: ((_ type: String, _ callId: String, _ sessionId: String, _ from: String) -> Void)? {
		didSet {
			// a layer that registers after a signal arrived gets the signals that waited, once each.
			if callControlObserver != nil { flushPendingCallSignals() }
		}
	}

	/// A pause is owed once `keepListenWhile` turns false. Main queue only.
	private static var pauseOwed = false
	/// Last listen status was `listening` (connected).
	private static var listenConnected = false
	private static var idleCheckPosted = false
	private static let idleCheckInterval: TimeInterval = 10

	/// The bridge entry of the page: `chatModuleCommand`, dispatched on `cmd.type`.
	/// Every module event comes back through `emit` as `{event: payload}`; the shell wraps it as `{action: "chatModuleEvent", event}`.
	/// The chat channel does not receive the origin, and the SDK does not judge it. The shell verifies the sender of the page before it
	/// calls this entry, and answers `origin_refused` itself when the sender is not allowed.
	public static func chatModuleCommand(_ cmd: [String: Any], emit: @escaping WebEmit) {
		handleCommand(cmd, emit: emit)
	}

	/// Names answered `not_supported` before the no-key gate (spec).
	static let retiredCommands: Set<String> = ["walletTransferOnce", "walletTransferSwitched", "walletTransferStatus"]

	/// The command table of the bridge: every name `handleCommand` dispatches, the retired names, the not-frozen names and the
	/// PGP restore names. A name outside it is `unknown_command`, judged before the gate.
	static let dispatchedCommands: Set<String> = [
		MailboxProbe.name,
		ChatImageUpload.name,
		ChatFileUpload.name,
		"ackInbound", "clearIdentity", "deriveSubkeys", "destroy", "ephemeralSign", "gossipSign", "hello", "historyAppend",
		"historyClearCache", "historyDeleteConversation", "historyDeleteMessage", "historyFullSync", "historyImportBatch",
		"historyListConversations", "historyLoad", "historyLoadOlder", "historyOpenConversation", "historyRead",
		"historyReportLayout", "historyVerifyImport", "identityPublic", "init", "issueGroupRoster", "issueGroupTombstone",
		"mailboxCommand", "nativeAccountCreateOpen", "nativeRecoveryOpen", "nodesResponse", "ownMailboxCommand",
		"pause", "pgpDecryptInbound", "pgpMigrate", "provisionIdentity", "queryNativeWake",
		"queryPresence", "resume", "send", "sendGroup", "setNodes", "setRoutes", "shellRecordRead", "shellRecordWrite", "voiceFrame",
		"voiceListen", "voiceUnlisten", "walletAddress", "walletStatus", "walletTransferStatus",
		"walletTransferSwitched", "chatRouteRegister",
		"voiceEphemeralRegister", "voiceEphemeralSeal", "voiceEphemeralPrepare", "voiceEphemeralForget",
		"nativeIdentityCheck", "accountCleanupOld", "accountCreateRegister",
	]

	/// The reference table T: the bridge names that the command table knows. Not the spec names
	/// (identity.provision is a spec name). A name in this table is refused by the gate, not as unknown.
	static let noKeyCommandTable: Set<String> = [
		MailboxProbe.name,
		ChatImageUpload.name,
		ChatFileUpload.name,
		"ackInbound", "chatRouteRegister", "clearIdentity", "deriveSubkeys", "destroy", "ephemeralSign", "gossipSign",
		"hello", "historyAppend", "historyClearCache", "historyDeleteConversation", "historyDeleteMessage", "historyFullSync",
		"historyImportBatch", "historyListConversations", "historyLoad", "historyLoadOlder", "historyOpenConversation", "historyRead",
		"historyReportLayout", "historySign", "historyVerifyImport", "identityPublic", "init", "issueGroupRoster",
		"issueGroupTombstone", "mailboxCommand", "nativeAccountCreateOpen", "nativeRecoveryOpen", "nodesResponse",
		"ownMailboxCommand", "pause", "pgpDecryptInbound", "pgpIdentityCreate",
		"pgpMigrate", "pgpRestore", "pgpRestoreEvaluate", "provisionIdentity", "queryNativeWake", "queryPresence",
		"resume", "send", "sendGroup", "setNodes", "setRoutes", "shellRecordRead", "shellRecordWrite", "voiceFrame",
		"voiceListen", "voiceUnlisten", "walletAddress", "walletSendTransaction", "walletSignMessage", "walletSignTypedData",
		"walletSignUserOp", "walletStatus", "walletTransfer", "walletTransferStatus", "walletTransferSwitched",
		"voiceEphemeralRegister", "voiceEphemeralSeal", "voiceEphemeralPrepare", "voiceEphemeralForget",
		"nativeIdentityCheck",
	]

	/// True when the name is in the command table: dispatched here, in the no-key table, retired, not frozen, or a PGP restore name.
	static func knownBridgeCommand(_ type: String) -> Bool {
		dispatchedCommands.contains(type) || noKeyCommandTable.contains(type) || retiredCommands.contains(type)
			|| BeamioNotFrozenCommands.names.contains(type) || BeamioPGPRestoreCommands.names.contains(type)
			|| statusCommands.contains(type) || historyDeleteCommands.contains(type) || shellGatedCommands.contains(type)
	}

	/// The shell-layer names that the gate state vector gates (`gate-state-vectors.v1.json`, `shellGated`): G0 `no_key`, G1 `not_ready`. They are
	/// known names, so they are not `unknown_command` (step 3).
	/// `saveRecoveryQrToPhotos`, `scanRecoveryQr` and `startPhysicalCardBind` are outer actions (H), not inner commands, and
	/// `cacheCallerAvatars`, `notifyVoiceMicReady`, `queryIncomingCallOutcome` and `startNativeVoiceMic` are Android shell actions that iOS does not
	/// dispatch. None of these names is in this table on iOS: each one is `unknown_command`, exactly once, before the gate.
	/// the 13 outer gated names are not inner commands on iOS either. The inner layer answers `unknown_command`, once, before the
	/// gate, in G0, G1 and G2. The outer shell still answers them (`no_key`, `not_ready`); that is the shell's layer. The set is therefore empty here.
	static let shellGatedCommands: Set<String> = []

	/// The CRED names: 16 names. The single source of the refusal of a
	/// credential field, both in the command check (`credentialFieldNames`) and in the payload check (`identityForbiddenKeys`). They apply to
	/// the identity and PGP commands only.
	static let credentialFieldNames: Set<String> = pageCredentialFields.union([
		"privateKeyArmor", "privateKeyArmorWrap", "encrypKeyArmored", "mnemonicPhrase", "recoveryWords",
		// the bare `passphrase` (the PGP passphrase is typed on the native page).
		"passphrase",
	])

	/// The commands whose credential fields are refused before the gate (step 2; adds pgpMigrate).
	static let credentialCommands: Set<String> = [
		"init", "provisionIdentity", "identity.provision", "pgpRestore", "pgpRestoreEvaluate", "pgpDecryptInbound", "pgpIdentityCreate", "pgpMigrate",
	]

	/// The credential refusal of a command: the leaf paths of the credential fields, in UTF-8 order, and the first field name.
	/// Only the names are returned, never a value. nil when the command has no credential field.
	static func credentialFieldHit(type: String, body: [String: Any]) -> (field: String, paths: [String])? {
		guard credentialCommands.contains(type) else { return nil }
		var paths: [String] = []
		func walk(_ value: Any, _ prefix: String) {
			if let dict = value as? [String: Any] {
				for (key, item) in dict {
					let path = prefix.isEmpty ? key : prefix + "." + key
					if credentialFieldNames.contains(key) { paths.append(path) }
					walk(item, path)
				}
			} else if let array = value as? [Any] {
				for item in array { walk(item, prefix + "[*]") }
			}
		}
		walk(body.filter { $0.key != "type" && $0.key != "reqId" }, "")
		guard !paths.isEmpty else { return nil }
		let sorted = paths.sorted { Array($0.utf8).lexicographicallyPrecedes(Array($1.utf8)) }
		let field = String(sorted[0].split(separator: ".").last ?? "")
		return (field, sorted)
	}

	/// Commands answered in every gate state (spec, step 2): the lifecycle commands. The two
	/// status queries are answered by their own handlers in every state (table D).
	/// `pgpMigrate` judges its own gate, after the key-field refusal (R-02 is answered at G0 too).
	static let gateExemptCommands: Set<String> = [
		"hello", "pause", "resume", "destroy", "nativeRecoveryOpen", "nativeAccountCreateOpen", "pgpMigrate",
		// the record commands are judged in BeamioShellRecord, for both channels: not_ready at G1, and at G0 the imported
		// copy decides. Other commands keep the gate of.
		"shellRecordRead", "shellRecordWrite",
		// the silent cleanup judges its own gate (v196 section 216, CU-06): a gate that is not passed (no key, not ready, locked) answers not_ready and deletes nothing.
		"accountCleanupOld",
		// accountCreateRegister runs right after nativeAccountCreateOpen, when the device has a native account
		// and no chat session yet (G1). The gate must not answer no_key (G0) or not_ready (G1) for it; the command judges the record account itself and answers
		// not_ready when there is none.
		"accountCreateRegister",
	]
	/// The family commands that a storage-derived Locked answers `not_ready` at G2: to, W7, N0 to N4, the PGP decrypt and
	/// the PGP restore and create commands. `chatRouteRegister` (W5 by bridge name) is judged in its own answer path.
	/// E4: an unsettled overwrite marker (rollback_pending) or discard intent (DISCARD_PENDING) is answered like a storage-derived lock: the family
	/// commands answer not_ready once and walletStatus answers not_ready / unreadable. Reads only.
	static func settlementLockPending() -> Bool {
		guard let raw = BeamioNativeWallet.keyStore as? BeamioChatRawItemStoring else { return false }
		return BeamioPwaPhraseOverwrite.settlementLockPending(store: raw)
	}
	static let storageLockedFamilies: Set<String> = [
		MailboxProbe.name,
		ChatImageUpload.name,
		ChatFileUpload.name,
		"historySign", "gossipSign", "pgpDecryptInbound", "deriveSubkeys", "ephemeralSign", "walletAddress", "walletSignTypedData",
		"walletSignMessage", "walletSendTransaction", "walletTransfer", "walletSignUserOp", "pgpRestoreEvaluate", "pgpRestore", "pgpIdentityCreate",
	]
	static let statusCommands: Set<String> = ["walletStatus"]
	/// The native deletions. They need the session (G2) like `historyOpenConversation`, and a refused origin is not processed.
	static let historyDeleteCommands: Set<String> = ["historyDeleteMessage", "historyDeleteConversation"]
	/// The history reads that a storage-derived Locked answers as a business result: ok, `source` not_ready, no data.
	static let historyReadCommands: Set<String> = ["historyRead", "historyLoad", "historyLoadOlder", "historyListConversations", "historyOpenConversation"]

	/// The gate state of the device (spec). G0: no native key record on the device. G1: a record, and this session
	/// has not completed `init` for the record's account. G2: `init` completed for that account.
	public enum NativeGate: Equatable {
		case g0
		case g1
		case g2
	}

	/// The account whose native record is on this device, when that record is present (the device pointer).
	static func recordAccount() -> String? {
		let account = BeamioNativeAccountPointer.get()
		// an account of this run whose record is not persisted yet (the persist failed) is still the record account when its key is unlocked.
		if !account.isEmpty, account == BeamioNativeAccountPointer.runAccount(), BeamioCipherUnlock.isUnlocked(eoa: account) { return account }
		// The record account is the account of an existing mnemonic record, readable or not (hasRecord reads the mnemonic items only). A private key or
		// an address alone is not a record here: with none, the gate is G0 (no_key), 2026-11-17 startup classification.
		guard !account.isEmpty, BeamioNativeWallet.hasRecord(eoa: account) else { return nil }
		return account
	}

	/// The gate state, read-only (spec). The shell uses this, and nothing of its own, to judge the gate. G2 needs
	/// the session to be ready for the record's account; a session that is not ready, or has been destroyed, is G1.
	public static func nativeGate() -> NativeGate {
		gate(forRecordAccount: recordAccount())
	}

	/// The gate for a record account (nil: no record, G0), with the session's readiness. The snapshot reads this with the account it holds
	/// (25.52Y.70 第 4 項), so the judgement needs no key record read.
	static func gate(forRecordAccount account: String?) -> NativeGate {
		guard let account else { return .g0 }
		if let s = currentSession(), s.ready, s.eoa.lowercased() == account { return .g2 }
		return .g1
	}

	/// The gate refusal of a command before dispatch (spec, steps 2 to 4): `no_key` at G0, and `not_ready` at G1 for every command but
	/// `init`. nil when the command goes on to its own checks. The retired, exempt and status sets are never refused here. The record commands are not
	/// exempt: BeamioShellRecord judges them. The answer of a refusal is `{type: "ack", reqId, ok: false, error}`, nothing else.
	static func gateRefusal(type: String, gate: NativeGate) -> String? {
		guard !retiredCommands.contains(type), !gateExemptCommands.contains(type), !statusCommands.contains(type) else { return nil }
		// 第 3a 项 (fallback (a)): with the marker clear_pending set, the G0 clearIdentity is the redo of an interrupted clear.
		// The primary path (automatic redo at process start, (c)) is not implemented yet, so this fallback is the only redo route for now.
		// The vectors G0-CLR-PENDING and G1-CLR-PENDING answer ok: with the marker set, clearIdentity is the redo at G0 and G1.
		if gate == .g0 || gate == .g1, type == "clearIdentity", BeamioNativeClearPending.isSet() { return nil }
		// init is not refused no_key at G0; its own check answers the account (the run account, §2.3).
		if gate == .g0, type != "init" { return "no_key" }
		// walletCredential is available at G1 and G2 (第 4 項 (d);): its own checks answer the rest.
		if gate == .g1, type != "init", type != "walletCredential", !historyParkCommands.contains(type) { return "not_ready" }
		return nil
	}

	/// The gate answers echo any valid reqId, a string too (the vectors of use string ids). An invalid one
	/// is not answered, as before.
	/// `not_ready` for a command that the gate would have answered no_key, because the key store could not be read: `notReadyReason` unreadable, the cause as a
	/// category only, and `retryable` by cause (only device_locked can end by itself).
	private static func unreadableNotReadyAck(_ body: [String: Any], deliver: ([String: Any]) -> Void = emitEvent) {
		guard let echo = BeamioChatRouteRegister.reqIdEcho(body["reqId"]) else { return }
		let cause = BeamioNativeKeySnapshot.current()?.unreadableCause ?? BeamioKeychainFailureNote.other
		var ack = BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: "not_ready")
		ack["notReadyReason"] = BeamioShellRecord.notReadyUnreadable
		ack["unreadableCause"] = cause
		ack["retryable"] = BeamioKeychainFailureNote.retryable(cause)
		deliver(ack)
	}

	private static func gateAck(_ body: [String: Any], error: String, reason: String? = nil, deliver: ([String: Any]) -> Void) {
		guard let echo = BeamioChatRouteRegister.reqIdEcho(body["reqId"]) else { return }
		var envelope = BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: error)
		if let reason { envelope["reason"] = reason }
		deliver(envelope)
	}


	private struct PGPRestoreReplyOwner {
		let account: String?
		let session: Session?
		let inboxGeneration: Int
		let walletSeq: Int64?

		static func capture() -> PGPRestoreReplyOwner {
			BeamioNativeKeySnapshot.withStableState {
				PGPRestoreReplyOwner(account: BeamioNativeKeySnapshot.current()?.recordAccount,
				                     session: currentSession(), inboxGeneration: BeamioInboxIO.generation,
				                     walletSeq: BeamioPwaWalletSync.latestAcceptedSeq())
			}
		}

		func isCurrent() -> Bool {
			BeamioNativeKeySnapshot.withStableState {
				BeamioNativeKeySnapshot.current()?.recordAccount == account && currentSession() === session
					&& BeamioInboxIO.generation == inboxGeneration && BeamioPwaWalletSync.latestAcceptedSeq() == walletSeq
			}
		}
	}

	private static func emitRestoreReply(_ event: [String: Any], to emit: @escaping WebEmit, owner: PGPRestoreReplyOwner? = nil) {
		DispatchQueue.main.async {
			if let owner, !owner.isCurrent() { return }
			let envelope: [String: Any] = ["action": "chatModuleEvent", "event": event]
			if let observer = nativeObserver {
				observer(envelope)
				if let owner, !owner.isCurrent() { return }
			}
			emit(envelope)
		}
	}

	/// The P-IMP-PGP commands, see BeamioPGPRestoreCommands. Checks first (key fields, observedVersion, the
	/// account, the lock), then the evaluation, which reads the chain on a background queue. An invalid reqId is `bad_request`.
	private static func pgpRestoreCommand(
		_ body: [String: Any], type: String, emit: @escaping WebEmit, requestOwner: PGPRestoreReplyOwner?
	) {
		func reply(_ event: [String: Any]) {
			emitRestoreReply(event, to: emit, owner: requestOwner)
		}
		guard let echo = BeamioChatRouteRegister.reqIdEcho(body["reqId"]) else {
			reply(BeamioChatRouteRegister.ackEnvelope(reqId: NSNull(), result: nil, error: "bad_request"))
			return
		}
		let refused = BeamioPGPRestoreCommands.refusal(type: type, body: body)
		if refused != "not_supported" {
			reply(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: refused))
			return
		}
		let account = recordAccount() ?? ""
		guard !account.isEmpty, (body["accountKey"] as? String)?.lowercased() == account + ":default" else {
			reply(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: "account_mismatch"))
			return
		}
		// The request shape comes first: without an idempotency key the command is bad_request, whatever the local state.
		if type == "pgpIdentityCreate", !((body["idempotencyKey"] as? String) ?? "").isEmpty,
		   BeamioPGPRestoreCommands.isClass4LocalState(eoa: account) {
			// spec: the explicit replacement of class 4 is not implemented on iOS. Nothing is prepared, written or deleted.
			emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: "not_supported"))
			return
		}
		if type == "pgpIdentityCreate" {
			// Prepare reads the chain once; the ack carries the mode only. The confirmation is native (userConfirmed).
			let key = body["idempotencyKey"] as? String ?? ""
			// a repeat of the key in the in-flight window is answered without prepare, and nothing else changes.
			if case .inFlightDuplicate(let mode)? = BeamioPGPIdentityCreate.inFlightAnswer(eoa: account, idempotencyKey: key) {
				emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: ["accepted": true, "mode": mode.rawValue], error: nil))
				emitEvent(["type": "pgpIdentityCreateResult", "reqId": echo, "code": "idempotent"])
				return
			}
			// item 4: while the device marker is set, the creation ends before any key is generated: one result event,
			// `not_ready` with state `undetermined`, terminal. Nothing is prepared, generated or written, and the identity-create slot is not taken.
			if BeamioShellRecord.productionDevice.load().legacyUnreadable {
				emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: ["accepted": false], error: nil))
				emitEvent(["type": "pgpIdentityCreateResult", "reqId": echo, "code": "not_ready", "state": "undetermined"])
				return
			}
			DispatchQueue.global(qos: .userInitiated).async {
				let outcome = BeamioPGPIdentityCreate.prepare(eoa: account, idempotencyKey: key)
				DispatchQueue.main.async {
					switch outcome {
					case .ready(let mode):
						identityCreateReqId = echo
						emitEvent(BeamioChatRouteRegister.ackEnvelope(
							reqId: echo, result: ["accepted": true, "mode": mode.rawValue], error: nil
						))
					case .inFlightDuplicate(let mode):
						// the first confirmation is still open. The repeat is accepted with the first mode and gets one `idempotent`
						// result under its own reqId. The identity-create reqId slot is not touched, and no panel is shown for the repeat.
						emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: ["accepted": true, "mode": mode.rawValue], error: nil))
						emitEvent(["type": "pgpIdentityCreateResult", "reqId": echo, "code": "idempotent"])
					case .failed(let code):
						emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: code))
					}
				}
			}
			return
		}
		guard let requestOwner, requestOwner.account == account, requestOwner.isCurrent() else { return }
		let routeOwner = type == "pgpRestore" ? mailboxRouteOwner(eoa: account) : nil
		if type == "pgpRestore" {
			// The request first gets an acknowledgement, before the chain read or local write.
			reply(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: ["accepted": true], error: nil))
		}
		DispatchQueue.global(qos: .userInitiated).async {
			let (evaluation, chainField) = evaluatePGPRestore(eoa: account)
			if type == "pgpRestoreEvaluate" {
				// An unreadable source is never ABSENT / unregistered (frozen protocol §13).
				var result = BeamioPGPRestoreCommands.evaluationResult(evaluation)
				result["legacy"] = BeamioFirstIdentity.legacy(eoa: account).rawValue
				result["chain"] = chainField.rawValue
				reply(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: result, error: nil))
				return
			}
 // (spec C-28): a passcode lock that came while the read was held cancels the restore: no answer beyond the code, no write.
			if BeamioPasscodeSession.shared.isLocked(eoa: account) {
				reply(["type": "pgpRestoreResult", "reqId": echo, "code": "cancelled"])
				return
			}
			if evaluation.state == "first_identity" {
				// SDK initialization runs from finishInit; legacy restore callers see only a neutral pending result.
				// P-G (protocol 3): a page command that meets an internal run of this account is a neutral busy answer, never a terminal not_ready.
				// A prepared key kept without a run is not a conflict with a run (no P-G basis), so it does not count here (busy item, r4).
				let inFlight = BeamioFirstIdentityScheduler.isRunning(eoa: account)
				reply(["type": "pgpRestoreResult", "reqId": echo, "code": inFlight ? "busy" : "not_ready", "state": "undetermined"])
				return
			}
			let outcome: (code: String, state: String)
			if evaluation.state == "ok" {
 // (spec C-28): a passcode lock that comes after `accepted` and before the local write cancels the restore: no write, code only.
				outcome = writeRestoredPGP(eoa: account, evaluation: evaluation, routeOwner: routeOwner,
				                           stillUnlocked: { !BeamioPasscodeSession.shared.isLocked(eoa: account) })
			} else {
				let o = BeamioPGPRestoreCommands.outward(evaluation)
				outcome = (o.code ?? "pgp_source_unavailable", o.state)
			}
			if outcome.code == "cancelled" {
				reply(["type": "pgpRestoreResult", "reqId": echo, "code": "cancelled"])
				return
			}
			var event: [String: Any] = ["type": "pgpRestoreResult", "reqId": echo, "code": outcome.code, "state": outcome.state]
			if outcome.state != "ok" {
				// F5: no failureClass key on a restore result. F1: registration_missing answers the「无数据」values.
				event["uiKey"] = BeamioPGPRestoreCommands.outward(evaluation).uiKey ?? NSNull()
			}
			reply(event)
		}
	}

	private static func evaluatePGPRestore(eoa: String) -> (BeamioPGPRestoreCommands.Evaluation, AddressPGPChain.ChainStatus) {
		guard case .success(let snapshot) = AddressPGPChain.read(eoa: eoa)
		else { return (BeamioPGPRestoreCommands.retry(), .unknown) }
		return (BeamioPGPRestoreCommands.evaluate(eoa: eoa, snapshot: snapshot), AddressPGPChain.chainStatus(from: snapshot))
	}

	/// Entry for the page commands `shellRecordRead` and `shellRecordWrite`. The shell calls it after its own origin
	/// check (main frame, embedded page). The answer is one `shellRecordResult` event.
	/// `rawByteCount` is the size of the request as the shell received it; without it the size is taken from the
	/// re-serialized request.
	public static func handleShellRecordCommand(_ body: [String: Any], originAllowed: Bool, rawByteCount: Int? = nil) {
		handleShellRecordCommand(body, originAllowed: originAllowed, rawByteCount: rawByteCount, env: nil)
	}

	/// The shell-record entry with the environment the caller passes. `nil` is `production`, resolved by the record entry as before.
	static func handleShellRecordCommand(_ body: [String: Any], originAllowed: Bool, rawByteCount: Int? = nil, env: BeamioShellRecord.Environment?) {
		let reply: [String: Any]?
		if let environment = env {
			reply = BeamioShellRecord.handle(body, originAllowed: originAllowed, rawByteCount: rawByteCount, env: environment)
		} else {
			reply = BeamioShellRecord.handle(body, originAllowed: originAllowed, rawByteCount: rawByteCount)
		}
		// a refused origin is not processed and gets no reply.
		guard let answer = reply else { return }
		emitShellRecord(answer)
	}


	/// Emits a shell-record answer. The WebView receives the full answer, W-class fields included. The native observer
	/// receives the answer without them, and nothing about them is logged.
	/// The shell-record answer for the window entry. The origin is the shell's judgement, passed in as trusted by the caller: the
	/// record boundary runs with `originAllowed: true` here. nil when the boundary gives no answer.
	static func shellRecordWindowAnswer(_ body: [String: Any], env: BeamioShellRecord.Environment? = nil) -> [String: Any]? {
		guard let environment = env else { return BeamioShellRecord.handle(body, originAllowed: true) }
		return BeamioShellRecord.handle(body, originAllowed: true, env: environment)
	}

	private static func emitShellRecord(_ answer: [String: Any]) {
		let event = BeamioShellRecord.ackEnvelope(for: answer)
		let full: [String: Any] = ["action": "chatModuleEvent", "event": event]
		let observed: [String: Any] = ["action": "chatModuleEvent", "event": BeamioShellRecord.observerEnvelope(event)]
		DispatchQueue.main.async {
			nativeObserver?(observed)
			emit?(full)
		}
	}

	/// `pgpMigrate`: the native PGP migration import of the device account. The request carries only `type` and
	/// `reqId`. Refusals come first (reqId, key fields, unknown fields), then the gate, the lock and the run. The run is native and
	/// on a background queue, and it answers with one `pgpMigrateResult` event. Nothing about the key leaves here.
	private static func pgpMigrateCommand(_ body: [String: Any], environment: BeamioPgpMigrationImport.Environment) {
		guard let echo = BeamioChatRouteRegister.reqIdEcho(body["reqId"]) else {
			emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: NSNull(), result: nil, error: "bad_request"))
			return
		}
		let fields = Set(body.keys)
		let forbidden = fields.intersection(BeamioPgpMigrationImport.forbiddenRequestFields)
		if !forbidden.isEmpty {
			// Field names only, never values.
			NSLog("[BeamioConetChat] pgpMigrate refused: private material in fields %@", forbidden.sorted().joined(separator: ","))
			emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: "key_over_bridge_refused"))
			return
		}
		guard fields.isSubset(of: BeamioPgpMigrationImport.allowedRequestFields) else {
			emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: "bad_request"))
			return
		}
		switch nativeGate() {
		case .g0:
			// an unreadable key store is not "no key"
			if BeamioNativeKeySnapshot.current()?.unreadable == true { unreadableNotReadyAck(body); return }
			emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: "no_key"))
			return
		case .g1:
			emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: "not_ready"))
			return
		case .g2:
			break
		}
		guard let account = recordAccount() else {
			// beyond the G0 ruling, on the safe side: at G2 with no record account the store may be unreadable; no_key would say "no key" falsely
			if BeamioNativeKeySnapshot.current()?.unreadable == true { unreadableNotReadyAck(body); return }
			emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: "no_key"))
			return
		}
		DispatchQueue.global(qos: .userInitiated).async {
			let outcome = BeamioPgpMigrationImport.runInternal(
				eoa: account, workspace: BeamioChatPgpKeychain.defaultWorkspace, env: environment
			)
			DispatchQueue.main.async {
				if outcome.code == "busy" {
					emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: "busy"))
					return
				}
				emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: ["accepted": true], error: nil))
				guard !outcome.interrupted else { return }
				var event: [String: Any] = ["type": "pgpMigrateResult", "reqId": echo, "code": outcome.code]
				event["fp"] = outcome.fp ?? NSNull()
				emitEvent(event)
			}
		}
	}

	/// The reqId of the pgpIdentityCreate command that is prepared (events carry it). Set on a ready prepare.
	static var identityCreateReqId: Any?

	private static let createRegisterLock = NSLock()
	private static var createRegisterRunning: Set<String> = []

	/// `accountCreateRegister {type, reqId, tag, password}` (new-account registration protocol v1): the registration payload of a new account (the BeamioTag and the recover
	/// records), signed and sealed here; the page only forwards it to /addUser. The answer is `result {accountName, wallet, signMessage, recover, recoverCodeBase58}`, or an error code
	/// of the table: bad_request, bad_tag, bad_password, tag_taken, sign_failed, seal_failed, not_ready, in_flight, not_available. The password stays in memory for this call, and the
	/// request is never logged beyond its lengths.
	private static func createRegisterRefuse(_ echo: Any, _ code: String) {
		emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: code))
	}

	private static func accountCreateRegister(_ body: [String: Any]) {
		guard let echo = BeamioChatRouteRegister.reqIdEcho(body["reqId"]) else {
			emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: NSNull(), result: nil, error: "bad_request"))
			return
		}
		// not enabled in this build: nothing else is looked at
		guard BeamioNewAccountFeature.registerEnabled else { return createRegisterRefuse(echo, "not_available") }
		guard Set(body.keys) == ["type", "reqId", "tag", "password"], let tag = body["tag"] as? String, let password = body["password"] as? String else { return createRegisterRefuse(echo, "bad_request") }
		// The account is the device's native record account (the one nativeAccountCreateOpen made), not the chat session's signer: the session does not exist yet
		// at this step (G1). With no record account nothing is read and nothing is made: not_ready.
		guard let recordAccount = recordAccount() else { return createRegisterRefuse(echo, "not_ready") }
		let account = recordAccount.lowercased()
		// r3 (decision 15): a passcode lock does not refuse the first-identity creation (the SDK runs with the key it holds)
		createRegisterLock.lock()
		let started = createRegisterRunning.insert(account).inserted
		createRegisterLock.unlock()
		guard started else { return createRegisterRefuse(echo, "in_flight") }
		DispatchQueue.global(qos: .userInitiated).async {
			let outcome = BeamioAccountRegisterPayload.make(tag: tag, password: password, eoa: account)
			createRegisterLock.lock(); createRegisterRunning.remove(account); createRegisterLock.unlock()
			DispatchQueue.main.async {
				switch outcome {
				case .success(let result): emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: result, error: nil))
				case .failure(let failure):
					// The failure code goes to the page as it is. `already_registered` is in the code table: the registry names this account as the owner
					// of the tag, so the page does not call addUser and shows no recover code; it is not `tag_taken` (another owner) and not `not_ready` (a registry that could not be read).
					emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: failure.code))
				}
			}
		}
	}

	/// The state of the first-identity registration (`firstIdentityStatus`, new-account registration protocol v1): `state` of registering, registered, retry_later, identity_pending,
	/// failed; the optional `reason` of the whitelist (`BeamioFirstIdentityScheduler.reasons`: no_record_confirmed, read_unavailable, submit_5xx, submit_4xx,
	/// conflict_other_key, readback_timeout, local_key_missing, local_key_unreadable, recovery_required, awaiting_unlock, rotated); the optional `attempt` and
	/// `retryAfterMs`. Any other reason is not sent. Only these keys, and nothing about a key, an armor, a fingerprint, a signature, a tag or a password.
	/// In every build since 0.1.15 (the project's approval, 2026-12-02).
	static func emitFirstIdentityStatus(state: String, reason: String? = nil, attempt: Int? = nil, retryAfterMs: Int? = nil, account: String? = nil) {
		var event: [String: Any] = ["type": "firstIdentityStatus", "state": state]
		if let reason, BeamioFirstIdentityScheduler.reasons.contains(reason) { event["reason"] = reason }
		if let attempt { event["attempt"] = attempt }
		if let retryAfterMs { event["retryAfterMs"] = retryAfterMs }
		if (state == "registered" || state == "failed"), let account {
			let out: [String: Any] = ["action": "chatModuleEvent", "event": event]
			DispatchQueue.main.async {
				self.lock.lock()
				let current = self.session?.eoa
				self.lock.unlock()
				self.nativeObserver?(out)
				if current == account, let sink = self.emit { sink(out) }
				else { self.pendingFirstIdentityTerminal[account] = event }
			}
		} else { emitEvent(event) }
	}


	/// The one `pgpIdentityCreateResult` for the prepared command. Nil code: no event.
	static func emitIdentityCreateResult(code: String?) {
		guard let code, let reqId = identityCreateReqId else { return }
		identityCreateReqId = nil
		var event: [String: Any] = ["type": "pgpIdentityCreateResult", "reqId": reqId, "code": code]
		if let state = identityCreateResultState(code: code) { event["state"] = state }
		emitEvent(event)
	}

	/// The state that a `pgpIdentityCreateResult` carries: already_exists is `ok`, not_ready is `undetermined`.
	/// Every other code carries none (retry_write and write_reverted included).
	static func identityCreateResultState(code: String) -> String? {
		switch code {
		case "already_exists": return "ok"
		case "not_ready": return "undetermined"
		default: return nil
		}
	}

	/// `pgpDecryptInbound`: the native decrypt of an inbound line. An invalid reqId is answered with `null`.
	private static func pgpDecryptInbound(_ body: [String: Any]) {
		// an invalid reqId is refused with bad_request and a null reqId, before anything else is read.
		guard let validEcho = BeamioChatRouteRegister.reqIdEcho(body["reqId"]) else {
			emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: NSNull(), result: nil, error: "bad_request"))
			return
		}
		let echo: Any = validEcho
		let account = recordAccount() ?? ""
		var subkey: String?
		if !account.isEmpty, let kc = BeamioChatPgpKeychain.load(eoa: account), kc.hasUserPrivate, !kc.publicKeyArmor.isEmpty {
			subkey = BeamioPGPBackup.keyIdentity(armor: kc.publicKeyArmor)?.subkeyKeyID
		}
		let context = BeamioPGPInbound.Context(
			unlockedAccountKey: account.isEmpty ? nil : account + ":default",
			locked: false,
			subkeyKeyID: subkey,
			nativeAvailable: BeamioPGPNative.linked,
			decrypt: { data in BeamioNativeWallet.pgpDecrypt(eoa: account, message: data) }
		)
		switch BeamioPGPInbound.run(body, context: context) {
		case .ok(let plaintext, let signal, _):
			let sig: Any = signal.map { $0 as [String: Any] } ?? NSNull()
			emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: ["plaintext": plaintext, "signal": sig], error: nil))
		case .error(let code):
			emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: code))
		}
	}

	/// The shell calls this when it starts (第 42(2) 项): the native store is read on a background queue, and the PWA's preread answers
	/// `unknown` until that read is published. A write moves the epoch on, so an older read is dropped (第 49(2) 项).
	public static func startPrereadAtShellStart() {
		BeamioPwaPreread.startAsync(snapshotKnown: BeamioNativeKeySnapshot.isKnown,
		                            storageLocked: BeamioNativeKeySnapshot.current()?.storageLock != nil,
		                            store: BeamioNativeWallet.keyStore)
	}

	public static func handleCommand(_ body: [String: Any], emit: @escaping WebEmit) {
		CommandDispatcher.live.handle(body, emit: emit, restoreReply: emit)
	}

	/// The host can scope restore/evaluate replies to their originating document while keeping a shared event sink.
	public static func handleCommand(_ body: [String: Any], emit: @escaping WebEmit, restoreReply: @escaping WebEmit) {
		CommandDispatcher.live.handle(body, emit: emit, restoreReply: restoreReply)
	}

	/// The command with the record environment the caller passes for `shellRecordRead` and `shellRecordWrite`. `nil` is `production`.
	public static func handleImageUpload(_ body:[String:Any], document:ChatImageDocument, emit:@escaping WebEmit) {
		guard body["type"] as? String == ChatImageUpload.name else {return}
		dispatchCommand(body, emit:emit, restoreReply:emit, dependencies:.live, imageDocument:document)
	}

	/// The file command (chatFileUpload: chat PDF, video and voice). It holds its own document, so its tickets and reqId dedupe are separate from the image ones; a voice body takes the voice lane of that document.
	public static func handleFileUpload(_ body:[String:Any], document:ChatFileDocument, emit:@escaping WebEmit) {
		guard body["type"] as? String == ChatFileUpload.name else {return}
		dispatchCommand(body, emit:emit, restoreReply:emit, dependencies:.live, imageDocument:document.lane(for: body))
	}

	private static func dispatchCommand(_ body: [String: Any], emit: @escaping WebEmit, restoreReply: @escaping WebEmit,
	                                   dependencies: CommandDispatcher.Dependencies, imageDocument:ChatImageDocument? = nil) {
		let type = String(body["type"] as? String ?? "")
		let isRestoreRequest = type == "pgpRestore" || type == "pgpRestoreEvaluate"
		// Identity replies belong to the issuing request, not the shared page event route.
		let identityReply: WebEmit? = type == "nativeIdentityCheck" ? emit : nil
		let isProbe = type == MailboxProbe.name || type == ChatImageUpload.name || type == ChatFileUpload.name
		if identityReply == nil && !isProbe { self.emit = emit }
		DispatchQueue.main.async {
			guard type != ChatImageUpload.name, type != ChatFileUpload.name else { return }
			self.lock.lock()
			let account = self.session?.eoa
			self.lock.unlock()
			if let account, let event = self.pendingFirstIdentityTerminal.removeValue(forKey: account) {
				emit(["action": "chatModuleEvent", "event": event])
			}
		}
		// 25.52Y.70 第 4 項 (takeover item 1): the session start establishes the native-key snapshot if it is unknown. With it unknown, the command
		// is answered here: nothing is read from the store, nothing is written, and the startup steps below do not run.
		BeamioNativeKeySnapshot.sessionStartIfNeeded()
		let restoreOwner = isRestoreRequest ? PGPRestoreReplyOwner.capture() : nil
		let probeOwner = isProbe ? PGPRestoreReplyOwner.capture() : nil
		let probeGeneration = probeOwner?.account.map { BeamioPasscodeSession.shared.generation(eoa: $0) }
		func probeCurrent() -> Bool {
			guard let owner = probeOwner, let account = owner.account, let session = owner.session,
			      let generation = probeGeneration, session.ready, session.eoa.lowercased() == account,
			      BeamioNativeAccountPointer.runAccount() == account,
			      BeamioNativeKeySnapshot.current()?.storageLock == nil,
			      owner.isCurrent() else { return false }
			let passcode = BeamioPasscodeSession.shared
			let state = passcode.appState(eoa: account)
			return (state == .noPasscode || state == .unlocked) && passcode.generation(eoa: account) == generation
		}
		func answer(_ event: [String: Any]) {
			if let restoreOwner { emitRestoreReply(event, to: restoreReply, owner: restoreOwner) }
			else if let owner = probeOwner {
				DispatchQueue.main.async {
					MailboxProbe.deliver(event, current: {
						guard owner.isCurrent() else { return false }
						if let account = owner.account, let generation = probeGeneration,
						   BeamioPasscodeSession.shared.generation(eoa: account) != generation { return false }
						return (event["ok"] as? Bool) != true || probeCurrent()
					}, observer: nativeObserver, sink: emit)
				}
			} else if let sink = identityReply {
				let out: [String: Any] = ["action": "chatModuleEvent", "event": event]
				DispatchQueue.main.async {
					nativeObserver?(out)
					sink(out)
				}
			} else { emitEvent(event) }
		}
		func refuse(_ error: String, reason: String? = nil) {
			gateAck(body, error: error, reason: reason, deliver: answer)
		}
		let snapshotUnknown = !BeamioNativeKeySnapshot.isKnown
		// r2.5.17 (step 3, 第 48(5) 项, 第 58 项): the PWA sync commands and the preread are answered on their own lifecycle route, before the gate.
		if BeamioPwaWalletSync.commands.contains(type) {
			let known = BeamioNativeKeySnapshot.isKnown
			let locked = BeamioNativeKeySnapshot.current()?.storageLock != nil
			// iOS review 2026-11-17, condition 1: a pwaEmptySignal's discard gate receives the seq of the native reading taken now. A reading that cannot be
			// taken gives nil, and the discard is refused.
			let isEmptySignal = type == BeamioPwaWalletSync.emptySignalCommand
			let readSeq = isEmptySignal
				? BeamioPwaWalletSync.snapshotReadSeq(body: body, snapshotKnown: known, storageLocked: locked, store: BeamioNativeWallet.keyStore)
				: nil
			let syncAnswer = BeamioPwaWalletSync.answer(body, snapshotKnown: known, storageLocked: locked, nativeReadSeq: readSeq)
			emitEvent(syncAnswer)
			return
		}
		// 25.52Y.70, Y.75, Y.83 and Y.88 (takeover): with the snapshot unknown or a storage-derived lock, each command is answered by its class.
		// E5.1-1: a PHRASE_ONLY residue (pointer set, key record absent, phrase readable) answers the family commands not_ready, once. walletStatus keeps its
		// own answer (locked with phrase_only in a ready session, G1 form otherwise).
		if storageLockedFamilies.contains(type), BeamioPwaWalletSync.phraseOnlyResidueEOA(store: BeamioNativeWallet.keyStore) != nil,
		   let echo = BeamioChatRouteRegister.reqIdEcho(body["reqId"]) {
			answer(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: "not_ready"))
			return
		}
		if snapshotUnknown || BeamioNativeKeySnapshot.current()?.storageLock != nil || settlementLockPending() {
			if answerKeyStateRefusal(body, snapshotUnknown: snapshotUnknown, deliver: answer) { return }
		}
		// §25.52PY.8 第 7 項: the startup redo runs once, before the first command, when an interrupted clear left copies behind.
		runStartupClearRedoOnce()
		if clearRedoBlocks(type: type), let echo = BeamioChatRouteRegister.reqIdEcho(body["reqId"]) {
			let event = BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: "not_ready")
			if isRestoreRequest || isProbe { answer(event) } else { emit(event) }
			return
		}
		// (c): the start-up reconciliation of the import intents runs before any command reads a record (once per process).
		BeamioNativeKeyImport.reconcileOnceAtStart()
		// 第 59(3)(e)(7) 项: a marker of an interrupted PWA overwrite is settled once per process, before any record is read.
		BeamioPwaPhraseOverwrite.settleOnceAtStart()
		if type == "chatRouteRegister" {
			// Own answer path: the reqId may be a string, and the gate is judged inside.
			chatRouteRegister(body)
			return
		}
		if type.hasPrefix("shellRecord") {
			// (iOS fallback),,: the shell has verified the sender before this call. shellRecordRead and shellRecordWrite are
			// answered by the record, with no gate and no envelope of this module. Any other shellRecord* name falls through to the
			// unknown-name answer below.
			if type == "shellRecordRead" || type == "shellRecordWrite" {
				handleShellRecordCommand(body, originAllowed: true, env: dependencies.shellRecord)
				return
			}
		}
		// The order of judgment: the envelope, then the credential fields, then the command name, then the gate, then the
		// parameters, then execution. A missing or invalid reqId is answered bad_request with reqId null (T-179); the integer 0 is valid.
		guard let echo = BeamioChatRouteRegister.reqIdEcho(body["reqId"]) else {
			answer(BeamioChatRouteRegister.ackEnvelope(reqId: NSNull(), result: nil, error: "bad_request"))
			return
		}
		if let hit = credentialFieldHit(type: type, body: body) {
			// the names sit in the ack's result (leaf paths). `field` is kept at the top for the identity vectors.
			NSLog("[BeamioConetChat] %@ refused: a credential field came over the bridge", type)
			answer([
				"type": "ack", "reqId": echo, "ok": false, "error": "key_over_bridge_refused",
				"field": hit.field, "result": ["names": hit.paths],
			])
			return
		}
		// A name outside the command table is unknown_command in every gate state, before the gate.
		guard knownBridgeCommand(type) else {
			answer(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: "unknown_command"))
			return
		}
		if !retiredCommands.contains(type), !gateExemptCommands.contains(type), !statusCommands.contains(type) {
			// clear_pending is read before the gate. A key-only account (a key record and no phrase) is no account: the gate judges it
			// and answers no_key, and nothing is deleted, shown or exported. The marker decides only whether a clear that began goes on (set for this account: the redo
			// continues, so a half-cleared account is never trapped) or is refused (a marker that cannot be read: nothing is redone and nothing is deleted).
			if type == "clearIdentity" {
				switch BeamioNativeClearPending.read() {
				case .unreadable:
					refuse("unregister_refused")
					return
				case .set:
					guard case .list = BeamioNativeClearPending.owners() else {
						refuse("clear_incomplete")
						return
					}
				case .unset:
					// Nothing is redone when no marker is set. A key-only account is not refused here: the gate judges it.
					break
				}
			}
			// until this run has accepted a `pwaWalletSync`, no gated command reads any record. It answers a bare
			// `not_ready`, except the history reads (parked until the session is ready), a pending clear (its redo continues), and an init that carries a
			// forbidden key field (refused by init itself with key_over_bridge_refused).
			let payloadForGate = (body["payload"] as? [String: Any]) ?? [:]
			let mayProceedWithoutRun = historyParkCommands.contains(type)
				|| (type == "clearIdentity" && BeamioNativeClearPending.isSet())
				|| (type == "init" && identityForbiddenField(in: payloadForGate) != nil)
			if BeamioNativeAccountPointer.runAccount().isEmpty, !mayProceedWithoutRun {
				refuse("not_ready")
				return
			}
			// spec: judged before dispatch and before the payload is read (T-155, T-160).
			let gate = nativeGate()
			// 25.52Y.90: the G0 answer of identityPublic carries kPresent when the capability pair is declared.
			// (1): a key store that cannot be read is not "no key". At G0, with a snapshot that judged the store unreadable
			// (-34018, -25308, an enumeration that failed), a command that would answer no_key answers not_ready instead, with the reason and whether a retry can help.
			// method Y: the account behind a v3 envelope answers its own address (or `not_ready` while it is locked), never the gate's `no_key`
			if type == "walletAddress", cipherAccountOfDevice() != nil {
				walletAddress(body)
				return
			}
			// N1: the history commands are not answered not_ready (retired for them): at G0 they answer their kind code, or no_key
			if gate == .g0, historyParkCommands.contains(type), BeamioNativeKeySnapshot.current()?.unreadable == true {
				answerHistoryG0(body, command: type, deliver: answer)
				return
			}
			if gate == .g0, BeamioNativeKeySnapshot.current()?.unreadable == true, gateRefusal(type: type, gate: gate) == "no_key" {
				unreadableNotReadyAck(body, deliver: answer)
				return
			}
			if gate == .g0, type == "identityPublic" {
				if let event = identityPublicNoKeyAnswer(body) { answer(event) }
				return
			}
			if let refusal = gateRefusal(type: type, gate: gate) {
				refuse(refusal)
				return
			}
			// the SDK keeps no application-level lock and no UI-lock rule: a valid command of the trusted UI is not refused `locked` and not
			// held back by a UI lock or by "never unlocked in this cold start". The one real state left is that the account's passcode record has no
			// bundle in memory (the passcode was not provided): nothing that needs the key can succeed, and the answer says so, as `not_ready` with the reason
			// `passcode_not_provided` (retryable once the UI provides the passcode), never as `locked` or no key. A record that cannot be read at all is
			// `unknown` in `appState` and is reported by the command's own check.
			if gate == .g2, !historyParkCommands.contains(type), let account = recordAccount(), BeamioPasscodeSession.shared.appState(eoa: account) == .locked {
				refuse("not_ready", reason: "passcode_not_provided")
				return
			}
			// at G2 the family commands answer not_ready, once, when the key record exists and cannot be read (before the parameters).
			if gate == .g2, storageLockedFamilies.contains(type), let account = recordAccount(),
			   BeamioNativeWallet.keyStore.keyRecordState(eoa: account) == .unreadable {
				refuse("not_ready")
				return
			}
			// at G2 a storage-derived Locked answers historyRead with a valid empty array. Other local-history APIs
			// retain their typed not_ready result; no data is read before this storage check.
			// data and before the parameters. The page reads `source`, not `ok`.
			if gate == .g2, type == "historyListConversations", let account = recordAccount(),
			   BeamioNativeWallet.keyStore.keyRecordState(eoa: account) == .unreadable {
				if let echo = BeamioChatRouteRegister.reqIdEcho(body["reqId"]) {
					answer(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: ["source": "not_ready"], error: nil))
				}
				return
			}
			// init no longer compares the requested account. A stored record that cannot be read answers not_ready at G2 (storage-derived Locked).
			if type == "init", gate == .g2, let account = recordAccount(), BeamioNativeWallet.storageDerivedLocked(eoa: account) {
				refuse("not_ready")
				return
			}
		}
		switch type {
		case "hello":
			// the first moment of a start: an owed erase of a temporary key is tried again (r2x s3)
			BeamioPGPIdentityCreate.retryCleanupAtStart()
			// Protocol v1: version + capabilities (see BeamioConetChatProtocol).
			ack(body["reqId"] as? Int ?? 0, ok: true, result: BeamioConetChatProtocol.helloResult())
		case "init":
			BeamioOpenPgpHost.shared.prewarm()
			BeamioPGPIdentityCreate.retryCleanupAtStart()
			handleInit(body, capabilities: BeamioConetChatProtocol.capabilities)
		case "setRoutes":
			handleSetRoutes(body)
		case "setNodes":
			handleSetNodes(body)
		case "nodesResponse":
			break
		case "send":
			handleSend(body)
		case "sendGroup":
			handleSendGroup(body)
		case "issueGroupRoster":
			handleIssueGroupRoster(body)
		case "issueGroupTombstone":
			handleIssueGroupTombstone(body)
		case "queryPresence":
			handleQueryPresence(body)
		case "queryNativeWake":
			handleQueryNativeWake(body)
		case "historyLoad":
			handleHistoryLoad(body)
		case "historyRead":
			handleHistoryRead(body)
		case "historyAppend":
			handleHistoryAppend(body)
		case "historyOpenConversation":
			handleHistoryOpenConversation(body)
		case "historyListConversations":
			handleHistoryListConversations(body)
		case "historyLoadOlder":
			handleHistoryLoadOlder(body)
		case "historyReportLayout":
			handleHistoryReportLayout(body)
		case "historyClearCache":
			handleHistoryClearCache(body)
		case "historyFullSync":
			handleHistoryFullSync(body)
		case "historyImportBatch":
			handleHistoryImportBatch(body)
		case "historyVerifyImport":
			handleHistoryVerifyImport(body)
		case "mailboxCommand":
			handleMailboxCommand(body)
		case "ownMailboxCommand":
			handleOwnMailboxCommand(body)
		case "voiceFrame":
			handleVoiceFrame(body)
		case "voiceListen":
			handleVoiceListen(body)
		case "voiceUnlisten":
			handleVoiceUnlisten(body)
		case "pause":
			DispatchQueue.main.async { requestPause() }
		case "ackInbound":
			handleAckInbound(body)
		case "resume":
			DispatchQueue.main.async {
				// The shell reported the app in the background: the page (or a
				// wake event it got) does not reopen the listen there.
				guard BeamioListenPolicy.pageResumeApplies(
					lifecycleKnown: lifecycleKnown,
					inForeground: appInForeground,
					callInProgress: keepListenWhile?() == true
				) else {
					NSLog("[BeamioConetChat] page resume ignored: app in the background")
					return
				}
				pauseOwed = false
				resumeListen()
			}
		case "destroy":
			destroy()
		case "clearIdentity":
			clearIdentity(reqId: body["reqId"] as? Int ?? -1)
		case "walletTransferOnce", "walletTransferSwitched", "walletTransferStatus":
			// X-21 is retired (spec): not_supported, no state change, no bytes.
			x21Retired(body)
		case "nativeAccountCreateOpen":
			nativeAccountCreateOpen(body)
		case "nativeRecoveryOpen":
			nativeRecoveryOpen(body)
		case ChatImageUpload.name, ChatFileUpload.name:
			guard let doc = imageDocument, let account = probeOwner?.account, probeCurrent() else {
				refuse("not_ready"); return
			}
			doc.process(body,account:account,current:probeCurrent,sign:{
				guard probeCurrent() else {throw ChatImageUpload.Failure.stale}
				let signed:Result<String,BeamioNativeWallet.Failure> = BeamioNativeWallet.withAccountKey(eoa:account) { key in
					guard probeCurrent() else {return nil}
					return BeamioNativeEthSigner.signEip191(privateKey:key,message:account)
				}
				guard case .success(let signature)=signed,probeCurrent() else {throw ChatImageUpload.Failure.failed}
				return signature
			},reply:{ result in
				answer(BeamioChatRouteRegister.ackEnvelope(reqId:echo,result:result,error:result == nil ? "not_ready":nil))
			})
		case "mailboxProbeSign":
			guard let account = probeOwner?.account, probeCurrent() else {
				refuse("not_ready")
				return
			}
			answer(MailboxProbe.reply(body, id: echo, account: account, current: probeCurrent) { message in
				// The existing wallet gate validates the stored key against the account
				// and wipes it after use. Check the lease again after the store read.
				let signed: Result<String, BeamioNativeWallet.Failure> = BeamioNativeWallet.withAccountKey(eoa: account) { key in
					guard probeCurrent() else { return nil }
					return BeamioNativeEthSigner.signEip191(privateKey: key, message: message)
				}
				guard case .success(let signature) = signed else { return nil }
				return signature
			})
		case "nativeIdentityCheck":
			// 2.6, v41 s45.5: judged by the gate like any other command (locked answers `locked`), then a yes or no
			BeamioShellPasscodeCommands.handle(body) { answer($0) }
		case "walletStatus":
			walletStatus(body)
		case "walletAddress":
			walletAddress(body)
		// `walletCredential` is not in the command table. The handler is kept for
		// the tests of W-L5 and W-L6, and is not reachable from the bridge.
		case "gossipSign":
			gossipSign(body)
		case "pgpDecryptInbound":
			pgpDecryptInbound(body)
		case "pgpMigrate":
			pgpMigrateCommand(body, environment: dependencies.pgpMigration)
		case "pgpUpgradeRetry":
			pgpUpgradeRetry(body)
		case "historyDeleteMessage":
			historyDeleteMessage(body)
		case "historyDeleteConversation":
			historyDeleteConversation(body)
		case _ where BeamioPGPRestoreCommands.names.contains(type):
			pgpRestoreCommand(body, type: type, emit: isRestoreRequest ? restoreReply : emit,
			                  requestOwner: restoreOwner)
		case "accountCleanupOld":
			accountCleanupOld(body)
		case "accountCreateRegister":
			accountCreateRegister(body)
		case "provisionIdentity":
			provisionIdentity(body)
		case "identityPublic":
			identityPublic(body)
		case "deriveSubkeys":
			deriveSubkeys(body)
		case "ephemeralSign":
			ephemeralSign(body)
		case "voiceEphemeralRegister":
			voiceEphemeralRegister(body)
		case "voiceEphemeralSeal":
			voiceEphemeralSeal(body)
		case "voiceEphemeralPrepare":
			voiceEphemeralPrepare(body)
		case "voiceEphemeralForget":
			voiceEphemeralForget(body)
		case _ where BeamioNotFrozenCommands.names.contains(type):
			// Stubs for commands whose spec or registry is not frozen. Gate first, then refusal.
			ack(body["reqId"] as? Int ?? -1, ok: false, error: BeamioNotFrozenCommands.refusal(type: type, body: body))
		default:
			NSLog("[BeamioConetChat] unknown command %@", type)
			// Protocol v1: a command that expects an answer gets one.
			if let reqId = body["reqId"] as? Int, reqId > 0 {
				ack(reqId, ok: false, error: "unknown_command")
			}
		}
	}

	// MARK: - Init / routes / nodes


	/// The nodes already stored in the Keychain for this account: the account's record, else the device roster.
	private static func keychainSiNodes(owner: String) -> [Node] {
		let record = BeamioChatPgpKeychain.load(eoa: owner)?.siNodes ?? []
		let roster = record.isEmpty ? BeamioChatPgpKeychain.loadSiNodes() : record
		return roster.map { Node(ip: $0.ip, domain: $0.domain, region: $0.region, armoredPublicKey: $0.armoredPublicKey) }
	}

	/// `init`. The hello list is the shipped list (`BeamioConetChatProtocol.capabilities`). A test runs the capability
	/// branch with another list through `testHandleInit`.
	private static func handleInit(_ body: [String: Any], capabilities: [String]) {
		let reqId = body["reqId"] as? Int ?? 0
		let initStarted = Date()
		initStageLog(reqId, "start", "entered")
		guard let payload = body["payload"] as? [String: Any] else {
			initStageLog(reqId, "payload", "exit=missing_payload")
			initAnswerLog(reqId, ok: false, code: "missing_payload", since: initStarted)
			ack(reqId, ok: false, error: "missing_payload")
			return
		}
		// With identity.native-keys.v1 declared (spec), `init` is checked like `provisionIdentity`: a
		// private-key field anywhere is refused, and the public identity must sit under payload.identity. Without the
		// capability the legacy payload is kept and the native side behaves as before.
		// S-1 (spec, T-144): no bridge command takes a private key, with or without the capability. Refused before
		// anything else reads the payload. The field name is logged; the value never is.
		if let field = identityForbiddenField(in: payload) {
			NSLog("[BeamioConetChat] init refused: a private key field came over the bridge")
			initStageLog(reqId, "forbiddenField", "exit=key_over_bridge_refused")
			initAnswerLog(reqId, ok: false, code: "key_over_bridge_refused", since: initStarted)
			ackFailure(reqId, error: "key_over_bridge_refused", extra: ["field": field])
			return
		}
		// the account of this init is this run's account, accepted from the page's pwaWalletSync. The request's identity
		// does not name it. Empty only when the run's account was dropped after the gate (then the init is not_ready).
		let sessionAccount = BeamioNativeAccountPointer.runAccount()
		guard !sessionAccount.isEmpty else {
			initStageLog(reqId, "sessionAccount", "exit=not_ready")
			initAnswerLog(reqId, ok: false, code: "not_ready", since: initStarted)
			ack(reqId, ok: false, error: "not_ready")
			return
		}
		var capabilityAccount: String?
		if capabilities.contains(identityNativeKeysCapability) {
			let outcome = identityProvisionOutcome(
				payload: payload, route: .initNested, readyFor: { _ in false }, capabilities: capabilities, sessionAccount: sessionAccount
			)
			if outcome["ok"] as? Bool != true {
				let error = outcome["error"] as? String ?? "error"
				initStageLog(reqId, "identityProvision", "exit=\(error)")
				if error == "key_over_bridge_refused" {
					NSLog("[BeamioConetChat] init refused: a private key field came over the bridge")
				}
				initAnswerLog(reqId, ok: false, code: error, since: initStarted)
				ackFailure(reqId, error: error, extra: outcome.filter { $0.key == "field" })
				return
			}
			capabilityAccount = (outcome["eoa"] as? String) ?? ""
			initStageLog(reqId, "identityProvision", "result=ok")
		}
		let idEoa = sessionAccount
		// at G2 an init for the session's own account is idempotent. It answers the ready event once and
		// changes nothing: no key is read, no session is replaced and no listen is restarted. As finishInit does, it then
		// announces the current inbound generation: a reloaded page waits for that event before it sends.
		if let running = currentSession(), running.ready, !idEoa.isEmpty, running.eoa == idEoa {
			initStageLog(reqId, "idempotentReady", "exit=ready")
			initAnswerLog(reqId, ok: true, code: "ok", since: initStarted)
			emitEvent(["type": "ready", "reqId": reqId, "result": readyResult()])
			announceInboundGeneration()
			return
		}
		// ready = true only when the native store holds this account's key and it derives the account (read-back). Refused before any
		// session is replaced. The record state decides the error: absent is no_key, unreadable is not_ready.:
		// `record_mismatch` is not an init answer (it belongs to the retired X-21 path). A stored key that derives another address for an account
		// whose EOA matches is not_ready: nothing is written, deleted or transferred, the gate stays G1, and a diagnostic line is logged without
		// any key, armor or passphrase.
		// Y.163 第 4 至 8 項: several native keys and no account pointer are chosen silently here, the first by creation time, and the pointer is
		// written and read back. A choice that cannot be decided is not_ready, unreadable; nothing is written, deleted or created.
		// Seventh item (project 2026-12-04): the unreadable exit carries its category in `reason` (a code only). walletStatus answers the same wallet as unreadable.
		// init no longer chooses the account silently or writes the pointer. The silent selection is not run here.
		if let account = capabilityAccount {
			let keyCheckDetail = identityKeyCheckWithReason(eoa: account)
			let keyCheck = keyCheckDetail.check
			initStageLog(reqId, "keyCheck", "result=\(keyCheck)")
			switch keyCheck {
			case .ready: break
			case .absent:
				initStageLog(reqId, "keyCheck", "exit=no_key")
				initAnswerLog(reqId, ok: false, code: "no_key", since: initStarted)
				ackFailure(reqId, error: "no_key"); return
			case .unreadable:
				initStageLog(reqId, "keyCheck", "exit=not_ready")
				initAnswerLog(reqId, ok: false, code: "not_ready", since: initStarted)
				// method Y: the account behind a v3 envelope needs its passcode (the page sends it with the envelope); this is not a damaged record
				if BeamioCipherUnlock.cipherAccount(store: BeamioNativeWallet.keyStore) == account.lowercased(), !BeamioCipherUnlock.isUnlocked(eoa: account) {
					ackFailure(reqId, error: "not_ready", extra: ["reason": "passcode_not_provided"]); return
				}
				ackFailure(reqId, error: "not_ready", extra: ["reason": keyCheckDetail.reason ?? "unclassified"]); return
			case .mismatch:
				NSLog("[BeamioConetChat] init: the stored key does not derive the account; nothing changed, the gate stays G1")
				initStageLog(reqId, "keyCheck", "exit=not_ready")
				initAnswerLog(reqId, ok: false, code: "not_ready", since: initStarted)
				ackFailure(reqId, error: "not_ready")
				return
			}
		}
		// and, at G1, after the account checks above and before anything else:
		// - a `nodes` value that is not a list of node objects (null, a string, a string list) is bad_request;
		// - an empty list is nodes_unavailable, with no Keychain fallback;
		// - a missing key falls back to the nodes stored in the Keychain; with none stored it is nodes_unavailable.
		// No ready and no session change in any refusal.
		if !(currentSession()?.ready ?? false) {
			if payload.keys.contains("nodes") {
				guard let suppliedList = payload["nodes"] as? [[String: Any]] else {
					initStageLog(reqId, "nodesCheck", "exit=bad_request source=supplied")
					initAnswerLog(reqId, ok: false, code: "bad_request", since: initStarted)
					ackFailure(reqId, error: "bad_request")
					return
				}
				if suppliedList.isEmpty {
					initStageLog(reqId, "nodesCheck", "exit=nodes_unavailable source=supplied count=0")
					initAnswerLog(reqId, ok: false, code: "nodes_unavailable", since: initStarted)
					ackFailure(reqId, error: "nodes_unavailable")
					return
				}
				initStageLog(reqId, "nodesCheck", "result=ok source=supplied count=\(suppliedList.count)")
			} else {
				let owner = idEoa.isEmpty ? BeamioNativeAccountPointer.get() : idEoa
				let keychainNodes = keychainSiNodes(owner: owner)
				if keychainNodes.isEmpty {
					initStageLog(reqId, "nodesCheck", "exit=nodes_unavailable source=keychain count=0")
					initAnswerLog(reqId, ok: false, code: "nodes_unavailable", since: initStarted)
					ackFailure(reqId, error: "nodes_unavailable")
					return
				}
				initStageLog(reqId, "nodesCheck", "result=ok source=keychain count=\(keychainNodes.count)")
			}
		}
		// A listen started without the page (VoIP push) for this wallet: the page
		// takes it over as it is. No reconnect; the messages it holds unconfirmed
		// are handed to the page below.
		let seen = currentSession()
		let attachCandidate = seen != nil && !idEoa.isEmpty && seen?.eoa == idEoa && listen.isRunning()
		let s: Session
		// The attach decision above read the session without the lock. It is checked again under the lock: if the session was replaced, destroyed
		// or its listen stopped in between, this init does not attach to a session that is no longer the current one; it takes the replace path.
		lock.lock()
		let running = session?.destroyed == false ? session : nil
		// The final decision: every later step of this init (finishInit, the route check) uses `attach`, never the candidate above.
		let attach = attachCandidate && seen != nil && running === seen && listen.isRunning()
		if attach, let running {
			lock.unlock()
			s = running
		} else {
			listen.stop()
			session?.history?.destroy()
			session?.history = nil
			session?.localStore?.lock()
			s = Session()
			s.eoa = sessionAccount
			BeamioVoiceEphemeral.clearAll()
			// A retained call survives a re-init of the same account. Android clears the call stage only on an account change
			// (VoiceV4CallStage.clear at BeamioConetChatModule.kt:889). Account isolation (isolateSession) clears it as well. After a destroy
			// (lock) the previous account is the one destroyed last, so a same-account init keeps the retained calls.
			if callStageClearOnInit(runningEoa: running?.eoa, nextEoa: idEoa) { BeamioVoiceV4CallStage.clear() }
			session = s
			lock.unlock()
			// replaced first, then the old session's waits end: a request in between is served by the new session, not the old one
			if let running { endHistoryWaits(forReplaced: running) }
		}
		DispatchQueue.main.async { pauseOwed = false }

		// the request's public key, route and mailbox are not adopted. The record of this account is read below.
		// The PGP record of the account this identity names; before an EOA is known, the native account pointer's.
		let pgpOwner = s.eoa.isEmpty ? BeamioNativeAccountPointer.get() : normalizeAddress(s.eoa)
		if !attach, s.ownRouteArmoredPublicKey.isEmpty {
			if let kc = BeamioChatPgpKeychain.load(eoa: pgpOwner) {
				if s.pgpPublicKeyArmored.isEmpty { s.pgpPublicKeyArmored = kc.publicKeyArmor }
				if s.ownRouteArmoredPublicKey.isEmpty { s.ownRouteArmoredPublicKey = kc.routePublicKeyArmor }
				if s.mailboxIp.isEmpty { s.mailboxIp = kc.mailboxIp }
				if s.eoa.isEmpty { s.eoa = normalizeAddress(kc.eoa) }
			}
		}
		// a `pwaWalletSync` that accepted another account while this init ran ends it as not_ready; the other account's data is not entered.
		guard BeamioNativeAccountPointer.runAccount() == sessionAccount else {
			initStageLog(reqId, "enterIdentity", "exit=not_ready reason=account_changed")
			initAnswerLog(reqId, ok: false, code: "not_ready", since: initStarted)
			ack(reqId, ok: false, error: "not_ready")
			return
		}
		// (1): the account is entered first. A switch that cannot clear the old inbox closes the chat module for this account.
		if !enterIdentity(s.eoa) {
			initStageLog(reqId, "enterIdentity", "exit=clear_failed")
			initAnswerLog(reqId, ok: false, code: "clear_failed", since: initStarted)
			ack(reqId, ok: false, error: "clear_failed")
			return
		}
		// (6): an isolated inbox row is reported with its error code; the inbox keeps running.
		for code in BeamioConetChatInboxStore.quarantineCodes() {
			emitEvent(["type": "event:log", "level": "warn", "message": "inbox row isolated: \(code)"])
		}
		s.conetRpcUrl = String(payload["conetRpcUrl"] as? String ?? s.conetRpcUrl)
		s.ipfsBaseUrl = String(payload["ipfsBaseUrl"] as? String ?? s.ipfsBaseUrl)
		s.ipfsWriteBaseUrl = String(payload["ipfsWriteBaseUrl"] as? String ?? "")
		s.apiBaseUrl = resolvedApiBaseUrl(payload: payload, current: s.apiBaseUrl)
		s.chatIndexRegistryAddress = String(payload["chatIndexRegistryAddress"] as? String ?? s.chatIndexRegistryAddress)
		// only the page's own init declaration decides. Neither the attach nor the earlier state does.
		s.deferAck = (payload["deferAck"] as? Bool) == true
		if let cid = payload["chainId"] as? Int { s.chainId = cid }
		else if let cid = payload["chainId"] as? NSNumber { s.chainId = cid.intValue }

		// (option B(1)): the AddressPGP source comes from this init payload, and only a usable configuration is set.
		configureAddressPGPChain(from: payload)
		// (option B(2)): an empty node list is "not provided", and it never replaces a list the session already has.
		let suppliedNodes = (payload["nodes"] as? [[String: Any]]).map { parseNodes($0) } ?? []
		s.nodes = resolvedNodes(supplied: suppliedNodes, current: s.nodes) {
			keychainSiNodes(owner: pgpOwner)
		}
		// delivery receipts: init takes no routes; the page sends them with setRoutes after init. A rebuild starts empty.
		s.clearReceiptState()

		guard !s.eoa.isEmpty else {
			initStageLog(reqId, "identity", "exit=missing_identity")
			initAnswerLog(reqId, ok: false, code: "missing_identity", since: initStarted)
			ack(reqId, ok: false, error: "missing_identity")
			return
		}
		// The node list from the page is never written to the verified table: selection reads only the chain-verified rows.
		persistEntryKeys(s.nodes)

		// r3: the wallet key is read from the native store only. Without it the library stays locked. S-1:
		// the X-21 one-time transfer is retired, so no request is opened and no key is asked for over the bridge.
		// 10633 key-level check: a native key that is not the page copy's account is refused here. No signer, no pointer, nothing created,
		// deleted or changed. The page gets the native recovery answer.
		if let refusal = BeamioNativeWallet.sessionStartRefusalWithReason(eoa: s.eoa, place: "session start") {
			initStageLog(reqId, "sessionStart", "exit=\(refusal.code) reason=\(refusal.reason)")
			BeamioConetChatSignBroker.clearSigner()
			initAnswerLog(reqId, ok: false, code: refusal.code, since: initStarted)
			// the reason is named for a not_ready refusal only: a mismatch (needs_native_recovery) keeps its answer unchanged
			ack(reqId, ok: false, error: refusal.code, reason: refusal.code == "not_ready" ? refusal.reason : nil)
			return
		}
		initStageLog(reqId, "sessionStart", "result=pass")
		BeamioConetChatSignBroker.setSignerEoa(s.eoa)
		// Y.163 第 32 項 行 9: keyPresent is true when and only when a valid mnemonic of this account exists. A private-key record alone is not present.
		let keyPresent = BeamioConetChatSignBroker.keyStore.mnemonicAccountState(owner: s.eoa) == .valid
		initStageLog(reqId, "keyPresent", "result=\(keyPresent)")
		if keyPresent {
			// init writes the pointer only when it is empty, the native enumeration holds exactly one valid key, and that key is the init EOA.
			// init does not write the persistent pointer; only pwaWalletSync does.
		} else {
			emitEvent(["type": "event:log", "level": "warn", "message": "wallet key missing: library stays locked"])
		}
		let ensureStarted = Date()
		initStageLog(reqId, "ensureReady", "phase=start")
		BeamioOpenPgpHost.shared.ensureReady { ok in
			let elapsedMs = Int(Date().timeIntervalSince(ensureStarted) * 1000)
			guard ok else {
				initStageLog(reqId, "ensureReady", "phase=failed elapsedMs=\(elapsedMs) exit=openpgp_not_ready")
				// The session is not ready, so the signer must not count as this account: nativeGate says G1.
				if let cur = currentSession(), !cur.ready { BeamioConetChatSignBroker.clearSigner() }
				initAnswerLog(reqId, ok: false, code: "openpgp_not_ready", since: initStarted)
				ack(reqId, ok: false, error: "openpgp_not_ready")
				return
			}
			initStageLog(reqId, "ensureReady", "phase=ok elapsedMs=\(elapsedMs)")
			finishInit(reqId: reqId, session: s, attach: attach, since: initStarted)
		}
	}


	/// The launch id of this process: random, made once on first use. It ties the ack lines of one launch together. It carries no device or account value.
	static let initLaunchId: String = String(UUID().uuidString.prefix(8))

	/// The detail of the init ack line: `ok=<bool> code=<code> elapsedMs=<n>` (the stage name is `ack`; `launch=` follows every stage line).
	static func initAckDetail(ok: Bool, code: String, elapsedMs: Int) -> String {
		"ok=\(ok) code=\(code) elapsedMs=\(elapsedMs)"
	}

	/// The one ack line of an init request, logged where its answer is sent. The elapsed time runs from the start of init.
	static func initAnswerLog(_ reqId: Int, ok: Bool, code: String, since: Date) {
		initStageLog(reqId, "ack", initAckDetail(ok: ok, code: code, elapsedMs: Int(Date().timeIntervalSince(since) * 1000)))
	}

	/// init diagnostics (真机取证). One line per stage: the reqId, the stage name and a code. The NSLog line goes to the system log.
	/// Never an address, a key, a phrase or a record: the detail is a reason code or a count.
	static func initStageLog(_ reqId: Int, _ stage: String, _ detail: String) {
		NSLog("[BeamioConetChatInit] reqId=%ld stage=%@ %@ launch=%@", reqId, stage, detail, initLaunchId)
	}

	/// A timestamped line: an ISO 8601 time with fractional seconds, then the NSLog text. Built from a reqId, a stage name and a code or a count only.
	static func initStageLine(_ reqId: Int, _ stage: String, _ detail: String, at date: Date) -> String {
		let formatter = ISO8601DateFormatter()
		formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
		return "\(formatter.string(from: date)) [BeamioConetChatInit] reqId=\(reqId) stage=\(stage) \(detail) launch=\(initLaunchId)"
	}

	/// The `ready` answer of `init`: the page reads it from the event.
	static func readyResult() -> [String: Any] {
		["historyApi": 2, "localApi": 1,
		 "capabilities": ["history.local.v1", "history.page.v1", "layout.cache.v1", "media.manifest.v1", "history.import.v1"]]
	}

	private static func finishInit(reqId: Int, session s: Session, attach: Bool, since: Date) {
		initStageLog(reqId, "finishInit", "phase=start attach=\(attach)")
		do {
 // (addendum-4): the history store is shared with the no-page start. An attached session keeps its prepared store (P-D); otherwise it is rebuilt.
			if !(attach && s.history != nil) {
				s.history?.destroy()
				s.history = nil
				s.localStore?.lock()
				buildHistoryStore(session: s)
			}
			// Listen first: it must not wait on the (sign-dependent) history key derivation.
			// `historyApi: 2` = streamed `event:historyBuffer`, array `historyRead`, sendId-idempotent append.
			// `localApi: 1` = historyOpenConversation / LoadOlder / ReportLayout / ClearCache / FullSync.
			s.ready = true
			drainHistoryWaits()
			initAnswerLog(reqId, ok: true, code: "ok", since: since)
			emitEvent(["type": "ready", "reqId": reqId, "result": readyResult()])
			initStageLog(reqId, "ready", "emitted=true attach=\(attach)")
			// the account is unlocked and ready: a first identity is made and registered in the background when the chain shows none
			BeamioFirstIdentityScheduler.kick(eoa: s.eoa, token: s.token)
			announceInboundGeneration()
			if attach {
				s.pendingLock.lock()
				let pending = s.pendingAcks
				s.pendingLock.unlock()
				NSLog("[BeamioConetChat] page attached to the running listen pending=%d", pending.count)
				if listen.isListening() {
					emitEvent(["type": "event:status", "payload": ["status": "listening", "detail": "attached"]])
				} else {
					resumeListen()
				}
				checkOwnRoute(session: s, reason: "page attach")
				for (hash, p) in pending {
					emitEvent([
						"type": "event:message",
						"payload": ["line": p.plaintext, "from": p.from, "armorHash": hash, "viaDomain": "", "plain": false],
					])
				}
				settleReceiptsForOldPage(s)
			} else {
				startListen(session: s)
			}
			// only a page that calls ackInbound (deferAck) has unconfirmed messages to get again on attach.
			if s.deferAck { replayInbox(session: s) }
 // The prepare runs beside the PGP run: it needs the wallet's history key, not the PGP identity.
			prepareHistory(session: s)
		}
	}

	/// Unlocks the local library with the history master (spec 6.4). Logs only the outcome code.
	private static func unlockLocalLibrary(session s: Session) {
		guard let local = s.localStore else { return }
 // accountKey = eoa + ":" + workspace; iOS uses the `default` workspace (spec).
		let eoa = s.eoa.lowercased()
		// R_db comes from the wallet key already held in the keychain (existing path, no new bridge parameter).
		// The private key is only used inside this call and zeroed afterwards.
		guard let root = BeamioChatWalletBoundary.localRoot(eoa: eoa, store: BeamioConetChatSignBroker.keyStore) else {
			emitEvent(["type": "event:log", "level": "warn", "message": "local library locked: no_key"])
			return
		}
		do {
			try local.unlock(accountKey: eoa + ":default", localRoot: root)
		} catch {
			emitEvent(["type": "event:log", "level": "warn", "message": "local library locked: \(error)"])
		}
	}

	// MARK: - No-page start (VoIP push)

	/// Open the mailbox listen from the stored identity, without the page: a
	/// VoIP push woke the app. Messages go to `nativeObserver` and stay
	/// unconfirmed (no mailbox ACK) until the page starts and stores them. An
	/// existing session is only resumed. Returns false when no stored identity
	/// can listen (no wallet key, PGP key, route key or roster).
	@discardableResult
	public static func startFromStore(reason: String) -> Bool {
		let started = startFromStoreAttempt(reason: reason)
		if started { drainHistoryWaits() } else { endHistorySessionWaits() }
		return started
	}

	private static func startFromStoreAttempt(reason: String) -> Bool {
		// under a storage-derived Locked, no page-less listen is started or resumed.
		if BeamioNativeWallet.storageDerivedLocked(eoa: BeamioNativeAccountPointer.get()) { return false }
		let pointer = normalizeAddress(BeamioNativeAccountPointer.get())
		if let existing = currentSession() {
			if BeamioNativeWallet.storageDerivedLocked(eoa: existing.eoa) { return false }
 // CS-1 (protocol 2, addendum-4): the session of another account is never resumed. The account pointer names the account to start,
			// and the switch takes the same path as init's account change (the old listen and history stop, the new account is entered).
			if !pointer.isEmpty, existing.eoa.lowercased() != pointer.lowercased() {
				NSLog("[BeamioConetChat] account switch for a no-page start (%@)", reason)
				return startNoPageSession(reason: reason, account: pointer, replacing: existing)
			}
			resumeSession(existing, reason: reason)
			return true
		}
		return startNoPageSession(reason: reason, account: pointer, replacing: nil)
	}

	/// The reuse of a session of this account (no account change). A session without a route takes the PGP record once the first-identity run
	/// has made it, and the listen is resumed only when it can listen: a route and a roster.
	private static func resumeSession(_ existing: Session, reason: String) {
		if existing.ownRouteArmoredPublicKey.isEmpty {
			adoptFirstIdentityRecord(eoa: existing.eoa, isCurrent: { currentSession() === existing })
		}
		if existing.nodes.isEmpty { existing.nodes = keychainSiNodes(owner: existing.eoa) }
		guard !existing.ownRouteArmoredPublicKey.isEmpty, !existing.nodes.isEmpty else {
			NSLog("[BeamioConetChat] listen waits for the own route or the roster (%@)", reason)
			return
		}
		if listen.isListening() && !listenConnected {
			// Reconnecting (the app was suspended): retry now instead of
			// waiting out the backoff.
			NSLog("[BeamioConetChat] listen not connected; retrying now for %@", reason)
			startListen(session: existing)
		} else if !listen.isListening() {
			NSLog("[BeamioConetChat] listen resumed for %@", reason)
			DispatchQueue.main.async {
				pauseOwed = true
				postIdleCheck()
			}
			let resumeGeneration = BeamioInboxIO.generation
			listen.resume(
				session: existing,
				onStatus: { status, detail in emitStatus(status, detail) },
				onInbound: listenInbound(for: existing, generation: resumeGeneration)
			)
		}
	}

	/// Whether a non-attach init clears the retained voice calls. Only a previous account that differs from the account being initialised does
	/// (Android `running != null && running.eoa != idEoa`, BeamioConetChatModule.kt:889). A same-account re-init keeps the retained calls.
	static func initClearsCallStage(previousEoa: String?, nextEoa: String) -> Bool {
		guard let previousEoa else { return false }
		return previousEoa.lowercased() != nextEoa.lowercased()
	}

	/// The account of the last `destroy` (lock). It is kept in memory only, so that an init after a lock compares with the account that was locked.
	private static let destroyedEoaLock = NSLock()
	private static var lastDestroyedEoa: String?

	/// Whether an init clears the retained calls: against the running account, or against the account of the last destroy when no session runs.
	static func callStageClearOnInit(runningEoa: String?, nextEoa: String) -> Bool {
		destroyedEoaLock.lock()
		let last = lastDestroyedEoa
		destroyedEoaLock.unlock()
		return initClearsCallStage(previousEoa: runningEoa ?? last, nextEoa: nextEoa)
	}

	/// Stops the session of another account (CS-1): its listen, its history and local store, and the voice of the old account. The process
	/// session is cleared, so nothing of that account keeps running.
	private static func isolateSession(_ old: Session) {
		lock.lock()
		listen.stop()
		old.history?.destroy()
		old.history = nil
		old.localStore?.lock()
		BeamioVoiceEphemeral.clearAll()
		BeamioVoiceV4CallStage.clear()
		session = nil
		lock.unlock()
		endHistoryWaits(forReplaced: old)
	}

	/// A session started without a page, from the stored wallet of `account` (addendum-4,,). A missing PGP record does not end the
	/// start (protocol 3): the first-identity run makes or restores it, the history opens in parallel, and the listen starts once the session has its
	/// route and a roster. `old` is the session of another account that this start replaces.
	private static func startNoPageSession(reason: String, account rawAccount: String, replacing old: Session?) -> Bool {
		let account = normalizeAddress(rawAccount)
		// F-A (CS-1): the old account stops before any refusal below. A pointer that moved to an account without a usable wallet, or to a
		// refused one, must not leave the old account's session and listen running.
		if let old { isolateSession(old) }
		guard !account.isEmpty, BeamioChatWalletKeychain.hasKey(eoa: account, store: BeamioConetChatSignBroker.keyStore) else {
			NSLog("[BeamioConetChat] no stored wallet for a no-page start (%@)", reason)
			if old != nil { BeamioConetChatSignBroker.clearSigner() }
			return false
		}
		if BeamioNativeWallet.sessionStartRefusal(eoa: account, place: "no-page listen") != nil {
			// A refused listen leaves no signer behind from an earlier session.
			BeamioConetChatSignBroker.clearSigner()
			return false
		}
		return openNoPageSession(reason: reason, account: account)
	}

	/// The session of a no-page start after its checks, shared by the stored start and the held-key start: the signer, the PGP record, the identity,
	/// the history and the listen. Nothing is written here.
	static func openNoPageSession(reason: String, account: String) -> Bool {
		restoreAddressPGPChainIfNeeded()
		BeamioConetChatSignBroker.setSignerEoa(account)
		guard enterIdentity(account) else { return false }
		let s = Session()
		s.eoa = account
		if let pgp = BeamioChatPgpKeychain.load(eoa: account), pgp.hasUserPrivate {
			s.pgpPublicKeyArmored = pgp.publicKeyArmor
			if pgp.routePublicKeyArmor.contains("BEGIN PGP PUBLIC KEY") { s.ownRouteArmoredPublicKey = pgp.routePublicKeyArmor }
			s.mailboxIp = pgp.mailboxIp
		}
		s.nodes = keychainSiNodes(owner: account)
		// No page runs on this path, so no init declares anything here. A frame that no page displayed gets no receipt at display:
		// receipts wait for a page's ackInbound (deferAck). A page's init replaces this value.
		s.deferAck = true
		s.noPageWalletReady = true
		lock.lock()
		if let existing = session {
			lock.unlock()
			// A session that is already there is a success only for the same account. One that belongs to another account (installed by a start
			// that ran in between) is not this account's session: the caller is told it did not start.
			return normalizeAddress(existing.eoa) == normalizeAddress(account)
		}
		session = s
		lock.unlock()
		NSLog("[BeamioConetChat] no-page session starting (%@)", reason)
		buildHistoryStore(session: s)
		prepareHistory(session: s)
		BeamioFirstIdentityScheduler.kick(eoa: account, token: s.token)
		BeamioOpenPgpHost.shared.ensureReady { ok in
			guard currentSession() === s else { return }
			if ok {
				startListen(session: s)
			} else {
				// The warm-up failed: this start withdraws its own session (only if it is still the current one), so a later start can build a new
				// one instead of finding this half-built session and returning at once.
				withdrawFailedNoPageSession(s)
			}
		}
		DispatchQueue.main.async {
			pauseOwed = true
			postIdleCheck()
		}
		return true
	}

	/// Removes the session of a no-page start whose warm-up failed. Only that session: if it is no longer the current one, nothing is touched.
	private static func withdrawFailedNoPageSession(_ s: Session) {
		lock.lock()
		guard session === s, !s.destroyed else { lock.unlock(); return }
		s.history?.destroy()
		s.history = nil
		s.localStore?.lock()
		session = nil
		lock.unlock()
		NSLog("[BeamioConetChat] no-page session withdrawn: warm-up failed")
		endHistoryWaits(forReplaced: s)
	}

	/// The session start from a phrase that a sync has just opened in memory. The key is the one the session holds
	/// (`BeamioCipherUnlock`), so the stored records are not read: no key-record check, no pointer check, no refusal from the device state. A write that
	/// failed does not stop it. This start writes nothing. The result does not change the sync answer.
	/// `openSession` starts the account's session. `BeamioPwaWalletSync.answer` passes the production start (`openNoPageSession`) unless it is given another.
	static func startSessionFromHeldKey(reason: String, account rawAccount: String, openSession: (String, String) -> Bool) -> Bool {
		let started = startSessionFromHeldKeyAttempt(reason: reason, account: rawAccount, openSession: openSession)
		if started { drainHistoryWaits() } else { endHistorySessionWaits() }
		return started
	}

	private static func startSessionFromHeldKeyAttempt(reason: String, account rawAccount: String, openSession: (String, String) -> Bool) -> Bool {
		let account = normalizeAddress(rawAccount)
		guard !account.isEmpty, BeamioCipherUnlock.isUnlocked(eoa: account) else { return false }
		if let existing = currentSession() {
			// the session of this account is resumed; the session of another account stops first (CS-1)
			if existing.eoa.lowercased() == account.lowercased() {
				resumeSession(existing, reason: reason)
				return true
			}
			isolateSession(existing)
		}
		return openSession(reason, account)
	}

	/// After the first-identity run found or made the account's PGP record: the session takes the record's public keys, route and mailbox,
	/// and its listen starts when it can. Only the session that the run belongs to (`isCurrent`) is changed.
	static func adoptFirstIdentityRecord(eoa rawEoa: String, isCurrent: @escaping () -> Bool) {
		let eoa = normalizeAddress(rawEoa)
		guard isCurrent(), let record = BeamioChatPgpKeychain.load(eoa: eoa), record.hasUserPrivate,
		      record.routePublicKeyArmor.contains("BEGIN PGP PUBLIC KEY") else { return }
		DispatchQueue.main.async {
			guard let s = currentSession(), s.eoa.lowercased() == eoa.lowercased(), !s.destroyed, isCurrent() else { return }
			if s.pgpPublicKeyArmored.isEmpty { s.pgpPublicKeyArmored = record.publicKeyArmor }
			if s.ownRouteArmoredPublicKey.isEmpty { s.ownRouteArmoredPublicKey = record.routePublicKeyArmor }
			if s.mailboxIp.isEmpty { s.mailboxIp = record.mailboxIp }
			if s.nodes.isEmpty { s.nodes = keychainSiNodes(owner: eoa) }
			startListen(session: s)
		}
	}

	/// The gate of the first-identity schedule: the session of this account is ready (G2), or it is a no-page session whose wallet is usable.
	static func firstIdentityGate(eoa rawEoa: String) -> Bool {
		let eoa = rawEoa.lowercased()
		guard let s = currentSession(), s.eoa.lowercased() == eoa else { return false }
		if s.ready { return nativeGate() == .g2 }
		return s.noPageWalletReady && (recordAccount()?.lowercased() == eoa || BeamioCipherUnlock.isUnlocked(eoa: eoa))
	}

	/// A chain roster was stored (the table refresh): a session without nodes takes the roster, and a listen that waits for it starts.
	static func rosterArrived() {
		DispatchQueue.main.async {
			guard let s = currentSession(), !s.destroyed else { return }
			if s.nodes.isEmpty { s.nodes = keychainSiNodes(owner: s.eoa) }
			guard !s.nodes.isEmpty, !listen.isRunning() else { return }
			startListen(session: s)
		}
	}

	/// The AddressPGP chain of the page's init is kept (public contract and chain only), so a no-page start after a cold launch can run the
	/// first-identity schedule without a page.
	static let addressPgpChainKey = "beamio.chat.addressPgpChain.v1"

	/// The format of a chain endpoint that may be kept (persist and restore, endpoint keep rule): https with a host, and no userinfo, query or fragment.
	static func isKeepableChainEndpoint(_ url: URL) -> Bool {
		guard url.scheme?.lowercased() == "https", let host = url.host, !host.isEmpty,
		      url.user == nil, url.password == nil, url.query == nil, url.fragment == nil,
		      !url.absoluteString.contains("?"), !url.absoluteString.contains("#") else { return false }
		return true
	}

	static func restoreAddressPGPChainIfNeeded() {
		guard AddressPGPChain.configuration == nil,
		      let stored = UserDefaults.standard.dictionary(forKey: addressPgpChainKey),
		      let contract = stored["contract"] as? String,
		      let chainId = stored["chainId"] as? Int,
		      let rpcText = stored["rpc"] as? String,
		      let rpc = URL(string: rpcText), isKeepableChainEndpoint(rpc) else { return }
		let candidate = AddressPGPChain.Configuration(contract: contract, chainId: chainId, rpcURL: rpc)
		// revalidated at every no-page start: the same usable rule as the page init, and a positive chain id
		if candidate.isUsable, chainId > 0 { AddressPGPChain.configuration = candidate }
	}

	/// The history store of a session: built once; the page init and the no-page start share it. It does not wait for the PGP run.
	static func buildHistoryStore(session s: Session) {
		let host = BeamioOpenPgpHost.shared
		if s.localStore == nil, let root = BeamioConetChatLocalStore.defaultRootDirectory() {
			let local = BeamioConetChatLocalStore(rootDirectory: root)
			// Spec 21.2: the bridge sets the media parser (capability media.manifest.v1).
			local.mediaManifestParser = BeamioChatMediaBody.parse
			_ = local.subscribe { ev in
				emitEvent(["type": "event:historyChange", "payload": changePayload(ev)])
			}
			s.localStore = local
		}
		if s.history == nil {
			s.history = BeamioConetChatHistoryStore(
				eoa: s.eoa,
				chainId: s.chainId,
				conetRpcUrl: s.conetRpcUrl,
				ipfsBaseUrl: s.ipfsBaseUrl,
				ipfsWriteBaseUrl: s.ipfsWriteBaseUrl.isEmpty ? nil : s.ipfsWriteBaseUrl,
				apiBaseUrl: s.apiBaseUrl,
				registryAddress: s.chatIndexRegistryAddress,
				openPgp: host,
				log: { level, msg in
					emitEvent(["type": "event:log", "level": level, "message": msg])
				}
			)
			s.history?.localTsProvSink = { [weak s] peer, sendKey, tsProv in
				s?.localStore?.recordLocalTsProv(convKey: peer, sendKey: sendKey, tsProv: tsProv)
			}
		}
	}

	/// The prepare of the history store and the unlock of the local library (spec 6.4). Runs beside the PGP run.
	static func prepareHistory(session s: Session) {
		s.history?.prepare { ok in
			if ok {
				unlockLocalLibrary(session: s)
				drainHistoryWaits()
			} else {
				endHistoryStoreWaits()
			}
		}
	}

	// MARK: - Background pause vs. calls

	/// Main queue.
	private static func requestPause() {
		if keepListenWhile?() == true {
			NSLog("[BeamioConetChat] pause deferred: call in progress")
			pauseOwed = true
			postIdleCheck()
			return
		}
		guard BeamioListenPolicy.pauseApplies(lifecycleKnown: lifecycleKnown, inForeground: appInForeground, callInProgress: false) else {
			// The app is in the foreground: it keeps its listen.
			NSLog("[BeamioConetChat] pause skipped: app in the foreground")
			pauseOwed = false
			return
		}
		pauseOwed = false
		listen.pause()
		emitEvent(["type": "event:status", "payload": ["status": "idle", "detail": "paused"]])
	}

	/// Main queue.
	private static func postIdleCheck() {
		guard !idleCheckPosted else { return }
		idleCheckPosted = true
		DispatchQueue.main.asyncAfter(deadline: .now() + idleCheckInterval) {
			idleCheckPosted = false
			guard pauseOwed else { return }
			if keepListenWhile?() == true {
				postIdleCheck()
			} else {
				NSLog("[BeamioConetChat] call over; owed pause applied")
				requestPause()
			}
		}
	}

	// MARK: - App foreground / background (shell)

	/// The shell reports the app state (`appWillEnterForeground` / `appDidEnterBackground`). Main queue.
	private static var lifecycleKnown = false
	private static var appInForeground = true

	/// Shell: the app went to the background. The app does not run there: the
	/// listen is paused after a short grace (a call push or dial may be
	/// starting), or when the call that rings / is up ends. Nothing retries
	/// while paused. Main queue.
	public static func appDidEnterBackground(reason: String = "background") {
		lifecycleKnown = true
		guard appInForeground else { return }
		appInForeground = false
		guard currentSession() != nil else { return }
		NSLog("[BeamioConetChat] app in the background (%@); listen pauses in %.0fs unless a call needs it", reason, idleCheckInterval)
		pauseOwed = true
		postIdleCheck()
	}

	/// Shell: the app came to the foreground. Reconnect now: resume a paused
	/// listen, cut a retry wait short, or reopen a listen the mailbox has been
	/// quiet on for 45 s (it may have died while the app was suspended). Main queue.
	public static func appWillEnterForeground(reason: String = "foreground") {
		lifecycleKnown = true
		appInForeground = true
		pauseOwed = false
		retryUnconfirmedGossipAcksNow()
		guard currentSession() != nil else { return }
		ensureNetworkWatch()
		if !listen.isListening() {
			NSLog("[BeamioConetChat] app in the foreground (%@); listen resumed", reason)
			resumeListen()
		} else if !listenConnected {
			NSLog("[BeamioConetChat] app in the foreground (%@); retrying the listen now", reason)
			listen.retryNow()
		} else {
			resumeListen()
		}
	}

	private static var networkMonitor: NWPathMonitor?

	/// Retry at once when a network comes up, instead of waiting out the
	/// backoff. Has an effect only while the listen runs and is not connected
	/// (never while paused in the background).
	private static func ensureNetworkWatch() {
		guard networkMonitor == nil else { return }
		let monitor = NWPathMonitor()
		monitor.pathUpdateHandler = { path in
			DispatchQueue.main.async {
				guard path.status == .satisfied else { return }
				if listen.isListening(), !listenConnected {
					NSLog("[BeamioConetChat] network available; retrying the listen now")
					listen.retryNow()
				}
				kickOwnRouteCheck()
			}
		}
		monitor.start(queue: DispatchQueue.global(qos: .utility))
		networkMonitor = monitor
	}

	/// (1) and (1, 2): an account import or switch clears the old account's inbox before the new account starts. The owner of the
	/// stored inbox is kept in a marker file. The answer is synchronous: the caller needs it before the chat module starts for the account.
	/// - The marker names this account: nothing to do.
	/// - No marker, and no data anywhere (inbox and call ledger): the marker is written for this account.
	/// - No marker but data present ((2)), a marker that names another account, or an unreadable marker: the owner is unknown, so the
	/// inbox is cleared first, and the marker is written for this account only after the clear succeeded.
	/// False when the clear or the marker write fails. `enterIdentity` then closes the chat module for this account ((1)).
	@discardableResult
	static func claimInboundOwner(_ eoa: String) -> Bool {
		let account = eoa.lowercased()
		guard !account.isEmpty else { return true }
		switch BeamioInboxOwner.read() {
		case .account(let owner) where owner == account:
			return true
		case .absent:
			if !BeamioConetChatInboxStore.holdsAnyRow() && !BeamioConetChatCallLedger.hasAnyRow() {
				return BeamioInboxOwner.write(account)
			}
			return clearAndMark(account)
		case .account, .unknown:
			return clearAndMark(account)
		}
	}

	/// Enters the account for the chat module ((1)). When the old inbox cannot be cleared for it, the module does not start for it: the
	/// session is dropped and the signer cleared. The caller then answers `clear_failed`, and the page may retry.
	static func enterIdentity(_ eoa: String) -> Bool {
		guard claimInboundOwner(eoa) else {
			NSLog("[BeamioConetChat] the inbound clear for an account switch did not complete; the chat module does not start")
			destroy()
			BeamioVoiceV4CallStage.clear()
			return false
		}
		return true
	}

	/// The clear for an account switch, run now: the generation advances, the retries go, and the wipe completes before this returns. The
	/// marker moves to the account only after the wipe succeeded. The caller key files of every account stay (they are grouped by account,
	/// so the switch only isolates them). The in-process verdicts are kept too: their cache key carries the local EOA (`localEoa|callId|sessionId`),
	/// so a switch only isolates them. The explicit identity clear is `clearInboundState`, which removes
	/// the caller key file of the owner and forgets the verdicts.
	private static func clearAndMark(_ account: String) -> Bool {
		gossipRetry.clear()
		currentSession()?.clearReceiptState()
		let wiped = BeamioInboxIO.wipeNow {
			let inbox = BeamioConetChatInboxStore.clear()
			let ledger = BeamioConetChatCallLedger.clear()
			return inbox && ledger
		}
		announceInboundGeneration()
		guard wiped else { return false }
		return BeamioInboxOwner.write(account)
	}

	/// the native side tells the page the current inbound generation, on init success and on every advance (a clear, an account
	/// switch, a failed clear). The page keeps the latest value and never derives it.
	static func announceInboundGeneration() {
		emitEvent(["type": "inboundGeneration", "generation": BeamioInboxIO.generation])
	}

	/// a valid `inboundGeneration` is a JSON integer from 0 to 2^53-1. A boolean, a string, a decimal or a value out of range is not.
	static func parseInboundGeneration(_ value: Any?) -> Int? {
		BeamioChatRouteRegister.bridgeInteger(value)
	}

	/// The user cleared the identity: the inbox goes, with the armor the page has not confirmed and the dedupe records; so do
	/// the call-signal delivery states and the retry timers. The mailbox was acked for these frames, so none is sent again, and none is
	/// re-signed with the new identity. The frames stay on the server.
	///
	/// Every clear runs `destroy` first. `destroy` clears the session's pending acks on the session object itself and then drops the
	/// session (F1). This function forgets the retry timers on the main queue and queues the wipe on the inbox IO queue behind every job
	/// already queued. `done` runs on the main queue after the wipe, with its result: the reply to the clear waits for it (F4, F5).
	static func clearInboundState(then done: @escaping (Bool) -> Void) {
		gossipRetry.clear()
		BeamioInboxIO.wipe({
			let callKeys = BeamioCallKeyStore.removeForOwner(BeamioInboxOwner.read())
			BeamioCallerKeyJudge.forgetVerdicts()
			let inbox = BeamioConetChatInboxStore.clear()
			let ledger = BeamioConetChatCallLedger.clear()
			BeamioNativeBusyGate.forgetSilent()
			let owner = BeamioInboxOwner.remove()
			return inbox && ledger && owner && callKeys
		}, then: done)
		announceInboundGeneration()
	}




	private static func traceClear(_ step: String) {}

	/// The removal steps of a clear after every check has passed (§25.52PY.8 第 3–7 項): the marker, the copies, the signer, the wallet items, the
	/// inbox wipe, the pointer. `finish` is called once with the outcome: (true, nil) for ok, or (false, code). Used by clearIdentity and by the
	/// synchronous startup redo.
	private static func clearSteps(owners: [String], finish: @escaping (Bool, String?) -> Void) {
		// item 1: the device marker `clear_pending` is set when the removal starts, after every owner has passed its check. A refusal
		// changes nothing, so it sets no marker. It is cleared with the account pointer (below). It is the basis of an interrupted clear and its redo.
		// the marker is bound to the accounts of this clear; a marker that does not read back as written is a failed start: nothing has been removed yet
		guard BeamioNativeClearPending.set(owners: owners) else {
			BeamioNativeClearPending.clear()
			finish(false, "clear_incomplete")
			return
		}
		traceClear("pending")
		// Only when every owner passed: the copies (M, N) of each owner are removed. L is never removed here.
		for owner in owners {
			// The check passed above, so a failure here is a failed deletion step (PY.8 第 2 项): clear_incomplete, not the migration's code.
			let code = BeamioPgpMigrationImport.unregister(eoa: owner).code
			if code != "ok" {
				finish(false, "clear_incomplete")
				return
			}
		}
		traceClear("copies")
		// A,: only after every unregistration is ok, the session is destroyed, the signer and the wallet keys go, and the inbox is wiped.
		// ((a)): the account pointer is the last step. The wallet key of every owner goes with the copies, before the
		// pointer; the pointer goes after the wipe; the reply goes last. An interruption before the pointer leaves the window that the reads and
		// walletState answer fail-closed, and a clear run again completes it.
		destroy()
		BeamioVoiceV4CallStage.clear()
		BeamioConetChatSignBroker.clearSigner()
		// /: the wallet items go (mnemonic record, K, EOA key); the scoped PGP record L is kept. Every owner is tried. Any failure
		// fails the clear as a whole: the pointer and the marker clear_pending stay, the page gets the code only, and a redo completes it.
		var walletCleared = true
		for owner in owners {
			if let walletStore = BeamioConetChatSignBroker.keyStore as? BeamioChatWalletKeychainStore {
				if !walletStore.clearWalletItems(eoa: owner) { walletCleared = false }
			} else {
				BeamioConetChatSignBroker.keyStore.delete(eoa: owner)
			}
		}
		if !walletCleared {
			traceClear("keys-incomplete")
			finish(false, "clear_incomplete")
			return
		}
		// the flag goes with the W items, once every step has succeeded.
		for owner in owners { BeamioRecoveryBackupFlag.clear(eoa: owner) }
		traceClear("keys")
		clearInboundState { wiped in
			traceClear("wipe")
			// A failed wipe keeps the pointer and the marker clear_pending, and the reply is clear_incomplete; the redo completes the clear. A successful wipe clears the pointer (the last step), then the marker.
			var marked = true
			if wiped {
				// the clear keeps every stored account, so it writes the `identity_cleared` marker (no secret, nothing deleted) before the pointer goes. A marker that
				// does not read back keeps the pointer and clear_pending, and the redo completes the clear.
				marked = BeamioIdentityCleared.record(accounts: BeamioIdentityCleared.accountsOnDevice(store: BeamioNativeWallet.keyStore, owners: owners), store: BeamioNativeWallet.keyStore)
				if marked {
					traceClear("marker")
					// the pointer goes only when it names an account of this clear (a redo of X never clears the pointer of another account Y)
					// the persistent pointer decides; this run's account goes with it when the clear names it.
					let pointerNow = BeamioNativeAccountPointer.persisted()
					if pointerNow.isEmpty || owners.contains(pointerNow) { BeamioNativeAccountPointer.clear() }
					else if owners.contains(BeamioNativeAccountPointer.runAccount()) { BeamioNativeAccountPointer.dropRun() }
					traceClear("pointer")
					BeamioNativeClearPending.clear()
					// r5 section 1: a completed clear drains the CLEAR waits
					drainHistoryWaits()
				}
			}
			// F4, F5: the reply goes after the wipe has finished, and says whether the wipe did.
			NSLog("[BeamioConetChat] identity cleared, inbound wipe ok: %d", wiped ? 1 : 0)
			// an inbox wipe failure is one failed step of the clear; the answer is clear_incomplete (code only).
			if !wiped || !marked {
				finish(false, "clear_incomplete")
			} else {
				finish(true, nil)
			}
		}
	}

	private static func clearIdentity(reqId: Int) {
		// the signer and the account pointer are read first. destroy clears the signer, so nothing is destroyed or cleared
		// before every owner is judged.
		let eoa = BeamioConetChatSignBroker.currentSignerEoa()
		let owners = clearOwners(signer: eoa)
		// A,,: the recovery source of every owner is checked before any removal. A
		// refusal, a busy account or a bad request answers its own code and changes nothing: the session is not destroyed, the wallet key, the account
		// pointer, the inbox, the dedupe records and the call signals stay as they are.
		// (§25.52PY.8 第 1 项 (6)): with no account known, a residual PGP copy (N or M) is a check failure: unregister_refused, nothing removed.
		// §25.52PY.8 第 2 項, 第 5 項: a redo (clear_pending already set) goes from step (3); the checks (1a)–(1c) are not run again.
		// clear_pending is bound to the accounts of the clear that began. Only the recorded accounts are redone; for any other current account
		// the marker does not exist (the checks run as usual). A marker with no readable owner record is never a redo and never deletes: clear_incomplete.
		var isRedo = false
		var otherAccountPending = false
		var clearOwnersList = owners
		if BeamioNativeClearPending.isSet() {
			guard case .list(let recorded) = BeamioNativeClearPending.owners() else {
				ack(reqId, ok: false, error: "clear_incomplete")
				return
			}
			// (owner, G0 plan B): with no current account (G0, `owners` is empty) a manual clearIdentity does not continue the clear of the recorded X: it answers
			// clear_incomplete and deletes and writes nothing; X is finished by the startup redo (when it is safe) or by a clearIdentity once the current account is X again.
			if owners.isEmpty {
				ack(reqId, ok: false, error: "clear_incomplete")
				return
			}
			if owners.allSatisfy({ recorded.contains($0) }) {
				// The current accounts are the recorded ones (the current account is X). Only the RECORDED accounts X are redone, and only what can be attributed to X
				// exactly is removed (the redo never reads the current pointer or signer to choose what to delete).
				isRedo = true
				clearOwnersList = recorded
			} else {
				// The marker belongs to X and the current account is Y: Y's own checks run first (below); a refusal is answered as it is. When Y passes, the answer is
				// still only clear_incomplete: nothing is deleted or written, X and Y stay as they are, because the marker has a single slot and X's clear must end before Y's begins.
				// X is finished only by the startup redo, or by a clearIdentity when the current account really is X.
				otherAccountPending = true
			}
		}
		if !isRedo, owners.isEmpty, BeamioPgpMigrationImport.KeychainStore.residualCopiesPresent() {
			ack(reqId, ok: false, error: "unregister_refused")
			return
		}
		if !isRedo {
		for owner in owners {
			var code = clearCheck(owner)
			// the closed set of the additional field `reason` of unregister_refused: backup_unconfirmed (the other refusals carry none)
			var reason: String?
			// (1b),: with W items present, the recovery-backup flag must be set. A missing or unreadable flag is not set.
			if code == "ok", BeamioRecoveryBackupFlag.hasWalletItems(eoa: owner, store: BeamioConetChatSignBroker.keyStore),
			   !BeamioRecoveryBackupFlag.isRecoveryBackupConfirmed(eoa: owner) {
				code = "unregister_refused"
				reason = "backup_unconfirmed"
			}
			if code != "ok" {
				ack(reqId, ok: false, error: code, reason: reason)
				return
			}
		}
		}
		if otherAccountPending {
			ack(reqId, ok: false, error: "clear_incomplete")
			return
		}
		clearSteps(owners: clearOwnersList) { ok, code in
			if ok { ack(reqId, ok: true, result: ["ok": true]) } else { ack(reqId, ok: false, error: code ?? "clear_incomplete") }
		}
	}

	/// The accounts whose records a clear removes: the signer and the native account pointer, each once.
	private static let startupRedoLock = NSLock()
	private static var startupRedoRan = false

	/// The once-per-process startup redo (§25.52PY.8 第 7 項): an account with copies that is not the active one and has no W item is judged by C.3
	/// (L, P, or a chain backup) and cleared in the order M, N, lastCode when it passes. Nothing else is touched.
	static func runStartupClearRedoOnce() {
		startupRedoLock.lock()
		let first = !startupRedoRan
		startupRedoRan = true
		startupRedoLock.unlock()
		guard first else { return }
		// §25.52PY.8 第 5 項: an interrupted clear (clear_pending set) is redone before the first command, locally, from step (3). Until it
		// completes, the wallet and identity commands answer not_ready (see `clearRedoBlocks`). The redo never queries the chain.
		if BeamioNativeClearPending.isSet() {
			startupRedoLock.lock(); clearRedoFailed = true; startupRedoLock.unlock()
			// PY.8 第 5 項: with clear_pending set and W items still present, the automatic redo does not run; the wallet and identity commands
			// stay not_ready until the user completes the redo through clearIdentity.
			if BeamioPgpMigrationImport.walletItemsToClearMayExist() { return }
			// the accounts of the redo are the RECORDED ones, never the current pointer's; with no readable record nothing is redone and nothing is deleted
			guard case .list(let owners) = BeamioNativeClearPending.owners() else { return }
			// (owner, G0 plan B): the automatic finish is for the recorded account X only when it is safe: the marker and its owner record read, and no other account's
			// wallet or chat entry exists on the device (every read succeeded). Otherwise nothing is deleted or written, the marker stays, and the next start judges again.
			guard startupRedoIsSafe(recorded: owners) else { return }
			clearSteps(owners: owners) { ok, _ in
				startupRedoLock.lock(); clearRedoFailed = !ok; startupRedoLock.unlock()
				// r5 section 1: a successful redo drains the CLEAR waits
				if ok { drainHistoryWaits() }
			}
		}
		// §25.52PY.8 第 7 項: the residual scan is background work. It does not block the start, the first command, or an offline start.
		DispatchQueue.global(qos: .utility).async {
			BeamioPgpMigrationImport.redoResidualCopiesAtStart(activeAccount: BeamioNativeAccountPointer.get()) { owner in
				BeamioRecoveryBackupFlag.hasWalletItems(eoa: owner, store: BeamioConetChatSignBroker.keyStore)
			}
		}
	}

	/// Whether the startup redo of the recorded accounts is safe to run. Reads only; nothing is written.
	/// All of these must hold, or the redo does not run and the marker stays:
	/// - the marker reads as set and the owner record is a non-empty list (the caller has read it);
	/// - the native key owners and the mnemonic accounts can be enumerated, and every one is a recorded account;
	/// - every account with PGP copies (N, M, last code) is a recorded account;
	/// - the account pointer is empty or names a recorded account.
	/// An enumeration that cannot be read (nil) is a failed read, so the answer is not safe. A clear never deletes the wallet key (walletKey), so the recorded accounts' own keys stay.
	static func startupRedoIsSafe(recorded: [String]) -> Bool {
		guard !recorded.isEmpty, BeamioNativeClearPending.read() == .set else { return false }
		let known = Set(recorded.map { $0.lowercased() })
		let store = BeamioNativeWallet.keyStore
		guard let keyOwners = store.enumerateKeyOwners(), let mnemonics = store.enumerateMnemonicCreations() else { return false }
		guard keyOwners.allSatisfy({ known.contains($0.lowercased()) }),
		      mnemonics.allSatisfy({ known.contains($0.owner.lowercased()) }) else { return false }
		guard let copyOwners = BeamioPgpMigrationImport.KeychainStore.accountsWithCopiesChecked(), copyOwners.allSatisfy({ known.contains($0.lowercased()) }) else { return false }
		let pointer = BeamioNativeAccountPointer.get().lowercased()
		return pointer.isEmpty || known.contains(pointer)
	}

	/// True while an interrupted clear is not complete: the wallet and identity commands answer not_ready (§25.52PY.8 第 5 項).
	static func clearRedoBlocks(type: String) -> Bool {
		// the block follows clear_pending alone; it lifts only when the marker is cleared.
		guard BeamioNativeClearPending.isSet() else { return false }
		// 25.52Y.96 第 3 项, 25.22.4: a retired name answers not_supported before the lock, so the block does not apply to it.
		guard !retiredCommands.contains(type) else { return false }
		return type.hasPrefix("wallet") || ["init", "provisionIdentity", "identity.provision"].contains(type)
	}


	private static var clearRedoFailed = false

	private static func clearOwners(signer: String) -> [String] {
		var owners: [String] = []
		// both the run account and the persistent one are candidates, so a failed persist never leaves the other account's owner out.
		for candidate in [signer, BeamioNativeAccountPointer.get(), BeamioNativeAccountPointer.persisted()] {
			let account = candidate.lowercased()
			guard !account.isEmpty, !owners.contains(account) else { continue }
			owners.append(account)
		}
		return owners
	}


	/// The check of one unregistration, as clearIdentity makes it before any removal. Returns the answer code.
	private static func clearCheck(_ owner: String) -> String {
		return BeamioPgpMigrationImport.unregisterCheck(eoa: owner).code
	}

	/// Hand the page what the inbox store holds and the page has not been given
	/// in this session (received while it was not running, or never confirmed).
	private static func replayInbox(session s: Session) {
		let gen = BeamioInboxIO.generation
		BeamioInboxIO.perform(generation: gen, { BeamioConetChatInboxStore.list() }) { stored in
			s.pendingLock.lock()
			let given = Set(s.pendingAcks.keys)
			s.pendingLock.unlock()
			let rest = stored.filter { !given.contains($0.armorHash) }
			guard !rest.isEmpty else { return }
			NSLog("[BeamioConetChat] inbox replay count=%d", rest.count)
			for e in rest {
				BeamioConetChatListenSession.decryptArmor(session: s, armored: e.armor) { line, hash in
					handOverStored(plaintext: line, armorHash: hash, viaDomain: e.viaDomain, silentBusy: e.silentBusy)
				}
			}
		}
	}

	/// `chatRouteRegister`. The reqId is checked first. Then the gate state (judged
	/// before the payload is read), the native lock, the capability, and the shape (BeamioChatRouteRegister). A well-formed
	/// request with the capability signs the registration. The capability is not declared in this build, so every request
	/// answers native_unavailable.
	private static func chatRouteRegister(_ body: [String: Any]) {
		guard let echo = BeamioChatRouteRegister.reqIdEcho(body["reqId"]) else {
			emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: NSNull(), result: nil, error: "bad_request"))
			return
		}
		let account = recordAccount() ?? ""
		// the passcode bundle not provided is `not_ready` with the reason `passcode_not_provided`, never `locked` (the stage keeps no lock word in production).
		if nativeGate() == .g2, !account.isEmpty, BeamioPasscodeSession.shared.appState(eoa: account) == .locked {
			var envelope = BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: "not_ready")
			envelope["reason"] = "passcode_not_provided"
			emitEvent(envelope)
			return
		}
		let locked = false
		let storageUnreadable = !account.isEmpty && BeamioNativeWallet.keyStore.keyRecordState(eoa: account) == .unreadable
		switch BeamioChatRouteRegister.stage(body: body, gate: nativeGate(), locked: locked, storageUnreadable: storageUnreadable) {
		case .answer(let code):
			emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: code))
		case .proceed(let request):
			// (3): the registration is for the signer's account only; another account is refused with signer_mismatch, before any record is read.
			if let refusal = routeRegisterSignerRefusal(account: account) {
				emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: refusal))
				return
			}
			let outcome = BeamioChatRouteRegister.register(
				account: account, request: request, secrets: routeRegisterSecrets(account: account),
				timestamp: Int64(Date().timeIntervalSince1970 * 1000),
				iv: BeamioChatRouteRegister.randomBytes(12), nonce: BeamioChatRouteRegister.randomBytes(16)
			)
			switch outcome {
			case .success(let result):
				emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: result, error: nil))
			case .failure(let refusal):
				emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: refusal.code))
			}
		}
	}

	/// Capability that switches `identity.provision` to the public-material answer (spec).
	static let identityNativeKeysCapability = "identity.native-keys.v1"

	/// `provisionIdentity` (r3, spec rule 1): no key may come over the bridge. A payload that carries any
	/// private-key or passphrase field is refused. With `identity.native-keys.v1` declared, the answer is `{ready, eoa}`;
	/// without it, the legacy answer is kept.
	private static func provisionIdentity(_ body: [String: Any]) {
		let reqId = body["reqId"] as? Int ?? -1
		let p = (body["payload"] as? [String: Any]) ?? body
		let outcome = identityProvisionOutcome(
			payload: p, readyFor: identityKeyReady, capabilities: BeamioConetChatProtocol.capabilities
		)
		if outcome["ok"] as? Bool == true {
			var result = outcome
			result.removeValue(forKey: "ok")
			ack(reqId, ok: true, result: result)
			return
		}
		let error = outcome["error"] as? String ?? "error"
		if error == "key_over_bridge_refused" {
			NSLog("[BeamioConetChat] provisionIdentity refused: a private key field came over the bridge")
		}
		ackFailure(reqId, error: error, extra: outcome.filter { $0.key == "field" })
	}

	/// Private-key fields refused by `identity.provision` (identity-native-keys-vectors.v1, 17th batch). Key names are
	/// compared case-insensitively, at any depth.
	/// The CRED set of `provisionIdentity` and `init`: the same 16 names as `credentialFieldNames`, sorted.
	/// Matched case-insensitively over the whole payload (T-103). The identity vector checks a subset of it.
	static let identityForbiddenKeys: [String] = credentialFieldNames.sorted()
	private static let identityForbiddenKeysLowercased = Set(identityForbiddenKeys.map { $0.lowercased() })

	/// The two places the public identity sits. `provisionIdentity` is flat; `init` nests it under `payload.identity`
	/// (spec, fieldPlacement). A top-level public field in `init` is not an identity (missing_identity).
	enum IdentityRoute {
		case provision
		case initNested
	}

	/// The `identity.provision` / `init` answer with the shipped hello list (the production path).
	static func identityProvisionOutcome(payload p: [String: Any], route: IdentityRoute = .provision, readyFor: (String) -> Bool) -> [String: Any] {
		identityProvisionOutcome(payload: p, route: route, readyFor: readyFor, capabilities: BeamioConetChatProtocol.capabilities)
	}


	/// The `identity.provision` / `init` answer as a pure function: refusal and error codes are the vector codes. Only
	/// `readyFor` reads the store, and it is not called for a refused or malformed request. Internal (not private) for the vector
	/// tests, which pass the run account (`sessionAccount`) as the precondition; no new public entry point.
	static func identityProvisionOutcome(
		payload p: [String: Any],
		route: IdentityRoute = .provision,
		readyFor: (String) -> Bool,
		capabilities: [String],
		sessionAccount: String? = nil
	) -> [String: Any] {
		if let field = identityForbiddenField(in: p) {
			return ["ok": false, "error": "key_over_bridge_refused", "field": field]
		}
		// init: the request's identity, its account field and its public keys are not read, compared
		// or validated. So init never answers bad_identity, missing_identity or address_mismatch. Its account is this run's account
		// (sessionAccount, the one pwaWalletSync accepted); without one the answer is not_ready, as on the wire.
		if route == .initNested {
			guard let account = sessionAccount, !account.isEmpty else {
				return ["ok": false, "error": "not_ready"]
			}
			switch identityProvisionAnswer(eoa: account, ready: readyFor(account), capabilities: capabilities) {
			case .ready(let ready, let answered):
				return ["ok": true, "ready": ready, "eoa": answered]
			case .legacyPresent:
				return ["ok": true, "present": true]
			case .legacyMissing:
				return ["ok": false, "error": "no_key"]
			}
		}
		// Rule 0a (identity.provision only): a non-canonical key name is bad_identity, with the field.
		if let field = identityNonCanonicalKeyField(in: p) {
			return ["ok": false, "error": "bad_identity", "field": field]
		}
		let source = p
		guard source["eoa"] != nil || source["eoaAddress"] != nil else {
			return ["ok": false, "error": "missing_identity"]
		}
		guard let raw = (source["eoa"] as? String) ?? (source["eoaAddress"] as? String), let eoa = identityEoa(raw) else {
			return ["ok": false, "error": "bad_identity"]
		}
		if let pub = source["pgpPublicKeyArmored"] {
			guard let armor = pub as? String, identityPGPPublicArmorAccepted(armor) else {
				return ["ok": false, "error": "bad_identity"]
			}
		}
		// The route public key may be omitted: the key is then absent, never an empty string.
		// When it is present it must be a PGP public armor, as the PGP public key is.
		if let route = source["ownRouteArmoredPublicKey"] {
			guard let armor = route as? String, identityPGPPublicArmorAccepted(armor) else {
				return ["ok": false, "error": "bad_identity"]
			}
		}
		switch identityProvisionAnswer(eoa: eoa, ready: readyFor(eoa), capabilities: capabilities) {
		case .ready(let ready, let account):
			return ["ok": true, "ready": ready, "eoa": account]
		case .legacyPresent:
			return ["ok": true, "present": true]
		case .legacyMissing:
			return ["ok": false, "error": "no_key"]
		}
	}

	/// The first refused field in the payload, checked in the vector's order (valueShapeRules 5): key names
	/// (case-insensitive, whole payload), then a string holding "PRIVATE KEY BLOCK" (whole payload), then a string that is
	/// exactly 64 hex digits with an optional 0x (every position except the exact path `payload.nodes`). Only the field
	/// name is returned, never the value.
	static func identityForbiddenField(in value: Any) -> String? {
		if let field = identityForbiddenKeyField(in: value) { return field }
		guard let root = value as? [String: Any] else { return nil }
		if let field = identityValueField(in: root, rule: .privateKeyBlock) { return field }
		return identityValueField(in: root, rule: .hex64)
	}

	static func identityForbiddenKeyField(in value: Any) -> String? {
		if let dict = value as? [String: Any] {
			for key in dict.keys.sorted() where identityForbiddenKeysLowercased.contains(where: { forbidden in
				identityScalarsEqual(Array(identityNormalized(key).lowercased().unicodeScalars), Array(forbidden.unicodeScalars))
			}) {
				return key
			}
			for key in dict.keys.sorted() {
				if let nested = dict[key], let field = identityForbiddenKeyField(in: nested) { return field }
			}
		} else if let list = value as? [Any] {
			for nested in list {
				if let field = identityForbiddenKeyField(in: nested) { return field }
			}
		}
		return nil
	}

	enum IdentityValueRule {
		case privateKeyBlock
		case hex64
	}

	/// Walks the payload's values. Only the top-level key `nodes` (the exact path `payload.nodes`) is exempt from the 64-hex
	/// rule, with its whole subtree. Nested `nodes` keys (payload.identity.nodes, payload.extra.nodes) are not exempt.
	static func identityValueField(in root: [String: Any], rule: IdentityValueRule) -> String? {
		for name in root.keys.sorted() {
			if let nested = root[name],
			   let field = identityValueField(in: nested, key: name, rule: rule, inNodes: name == "nodes") {
				return field
			}
		}
		return nil
	}

	static func identityValueField(in value: Any, key: String?, rule: IdentityValueRule, inNodes: Bool) -> String? {
		if let text = value as? String {
			return identityValueRefused(text, rule: rule, inNodes: inNodes) ? (key ?? "") : nil
		}
		if let dict = value as? [String: Any] {
			for name in dict.keys.sorted() {
				if let nested = dict[name], let field = identityValueField(in: nested, key: name, rule: rule, inNodes: inNodes) {
					return field
				}
			}
		} else if let list = value as? [Any] {
			for nested in list {
				if let field = identityValueField(in: nested, key: key, rule: rule, inNodes: inNodes) { return field }
			}
		}
		return nil
	}

	static func identityValueRefused(_ text: String, rule: IdentityValueRule, inNodes: Bool) -> Bool {
		switch rule {
		case .privateKeyBlock:
			return identityValueHasPrivateKeyBlock(text)
		case .hex64:
			// Rule 2 applies to the normalised value. Rule 3 (notice 26): a multi-line string stays a long string after
			// normalisation, so it does not match the whole-value pattern (for example a PGP public key block).
			if inNodes { return false }
			return identityValueIsHex64(text)
		}
	}

	/// A string that carries key material: a PGP private key block, or exactly 64 hex digits with an optional 0x.
	static func identityValueLooksLikeKeyMaterial(_ text: String) -> Bool {
		identityValueHasPrivateKeyBlock(text) || identityValueIsHex64(text)
	}

	/// Set S of notice 26: Unicode White_Space, plus U+FEFF, U+200B–U+200D, U+2060 and U+00AD. Every character of S is
	/// deleted before a comparison (key names and values alike). This does not use the platform trim.
	static func identityStripsCharacter(_ scalar: Unicode.Scalar) -> Bool {
		switch scalar.value {
		case 0x0009...0x000D, 0x0020, 0x0085, 0x00A0, 0x1680, 0x2000...0x200A, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000:
			return true
		case 0xFEFF, 0x200B, 0x200C, 0x200D, 0x2060, 0x00AD:
			return true
		default:
			return false
		}
	}

	/// Normalisation N (rule 0, notice 30): Unicode NFKD first (decomposes, so a combining mark separates from its base
	/// character; full-width and compatibility characters map to ASCII), then every character of S is deleted, then every
	/// character of general category Mn, Me or Cf. Used for detection only; the original value is not rewritten. No trim.
	static func identityNormalized(_ text: String) -> String {
		let nfkd = (text as NSString).decomposedStringWithCompatibilityMapping
		var view = String.UnicodeScalarView()
		view.append(contentsOf: nfkd.unicodeScalars.filter { !identityStripsCharacter($0) && !identityIsMarkOrFormat($0) })
		return String(view)
	}

	/// Unicode general category Mn (nonspacing mark), Me (enclosing mark) or Cf (format).
	static func identityIsMarkOrFormat(_ scalar: Unicode.Scalar) -> Bool {
		switch scalar.properties.generalCategory {
		case .nonspacingMark, .enclosingMark, .format:
			return true
		default:
			return false
		}
	}

	/// Key name whitelist (notice 30, rule 0a): the original key equals its normalisation, and after normalisation it holds
	/// only ASCII letters, digits and underscore. Applies at every level, payload.nodes included.
	static func identityKeyIsCanonical(_ key: String) -> Bool {
		let scalars = Array(key.unicodeScalars)
		guard !scalars.isEmpty, identityScalarsEqual(scalars, Array(identityNormalized(key).unicodeScalars)) else { return false }
		return scalars.allSatisfy { s in
			(0x30 ... 0x39).contains(s.value) || (0x41 ... 0x5A).contains(s.value) || (0x61 ... 0x7A).contains(s.value) || s.value == 0x5F
		}
	}

	/// The first key in the payload (depth-first, sorted per object) that is not canonical, or nil.
	static func identityNonCanonicalKeyField(in value: Any) -> String? {
		if let dict = value as? [String: Any] {
			for key in dict.keys.sorted() where !identityKeyIsCanonical(key) {
				return key
			}
			for key in dict.keys.sorted() {
				if let nested = dict[key], let field = identityNonCanonicalKeyField(in: nested) { return field }
			}
		} else if let list = value as? [Any] {
			for nested in list {
				if let field = identityNonCanonicalKeyField(in: nested) { return field }
			}
		}
		return nil
	}

	/// Rule 1: PRIVATEKEYBLOCK (PRIVATE KEY BLOCK with every character of S deleted), in any key or position.
	static func identityValueHasPrivateKeyBlock(_ text: String) -> Bool {
		identityScalarsContain(identityNormalized(text).uppercased(), "PRIVATEKEYBLOCK")
	}

	/// Rule 2: the normalised whole value is 64 hex digits with an optional 0x or 0X (regex ^(0[xX])?[0-9a-fA-F]{64}$).
	static func identityValueIsHex64(_ text: String) -> Bool {
		var body = Array(identityNormalized(text).unicodeScalars)
		if body.count >= 2, body[0] == "0", body[1] == "x" || body[1] == "X" { body.removeFirst(2) }
		return body.count == 64 && body.allSatisfy { isHexScalar($0) }
	}

	/// Account format for `identity.provision` (vectors reject-bad-eoa-*): `0x` + 40 hex digits, all lower-case or EIP-55
	/// checksummed. An all-upper-case hex body is refused. Returns the lower-case form.
	static func identityEoa(_ raw: String) -> String? {
		// Canonical form only (notice 23), checked per Unicode scalar (review 29): the value equals its normalisation, and
		// is exactly 0x followed by 40 ASCII lower-case hex digits. Any extra scalar (a combining mark included), a BOM,
		// NBSP, full-width form, 0X prefix, upper-case digit or an EIP-55 checksum is bad_identity.
		let scalars = Array(raw.unicodeScalars)
		guard identityScalarsEqual(scalars, Array(identityNormalized(raw).unicodeScalars)) else { return nil }
		guard scalars.count == 42, scalars[0] == "0", scalars[1] == "x" else { return nil }
		guard scalars.dropFirst(2).allSatisfy({ isLowerHexScalar($0) }) else { return nil }
		return raw
	}

	/// Scalar-exact equality and substring search. Swift's String comparison and contains work on Characters and
	/// canonical equivalence, so a combining mark could hide a character from them (review 29). These do not.
	static func identityScalarsEqual(_ a: [Unicode.Scalar], _ b: [Unicode.Scalar]) -> Bool {
		guard a.count == b.count else { return false }
		for i in 0 ..< a.count where a[i] != b[i] { return false }
		return true
	}

	static func identityScalarsContain(_ haystack: String, _ needle: String) -> Bool {
		let h = Array(haystack.unicodeScalars)
		let n = Array(needle.unicodeScalars)
		guard !n.isEmpty, h.count >= n.count else { return false }
		for start in 0 ... (h.count - n.count) where identityScalarsEqual(Array(h[start ..< start + n.count]), n) {
			return true
		}
		return false
	}

	static func isLowerHexScalar(_ s: Unicode.Scalar) -> Bool {
		(0x30 ... 0x39).contains(s.value) || (0x61 ... 0x66).contains(s.value)
	}

	static func isHexScalar(_ s: Unicode.Scalar) -> Bool {
		(0x30 ... 0x39).contains(s.value) || (0x61 ... 0x66).contains(s.value) || (0x41 ... 0x46).contains(s.value)
	}

	/// The PGP public key block (23rd batch): the header is detected on the normalised text (BEGINPGPPUBLICKEYBLOCK).
	/// The value itself is not rewritten; it may not carry a character of S other than space, tab, CR or LF.
	static func identityPGPPublicArmorAccepted(_ raw: String) -> Bool {
		for scalar in raw.unicodeScalars where identityStripsCharacter(scalar) {
			if ![0x20, 0x09, 0x0D, 0x0A].contains(scalar.value) { return false }
		}
		return identityScalarsContain(identityNormalized(raw), "BEGINPGPPUBLICKEYBLOCK")
	}

	private static func eip55Checksum(_ lower: String) -> String {
		let body = String(lower.dropFirst(2))
		let hash = BeamioNativeEthSigner.keccak256(Array(body.utf8)).map { String(format: "%02x", $0) }.joined()
		var out = "0x"
		for (c, d) in zip(body, hash) {
			if c.isLetter, let v = Int(String(d), radix: 16), v >= 8 {
				out.append(Character(c.uppercased()))
			} else {
				out.append(c)
			}
		}
		return out
	}

	/// A failure answer that carries one extra field (the vector's `field` for a refused private-key key).
	private static func ackFailure(_ reqId: Int, error: String, extra: [String: Any] = [:]) {
		if reqId < 0 { return }
		var payload: [String: Any] = ["type": "ack", "reqId": reqId, "ok": false, "error": error]
		for (key, value) in extra { payload[key] = value }
		// a credential refusal names its field in the ack's result as well as at the top (the identity vectors read the top).
		if error == "key_over_bridge_refused", let field = extra["field"] as? String {
			payload["result"] = ["names": [field]]
		}
		emitEvent(payload)
	}

	/// The answer shape of `identity.provision` (spec). A pure function, so both capability states can be
	/// tested. Only a declared `identity.native-keys.v1` switches to `{ready, eoa}`.
	enum IdentityProvisionAnswer: Equatable {
		/// Capability declared: `{ready, eoa}`.
		case ready(Bool, eoa: String)
		/// Capability absent and the key is there: the legacy `{present: true}`.
		case legacyPresent
		/// Capability absent and the key is missing: the legacy error.
		case legacyMissing
	}


	private static func identityProvisionAnswer(eoa: String, ready: Bool, capabilities: [String]) -> IdentityProvisionAnswer {
		if capabilities.contains(identityNativeKeysCapability) { return .ready(ready, eoa: eoa) }
		return ready ? .legacyPresent : .legacyMissing
	}

	/// `ready` (spec, T-104): true only when the native store holds a key for `eoa` and that key derives `eoa`
	/// (read-back check). The key is copied to bytes, wiped, and never returned.
	static func identityKeyReady(eoa: String) -> Bool {
		identityKeyCheck(eoa: eoa) == .ready
	}

	/// The answer of the read-back of an account's key. `absent`, `unreadable` and `mismatch` are the three refusals of the record.
	enum IdentityKeyCheck: Equatable {
		case ready, absent, unreadable, mismatch
	}

	/// The record state first: absent has no key, unreadable is not ready. A present key is read once, wiped, and must derive `eoa`.
	static func identityKeyCheck(eoa: String) -> IdentityKeyCheck {
		identityKeyCheckWithReason(eoa: eoa).check
	}

	/// The state reads of the identity check, with the category of an unreadable state (a code only; no key is read here). nil when the mnemonic is
	/// valid and its key record is present: only then is the key read.
	private static func identityStateCheck(eoa: String) -> (check: IdentityKeyCheck, reason: String?)? {
		let store = BeamioConetChatSignBroker.keyStore
		// Y.163 第 31、32 項: the account is its valid mnemonic. No mnemonic is no key; one that cannot be judged, or is invalid, is unreadable.
		// A valid mnemonic whose key record is missing is an inconsistent store, not "no key": unreadable.
		switch store.mnemonicAccountState(owner: eoa) {
		case .absent:
 // (cold-start unique-variable rule): an account whose key the session holds is not "no key". Only a qualifying key decides the
				// account, so the held key is read by the caller, which checks it against the account. Without a held key the answer stays absent.
				guard BeamioCipherUnlock.isUnlocked(eoa: eoa) else { return (.absent, nil) }
		case .unreadable: return (.unreadable, "mnemonic_unreadable")
		case .invalid: return (.unreadable, "mnemonic_invalid")
		case .valid: break
		}
		switch store.keyRecordState(eoa: eoa) {
		case .absent: return (.unreadable, "record_absent")
		case .unreadable: return (.unreadable, "record_unreadable")
		case .present: return nil
		}
	}

	/// The identity check of the account, with the category of an unreadable answer (`key_read_nil` when the key cannot be read). Init uses it for its
	/// diagnostics and for the `reason` of its refusal. A code only: never a key, an address or a record.
	static func identityKeyCheckWithReason(eoa: String) -> (check: IdentityKeyCheck, reason: String?) {
		if let state = identityStateCheck(eoa: eoa) { return state }
		let store = BeamioConetChatSignBroker.keyStore
		guard var stored = store.read(eoa: eoa) else { return (.unreadable, "key_read_nil") }
		var key = [UInt8](stored)
		BeamioNativeWallet.wipe(&stored)
		defer { BeamioNativeEthSigner.wipe(&key) }
		return BeamioNativeEthSigner.address(privateKey: key)?.lowercased() == eoa.lowercased() ? (.ready, nil) : (.mismatch, nil)
	}

	/// The category of the state that makes the identity unreadable, for walletStatus. nil when the state is readable (no key is read here).
	static func identityUnreadableReason(eoa: String) -> String? {
		guard let state = identityStateCheck(eoa: eoa), state.check == .unreadable else { return nil }
		return state.reason
	}

	/// `walletAddress` (spec, vectors U-1 to U-5): the account of the native record. No record: `no_key`, with no
	/// data and no signature. The address is public.
	private static func walletAddress(_ body: [String: Any]) {
		let reqId = body["reqId"] as? Int ?? -1
		// method Y: the account of a v3 envelope answers its address once unlocked and `not_ready` before (never `no_key`)
		if let cipher = cipherAccountOfDevice() {
			if BeamioCipherUnlock.isUnlocked(eoa: cipher) { ack(reqId, ok: true, result: ["address": cipher]) } else { ack(reqId, ok: false, error: "not_ready") }
			return
		}
		let eoa = BeamioConetChatSignBroker.currentSignerEoa().lowercased()
		guard !eoa.isEmpty, BeamioNativeWallet.hasKey(eoa: eoa) else {
			ack(reqId, ok: false, error: "no_key")
			return
		}
		ack(reqId, ok: true, result: ["address": eoa])
	}

	/// `deriveSubkeys` (spec, 25.3): the subkeys kId, kIdx, dek and kcv of the account, lowercase hex, workspace
	/// `default`. R_db, R_proto and P are never returned. The gate is judged before this (G2 only).
	private static func deriveSubkeys(_ body: [String: Any]) {
		let reqId = body["reqId"] as? Int ?? -1
		let account = BeamioConetChatSignBroker.currentSignerEoa().lowercased()
		if let claimed = body["eoa"] as? String, claimed.lowercased() != account {
			ack(reqId, ok: false, error: "address_mismatch")
			return
		}
		guard !account.isEmpty,
		      var root = BeamioChatWalletBoundary.localRoot(eoa: account, store: BeamioConetChatSignBroker.keyStore)
		else {
			// A key record that exists but gives no key now (unreadable, or a passcode record whose bundle has not been provided) is not "no key".
			let state = account.isEmpty ? BeamioChatWalletKeyRecordState.absent : BeamioConetChatSignBroker.keyStore.keyRecordState(eoa: account)
			ack(reqId, ok: false, error: state == .absent ? "no_key" : "not_ready")
			return
		}
		defer { BeamioNativeWallet.wipe(&root) }
		let dek = BeamioChatLocalCrypto.dek(localRoot: root, eoa: account, workspace: "default")
		let idKey = BeamioChatLocalCrypto.idKey(localRoot: root)
		let idxKey = BeamioChatLocalCrypto.idxKey(localRoot: root)
		let kcv = BeamioChatLocalCrypto.kcv(dek: dek)
		ack(reqId, ok: true, result: [
			"kId": symmetricHex(idKey),
			"kIdx": symmetricHex(idxKey),
			"dek": symmetricHex(dek),
			"kcv": kcv,
		])
	}

	/// The account a W-command is bound to (25.3): the signer, and `eoa` when given must be that account. Returns the error
	/// code to answer with, or nil when the command may run. A locked account is `locked` (25.3: needs unlocked).
	private static func boundAccountRefusal(_ body: [String: Any]) -> (account: String, error: String?) {
		let account = BeamioConetChatSignBroker.currentSignerEoa().lowercased()
		if let claimed = body["eoa"] as? String, claimed.lowercased() != account { return (account, "address_mismatch") }
		if account.isEmpty { return (account, "no_key") }
		return (account, nil)
	}

	/// W2 in-process: the local subkeys {DEK, K_idx, K_id}, lower-case hex, workspace `default`.
	/// Not a bridge command: no PWA caller, and withdraws a bridge exposure. No R_db, R_proto or P is returned.
	/// nil when the account has no native key.
	static func localSubkeys(account: String) -> [String: String]? {
		// nothing in G0 or G1; the value only in G2 for this account.
		guard BeamioNativeWallet.answersValues(eoa: account) else { return nil }
		guard var root = BeamioChatWalletBoundary.localRoot(eoa: account, store: BeamioConetChatSignBroker.keyStore) else {
			return nil
		}
		defer { BeamioNativeWallet.wipe(&root) }
		let dek = BeamioChatLocalCrypto.dek(localRoot: root, eoa: account, workspace: "default")
		let idKey = BeamioChatLocalCrypto.idKey(localRoot: root)
		let idxKey = BeamioChatLocalCrypto.idxKey(localRoot: root)
		return ["DEK": symmetricHex(dek), "K_idx": symmetricHex(idxKey), "K_id": symmetricHex(idKey)]
	}

	/// W3 in-process: {indexEncKey (lower-case hex), genesisCid ("0x" + 64 hex)}, for the
	/// CONET chain 224422. Not a bridge command. R_proto stays in the SDK process and is not returned. nil without a key.
	/// (3): the code a route registration gets when its account is not the signer's (`signer_mismatch`, the code both platforms use).
	static func routeRegisterSignerRefusal(account: String) -> String? {
		BeamioConetChatSignBroker.currentSignerEoa() == account.lowercased() ? nil : "signer_mismatch"
	}

	/// (F3): a route registration signs with the PGP record of its own account only. For another account the record is not read, so the
	/// registration is refused (`no_pgp_key`) before any signature is made.
	static func routeRegisterSecrets(account: String) -> BeamioChatPgpKeychain.Secrets? {
		guard BeamioConetChatSignBroker.currentSignerEoa() == account.lowercased() else { return nil }
		return BeamioChatPgpKeychain.load(eoa: account)
	}

	static func protocolValues(account: String) -> [String: String]? {
		// nothing in G0 or G1; the value only in G2 for this account.
		// (F3): the history master is signed for this account, so only the signer's account gets the values.
		guard BeamioConetChatSignBroker.currentSignerEoa() == account.lowercased() else { return nil }
		guard BeamioNativeWallet.answersValues(eoa: account) else { return nil }
		guard let rProto = BeamioNativeWallet.historyMaster(eoa: account, chainId: 224422) else { return nil }
		let indexEncKey = BeamioConetChatHistoryStore.hkdf(master: rProto, info: "index-enc", length: 32)
		let genesis = BeamioConetChatHistoryStore.hkdf(master: rProto, info: "frag-genesis", length: 32)
		return ["indexEncKey": BeamioChatLocalCrypto.hex(indexEncKey), "genesisCid": "0x" + BeamioChatLocalCrypto.hex(genesis)]
	}

	private static func symmetricHex(_ key: SymmetricKey) -> String {
		key.withUnsafeBytes { BeamioChatLocalCrypto.hex(Data($0)) }
	}

	/// W7 `ephemeralSign` (spec): the voiceListen signature by the channel key T, nothing else. `voicePay` is not
	/// signed here (W5 kind `voice`). `bad_request` for a malformed input, `unknown_channel` for an unknown `sid`.
	/// The answer of a W7 or voice ephemeral command: `{type: "ack", reqId, ok, result | error}`. The reqId is echoed as it was sent. No action
	/// name is returned.
	private static func ephemeralAnswer(reqId: Any, result: [String: Any]?, error: String?) {
		emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: reqId, result: result, error: error))
	}

	/// An integer JSON number: not a boolean, not a string, not fractional.
	private static func wholeNumber(_ value: Any?) -> Int64? {
		guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID() else { return nil }
		let double = number.doubleValue
		guard double == double.rounded(), abs(double) < 9e15 else { return nil }
		return number.int64Value
	}

	/// `ephemeralSign` (W7): the listen signature of a live registration. The arguments are `args` when present, else the top level.
	private static func ephemeralSign(_ body: [String: Any]) {
		let reqId: Any = BeamioChatRouteRegister.reqIdEcho(body["reqId"]) ?? -1
		let args = body
		if let kind = body["kind"], (kind as? String) != "voiceListen" {
			ephemeralAnswer(reqId: reqId, result: nil, error: "bad_request")
			return
		}
		guard let sid = args["sid"] as? String, BeamioVoiceEphemeral.isSid(sid),
		      let wk = args["wk"] as? String, BeamioVoiceEphemeral.isWk(wk),
		      let relayKeyId = args["relayKeyId"] as? String, !relayKeyId.isEmpty,
		      let timestamp = wholeNumber(args["timestamp"]).map({ Int($0) })
		else {
			ephemeralAnswer(reqId: reqId, result: nil, error: "bad_request")
			return
		}
		switch BeamioVoiceEphemeral.sign(sid: sid, wk: wk, relayKeyId: relayKeyId, timestamp: timestamp) {
		case .success(let out):
			ephemeralAnswer(reqId: reqId, result: ["temp": out.temp, "tempSig": out.tempSig], error: nil)
		case .failure(.badRequest):
			ephemeralAnswer(reqId: reqId, result: nil, error: "bad_request")
		case .failure(.unknownChannel):
			ephemeralAnswer(reqId: reqId, result: nil, error: "unknown_channel")
		}
	}

	/// `voiceEphemeralRegister` (to): the channel key T is made natively and registered for `sid` until `expiresAt`. The gate
	/// (no_key, not_ready, locked) is judged before this. The answer holds only the public address of T.
	private static func voiceEphemeralRegister(_ body: [String: Any]) {
		guard let echo = BeamioChatRouteRegister.reqIdEcho(body["reqId"]) else { return }
		let args = body
		guard let sid = args["sid"] as? String, BeamioVoiceEphemeral.isSid(sid), let expiresAt = wholeNumber(args["expiresAt"]) else {
			ephemeralAnswer(reqId: echo, result: nil, error: "bad_request")
			return
		}
		let current = BeamioVoiceEphemeral.now()
		guard expiresAt > current, expiresAt <= current + BeamioVoiceEphemeral.maxTTLSeconds else {
			ephemeralAnswer(reqId: echo, result: nil, error: "bad_request")
			return
		}
		switch BeamioVoiceEphemeral.enroll(sid: sid, expiresAt: expiresAt) {
		case .registered(let temp):
			ephemeralAnswer(reqId: echo, result: ["sid": sid, "temp": temp, "expiresAt": expiresAt], error: nil)
		case .sidExists:
			ephemeralAnswer(reqId: echo, result: nil, error: "sid_exists")
		case .failed:
			// (interface ruling): register_failed, when a failure happens while the registration executes, after the gate and the
			// arguments pass. No address or material is returned, nothing is stored, no event is emitted, and an existing registration is not changed.
			ephemeralAnswer(reqId: echo, result: nil, error: "register_failed")
		}
	}

	/// `voiceEphemeralPrepare {role, sid, needPgp}` (v109 section 119, project owner's requirement): the temporary wallet key, the channel keys and,
	/// with `needPgp`, the temporary OpenPGP key are made natively; the answer carries public fields only. A failure never falls back to a page key or to the
	/// long-term chat PGP: `not_ready`, `keygen_failed`, `bad_request`. The gate (no_key, not_ready, locked) is judged before this.
	private static func voiceEphemeralPrepare(_ body: [String: Any]) {
		guard let echo = BeamioChatRouteRegister.reqIdEcho(body["reqId"]) else { return }
		guard let role = body["role"] as? String, let sid = body["sid"] as? String,
		      let needPgp = (body["needPgp"] as? NSNumber), CFGetTypeID(needPgp as CFTypeRef) == CFBooleanGetTypeID()
		else {
			ephemeralAnswer(reqId: echo, result: nil, error: "bad_request")
			return
		}
		BeamioVoiceEphemeral.prepareAsync(role: role, sid: sid, needPgp: needPgp.boolValue) { outcome in
			DispatchQueue.main.async {
				switch outcome {
				case .success(let channel):
					guard BeamioVoiceEphemeral.isCurrent(channel) else {
						ephemeralAnswer(reqId: echo, result: nil, error: "unknown_sid")
						return
					}
					var out: [String: Any] = ["sid": channel.sid, "key": channel.key, "wk": channel.wk, "temp": channel.temp, "tempPgpFpr": channel.tempPgpFpr]
					if let armor = channel.tempPgpArmor { out["tempPgpArmor"] = armor }
					ephemeralAnswer(reqId: echo, result: ["channel": out], error: nil)
				case .failure(let code):
					ephemeralAnswer(reqId: echo, result: nil, error: code.rawValue)
				}
			}
		}
	}

	/// `voiceEphemeralForget {sid}`: every private key held for the `sid` is overwritten and removed. Idempotent: a `sid` that holds nothing answers ok.
	private static func voiceEphemeralForget(_ body: [String: Any]) {
		guard let echo = BeamioChatRouteRegister.reqIdEcho(body["reqId"]) else { return }
		guard let sid = body["sid"] as? String, BeamioVoiceEphemeral.isSid(sid) else {
			ephemeralAnswer(reqId: echo, result: nil, error: "bad_request")
			return
		}
		BeamioVoiceEphemeral.forget(sid: sid)
		ephemeralAnswer(reqId: echo, result: [:], error: nil)
	}

	/// `voiceEphemeralSeal`: T is sealed to the recipient's OpenPGP key. The arguments are checked first, then the registration.
	/// Only the armored message leaves the native layer. Each call seals afresh.
	private static func voiceEphemeralSeal(_ body: [String: Any]) {
		guard let echo = BeamioChatRouteRegister.reqIdEcho(body["reqId"]) else { return }
		// Project owner's alternative A (2026-11-21): no message may carry the temporary private key, not even sealed to the peer's long-term OpenPGP
		// key; only the temporary address is exchanged, and the peer signs an authorization. The command fails closed: nothing is read out of T, nothing
		// is sealed, nothing leaves. (The legacy body below exists only in a test build, for the conformance cases of the retired path.)
		ephemeralAnswer(reqId: echo, result: nil, error: "unknown_command")
	}


	/// `identityPublic` at G0 (25.52Y.90): `no_key`. The boolean `kPresent` is added only when the capability pair `identity.kpresent.v1` is
	/// declared (25.52Y.90 第 4 項), and only when the device's PGP and K records can be read. A read that fails omits the field, which the page
	/// reads as unknown (25.52Y.108 第 2 項). Presence only: no key is read here. nil when the reqId is invalid (no answer).
	static func identityPublicNoKeyAnswer(_ body: [String: Any],
	                                      declared: Bool = BeamioConetChatProtocol.capabilities.contains("identity.kpresent.v1")) -> [String: Any]? {
		guard let echo = BeamioChatRouteRegister.reqIdEcho(body["reqId"]) else { return nil }
		var answer = BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: "no_key")
		if declared, let present = BeamioChatPgpKeychain.devicePresenceState() { answer["kPresent"] = present }
		return answer
	}

	/// `identityPublic {reqId}` (spec): the public material of the account, read natively. G2 only; the gate is judged
	/// before this (G0 `no_key`, G1 `not_ready`). Read only: no state change, no signature, no unlock, so the passcode lock
	/// does not matter. The result never carries a key, a passphrase, a recovery code, a mnemonic, a backup or a hash.
	private static func identityPublic(_ body: [String: Any]) {
		guard let echo = BeamioChatRouteRegister.reqIdEcho(body["reqId"]) else {
			emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: NSNull(), result: nil, error: "bad_request"))
			return
		}
		// Credential and key fields first. Only the field names are logged, never the values.
		let refused = body.keys.filter { identityCredentialFields.contains($0) }.sorted()
		if !refused.isEmpty {
			NSLog("[BeamioConetChat] identityPublic refused fields: %@", refused.joined(separator: ","))
			emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: "key_over_bridge_refused"))
			return
		}
		if body.keys.contains(where: { $0 != "type" && $0 != "reqId" }) {
			emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: "bad_request"))
			return
		}
		let account = BeamioConetChatSignBroker.currentSignerEoa().lowercased()
		guard !account.isEmpty else {
			// Unreachable past the gate (G2 has an account). Not `no_key`: that answer belongs to the gate alone.
			emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: "not_ready"))
			return
		}
		var result: [String: Any] = ["eoa": account, "accountKey": account + ":default"]
		// pgpReady: the record holds pgpKeyID, the PGP public key and the route public key together.
		let record = BeamioNativeKeySnapshot.withStableState { BeamioChatPgpKeychain.publicRecord(eoa: account) }
		let ready = record.map { !$0.pgpKeyId.isEmpty && !$0.publicKeyArmor.isEmpty && !$0.routePublicKeyArmor.isEmpty } ?? false
		result["pgpReady"] = ready
		if ready, let record {
			result["pgpKeyID"] = record.pgpKeyId
			result["pgpPublicKeyArmored"] = record.publicKeyArmor
			result["ownRouteArmoredPublicKey"] = record.routePublicKeyArmor
		}
		emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: result, error: nil))
	}

	/// The family commands (§25.22.4 as the storage-derived lock lists them) and the key-setup names: each answers not_ready once under a storage-derived
	/// lock. Each would otherwise answer no_key at G0 (25.52Y.83). Bridge names of –and N0–N4 follow the existing family set.
	static let storageLockedNames: Set<String> = storageLockedFamilies.union([
		"init", "walletCredential", "walletEoaAddress", "nativeAccountCreateOpen", "nativeRecoveryOpen", "pgpMigrate",
		"chatRouteRegister", "pgpUpgradeRetry",
	])

	/// Y.88 A (takeover): the lifecycle and status commands keep their answer under an unknown snapshot or a storage-derived lock.
	static let lifecycleAndStatusNames: Set<String> = ["hello", "pause", "resume", "destroy"]

	/// Y.88 B, C and E, with 25.52Y.83 (takeover): these names answer not_ready once under a storage-derived lock. Under an unknown snapshot
	/// every known name that is not in class A answers not_ready once. The page opens (B), the families and identityPublic (C), and the names
	/// that need the key store (E) are listed here.
	static let keyStateAnsweredNames: Set<String> = storageLockedNames.union([
		"provisionIdentity", "identityPublic", "pgpUpgradeRetry",
		"send", "sendGroup", "ackInbound", "mailboxCommand", "ownMailboxCommand", "issueGroupRoster", "issueGroupTombstone",
		"voiceListen", "voiceUnlisten", "voiceFrame", "voiceEphemeralRegister", "voiceEphemeralSeal", "voiceEphemeralPrepare", "voiceEphemeralForget",
		"queryPresence", "queryNativeWake", "clearIdentity",
	])

	/// Y.88 (takeover, 2026-11-15): with the native-key snapshot unknown, or a storage-derived lock, each command is answered by its class.
	/// A (`lifecycleAndStatusNames`) keeps the normal path. The record commands are answered by BeamioShellRecord. walletStatus answers not_ready with
	/// `notReadyReason: "unreadable"`. historyRead answers ok with `[]`; other history APIs keep `source:not_ready`. B, C and E answer not_ready once. With the
	/// snapshot unknown, every other known name answers not_ready once; under the storage lock, the other names keep the normal path.
	/// Nothing is read from the store or written by these answers. The envelope and the credential check keep their order.
	/// Returns true when it answered.
	private static func answerKeyStateRefusal(_ body: [String: Any], snapshotUnknown: Bool, deliver: ([String: Any]) -> Void) -> Bool {
		if let type = body["type"] as? String, historyParkCommands.contains(type) {
			// table r2: with no session or a locked key the history command waits (LOCKED or SESSION), it is not answered not_ready.
			// G0 (no key record on the device) keeps its error answer no_key (the gate's own answer).
			if nativeGate() == .g0 {
				// F4 / N1: an unreadable key store answers the command's kind code; F8: no valid reqId answers bad_request
				answerHistoryG0(body, command: type, deliver: deliver)
				return true
			}
			historyPark(body, command: type)
			return true
		}
		let type = String(body["type"] as? String ?? "")
		if type == "shellRecordRead" || type == "shellRecordWrite" {
			handleShellRecordCommand(body, originAllowed: true)
			return true
		}
		if lifecycleAndStatusNames.contains(type) { return false }
		guard let echo = BeamioChatRouteRegister.reqIdEcho(body["reqId"]) else {
			deliver(BeamioChatRouteRegister.ackEnvelope(reqId: NSNull(), result: nil, error: "bad_request"))
			return true
		}
		if let hit = credentialFieldHit(type: type, body: body) {
			NSLog("[BeamioConetChat] %@ refused: a credential field came over the bridge", type)
			deliver([
				"type": "ack", "reqId": echo, "ok": false, "error": "key_over_bridge_refused",
				"field": hit.field, "result": ["names": hit.paths],
			])
			return true
		}
		guard knownBridgeCommand(type) else {
			deliver(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: "unknown_command"))
			return true
		}
		if type == "walletStatus" {
			// E4 settlement lock yields to walletStatus (E9.10.3-3): an unsettled overwrite marker blocks the write path only.
			// With the snapshot known and no storage lock, walletStatus is judged by its own rules (no_key when the mnemonic reads empty and nothing
			// is unreadable; not_ready/unreadable on a read failure). The snapshot-unknown and storage-lock answers stay.
			if !snapshotUnknown, BeamioNativeKeySnapshot.current()?.storageLock == nil { return false }
			ack(body["reqId"] as? Int ?? -1, ok: true, result: ["status": "not_ready", "notReadyReason": "unreadable"])
			return true
		}
		if retiredCommands.contains(type) {
			// 25.52BZ.3: the retired names answer not_supported in every state.
			x21Retired(body)
			return true
		}
		if historyReadCommands.contains(type) {
			// A whole-history read uses the local-first display array contract. An empty array does not claim an RPC no-record result.
			if type == "historyRead" {
				deliver(["type": "ack", "reqId": echo, "ok": true, "result": []])
			} else {
				deliver(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: ["source": "not_ready"], error: nil))
			}
			return true
		}
		guard snapshotUnknown || keyStateAnsweredNames.contains(type) else { return false }
		deliver(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: "not_ready"))
		return true
	}

	/// 25.52Y.117 (TS-07; Y.106, Y.107 第 1 項): G0 with the pointer set and no key record, whose mnemonic residue is readable, is `has`,
	/// never `no_key`. A session ready for the pointer's account answers `locked` with the accountKey and `reason: phrase_only`; otherwise the
	/// G1 form, `not_ready` with `g1_uninitialized`. Both are `has` on the page. A mnemonic or mark that cannot be read answers `unreadable`
	/// (unknown on the page). Residue without a mnemonic (a commit or an intent only) is not changed here: nil, so the caller answers `no_key`
	/// (Y.107 第 3 項, TS-08). Only the item states are read: nothing is returned, written or deleted. nil: no residue to report.
	static func phraseResidueStatus() -> [String: Any]? {
		let pointer = BeamioNativeAccountPointer.get()
		guard !pointer.isEmpty, let items = BeamioNativeWallet.keyStore as? BeamioChatMnemonicKeyStoring else { return nil }
		let mnemonic = items.itemState(.mnemonic, eoa: pointer)
		let commit = items.itemState(.commit, eoa: pointer)
		let intent = items.itemState(.intent, eoa: pointer)
		if [mnemonic, commit, intent].contains(.unreadable) || BeamioNativeKeyImport.isIntentUnavailable(eoa: pointer) {
			return ["status": "not_ready", "notReadyReason": "unreadable"]
		}
		guard mnemonic == .present else { return nil }
		return phraseOnlyAnswer(eoa: pointer)
	}

	/// The answer for a pointer account that holds a mnemonic and no key record (v227 section 247.1, requirement): the residue phrase must be readable and verified (the read
	/// succeeds, the BIP-39 checksum passes, it derives the account). Verified: a ready session answers `locked` with the accountKey and `reason: phrase_only`, otherwise `not_ready` with
	/// `g1_uninitialized`. Readable but not verified, or not readable: `not_ready` with `unreadable`. None of them is `no_key`. Only the item is read; nothing is returned or written.
	static func phraseOnlyAnswer(eoa: String) -> [String: Any] {
		switch BeamioNativeWallet.keyStore.mnemonicAccountState(owner: eoa) {
		case .valid:
			if let s = currentSession(), s.ready, s.eoa.lowercased() == eoa.lowercased() {
				return ["status": "locked", "accountKey": eoa + ":default", "reason": "phrase_only"]
			}
			return ["status": "not_ready", "notReadyReason": "g1_uninitialized"]
		case .invalid, .unreadable, .absent:
			return ["status": "not_ready", "notReadyReason": "unreadable"]
		}
	}

	/// The read category of the account's phrase for the G1 answer (seventh item, project 2026-12-04 ruling 1): `mnemonic_unreadable` or `mnemonic_invalid`, or nil
	/// when the phrase is readable or absent. Only the phrase state is read here: the key record is read once by walletStatus itself, and a readable phrase
	/// whose key record is missing keeps g1_uninitialized (a key-level failure is not a reason to go to onboarding).
	static func g1UnreadableReadCategory(eoa: String) -> String? {
		switch BeamioConetChatSignBroker.keyStore.mnemonicAccountState(owner: eoa) {
		case .unreadable: return "mnemonic_unreadable"
		case .invalid: return "mnemonic_invalid"
		case .absent, .valid: return nil
		}
	}

	/// The exit of the G1 branch of `walletStatus` (Y.163, draft §23.1, §24.2 P2): `unreadable` when the shell record cannot be read, its markers
	/// cannot be read, or the snapshot judged it unreadable; otherwise `g1_uninitialized`. Pure, so the rule is tested without a store.
	static func walletStatusG1Exit(recordState: BeamioChatWalletKeyRecordState?, markersUnreadable: Bool, snapshotUnreadable: Bool) -> String {
		if recordState == .unreadable || markersUnreadable || snapshotUnreadable { return "unreadable" }
		return "g1_uninitialized"
	}

	/// The label of a record state for the diagnostic line: the three states, or `none` when the device has no record account.
	static func stateLabel(_ state: BeamioChatWalletKeyRecordState?) -> String {
		switch state {
		case .absent?: return "absent"
		case .present?: return "present"
		case .unreadable?: return "unreadable"
		case nil: return "none"
		}
	}

	/// `walletStatus` (W1, spec 表 D): the status only. With no native key it is `no_key`, and no account key is
	/// returned, except the residue of 25.52Y.117 (`phraseResidueStatus`). With a key it is `unlocked` with the account key (eoa + ":default"), or
	/// `locked` without one (a passcode lock, 25.52Y.118).
	private static func walletStatus(_ body: [String: Any]) {
		let reqId = body["reqId"] as? Int ?? -1
		func reply(_ answer: [String: Any]) {
			ack(reqId, ok: true, result: answer)
		}
		// method Y: the native record is the account's v3 envelope. The account exists and needs its passcode (never `no_key`); after the page's
		// pwaWalletSync with the correct passcode the session holds its key and the account is unlocked.
		if let cipher = cipherAccountOfDevice() {
			reply(BeamioCipherUnlock.isUnlocked(eoa: cipher) ? ["status": "unlocked", "accountKey": cipher + ":default"]
			                                                 : ["status": "not_ready", "notReadyReason": "passcode_not_provided", "retryable": true])
			return
		}
		// (k): the marks of the account (intent, commit, mnemonic) and the storage-derived unreadable record answer
		// `not_ready` with `notReadyReason: "unreadable"`, before the passcode lock. Nothing is deleted.
		let unreadable: [String: Any] = ["status": "not_ready", "notReadyReason": "unreadable"]
		switch nativeGate() {
		case .g0:
			// 25.52Y.159 (A): several native keys and no account pointer (the snapshot's ambiguous state) answer not_ready, unreadable.
			// Nothing is chosen, written or deleted; never no_key. (Y.163: the walletStatus stays read-only; the init chooses.)
			// 25.52Y.160 (AS-02, AS-04): keys that cannot be read are not_ready, unreadable; one key is the account (G1, not_ready
			// with g1_uninitialized) when no pointer names it; otherwise the residue answer or no_key.
			let judgement = BeamioShellRecord.nativeJudgement()
			let answer: [String: Any]
			if judgement.keyState == .ambiguous || accountSelectEntries() == nil {
				answer = unreadable
			} else if let residue = phraseResidueStatus() {
				answer = residue
			} else if judgement.keyState == .normal, judgement.account != nil, BeamioNativeAccountPointer.get().isEmpty {
				answer = ["status": "not_ready", "notReadyReason": "g1_uninitialized"]
			} else if BeamioNativeAccountPointer.get().isEmpty {
				// 25.52Y.162: with no pointer, the residue probe decides. A residue, or a probe that fails, is not_ready/unreadable;
				// only a successful probe with no residue may answer no_key.
				switch BeamioResidueProbe.probe(ignoringIntents: true) {
				case .absent: answer = ["status": "no_key"]
				case .present, .failed: answer = unreadable
				}
			} else {
				answer = ["status": "no_key"]
			}
			reply(answer)
		case .g1:
			// Y.163 (2026-11-17, draft §23.1, §24.2 P2): the shell record is judged for readability first. A record that exists and cannot be read is
			// `not_ready` with `unreadable`, never `g1_uninitialized`. The judgement is logged as labels only (no key material, no account).
			let account = recordAccount()
			let recordState = account.map { BeamioNativeWallet.keyStore.keyRecordState(eoa: $0) }
			let markersUnreadable = account.map { BeamioNativeKeyImport.walletMarkersUnreadable(eoa: $0) } ?? false
			// 25.52Y.39 第 9 項 (b): a damaged or unreadable key record answers `unreadable`. The snapshot judged it at the last event.
			let snapshotUnreadable = BeamioNativeKeySnapshot.current()?.unreadable == true
			let exit = walletStatusG1Exit(recordState: recordState, markersUnreadable: markersUnreadable, snapshotUnreadable: snapshotUnreadable)
			NSLog("[BeamioConetChat] walletStatus g1 record=%@ markers=%@ snapshot=%@ exit=%@", stateLabel(recordState),
			      markersUnreadable ? "unreadable" : "ok", snapshotUnreadable ? "unreadable" : "ok", exit)
			// 25.52Y.117 / Y.118: the G1 form of `not_ready` names its reason, `g1_uninitialized` (no init has completed yet). A mnemonic that is readable but not verified, or not readable,
			// is `unreadable` (v227 section 247.1).
			let mnemonicVerified = account.map { BeamioNativeWallet.keyStore.mnemonicAccountState(owner: $0) == .valid } ?? true
			// Cold start with a local wallet that is temporarily unreadable (project ruling): `not_ready` / `unreadable`, with the real reason, when the
			// phrase, the record, the markers or the snapshot cannot be read (the snapshot is judged at each event). A phrase that is not verified readable
			// is unreadable, as before (`mnemonic_unverified`). A key record that the store reports unreadable is unreadable (`record_unreadable`) whatever the
			// phrase says: a readable phrase does not override it (Y.163 §23.1, §24.2 P2; Y.39 item 9 (b)). A missing key record with a readable phrase keeps
			// `g1_uninitialized` (project ruling 2026-12-04, item 1). walletStatus G1 calls keyRecordState, which reads the key record and wipes the bytes it read (existing
			// behaviour, unchanged here); no key material is returned. The checks only read: nothing is written.
			var unreadableReason: String? = recordState == .unreadable ? "record_unreadable"
				: markersUnreadable ? "markers_unreadable"
				: snapshotUnreadable ? "snapshot_unreadable" : nil
			// Seventh item (project 2026-12-04): the phrase categories that init answers as unreadable (silentSelect, keyCheck) are unreadable here too.
			// A passcode-locked account keeps its own answer. Only reads: the decision is made without any write and without a key read.
			let passcodeLocked = BeamioNativeKeySnapshot.current()?.accountLocked == true
			if unreadableReason == nil, !passcodeLocked, let account {
				unreadableReason = g1UnreadableReadCategory(eoa: account)
			}
			if unreadableReason == nil, !passcodeLocked {
				let silent = BeamioNativeSilentSelect.currentDecision(store: BeamioNativeWallet.keyStore)
				if case .unreadable = silent.decision { unreadableReason = silent.reason ?? "unclassified" }
			}
			if unreadableReason == nil, !mnemonicVerified {
				unreadableReason = "mnemonic_unverified"
			}
			if let unreadableReason {
				NSLog("[BeamioConetChat] walletStatus g1 local wallet unreadable: reason=%@", unreadableReason)
				reply(["status": "not_ready", "notReadyReason": "unreadable", "reason": unreadableReason])
				return
			}
			reply(["status": "not_ready", "notReadyReason": "g1_uninitialized"])
		case .g2:
			guard let eoa = recordAccount() else {
				reply(["status": "no_key"])
				return
			}
			if BeamioNativeKeyImport.walletMarkersUnreadable(eoa: eoa) {
				reply(unreadable)
				return
			}
			// the record exists and cannot be read: not_ready, without accountKey. A read failure is never reported as locked (25.52Y.107 第 2 項),
			// so this check comes before the passcode lock answer.
			if BeamioNativeWallet.keyStore.keyRecordState(eoa: eoa) == .unreadable {
				reply(unreadable)
				return
			}
			// 25.52Y.117: the pointer's account holds a mnemonic and has no key record (a phrase-only residue): `locked` with `phrase_only` when the phrase is verified, `unreadable` when it is not;
			// never `unlocked` and never `no_key` (v227 section 247.1).
			if BeamioNativeWallet.keyStore.keyRecordState(eoa: eoa) == .absent {
				reply(phraseOnlyAnswer(eoa: eoa))
				return
			}
			// 25.52Y.118: `unlocked` always carries accountKey.: a passcode record whose bundle has not been provided is a real storage
			// state, not an application lock: `not_ready` with the reason `passcode_not_provided`, retryable, and no accountKey.
			let bundleMissing = BeamioPasscodeSession.shared.appState(eoa: eoa) == .locked
			if bundleMissing {
				reply(["status": "not_ready", "notReadyReason": "passcode_not_provided", "retryable": true])
			} else {
				reply(["status": "unlocked", "accountKey": eoa + ":default"])
			}
		}
	}

	/// True when the key store holds a key record of any account, or cannot say (fail closed): a key with no mnemonic. walletCredential answers `unavailable` then, never `no_key`.
	private static func keyRecordsMayExist() -> Bool {
		let keys = BeamioNativeWallet.keyStore
		if keys.hasAnyKeyRecord() { return true }
		guard let owners = keys.enumerateKeyOwners() else { return true }
		return !owners.isEmpty
	}

	/// The answer of walletCredential for the record account. Shared by the window entry
	/// and the tests. Only the mnemonic path exists: no private key is returned, and an `eoa_key` account answers `unavailable`.
	static func walletCredentialOutcome() -> (ok: Bool, result: [String: Any]?, error: String?) {
		guard let eoa = recordAccount(), let items = BeamioNativeWallet.keyStore as? BeamioChatMnemonicKeyStoring else {
			// A key record with no mnemonic (a key-only account) answers `unavailable`: `no_key` is the walletStatus word (requirement, item 2). No key is returned either way.
			return (false, nil, keyRecordsMayExist() ? "unavailable" : "no_key")
		}
		if BeamioNativeKeyImport.walletMarkersUnreadable(eoa: eoa) { return (false, nil, "unavailable") }
		switch items.itemState(.mnemonic, eoa: eoa) {
		case .absent, .unreadable:
			return (false, nil, "unavailable")
		case .present:
			guard var phrase = items.readItem(.mnemonic, eoa: eoa), var stored = items.readItem(.key, eoa: eoa) else {
				return (false, nil, "unavailable")
			}
			defer { BeamioNativeWallet.wipe(&phrase); BeamioNativeWallet.wipe(&stored) }
			var derived: [UInt8] = []
			if case .key(let k) = BeamioMnemonicDerivation.derive(phrase: String(decoding: phrase, as: UTF8.self)) { derived = k }
			defer { BeamioNativeWallet.wipe(&derived) }
			guard !derived.isEmpty, derived == [UInt8](stored),
			      BeamioNativeEthSigner.address(privateKey: derived)?.lowercased() == eoa
			else { return (false, nil, "unavailable") }
			return (true, ["eoa": eoa, "credentialKind": "mnemonic", "mnemonic": String(decoding: phrase, as: UTF8.self)], nil)
		}
	}

	/// The get answer of walletCredential: the phrase outcome plus its blob. The blob is always carried. The phrase is a `String`
	/// (the platform keeps it; it cannot be zeroed, note); the byte buffers handed to the blob are wiped by the blob code.
	static func walletCredentialBlobOutcome() -> (ok: Bool, result: [String: Any]?, error: String?) {
		guard let account = recordAccount() else {
			return (false, nil, keyRecordsMayExist() ? "unavailable" : "no_key")
		}
		let base = walletCredentialOutcome()
		guard base.ok, var result = base.result, let phrase = result["mnemonic"] as? String else { return base }
		// (upgrade path): an account without K gets it now, after its mnemonic was read in this call. An existing K is kept.
		guard BeamioWalletCredentialBlob.createIfMissing(eoa: account) else { return (false, nil, "unavailable") }
		guard let blob = BeamioWalletCredentialBlob.seal(phrase: Data(phrase.utf8), eoa: account) else {
			return (false, nil, "unavailable")
		}
		result["blob"] = blob
		return (true, result, nil)
	}

	/// The unseal answer of walletCredential: the blob opens with the account's key, and the phrase derives the current account.
	/// Any open failure (including a vault that will not open) returns `unavailable`; the phrase is never returned on failure.
	static func walletCredentialUnsealOutcome(blob: String) -> (ok: Bool, result: [String: Any]?, error: String?) {
		guard let account = recordAccount() else { return (false, nil, "no_key") }
		guard var phrase = BeamioWalletCredentialBlob.open(hex: blob, eoa: account) else { return (false, nil, "unavailable") }
		defer { BeamioNativeWallet.wipe(&phrase) }
		let text = String(decoding: phrase, as: UTF8.self)
		guard case .key(var derived) = BeamioMnemonicDerivation.derive(phrase: text) else { return (false, nil, "unavailable") }
		defer { BeamioNativeWallet.wipe(&derived) }
		guard BeamioNativeEthSigner.address(privateKey: derived)?.lowercased() == account else { return (false, nil, "unavailable") }
		return (true, ["eoa": account, "credentialKind": "mnemonic", "mnemonic": text], nil)
	}

	/// The answer of walletEoaAddress ((c), (d)): the public address of the record account, at G1 and G2. It is checked
	/// against the key the native store holds (derived address = record EOA) before it is returned. The key itself is never returned.
	static func walletEoaAddressOutcome() -> (ok: Bool, result: [String: Any]?, error: String?) {
		switch nativeGate() {
		case .g0: return (false, nil, "no_key")
		case .g1, .g2: break
		}
		guard let eoa = recordAccount(), BeamioNativeWallet.keyAccountGate(eoa: eoa) == nil,
		      let key = BeamioNativeWallet.keyStore.read(eoa: eoa) else {
			return (false, nil, "unavailable")
		}
		let derived = BeamioNativeEthSigner.address(privateKey: [UInt8](key))?.lowercased()
		guard derived == eoa else { return (false, nil, "unavailable") }
		return (true, ["eoa": eoa], nil)
	}

	/// Fields that never reach the bridge with the two page commands. A hit answers `key_over_bridge_refused`.
	static let pageCredentialFields: Set<String> = [
		"privateKeyHex", "privateKeyArmored", "pgpPrivateKeyArmored", "pgpPassphrase", "walletPrivateKey", "mnemonic",
		"recoveryCode", "pin", "password", "accountPassword",
	]

	/// The fields `identityPublic` refuses (spec): the list of, plus privateKeyArmor and encrypKeyArmored.
	static let identityCredentialFields: Set<String> = pageCredentialFields.union(["privateKeyArmor", "encrypKeyArmored"])

	/// The reqId and field checks of the two page commands. Returns the error code, or nil when the command may
	/// run. The order: reqId (answered with null when invalid), credential fields, then any other field.
	private static func pageOpenRefusal(_ body: [String: Any]) -> String? {
		if body.keys.contains(where: { pageCredentialFields.contains($0) }) { return "key_over_bridge_refused" }
		if body.keys.contains(where: { $0 != "type" && $0 != "reqId" }) { return "bad_request" }
		return nil
	}

	/// `pgpUpgradeRetry {type, reqId, accountKey}` (25.52Y.63 第 2 条): the ack, then the `pgpUpgradeState` event. The rules are in
	/// BeamioPGPUpgradeRetry. Never answers `unknown_command` (25.52Y.96 第 3 条).
	private static func pgpUpgradeRetry(_ body: [String: Any]) {
		guard let echo = BeamioChatRouteRegister.reqIdEcho(body["reqId"]) else {
			emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: NSNull(), result: nil, error: "bad_request"))
			return
		}
		let account = BeamioConetChatSignBroker.currentSignerEoa().lowercased()
		if let refused = BeamioPGPUpgradeRetry.refusal(body, account: account) {
			emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: refused))
			return
		}
		emitEvent(["type": "ack", "reqId": echo, "ok": true, "accepted": true])
		emitEvent(["type": "pgpUpgradeState", "code": BeamioPGPUpgradeRetry.decide(eoa: account).rawValue])
	}

	private static let accountCreateLock = NSLock()
	private static var pendingAccountCreateReqId: Any?
	/// Whether the open page has sent a result: a failure keeps the page open, and a close then sends nothing.
	private static var accountCreateResultSent = false
	/// The reqIds whose page has closed or ended with `ok`. Opening one of them again is `not_available`, and the set is kept for the
	/// process lifetime: a new page does not clear it. Only the current page's pointer is cleared when a page closes. The test gate helper clears it.
	private static var finishedAccountCreateKeys = Set<String>()
	/// The id of the binding query of `nativeAccountCreateOpen` that is pending; nil when none is. Cleared by the first answer.
	private static var lookupQueryId: Int?
	private static var queryCounter = 0
	/// The watchdog of a pending query: at the 10-second total, an unanswered query is answered `lookup_unavailable`.
	/// Tests shorten it.
	static var queryWatchdog: TimeInterval = BeamioAccountBindingLookup.totalBudget

	/// A reqId as a record key: a string and an integer never match.
	private static func accountCreateKey(_ id: Any) -> String {
		if let text = id as? String { return "s:" + text }
		if let number = id as? Int { return "i:\(number)" }
		return "?"
	}

	/// `nativeAccountCreateOpen {reqId, account}` (spec to): G0 only, and only after the binding lookup
	/// has found no binding. G1 and G2 answer `not_available` and open nothing.
	/// No host: `not_supported`. `ok` only when the host reports that the page is open. The page sends its one result through
	/// `BeamioNativeAccountCreate.create(store:)` (the generation and the write), which sends the result through `finishAccountCreate`.
	private static func nativeAccountCreateOpen(_ body: [String: Any]) {
		guard let echo = BeamioChatRouteRegister.reqIdEcho(body["reqId"]) else {
			emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: NSNull(), result: nil, error: "bad_request"))
			return
		}
		// The account input is the one field this command takes beyond type and reqId. It is checked as a field of its own.
		var rest = body
		rest.removeValue(forKey: "account")
		if let refused = pageOpenRefusal(rest) {
			emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: refused))
			return
		}
		guard let account = BeamioAccountBindingLookup.parse(body["account"]) else {
			emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: "bad_request"))
			return
		}
		// The host is judged first (N-21, N-25): no host is not_supported in any state. G1 and G2 then answer not_available
		// without calling the host.
		guard let host = BeamioNativeAccountCreate.onCreateRequired else {
			emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: "not_supported"))
			return
		}
		// one page at a time. While the page is open, the same reqId is answered again without showing the page, and another
		// reqId is refused. The reqId of the last page that closed or ended with `ok` is refused until another page opens.
		accountCreateLock.lock()
		let openedReqId = pendingAccountCreateReqId
		let finishedKeys = finishedAccountCreateKeys
		accountCreateLock.unlock()
		if let openedReqId {
			if sameReqId(openedReqId, echo) { emitAccountCreateAck(echo, page: "opened") } else { emitPageAck(echo, opened: false) }
			return
		}
		if finishedKeys.contains(accountCreateKey(echo)) {
			emitPageAck(echo, opened: false)
			return
		}
		// M-1: while a binding query is pending, every open is refused, the same reqId included. No second query starts.
		accountCreateLock.lock()
		let queryPending = lookupQueryId != nil
		accountCreateLock.unlock()
		if queryPending {
			emitPageAck(echo, opened: false)
			return
		}
		guard nativeGate() == .g0 else {
			emitPageAck(echo, opened: false)
			return
		}
		// step 0: the binding lookup runs before the first screen. The creation step (the host and, after it, the
		// generation) runs only on no binding, and the gate is judged again at that point.
		// the query is answered once: by the lookup, or by the watchdog at the 10-second total, whichever comes first.
		// A later answer of the same query changes nothing.
		accountCreateLock.lock()
		queryCounter += 1
		let queryId = queryCounter
		lookupQueryId = queryId
		accountCreateLock.unlock()
		let answer: (BeamioAccountBindingLookup.Outcome) -> Void = { outcome in
			accountCreateLock.lock()
			let current = lookupQueryId == queryId
			if current { lookupQueryId = nil }
			accountCreateLock.unlock()
			guard current else { return }
			switch outcome {
			case .noBinding:
				guard nativeGate() == .g0 else {
					emitPageAck(echo, opened: false)
					return
				}
				// PY.18: the creation page opens only when the admission holds: (a) legacy confirmed empty, (b) pointer empty, (c) no native
				// key, (d) no page copy, (e) no write failure latched. The binding answers (already_bound, the recovery page) are not creation and
				// are not refused by it. A refusal here is not_available with no page and no creation result; the reason is internal only.
				if BeamioShellRecord.creationRefusal(device: BeamioShellRecord.productionDevice.load(), store: BeamioShellRecord.EncryptedShellRecordStore.production) != nil {
					emitPageAck(echo, opened: false)
					return
				}
				// A page that opened while the lookup ran holds the one page: the same reqId is answered again, another is refused.
				accountCreateLock.lock()
				let openedMeanwhile = pendingAccountCreateReqId
				accountCreateLock.unlock()
				if let openedMeanwhile {
					if sameReqId(openedMeanwhile, echo) { emitAccountCreateAck(echo, page: "opened") } else { emitPageAck(echo, opened: false) }
					return
				}
				let opened = host()
				if opened {
					accountCreateLock.lock()
					pendingAccountCreateReqId = echo
					accountCreateResultSent = false
					// a new page does not clear the set of finished reqIds.
					accountCreateLock.unlock()
					emitAccountCreateAck(echo, page: "opened")
				} else {
					emitPageAck(echo, opened: false)
				}
			case .alreadyBound:
				// No creation page and no EOA. The open is answered `ok:true` with `page: none`: the outcome is the result
				// event's code, which tells the page to open the recovery page (step 4).
				emitAccountCreateAck(echo, page: "none")
				emitResultEvent(accountCreateResultEvent(reqId: echo, code: "already_bound"))
			case .unavailable:
				// Nothing is generated and no first screen is shown; the page retries (step 3). Answered `ok:true`, `page: none`.
				emitAccountCreateAck(echo, page: "none")
				emitResultEvent(accountCreateResultEvent(reqId: echo, code: "lookup_unavailable"))
			}
		}
		DispatchQueue.main.asyncAfter(deadline: .now() + queryWatchdog) {
			answer(.unavailable("timeout"))
		}
		BeamioAccountBindingLookup.run(account, completion: answer)
	}

	/// Whether a creation page is open for `nativeAccountCreateOpen`. Nothing is generated without one.
	static func accountCreatePageOpen() -> Bool {
		accountCreateLock.lock()
		defer { accountCreateLock.unlock() }
		return pendingAccountCreateReqId != nil
	}

	/// The page's `nativeAccountCreateResult` (25.52Y.137 第 6 项, 25.52Y.138 第 1 项): `{type, reqId, ok, result: {code, eoa?, cleanupPending?}}`.
	/// `ok` is true only for code `ok`. `cleanupPending` appears only with `ok` (false: no pending mark). `eoa` appears only with `ok` and `already_exists`.
	static func accountCreateResultEvent(reqId: Any, code: String, eoa: String? = nil) -> [String: Any] {
		var result: [String: Any] = ["code": code]
		if code == "ok" { result["cleanupPending"] = false }
		if let eoa, code == "ok" || code == "already_exists" { result["eoa"] = eoa }
		return ["type": "nativeAccountCreateResult", "reqId": reqId, "ok": code == "ok", "result": result]
	}

	/// What the intake did with one native result (group A). `forwarded` is true only when the event went to the
	/// page; a drop carries its reason code and, for `field_not_allowed`, the names of the fields (never their values).
	struct AccountCreateDelivery: Equatable {
		let forwarded: Bool
		let reason: String?
		let fields: [String]

		static let forward = AccountCreateDelivery(forwarded: true, reason: nil, fields: [])
		static func drop(_ reason: String, fields: [String] = []) -> AccountCreateDelivery {
			AccountCreateDelivery(forwarded: false, reason: reason, fields: fields)
		}
	}

	private static let accountCreateFields: Set<String> = ["type", "reqId", "code", "eoa"]
	/// The result codes of the creation page (Y.163 第 12 項 adds not_ready).
	private static let accountCreateCodes: Set<String> = [
		"ok", "cancelled", "already_exists", "write_failed", "readback_failed", "already_bound", "lookup_unavailable", "not_ready", "bad_request",
	]

	/// The native layer's one result for the open creation page. Every result that carries the page's
	/// reqId counts as a result of the page, forwarded or dropped (NC-16). A failure keeps the page open for a retry;
	/// `ok` (and `cancelled`) close it. A result with another reqId is dropped and changes nothing.
	@discardableResult
	static func deliverAccountCreateResult(_ raw: [String: Any]) -> AccountCreateDelivery {
		accountCreateLock.lock()
		guard let reqId = pendingAccountCreateReqId else {
			accountCreateLock.unlock()
			return .drop("no_page")
		}
		guard let given = raw["reqId"], sameReqId(given, reqId) else {
			accountCreateLock.unlock()
			return .drop("reqid_mismatch")
		}
		accountCreateResultSent = true
		// step 1: a field outside the base set is refused as a whole. The W fields (privateKeyArmor, mnemonicPhrase, recoveryWords) are outside it: they never reach the page (25.52Y.148).
		let extra = raw.keys.filter { !accountCreateFields.contains($0) }.sorted()
		if !extra.isEmpty {
			accountCreateLock.unlock()
			return .drop("field_not_allowed", fields: extra)
		}
		guard raw["type"] as? String == "nativeAccountCreateResult" else {
			accountCreateLock.unlock()
			return .drop("unknown_type")
		}
		guard let code = raw["code"] as? String, accountCreateCodes.contains(code) else {
			accountCreateLock.unlock()
			return .drop("unknown_code")
		}
		var eoaOut: String?
		if code == "ok" {
			guard let eoa = raw["eoa"] as? String, isCanonicalAddress(eoa), eoa == eoa.lowercased() else {
				accountCreateLock.unlock()
				return .drop("eoa_invalid")
			}
			eoaOut = eoa
			finishedAccountCreateKeys.insert(accountCreateKey(reqId))
			pendingAccountCreateReqId = nil
		} else {
			// 25.52X.4: `already_exists` may carry the public eoa (lower case, canonical); no other failure may.
			if let carried = raw["eoa"] {
				guard code == "already_exists", let text = carried as? String, isCanonicalAddress(text), text == text.lowercased() else {
					accountCreateLock.unlock()
					return .drop("eoa_not_allowed")
				}
				eoaOut = text
			}
			if code == "cancelled" {
				finishedAccountCreateKeys.insert(accountCreateKey(reqId))
				pendingAccountCreateReqId = nil
			}
		}
		accountCreateLock.unlock()
		let event = accountCreateResultEvent(reqId: reqId, code: code, eoa: eoaOut)
		emitResultEvent(event)
		return .forward
	}

	/// The same reqId in either form the bridge uses (an integer or a string); a different type never matches.
	private static func sameReqId(_ a: Any, _ b: Any) -> Bool {
		if let x = a as? String, let y = b as? String { return x == y }
		if let x = a as? Int, let y = b as? Int { return x == y }
		return false
	}

	/// The SDK's own result for the open page: built here and checked by the same intake as a native result.
	@discardableResult
	static func finishAccountCreate(code: String, eoa: String?) -> Bool {
		accountCreateLock.lock()
		let reqId = pendingAccountCreateReqId
		accountCreateLock.unlock()
		guard let reqId else { return false }
		var raw: [String: Any] = ["type": "nativeAccountCreateResult", "reqId": reqId, "code": code]
		if let eoa { raw["eoa"] = eoa }
		return deliverAccountCreateResult(raw).forwarded
	}

	/// The page is closed by the user: `cancelled` when no result was produced for this page, nothing when one was.
	@discardableResult
	static func closeAccountCreatePage() -> Bool {
		accountCreateLock.lock()
		guard let reqId = pendingAccountCreateReqId else {
			accountCreateLock.unlock()
			return false
		}
		let sent = accountCreateResultSent
		finishedAccountCreateKeys.insert(accountCreateKey(reqId))
		pendingAccountCreateReqId = nil
		accountCreateResultSent = false
		accountCreateLock.unlock()
		if !sent { emitEvent(accountCreateResultEvent(reqId: reqId, code: "cancelled")) }
		return true
	}

	/// The ack of an account-create open: `ok: true` with `page` ("opened" when the creation page is open, "none" when no page
	/// is opened and the outcome is a result event). A refusal has no `page` (see `emitPageAck`).
	private static func emitAccountCreateAck(_ echo: Any, page: String) {
		emitEvent(["type": "ack", "reqId": echo, "ok": true, "page": page])
	}

	/// The ack of a page command: `{type, reqId, ok: true}` when the page is open, `not_available` otherwise.
	private static func emitPageAck(_ echo: Any, opened: Bool) {
		var ack: [String: Any] = ["type": "ack", "reqId": echo, "ok": opened]
		if !opened { ack["error"] = "not_available" }
		emitEvent(ack)
	}

	/// The reqId of the recovery page that is open and has not reported yet (one result per opened page).
	private static var pendingRecoveryReqId: Any?
	/// Whether the open recovery page has produced a result: a failure keeps the page open, and a close then sends nothing.
	private static var recoveryResultSent = false
	private static let recoveryLock = NSLock()

	/// `nativeRecoveryOpen {reqId}` (spec,.2): opens the native recovery page. The page sends one
	/// `nativeRecoveryResult` for this reqId through `finishRecovery`. A second open while one is pending: `not_available`.
	private static func nativeRecoveryOpen(_ body: [String: Any]) {
		guard let echo = BeamioChatRouteRegister.reqIdEcho(body["reqId"]) else {
			emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: NSNull(), result: nil, error: "bad_request"))
			return
		}
		if let refused = pageOpenRefusal(body) {
			emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: refused))
			return
		}
		guard let host = BeamioNativeRecovery.onRecoveryRequired else {
			emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: "not_supported"))
			return
		}
		recoveryLock.lock()
		let busy = pendingRecoveryReqId != nil
		recoveryLock.unlock()
		if busy {
			emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: "not_available"))
			return
		}
		let opened = host(BeamioConetChatSignBroker.currentSignerEoa().lowercased())
		if opened {
			recoveryLock.lock()
			pendingRecoveryReqId = echo
			recoveryResultSent = false
			recoveryLock.unlock()
		}
		emitPageAck(echo, opened: opened)
	}

	/// The one `nativeRecoveryResult` of the open recovery page. Returns false when no page is pending. The codes
	/// are the page codes; `eoa` only with `ok` (a lower-case address), `cooldownSec` only with `backoff`.
	@discardableResult
	static func finishRecovery(code: String, eoa: String?, cooldownSec: Int?) -> Bool {
		recoveryLock.lock()
		guard let reqId = pendingRecoveryReqId else {
			recoveryLock.unlock()
			return false
		}
		// One result per confirmation: a failure keeps the page open for a retry; `ok` and `cancelled` close it.
		recoveryResultSent = true
		if code == "ok" || code == "cancelled" { pendingRecoveryReqId = nil }
		recoveryLock.unlock()
		var event: [String: Any] = ["type": "nativeRecoveryResult", "reqId": reqId, "code": code]
		// 25.52Y.152: the ok answer is flat {type, reqId, code, eoa}. No key, phrase, recovery words or PGP field is carried by any answer.
		if code == "ok", let eoa, isCanonicalAddress(eoa) {
			event["eoa"] = eoa.lowercased()
		}
		// 25.52X.4: already_exists carries the public account, when the native layer derived and persisted it. No other answer carries it.
		if code == "already_exists", let eoa, isCanonicalAddress(eoa) {
			event["eoa"] = eoa.lowercased()
		}
		if code == "backoff", let cooldownSec {
			event["cooldownSec"] = cooldownSec
		}
		emitResultEvent(event)
		return true
	}

	/// Whether a recovery page is open and has not closed. A failure result leaves it open.
	static func recoveryPageOpen() -> Bool {
		recoveryLock.lock()
		defer { recoveryLock.unlock() }
		return pendingRecoveryReqId != nil
	}

	/// The recovery page is closed by the user: `cancelled` when no result was produced for this page, nothing when one was.
	@discardableResult
	static func closeRecoveryPage() -> Bool {
		recoveryLock.lock()
		guard let reqId = pendingRecoveryReqId else {
			recoveryLock.unlock()
			return false
		}
		let sent = recoveryResultSent
		pendingRecoveryReqId = nil
		recoveryResultSent = false
		recoveryLock.unlock()
		if !sent { emitEvent(["type": "nativeRecoveryResult", "reqId": reqId, "code": "cancelled"]) }
		return true
	}

	private static func isCanonicalAddress(_ text: String) -> Bool {
		text.count == 42 && text.hasPrefix("0x") && text.dropFirst(2).allSatisfy { $0.isHexDigit }
	}

	/// `gossipSign {reqId, kind, message}` (spec). `kind` defaults to `gossip`. The answer is the signature only;
	/// a refused string gets its vector code and no signature.
	/// an optional top-level `sendId` must be a non-empty string.,: an envelope or group request of a new page
	/// (init declared deferAck) carries `inboundGeneration`; missing, or of the wrong type, it is bad_request. An old page may omit it: its
	/// request takes the generation at arrival. A value of the wrong type is bad_request for any page. None of these fields enters the
	/// signed bytes, which cover `message` only.
	private static func gossipSign(_ body: [String: Any]) {
		let reqId = body["reqId"] as? Int ?? -1
		let kind = body["kind"] as? String ?? "gossip"
		let message = body["message"] as? String ?? ""
		if let raw = body["sendId"] {
			guard let id = raw as? String, !id.isEmpty else {
				ack(reqId, ok: false, error: "bad_request")
				return
			}
		}
		// the session's account must be the signer. A request of a generation that is no longer current is dropped.
		if ["envelope", "group"].contains(kind) {
			let presented = body["inboundGeneration"] != nil
			let requested = parseInboundGeneration(body["inboundGeneration"])
			if presented, requested == nil {
				ack(reqId, ok: false, error: "bad_request")
				return
			}
			guard let s = currentSession() else {
				ack(reqId, ok: false, error: "not_ready")
				return
			}
			if s.deferAck, requested == nil {
				ack(reqId, ok: false, error: "bad_request")
				return
			}
			let signer = BeamioConetChatSignBroker.currentSignerEoa()
			guard !signer.isEmpty, signer == s.eoa.lowercased() else {
				ack(reqId, ok: false, error: "signer_mismatch")
				return
			}
			if s.deferAck, let requested, requested != BeamioInboxIO.generation { return }
		}
		switch BeamioGossipSign.sign(kind: kind, message: message, eoa: BeamioConetChatSignBroker.currentSignerEoa()) {
		case .success(let signature): ack(reqId, ok: true, result: ["signature": signature])
		case .failure(let code): ack(reqId, ok: false, error: code.rawValue)
		}
	}

	/// X-21 is retired (spec): `walletTransferOnce`, `walletTransferStatus` and `walletTransferSwitched` answer
	/// `not_supported` for any argument. No event, no bytes, no state change.
	private static func x21Retired(_ body: [String: Any]) {
		ack(body["reqId"] as? Int ?? -1, ok: false, error: "not_supported")
	}

	/// The public addresses of the keys held: lower case, unique, sorted. nil when any key is unreadable or the enumeration fails (fail closed).
	private static func accountSelectEntries() -> [String]? {
		// Y.163 第 31、32、34(3) 項: the accounts are the valid mnemonics. An invalid or unreadable mnemonic, or a failed listing, is nil.
		let inventory = BeamioNativeMnemonicInventory.read(store: BeamioNativeWallet.keyStore)
		// The same judgement as the snapshot (requirement): a confirmed invalid mnemonic is no credential and is not a failure; an unconfirmed or
		// unreadable one is a read failure (nil).
		guard inventory.enumerated, !inventory.readFailed else { return nil }
		return inventory.valid.map { $0.eoa }.sorted()
	}

	/// method Y: the account whose native record is a v3 envelope, when it is the account of this device (no pointer yet, or the pointer names it).
	private static func cipherAccountOfDevice() -> String? {
		guard let eoa = BeamioCipherUnlock.cipherAccount(store: BeamioNativeWallet.keyStore) else { return nil }
		let pointer = BeamioNativeAccountPointer.get().lowercased()
		return pointer.isEmpty || pointer == eoa ? eoa : nil
	}

	// passcodeStatus and passcodeRun retired: the bridge answers unknown_command.

	/// The cleanup environment of the command. The product's own; a test replaces it with an in-memory one.
	nonisolated(unsafe) static var accountCleanupEnvironment: () -> BeamioAccountCleanup.Environment = { BeamioAccountCleanupProduction.environment() }
	/// Repeated callbacks run one after another: a second run starts only when the first has finished, and then finds what is left (idempotent by what it finds).
	private static let accountCleanupLock = NSLock()

	/// `accountCleanupOld {accountKey, idempotencyKey}` (v196 section 216). The page sends it once both sides read back the same address. The answer is the
	/// accountCleanupAck of `BeamioAccountCleanup.Answer.ack`; the bridge envelope has already refused a body without a reqId (bad_request, null reqId) before this runs. Not a key over the bridge: only an address and a name.
	private static func accountCleanupOld(_ body: [String: Any]) {
		// r1 (decision 7): paused. Nothing is read for deletion and nothing is deleted; the answer keeps the page's pending marker.
		guard BeamioAccountCleanup.deletionAllowed else {
			guard let echo = BeamioChatRouteRegister.reqIdEcho(body["reqId"]) else { return }
			emitEvent(BeamioAccountCleanup.Answer(ok: false, error: "clear_incomplete", cleanupPending: true, keptUnattributed: 0, deleted: 0).ack(reqId: echo))
			return
		}
		let key = body["accountKey"] as? String ?? ""
		let idem = body["idempotencyKey"] as? String ?? ""
		accountCleanupLock.lock()
		let answer = BeamioAccountCleanup.run(accountKey: key, idempotencyKey: idem, env: accountCleanupEnvironment())
		accountCleanupLock.unlock()
		NSLog("[BeamioConetChat] accountCleanupOld ok=%d error=%@ pending=%d kept=%d deleted=%d", answer.ok ? 1 : 0, answer.error ?? "-", answer.cleanupPending ? 1 : 0, answer.keptUnattributed, answer.deleted)
		guard let echo = BeamioChatRouteRegister.reqIdEcho(body["reqId"]) else { return }
		emitEvent(answer.ack(reqId: echo))
	}

	// MARK: - Call layer entry (no page involved)

	/// Native call layer: a VoIP push arrived, a call rings or is up, or the app
	/// came to the foreground. Opens / resumes the mailbox listen from the stored
	/// identity. Same as `startFromStore`.
	@discardableResult
	public static func wake(reason: String) -> Bool {
		// the first moment of a wake: the OpenPGP page boots now, so that the offer that arrives next does not wait for a cold boot
		BeamioOpenPgpHost.shared.prewarm()
		return startFromStore(reason: reason)
	}

	/// Native call layer: the call is over. Applies an owed background pause now.
	public static func release(reason: String) {
		DispatchQueue.main.async {
			if pauseOwed, keepListenWhile?() != true {
				NSLog("[BeamioConetChat] released (%@); owed pause applied", reason)
				requestPause()
			}
		}
	}

	/// Every listen path reports its status here. A listen handshake sends the unconfirmed acks again now.
	private static func noteListenStatus(_ status: String, _ detail: String?) {
		listenConnected = status == "listening"
		if status == "listening", detail == "handshake" { retryUnconfirmedGossipAcksNow() }
	}

	private static func emitStatus(_ status: String, _ detail: String?) {
		noteListenStatus(status, detail)
		var payload: [String: Any] = ["status": status]
		if let detail { payload["detail"] = detail }
		emitEvent(["type": "event:status", "payload": payload])
	}

	static let setRoutesMaxEntries = 256
	static let setRoutesMaxArmorBytes = 32 * 1024
	static let receiptQueueMax = 128
	static let receiptQueueTTL: TimeInterval = 600

	/// The peer's mailbox route public key from the last `setRoutes` entry for `eoa`, when present.
	/// Memory only; a missing route does not fail the lookup alone. Used by Voice V4 relay-key checks.
	static func peerMailboxRouteArmor(eoa: String) -> String? {
		guard let s = currentSession() else { return nil }
		let want = normalizeAddress(eoa)
		for entry in s.routes {
			let addr = normalizeAddress(String(entry["eoaAddress"] as? String ?? entry["eoa"] as? String ?? ""))
			guard addr == want else { continue }
			let armor = entry["routerArmoredPublicKey"] as? String ?? ""
			return armor.contains("BEGIN PGP PUBLIC KEY") ? armor : nil
		}
		return nil
	}

	/// `setRoutes`: a full replacement of the peers' routes. `eoa` is required and must be the session's account.
	/// More than 256 entries, an armor over 32 KB or a non-array answers `bad_request` and changes nothing; an unusable entry is dropped alone.
	/// Memory only; the log keeps counts. Internal for the tests.
	static func handleSetRoutes(_ body: [String: Any]) {
		let reqId = body["reqId"] as? Int ?? -1
		func reply(_ ok: Bool, _ error: String? = nil, _ result: [String: Any]? = nil) {
			if reqId >= 0 { ack(reqId, ok: ok, result: result, error: error) }
		}
		guard let s = currentSession() else { reply(false, "not_ready"); return }
		guard let eoaRaw = body["eoa"] as? String, !eoaRaw.isEmpty else { reply(false, "bad_request"); return }
		guard !s.eoa.isEmpty, normalizeAddress(eoaRaw) == normalizeAddress(s.eoa) else {
			reply(false, "signer_mismatch")
			return
		}
		guard let raw = body["routes"] as? [Any], raw.count <= setRoutesMaxEntries else { reply(false, "bad_request"); return }
		var byEoa: [String: [String: Any]] = [:]
		var order: [String] = []
		var dropped = 0
		for item in raw {
			guard let entry = item as? [String: Any] else { dropped += 1; continue }
			let userPgp = entry["userPublicKeyArmored"] as? String ?? ""
			let routerPgp = entry["routerArmoredPublicKey"] as? String ?? ""
			if userPgp.utf8.count > setRoutesMaxArmorBytes || routerPgp.utf8.count > setRoutesMaxArmorBytes {
				reply(false, "bad_request")
				return
			}
			let eoa = normalizeAddress(String(entry["eoaAddress"] as? String ?? entry["eoa"] as? String ?? ""))
			guard isEvmAddress(eoa), userPgp.contains("BEGIN PGP PUBLIC KEY"), routerPgp.contains("BEGIN PGP PUBLIC KEY") else {
				dropped += 1
				continue
			}
			if byEoa[eoa] == nil { order.append(eoa) }
			byEoa[eoa] = ["eoaAddress": eoa, "userPublicKeyArmored": userPgp, "routerArmoredPublicKey": routerPgp]
		}
		s.routes = order.compactMap { byEoa[$0] }
		emitEvent(["type": "event:log", "level": "info", "message": "setRoutes kept=\(order.count) dropped=\(dropped)"])
		reply(true, nil, ["accepted": order.count, "dropped": dropped])
		flushQueuedReceipts(session: s)
	}

	private static func isEvmAddress(_ a: String) -> Bool {
		a.count == 42 && a.hasPrefix("0x") && a.dropFirst(2).allSatisfy { $0.isHexDigit }
	}

	private static func handleSetNodes(_ body: [String: Any]) {
		guard let s = currentSession() else { return }
		if let nodes = body["nodes"] as? [[String: Any]] {
			s.nodes = parseNodes(nodes)
			persistEntryKeys(s.nodes)
		}
	}

	/// Keeps an entry's PGP key in the device roster, so a background listen and a later send have it without the page.
	/// Only fills a node whose stored key is empty: the chain roster stays the source, and no node is added or removed.
	static func persistEntryKeys(_ nodes: [Node]) {
		let keyed = nodes.filter { !$0.armoredPublicKey.isEmpty }
		guard !keyed.isEmpty else { return }
		var roster = BeamioChatPgpKeychain.loadSiNodes()
		guard !roster.isEmpty else { return }
		var changed = false
		for n in keyed {
			guard let ip = BeamioSiCipherPost.normalizeIp(n.ip) else { continue }
			for i in roster.indices where roster[i].ip == ip && roster[i].armoredPublicKey.isEmpty {
				roster[i].armoredPublicKey = n.armoredPublicKey
				changed = true
			}
		}
		if changed { _ = BeamioChatPgpKeychain.storeChainRoster(nodes: roster, mailboxIp: nil) }
	}

	// MARK: - Send

	/// the generation a page request was initiated in. A new page (its init declared deferAck) sends `inboundGeneration`
	/// at the top level; a missing or invalid value gives nil, and the request is bad_request. An old page does not send it: the generation at
	/// arrival is taken.
	static func initiationGeneration(_ s: Session, body: [String: Any]) -> Int? {
		// (audit of 03b56bf): a field present with the wrong type is bad_request from any page, a new page or an old one.
		if body["inboundGeneration"] != nil, parseInboundGeneration(body["inboundGeneration"]) == nil {
			return nil
		}
		guard s.deferAck else { return BeamioInboxIO.generation }
		return parseInboundGeneration(body["inboundGeneration"])
	}

	/// a single send. Every answer goes through `reply`, which answers only while the request's generation (`initiated`)
	/// is still current. The generation is checked before signing, before the POST, and before each answer; an expired request is silent.
	/// A valid request still in flight after `inFlightTimeout` answers send_timeout, once.
	private static func handleSend(_ body: [String: Any]) {
		let reqId = body["reqId"] as? Int ?? 0
		// v109 section 122: the chat mailbox carries no audio, video or channel control. Judged before the session, the sendId and anything else.
		if BeamioVoiceMailboxGuard.refusesChatText(String(body["payload"] as? String ?? "")) {
			ack(reqId, ok: false, error: "not_supported")
			return
		}
		guard let s = currentSession(),
		      let to = body["to"] as? [String: Any]
		else {
			ack(reqId, ok: false, error: "not_ready")
			return
		}
		guard let initiated = initiationGeneration(s, body: body) else {
			(body["_receiptDone"] as? () -> Void)?()
			ack(reqId, ok: false, error: "bad_request")
			return
		}
		let payload = String(body["payload"] as? String ?? "")
		let targetEoa = String(to["eoaAddress"] as? String ?? "")
		if let voiceErr = BeamioVoiceV4OutgoingGuard.live.check(
			payload: payload,
			localEoa: s.eoa,
			targetEoa: targetEoa,
			nowMs: Int64(Date().timeIntervalSince1970 * 1000)
		) {
			(body["_receiptDone"] as? () -> Void)?()
			ack(reqId, ok: false, error: voiceErr)
			return
		}
		let receiptDone = body["_receiptDone"] as? () -> Void
		let reply = BeamioInFlightReply(timeout: inFlightTimeout, isCurrent: { BeamioInboxIO.generation == initiated }) { ok, result, error in
			ack(reqId, ok: ok, result: result, error: error)
			receiptDone?()
		}
		let sendId = String(body["sendId"] as? String ?? UUID().uuidString)
		let noPush = (body["beamioNoPush"] as? Bool) ?? false
		let userPgp = String(to["userPublicKeyArmored"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
		let mailboxRoute = String(to["routerArmoredPublicKey"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
		// a sendId this session has sent, or has in flight, is not posted again. A retry joins the send in flight, or is
		// answered from the stored result; each request is answered once.
		switch s.joinSend(sendId, answer: { ok, result, error in reply.send(ok: ok, result: result, error: error) }) {
		case .started:
			break
		case .joined:
			return
		case .replayed(let ok, let result, let error):
			reply.send(ok: ok, result: result, error: error)
			return
		}
		// The answer of this request. `posted`: its POST was made, so the sendId keeps the result for its retries.
		func answer(_ ok: Bool, _ result: [String: Any]?, _ error: String?, posted: Bool) {
			s.finishSend(sendId, ok: ok, result: result, error: error, posted: posted)
			reply.send(ok: ok, result: result, error: error)
		}
		guard userPgp.contains("BEGIN PGP PUBLIC KEY") else {
			answer(false, nil, "missing_recipient_pgp", posted: false)
			return
		}
		// Every send is wrapped to the recipient's mailbox route key, so the entry
		// never sees the recipient key ID. Without that route: not sent.
		guard mailboxRoute.contains("BEGIN PGP PUBLIC KEY") else {
			answer(false, nil, "recipient_mailbox_unknown", posted: false)
			return
		}
		let host = BeamioOpenPgpHost.shared
		// before signing.
		guard BeamioInboxIO.generation == initiated else {
			receiptDone?()
			s.forgetSend(sendId)
			return
		}
		requestSessionSignature(s, message: payload) { signResult in
			switch signResult {
			case .failure(let err):
				answer(false, nil, signFailureCode(err), posted: false)
			case .success(let signature):
				let envelope: [String: Any] = [
					"timestamp": Int(Date().timeIntervalSince1970 * 1000),
					"text": payload,
					"from": s.eoa,
					"signMessage": signature,
				]
				host.encryptUtf8JsonBase64(jsonObject: envelope, recipientPublicArmor: userPgp) { encResult in
					switch encResult {
					case .failure:
						answer(false, nil, "encrypt_failed", posted: false)
					case .success(let armor):
						func postInner(_ finalArmor: String) {
							// /: before the POST.
							guard BeamioInboxIO.generation == initiated else {
								receiptDone?()
								s.forgetSend(sendId)
								return
							}
							DispatchQueue.global(qos: .userInitiated).async {
								let ok = postToEntriesSync(armor: finalArmor, mailboxRoute: mailboxRoute, session: s)
								DispatchQueue.main.async {
									answer(true, ["sent": ok, "sendId": sendId], nil, posted: true)
								}
							}
						}
						host.wrapArmorToMailboxWork(
							innerArmor: armor,
							mailboxRoutePublicArmor: mailboxRoute,
							noPush: noPush
						) { wrapResult in
							switch wrapResult {
							case .failure:
								answer(false, nil, "wrap_failed", posted: false)
							case .success(let wrapped):
								postInner(wrapped)
							}
						}
					}
				}
			}
		}
	}

	// MARK: - Group

	/// to: a group text, with the same stages as a single send. Each member's POST is checked before it goes out.
	private static func handleSendGroup(_ body: [String: Any]) {
		let reqId = body["reqId"] as? Int ?? 0
		if let request = body["request"] as? [String: Any],
		   BeamioVoiceMailboxGuard.refusesChatText(String(request["body"] as? String ?? request["text"] as? String ?? "")) {
			ack(reqId, ok: false, error: "not_supported")
			return
		}
		guard let s = currentSession(),
		      let request = body["request"] as? [String: Any],
		      let roster = request["roster"] as? [String: Any],
		      let members = roster["members"] as? [[String: Any]]
		else {
			ack(reqId, ok: false, error: "bad_group_request")
			return
		}
		guard let initiated = initiationGeneration(s, body: body) else {
			ack(reqId, ok: false, error: "bad_request")
			return
		}
		let reply = BeamioInFlightReply(timeout: inFlightTimeout, isCurrent: { BeamioInboxIO.generation == initiated }) { ok, result, error in
			ack(reqId, ok: ok, result: result, error: error)
		}
		let bodyText = String(request["body"] as? String ?? request["text"] as? String ?? "")
		let host = BeamioOpenPgpHost.shared
		// before signing.
		guard BeamioInboxIO.generation == initiated else { return }
		requestSessionSignature(s, message: bodyText) { signResult in
			guard case .success(let signature) = signResult else {
				if case .failure(let err) = signResult {
					reply.send(ok: false, error: signFailureCode(err, fallback: "group_sign_failed"))
				}
				return
			}
			let envelope: [String: Any] = [
				"timestamp": Int(Date().timeIntervalSince1970 * 1000),
				"text": bodyText,
				"from": s.eoa,
				"signMessage": signature,
				"groupId": String(request["groupId"] as? String ?? roster["groupId"] as? String ?? ""),
			]
			DispatchQueue.global(qos: .userInitiated).async {
				var delivered = 0
				let group = DispatchGroup()
				let deliverLock = NSLock()
				for member in members {
					let pgp = String(member["userPublicKeyArmored"] as? String
						?? member["pgpPublicKeyArmored"] as? String ?? "")
					let route = String(member["routerArmoredPublicKey"] as? String ?? "")
					// Wrapped to the member's mailbox: no route, no delivery.
					guard pgp.contains("BEGIN PGP PUBLIC KEY"), route.contains("BEGIN PGP PUBLIC KEY") else { continue }
					group.enter()
					host.encryptUtf8JsonBase64(jsonObject: envelope, recipientPublicArmor: pgp) { enc in
						guard case .success(let userArmor) = enc else { group.leave(); return }
						host.wrapArmorToMailboxWork(innerArmor: userArmor, mailboxRoutePublicArmor: route, noPush: false) { wrap in
							defer { group.leave() }
							guard case .success(let armor) = wrap else { return }
							// /: before each member's POST.
							guard BeamioInboxIO.generation == initiated else { return }
							let ok = postToEntriesSync(armor: armor, mailboxRoute: route, session: s)
							if ok {
								deliverLock.lock()
								delivered += 1
								deliverLock.unlock()
							}
						}
					}
				}
				group.wait()
				DispatchQueue.main.async {
					reply.send(ok: true, result: ["delivered": delivered, "members": members.count])
				}
			}
		}
	}

	private static func handleIssueGroupRoster(_ body: [String: Any]) {
		let reqId = body["reqId"] as? Int ?? 0
		if let request = body["request"] as? [String: Any],
		   let members = (request["roster"] as? [String: Any])?["members"] as? [[String: Any]],
		   !members.isEmpty {
			handleSendGroup(body)
			return
		}
		ack(reqId, ok: true, result: ["ok": true])
	}

	private static func handleIssueGroupTombstone(_ body: [String: Any]) {
		let reqId = body["reqId"] as? Int ?? 0
		if body["request"] != nil {
			handleSendGroup(body)
			return
		}
		ack(reqId, ok: true, result: ["ok": true])
	}

	// MARK: - Presence / native wake

	private static func handleQueryPresence(_ body: [String: Any]) {
		let reqId = body["reqId"] as? Int ?? 0
		guard let s = currentSession() else {
			ack(reqId, ok: false, error: "not_ready")
			return
		}
		let target = normalizeAddress(String(body["targetWallet"] as? String ?? body["wallet"] as? String ?? ""))
		let routeKey = String(body["routerArmoredPublicKey"] as? String
			?? (body["route"] as? [String: Any])?["routerArmoredPublicKey"] as? String ?? "")
		guard !target.isEmpty, routeKey.contains("BEGIN PGP PUBLIC KEY") else {
			ack(reqId, ok: false, error: "bad_presence")
			return
		}
		postSignedMailboxCommand(
			session: s,
			routerArmoredPublicKey: routeKey,
			command: [
				"command": "wallet_online_query",
				"walletAddress": s.eoa,
				"targetWallet": target,
				"timestamp": Int(Date().timeIntervalSince1970),
			]
		) { ok, _ in
			ack(reqId, ok: true, result: ["ok": ok, "online": false, "wallet": target])
			if ok {
				emitEvent([
					"type": "event:presence",
					"payload": ["wallet": target, "online": true, "ok": true],
				])
			}
		}
	}

	private static func handleQueryNativeWake(_ body: [String: Any]) {
		let reqId = body["reqId"] as? Int ?? 0
		guard let s = currentSession() else {
			ack(reqId, ok: false, error: "not_ready")
			return
		}
		let target = normalizeAddress(String(body["targetWallet"] as? String ?? body["wallet"] as? String ?? ""))
		let routeKey = String(body["routerArmoredPublicKey"] as? String
			?? (body["route"] as? [String: Any])?["routerArmoredPublicKey"] as? String ?? "")
		guard !target.isEmpty, routeKey.contains("BEGIN PGP PUBLIC KEY") else {
			ack(reqId, ok: false, error: "bad_native_wake")
			return
		}
		postSignedMailboxCommand(
			session: s,
			routerArmoredPublicKey: routeKey,
			command: [
				"command": "wallet_native_wake_query",
				"walletAddress": s.eoa,
				"targetWallet": target,
				"timestamp": Int(Date().timeIntervalSince1970),
			]
		) { ok, _ in
			ack(reqId, ok: true, result: ["ok": ok, "nativeWakeable": false, "wallet": target])
			if ok {
				emitEvent([
					"type": "event:nativeWake",
					"payload": ["wallet": target, "nativeWakeable": true, "ok": true],
				])
			}
		}
	}

	// MARK: - History

	/// `historyDeleteMessage`: one message, by (convKey, messageId = sendKey). Exactly one ack. The page record is not written.
	private static func historyDeleteMessage(_ body: [String: Any]) {
		guard let echo = BeamioChatRouteRegister.reqIdEcho(body["reqId"]) else {
			emitEvent(["type": "ack", "reqId": NSNull(), "ok": false, "error": "bad_request"])
			return
		}
		// the key record exists and cannot be read at G2: not_ready, once, nothing deleted (not busy).
		if historyKeyUnreadable() {
			emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: "not_ready"))
			return
		}
		let convKey = body["convKey"] as? String ?? ""
		guard isDeleteConvKey(convKey) else { return deleteAck(echo, ["code": "bad_request", "names": ["convKey"]]) }
		let messageId = body["messageId"] as? String ?? ""
		guard isDeleteMessageId(messageId) else { return deleteAck(echo, ["code": "bad_request", "names": ["messageId"]]) }
		guard let store = currentSession()?.localStore, let deleted = store.deleteMessage(convKey: convKey, sendKey: messageId) else {
			return deleteAck(echo, ["code": "busy"])
		}
		deleteAck(echo, ["code": "ok", "deleted": deleted])
	}

	/// `historyDeleteConversation`: one conversation, by convKey. Exactly one ack. The page record is not written.
	private static func historyDeleteConversation(_ body: [String: Any]) {
		guard let echo = BeamioChatRouteRegister.reqIdEcho(body["reqId"]) else {
			emitEvent(["type": "ack", "reqId": NSNull(), "ok": false, "error": "bad_request"])
			return
		}
		// the key record exists and cannot be read at G2: not_ready, once, nothing deleted (not busy).
		if historyKeyUnreadable() {
			emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: "not_ready"))
			return
		}
		let convKey = body["convKey"] as? String ?? ""
		guard isDeleteConvKey(convKey) else { return deleteAck(echo, ["code": "bad_request", "names": ["convKey"]]) }
		guard let store = currentSession()?.localStore, let deleted = store.deleteConversation(convKey: convKey) else {
			return deleteAck(echo, ["code": "busy"])
		}
		deleteAck(echo, ["code": "ok", "deleted": deleted])
	}

	/// The ack of a deletion: one `ack` envelope, the result in `result`.
	/// the current session's account has a key record that cannot be read (a storage-derived Locked, not the passcode lock).
	private static func historyKeyUnreadable() -> Bool {
		let account = currentSession()?.eoa ?? ""
		return !account.isEmpty && BeamioNativeWallet.keyStore.keyRecordState(eoa: account) == .unreadable
	}

	private static func deleteAck(_ reqId: Any, _ result: [String: Any]) {
		emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: reqId, result: result, error: nil))
	}

	/// a conversation address, `0x` and 40 lowercase hexadecimal digits.
	static func isDeleteConvKey(_ value: String) -> Bool {
		value.count == 42 && value.hasPrefix("0x")
			&& value.dropFirst(2).allSatisfy { ("0"..."9").contains($0) || ("a"..."f").contains($0) }
	}

	/// a message identifier, 1 to 128 visible ASCII characters.
	static func isDeleteMessageId(_ value: String) -> Bool {
		(1...128).contains(value.utf8.count) && value.utf8.allSatisfy { (0x21...0x7e).contains($0) }
	}

	// MARK: - History waits (table r2: and)

	/// The four history commands that wait for their end event instead of answering not_ready (table r2 section 1). `historyListConversations` is not
	/// among them: its gate answer is kept, pending the project ruling (r2 section 7 f).
	static let historyParkCommands: Set<String> = ["historyRead", "historyLoad", "historyLoadOlder", "historyOpenConversation"]

	/// The waits of this process. A request is not bound to one session (r2 section 3): its owner is set when a session serves it.
	static let historyParks = HistoryParkRegistry<Session>()

	/// Parks one history request and serves it once. The serve answers, or parks again with the wait its state needs.
	/// The kind of a history command: historyRead is read, historyLoad is load, the page commands are page.
	static func historyKind(_ command: String) -> HistoryParkRegistry<Session>.Kind {
		switch command {
		case "historyRead": return .read
		case "historyLoad": return .load
		default: return .page
		}
	}

	/// The error of a history command answered at G0 (no key record): an unreadable key store is a real failure with the command's kind code
	/// (table r5 section 1; historyLoad history_load_incomplete, the others history_read_failed); otherwise no_key. Never not_ready (retired).
	static func historyG0Error(_ command: String) -> String {
		guard BeamioNativeKeySnapshot.current()?.unreadable == true else { return "no_key" }
		return historyKind(command).failCode
	}

	/// The G0 answer of a history command: the error of `historyG0Error`, or bad_request when the request has no valid reqId (F8).
	static func answerHistoryG0(_ body: [String: Any], command: String, deliver: ([String: Any]) -> Void) {
		if let echo = BeamioChatRouteRegister.reqIdEcho(body["reqId"]) {
			deliver(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: historyG0Error(command)))
		} else {
			deliver(BeamioChatRouteRegister.ackEnvelope(reqId: NSNull(), result: nil, error: "bad_request"))
		}
	}

	static func historyPark(_ body: [String: Any], command: String) {
		guard let echo = BeamioChatRouteRegister.reqIdEcho(body["reqId"]) else {
			// F8: a history command without a valid reqId is answered bad_request, as on the main path
			emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: NSNull(), result: nil, error: "bad_request"))
			return
		}
		let entry = HistoryParkRegistry<Session>.Entry(
			reqId: echo, kind: historyKind(command), command: command, owner: nil,
			serve: { e in serveHistory(e, body: body) },
			reply: { ok, result, error in emitHistoryReply(reqId: echo, ok: ok, result: result, error: error) }
		)
		serveHistory(entry, body: body)
	}

	/// Parks `e` on `wait`, decided at generation `since`. An event that came after that judgement makes the park refused: the request is served again (F1).
	private static func historyWait(_ e: HistoryParkRegistry<Session>.Entry, _ wait: HistoryParkRegistry<Session>.Wait, since: Int) {
		e.wait = wait
		e.judged = true
		if !historyParks.park(e, since: since) { e.serve(e) }
	}

	/// Ends the waits of a session that this start replaces (F5): they end with history_owner_changed at once, not at the next drain.
	static func endHistoryWaits(forReplaced old: Session) {
		historyParks.failWhere({ $0.owner === old }, code: { _ in "history_owner_changed" })
	}

	/// The account whose key the history needs is locked (a passcode not provided, a storage-derived lock, or an unknown snapshot).
	private static func historyLocked(account: String?) -> Bool {
		if BeamioNativeKeySnapshot.current()?.storageLock != nil { return true }
		guard let account else { return false }
		if BeamioPasscodeSession.shared.appState(eoa: account) == .locked { return true }
		return false
	}

	/// One serve of a history request (table r2 section 3). The order: a replaced owner ends with history_owner_changed; a locked key waits LOCKED;
	/// no session waits SESSION; a session without its store waits STORE; otherwise the command runs.
	private static func serveHistory(_ e: HistoryParkRegistry<Session>.Entry, body: [String: Any]) {
		// F1: the generation is read before anything is judged; a park decided after an event is served again.
		let gen = historyParks.currentGeneration
		if let owner = e.owner, currentSession() !== owner {
			e.answer(ok: false, result: nil, error: "history_owner_changed")
			return
		}
		e.settlesWithGate = false
		// F2: a replay (a request parked before) judges the gate again: no key answers no_key.
		if e.judged, nativeGate() == .g0 {
			e.answer(ok: false, result: nil, error: "no_key")
			return
		}
		// F4: an unreadable key store is a read failure (not a lock, not "not ready"): the request ends with history_read_failed. A storage-derived
		// lock is a lock, not a read failure: it waits on LOCKED below.
		if BeamioNativeKeySnapshot.current()?.storageLock == nil {
			if BeamioNativeKeySnapshot.current()?.unreadable == true {
				e.answer(ok: false, result: nil, error: e.kind.failCode)
				return
			}
			if let account = recordAccount(), BeamioNativeWallet.keyStore.keyRecordState(eoa: account) == .unreadable {
				e.answer(ok: false, result: nil, error: e.kind.failCode)
				return
			}
		}
		// r5 section 2 (CLEAR): an interrupted clear (clear_pending) waits; it ends with the redo's success (drain) or the teardown, never with not_ready.
		if BeamioNativeClearPending.isSet() {
			historyWait(e, .clear, since: gen)
			return
		}
		// project ruling: a snapshot that is not established yet waits on SESSION, not LOCKED; it is judged again when the session is ready.
		if !BeamioNativeKeySnapshot.isKnown {
			// F4: this wait settles with the gate, a failed startFromStore does not end it
			e.settlesWithGate = true
			historyWait(e, .session, since: gen)
			return
		}
		if historyLocked(account: recordAccount()) {
			historyWait(e, .locked, since: gen)
			return
		}
		guard let s = currentSession() else {
			historyWait(e, .session, since: gen)
			return
		}
		if e.owner == nil { e.owner = s }
		guard s.ready else {
			historyWait(e, .session, since: gen)
			return
		}
		if e.command == "historyLoadOlder" || e.command == "historyOpenConversation" {
			guard let local = s.localStore else {
				historyWait(e, .store, since: gen)
				return
			}
			guard local.isUnlocked else {
				historyWait(e, .locked, since: gen)
				return
			}
			runHistoryPage(e, body: body, local: local)
			return
		}
		guard let hist = s.history, hist.isReady() else {
			historyWait(e, .store, since: gen)
			return
		}
		if e.command == "historyLoad" {
			runHistoryLoad(e, body: body, hist: hist, owner: s, since: gen)
		} else {
			runHistoryRead(e, body: body, hist: hist, since: gen)
		}
	}

	private static func runHistoryRead(_ e: HistoryParkRegistry<Session>.Entry, body: [String: Any], hist: BeamioConetChatHistoryStore, since gen: Int) {
		let options = body["options"] as? [String: Any]
		hist.read(options: options) { outcome in
			switch outcome {
			case .complete:
				e.answer(ok: true, result: BeamioConetChatHistoryStore.displayEntries(outcome).map(\.json), error: nil)
			case .notReady:
				// the store is not prepared: it waits for the prepared event (STORE), it is not answered
				historyWait(e, .store, since: gen)
			case .sourceUnavailable:
				NSLog("[BeamioConetChat] historyRead failed stage=source_unavailable")
				e.answer(ok: false, result: nil, error: e.kind.failCode)
			}
		}
	}

	private static func runHistoryLoad(_ e: HistoryParkRegistry<Session>.Entry, body: [String: Any], hist: BeamioConetChatHistoryStore, owner: Session, since gen: Int) {
		let options = body["options"] as? [String: Any]
		hist.load(
			options: options,
			emitBuffer: { peer, entries, isTail in
				self.emitHistoryLoadEvent([
					"type": "event:historyBuffer",
					"payload": ["peer": peer, "entries": entries.map(\.json), "isTail": isTail],
				], owner: owner)
			},
			done: { outcome in
				switch outcome {
				case .complete:
					// success: `result` is null; the data went out as historyBuffer events
					e.answer(ok: true, result: NSNull(), error: nil)
				case .notReady:
					historyWait(e, .store, since: gen)
				case .sourceUnavailable:
					NSLog("[BeamioConetChat] historyLoad incomplete")
					e.answer(ok: false, result: nil, error: "history_load_incomplete")
				}
			}
		)
	}

	/// historyLoadOlder and historyOpenConversation: the page of the local store. The parameters were checked before the request was parked.
	/// A cursor that does not decode is `bad_request` (r2 ruling item 2); any other read failure is `history_read_failed`.
	private static func runHistoryPage(_ e: HistoryParkRegistry<Session>.Entry, body: [String: Any], local: BeamioConetChatLocalStore) {
		guard let conv = (body["convKey"] as? String)?.lowercased(), !conv.isEmpty,
		      let vp = parseViewport(body["viewport"]) else {
			e.answer(ok: false, result: nil, error: "bad_request")
			return
		}
		if e.command == "historyOpenConversation" {
			e.answer(ok: true, result: pageJSON(local.openConversation(convKey: conv, viewport: vp)), error: nil)
			return
		}
		guard let cursor = body["cursor"] as? String, !cursor.isEmpty else {
			e.answer(ok: false, result: nil, error: "bad_request")
			return
		}
		do {
			e.answer(ok: true, result: pageJSON(try local.loadOlder(convKey: conv, cursor: cursor, viewport: vp)), error: nil)
		} catch BeamioChatLocalError.cursorInvalid {
			e.answer(ok: false, result: nil, error: "bad_request")
		} catch {
			e.answer(ok: false, result: nil, error: e.kind.failCode)
		}
	}

	/// The one answer of a history request: `ok` with its result (null for historyLoad), or `ok:false` with its code.
	private static func emitHistoryReply(reqId: Any, ok: Bool, result: Any?, error: String?) {
		let event: [String: Any]
		if ok {
			event = ["type": "ack", "reqId": reqId, "ok": true, "result": result ?? NSNull()]
		} else {
			event = ["type": "ack", "reqId": reqId, "ok": false, "error": error ?? "history_read_failed"]
		}
		emitEvent(event)
	}

	/// The end events of the waits (table r2 section 6). Dispatched to the main queue: a drain never runs under a lock of the caller.
	static func drainHistoryWaits() {
		DispatchQueue.main.async {
			historyParks.drain()
			flushPendingKeyNotes()
		}
	}

	/// startFromStore false: the ordinary SESSION waits end with their error (r2 section 6). A wait that settles with the gate (table r5 section 4)
	/// is not ended: it is judged again by the drain (a judged G0 gets no_key; an undecided one keeps waiting).
	static func endHistorySessionWaits() {
		historyParks.failWhere({ $0.wait == .session && !$0.settlesWithGate }, code: { $0.kind.failCode })
		// table r6 (Android): a gate-marked wait the drain judges again as an ordinary SESSION wait ends in this same event with its kind code,
		// not at a later one. One main-queue turn: the drain, then the end of what it parked as ordinary SESSION waits.
		DispatchQueue.main.async {
			historyParks.drain()
			historyParks.failWhere({ $0.wait == .session && !$0.settlesWithGate }, code: { $0.kind.failCode })
		}
	}

	/// A right passcode whose record could not be opened (table r5 section 14.3): the LOCKED waits of the current session, and of no owner yet, end
	/// with their kind code. Waits of another session are not touched.
	static func endHistoryLockedWaitsAfterStorageFailure() {
		let current = currentSession()
		historyParks.failWhere({ $0.wait == .locked && ($0.owner == nil || $0.owner === current) }, code: { $0.kind.failCode })
	}

	/// prepare false: the STORE waits end with their error at once (r2 section 6).
	static func endHistoryStoreWaits() {
		historyParks.failWhere({ $0.wait == .store }, code: { $0.kind.failCode })
	}

	/// Teardown (logout, account switch of the session): every wait ends with history_owner_changed; nothing is left behind (r2 section 3).
	static func endHistoryWaitsForTeardown() {
		historyParks.failWhere({ _ in true }, code: { _ in "history_owner_changed" })
	}

	private static func handleHistoryLoad(_ body: [String: Any]) {
		historyPark(body, command: "historyLoad")
	}

	private static func emitHistoryLoadEvent(_ event: [String: Any], owner: Session) {
		DispatchQueue.main.async {
			guard currentSession() === owner, owner.ready else { return }
			let envelope: [String: Any] = ["action": "chatModuleEvent", "event": event]
			nativeObserver?(envelope)
			self.emit?(envelope)
		}
	}

	/// Callers already reported as unbounded in this process (spec 12.2: each logged once).
	private static var unboundedCallers = Set<String>()

	private static func handleHistoryRead(_ body: [String: Any]) {
		// Spec 12.2 stage one: a call without `limit` keeps its full result and is counted, not refused.
		let options = body["options"] as? [String: Any]
		if BeamioConetChatHistoryStore.intValue(options?["limit"]) == nil {
			let caller = String((options?["caller"] as? String) ?? "unknown").prefix(64).description
			lock.lock()
			let first = unboundedCallers.insert(caller).inserted
			lock.unlock()
			NSLog("historyRead.unbounded caller=%@", caller)
			if first {
				emitEvent(["type": "event:log", "level": "info", "message": "historyRead.unbounded caller=\(caller)"])
			}
		}
		historyPark(body, command: "historyRead")
	}

	private static func handleHistoryAppend(_ body: [String: Any]) {
		let reqId = body["reqId"] as? Int ?? 0
		guard let hist = currentSession()?.history, hist.isReady(),
		      let entry = body["entry"] as? [String: Any]
		else {
			ack(reqId, ok: false, error: "history_not_ready")
			return
		}
		hist.append(entry: entry) { ok in
			ack(reqId, ok: ok, result: ["ok": ok], error: ok ? nil : "append_failed")
		}
	}

	// MARK: - Local chat library (spec 6.2, 12)

	/// `historyListConversations` (spec 6.7): session list, newest first. Empty while locked.
	private static func handleHistoryListConversations(_ body: [String: Any]) {
		let reqId = body["reqId"] as? Int ?? 0
		guard let local = currentSession()?.localStore else {
			ack(reqId, ok: false, error: "not_ready")
			return
		}
		do {
			let page = try local.listConversations(limit: body["limit"] as? Int ?? 100, cursor: body["cursor"] as? String)
			let rows: [[String: Any]] = page.rows.map { row in
				["convKey": row.convKey, "lastSortTs": row.lastSortTs, "lastStableId": row.lastStableId,
				 "lastPreview": row.lastPreview, "pendingCount": row.pendingCount]
			}
			let next: Any = page.nextCursor ?? NSNull()
			ack(reqId, ok: true, result: ["conversations": rows, "nextCursor": next])
		} catch {
			ack(reqId, ok: false, error: "cursor_invalid")
		}
	}

	private static func handleHistoryOpenConversation(_ body: [String: Any]) {
		// the parameters are checked before any wait: a malformed request is bad_request at once
		guard let conv = (body["convKey"] as? String)?.lowercased(), !conv.isEmpty, parseViewport(body["viewport"]) != nil else {
			if let echo = BeamioChatRouteRegister.reqIdEcho(body["reqId"]) { emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: "bad_request")) }
			return
		}
		historyPark(body, command: "historyOpenConversation")
	}

	private static func handleHistoryLoadOlder(_ body: [String: Any]) {
		guard let conv = (body["convKey"] as? String)?.lowercased(), !conv.isEmpty,
		      let cursor = body["cursor"] as? String, !cursor.isEmpty, parseViewport(body["viewport"]) != nil else {
			if let echo = BeamioChatRouteRegister.reqIdEcho(body["reqId"]) { emitEvent(BeamioChatRouteRegister.ackEnvelope(reqId: echo, result: nil, error: "bad_request")) }
			return
		}
		historyPark(body, command: "historyLoadOlder")
	}

	private static func handleHistoryReportLayout(_ body: [String: Any]) {
		let reqId = body["reqId"] as? Int ?? 0
		guard let local = currentSession()?.localStore else {
			ack(reqId, ok: false, error: "not_ready")
			return
		}
		guard let conv = (body["convKey"] as? String)?.lowercased(), !conv.isEmpty,
		      let sid = body["stableId"] as? String, !sid.isEmpty,
		      let vp = parseViewport(body["viewport"]),
		      let w = (body["wPt"] as? NSNumber)?.doubleValue, let h = (body["hPt"] as? NSNumber)?.doubleValue,
		      w > 0, h > 0
		else {
			ack(reqId, ok: false, error: "bad_request")
			return
		}
		let written = local.reportLayout(convKey: conv, stableId: sid, viewport: vp, wPt: w, hPt: h)
		ack(reqId, ok: true, result: ["written": written])
	}

	private static func handleHistoryClearCache(_ body: [String: Any]) {
		let reqId = body["reqId"] as? Int ?? 0
		guard let local = currentSession()?.localStore else {
			ack(reqId, ok: false, error: "not_ready")
			return
		}
		let conv = (body["convKey"] as? String)?.lowercased()
		do {
			let result = try local.clearLocalCache(convKey: (conv?.isEmpty == false) ? conv : nil)
			ack(reqId, ok: true, result: ["pendingKept": result.pendingKept])
		} catch {
			ack(reqId, ok: false, error: "clear_failed")
		}
	}

	/// Starts the full-history sync in the background. The ack returns at once (spec 9.3).
	private static func handleHistoryFullSync(_ body: [String: Any]) {
		let reqId = body["reqId"] as? Int ?? 0
		guard let s = currentSession(), let local = s.localStore, let src = s.history?.localSyncSource(),
		      s.history?.isReady() == true
		else {
			ack(reqId, ok: false, error: "history_not_ready")
			return
		}
		ack(reqId, ok: true, result: ["started": true])
		DispatchQueue.global(qos: .utility).async {
			let report = local.syncIndex(records: src.records, historyMaster: src.master, fetchCipher: src.fetch)
			NSLog("[BeamioConetChat] local sync records=%d fetched=%d failed=%d locked=%d",
			      report.records, report.fetched, report.failed, report.locked ? 1 : 0)
		}
	}

	/// Native error codes for the local library (6.6, 11.2).
	private static func localErrorCode(_ error: Error) -> String {
		switch error as? BeamioChatLocalError {
		case .accountMismatch?: return "account_mismatch"
		case .batchTooLarge?: return "batch_too_large"
		case .badRow?: return "bad_row"
		case .locked?: return "locked"
		case .crypto?: return "crypto_error"
		default: return "import_failed"
		}
	}

	/// migration, (11.2): at most 200 rows. Native code derives sendKey and stable_id, de-duplicates, encrypts.
	private static func handleHistoryImportBatch(_ body: [String: Any]) {
		let reqId = body["reqId"] as? Int ?? 0
		guard let s = currentSession(), let local = s.localStore else {
			ack(reqId, ok: false, error: "not_ready")
			return
		}
		let account = ((body["accountKey"] as? String) ?? (s.eoa + ":default")).lowercased()
		guard let raw = body["rows"] as? [[String: Any]] else {
			ack(reqId, ok: false, error: "bad_request")
			return
		}
		guard raw.count <= BeamioConetChatLocalStore.importBatchLimit else {
			ack(reqId, ok: false, error: "batch_too_large")
			return
		}
		var rows: [BeamioChatImportRow] = []
		for r in raw {
			guard let conv = r["convKey"] as? String, let dir = r["dir"] as? String, let text = r["body"] as? String else {
				ack(reqId, ok: false, error: "bad_row")
				return
			}
			rows.append(BeamioChatImportRow(
				convKey: conv, dir: dir, ts: (r["ts"] as? NSNumber)?.int64Value,
				sendId: r["sendId"] as? String, body: text, pending: (r["pending"] as? Bool) ?? false
			))
		}
		do {
			let res = try local.importBatch(accountKey: account, rows: rows)
			ack(reqId, ok: true, result: ["imported": res.imported, "duplicates": res.duplicates,
			                              "sendKeyConflict": res.sendKeyConflict])
		} catch {
			ack(reqId, ok: false, error: localErrorCode(error))
		}
	}

	/// migration, (11.1): row count and digest for the comparison with the old side.
	private static func handleHistoryVerifyImport(_ body: [String: Any]) {
		let reqId = body["reqId"] as? Int ?? 0
		guard let s = currentSession(), let local = s.localStore else {
			ack(reqId, ok: false, error: "not_ready")
			return
		}
		let account = ((body["accountKey"] as? String) ?? (s.eoa + ":default")).lowercased()
		do {
			let v = try local.verifyImport(accountKey: account)
			ack(reqId, ok: true, result: ["rows": v.rows, "digest": v.digest])
		} catch {
			ack(reqId, ok: false, error: localErrorCode(error))
		}
	}

	private static func parseViewport(_ raw: Any?) -> BeamioChatViewport? {
		guard let o = raw as? [String: Any],
		      let w = (o["widthPt"] as? NSNumber)?.doubleValue, let h = (o["heightPt"] as? NSNumber)?.doubleValue,
		      w > 0, h > 0,
		      let orientation = (o["orientation"] as? String).flatMap(BeamioChatOrientation.init(rawValue:))
		else { return nil }
		let fs = (o["fontScale"] as? NSNumber)?.doubleValue ?? 1.0
		let lv = (o["layoutVersion"] as? NSNumber)?.intValue ?? 1
		return BeamioChatViewport(widthPt: w, heightPt: h, orientation: orientation, fontScale: fs, layoutVersion: lv)
	}

	private static func itemJSON(_ i: BeamioChatItem) -> [String: Any] {
		var o: [String: Any] = [
			"stableId": i.stableId, "sortTs": NSNumber(value: i.sortTs), "dir": i.dir,
			"kind": i.kind.rawValue, "revision": NSNumber(value: i.revision),
			"layout": ["wPt": i.layout.wPt, "hPt": i.layout.hPt, "measured": i.layout.measured],
		]
		if let b = i.body { o["body"] = b }
		if let m = i.media {
			var mo: [String: Any] = ["mime": m.mime, "state": m.state]
			if let w = m.widthPx { mo["widthPx"] = w }
			if let h = m.heightPx { mo["heightPx"] = h }
			o["media"] = mo
		}
		return o
	}

	private static func pageJSON(_ p: BeamioChatPage) -> [String: Any] {
		var o: [String: Any] = [
			"items": p.items.map(itemJSON), "olderState": p.olderState.rawValue,
			"scanExhausted": p.scanExhausted, "syncState": p.syncState.rawValue,
			"source": p.source.rawValue, "short": p.short, "capped": p.capped,
		]
		o["olderCursor"] = p.olderCursor ?? NSNull()
		return o
	}

	private static func changePayload(_ ev: BeamioChatEvent) -> [String: Any] {
		switch ev {
		case .inserted(let conv, let items, let position):
			return ["kind": "inserted", "convKey": conv, "position": position, "items": items.map(itemJSON)]
		case .updated(let conv, let sid, let rev):
			return ["kind": "updated", "convKey": conv, "stableId": sid, "revision": NSNumber(value: rev)]
		case .deleted(let conv, let sid):
			return ["kind": "deleted", "convKey": conv, "stableId": sid]
		case .cleared(let scope, let conv, let kept):
			return ["kind": "cleared", "scope": scope, "convKey": conv ?? NSNull(), "pendingKept": kept]
		case .syncProgress(_, let done, let total, let state):
			return ["kind": "syncProgress", "doneRows": done, "totalRows": total, "state": state]
		case .locked:
			return ["kind": "locked"]
		case .olderAvailable(let conv):
			return ["kind": "olderAvailable", "convKey": conv]
		}
	}

	// MARK: - Mailbox commands

	/// to: a page's mailbox command. The signed command takes the generation of the request; the voice command, which is not
	/// signed, is checked before its POST. An expired request is silent; a valid one still in flight after `inFlightTimeout` answers send_timeout.
	private static func handleMailboxCommand(_ body: [String: Any]) {
		let reqId = body["reqId"] as? Int ?? 0
		// v109 section 122: a router command has no voice name and no media field; the voice_ route that used to be open is closed.
		if let command = body["command"] as? [String: Any], BeamioVoiceMailboxGuard.refusesCommand(command) {
			ack(reqId, ok: false, error: "not_supported")
			return
		}
		guard let s = currentSession() else {
			ack(reqId, ok: false, error: "not_ready")
			return
		}
		guard let initiated = initiationGeneration(s, body: body) else {
			ack(reqId, ok: false, error: "bad_request")
			return
		}
		let reply = BeamioInFlightReply(timeout: inFlightTimeout, isCurrent: { BeamioInboxIO.generation == initiated }) { ok, result, error in
			ack(reqId, ok: ok, result: result, error: error)
		}
		let routeKey = String(body["routerArmoredPublicKey"] as? String ?? "")
		guard let command = body["command"] as? [String: Any],
		      routeKey.contains("BEGIN PGP PUBLIC KEY")
		else {
			reply.send(ok: false, error: "bad_mailbox_command")
			return
		}
		// The signed command has its own stage checks (before signing, before the POST, after the signature); its answer is the reply's.
		postSignedMailboxCommand(
			session: s, routerArmoredPublicKey: routeKey, command: command, generation: initiated, timeout: .infinity
		) { ok, _ in
			reply.send(ok: true, result: ["ok": ok])
		}
	}

	private static func handleOwnMailboxCommand(_ body: [String: Any]) {
		var next = body
		if let s = currentSession() {
			next["routerArmoredPublicKey"] = s.ownRouteArmoredPublicKey
		}
		handleMailboxCommand(next)
	}

	// MARK: - Voice (delegate to BeamioNativeVoiceSignaling)

	private static func handleVoiceListen(_ body: [String: Any]) {
		let reqId = body["reqId"] as? Int ?? 0
		let sessionId = String(body["sessionId"] as? String ?? "")
		lock.lock()
		voiceSessions.insert(sessionId)
		lock.unlock()
		// BeamioNativeVoiceSignaling owns CallKit / voice SSE — avoid dual listen.
		ack(reqId, ok: true, result: ["ok": true, "delegated": true, "sessionId": sessionId])
	}

	private static func handleVoiceUnlisten(_ body: [String: Any]) {
		let reqId = body["reqId"] as? Int ?? 0
		let sessionId = String(body["sessionId"] as? String ?? "")
		lock.lock()
		voiceSessions.remove(sessionId)
		lock.unlock()
		ack(reqId, ok: true, result: ["ok": true])
	}

	/// `voiceFrame` (v99 section 106, interface spec 2026-11-21): the chat mailbox carries no audio or video. The command no longer posts a `voice_uplink`
	/// to the entries; it is refused with `not_supported` until the four-channel relay path is specified, and the SDK adds no command. The answer
	/// does not depend on the session or on the frame, so nothing is built, encrypted or sent. (A source guard test keeps a mailbox post out of here.)
	private static func handleVoiceFrame(_ body: [String: Any]) {
		let reqId = body["reqId"] as? Int ?? 0
		ack(reqId, ok: false, error: "not_supported")
	}

	// MARK: - Listen lifecycle

	/// C, D (review of d2055d7): a frame the listen decrypted is handled only while the session it was started for is still the current one,
	/// and the identity has not been cleared since. Otherwise it is dropped: nothing is written, shown, acked or delivered.
	static func listenFrameIsCurrent(_ session: Session, generation: Int) -> Bool {
		currentSession() === session && BeamioInboxIO.generation == generation
	}

	/// The inbound callback of a listen. It carries the session it was started for and the generation it started in, and hands
	/// a frame over only while both are still current. Every listen (start, reopen, resume, attach) takes its callback from here.
	static func listenInbound(for session: Session, generation: Int) -> (String, String, String, String) -> Void {
		return { plaintext, armorHash, viaDomain, armor in
			guard listenFrameIsCurrent(session, generation: generation) else { return }
			handleInbound(origin: session, plaintext: plaintext, armorHash: armorHash, viaDomain: viaDomain, armor: armor)
		}
	}

	private static func startListen(session: Session) {
 // (addendum-4): a listen needs the own route (the PGP record's) and a roster.
		// Without them it waits: the first-identity run, a roster refresh or a resume starts it. No status is sent for the wait.
		guard !session.ownRouteArmoredPublicKey.isEmpty, !session.nodes.isEmpty else {
			NSLog("[BeamioConetChat] listen waits for the own route or the roster")
			return
		}
		// under a storage-derived Locked nothing is signed and no listen is started.
		if BeamioNativeWallet.storageDerivedLocked(eoa: session.eoa) {
			NSLog("[BeamioConetChat] listen not started: the key record cannot be read")
			return
		}
		// r3: the mailbox listen decrypts with the native OpenPGP layer, which is not approved (X-19). Until then the
		// listen does not start, and the status says why (no armor reaches the WebView).
		guard BeamioPGPNative.available else {
			emitStatus("blocked", BeamioPGPNative.pendingCode)
			return
		}
		DispatchQueue.main.async {
			ensureNetworkWatch()
			// Started while the app is in the background (page reload, call
			// push): it pauses again unless a call needs it.
			if lifecycleKnown, !appInForeground {
				pauseOwed = true
				postIdleCheck()
			}
		}
		let listenGeneration = BeamioInboxIO.generation
		listen.start(
			session: session,
			onStatus: { status, detail in
				noteListenStatus(status, detail)
				var payload: [String: Any] = ["status": status]
				if let detail { payload["detail"] = detail }
				emitEvent(["type": "event:status", "payload": payload])
			},
			onInbound: listenInbound(for: session, generation: listenGeneration)
		)
		checkOwnRoute(session: session, reason: "listen start")
	}

	// MARK: - Own route vs chain (see BeamioOwnRouteCheck)

	private static let routeCheckSignal = NSCondition()
	private static var routeCheckGen = 0

	/// Network back: a check waiting to retry reads the chain now.
	private static func kickOwnRouteCheck() {
		routeCheckSignal.lock()
		routeCheckSignal.broadcast()
		routeCheckSignal.unlock()
	}

	/// Check the session's route against the chain record. A failed read retries
	/// with backoff and never changes the route; a different chain route wins and
	/// the listen reopens on it. One check runs at a time; a newer one ends it.
	private static func checkOwnRoute(session s: Session, reason: String) {
		routeCheckSignal.lock()
		routeCheckGen += 1
		let gen = routeCheckGen
		routeCheckSignal.broadcast()
		routeCheckSignal.unlock()
		let owner = mailboxRouteOwner(eoa: s.eoa)
		DispatchQueue.global(qos: .utility).async {
			let alive: () -> Bool = {
				routeCheckSignal.lock()
				let current = routeCheckGen == gen
				routeCheckSignal.unlock()
				return current && currentSession() === s && !s.destroyed
			}
			// Page handoff: a running listen on another route than the session's reopens now.
			let inUse = s.listenRouteKeyId
			let wanted = BeamioOwnRouteCheck.routeKeyId(s.ownRouteArmoredPublicKey)
			if !inUse.isEmpty, !wanted.isEmpty, inUse != wanted {
				NSLog("[BeamioConetChat] own route: listen on %@, session route %@ (%@); reopening", inUse, wanted, reason)
				DispatchQueue.main.async { if alive(), listen.isListening() { reopenListen(session: s) } }
			}
			let verdict = BeamioOwnRouteCheck.reconcile(
				listenArmor: { s.ownRouteArmoredPublicKey },
				read: { BeamioOwnRouteCheck.readChainRoute(rpcUrl: s.conetRpcUrl, eoa: s.eoa) },
				sleep: { seconds in
					routeCheckSignal.lock()
					_ = routeCheckSignal.wait(until: Date().addingTimeInterval(seconds))
					routeCheckSignal.unlock()
					return alive()
				},
				onRetry: { why, seconds in
					NSLog("[BeamioConetChat] own route check: chain read failed (%@); keeping route=%@; retry in %.0fs", why, wanted, seconds)
				}
			)
			guard alive() else { return }
			switch verdict {
			case .match:
				NSLog("[BeamioConetChat] own route check: route=%@ matches chain (%@)", wanted, reason)
				if let owner { reconcileMailboxRoute(owner: owner) }
			case .noRoute:
				NSLog("[BeamioConetChat] own route check: chain has no route; keeping route=%@", wanted)
			case .switchTo(let chainId, let chainArmor):
				NSLog("[BeamioConetChat] own route mismatch: route=%@ chain=%@ (%@); reconnecting on the chain route", wanted, chainId, reason)
				DispatchQueue.main.async {
					if alive() { applyChainRoute(session: s, routeKeyId: chainId, routeArmor: chainArmor) }
				}
				if let owner { reconcileMailboxRoute(owner: owner) }
			case .retry:
				break
			}
		}
	}

	fileprivate struct MailboxRouteOwner {
		let session: Session
		let eoa: String
		let inboxGeneration: Int
		let walletSeq: Int64?
		let passcodeGeneration: Int
	}

	private static func mailboxRouteOwner(eoa: String) -> MailboxRouteOwner? {
		guard let current = currentSession(), current.ready, current.eoa == eoa,
		      BeamioConetChatSignBroker.currentSignerEoa() == eoa, recordAccount() == eoa else { return nil }
		return MailboxRouteOwner(session: current, eoa: eoa, inboxGeneration: BeamioInboxIO.generation,
		                         walletSeq: BeamioPwaWalletSync.latestAcceptedSeq(),
		                         passcodeGeneration: BeamioPasscodeSession.shared.generation(eoa: eoa))
	}

	private static func writeRestoredPGP(
		eoa: String, evaluation: BeamioPGPRestoreCommands.Evaluation, routeOwner: MailboxRouteOwner?,
		stillUnlocked: () -> Bool = { true }
	) -> (code: String, state: String) {
		let outcome = BeamioPGPRestoreCommands.writeLocal(eoa: eoa, evaluation: evaluation, stillUnlocked: stillUnlocked)
		if (outcome.code == "ok" || outcome.code == "already_exists"), let routeOwner {
			scheduleMailboxRouteReconcile(owner: routeOwner)
		}
		return outcome
	}


	/// Route reconciliation is a warm-up side effect. The restore terminal result is independent of its RPC
	/// latency; the captured owner still gates every later read, write, and retry.
	private static func scheduleMailboxRouteReconcile(owner: MailboxRouteOwner) {
		let work = { reconcileMailboxRoute(owner: owner) }
		DispatchQueue.global(qos: .utility).async(execute: work)
	}

	fileprivate struct MailboxRouteRetry {
		static let delays: [TimeInterval] = [0.25, 0.75]
		let inboxGeneration: Int
		let walletSeq: Int64?
		let passcodeGeneration: Int
		var attempts = 0
		var pending = false

		init(_ owner: MailboxRouteOwner) {
			inboxGeneration = owner.inboxGeneration
			walletSeq = owner.walletSeq
			passcodeGeneration = owner.passcodeGeneration
		}

		func matches(_ owner: MailboxRouteOwner) -> Bool {
			inboxGeneration == owner.inboxGeneration && walletSeq == owner.walletSeq
				&& passcodeGeneration == owner.passcodeGeneration
		}
	}

	private static func reconcileMailboxRoute(owner: MailboxRouteOwner) {
		let outcome = completeMailboxRoute(owner: owner)
		var scheduledAttempt: Int?
		// Reuse the commit guard to update the per-session retry window only for the current owner.
		_ = withMailboxRouteOwner(owner) {
			var retry = owner.session.mailboxRouteRetry ?? MailboxRouteRetry(owner)
			if !retry.matches(owner) { retry = MailboxRouteRetry(owner) }
			if outcome == .sourceUnavailable || outcome == .storageUnavailable {
				if !retry.pending, retry.attempts < MailboxRouteRetry.delays.count {
					retry.attempts += 1
					retry.pending = true
					scheduledAttempt = retry.attempts
				}
			} else if outcome != .recordNotReady {
				retry.pending = false
			}
			owner.session.mailboxRouteRetry = retry
			return outcome
		}
		guard let scheduledAttempt else { return }
		let delay = MailboxRouteRetry.delays[scheduledAttempt - 1]
		let retry: @Sendable () -> Void = {
			let claimed = withMailboxRouteOwner(owner) {
				guard var window = owner.session.mailboxRouteRetry, window.matches(owner),
				      window.pending, window.attempts == scheduledAttempt
				else { return .stale }
				window.pending = false
				owner.session.mailboxRouteRetry = window
				return .unchanged
			}
			guard claimed == .unchanged else { return }
			reconcileMailboxRoute(owner: owner)
		}
		DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + delay, execute: retry)
	}

	@discardableResult
	private static func completeMailboxRoute(owner: MailboxRouteOwner) -> BeamioMailboxRouteReadiness.Outcome {
		// A pre-restore listen can own a route before any PGP record exists. The restore path
		// rechecks once the scoped record commits. A matching runtime listen can also finish a late read.
		let preflight = withMailboxRouteOwner(owner) {
			BeamioChatPgpKeychain.mailboxRouteIdentityReadiness(eoa: owner.eoa)
		}
		guard preflight == .unchanged else { return preflight }
		let outcome: BeamioMailboxRouteReadiness.Outcome
		switch BeamioMailboxRouteReadiness.read(eoa: owner.eoa) {
		case .failure: outcome = .sourceUnavailable
		case .success(nil): outcome = .noRegisteredRoute
		case .success(let proof?):
			outcome = withMailboxRouteOwner(owner) { BeamioChatPgpKeychain.completePublicRoute(proof) }
			if outcome == .saved || outcome == .unchanged {
				publishVerifiedRoute(owner: owner, expectedArmor: proof.routeArmor, allowReplace: false)
			}
		}
		NSLog("[BeamioConetChat] public mailbox route completion: %@", outcome.rawValue)
		return outcome
	}

	/// Publish only a route proven by chain reconciliation or committed identity activation, after the scoped
	/// keychain record reads back with the same route and PGP key.
	private static func publishVerifiedRoute(owner: MailboxRouteOwner, expectedArmor: String, allowReplace: Bool) {
		let changed = withMailboxRouteOwner(owner) {
			guard let record = BeamioChatPgpKeychain.publicRecord(eoa: owner.eoa),
			      !record.pgpKeyId.isEmpty,
			      BeamioMailboxRouteReadiness.armoredPublicBlock(record.publicKeyArmor) != nil,
			      BeamioMailboxRouteReadiness.armoredPublicBlock(record.routePublicKeyArmor) != nil,
			      BeamioMailboxRouteReadiness.sameArmor(record.routePublicKeyArmor, expectedArmor),
			      let recordIdentity = BeamioMailboxRouteReadiness.keyIdentity(record.publicKeyArmor)
			else { return .recordNotReady }
			if !owner.session.pgpPublicKeyArmored.isEmpty {
				guard let sessionIdentity = BeamioMailboxRouteReadiness.keyIdentity(owner.session.pgpPublicKeyArmored),
				      sessionIdentity.fingerprint == recordIdentity.fingerprint || allowReplace
				else { return .conflict }
			}
			if !owner.session.ownRouteArmoredPublicKey.isEmpty,
			   !BeamioMailboxRouteReadiness.sameArmor(owner.session.ownRouteArmoredPublicKey, record.routePublicKeyArmor),
			   !allowReplace {
				return .conflict
			}
			let didChange = owner.session.pgpPublicKeyArmored != record.publicKeyArmor
				|| !BeamioMailboxRouteReadiness.sameArmor(owner.session.ownRouteArmoredPublicKey, record.routePublicKeyArmor)
			owner.session.pgpPublicKeyArmored = record.publicKeyArmor
			owner.session.ownRouteArmoredPublicKey = record.routePublicKeyArmor
			if didChange {
				let routeID = BeamioOwnRouteCheck.routeKeyId(record.routePublicKeyArmor)
				owner.session.mailboxIp = owner.session.nodes.first {
					$0.domain.caseInsensitiveCompare(routeID) == .orderedSame
				}?.ip ?? owner.session.mailboxIp
			}
			return didChange ? .saved : .unchanged
		}
		guard changed == .saved else { return }
		let wake = {
			guard withMailboxRouteOwner(owner, { .unchanged }) == .unchanged else { return }
			if listen.isListening() {
				reopenListen(session: owner.session)
			} else if !listen.isRunning() {
				startListen(session: owner.session)
			}
		}
		DispatchQueue.main.async(execute: wake)
	}

	/// Identity registration calls this only after the new record is committed and read back.
	static func refreshActiveSessionRoute(eoa: String, expectedArmor: String) {
		guard let owner = mailboxRouteOwner(eoa: eoa) else { return }
		publishVerifiedRoute(owner: owner, expectedArmor: expectedArmor, allowReplace: true)
	}

	/// Capture an unambiguous session owner for asynchronous SDK identity work. EOA equality alone is insufficient after A→B→A.
	static func captureFirstIdentityOwner(eoa: String) -> (() -> Bool)? {
		guard let captured = currentSession(), captured.firstIdentityUsable, captured.eoa == eoa,
		      BeamioConetChatSignBroker.currentSignerEoa() == eoa,
	      recordAccount() == eoa else { return nil }
		let generation = BeamioInboxIO.generation
		let walletSeq = BeamioPwaWalletSync.latestAcceptedSeq()
		return {
			currentSession() === captured && captured.firstIdentityUsable && captured.eoa == eoa
				&& BeamioInboxIO.generation == generation
				&& BeamioPwaWalletSync.latestAcceptedSeq() == walletSeq
				&& BeamioConetChatSignBroker.currentSignerEoa() == eoa && recordAccount() == eoa
		}
	}


	private static func withMailboxRouteOwner(
		_ owner: MailboxRouteOwner,
		_ work: () -> BeamioMailboxRouteReadiness.Outcome
	) -> BeamioMailboxRouteReadiness.Outcome {
		BeamioNativeKeySnapshot.withStableState {
			guard recordAccount() == owner.eoa,
			      BeamioNativeAccountPointer.read() == .value(owner.eoa),
			      BeamioConetChatSignBroker.currentSignerEoa() == owner.eoa,
			      let snapshot = BeamioNativeKeySnapshot.current(), snapshot.storageLock == nil,
			      !BeamioNativeWallet.storageDerivedLocked(eoa: owner.eoa),
			      BeamioPasscodeSession.shared.generation(eoa: owner.eoa) == owner.passcodeGeneration
			else { return .stale }
			switch BeamioPasscodeSession.shared.appState(eoa: owner.eoa) {
			case .noPasscode, .unlocked: break
			case .locked, .unknown: return .storageUnavailable
			}
			lock.lock()
			defer { lock.unlock() }
			guard session === owner.session, owner.session.ready, !owner.session.destroyed, owner.session.eoa == owner.eoa
			else { return .stale }
			return BeamioInboxIO.withCurrentGeneration(owner.inboxGeneration) {
				BeamioPwaWalletSync.withAcceptedSeq(owner.walletSeq, work) ?? .stale
			} ?? .stale
		}
	}

	/// Main thread. The legacy reconciliation updates only the running transport.
	private static func applyChainRoute(session s: Session, routeKeyId: String, routeArmor: String) {
		s.ownRouteArmoredPublicKey = routeArmor
		let mailboxIp = s.nodes.first { $0.domain.caseInsensitiveCompare(routeKeyId) == .orderedSame }?.ip ?? ""
		s.mailboxIp = mailboxIp
		let roster = BeamioChatPgpKeychain.loadSiNodes()
		if !mailboxIp.isEmpty, !roster.isEmpty {
			_ = BeamioChatPgpKeychain.storeChainRoster(nodes: roster, mailboxIp: mailboxIp)
		}
		emitEvent(["type": "event:log", "level": "warn", "message": "own route switched to the chain route \(routeKeyId)"])
		// A paused listen picks the new route up when it resumes.
		if listen.isListening() { reopenListen(session: s) }
	}

	private static func reopenListen(session: Session) {
		let listenGeneration = BeamioInboxIO.generation
		listen.start(
			session: session,
			onStatus: { status, detail in
				noteListenStatus(status, detail)
				var payload: [String: Any] = ["status": status]
				if let detail { payload["detail"] = detail }
				emitEvent(["type": "event:status", "payload": payload])
			},
			onInbound: listenInbound(for: session, generation: listenGeneration)
		)
	}

	/// Back in the foreground with no word from the mailbox for this long: reopen
	/// the listen. A stream that died while the app was suspended is not always
	/// reported, and only a new listen makes the mailbox send what it holds.
	private static let resumeStaleSeconds: TimeInterval = 45

	private static func resumeListen() {
		guard let s = currentSession() else { return }
		// under a storage-derived Locked no listen is resumed.
		if BeamioNativeWallet.storageDerivedLocked(eoa: s.eoa) { return }
		if listen.isListening() {
			// Connected (or reconnecting by itself) and recently heard: keep it.
			let quiet = listen.secondsSinceLastMailboxFrame()
			if quiet < resumeStaleSeconds { return }
			NSLog("[BeamioConetChat] resume: mailbox quiet %.0fs; reopening the listen", quiet)
		}
		let resumeGeneration = BeamioInboxIO.generation
		listen.resume(
			session: s,
			onStatus: { status, detail in
				noteListenStatus(status, detail)
				var payload: [String: Any] = ["status": status]
				if let detail { payload["detail"] = detail }
				emitEvent(["type": "event:status", "payload": payload])
			},
			onInbound: listenInbound(for: s, generation: resumeGeneration)
		)
	}

	/// (c): the passcode lock ends a running listen loop, so no mailbox connection stays open while the account is locked.
	/// Asynchronous: the caller (the passcode lock) may hold its own lock. The status says why (`idle`, detail `locked`).
	/// A session lock wipes the keys that were derived from the wallet key and live in memory: the local library's DEK, id and index keys and local root,
	/// and the history store's master and index key. Called by `BeamioPasscodeSession.lockAll`, outside the module lock.
	static func lockDerivedKeys() {
		lock.lock()
		let current = session
		lock.unlock()
		current?.localStore?.lock()
		current?.history?.lockKeys()
	}


	/// Sends a `passcodeState` payload that the session built (carrying `reason` when a session ended).
	/// The output that is current when the session ends is the one that gets the event: it is captured here, not looked up when the main queue runs, so an
	/// event of a session end never lands in the output of a command that is sent later.
	static func emitPasscodeStateEvent(_ payload: [String: Any]) {
		let out: [String: Any] = ["action": "chatModuleEvent", "event": payload]
		let target = emit
		DispatchQueue.main.async {
			nativeObserver?(out)
			target?(out)
		}
	}

	static func stopListenForLock() {
		DispatchQueue.main.async {
			guard listen.isRunning() else { return }
			listen.stop()
			listenConnected = false
			emitEvent(["type": "event:status", "payload": ["status": "idle", "detail": "locked"]])
		}
	}

	/// Lock (`destroy` command). The retained calls are kept (ringing is ended by the host); identity clear and account switch clear them at their own call sites.
	static func destroy() {
		endHistoryWaitsForTeardown()
		listen.stop()
		lock.lock()
		let destroyedEoa = session?.eoa
		session?.destroyed = true
		// F1: the pending acks belong to this session and go with it. They are cleared here, while the object is reachable.
		session?.pendingLock.lock()
		session?.pendingAcks = [:]
		session?.pendingLock.unlock()
		session?.clearReceiptState()
		session?.history?.destroy()
		session?.history = nil
		session = nil
		voiceSessions.removeAll()
		BeamioVoiceEphemeral.clearAll()
		destroyedEoaLock.lock()
		lastDestroyedEoa = destroyedEoa ?? lastDestroyedEoa
		destroyedEoaLock.unlock()
		lock.unlock()
		// A destroyed session signs nothing and counts as no account: the signer goes with it.
		BeamioConetChatSignBroker.clearSigner()
		// the OpenPGP page goes with the session (asynchronous; the lock above is already released).
		BeamioOpenPgpHost.shared.tearDown(reason: "session destroyed")
		emitEvent(["type": "event:status", "payload": ["status": "destroyed"]])
	}

	// MARK: - Inbound

	/// A voice offer fetched by the native call layer is the same recipient
	/// armor the SI indexed and put in the mailbox. Feed it into the existing
	/// verified inbox path, with the same armor hash used by mailbox SSE.
	@discardableResult
	public static func admitFetchedVoiceOffer(
		armor: String, plaintext: String, eoa: String, callId: String, sessionId: String
	) -> Bool {
		// U1: retain the verified offer before the session guard. On the cold path there is no session yet, and a cancel
		// that arrives once the session is ready must find its call. Same checks as below; nothing is delivered here.
		if case .value(let pointer) = BeamioNativeAccountPointer.read(), pointer == eoa.lowercased(),
		   BeamioNativeWallet.isOpenPGPMessage(Data(armor.utf8)),
		   case .success(let decrypted) = BeamioNativeWallet.pgpDecrypt(eoa: eoa, message: Data(armor.utf8)),
		   let decryptedText = String(data: decrypted, encoding: .utf8),
		   BeamioConetChatListenSession.normalizeInboundPlaintext(decryptedText) == plaintext,
		   let envelope = BeamioConetChatListenSession.jsonObject(plaintext),
		   let text = envelope["text"] as? String,
		   let offer = BeamioConetChatListenSession.jsonObject(text),
		   offer["callId"] as? String == callId, offer["sessionId"] as? String == sessionId,
		   offer["from"] as? String == envelope["from"] as? String,
		   BeamioVoiceV4.verifyOfferWireFailureCode(offer, recipient: eoa, nowMs: Int64(Date().timeIntervalSince1970 * 1000)) == nil,
		   let expiresAt = (offer["expiresAt"] as? NSNumber)?.int64Value
		{
			BeamioVoiceV4CallStage.retain(
				callId: callId, sessionId: sessionId, expiresAt: expiresAt, owner: eoa, peer: offer["from"] as? String ?? ""
			)
		}
		guard let s = currentSession(), s.eoa == eoa,
		      BeamioNativeAccountPointer.read() == .value(eoa),
		      BeamioNativeWallet.isOpenPGPMessage(Data(armor.utf8)),
		      case .success(let decrypted) = BeamioNativeWallet.pgpDecrypt(eoa: eoa, message: Data(armor.utf8)),
		      let decryptedText = String(data: decrypted, encoding: .utf8),
		      BeamioConetChatListenSession.normalizeInboundPlaintext(decryptedText) == plaintext,
		      currentSession() === s, BeamioNativeAccountPointer.read() == .value(eoa),
		      let envelope = BeamioConetChatListenSession.jsonObject(plaintext),
		      let text = envelope["text"] as? String,
		      let offer = BeamioConetChatListenSession.jsonObject(text),
		      offer["callId"] as? String == callId, offer["sessionId"] as? String == sessionId,
		      offer["from"] as? String == envelope["from"] as? String,
		      BeamioVoiceV4.verifyOfferWireFailureCode(offer, recipient: eoa, nowMs: Int64(Date().timeIntervalSince1970 * 1000)) == nil
		else { return false }
		let hash = BeamioConetChatListenSession.armorHash(armor)
		var line = envelope
		line["_beamioPgpArmorHash"] = hash
		guard let data = try? JSONSerialization.data(withJSONObject: line) else { return false }
		handleInbound(origin: s, plaintext: String(decoding: data, as: UTF8.self), armorHash: hash, viaDomain: "", armor: armor)
		return true
	}

	/// A frame the listen decrypted. The call-control signal goes first, and never depends on the store. Then the store, on
	/// the inbox IO queue, one read and at most one write. A new frame is shown once stored, then acked. A copy
	/// of a stored frame is acked, not shown. The ack is confirmed only by a 200 with ok:true.
	/// `origin` is the session that decrypted the frame. A frame whose session is gone, replaced or destroyed is dropped here:
	/// nothing is written, shown or acked, and the mailbox sends it again. Internal for the tests.
	static func handleInbound(origin: Session, plaintext: String, armorHash: String, viaDomain: String, armor: String) {
		guard let s = currentSession(), s === origin else { return }
		// the flow carries the generation it started in. An identity clear after this point makes the flow stale.
		let gen = BeamioInboxIO.generation
		// a decrypted row that is not valid JSON is a dropped frame. It cannot be verified, so it is not shown and
		// keeps no armor; its marker is committed first, and the ack follows that commit.
		// valid JSON that is not an object has no signature to check. It is a signature failure: nothing is
		// written, acked or delivered.
		switch inboundShape(plaintext) {
		case .notJSON:
			emitEvent(["type": "event:log", "level": "warn", "message": "inbound not json — drop"])
			acceptUnparsedInbound(session: s, armorHash: armorHash, generation: gen)
			return
		case .notObject:
			emitEvent(["type": "event:log", "level": "warn", "message": "inbound json not an object — drop"])
			return
		case .object:
			break
		}
		// Decrypt completes on the main thread and `host.verifyMessage` needs the main thread too. Never block on it with a semaphore
		// (that deadlocked for 8 s and every inbound message was dropped as "verify failed").
		verifyEnvelope(plaintext: plaintext, host: BeamioOpenPgpHost.shared) { from in
			// F2: a verification that completes after a clear is discarded before anything is written, delivered, acked or re-signed.
			guard gen == BeamioInboxIO.generation else { return }
			guard !BeamioVoiceMailboxGuard.refusesChatText(plaintext) else { logRefusedInbound(plaintext); return }
			// Not verified: nothing is shown, written, acked or handed over. The frame stays on the server.
			guard let from, !from.isEmpty else {
				emitEvent(["type": "event:log", "level": "warn", "message": "inbound verify failed — drop"])
				return
			}
			InboundRouter.live.routeVerifiedFrame(
				session: s, plaintext: plaintext, from: from, armorHash: armorHash, armor: armor, viaDomain: viaDomain,
				generation: gen, nowMs: Int64(Date().timeIntervalSince1970 * 1000)
			)
		}
	}

	/// The routing of a verified frame after the outer signature: the whole-line guard, the admission, then the accept path.
	private static func routeVerifiedFrameImpl(
		session s: Session, plaintext: String, from: String, armorHash: String, armor: String, viaDomain: String,
		generation gen: Int, nowMs: Int64, verifier: BeamioVoiceV4Verifier
	) {
		guard !BeamioVoiceMailboxGuard.refusesChatText(plaintext) else { logRefusedInbound(plaintext); return }
		// One parse of the signed text. The hit that admission judges is the hit that is handed over.
		let hit = signedCallSignalHit(plaintext: plaintext)
		guard admitsVerifiedVoiceInbound(hit: hit, recoveredFrom: from, recipientEoa: s.eoa, nowMs: nowMs) else {
			// Refused as before: not stored, not shown, not handed over. An authentic signal that has expired is confirmed to the mailbox, which
			// would otherwise send it again and again. Any other refused frame stays on the server.
			if isAuthenticExpiredSignal(plaintext: plaintext, hit: hit, recoveredFrom: from, recipientEoa: s.eoa, nowMs: nowMs) {
				confirmExpiredSignal(session: s, armorHash: armorHash, generation: gen)
			}
			return
		}
		if let hit, (hit.object["type"] as? String) == "voice_call_offer_v1" {
			// Busy first: an offer that comes while another call is unfinished is silent. It is judged for no key and writes no mismatch note.
			// Any other admitted offer is judged before the page sees it: only a passing verdict is handed over.
			guard let callId = hit.object["callId"] as? String, let sessionId = hit.object["sessionId"] as? String else {
				judgeAdmittedOffer(
					session: s, plaintext: plaintext, from: from, armorHash: armorHash, armor: armor, viaDomain: viaDomain, generation: gen, hit: hit,
					verifier: verifier
				)
				return
			}
			let createdAt = (hit.object["createdAt"] as? NSNumber)?.intValue ?? Int(nowMs)
			BeamioNativeBusyGate.routeOffer(
				localEoa: s.eoa, callId: callId, sessionId: sessionId,
				silent: {
					BeamioVoiceV4CallStage.markEnded(callId: callId, sessionId: sessionId)
					acceptVerifiedInbound(
						session: s, plaintext: plaintext, from: from, armorHash: armorHash, armor: armor, viaDomain: viaDomain, generation: gen, hit: hit, silentBusy: true
					)
					BeamioCallBusyNote.record(
						localEoa: s.eoa, peer: from, callId: callId, sessionId: sessionId, createdAt: createdAt, target: keyNoteTarget(for: s.eoa)
					)
				},
				judge: {
					judgeAdmittedOffer(
						session: s, plaintext: plaintext, from: from, armorHash: armorHash, armor: armor, viaDomain: viaDomain, generation: gen, hit: hit,
						verifier: verifier
					)
				}
			)
			return
		}
		acceptVerifiedInbound(
			session: s, plaintext: plaintext, from: from, armorHash: armorHash, armor: armor, viaDomain: viaDomain, generation: gen, hit: hit
		)
	}

	/// The caller key judgement of an admitted offer, on a background queue. The verdict is announced first; only a passing one continues
	/// to the infrastructure relay-key check (also off the main thread). A relay failure announces `relay_key_check_failed` on I-1 and
	/// delivers the offer as silentBusy so the host can run A1-1 declined. A frame that is not handed over is neither stored nor acked here.
	private static func judgeAdmittedOffer(
		session s: Session, plaintext: String, from: String, armorHash: String, armor: String, viaDomain: String, generation gen: Int,
		hit: BeamioConetChatCallSignal.Hit, verifier: BeamioVoiceV4Verifier
	) {
		guard let callId = hit.object["callId"] as? String, let sessionId = hit.object["sessionId"] as? String else { return }
		let expiresAt = (hit.object["expiresAt"] as? NSNumber).map { Date(timeIntervalSince1970: $0.doubleValue / 1000) }
		let createdAt = (hit.object["createdAt"] as? NSNumber)?.intValue
		let createdDate = createdAt.map { Date(timeIntervalSince1970: Double($0) / 1000) }
		let finish: (BeamioCallerKeyJudge.Verdict) -> Void = { verdict in
			guard gen == BeamioInboxIO.generation else { return }
			announceCallKeyVerdict(verdict, localEoa: s.eoa, callId: callId, sessionId: sessionId, from: from, offerCreatedAt: createdAt)
			guard verdict.passes else { return }
			DispatchQueue.global(qos: .userInitiated).async {
				let relayOk = verifier.offerRelayKeyCheckPasses(hit.object, recipient: s.eoa)
				DispatchQueue.main.async {
					guard gen == BeamioInboxIO.generation else { return }
					guard relayOk else {
						announceRelayKeyCheckFailed(
							localEoa: s.eoa, callId: callId, sessionId: sessionId, from: from,
							session: s, plaintext: plaintext, armorHash: armorHash, armor: armor, viaDomain: viaDomain,
							generation: gen, hit: hit
						)
						return
					}
					acceptVerifiedInbound(
						session: s, plaintext: plaintext, from: from, armorHash: armorHash, armor: armor, viaDomain: viaDomain, generation: gen, hit: hit
					)
				}
			}
		}
		var profile = AddressPGPChain.standardProfile
		profile.timing = verifier.judgementTiming
		BeamioCallerKeyJudge.judgeAsync(
			callerEoa: from, localEoa: s.eoa, callId: callId, sessionId: sessionId, offerExpiresAt: expiresAt, offerCreatedAt: createdDate,
			profile: profile, offlineAllowed: true
		) { verdict in
			// The first verdict is announced at once: an unconfirmed one closes the window without waiting for the recheck below.
			finish(verdict)
			guard verdict == .unconfirmed,
			      BeamioCallerKeyJudge.claimRecheck(accept: false, localEoa: s.eoa, callerEoa: from, callId: callId, sessionId: sessionId)
			else { return }
			BeamioCallerKeyJudge.judgeAsync(
				callerEoa: from, localEoa: s.eoa, callId: callId, sessionId: sessionId, offerExpiresAt: expiresAt, offerCreatedAt: createdDate,
				profile: profile, offlineAllowed: true
			) { again in
				// An unconfirmed recheck was already announced by the first verdict, so it is not announced again. A pass or a deny is.
				guard again != .unconfirmed else { return }
				finish(again)
			}
		}
	}

	/// A1-1: relay-key failure after a passing key verdict. Ends the retained call, announces `relay_key_check_failed` on I-1, and
	/// delivers the offer as silentBusy so the host can seal `declined` via I-6 without ringing.
	private static func announceRelayKeyCheckFailed(
		localEoa: String, callId: String, sessionId: String, from: String,
		session s: Session, plaintext: String, armorHash: String, armor: String, viaDomain: String,
		generation gen: Int, hit: BeamioConetChatCallSignal.Hit
	) {
		BeamioVoiceV4CallStage.markEnded(callId: callId, sessionId: sessionId)
		BeamioCallKeyVerdictQueue.announce(
			callId: callId, sessionId: sessionId, from: from, verdict: BeamioVoiceV4.relayKeyCheckFailed, to: callKeyVerdictObserver
		)
		acceptVerifiedInbound(
			session: s, plaintext: plaintext, from: from, armorHash: armorHash, armor: armor, viaDomain: viaDomain,
			generation: gen, hit: hit, silentBusy: true
		)
	}

	/// The verdict goes to the shell with the call it is about, once per value: every round that ends for the call comes through here. A deny ends
	/// the call here: its call stage is ended, so no later control for it is admitted. An unconfirmed verdict keeps the call stage
	/// (guide 第七十二款④): the shell closes its window on the announcement, and the one recheck can still build the call if it passes.
	/// Called on the main queue.
	static func announceCallKeyVerdict(
		_ verdict: BeamioCallerKeyJudge.Verdict, localEoa: String, callId: String, sessionId: String, from: String, offerCreatedAt: Int?
	) {
		if verdict == .denyMismatch { BeamioVoiceV4CallStage.markEnded(callId: callId, sessionId: sessionId) }
		if BeamioCallerKeyJudge.claimAnnouncement(localEoa: localEoa, callerEoa: from, callId: callId, sessionId: sessionId, value: verdict.rawValue) {
			BeamioCallKeyVerdictQueue.announce(callId: callId, sessionId: sessionId, from: from, verdict: verdict.rawValue, to: callKeyVerdictObserver)
		}
		// The note takes the offer's own time. The cold-start entry has no offer: its awaiting entry waits for the offer, with no time limit and no time invented.
		BeamioCallKeyNotes.noteVerdict(
			verdict, localEoa: localEoa, peer: from, callId: callId, sessionId: sessionId, createdAt: offerCreatedAt,
			target: keyNoteTarget(for: localEoa)
		)
	}

	/// The history of the account `local`, when it is the current session's account. Nil otherwise: the note then waits in the account's file.
	private static func keyNoteTarget(for local: String) -> BeamioCallKeyNotes.Target? {
		guard let s = currentSession(), s.eoa.lowercased() == local.lowercased(), let hist = s.history else { return nil }
		return BeamioCallKeyNotes.Target(
			ready: { hist.isReady() && hist.hasSyncedOnce() },
			append: { entry, done in hist.append(entry: entry, completion: done) }
		)
	}

	/// Retries the pending history notes of the current account. Runs with every history drain, the points where the store may have become ready.
	private static func flushPendingKeyNotes() {
		guard let s = currentSession(), !s.eoa.isEmpty else { return }
		BeamioCallKeyNotes.flush(localEoa: s.eoa, target: keyNoteTarget(for: s.eoa))
	}

	/// After the outer envelope verifies: admit by voice kind (protocol §5A / Android
	/// `VoiceV4InboundAdmission.admit`). Failure → whole frame dropped (no store / no reply; only `isAuthenticExpiredSignal` is acked).
	/// Same pure gate as unit tests (`BeamioVoiceV4InboundAdmission.admit`).
	static func admitsVerifiedVoiceInbound(
		plaintext: String, recoveredFrom: String, recipientEoa: String, nowMs: Int64
	) -> Bool {
		admitsVerifiedVoiceInbound(
			hit: signedCallSignalHit(plaintext: plaintext), recoveredFrom: recoveredFrom, recipientEoa: recipientEoa, nowMs: nowMs
		)
	}

	/// Admission of the call signal that the signed text holds (the hit the module hands over). No call signal admits the line as an ordinary line.
	static func admitsVerifiedVoiceInbound(
		hit: BeamioConetChatCallSignal.Hit?, recoveredFrom: String, recipientEoa: String, nowMs: Int64
	) -> Bool {
		guard let hit else { return true }
		return BeamioVoiceV4InboundAdmission.admit(
			hit.object, outerFrom: recoveredFrom, localEoa: recipientEoa, nowMs: nowMs
		) == nil
	}

	/// True when a verified frame is one authentic call signal that has expired. The envelope must carry a `signMessage` and name the recovered
	/// signer, its signed `text` must be the signal object itself (not a text that holds one further down), and no unsigned field may hold a
	/// call signal. The signal is then judged without any call state. Nothing is recorded or handed over. Internal.
	static func isAuthenticExpiredSignal(
		plaintext: String, hit: BeamioConetChatCallSignal.Hit?, recoveredFrom: String, recipientEoa: String, nowMs: Int64
	) -> Bool {
		guard let hit, !recoveredFrom.isEmpty,
		      var envelope = BeamioConetChatCallSignal.parseStrict(plaintext) as? [String: Any],
		      let signMessage = envelope["signMessage"] as? String,
		      !signMessage.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
		      (envelope["from"] as? String)?.lowercased() == recoveredFrom.lowercased(),
		      let text = envelope.removeValue(forKey: "text") as? String,
		      let signed = BeamioConetChatCallSignal.parseStrict(text) as? [String: Any],
		      (signed as NSDictionary).isEqual(to: hit.object),
		      let unsigned = try? JSONSerialization.data(withJSONObject: envelope),
		      BeamioConetChatCallSignal.hit(in: String(decoding: unsigned, as: UTF8.self)) == nil
		else { return false }
		return BeamioVoiceV4InboundAdmission.isAuthenticExpiredSignal(
			hit.object, outerFrom: recoveredFrom, localEoa: recipientEoa, nowMs: nowMs
		)
	}

	/// The call signal of the `text` string a verified envelope signs. Only `text` is read (the Android gate reads only `text`); a `message` is not,
	/// and nil when there is no string `text` or the text holds no call signal. The envelope is parsed as the call signal is (a leading BOM kept). Internal.
	static func signedCallSignalHit(plaintext: String) -> BeamioConetChatCallSignal.Hit? {
		guard let obj = BeamioConetChatCallSignal.parseStrict(plaintext) as? [String: Any],
		      let text = obj["text"] as? String
		else { return nil }
		return BeamioConetChatCallSignal.hit(in: text)
	}

	/// Host marks the call active so post-connect chat controls are refused.
	public static func voiceV4MarkActive(callId: String, sessionId: String) {
		BeamioVoiceV4CallStage.markActive(callId: callId, sessionId: sessionId)
	}

	/// Host marks the call ended so later chat controls for the same ids are refused.
	public static func voiceV4MarkEnded(callId: String, sessionId: String) {
		BeamioVoiceV4CallStage.markEnded(callId: callId, sessionId: sessionId)
	}

	/// The shell's entry for an offer the shell verified before the SDK ran (the push cold start). The account is the inbox owner. The verdict is
	/// announced through `callKeyVerdictObserver`; with no account the verdict is unconfirmed.
	public static func beginIncomingCallKeyJudgement(callId: String, sessionId: String, callerEoa: String) {
		// the local account is the current pointer (this run's account, else the persistent one), not the inbox owner.
		let local = BeamioNativeAccountPointer.get()
		guard !local.isEmpty else {
			announceCallKeyVerdict(.unconfirmed, localEoa: "", callId: callId, sessionId: sessionId, from: callerEoa, offerCreatedAt: nil)
			return
		}
		// Busy first: a silent cold-start entry ends the call stage and writes its busy note with the time now. A ring falls through to the judgement.
		if BeamioNativeBusyGate.routeOffer(
			localEoa: local, callId: callId, sessionId: sessionId,
			silent: { BeamioVoiceV4CallStage.markEnded(callId: callId, sessionId: sessionId); BeamioCallBusyNote.record(localEoa: local, peer: callerEoa, callId: callId, sessionId: sessionId, createdAt: Int(Date().timeIntervalSince1970 * 1000), target: keyNoteTarget(for: local)) },
			judge: {}
		) { return }
		BeamioCallerKeyJudge.judgeAsync(callerEoa: callerEoa, localEoa: local, callId: callId, sessionId: sessionId) { verdict in
			announceCallKeyVerdict(verdict, localEoa: local, callId: callId, sessionId: sessionId, from: callerEoa, offerCreatedAt: nil)
		}
	}

	/// A verified frame: the call signal first, then the store, then the display, then the ack (to). Each step is checked
	/// against the generation the flow started in: store and ledger work is queued only while it is current, and a completion runs only
	/// while it still is. Internal for the tests.
	static func acceptVerifiedInbound(
		session s: Session,
		plaintext: String,
		from: String,
		armorHash: String,
		armor: String,
		viaDomain: String,
		generation gen: Int
	) {
		acceptVerifiedInbound(
			session: s, plaintext: plaintext, from: from, armorHash: armorHash, armor: armor, viaDomain: viaDomain, generation: gen,
			hit: signedCallSignalHit(plaintext: plaintext)
		)
	}

	/// The accept path with the call signal hit the routing admitted. The hit is the one handed over (no second parse). Internal.
	static func acceptVerifiedInbound(
		session s: Session,
		plaintext: String,
		from: String,
		armorHash: String,
		armor: String,
		viaDomain: String,
		generation gen: Int,
		hit: BeamioConetChatCallSignal.Hit?,
		silentBusy: Bool = false
	) {
		guard gen == BeamioInboxIO.generation else { return }
		deliverCallSignal(plaintext: plaintext, from: from, generation: gen, hit: hit) { recorded in
			// The call signal could not be recorded: nothing is stored, shown or acked, so the mailbox sends the frame again.
			guard recorded else { return }
			BeamioInboxIO.perform(generation: gen, {
				BeamioConetChatInboxStore.admit(
					armorHash: armorHash, armor: armor, viaDomain: viaDomain, silentBusy: silentBusy,
					senderKey: BeamioConetChatInboxStore.senderSendKey(from: from, plaintext: plaintext)
				)
			}) { admission in
				var input = InboundFrameRule.Input()
				input.inboxRead = admission.readable ? .ok : .readFailed
				input.dedupeKnown = admission.known
				input.persist = (admission.known || !admission.readable || admission.stored) ? .ok : .fail
				let outcome = InboundFrameRule.decide(armorHash: armorHash, input)
				guard outcome.displayed == 1 else {
					// A copy of a stored frame is acked: its copy is durable. A frame that was not stored is not.
					if !outcome.ackSent.isEmpty {
						postGossipAck(session: s, armorHash: armorHash, generation: gen, retryOnFailure: !admission.serverAcked)
					}
					return
				}
				// Stored: shown now, then acked. The armor stays until the page's ackInbound.
				emitInboundMessage(plaintext: plaintext, from: from, armorHash: armorHash, viaDomain: viaDomain, silentBusy: silentBusy)
				postGossipAck(session: s, armorHash: armorHash, generation: gen)
				let now = Date()
				if s.deferAck {
					// a message waits for the page's ackInbound however long that takes. Nothing here expires by time.
					s.pendingLock.lock()
					s.pendingAcks[armorHash] = (plaintext, from, now)
					s.pendingLock.unlock()
				} else {
					// (an old page, init without deferAck, never sends ackInbound): its sender receipt goes out at display.
					sendSenderReceipt(session: s, plaintext: plaintext, armorHash: armorHash, from: from)
				}
			}
		}
	}

	/// a row that is not JSON is a dropped frame. Its marker (the armorHash only) is committed first;
	/// the ack follows only that commit. Nothing is shown and no armor is kept. Internal for the tests.
	static func acceptUnparsedInbound(session s: Session, armorHash: String, generation gen: Int) {
		guard gen == BeamioInboxIO.generation else { return }
		BeamioInboxIO.perform(generation: gen, {
			BeamioConetChatInboxStore.admitMarker(armorHash: armorHash)
		}) { admission in
			var input = InboundFrameRule.Input()
			input.parse = .fail
			input.inboxRead = admission.readable ? .ok : .readFailed
			input.dedupeKnown = admission.known
			input.persist = (admission.known || !admission.readable || admission.stored) ? .ok : .fail
			let outcome = InboundFrameRule.decide(armorHash: armorHash, input)
			guard !outcome.ackSent.isEmpty else { return }
			postGossipAck(session: s, armorHash: armorHash, generation: gen, retryOnFailure: !admission.serverAcked)
		}
	}

	/// The shape of a decrypted row: not JSON, valid JSON that is not an object, or a JSON object. Only an object can verify
	/// (see `verifyEnvelope`).
	enum InboundShape: Equatable {
		case notJSON
		case notObject
		case object
	}

	static func inboundShape(_ plaintext: String) -> InboundShape {
		guard let data = plaintext.data(using: .utf8),
		      let root = try? JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed])
		else { return .notJSON }
		return root is [String: Any] ? .object : .notObject
	}

	/// A stored frame handed to the page again on attach (the page has not confirmed it). Not a new arrival: nothing is written and nothing
	/// is acked. Its call-control signal is handed over if its key was not. Nothing of an earlier generation is handed over.
	private static func handOverStored(plaintext: String, armorHash: String, viaDomain: String, silentBusy: Bool) {
		guard let s = currentSession() else { return }
		guard !BeamioVoiceMailboxGuard.refusesChatText(plaintext) else { logRefusedInbound(plaintext); return }
		let gen = BeamioInboxIO.generation
		verifyEnvelope(plaintext: plaintext, host: BeamioOpenPgpHost.shared) { from in
			guard gen == BeamioInboxIO.generation else { return }
			guard let from, !from.isEmpty else { return }
			handOverVerified(session: s, plaintext: plaintext, from: from, armorHash: armorHash, viaDomain: viaDomain, generation: gen, silentBusy: silentBusy)
		}
	}

	/// A verified stored frame on attach. Its call signal is recorded first. If the record cannot be written, the frame is
	/// neither shown nor staged, so the next attach hands it over again. Internal for the tests.
	static func handOverVerified(
		session s: Session, plaintext: String, from: String, armorHash: String, viaDomain: String, generation gen: Int, silentBusy: Bool
	) {
		guard gen == BeamioInboxIO.generation else { return }
		// A stored frame handed to the page again is history, not a new arrival (v68 section 75.2): it is shown and staged, and never hands a call
		// signal to the shell. The signal of its first arrival was handed over (or kept as pending) then.
		// The mark is the one the frame was stored with (the record's silentBusy), so a silent offer keeps it on every hand-over.
		emitInboundMessage(plaintext: plaintext, from: from, armorHash: armorHash, viaDomain: viaDomain, silentBusy: silentBusy)
		let now = Date()
		s.pendingLock.lock()
		s.pendingAcks[armorHash] = (plaintext, from, now)
		s.pendingLock.unlock()
	}

	/// (2): a page that did not declare deferAck displays what it is given at attach, so the sender receipts of those messages go out
	/// now. A page that declared deferAck keeps them until its ackInbound. Internal for the tests.
	static func settleReceiptsForOldPage(_ s: Session) {
		guard !s.deferAck else { return }
		s.pendingLock.lock()
		let shown = s.pendingAcks
		s.pendingAcks = [:]
		s.pendingLock.unlock()
		for (hash, p) in shown {
			sendSenderReceipt(session: s, plaintext: p.plaintext, armorHash: hash, from: p.from)
		}
	}

	/// (review B1,): a call-control signal (end, timeout) of a verified frame, once per (callId, sessionId).
	/// Handed to the call layer when one is registered; otherwise kept as pending in the ledger. `then(recorded)`: false means the signal
	/// could not be recorded, and the caller must then neither store, show nor ack the frame. The hand-over is a claim, so two
	/// paths cannot both hand the same key over at once. Every step runs only while `gen` is current.
	private static func deliverCallSignal(
		plaintext: String, from: String, generation gen: Int, hit: BeamioConetChatCallSignal.Hit?, then: @escaping (Bool) -> Void
	) {
		// The gate (v54 section 61, v68 section 75): only an envelope whose outer signer, envelope from and inner from are the same address is a call
		// signal. A message that is not one, or that fails the gate, is an ordinary line: nothing is handed over and no state changes.
		// The object handed over is the hit that admission judged (the same `hit`); nothing is parsed again here.
		guard case .deliver(let kind, let callId, let sessionId, let sender) = BeamioConetChatCallControl.judge(
			plaintext: plaintext, signer: from, hit: hit
		) else {
			then(true)
			return
		}
		let sig = BeamioConetChatCallControl.Signal(type: kind, callId: callId, sessionId: sessionId, from: sender)
		let from = sender
		let key = BeamioConetChatCallLedger.key(callId: sig.callId, sessionId: sig.sessionId)
		let waiting = BeamioConetChatCallLedger.Pending(
			key: key, type: sig.type, callId: sig.callId, sessionId: sig.sessionId, from: from
		)
		BeamioInboxIO.perform(generation: gen, { BeamioConetChatCallLedger.claimOutcome(waiting) }) { outcome in
			switch outcome {
			case .delivered:
				// Recorded already: the signal went out before.
				then(true)
				return
			case .held:
				// Another path holds this key and has not recorded it. Nothing is stored, shown or acked.
				then(false)
				return
			case .claimed:
				break
			}
			let observer = callControlObserver
			let handOver = CallSignalRule.shouldHandOver(
				isCallControl: true, delivered: false, observerRegistered: observer != nil
			)
			if handOver, let observer {
				observer(sig.type, sig.callId, sig.sessionId, from)
				BeamioInboxIO.perform(generation: gen, { BeamioConetChatCallLedger.markDelivered(key) }) { ok in then(ok) }
			} else {
				BeamioInboxIO.perform(generation: gen, {
					let ok = BeamioConetChatCallLedger.markPending(waiting)
					BeamioConetChatCallLedger.release(key)
					return ok
				}) { ok in then(ok) }
			}
		}
	}

	/// a call layer registered. The signals that waited are claimed and handed over now, once each (the generation as of the call).
	private static func flushPendingCallSignals() {
		let gen = BeamioInboxIO.generation
		BeamioInboxIO.perform(generation: gen, { BeamioConetChatCallLedger.pendingSignals() }) { waiting in
			for p in waiting {
				BeamioInboxIO.perform(generation: gen, { BeamioConetChatCallLedger.claim(p) }) { claimed in
					guard claimed else { return }
					guard let observer = callControlObserver else {
						BeamioInboxIO.perform(generation: gen, { BeamioConetChatCallLedger.release(p.key) }) { _ in }
						return
					}
					observer(p.type, p.callId, p.sessionId, p.from)
					BeamioInboxIO.perform(generation: gen, { BeamioConetChatCallLedger.markDelivered(p.key) }) { _ in }
				}
			}
		}
	}

	private static func emitInboundMessage(plaintext: String, from: String, armorHash: String, viaDomain: String, silentBusy: Bool = false) {
		var payload: [String: Any] = [
			"line": plaintext,
			"from": from,
			"armorHash": armorHash,
			"viaDomain": viaDomain,
			"plain": false,
		]
		// I1: a silent busy offer is marked, so the page shows its busy record and does not ring. Any other message carries no mark.
		if silentBusy { payload["silentBusy"] = true }
		emitEvent(["type": "event:message", "payload": payload])
	}

	/// The page has stored these messages (ackInbound). Their armor leaves the inbox; their record stays (dedupe). The sender gets the
	/// delivery receipt. This sends no gossip_delivery_ack: the mailbox was acked when each frame was stored.
	private static func handleAckInbound(_ body: [String: Any]) {
		guard let s = currentSession() else { return }
		let gen = BeamioInboxIO.generation
		var hashes = (body["armorHashes"] as? [String]) ?? []
		if let one = body["armorHash"] as? String, !one.isEmpty { hashes.append(one) }
		BeamioInboxIO.perform(generation: gen, { BeamioConetChatInboxStore.confirm(hashes) }) { _ in }
		for hash in hashes where !hash.isEmpty {
			s.pendingLock.lock()
			let pending = s.pendingAcks.removeValue(forKey: hash)
			s.pendingLock.unlock()
			guard let pending else { continue }
			// F2: a receipt is a send, and it is not made after an identity clear.
			guard gen == BeamioInboxIO.generation else { return }
			sendSenderReceipt(session: s, plaintext: pending.plaintext, armorHash: hash, from: pending.from)
		}
	}

	/// The mailbox ack for one stored frame (`gossip_delivery_ack`). Recorded as acked only on an HTTP 200 with ok:true, from an entry that
	/// answered so; the entries are tried in turn until one does (review). An unconfirmed ack is sent again: after 30 s,
	/// doubling, at most 600 s; at once on a listen handshake and on the return to the foreground, which does not move the interval sequence
	///; no limit until confirmed. Every send is re-signed with the current time.
	/// After an identity clear an ack of an earlier generation is not sent, not re-signed, and its answer changes
	/// nothing: no confirmation, no store write and no retry.
	/// the armorHashes whose `gossip_delivery_ack` is in flight. A copy of the frame that arrives meanwhile does not POST again:
	/// the ack in flight answers for it. Once that ack has ended, a copy is acked again (IA-05).
	private static let gossipAckLock = NSLock()
	private static var gossipAckInFlight: Set<String> = []

	/// False when the ack of this armorHash is already in flight.
	static func beginGossipAck(_ armorHash: String) -> Bool {
		gossipAckLock.lock()
		defer { gossipAckLock.unlock() }
		return gossipAckInFlight.insert(armorHash).inserted
	}

	/// The ack of this armorHash has ended, by an answer or by its timeout. Called on every end, also after a clear.
	static func endGossipAck(_ armorHash: String) {
		gossipAckLock.lock()
		defer { gossipAckLock.unlock() }
		gossipAckInFlight.remove(armorHash)
	}

	private static func postGossipAck(
		session: Session, armorHash: String, immediate: Bool = false, generation gen: Int, retryOnFailure: Bool = true
	) {
		guard gen == BeamioInboxIO.generation else { return }
		guard session.ownRouteArmoredPublicKey.contains("BEGIN PGP PUBLIC KEY") else {
 // No route key: the ack cannot be sent now. It is unconfirmed, so it is retried (review).
			if retryOnFailure { scheduleGossipRetry(session: session, armorHash: armorHash, advance: !immediate, generation: gen) }
			return
		}
		// an ack of this armorHash already in flight answers for this copy; no second POST.
		guard beginGossipAck(armorHash) else { return }
		postSignedMailboxCommand(
			session: session,
			routerArmoredPublicKey: session.ownRouteArmoredPublicKey,
			command: [
				"command": "gossip_delivery_ack",
				"walletAddress": session.eoa,
				"armorHash": armorHash,
				"timestamp": Int(Date().timeIntervalSince1970),
			],
			generation: gen,
			accept: { result in InboundFrameRule.isConfirmed(status: result.status, body: jsonBody(result.body)) }
		) { ok, body in
			endGossipAck(armorHash)
			// F2, F3: an answer that comes after a clear changes nothing: no confirmation, no store write and no retry.
			guard gen == BeamioInboxIO.generation else { return }
			// `body` is set only for an HTTP 200 answer (postSignedMailboxCommand).
			if ok, InboundFrameRule.isConfirmed(status: 200, body: body) {
				gossipRetry.confirm(armorHash)
				BeamioInboxIO.perform(generation: gen, { BeamioConetChatInboxStore.markServerAcked([armorHash]) }) { _ in }
			} else {
				if retryOnFailure { scheduleGossipRetry(session: session, armorHash: armorHash, advance: !immediate, generation: gen) }
			}
		}
	}

	/// The mailbox ack of an expired call signal that was refused and not stored. The same send as any ack: one in flight per armorHash, the same
	/// retry. Without an armorHash or a route key nothing is sent or queued, and the mailbox sends the frame again.
	private static func confirmExpiredSignal(session: Session, armorHash: String, generation gen: Int) {
		guard !armorHash.isEmpty, session.ownRouteArmoredPublicKey.contains("BEGIN PGP PUBLIC KEY") else { return }
		postGossipAck(session: session, armorHash: armorHash, generation: gen)
	}

	private static func jsonBody(_ text: String) -> Any? {
		try? JSONSerialization.jsonObject(with: Data(text.utf8))
	}

	/// The unconfirmed acks and their timers (main queue only). Cleared with the identity. A failure of an earlier generation
	/// registers nothing (F3), so no ack is retried after a clear.
	static var gossipRetry = BeamioGossipRetryBook()

	private static func scheduleGossipRetry(session: Session, armorHash: String, advance: Bool, generation gen: Int) {
		guard gen == BeamioInboxIO.generation else { return }
		let (failures, token) = gossipRetry.recordFailure(armorHash, advance: advance)
		DispatchQueue.main.asyncAfter(deadline: .now() + GossipRetrySchedule.delay(failures: failures - 1)) {
			guard gen == BeamioInboxIO.generation, gossipRetry.isDue(armorHash, token: token),
                  let s = currentSession(), s.eoa == session.eoa else { return }
			gossipRetry.fired(armorHash)
			postGossipAck(session: s, armorHash: armorHash, generation: gen)
		}
	}

	/// The listen handshake, or the return to the foreground: every unconfirmed ack goes again now, once. Its timer is cancelled. A
	/// repeat within `immediateRetryMinInterval` is skipped. After a clear nothing goes.
	static func retryUnconfirmedGossipAcksNow() {
		let gen = BeamioInboxIO.generation
		DispatchQueue.main.async {
			guard gen == BeamioInboxIO.generation, let s = currentSession() else { return }
			let now = Date()
			if let last = lastImmediateRetry, now.timeIntervalSince(last) < immediateRetryMinInterval { return }
			lastImmediateRetry = now
			for hash in gossipRetry.pendingHashes {
				gossipRetry.cancelTimer(hash)
				postGossipAck(session: s, armorHash: hash, immediate: true, generation: gen)
			}
		}
	}

	/// how long an in-flight send, ack or signature may wait for its callback before it is answered as failed (the ack then goes
	/// back to pending retry; a page command answers `send_timeout`).
	static var inFlightTimeout: TimeInterval = 30

	private static var lastImmediateRetry: Date?
	private static let immediateRetryMinInterval: TimeInterval = 5

	/// Recover the EIP-191 signer: the recovered address is the only trusted
	/// sender identity. A differing claimed `from` is passed on for the app to flag.
	/// Internal for the tests: a JSON object without `text` or `signMessage` completes with nil, so the frame is dropped.
	static func verifyEnvelope(
		plaintext: String,
		host: BeamioOpenPgpHost,
		completion: @escaping (String?) -> Void
	) {
		guard let data = plaintext.data(using: .utf8),
		      let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
		else {
			completion(nil)
			return
		}
		let text: String
		if let t = obj["text"] as? String {
			text = t
		} else if let inner = obj["message"] as? String {
			text = inner
		} else {
			completion(nil)
			return
		}
		let sig = String(obj["signMessage"] as? String ?? "")
		guard !sig.isEmpty else {
			completion(nil)
			return
		}
		// The recovered signer is the sender. A claimed `from` that differs is not
		// dropped here: the app keeps the message under the signer and shows a
		// warning for the false claim.
		host.verifyMessage(text: text, signature: sig) { result in
			guard case .success(let recovered) = result else {
				completion(nil)
				return
			}
			completion(recovered)
		}
	}

	/// The sendId of an ordinary one-to-one chat message that earns a delivery receipt, or nil. The envelope is
	/// unwrapped like the page's extractInboundSendId: at most 6 layers, a string is parsed as JSON, an object with a string `text` is unwrapped
	/// further. Every layer's top-level fields are checked: `type`, `groupId`, `reply` or `callRecord` (receipt, call control, group, reaction,
	/// payment request controls, call record) earn no receipt; neither does a failed unwrap, an unknown shape, a depth over 6 or a missing
	/// sendId. Text, quote, voiceMessage, fileMessage (image, video, PDF, archive) and paymentCard do. A `type` nested inside a manifest
	/// (voiceMessage.type, fileMessage.type) is not a top-level field and does not exclude. Internal for the tests.
	static func receiptEligibleSendId(plaintext: String) -> String? {
		if BeamioConetChatCallControl.parse(plaintext) != nil { return nil }
		let maxLayers = 6
		let excluded = ["type", "groupId", "reply", "callRecord"]
		var current = plaintext
		var layers = 0
		var sendId: String?
		var first = true
		while true {
			guard let data = current.trimmingCharacters(in: .whitespacesAndNewlines).data(using: .utf8),
			      let parsed = try? JSONSerialization.jsonObject(with: data)
			else {
				// the first value must be a JSON object; a deeper value that is not an object is the user's text (a leaf) and ends the unwrap
				if first { return nil }
				break
			}
			guard let obj = parsed as? [String: Any] else {
				if first { return nil }
				break
			}
			for key in excluded {
				if let v = obj[key], !(v is NSNull) { return nil }
			}
			// the signed envelope the listen decrypted ({timestamp, text, from, signMessage}) is not a layer: layer 1 is the payload in its `text`
			// It is still checked for the excluded fields above.
			let isEnvelope = first && obj["signMessage"] != nil
			first = false
			if !isEnvelope {
				layers += 1
				if layers > maxLayers { return nil }
				if layers == 1 {
					// layer 1 must carry a non-empty sendId
					guard let id = obj["sendId"] as? String, !id.isEmpty else { return nil }
					sendId = id
				}
			}
			guard let text = obj["text"] as? String else { break }
			current = text
		}
		return sendId
	}

	/// The delivery receipt of a displayed message. Once per armorHash. Without a route for the sender it waits in a
	/// memory queue (128, 10 minutes, no plaintext) until a `setRoutes` brings one.
	static func sendSenderReceipt(session: Session, plaintext: String, armorHash: String, from: String) {
		guard let sendId = receiptEligibleSendId(plaintext: plaintext) else { return }
		let gen = BeamioInboxIO.generation
		session.receiptLock.lock()
		if session.receiptedHashes.contains(armorHash) {
			session.receiptLock.unlock()
			return
		}
		let pairKey = from.lowercased() + "|" + sendId
		if session.receiptedKeys.contains(pairKey) {
			session.receiptLock.unlock()
			return
		}
		session.receiptedHashes.append(armorHash)
		if session.receiptedHashes.count > 1024 { session.receiptedHashes.removeFirst(session.receiptedHashes.count - 1024) }
		session.receiptedKeys.append(pairKey)
		if session.receiptedKeys.count > 1024 { session.receiptedKeys.removeFirst(session.receiptedKeys.count - 1024) }
		session.receiptLock.unlock()
		if let route = receiptRoute(session: session, from: from) {
			postReceipt(session: session, route: route, sendId: sendId, armorHash: armorHash)
			return
		}
		session.receiptLock.lock()
		session.receiptQueue.append((from.lowercased(), sendId, armorHash, Date(), gen))
		if session.receiptQueue.count > receiptQueueMax { session.receiptQueue.removeFirst(session.receiptQueue.count - receiptQueueMax) }
		session.receiptLock.unlock()
	}

	private static func receiptRoute(session: Session, from: String) -> [String: Any]? {
		let key = from.lowercased()
		return session.routes.first(where: {
			normalizeAddress(String($0["eoaAddress"] as? String ?? $0["eoa"] as? String ?? "")) == key
		})
	}

	/// After a `setRoutes`: the queued receipts whose sender now has a route go out; the expired and the stale ones are dropped.
	static func flushQueuedReceipts(session: Session, now: Date = Date()) {
		let gen = BeamioInboxIO.generation
		session.receiptLock.lock()
		let queued = session.receiptQueue
		session.receiptQueue = []
		session.receiptLock.unlock()
		var keep: [(from: String, sendId: String, armorHash: String, at: Date, generation: Int)] = []
		for item in queued {
			if now.timeIntervalSince(item.at) > receiptQueueTTL || item.generation != gen { continue }
			if let route = receiptRoute(session: session, from: item.from) {
				postReceipt(session: session, route: route, sendId: item.sendId, armorHash: item.armorHash)
			} else {
				keep.append(item)
			}
		}
		if !keep.isEmpty {
			session.receiptLock.lock()
			session.receiptQueue = keep + session.receiptQueue
			session.receiptLock.unlock()
		}
	}

	static let receiptMaxInFlight = 2

	/// A receipt waits for one of two in-flight places, so a batch ackInbound cannot occupy the signer and the OpenPGP page; the outbox shares the
	/// 128 limit with the route queue (the oldest is dropped). A user's own send does not go through here.
	static func postReceipt(session: Session, route: [String: Any], sendId: String, armorHash: String) {
		session.receiptLock.lock()
		session.receiptOutbox.append((route, sendId, armorHash))
		if session.receiptOutbox.count > receiptQueueMax { session.receiptOutbox.removeFirst(session.receiptOutbox.count - receiptQueueMax) }
		session.receiptLock.unlock()
		pumpReceipts(session: session)
	}

	private static func pumpReceipts(session: Session) {
		while true {
			session.receiptLock.lock()
			guard session.receiptInFlight < receiptMaxInFlight, !session.receiptOutbox.isEmpty, !session.destroyed else {
				session.receiptLock.unlock()
				return
			}
			let item = session.receiptOutbox.removeFirst()
			session.receiptInFlight += 1
			session.receiptLock.unlock()
			let once = NSLock()
			var released = false
			let release: () -> Void = {
				once.lock()
				if released { once.unlock(); return }
				released = true
				once.unlock()
				session.receiptLock.lock()
				if session.receiptInFlight > 0 { session.receiptInFlight -= 1 }
				session.receiptLock.unlock()
				pumpReceipts(session: session)
			}
			sendReceiptNow(session: session, item: item, release: release)
		}
	}

	/// The wire format is unchanged: outer {sendId, from:"me", text, createdAt}; inner {type, sendId, armorHash, deliveredAt, from}.
	private static func sendReceiptNow(
		session: Session, item: (route: [String: Any], sendId: String, armorHash: String), release: @escaping () -> Void
	) {
		let receiptInner: [String: Any] = [
			"type": "beamio_chat_delivery_receipt_v1",
			"sendId": item.sendId,
			"armorHash": item.armorHash,
			"deliveredAt": Int(Date().timeIntervalSince1970 * 1000),
			"from": session.eoa,
		]
		guard let receiptData = try? JSONSerialization.data(withJSONObject: receiptInner),
		      let receiptJson = String(data: receiptData, encoding: .utf8)
		else { release(); return }
		let pending: [String: Any] = [
			"sendId": UUID().uuidString,
			"from": "me",
			"text": receiptJson,
			"createdAt": Int(Date().timeIntervalSince1970 * 1000),
		]
		guard let pendingData = try? JSONSerialization.data(withJSONObject: pending),
		      let pendingJson = String(data: pendingData, encoding: .utf8)
		else { release(); return }
		// A deferAck page's session takes a send only with the generation it was started in (`initiationGeneration`); a receipt that carried none
		// was answered bad_request on reqId -1, which is not delivered, so the receipt never left. The receipt is started now, in the current generation.
		let body: [String: Any] = [
			"reqId": -1,
			"to": item.route,
			"payload": pendingJson,
			"sendId": UUID().uuidString,
			"beamioNoPush": true,
			"inboundGeneration": BeamioInboxIO.generation,
		]
		if let hook = receiptSendHook {
			hook(body, release)
			return
		}
		// a watchdog frees the place if the send never answers.
		DispatchQueue.main.asyncAfter(deadline: .now() + 60) { release() }
		var withDone = body
		withDone["_receiptDone"] = release
		handleSend(withDone)
	}

	static let receiptSendHook: (([String: Any], @escaping () -> Void) -> Void)? = nil

	/// (3): the error a page command answers with when a signature was refused. A signer that is not the session's account gives
	/// `signer_mismatch`; any other failure keeps its own message (or `fallback`).
	static func signFailureCode(_ error: Error, fallback: String? = nil) -> String {
		if let signError = error as? BeamioConetChatSignBroker.SignError, signError == .signerChanged {
			return "signer_mismatch"
		}
		return fallback ?? error.localizedDescription
	}

	/// A chat signature is made for the session's account only: the signer must be that account, and the broker refuses any other
	/// account at the moment it signs.
	static func requestSessionSignature(_ s: Session, message: String, completion: @escaping (Result<String, Error>) -> Void) {
		let signer = BeamioConetChatSignBroker.currentSignerEoa()
		guard !signer.isEmpty, signer == s.eoa.lowercased() else {
			completion(.failure(BeamioConetChatSignBroker.SignError.signerChanged))
			return
		}
		BeamioConetChatSignBroker.requestEip191(message: message, expectedEoa: signer, completion: completion)
	}

	// MARK: - Shared helpers

	/// `generation`: the generation of an inbound flow; nil for the other commands. A command of an earlier generation is not signed,
	/// posted or completed with a body. The session's account must be the signer (F3): the broker signs for that account only, and refuses any other.
	static func postSignedMailboxCommand(
		session: Session,
		routerArmoredPublicKey: String,
		command: [String: Any],
		generation gen: Int? = nil,
		timeout: TimeInterval = BeamioConetChatModule.inFlightTimeout,
		accept: @escaping (BeamioSiCipherPost.Result) -> Bool = { $0.ok },
		completion: @escaping (_ ok: Bool, _ json: [String: Any]?) -> Void
	) {
		// the shared entry of every signed mailbox command: no voice name and no media field, whoever the caller is (v109 section 122.2).
		if BeamioVoiceMailboxGuard.refusesCommand(command) {
			completion(false, nil)
			return
		}
		// the answer is one-shot; a callback that never comes times out to a failure (the ack then retries).
		let finish = BeamioInFlightOnce<(Bool, [String: Any]?)>(
			timeout: timeout, timeoutValue: (false, nil)
		) { result in completion(result.0, result.1) }
		if let gen, gen != BeamioInboxIO.generation {
			finish((false, nil))
			return
		}
		var cmd = command
		if cmd["walletAddress"] == nil { cmd["walletAddress"] = session.eoa }
		if cmd["timestamp"] == nil { cmd["timestamp"] = Int(Date().timeIntervalSince1970) }
		guard let data = try? JSONSerialization.data(withJSONObject: cmd),
              let message = String(data: data, encoding: .utf8)
		else {
			finish((false, nil))
			return
		}
		// F3: the session's account must be the signer, checked before anything is signed. The broker checks the same account again,
		// at the moment it signs, and signs only for it.
		let signer = BeamioConetChatSignBroker.currentSignerEoa()
		guard !signer.isEmpty, signer == session.eoa.lowercased() else {
			finish((false, nil))
			return
		}
		let host = BeamioOpenPgpHost.shared
		BeamioConetChatSignBroker.requestEip191(message: message, expectedEoa: signer) { signResult in
			guard case .success(let signature) = signResult else {
				finish((false, nil))
				return
			}
			// A clear during the signature: the signed command is not sent.
			if let gen, gen != BeamioInboxIO.generation {
				finish((false, nil))
				return
			}
			host.encryptSignedRouteCommand(
				message: message,
				signMessage: signature,
				routePublicArmor: routerArmoredPublicKey
			) { encResult in
				guard case .success(let armor) = encResult else {
					finish((false, nil))
					return
				}
				if let gen, gen != BeamioInboxIO.generation {
					finish((false, nil))
					return
				}
				DispatchQueue.global(qos: .userInitiated).async {
					let answer = postToEntriesAnswer(armor: armor, mailboxRoute: routerArmoredPublicKey, session: session, accept: accept)
					var body: [String: Any]?
					if let answer, answer.status == 200 {
						body = (try? JSONSerialization.jsonObject(with: Data(answer.body.utf8))) as? [String: Any]
					}
					DispatchQueue.main.async { finish((answer != nil, body)) }
				}
			}
		}
	}

	/// Sync POST via entry ≠ B. Optionally wrap to entry route PGP when available.
	@discardableResult
	private static func postToEntriesSync(armor: String, mailboxRoute: String, session: Session) -> Bool {
		postToEntriesAnswer(armor: armor, mailboxRoute: mailboxRoute, session: session) != nil
	}

	/// The answer of the entry that took the POST (status and body), or nil when none did.
	private static func postToEntriesAnswer(
		armor: String, mailboxRoute: String, session: Session, accept: (BeamioSiCipherPost.Result) -> Bool = { $0.ok }
	) -> BeamioSiCipherPost.Result? {
		var exclude = Set<String>()
		if let m = BeamioSiCipherPost.normalizeIp(session.mailboxIp) {
			exclude.insert(m)
		}
		for n in session.nodes {
			guard mailboxRoute.contains("BEGIN PGP"),
			      !n.armoredPublicKey.isEmpty,
			      normalizeArmorFingerprint(n.armoredPublicKey) == normalizeArmorFingerprint(mailboxRoute),
			      let ip = BeamioSiCipherPost.normalizeIp(n.ip)
			else { continue }
			exclude.insert(ip)
		}

		let host = BeamioOpenPgpHost.shared
		// The session's node list, or the keychain roster while the session has none yet. Both carry each entry's PGP key.
		let source: [BeamioChatPgpKeychain.SiNode] = session.nodes.isEmpty
			? BeamioChatPgpKeychain.loadSiNodes()
			: session.nodes.map { $0.asKeychainNode() }
		let entryCandidates = source.filter { n in
			guard let ip = BeamioSiCipherPost.normalizeIp(n.ip) else { return false }
			return !exclude.contains(ip)
		}.shuffled()

		// One entry at a time; the next only after a clear failure (connection
		// error or reset, non-2xx, `ok:false`, or no answer in 8 s). A timed-out
		// POST may have arrived: the mailbox keeps one copy per ciphertext and
		// the recipient dedupes by sendId. At most 4 entries, about 25 s.
		// Every POST goes out wrapped to the entry's PGP key. An entry without a key is skipped. A wrap that fails or does
		// not answer in 8 s also skips the entry. The armor is never posted unwrapped, and there is no bare POST to the
		// roster.
		let started = Date()
		for entry in entryCandidates.prefix(4) {
			if Date().timeIntervalSince(started) > 25 { break }
			guard entry.armoredPublicKey.contains("BEGIN PGP PUBLIC KEY") else { continue }
			let sem = DispatchSemaphore(value: 0)
			var wrapped: String?
			host.wrapArmorToEntryRoute(innerArmor: armor, entryRoutePublicArmor: entry.armoredPublicKey) { r in
				if case .success(let a) = r { wrapped = a }
				sem.signal()
			}
			guard sem.wait(timeout: .now() + 8) == .success, let postArmor = wrapped else { continue }
			let result = BeamioSiCipherPost.post(
				armor: postArmor,
				nodes: [entry],
				excludeIps: exclude,
				maxAttempts: 1,
				timeout: 8
			)
 // An answer the caller does not accept (an empty 2xx, for a gossip ack) does not end the search: the next entry may answer.
			if accept(result) { return result }
		}
		return nil
	}

	private static func currentSession() -> Session? {
		lock.lock(); defer { lock.unlock() }
		guard let s = session, !s.destroyed else { return nil }
		return s
	}

	/// A result event. The WebView gets it whole; the native observer gets it without the W fields.
	private static func emitResultEvent(_ payload: [String: Any]) {
		var observed = payload
		observed.removeValue(forKey: "privateKeyArmor")
		observed.removeValue(forKey: "mnemonicPhrase")
		observed.removeValue(forKey: "recoveryWords")
		let full: [String: Any] = ["action": "chatModuleEvent", "event": payload]
		let copy: [String: Any] = ["action": "chatModuleEvent", "event": observed]
		DispatchQueue.main.async {
			nativeObserver?(copy)
			emit?(full)
		}
	}

	private static func emitEvent(_ payload: [String: Any]) {
		let out: [String: Any] = ["action": "chatModuleEvent", "event": payload]
		DispatchQueue.main.async {
			nativeObserver?(out)
			emit?(out)
		}
	}

	/// BeamioVoiceMailboxGuard: a refused inbound line logs one line with its type name only, never its content.
	static func logRefusedInbound(_ plaintext: String) {
		let name = BeamioVoiceMailboxGuard.refusedTypeName(plaintext)
		emitEvent(["type": "event:log", "level": "warn", "message": "inbound refused by voice guard: \(name)"])
	}

	private static func ack(_ reqId: Int, ok: Bool, result: Any? = nil, error: String? = nil, reason: String? = nil) {
		if reqId < 0 { return }
		var payload: [String: Any] = ["type": "ack", "reqId": reqId, "ok": ok]
		if ok, let result { payload["result"] = result }
		if !ok { payload["error"] = error ?? "error" }
		// an additional field, never a replacement of the error code (protocol unregister-refused-reason-field): only a failed answer carries it
		if !ok, let reason { payload["reason"] = reason }
		emitEvent(payload)
	}

	/// (option B(1)): the AddressPGP source. The contract (`addressPgpContractAddress`) and the chain (`chainId`) come from the init payload; the RPC
	/// comes from the shell's native build configuration (`AddressPGPChain.shellEndpoint`) when the host gives one, else from the SDK's default CoNET public node
	/// (`AddressPGPChain.defaultShellEndpoint`, 0.1.15), never from the payload. With an unusable configuration the source is left as it was. Keeping an earlier source is intentional: a later init
	/// that lacks the fields does not clear a source already set from the same shell configuration (N-3, confirmed 2026-11-16). Returns whether it was set.
	@discardableResult
	static func configureAddressPGPChain(from payload: [String: Any]) -> Bool {
		guard let contract = payload["addressPgpContractAddress"] as? String,
		      let chainId = (payload["chainId"] as? Int) ?? (payload["chainId"] as? NSNumber)?.intValue
		else { return false }
		let rpc = AddressPGPChain.shellEndpoint ?? AddressPGPChain.defaultShellEndpoint
		let candidate = AddressPGPChain.Configuration(contract: contract, chainId: chainId, rpcURL: rpc)
		// endpoint keep rule: an endpoint that cannot be kept (userinfo, query, fragment, not https) does not replace an earlier value, and is not stored
		guard candidate.isUsable, isKeepableChainEndpoint(rpc) else { return false }
		// the account registry (the owner of a BeamioTag), when the page's init declares it: an unusable value does not replace an earlier one
		if let registry = (payload["accountRegistryAddress"] as? String) ?? (payload["beamioAccountRegistryAddress"] as? String),
		   registry.hasPrefix("0x"), registry.count == 42, registry.dropFirst(2).allSatisfy({ $0.isHexDigit }) {
			AddressPGPChain.registryContract = registry
		}
		AddressPGPChain.configuration = candidate
 // public contract and chain only (no key): a no-page start after a cold launch restores it 
		UserDefaults.standard.set(["contract": contract, "chainId": chainId, "rpc": rpc.absoluteString], forKey: addressPgpChainKey)
		return true
	}

	/// (option B(2)): the node list of a session. An empty list is "not provided": it never replaces a list the session already has,
	/// and the SI list of the keychain fills a session that has none. Only a non-empty supplied list replaces the session's list.
	static func resolvedNodes(supplied: [Node], current: [Node], keychain: () -> [Node]) -> [Node] {
		if !supplied.isEmpty { return supplied }
		if !current.isEmpty { return current }
		return keychain()
	}

	private static func parseNodes(_ raw: [[String: Any]]) -> [Node] {
		// The PWA `nodeInfo` carries `ip_addr`, native roster rows carry `ip`.
		// A row with only a domain is resolved through the chain roster in the
		// keychain; without an IP an entry can never be reached over HTTP.
		var rosterIpByDomain: [String: String] = [:]
		var rosterKeyByIp: [String: String] = [:]
		let roster = BeamioChatPgpKeychain.loadSiNodes()
		for kn in roster where !kn.domain.isEmpty {
			rosterIpByDomain[kn.domain.uppercased()] = kn.ip
		}
		for kn in roster where !kn.armoredPublicKey.isEmpty {
			rosterKeyByIp[kn.ip] = kn.armoredPublicKey
		}
		return raw.compactMap { n in
			var ip = String(n["ip"] as? String ?? n["ip_addr"] as? String ?? "")
			let domain = String(n["domain"] as? String ?? "")
			if BeamioSiCipherPost.normalizeIp(ip) == nil, !domain.isEmpty,
			   let known = rosterIpByDomain[domain.uppercased()] {
				ip = known
			}
			guard !ip.isEmpty || !domain.isEmpty else { return nil }
			var key = String(n["armoredPublicKey"] as? String ?? n["pgpPublicKeyArmored"] as? String ?? "")
			// A payload row without its key keeps the key the chain roster holds for the same node.
			if key.isEmpty, let norm = BeamioSiCipherPost.normalizeIp(ip), let known = rosterKeyByIp[norm] {
				key = known
			}
			return Node(
				ip: ip,
				domain: domain,
				region: String(n["region"] as? String ?? ""),
				armoredPublicKey: key
			)
		}
	}

	private static func normalizeAddress(_ raw: String) -> String {
		let t = raw.trimmingCharacters(in: .whitespacesAndNewlines)
		guard t.hasPrefix("0x"), t.count == 42 else { return t.lowercased() }
		return t.lowercased()
	}

	private static func normalizeArmorFingerprint(_ armor: String) -> String {
		armor
			.replacingOccurrences(of: "\r", with: "")
			.components(separatedBy: .whitespacesAndNewlines)
			.joined()
			.uppercased()
	}

	private static func extractSendId(from plaintext: String) -> String? {
		guard let data = plaintext.data(using: .utf8),
		      let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
		else { return nil }
		if let id = obj["sendId"] as? String { return id }
		if let text = obj["text"] as? String,
		   let innerData = text.data(using: .utf8),
		   let inner = try? JSONSerialization.jsonObject(with: innerData) as? [String: Any],
		   let id = inner["sendId"] as? String {
			return id
		}
		return nil
	}
}

enum MailboxProbe {
    static let capability = "mailbox.probe.sign.v1"
    static let name = "mailboxProbeSign"
    static func reply(_ body: [String: Any], id: Any, account: String,
                      current: () -> Bool, sign: (String) -> String?) -> [String: Any] {
        let badRequest: [String: Any] = ["type": "ack", "reqId": id, "ok": false, "error": "bad_request"]
        let notReady: [String: Any] = ["type": "ack", "reqId": id, "ok": false, "error": "not_ready"]

        guard Set(body.keys) == ["type", "reqId", "command", "targetWallet", "timestamp"],
              (body["type"] as? String) == name,
              let command = body["command"] as? String,
              command == "wallet_online_query" || command == "wallet_native_wake_query",
              let target = body["targetWallet"] as? String,
              isPrefixedHex(target, hexCount: 40),
              let timestamp = safeTimestamp(body["timestamp"])
        else { return badRequest }

        guard isPrefixedHex(account, hexCount: 40), current() else { return notReady }

        // command is allowlisted, account and target are strict 0x + 40 hex,
        // timestamp is an integer: no escaping needed, key order is fixed.
        let message = "{\"command\":\"\(command)\",\"walletAddress\":\"\(account)\",\"targetWallet\":\"\(target)\",\"timestamp\":\(timestamp)}"

        guard let signature = sign(message), isPrefixedHex(signature, hexCount: 130) else {
            return notReady
        }
        guard current() else { return notReady }

        return ["type": "ack", "reqId": id, "ok": true,
                "result": ["message": message, "signature": signature]]
    }

    private static func isHex(_ b: UInt8) -> Bool {
        (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x46) || (b >= 0x61 && b <= 0x66)
    }

    // Strict ASCII: lowercase "0x" prefix followed by exactly `hexCount` hex digits.
    private static func isPrefixedHex(_ s: String, hexCount: Int) -> Bool {
        guard s.utf8.count == hexCount + 2 else { return false }
        let bytes = Array(s.utf8)
        return bytes[0] == 0x30 && bytes[1] == 0x78
            && bytes[2...].allSatisfy(isHex)
    }

    // Positive safe integer NSNumber only; rejects CFBoolean, strings, NaN, fractions, overflow.
    private static func safeTimestamp(_ value: Any?) -> Int64? {
        guard let number = value as? NSNumber,
              CFGetTypeID(number) != CFBooleanGetTypeID() else { return nil }
        let d = number.doubleValue
        guard d.isFinite, d >= 1, d <= 9007199254740991, d == d.rounded(.towardZero) else {
            return nil
        }
        return Int64(d)
    }

    // Re-check after the observer: it can synchronously change the account.
    static func deliver(_ event: [String: Any], current: () -> Bool,
                        observer: (([String: Any]) -> Void)?, sink: ([String: Any]) -> Void) {
        guard current() else { return }
        let envelope: [String: Any] = ["action": "chatModuleEvent", "event": event]
        observer?(envelope)
        guard current() else { return }
        sink(envelope)
    }
}
