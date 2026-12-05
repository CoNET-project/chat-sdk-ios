import Foundation

/// J71 and J72 (iOS): the history requests that wait for their end event. Pure: no module state and no clock, so the tests drive every end event
/// directly. Nothing here sets a time limit. A request is answered once (the first answer wins) and leaves the registry when it ends.
/// Mirrors the Android `HistoryParkRegistry` (HistoryWarm.kt) in table r2.
final class HistoryParkRegistry<Owner: AnyObject> {
	/// The error a request gets when its wait ends in a real failure (the existing public codes).
	enum Kind: String {
		case read
		case load
		case page

		/// The code of a failed end: read and page `history_read_failed`, load `history_load_incomplete`.
		var failCode: String {
			switch self {
			case .read, .page: return "history_read_failed"
			case .load: return "history_load_incomplete"
			}
		}
	}

	/// What the request waits for: a session (SESSION), an unlock of a locked store (LOCKED), a store not prepared yet (STORE), or an interrupted clear being redone (CLEAR, r5 section 2).
	enum Wait: String { case session, locked, store, clear }

	final class Entry {
		let reqId: Any
		let kind: Kind
		let command: String
		/// The serve of one attempt: it answers, or parks again with the wait its state needs.
		let serve: (Entry) -> Void
		private let reply: (_ ok: Bool, _ result: Any?, _ error: String?) -> Void
		var wait: Wait = .session
		/// True once a serve has parked this request: its later serves are replays, which judge the gate again (F2).
		var judged = false
		/// True while this serve waits on a snapshot that is not established yet (table r5 section 4): a failed startFromStore does not end it.
		var settlesWithGate = false
		var owner: Owner?
		private var answered = false
		private let guardLock = NSLock()

		init(reqId: Any, kind: Kind, command: String, owner: Owner?,
		     serve: @escaping (Entry) -> Void,
		     reply: @escaping (_ ok: Bool, _ result: Any?, _ error: String?) -> Void) {
			self.reqId = reqId
			self.kind = kind
			self.command = command
			self.owner = owner
			self.serve = serve
			self.reply = reply
		}

		var isAnswered: Bool {
			guardLock.lock()
			defer { guardLock.unlock() }
			return answered
		}

		/// The one answer of this request. A later answer is dropped.
		func answer(ok: Bool, result: Any?, error: String?) {
			guardLock.lock()
			if answered { guardLock.unlock(); return }
			answered = true
			guardLock.unlock()
			reply(ok, result, error)
		}
	}

	private let lock = NSLock()
	private var entries: [Entry] = []
	/// Changes at every drain and every end of waits. A serve that judged its state at an older generation must judge again (no lost wake-up, F1).
	private var generation = 0

	/// The generation now. A serve reads it before it judges its state, and parks with `park(_:since:)`.
	var currentGeneration: Int {
		lock.lock()
		defer { lock.unlock() }
		return generation
	}

	/// Registers `entry` at the current generation (no judgement in between).
	@discardableResult
	func park(_ entry: Entry) -> Bool { park(entry, since: currentGeneration) }

	/// Registers `entry` to wait for its `wait`, unless an event happened since `since`: then nothing is registered (false) and the caller judges again.
	/// An answered request is not registered again.
	@discardableResult
	func park(_ entry: Entry, since: Int) -> Bool {
		lock.lock()
		defer { lock.unlock() }
		guard generation == since else { return false }
		if !entry.isAnswered, !entries.contains(where: { $0 === entry }) { entries.append(entry) }
		return true
	}

	/// Waiting requests without an owner take `current` as their owner (the session that now exists).
	func adoptOwner(_ current: Owner) {
		lock.lock()
		defer { lock.unlock() }
		for e in entries where e.owner == nil { e.owner = current }
	}

	/// Retries every waiting request once. A request that is still not ready parks again with its new wait.
	func drain() {
		lock.lock()
		generation += 1
		let batch = entries
		entries = []
		lock.unlock()
		for e in batch where !e.isAnswered { e.serve(e) }
	}

	/// Ends every waiting request that matches with the error of its kind (`code`). The others keep waiting.
	func failWhere(_ match: (Entry) -> Bool, code: ((Entry) -> String)? = nil) {
		lock.lock()
		generation += 1
		let hit = entries.filter(match)
		entries.removeAll { e in hit.contains { $0 === e } }
		lock.unlock()
		for e in hit { e.answer(ok: false, result: nil, error: code?(e) ?? e.kind.failCode) }
	}

	/// The wait of every request still waiting, in arrival order (read-only; for tests).
	var waitingFor: [Wait] {
		lock.lock()
		defer { lock.unlock() }
		return entries.map { $0.wait }
	}

	/// Requests still waiting. Zero after a teardown: nothing is left behind.
	var count: Int {
		lock.lock()
		defer { lock.unlock() }
		return entries.count
	}
}
