import Foundation

/// The caller key verdicts that wait for the shell's observer (I-1). A verdict goes to the observer at once when one is registered. Before that it
/// waits here, under these rules: one verdict per callId (the newest); a verdict whose ring window has passed when the observer registers is dropped;
/// at most `limit` verdicts wait, the oldest going first. Registration delivers each waiting verdict once, and a later registration delivers nothing
/// that was delivered already. The verdict is kept for the accept gate whether or not it is delivered (see `BeamioCallerKeyJudge.admitsAccept`).
enum BeamioCallKeyVerdictQueue {
	typealias Observer = (_ callId: String, _ sessionId: String, _ from: String, _ verdict: String) -> Void

	/// The ring window of an incoming call (seconds): the page and the Android shell ring for 60 seconds.
	static let ringWindow: TimeInterval = 60
	/// The most verdicts that wait at once. A safety cap, not a rule of the protocol.
	static let limit = 50

	private struct Waiting {
		let callId: String
		let sessionId: String
		let from: String
		let verdict: String
		let queuedAt: Date
	}

	private static let lock = NSLock()
	private static var waiting: [Waiting] = []

	/// The clock of the queue. Tests replace it.
	static var now: () -> Date = { Date() }

	/// The number of verdicts waiting for an observer.
	static var waitingCount: Int {
		lock.lock()
		defer { lock.unlock() }
		return waiting.count
	}

	/// Delivers the verdict to `observer` now when there is one; otherwise the verdict waits here. Called on the main queue.
	static func announce(callId: String, sessionId: String, from: String, verdict: String, to observer: Observer?) {
		guard let observer else {
			enqueue(Waiting(callId: callId, sessionId: sessionId, from: from, verdict: verdict, queuedAt: now()))
			return
		}
		observer(callId, sessionId, from, verdict)
	}

	/// Delivers the waiting verdicts to a newly registered observer: each once, in arrival order, and only those still inside the ring window.
	static func flush(to observer: Observer) {
		lock.lock()
		let at = now()
		let due = waiting.filter { at.timeIntervalSince($0.queuedAt) <= ringWindow }
		waiting = []
		lock.unlock()
		for entry in due {
			observer(entry.callId, entry.sessionId, entry.from, entry.verdict)
		}
	}

	/// Drops every waiting verdict. Called with the judgement cache when the account is cleared: a verdict of a cleared account never reaches the shell.
	static func forget() {
		lock.lock()
		waiting = []
		lock.unlock()
	}

	private static func enqueue(_ entry: Waiting) {
		lock.lock()
		defer { lock.unlock() }
		// One verdict per callId: the newest replaces the older one, and moves to the end of the arrival order.
		waiting.removeAll { $0.callId == entry.callId }
		waiting.append(entry)
		if waiting.count > limit {
			waiting.removeFirst(waiting.count - limit)
		}
	}
}
