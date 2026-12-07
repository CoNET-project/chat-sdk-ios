import Foundation

/// The history note of a denied inbound call. The SDK writes the entry only, never the text: the page renders the note from `failReason`.
/// A note waits in the account's caller key file (`pendingNotes`) while the history is not ready or has not synced once, and is written when it is.
/// One entry per sendId: the history store is idempotent per sendId, and the pending list holds one note per sendId.
/// Only a denied call writes a note. An unconfirmed call writes nothing: it is not a proven mismatch.
enum BeamioCallKeyNotes {
	/// The history a note is written to: whether it can take a write now, and the write (the store's `append`, idempotent per sendId).
	struct Target {
		let ready: () -> Bool
		let append: ([String: Any], @escaping (Bool) -> Void) -> Void
	}

	static let failReason = "key_mismatch"

	static func sendId(callId: String, sessionId: String) -> String {
		"keyjudge:\(callId):\(sessionId)"
	}

	/// The history entry of a denied call: a message from the other side with no text, and a failed incoming call record that carries `failReason`.
	static func entry(peer: String, callId: String, sessionId: String, createdAt: Int, failReason: String) -> [String: Any] {
		let id = sendId(callId: callId, sessionId: sessionId)
		let record: [String: Any] = [
			"callId": callId, "sessionId": sessionId, "peerAddress": peer, "direction": "incoming", "status": "failed",
			"createdAt": createdAt, "failReason": failReason,
		]
		let message: [String: Any] = ["from": "them", "text": "", "sendId": id, "createdAt": createdAt, "callRecord": record]
		let body = (try? JSONSerialization.data(withJSONObject: message, options: [.sortedKeys])).map { String(decoding: $0, as: UTF8.self) } ?? ""
		return ["peer": peer, "dir": "in", "sendId": id, "body": body, "ts": createdAt]
	}

	/// Acts on a verdict of the account `localEoa`. Older pending notes are retried first while the target is ready. Then a denied call writes its
	/// note, or keeps it pending. The note of this call is not retried in the same pass, so a failed write waits for the next ready moment.
	static func noteVerdict(_ verdict: BeamioCallerKeyJudge.Verdict, localEoa: String, peer: String, callId: String, sessionId: String,
	                        createdAt: Int, target: Target?) {
		flush(localEoa: localEoa, target: target)
		if verdict == .denyMismatch {
			let note = BeamioCallKeyStore.PendingNote(
				sendId: sendId(callId: callId, sessionId: sessionId), peer: peer.lowercased(), createdAt: createdAt, failReason: failReason
			)
			if let target, target.ready() {
				target.append(entry(peer: note.peer, callId: callId, sessionId: sessionId, createdAt: createdAt, failReason: failReason)) { ok in
					if !ok { addPending(localEoa: localEoa, note) }
				}
			} else {
				addPending(localEoa: localEoa, note)
			}
		}
	}

	/// Writes the pending notes of the account while the target is ready. A note leaves the list once its write succeeds.
	static func flush(localEoa: String, target: Target?) {
		guard let target, target.ready(), let pending = pendingNotes(localEoa: localEoa), !pending.isEmpty else { return }
		for note in pending {
			let parts = note.sendId.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
			guard parts.count == 3, parts[0] == "keyjudge" else {
				removePending(localEoa: localEoa, sendId: note.sendId)
				continue
			}
			let entry = entry(peer: note.peer, callId: parts[1], sessionId: parts[2], createdAt: note.createdAt, failReason: note.failReason)
			target.append(entry) { ok in
				if ok { removePending(localEoa: localEoa, sendId: note.sendId) }
			}
		}
	}

	private static func addPending(localEoa: String, _ note: BeamioCallKeyStore.PendingNote) {
		BeamioCallerKeyJudge.storeLock.lock()
		defer { BeamioCallerKeyJudge.storeLock.unlock() }
		let doc = loadedDocument(localEoa)
		// One note per sendId: a call that is judged again while its note waits keeps the one note.
		guard !doc.pendingNotes.contains(where: { $0.sendId == note.sendId }) else { return }
		_ = BeamioCallKeyStore.save(BeamioCallKeyStore.withPendingNote(doc, note))
	}

	private static func removePending(localEoa: String, sendId: String) {
		BeamioCallerKeyJudge.storeLock.lock()
		defer { BeamioCallerKeyJudge.storeLock.unlock() }
		guard case .loaded(var doc) = BeamioCallKeyStore.load(eoa: localEoa) else { return }
		doc.pendingNotes.removeAll { $0.sendId == sendId }
		_ = BeamioCallKeyStore.save(doc)
	}

	private static func pendingNotes(localEoa: String) -> [BeamioCallKeyStore.PendingNote]? {
		BeamioCallerKeyJudge.storeLock.lock()
		defer { BeamioCallerKeyJudge.storeLock.unlock() }
		guard case .loaded(let doc) = BeamioCallKeyStore.load(eoa: localEoa) else { return [] }
		return doc.pendingNotes
	}

	/// The account's document, or an empty one when there is none readable. Called with the lock held.
	private static func loadedDocument(_ localEoa: String) -> BeamioCallKeyStore.Document {
		switch BeamioCallKeyStore.load(eoa: localEoa) {
		case .loaded(let doc):
			return doc
		case .missing, .unusable:
			return BeamioCallKeyStore.Document(
				eoa: localEoa.lowercased(), updatedAt: Int(Date().timeIntervalSince1970 * 1000), contacts: [:], pendingNotes: []
			)
		}
	}
}
