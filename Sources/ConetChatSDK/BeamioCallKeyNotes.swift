import Foundation

/// The history note of a denied inbound call. The SDK writes the entry only, never the text: the page renders the note from `failReason`.
/// A note waits in the account's caller key file (`pendingNotes`) while the history is not ready or has not synced once, and is written when it is.
/// One entry per sendId: the history store is idempotent per sendId, and the file keeps the sendIds it has written (`noted`), so a replay after a
/// restart writes nothing again. The pending list holds one note per sendId.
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
	///
	/// `createdAt` is the offer's createdAt, the time of the note. Nil only on the cold-start entry, which has no offer: the note then waits as an awaiting
	/// entry, with no time invented, until its offer is seen (the offer's time is then used). An awaiting entry has no time limit.
	static func noteVerdict(_ verdict: BeamioCallerKeyJudge.Verdict, localEoa: String, peer: String, callId: String, sessionId: String,
	                        createdAt: Int?, target: Target?) {
		flush(localEoa: localEoa, target: target)
		guard verdict == .denyMismatch else { return }
		let id = sendId(callId: callId, sessionId: sessionId)
		if isNoted(localEoa: localEoa, sendId: id) { return }
		let note = BeamioCallKeyStore.PendingNote(
			sendId: id, peer: peer.lowercased(), createdAt: createdAt, failReason: failReason,
			kind: BeamioCallKeyStore.NoteKind.keyjudge, sessionId: sessionId, callId: callId
		)
		guard let createdAt else {
			addPending(localEoa: localEoa, note)
			return
		}
		if let target, target.ready() {
			target.append(entry(peer: note.peer, callId: callId, sessionId: sessionId, createdAt: createdAt, failReason: failReason)) { ok in
				if ok {
					markWritten(localEoa: localEoa, sendId: id)
				} else {
					addPending(localEoa: localEoa, note)
				}
			}
		} else {
			addPending(localEoa: localEoa, note)
		}
	}

	/// Writes the pending notes of the account while the target is ready. A note leaves the list once its write succeeds, or when it was written before.
	/// An awaiting entry (no createdAt) is never written and has no time limit: it stays until its offer is seen, or the cap drops it.
	static func flush(localEoa: String, target: Target?) {
		guard let pending = pendingNotes(localEoa: localEoa), !pending.isEmpty else { return }
		for note in pending {
			switch note.kind {
			case BeamioCallKeyStore.NoteKind.keyjudge:
				flushKeyjudge(localEoa: localEoa, note: note, target: target)
			case BeamioCallKeyStore.NoteKind.busy:
				BeamioCallBusyNote.flush(localEoa: localEoa, note: note, target: target)
			default:
				// A note of an unknown kind is kept: this build neither writes it nor deletes it.
				continue
			}
		}
	}

	/// Writes one pending key judgement note while the target is ready. A note whose write succeeds leaves the list.
	private static func flushKeyjudge(localEoa: String, note: BeamioCallKeyStore.PendingNote, target: Target?) {
		if isNoted(localEoa: localEoa, sendId: note.sendId) {
			removePending(localEoa: localEoa, sendId: note.sendId)
			return
		}
		guard let createdAt = note.createdAt else { return }
		guard let target, target.ready() else { return }
		let parts = note.sendId.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
		guard parts.count == 3, parts[0] == "keyjudge" else {
			removePending(localEoa: localEoa, sendId: note.sendId)
			return
		}
		let item = entry(peer: note.peer, callId: parts[1], sessionId: parts[2], createdAt: createdAt, failReason: note.failReason)
		target.append(item) { ok in
			if ok { markWritten(localEoa: localEoa, sendId: note.sendId) }
		}
	}

	/// Adds the note as pending, one per sendId. A hint is replaced by the note of its offer; no other note replaces a waiting one.
	static func addPending(localEoa: String, _ note: BeamioCallKeyStore.PendingNote) {
		BeamioCallerKeyJudge.storeLock.lock()
		defer { BeamioCallerKeyJudge.storeLock.unlock() }
		let doc = loadedDocument(localEoa)
		if let index = doc.pendingNotes.firstIndex(where: { $0.sendId == note.sendId }) {
			guard doc.pendingNotes[index].createdAt == nil, note.createdAt != nil else { return }
			var next = doc
			next.pendingNotes[index] = note
			_ = BeamioCallKeyStore.save(next)
			return
		}
		_ = BeamioCallKeyStore.save(BeamioCallKeyStore.withPendingNote(doc, note))
	}

	/// The note is written: its sendId is kept as written, and the note leaves the pending list.
	static func markWritten(localEoa: String, sendId: String) {
		BeamioCallerKeyJudge.storeLock.lock()
		defer { BeamioCallerKeyJudge.storeLock.unlock() }
		var next = BeamioCallKeyStore.withNoted(loadedDocument(localEoa), sendId: sendId)
		next.pendingNotes.removeAll { $0.sendId == sendId }
		_ = BeamioCallKeyStore.save(next)
	}

	static func removePending(localEoa: String, sendId: String) {
		BeamioCallerKeyJudge.storeLock.lock()
		defer { BeamioCallerKeyJudge.storeLock.unlock() }
		guard case .loaded(var doc) = BeamioCallKeyStore.load(eoa: localEoa) else { return }
		doc.pendingNotes.removeAll { $0.sendId == sendId }
		_ = BeamioCallKeyStore.save(doc)
	}

	static func isNoted(localEoa: String, sendId: String) -> Bool {
		BeamioCallerKeyJudge.storeLock.lock()
		defer { BeamioCallerKeyJudge.storeLock.unlock() }
		guard case .loaded(let doc) = BeamioCallKeyStore.load(eoa: localEoa) else { return false }
		return doc.noted.contains(sendId)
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
