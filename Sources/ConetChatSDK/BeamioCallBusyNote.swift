import Foundation

/// The history note of a call that came while another call was unfinished: the busy record of a silent offer. The entry is the record of the
/// second call with `status` busy and no failure reason. One entry per sendId, `phone:<sessionId||callId>:busy`; the account's file keeps the sendIds
/// written, so a copy of the offer writes nothing again. While the history is not ready the note waits in the account's caller key file as a
/// pending note of kind busy.
enum BeamioCallBusyNote {
	static let status = "busy"
	/// A busy record carries no failure reason.
	static let failReason = ""

	static func sendId(callId: String, sessionId: String) -> String {
		"phone:\(sessionId.isEmpty ? callId : sessionId):busy"
	}

	/// The history entry of a busy call: a message from the other side with no text, and a record with `status` busy.
	static func entry(peer: String, callId: String, sessionId: String, createdAt: Int, sendId: String) -> [String: Any] {
		let record: [String: Any] = [
			"callId": callId, "sessionId": sessionId, "peerAddress": peer, "direction": "incoming", "status": status,
			"createdAt": createdAt, "failReason": failReason,
		]
		let message: [String: Any] = ["from": "them", "text": "", "sendId": sendId, "createdAt": createdAt, "callRecord": record]
		let body = (try? JSONSerialization.data(withJSONObject: message, options: [.sortedKeys])).map { String(decoding: $0, as: UTF8.self) } ?? ""
		return ["peer": peer, "dir": "in", "sendId": sendId, "body": body, "ts": createdAt]
	}

	/// Records a busy call of the account `localEoa`. Older pending notes are retried first while the target is ready. A busy call whose sendId was
	/// written is not written again. A write that does not succeed, or a history that is not ready, leaves the note pending.
	static func record(localEoa: String, peer: String, callId: String, sessionId: String, createdAt: Int, target: BeamioCallKeyNotes.Target?) {
		BeamioCallKeyNotes.flush(localEoa: localEoa, target: target)
		let id = sendId(callId: callId, sessionId: sessionId)
		if BeamioCallKeyNotes.isNoted(localEoa: localEoa, sendId: id) { return }
		let note = BeamioCallKeyStore.PendingNote(
			sendId: id, peer: peer.lowercased(), createdAt: createdAt, failReason: failReason,
			kind: BeamioCallKeyStore.NoteKind.busy, sessionId: sessionId, callId: callId
		)
		guard let target, target.ready() else {
			BeamioCallKeyNotes.addPending(localEoa: localEoa, note)
			return
		}
		target.append(entry(peer: note.peer, callId: callId, sessionId: sessionId, createdAt: createdAt, sendId: id)) { ok in
			if ok {
				BeamioCallKeyNotes.markWritten(localEoa: localEoa, sendId: id)
			} else {
				BeamioCallKeyNotes.addPending(localEoa: localEoa, note)
			}
		}
	}

	/// Writes one pending busy note while the target is ready. The note is rebuilt from its stored fields, callId included. A note that cannot be
	/// rebuilt (no time, or no callId or sessionId) is malformed and leaves the list.
	static func flush(localEoa: String, note: BeamioCallKeyStore.PendingNote, target: BeamioCallKeyNotes.Target?) {
		if BeamioCallKeyNotes.isNoted(localEoa: localEoa, sendId: note.sendId) {
			BeamioCallKeyNotes.removePending(localEoa: localEoa, sendId: note.sendId)
			return
		}
		guard let createdAt = note.createdAt, !note.callId.isEmpty, !note.sessionId.isEmpty else {
			BeamioCallKeyNotes.removePending(localEoa: localEoa, sendId: note.sendId)
			return
		}
		guard let target, target.ready() else { return }
		let item = entry(peer: note.peer, callId: note.callId, sessionId: note.sessionId, createdAt: createdAt, sendId: note.sendId)
		target.append(item) { ok in
			if ok { BeamioCallKeyNotes.markWritten(localEoa: localEoa, sendId: note.sendId) }
		}
	}
}
