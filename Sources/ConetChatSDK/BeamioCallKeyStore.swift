import CryptoKit
import Foundation

/// The caller key record of one account: the fingerprints the SDK has pinned for its contacts, and the pending notes that wait for
/// the history. One file per account under Application Support/ConetChat/callkeys, with the inbox file rules of `BeamioInboxFile` (protected until the
/// first unlock, excluded from backup, written by replacing the file once the new bytes are flushed). It is not a keychain item.
/// A file of an unknown version, or one that does not parse, is no record for reading. Before a write it is moved aside as `<name>.bad`.
enum BeamioCallKeyStore {
	static let schemaVersion = 1
	static let contactLimit = 2048
	/// The most notes that carry a createdAt (the offer's time) kept pending. Counted apart from the awaiting entries.
	static let pendingLimit = 50
	/// The most awaiting entries kept: a deny whose offer has not been seen yet. Counted apart from `pendingLimit`; the oldest is dropped.
	static let awaitingLimit = 32
	/// The most note sendIds kept as written. A replay of a judgement after a restart finds its sendId here and writes nothing again.
	static let notedLimit = 500

	struct Contact: Equatable {
		/// `openpgp:<primary fingerprint, lower-case hex>`: the value pinned and compared.
		var fp: String
		/// The fingerprint of the encryption subkey that the record named, lower-case hex.
		var encFp: String
		/// The key ID the chain record named, as read.
		var recordKeyId: String
		var chainId: Int
		/// Milliseconds since the epoch when the value was pinned.
		var pinnedAt: Int
		/// `first_contact` or `changed`.
		var via: String
		/// The value this pin replaced, when `via` is `changed`.
		var prev: String?
	}

	/// The kinds of a pending note. A note written before kinds existed has none and reads as a key judgement note.
	enum NoteKind {
		static let keyjudge = "keyjudge"
		static let busy = "busy"
	}

	struct PendingNote: Equatable {
		var sendId: String
		var peer: String
		/// The time of the note: the offer's createdAt. Nil for an awaiting entry whose offer has not been seen yet (the cold-start entry).
		var createdAt: Int?
		var failReason: String
		/// `keyjudge` or `busy`. A note of an unknown kind is kept as it is and is neither written nor deleted by this build.
		var kind: String = NoteKind.keyjudge
		/// The session of the call. Empty for a note written before the field existed.
		var sessionId: String = ""
		/// The callId of the call. Empty for a note written before the field existed.
		var callId: String = ""
	}

	struct Document: Equatable {
		/// The account the file belongs to, lower case.
		var eoa: String
		var updatedAt: Int
		/// Keyed by the contact's address, lower case.
		var contacts: [String: Contact]
		var pendingNotes: [PendingNote]
		/// The sendIds of the notes already written to the history, oldest first.
		var noted: [String] = []
	}

	enum Load: Equatable {
		case missing
		case loaded(Document)
		/// The file exists but is of an unknown version or does not parse: no record, and a write moves it aside first.
		case unusable
	}

	static func fileURL(eoa: String) -> URL? {
		guard let folder = BeamioInboxFile.folder else { return nil }
		let dir = folder.appendingPathComponent("callkeys", isDirectory: true)
		if !FileManager.default.fileExists(atPath: dir.path) {
			try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
			BeamioInboxFile.excludeFromBackup(dir)
		}
		let digest = SHA256.hash(data: Data(eoa.lowercased().utf8)).map { String(format: "%02x", $0) }.joined()
		return dir.appendingPathComponent("\(digest).json")
	}

	static func load(eoa: String) -> Load {
		guard let url = fileURL(eoa: eoa) else { return .unusable }
		return state(of: url, eoa: eoa)
	}

	/// Writes the document. An unusable file is moved aside to `<name>.bad` first; when that move fails nothing is written.
	static func save(_ doc: Document) -> Bool {
		guard let url = fileURL(eoa: doc.eoa), let data = encode(doc) else { return false }
		if case .unusable = state(of: url, eoa: doc.eoa) {
			let bad = url.deletingLastPathComponent().appendingPathComponent(url.lastPathComponent + ".bad")
			try? FileManager.default.removeItem(at: bad)
			do {
				try FileManager.default.moveItem(at: url, to: bad)
			} catch {
				return false
			}
		}
		return BeamioInboxFile.replace(url, with: data)
	}

	/// Removes the account's file and its temporary copy. True when neither is left.
	static func remove(eoa: String) -> Bool {
		guard let url = fileURL(eoa: eoa) else { return true }
		return BeamioInboxFile.remove(url)
	}

	/// Removes the caller key file of the account the inbox belongs to (clear identity, account switch). With no readable owner, every file in the folder
	/// goes: nothing of a cleared account may survive. True when nothing is left.
	static func removeForOwner(_ owner: BeamioInboxOwner.Owner) -> Bool {
		if case .account(let eoa) = owner { return remove(eoa: eoa) }
		guard let folder = BeamioInboxFile.folder?.appendingPathComponent("callkeys", isDirectory: true),
		      FileManager.default.fileExists(atPath: folder.path)
		else { return true }
		return (try? FileManager.default.removeItem(at: folder)) != nil
	}

	/// The contact's pin set to `contact`. When the contacts pass the limit the oldest pins (by `pinnedAt`) are dropped.
	static func withPinned(_ doc: Document, peer: String, contact: Contact) -> Document {
		var next = doc
		next.contacts[peer.lowercased()] = contact
		while next.contacts.count > contactLimit,
		      let oldest = next.contacts.min(by: { $0.value.pinnedAt < $1.value.pinnedAt })?.key {
			next.contacts.removeValue(forKey: oldest)
		}
		return next
	}

	/// The note appended. Each kind is counted apart: the key judgement notes that carry a createdAt keep `pendingLimit`, the awaiting entries keep
	/// `awaitingLimit`, and the busy notes keep `pendingLimit` of their own. The oldest of a kind is dropped. A note of an unknown kind is neither counted nor dropped.
	static func withPendingNote(_ doc: Document, _ note: PendingNote) -> Document {
		var next = doc
		next.pendingNotes.append(note)
		dropOldest(&next.pendingNotes, limit: pendingLimit) { $0.kind == NoteKind.keyjudge && $0.createdAt != nil }
		dropOldest(&next.pendingNotes, limit: awaitingLimit) { $0.kind == NoteKind.keyjudge && $0.createdAt == nil }
		dropOldest(&next.pendingNotes, limit: pendingLimit) { $0.kind == NoteKind.busy }
		return next
	}

	/// Drops the oldest entries that match `which` while there are more than `limit` of them. Entries that do not match are not counted.
	private static func dropOldest(_ notes: inout [PendingNote], limit: Int, which: (PendingNote) -> Bool) {
		while notes.filter(which).count > limit, let index = notes.firstIndex(where: which) {
			notes.remove(at: index)
		}
	}

	/// The sendId recorded as written. The oldest are dropped past the limit.
	static func withNoted(_ doc: Document, sendId: String) -> Document {
		var next = doc
		if !next.noted.contains(sendId) { next.noted.append(sendId) }
		if next.noted.count > notedLimit {
			next.noted.removeFirst(next.noted.count - notedLimit)
		}
		return next
	}

	// MARK: - File format (version 1)

	private static func state(of url: URL, eoa: String) -> Load {
		switch BeamioInboxFile.read(url) {
		case .missing:
			return .missing
		case .unreadable:
			return .unusable
		case .data(let data):
			guard let doc = decode(data, eoa: eoa) else { return .unusable }
			return .loaded(doc)
		}
	}

	static func encode(_ doc: Document) -> Data? {
		var contacts: [String: Any] = [:]
		for (peer, c) in doc.contacts {
			var entry: [String: Any] = ["fp": c.fp, "encFp": c.encFp, "recordKeyId": c.recordKeyId, "chainId": c.chainId, "pinnedAt": c.pinnedAt, "via": c.via]
			if let prev = c.prev { entry["prev"] = prev }
			contacts[peer] = entry
		}
		let notes: [[String: Any]] = doc.pendingNotes.map { note in
			var entry: [String: Any] = [
				"sendId": note.sendId, "peer": note.peer, "failReason": note.failReason,
				"kind": note.kind, "sessionId": note.sessionId, "callId": note.callId,
			]
			if let createdAt = note.createdAt { entry["createdAt"] = createdAt }
			return entry
		}
		let root: [String: Any] = [
			"v": schemaVersion, "eoa": doc.eoa.lowercased(), "updatedAt": doc.updatedAt, "contacts": contacts, "pendingNotes": notes,
			"noted": doc.noted,
		]
		return try? JSONSerialization.data(withJSONObject: root, options: [.sortedKeys])
	}

	/// The document, or nil when the bytes are not version 1 of the file of `eoa`. Every field is checked: one bad field makes the file unusable.
	/// `noted` is optional in version 1 (a file written before it existed has none).
	static func decode(_ data: Data, eoa: String) -> Document? {
		guard let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
		      root["v"] as? Int == schemaVersion,
		      root["eoa"] as? String == eoa.lowercased(),
		      let updatedAt = root["updatedAt"] as? Int,
		      let rawContacts = root["contacts"] as? [String: Any],
		      let rawNotes = root["pendingNotes"] as? [[String: Any]]
		else { return nil }
		var contacts: [String: Contact] = [:]
		for (peer, value) in rawContacts {
			guard let entry = value as? [String: Any],
			      let fp = entry["fp"] as? String, let encFp = entry["encFp"] as? String, let recordKeyId = entry["recordKeyId"] as? String,
			      let chainId = entry["chainId"] as? Int, let pinnedAt = entry["pinnedAt"] as? Int, let via = entry["via"] as? String
			else { return nil }
			var prev: String?
			if let raw = entry["prev"] {
				guard let text = raw as? String else { return nil }
				prev = text
			}
			contacts[peer] = Contact(fp: fp, encFp: encFp, recordKeyId: recordKeyId, chainId: chainId, pinnedAt: pinnedAt, via: via, prev: prev)
		}
		var notes: [PendingNote] = []
		for entry in rawNotes {
			guard let sendId = entry["sendId"] as? String, let peer = entry["peer"] as? String, let failReason = entry["failReason"] as? String
			else { return nil }
			var createdAt: Int?
			if let raw = entry["createdAt"] {
				guard let value = raw as? Int else { return nil }
				createdAt = value
			}
			// kind, sessionId and callId are optional: a note written before them reads with the defaults (a key judgement note).
			var kind = NoteKind.keyjudge
			if let raw = entry["kind"] {
				guard let text = raw as? String else { return nil }
				kind = text
			}
			var sessionId = ""
			if let raw = entry["sessionId"] {
				guard let text = raw as? String else { return nil }
				sessionId = text
			}
			var callId = ""
			if let raw = entry["callId"] {
				guard let text = raw as? String else { return nil }
				callId = text
			}
			notes.append(PendingNote(
				sendId: sendId, peer: peer, createdAt: createdAt, failReason: failReason, kind: kind, sessionId: sessionId, callId: callId
			))
		}
		var noted: [String] = []
		if let raw = root["noted"] {
			guard let list = raw as? [String] else { return nil }
			noted = list
		}
		return Document(eoa: eoa.lowercased(), updatedAt: updatedAt, contacts: contacts, pendingNotes: notes, noted: noted)
	}
}
