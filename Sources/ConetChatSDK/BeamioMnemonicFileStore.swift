import Foundation

/// The mnemonic set store as files (SPEC-v5 section 8.1), aligned with the Android `mnemonic_sets_v1` store. I2-1 hardens it (one process-wide write lock, unique
/// temp names, fsync before a move, a marker that cannot be released fails the write); no reader uses it yet. The readers switch in I2-2.
///
/// Files, in one directory under Application Support:
/// - `set.<eoa>.plain.<n>.v1`: the normalized phrase as text (PLAIN).
/// - `set.<eoa>.v3.<n>.v1`: the envelope JSON with the canonical field order. A V4 envelope uses the same tag, as the Android store does.
/// - `current.v1`: `<eoa>|<plain|v3>|<n>`, the set in use. It moves only after the new version is read back equal.
/// - `identity_cleared.v1`: the identity-cleared marker. It holds no secret and removes no set.
///
/// A version is written once: a version whose file is there is never replaced, and an older version is never removed. The pointer may be overwritten. Each
/// write goes to a temp file first, is read back, and is then moved into place. The directory and every file get the complete-until-first-user-authentication
/// protection class and are excluded from backup.
struct BeamioMnemonicFileStore {
	enum Kind: String, Equatable {
		case plain
		case v3
	}

	enum Current: Equatable {
		case absent
		case found(eoa: String, kind: Kind, value: String, version: Int)
		/// A reason word: the store is not empty but the set in use cannot be confirmed (never read as absent).
		case unknown(String)
	}

	enum Write: Equatable {
		case stored(eoa: String, kind: Kind, version: Int)
		/// The key cannot name a file (not a 0x address of 40 hex digits). Nothing is written.
		case refused
		/// A reason word: `storage_write` for an ordinary write error, `internal_state` for a read-back that does not equal what was written.
		case failed(String)
	}

	static let directoryName = "mnemonic_sets_v1"
	static let pointerName = "current.v1"
	static let identityClearedName = "identity_cleared.v1"

	/// One lock for every write in the process: the version number, the move and the pointer move as one step for each writer.
	private static let writeLock = NSLock()

	/// The cipher fields in their canonical order. Any other field follows, sorted by name.
	static let cipherFieldOrder = ["v", "mode", "eoa", "kdf", "salt", "iv", "alg", "ct"]

	let dir: URL

	init(dir: URL) {
		self.dir = dir
	}

	/// The store's directory under the app's Application Support area. Created on first use by a write.
	static func defaultDirectory() throws -> URL {
		let support = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
		return support.appendingPathComponent(directoryName, isDirectory: true)
	}

	// MARK: - Writes

	func writePlain(eoa: String, phrase: String) -> Write {
		write(kind: .plain, eoa: eoa, value: phrase)
	}

	/// The v3 envelope as the caller holds it, with fields in the order `canonicalCipherJson` gives. This order is not `Envelope.canonical`'s, so it is not
	/// the ciphertext entry: a ciphertext write goes through `writeCipher(eoa:canonical:)`.
	func writeCipher(eoa: String, fields: [String: Any]) -> Write {
		guard let json = Self.canonicalCipherJson(fields) else { return .failed("internal_state") }
		return write(kind: .v3, eoa: eoa, value: json)
	}

	/// The ciphertext as `BeamioMnemonicCipherV3.Envelope.canonical` gives it. The bytes are stored as they are: nothing is re-ordered or re-escaped (J453 第 2 条).
	func writeCipher(eoa: String, canonical: Data) -> Write {
		guard let text = String(data: canonical, encoding: .utf8), Data(text.utf8) == canonical else { return .failed("internal_state") }
		return write(kind: .v3, eoa: eoa, value: text)
	}

	private func write(kind: Kind, eoa rawEoa: String, value: String) -> Write {
		Self.writeLock.lock()
		defer { Self.writeLock.unlock() }
		let eoa = rawEoa.lowercased()
		guard Self.isAddressKey(eoa) else { return .refused }
		do {
			try ensureDirectory()
			// The same text already stored, the current version first: no file is added, the pointer moves to that version.
			if case .found(let curEoa, let curKind, let curValue, let curVersion) = current(), curEoa == eoa, curKind == kind, curValue == value {
				return try commitPointer(eoa: eoa, kind: kind, version: curVersion, expected: value)
			}
			if let version = versions(eoa, kind).first(where: { readText(fileOf(kind, eoa, $0)) == value }) {
				return try commitPointer(eoa: eoa, kind: kind, version: version, expected: value)
			}
			// A new version: temp file, read back, then moved into place. A file that is already there is never replaced.
			let n = (versions(eoa, kind).max() ?? 0) + 1
			let target = fileOf(kind, eoa, n)
			let tmp = dir.appendingPathComponent(target.lastPathComponent + "." + UUID().uuidString.lowercased() + ".tmp")
			try Self.writeDurably(Data(value.utf8), to: tmp)
			guard readText(tmp) == value else {
				try? FileManager.default.removeItem(at: tmp)
				return .failed("internal_state")
			}
			guard !FileManager.default.fileExists(atPath: target.path) else {
				try? FileManager.default.removeItem(at: tmp)
				return .failed("storage_write")
			}
			try FileManager.default.moveItem(at: tmp, to: target)
			try Self.protect(target)
			return try commitPointer(eoa: eoa, kind: kind, version: n, expected: value)
		} catch {
			return .failed("storage_write")
		}
	}

	/// Moves the pointer once the set file it names reads back equal. Then the cleared marker is released, as a committed write does.
	private func commitPointer(eoa: String, kind: Kind, version: Int, expected: String) throws -> Write {
		guard readText(fileOf(kind, eoa, version)) == expected else { return .failed("internal_state") }
		try replaceVerified(pointerURL, with: "\(eoa)|\(kind.rawValue)|\(version)")
		// The pointer has moved. A marker that stays is reported as a failed write; the next write of the same text releases it.
		guard releaseMarker() else { return .failed("storage_write") }
		return .stored(eoa: eoa, kind: kind, version: version)
	}

	/// Removes the identity-cleared marker and checks that it is gone. false when it stays.
	private func releaseMarker() -> Bool {
		if FileManager.default.fileExists(atPath: markerURL.path) {
			do {
				try FileManager.default.removeItem(at: markerURL)
			} catch {
				return false
			}
		}
		return !FileManager.default.fileExists(atPath: markerURL.path)
	}

	/// Writes the identity-cleared marker. It holds no secret and no set and no pointer is changed. True when the marker is written and read back.
	func markIdentityCleared() -> Bool {
		Self.writeLock.lock()
		defer { Self.writeLock.unlock() }
		do {
			try ensureDirectory()
			try replaceVerified(markerURL, with: "cleared")
			return true
		} catch {
			return false
		}
	}

	/// True while the marker is present.
	func identityCleared() -> Bool {
		FileManager.default.fileExists(atPath: markerURL.path)
	}

	// MARK: - Reading

	/// The set in use, read from the pointer and the set file. A read failure or a missing piece is unknown, never absent.
	func current() -> Current {
		// After an identity clear the older sets are not re-adopted: the store answers absent. A set written after the marker is not an older one, so it is unknown.
		if identityCleared() {
			switch setWrittenAfterClear() {
			case false?: return .absent
			case true?: return .unknown("pointer_missing")
			case nil: return .unknown("store_unreadable")
			}
		}
		guard FileManager.default.fileExists(atPath: pointerURL.path) else {
			switch hasAnySetFile() {
			case false?: return .absent
			case true?: return .unknown("pointer_missing")
			case nil: return .unknown("store_unreadable")
			}
		}
		guard let pointer = readText(pointerURL)?.trimmingCharacters(in: .whitespacesAndNewlines) else {
			return .unknown("pointer_unreadable")
		}
		let parts = pointer.components(separatedBy: "|")
		guard parts.count == 3, Self.isAddressKey(parts[0]), let kind = Kind(rawValue: parts[1]),
		      let n = Int(parts[2]), n >= 1 else { return .unknown("pointer_invalid") }
		let file = fileOf(kind, parts[0], n)
		guard FileManager.default.fileExists(atPath: file.path) else { return .unknown("set_missing") }
		guard let value = readText(file) else { return .unknown("set_unreadable") }
		return .found(eoa: parts[0], kind: kind, value: value, version: n)
	}

	// MARK: - Names and helpers

	/// A key that can name a file: `0x` and 40 lowercase hex digits.
	static func isAddressKey(_ eoa: String) -> Bool {
		let bytes = Array(eoa.utf8)
		guard bytes.count == 42, bytes[0] == 0x30, bytes[1] == 0x78 else { return false }
		return bytes.dropFirst(2).allSatisfy { ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) }
	}

	/// The canonical text of a cipher object: the present canonical fields in order, then the other fields sorted by name. Values are kept as given.
	/// nil when a value is not a JSON value.
	static func canonicalCipherJson(_ fields: [String: Any]) -> String? {
		let others = fields.keys.filter { !cipherFieldOrder.contains($0) }.sorted()
		var parts: [String] = []
		for key in cipherFieldOrder.filter({ fields[$0] != nil }) + others {
			guard let value = fields[key], let encodedKey = fragment(key), let encodedValue = fragment(value) else { return nil }
			parts.append(encodedKey + ":" + encodedValue)
		}
		return "{" + parts.joined(separator: ",") + "}"
	}

	/// One JSON value as text, without escaped slashes (the store's text is read back byte for byte).
	private static func fragment(_ value: Any) -> String? {
		guard JSONSerialization.isValidJSONObject([value]),
		      let data = try? JSONSerialization.data(withJSONObject: [value], options: [.withoutEscapingSlashes]),
		      let text = String(data: data, encoding: .utf8), text.hasPrefix("["), text.hasSuffix("]") else { return nil }
		return String(text.dropFirst().dropLast())
	}

	/// Applies the protection class and the backup exclusion to a file or a directory.
	static func protect(_ url: URL) throws {
		try FileManager.default.setAttributes([.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication], ofItemAtPath: url.path)
		var target = url
		var values = URLResourceValues()
		values.isExcludedFromBackup = true
		try target.setResourceValues(values)
	}

	private var pointerURL: URL { dir.appendingPathComponent(Self.pointerName) }
	private var markerURL: URL { dir.appendingPathComponent(Self.identityClearedName) }

	private func fileOf(_ kind: Kind, _ eoa: String, _ n: Int) -> URL {
		dir.appendingPathComponent("set.\(eoa).\(kind.rawValue).\(n).v1")
	}

	private func ensureDirectory() throws {
		if !FileManager.default.fileExists(atPath: dir.path) {
			try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
		}
		try Self.protect(dir)
	}

	/// Writes `value` to a temp file beside `target`, reads it back, then puts it in place (replacing an existing file).
	private func replaceVerified(_ target: URL, with value: String) throws {
		let tmp = dir.appendingPathComponent(target.lastPathComponent + "." + UUID().uuidString.lowercased() + ".tmp")
		try Self.writeDurably(Data(value.utf8), to: tmp)
		guard readText(tmp) == value else {
			try? FileManager.default.removeItem(at: tmp)
			throw CocoaError(.fileWriteUnknown)
		}
		if FileManager.default.fileExists(atPath: target.path) {
			_ = try FileManager.default.replaceItemAt(target, withItemAt: tmp)
		} else {
			try FileManager.default.moveItem(at: tmp, to: target)
		}
		try Self.protect(target)
	}

	/// Writes the bytes under the protection class and flushes them to the disk before the caller moves the file (fsync, J453 第 1 条).
	private static func writeDurably(_ data: Data, to url: URL) throws {
		try data.write(to: url, options: [.completeFileProtectionUntilFirstUserAuthentication])
		let handle = try FileHandle(forUpdating: url)
		defer { try? handle.close() }
		try handle.synchronize()
	}

	private func readText(_ url: URL) -> String? {
		guard let data = try? Data(contentsOf: url) else { return nil }
		return String(data: data, encoding: .utf8)
	}

	/// The versions of one kind of one account on disk, newest first.
	private func versions(_ eoa: String, _ kind: Kind) -> [Int] {
		let prefix = "set.\(eoa).\(kind.rawValue)."
		guard let names = try? FileManager.default.contentsOfDirectory(atPath: dir.path) else { return [] }
		return names.compactMap { name -> Int? in
			guard name.hasPrefix(prefix), name.hasSuffix(".v1") else { return nil }
			return Int(String(name.dropFirst(prefix.count).dropLast(3)))
		}.sorted(by: >)
	}

	/// false when the directory is absent or holds no set file; nil when it cannot be listed.
	private func hasAnySetFile() -> Bool? {
		guard FileManager.default.fileExists(atPath: dir.path) else { return false }
		guard let names = try? FileManager.default.contentsOfDirectory(atPath: dir.path) else { return nil }
		return names.contains { $0.hasPrefix("set.") && $0.hasSuffix(".v1") }
	}

	/// true when a set file is newer than the marker; nil when a time cannot be read.
	private func setWrittenAfterClear() -> Bool? {
		guard let clearedAt = modificationDate(markerURL) else { return nil }
		guard let names = try? FileManager.default.contentsOfDirectory(atPath: dir.path) else { return nil }
		return names.contains { name in
			guard name.hasPrefix("set."), name.hasSuffix(".v1"),
			      let written = modificationDate(dir.appendingPathComponent(name)) else { return false }
			return written > clearedAt
		}
	}

	private func modificationDate(_ url: URL) -> Date? {
		(try? url.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate
	}
}

/// The seam by which a keychain store names its mnemonic-set directory (I2-1). It is not a bridge command and not an environment switch: the production path
/// uses it too. nil means the directory cannot be opened; a reader then answers unreadable and never falls back to the keychain.
protocol BeamioMnemonicFileProviding {
	var mnemonicFiles: BeamioMnemonicFileStore? { get }
}
