import Foundation
@testable import ConetChatSDK

/// Seeds a valid mnemonic account for tests of the mnemonic set files (I2, S1 transition). `plain` writes two things that must agree: the legacy
/// `mnemonic:<eoa>` keychain item, which the readers still answer from until S2, and the set file in the directory the store names. Test-only: it lives
/// under Tests/ and adds no product interface.
enum MnemonicSeed {
	/// The directory a store names for its set files. A store that names none is a test error, never a silent skip.
	static func files(_ store: BeamioChatRawItemStoring) -> BeamioMnemonicFileStore {
		guard let provider = store as? BeamioMnemonicFileProviding, let files = provider.mnemonicFiles else {
			preconditionFailure("the store names no mnemonic directory; pass a temporary one")
		}
		return files
	}

	/// Seeds the account of `phrase`. With `movePointer` the file store's `current` names it, as a committed write does. Without it only the version
	/// file is written and `current.v1` stays as it is. Returns the account the phrase derives (lower-case address).
	@discardableResult
	static func plain(_ store: BeamioChatRawItemStoring, phrase: String = ValidTestAccounts.phraseA, movePointer: Bool = false) -> (eoa: String, key: Data) {
		let account = ValidTestAccounts.derived(phrase)
		let normalized = BeamioPwaWalletSync.normalized(phrase)
		guard store.writeItem(.mnemonic, eoa: account.eoa, value: normalized) else {
			preconditionFailure("the legacy mnemonic item was not written")
		}
		setFile(store, phrase: phrase, movePointer: movePointer)
		return (account.eoa.lowercased(), account.key)
	}

	private static func setFile(_ store: BeamioChatRawItemStoring, phrase: String, movePointer: Bool) {
		let account = ValidTestAccounts.derived(phrase)
		let text = String(decoding: BeamioPwaWalletSync.normalized(phrase), as: UTF8.self)
		let dir = files(store)
		if movePointer {
			// the same write the product runs: version file, read back, then the pointer moves
			guard case .stored = dir.writePlain(eoa: account.eoa, phrase: text) else {
				preconditionFailure("the set file was not written")
			}
			return
		}
		writeVersionOnly(dir, eoa: account.eoa, text: text)
	}

	/// The version file as `BeamioMnemonicFileStore` names and lays it out (`set.<eoa>.plain.<n>.v1`, `n` the next free number). `current.v1` is not touched.
	private static func writeVersionOnly(_ files: BeamioMnemonicFileStore, eoa rawEoa: String, text: String) {
		let eoa = rawEoa.lowercased()
		let dir = files.dir
		do {
			try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
			try BeamioMnemonicFileStore.protect(dir)
		} catch {
			preconditionFailure("the mnemonic directory cannot be made: \(error)")
		}
		let prefix = "set.\(eoa).plain."
		let names = (try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []
		let used = names.compactMap { name -> Int? in
			guard name.hasPrefix(prefix), name.hasSuffix(".v1") else { return nil }
			return Int(String(name.dropFirst(prefix.count).dropLast(3)))
		}
		let url = dir.appendingPathComponent("set.\(eoa).plain.\((used.max() ?? 0) + 1).v1")
		do {
			try Data(text.utf8).write(to: url, options: [.completeFileProtectionUntilFirstUserAuthentication])
			try BeamioMnemonicFileStore.protect(url)
		} catch {
			preconditionFailure("the version file was not written: \(error)")
		}
	}

	/// Empties the default mnemonic directory, the one the `.standard` and `service:` stores name. The Security fake base class calls it around each test.
	static func resetDefaultDirectory() {
		guard let dir = try? BeamioMnemonicFileStore.defaultDirectory() else { return }
		try? FileManager.default.removeItem(at: dir)
	}
}
