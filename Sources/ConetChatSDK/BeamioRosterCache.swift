import Foundation

/// In-memory read-through cache of the device roster.
///
/// A load stores its result only when no write happened while it ran. `replace` stores a value that a load has
/// just made durable (the Keychain-to-file move), so the read that performed the move already fills the cache.
/// `version` moves on every content change and lets the entry pool rebuild its row index.
final class BeamioRosterCache {
	private let lock = NSLock()
	private let load: () -> [BeamioChatPgpKeychain.SiNode]
	private var value: [BeamioChatPgpKeychain.SiNode]?
	private var generation = 0
	private var version = 0

	init(load: @escaping () -> [BeamioChatPgpKeychain.SiNode]) {
		self.load = load
	}

	func nodes() -> [BeamioChatPgpKeychain.SiNode] {
		lock.lock()
		if let value {
			lock.unlock()
			return value
		}
		let gen = generation
		lock.unlock()
		let fresh = load()
		lock.lock()
		defer { lock.unlock() }
		// An empty table is not kept: it can mean the file was not readable yet, so the next read loads again.
		if !fresh.isEmpty, generation == gen, value == nil { value = fresh }
		return fresh
	}

	/// Content version: changes whenever the roster content may have changed.
	func currentVersion() -> Int {
		lock.lock(); defer { lock.unlock() }
		return version
	}

	/// Called by every write path that changes the roster content or the account records that feed it.
	func invalidate() {
		lock.lock()
		value = nil
		generation += 1
		version += 1
		lock.unlock()
	}

	/// Stores a roster that was just made durable. Loads that are still running do not overwrite it.
	func replace(_ nodes: [BeamioChatPgpKeychain.SiNode]) {
		lock.lock()
		value = nodes.isEmpty ? nil : nodes
		generation += 1
		version += 1
		lock.unlock()
	}
}
