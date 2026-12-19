import Foundation

/// Lazy per-domain transport epoch tracker, the iOS counterpart of Android `syncTransportEpoch`.
/// The latency samples of a domain are only comparable within one transport; a change of epoch means they must restart.
///
struct TransportEpochTracker {
	private var seen: [String: Int] = [:]

	/// True when `epoch` differs from the one last observed for `domain`. The first observation returns false.
	mutating func observe(_ domain: String, epoch: Int) -> Bool {
		let previous = seen.updateValue(epoch, forKey: domain)
		guard let previous else { return false }
		return previous != epoch
	}
}
