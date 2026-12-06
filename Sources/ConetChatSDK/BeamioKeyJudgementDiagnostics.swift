import Foundation

/// Diagnostic counts of the wallet key judgements: how often the timeout judgement and the read gate unlock a key, how many key
/// records are read, and how many judgements fail. Counts only: never an account, a key, a record or a log line of content.
///
/// The counters exist only in DEBUG, QA (`BEAMIO_QA_BUILD`) and test-hook builds. A release build has no counter.
public enum BeamioKeyJudgementDiagnostics {
	/// The judgement that is running on this thread. Set by the judgement entry points, so an unlock is attributed to its judgement.
	enum Path: String {
		case none
		case timeout
		case gate
	}

	enum Counter: String, CaseIterable {
		case timeoutJudgements
		case timeoutUnlocks
		case gateJudgements
		case gateUnlocks
		case otherUnlocks
		case keyRecordReads
		case judgementFailures
		case keyAccountMismatches
	}

	@inline(__always) static func enter(_ path: Path) -> Path { .none }
	@inline(__always) static func leave(_ previous: Path) {}
	@inline(__always) static func note(_ counter: Counter) {}
	@inline(__always) static func noteUnlock() {}
	static func reset() {}

}
