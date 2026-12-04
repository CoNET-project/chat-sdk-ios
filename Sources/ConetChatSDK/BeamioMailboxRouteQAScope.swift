#if BEAMIO_QA
import Foundation

/// QA-only diagnostics of the mailbox route read (`BeamioMailboxRouteReadiness.read`). The file is compiled only under the `BEAMIO_QA` condition: never under
/// `BEAMIO_QA_BUILD` (that condition opens the native route-register signature, which the read-only QA gate does not cover), and never in a release build.
///
/// Each read binds one scope to its thread. While a scope is bound, the RPC wrapper (`AddressPGPChain.rpc`) and the decode stages record one line each:
/// a read number, a fixed reason code and the milliseconds since the read began. The read ends with one result line. A line never carries an address,
/// a route hash, an armor, a request or response body, a signature, a credential, a recovery code or a phrase. Only the codes below are words in it.
///
/// The read asks `eth_blockNumber` (the latest block). It has no finalized branch, so its result line says `finalized=not_applicable`, which is not "absent".
/// The hooks change no result: each one returns or fails with the value the unlogged path returns.
enum BeamioMailboxRouteQAScope {
	/// The fixed reason codes. Only these strings may appear in a line.
	enum Code: String, CaseIterable {
		case configUnusable = "config_unusable"
		case callBuild = "call_build"
		case chainIDOK = "chain_id_ok"
		case chainIDMismatch = "chain_id_mismatch"
		case chainIDUnconfigured = "chain_id_unconfigured"
		case chainIDTransport = "chain_id_transport"
		case chainIDRPCError = "chain_id_rpc_error"
		case chainIDMalformed = "chain_id_malformed"
		case latestBlockOK = "latest_block_ok"
		case latestBlockUnconfigured = "latest_block_unconfigured"
		case latestBlockTransport = "latest_block_transport"
		case latestBlockRPCError = "latest_block_rpc_error"
		case latestBlockMalformed = "latest_block_malformed"
		case callOK = "call_ok"
		case callUnconfigured = "call_unconfigured"
		case callTransport = "call_transport"
		case callRPCError = "call_rpc_error"
		case callMalformed = "call_malformed"
		case callResultMalformed = "call_result_malformed"
		case decodeHeader = "decode_header"
		case decodeField = "decode_field"
		case decodeTail = "decode_tail"
		case decodeUser = "decode_user"
		case decodeRoute = "decode_route"
		case noRoute = "no_route"
		case hasRoute = "has_route"
	}

	/// The class of a failed answer. The text of an RPC error and of a transport error is never kept.
	private enum Failure {
		case unconfigured, transport, rpcError, malformed, mismatch
	}

	private final class Scope {
		let number: Int
		let startedAt = DispatchTime.now().uptimeNanoseconds

		init(number: Int) {
			self.number = number
		}

		var milliseconds: Int {
			Int((DispatchTime.now().uptimeNanoseconds - startedAt) / 1_000_000)
		}
	}

	private static let threadKey = "beamioQA.mailboxRouteScope"
	private static let lock = NSLock()
	private static var lastNumber = 0

	/// Test hook: receives each line after it is logged. Nil in the app.
	static var lineSink: ((String) -> Void)?

	private static func nextNumber() -> Int {
		lock.lock()
		defer { lock.unlock() }
		lastNumber += 1
		return lastNumber
	}

	private static func currentScope() -> Scope? {
		Thread.current.threadDictionary[threadKey] as? Scope
	}

	private static func emit(_ line: String) {
		NSLog("%@", line)
		lineSink?(line)
	}

	/// Runs one mailbox route read with a new scope bound to this thread. The outer scope, if any, is restored afterwards.
	/// The result is returned unchanged. The last line says how the read ended.
	static func bindRead(_ body: () -> Result<BeamioMailboxRouteReadiness.VerifiedRoute?, Error>) -> Result<BeamioMailboxRouteReadiness.VerifiedRoute?, Error> {
		let threadDictionary = Thread.current.threadDictionary
		let outer = threadDictionary[threadKey]
		let scope = Scope(number: nextNumber())
		threadDictionary[threadKey] = scope
		defer { threadDictionary[threadKey] = outer }
		let result = body()
		switch result {
		case .success(let route):
			let outcome = route == nil ? Code.noRoute : Code.hasRoute
			emit("[beamioQA.mailboxRoute] read=\(scope.number) result=\(outcome.rawValue) ms=\(scope.milliseconds) tag=latest finalized=not_applicable")
		case .failure:
			emit("[beamioQA.mailboxRoute] read=\(scope.number) result=failed ms=\(scope.milliseconds) tag=latest finalized=not_applicable")
		}
		return result
	}

	/// Records one reason code for the bound scope. Without a bound scope nothing happens, so the RPC calls of other flows stay silent.
	static func record(_ code: Code) {
		guard let scope = currentScope() else { return }
		emit("[beamioQA.mailboxRoute] read=\(scope.number) code=\(code.rawValue) ms=\(scope.milliseconds)")
	}

	/// The RPC wrapper's hook: classifies one answer and records its code. The answer is read for its type only and never written into a line.
	static func recordRPC(method: String, expectedChainID: Int?, result: Result<Any, Error>) {
		guard currentScope() != nil, let code = rpcCode(method: method, expectedChainID: expectedChainID, result: result) else { return }
		record(code)
	}

	/// The READONLY gate of `submitAndVerify` has suppressed a registration before any request. The gate itself is unchanged.
	static func readOnlyGateHit() {
		emit("[beamioQA.readOnlyGate] code=qa_registration_suppressed")
	}

	/// The code of one RPC answer, or nil for a method the read does not use.
	static func rpcCode(method: String, expectedChainID: Int?, result: Result<Any, Error>) -> Code? {
		switch result {
		case .success(let value):
			switch method {
			case "eth_chainId":
				guard let text = value as? String, let id = AddressPGPChain.quantity(text) else { return .chainIDMalformed }
				return id == expectedChainID ? .chainIDOK : .chainIDMismatch
			case "eth_blockNumber":
				guard let text = value as? String, AddressPGPChain.quantity(text) != nil else { return .latestBlockMalformed }
				return .latestBlockOK
			case "eth_call":
				return .callOK
			default:
				return nil
			}
		case .failure(let error):
			let kind = failure(error)
			switch method {
			case "eth_chainId": return chainIDCode(kind)
			case "eth_blockNumber": return latestBlockCode(kind)
			case "eth_call": return callCode(kind)
			default: return nil
			}
		}
	}

	private static func failure(_ error: Error) -> Failure {
		// A URLSession error is not a ReadError: it is a transport failure.
		guard let readError = error as? AddressPGPChain.ReadError else { return .transport }
		switch readError {
		case .unconfigured: return .unconfigured
		case .transport: return .transport
		case .rpc: return .rpcError
		case .malformed: return .malformed
		case .disagreement: return .mismatch
		}
	}

	private static func chainIDCode(_ kind: Failure) -> Code {
		switch kind {
		case .unconfigured: return .chainIDUnconfigured
		case .transport: return .chainIDTransport
		case .rpcError: return .chainIDRPCError
		case .malformed: return .chainIDMalformed
		case .mismatch: return .chainIDMismatch
		}
	}

	private static func latestBlockCode(_ kind: Failure) -> Code {
		switch kind {
		case .unconfigured: return .latestBlockUnconfigured
		case .transport: return .latestBlockTransport
		case .rpcError: return .latestBlockRPCError
		case .malformed: return .latestBlockMalformed
		case .mismatch: return .latestBlockMalformed
		}
	}

	private static func callCode(_ kind: Failure) -> Code {
		switch kind {
		case .unconfigured: return .callUnconfigured
		case .transport: return .callTransport
		case .rpcError: return .callRPCError
		case .malformed: return .callMalformed
		case .mismatch: return .callMalformed
		}
	}
}
#endif
