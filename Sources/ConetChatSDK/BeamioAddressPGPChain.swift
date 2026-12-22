import Foundation

/// The read-only chain source of P-IMP-PGP. Two view calls on AddressPGP, at one block:
/// `_pgpKeys(address)` → (pgpKeyID, publicKeyArmored, encrypKeyArmored, exists) no sender needed. `publicKeyArmored` is the armor or its base64 text; the snapshot always holds bare armor.
/// `getEncryptedPrivateKey` → the encrypted backup, read from msg.sender, so `from` must be the account
/// Reads use one HTTPS RPC after checking `eth_chainId`, then pin calls to one block. No write method exists in this file.
/// Without a usable configuration every read fails as `unconfigured`, never as "no record".
/// Tests inject `transport`; no test reaches a real chain.
public enum AddressPGPChain {
	public struct Configuration: Equatable {
		/// The AddressPGP contract (0x-prefixed, 40 hex digits).
		public var contract: String
		/// The chain id the contract is deployed on (CoNET L1: 224422 in).
		public var chainId: Int
		/// The JSON-RPC endpoint. Must be https.
		public var rpcURL: URL

		public init(contract: String, chainId: Int, rpcURL: URL) {
			self.contract = contract
			self.chainId = chainId
			self.rpcURL = rpcURL
		}

		/// Nil unless the address is well formed and the endpoint is https.
		public var isUsable: Bool {
			guard contract.hasPrefix("0x"), contract.count == 42, rpcURL.scheme?.lowercased() == "https" else { return false }
			return contract.dropFirst(2).allSatisfy { $0.isHexDigit }
		}
	}

	public enum ReadError: Error, Equatable {
		case unconfigured
		case transport(String)
		case rpc(String)
		case malformed
		/// The configured node reports a chain id other than the expected one: never a basis for a write.
		case disagreement(String)
		/// The node answered, but the answer does not decode as the ABI it must have (an answer of the chain: never retried).
		case undecodable
	}

	/// What the chain says about one account at one block.
	public struct Snapshot: Equatable {
		/// `exists` of `_pgpKeys(eoa)`.
		public var exists: Bool
		/// `publicKeyArmored` of `_pgpKeys(eoa)`.
		public var publicArmor: String
		/// `getEncryptedPrivateKey` for the account. Empty when there is no backup.
		public var backupBase64: String
		/// `pgpKeyID` of `_pgpKeys(eoa)`: the key ID the record names (the encryption subkey's). Empty when there is no record. Read only, never written.
		public var pgpKeyID: String = ""
	}

	/// The shell's one CoNET RPC for AddressPGP (the client uses one configured RPC). The shell sets it once from its
	/// native build configuration. It is never read from a PWA payload. Nil by default: nothing is configured from it, and every read fails closed.
	public static var shellEndpoint: URL?

	/// The CoNET public RPC that the SDK uses when the shell gives none (0.1.15): the node the Android SDK uses by default (`conetRpcUrl`). It is an SDK
	/// constant, never a page payload, so a host that does not configure an endpoint still gets a working first identity.
	public static let defaultShellEndpoint = URL(string: "https://rpc1.conet.network")!

	/// Kept for source compatibility with hosts that set it. All SDK chain reads use `configuration.rpcURL` only.
	public static var shellEndpointSecond: URL?

	/// The configured source. Nil by default (is open). The shell or the app sets it after the owner confirms.
	public static var configuration: Configuration?

	/// POSTs one JSON-RPC body to an https URL and returns the response body. Replaced in tests.
	public static var transport: (URL, Data) -> Result<Data, Error> = defaultTransport

	static let timeoutSeconds: TimeInterval = 8

	static func defaultTransport(_ url: URL, _ body: Data) -> Result<Data, Error> {
		guard BeamioConetOrigin.httpsHost(of: url) != nil else { return .failure(ReadError.transport("bad_rpc_origin")) }
		var request = URLRequest(url: url, timeoutInterval: timeoutSeconds)
		request.httpMethod = "POST"
		request.setValue("application/json", forHTTPHeaderField: "Content-Type")
		request.httpBody = body
		let done = DispatchSemaphore(value: 0)
		var outcome: Result<Data, Error> = .failure(ReadError.transport("no answer"))
		let task = BeamioConetOrigin.dataTask(with: request) { data, response, error in
			if let error {
				outcome = .failure(error)
			} else if let data, let http = response as? HTTPURLResponse, (200 ..< 300).contains(http.statusCode) {
				outcome = .success(data)
			} else if let http = response as? HTTPURLResponse {
				outcome = .failure(HTTPStatusFailure(status: http.statusCode, retryAfter: retryAfterSeconds(http)))
			} else {
				outcome = .failure(ReadError.transport("status"))
			}
			done.signal()
		}
		guard let task else { return .failure(ReadError.transport("bad_rpc_origin")) }
		task.resume()
		if done.wait(timeout: .now() + timeoutSeconds + 1) == .timedOut { return .failure(ReadError.transport("timeout")) }
		return outcome
	}

	// MARK: - Judgement retry (H46 §2.1)

	/// Clock, sleep, jitter and the answer wait of the judgement retry. Tests replace them, so no unit test really waits.
	static var retryClock: () -> TimeInterval = { Date().timeIntervalSince1970 }
	static var retrySleep: (TimeInterval) -> Void = { Thread.sleep(forTimeInterval: $0) }
	static var retryJitter: () -> TimeInterval = { TimeInterval.random(in: 0 ..< 0.25) }
	/// Waits on the semaphore of one request for at most `seconds`; true when the answer came in time. Replaced in tests to model a slow node.
	static var answerWait: (DispatchSemaphore, TimeInterval) -> Bool = { done, seconds in done.wait(timeout: .now() + max(0, seconds)) == .success }

	/// The single-request ceiling of a judgement (wall clock). A response that takes about 3 s must still succeed.
	static var requestCapSeconds: TimeInterval = 4

	/// The time table of one judgement (H46 r2 §2.1 and CONFIRM-r2 item 1). `caps` gives the wall-clock ceiling of one request for an attempt index;
	/// an index not listed uses `requestCapSeconds`. Attempts 0..<primaryAttempts go to the primary node, the next `backupAttempts` to the backup.
	struct JudgementProfile {
		let budget: TimeInterval
		let primaryAttempts: Int
		let backupAttempts: Int
		let caps: [Int: TimeInterval]
	}

	/// The judgement of an incoming call: the 11 s budget with the schedule the judgement has always used.
	static let standardProfile = JudgementProfile(budget: judgementBudget, primaryAttempts: 3, backupAttempts: 3, caps: [:])
	/// The accept recheck: 4 s in all (CONFIRM-r4 item 2).
	static let acceptRecheckProfile = JudgementProfile(budget: 4, primaryAttempts: 3, backupAttempts: 3, caps: [:])
	/// The reject preparation with a budget: two primary attempts, then one backup; ceilings 3.5, 1.5 and 3.0 s (CONFIRM-r1 item 1, r2 §2.3 row 8 s).
	static func rejectProfile(budget: TimeInterval) -> JudgementProfile {
		JudgementProfile(budget: budget, primaryAttempts: 2, backupAttempts: 1, caps: [0: 3.5, 1: 1.5, 2: 3.0])
	}
	/// The total budget of one caller key judgement: every request and every wait of it together.
	static let judgementBudget: TimeInterval = 11
	/// A request is not started with less budget than this.
	static let minimumRequestSeconds: TimeInterval = 0.3
	/// The first phase asks the primary node again at these offsets from its first failure.
	static let firstPhaseOffsets: [TimeInterval] = [1.2, 2.3]
	/// The backup node: the first attempt comes at once; the next waits the Retry-After (capped), else `backoffBase` plus jitter.
	static let retryAfterCap: TimeInterval = 3
	static let backupFirstBase: TimeInterval = 1
	/// The attempt after that waits this many seconds plus jitter.
	static let backupSecondBase: TimeInterval = 2
	/// The backup RPC of a judgement when the shell gives no other (the CoNET public node, §2.1).
	static let alternateEndpoint = URL(string: "https://publicrpc.conet.network")!

	/// The end of one judgement's budget.
	final class RetryDeadline {
		let end: TimeInterval

		init(budget: TimeInterval = AddressPGPChain.judgementBudget) {
			end = AddressPGPChain.retryClock() + budget
		}

		var remaining: TimeInterval { end - AddressPGPChain.retryClock() }
		/// The ceiling of the request about to be sent, set by the driver from the profile. Nil: `requestCapSeconds`.
		var stepCap: TimeInterval?
	}

	/// A non-2xx answer of the node, with the Retry-After seconds when the answer gives a valid one.
	struct HTTPStatusFailure: Error, Equatable {
		let status: Int
		let retryAfter: TimeInterval?
	}

	/// `Retry-After` as non-negative seconds, or nil when it is missing or not a number.
	static func retryAfterSeconds(_ http: HTTPURLResponse) -> TimeInterval? {
		guard let text = http.value(forHTTPHeaderField: "Retry-After")?.trimmingCharacters(in: .whitespaces),
		      let seconds = Double(text), seconds.isFinite, seconds >= 0
		else { return nil }
		return seconds
	}

	/// Runs `transport` and waits at most `seconds`. A request still running after that is abandoned: its answer is dropped.
	static func boundedTransport(_ url: URL, _ body: Data, within seconds: TimeInterval) -> Result<Data, Error> {
		let box = TransportBox()
		let done = DispatchSemaphore(value: 0)
		DispatchQueue.global(qos: .userInitiated).async {
			box.set(transport(url, body))
			done.signal()
		}
		if !answerWait(done, seconds) { return .failure(ReadError.transport("timeout")) }
		return box.get()
	}

	private final class TransportBox {
		private let lock = NSLock()
		private var value: Result<Data, Error> = .failure(ReadError.transport("no answer"))

		func set(_ result: Result<Data, Error>) {
			lock.lock()
			value = result
			lock.unlock()
		}

		func get() -> Result<Data, Error> {
			lock.lock()
			defer { lock.unlock() }
			return value
		}
	}

	/// A failure another attempt may cure: transport or HTTP failures, a JSON-RPC error, an answer with no valid envelope or shape.
	/// A missing configuration, a chain id that is not CoNET L1, and an answer that does not decode are never retried.
	static func retryable(_ error: Error) -> Bool {
		if let known = error as? ReadError {
			switch known {
			case .unconfigured, .disagreement, .undecodable: return false
			case .transport, .rpc, .malformed: return true
			}
		}
		return true
	}

	/// One RPC call of a judgement attempt: one bounded request, its ceiling the smaller of `requestCapSeconds` and the budget left.
	/// Nil `deadline` is one plain attempt (the other readers are unchanged).
	static func rpcBudgeted(_ method: String, _ params: [Any], using config: Configuration, deadline: RetryDeadline?) -> Result<Any, Error> {
		guard let deadline else { return rpc(method, params, using: config) }
		let seconds = min(deadline.stepCap ?? requestCapSeconds, deadline.remaining)
		guard seconds >= minimumRequestSeconds else { return .failure(ReadError.transport("budget_exhausted")) }
		return rpcUnlogged(method, params, using: config, within: seconds)
	}

	/// The retry driver of a judgement (§2.1). Attempt 1 and 2 and 3 go to the primary node at 0 s, then 1.2 s and 2.3 s after the first failure.
	/// Attempt 4 goes to the backup at once; attempt 5 waits the backup's Retry-After (capped at 3 s), else 1 s plus jitter; attempt 6 waits 2 s plus jitter.
	/// A non-retryable failure ends it at once. Every wait fits in the budget left (with the minimum request time to spare).
	/// `attempt` runs one whole read on one node with the deadline; it is generic so the schedule is testable without a node.
	/// The transport class: a failure a node gives when it is not reached or does not answer as JSON-RPC (r2 §2.1 table).
	static func isTransportClass(_ error: Error) -> Bool {
		if error is HTTPStatusFailure { return true }
		if let known = error as? ReadError {
			switch known {
			case .transport, .rpc: return true
			case .unconfigured, .malformed, .disagreement, .undecodable: return false
			}
		}
		return false
	}

	/// The retry driver with its report: the result, and whether the whole schedule was used up on both nodes with transport failures only (`unreachable`).
	/// `unreachable` is the basis of the offline pass (H46 r5); it is false for any other end.
	static func retryJudgementReport<T>(primary: Configuration, alternate: Configuration?, profile: JudgementProfile = standardProfile,
	                                    attempt: (Configuration, RetryDeadline) -> Result<T, Error>) -> (Result<T, Error>, Bool) {
		let deadline = RetryDeadline(budget: profile.budget)
		let maxSteps = profile.primaryAttempts + profile.backupAttempts
		var firstFailure: TimeInterval?
		var step = 0
		var transportOnly = true
		var lastError: Error = ReadError.transport("budget_exhausted")
		while true {
			let endpoint: Configuration
			if step < profile.primaryAttempts {
				endpoint = primary
			} else if let alternate, step < maxSteps {
				endpoint = alternate
			} else {
				return (.failure(lastError), false)
			}
			guard deadline.remaining >= minimumRequestSeconds else { return (.failure(lastError), false) }
			deadline.stepCap = profile.caps[step]
			switch attempt(endpoint, deadline) {
			case .success(let value):
				return (.success(value), false)
			case .failure(let error):
				guard retryable(error) else { return (.failure(error), false) }
				if !isTransportClass(error) { transportOnly = false }
				lastError = error
			}
			// The last attempt of the profile ends here: no wait is spent on a retry that will not be sent.
			if step + 1 >= maxSteps { return (.failure(lastError), transportOnly && alternate != nil) }
			let now = retryClock()
			let first = firstFailure ?? now
			firstFailure = first
			let wait: TimeInterval
			if step < profile.primaryAttempts - 1 {
				// Primary attempts after the first: at 1.2 s and 2.3 s after the first failure.
				wait = max(0, first + firstPhaseOffsets[step] - now)
			} else if step == profile.primaryAttempts - 1 {
				// The last primary attempt failed: the backup goes at once.
				wait = 0
			} else if step == profile.primaryAttempts {
				// The first backup attempt failed: Retry-After (capped at 3 s), else 1 s plus jitter.
				if let status = lastError as? HTTPStatusFailure, let seconds = status.retryAfter {
					wait = min(seconds, retryAfterCap)
				} else {
					wait = backupFirstBase + retryJitter()
				}
			} else if step == profile.primaryAttempts + 1 {
				wait = backupSecondBase + retryJitter()
			} else {
				return (.failure(lastError), false)
			}
			guard wait <= deadline.remaining - minimumRequestSeconds else { return (.failure(lastError), false) }
			if wait > 0 { retrySleep(wait) }
			step += 1
		}
	}

	/// The retry driver without the report: the result only.
	static func retryJudgement<T>(primary: Configuration, alternate: Configuration?, profile: JudgementProfile = standardProfile,
	                              attempt: (Configuration, RetryDeadline) -> Result<T, Error>) -> Result<T, Error> {
		retryJudgementReport(primary: primary, alternate: alternate, profile: profile, attempt: attempt).0
	}

	/// The backup configuration of a primary one: the same contract and chain on `alternateEndpoint`; nil when the primary is that endpoint already.
	static func alternateConfiguration(for config: Configuration) -> Configuration? {
		guard config.rpcURL != alternateEndpoint else { return nil }
		return Configuration(contract: config.contract, chainId: config.chainId, rpcURL: alternateEndpoint)
	}

	/// The chain part of one caller key judgement: the chain id and block preflight, then the stored record and the caller's route at that block.
	/// The backup is not read: the judgement does not use it. One attempt is the whole read on one node; the retry driver repeats it (§2.1).
	static func judgementRead(eoa rawEoa: String, using configuration: Configuration, profile: JudgementProfile = standardProfile) -> Result<JudgementRead, Error> {
		judgementReadReport(eoa: rawEoa, using: configuration, profile: profile).0
	}

	/// `judgementRead` with the driver's report (see `retryJudgementReport`).
	static func judgementReadReport(eoa rawEoa: String, using configuration: Configuration, profile: JudgementProfile = standardProfile) -> (Result<JudgementRead, Error>, Bool) {
		// The chain id is asked once per node within this judgement (§2.1: the same network context reuses a checked chain id).
		var chainChecked = Set<String>()
		return retryJudgementReport(primary: configuration, alternate: alternateConfiguration(for: configuration), profile: profile) { endpoint, deadline in
			let node = endpoint.rpcURL.absoluteString
			if !chainChecked.contains(node) {
				if case .failure(let error) = judgementChainCheck(using: endpoint, deadline: deadline) { return .failure(error) }
				chainChecked.insert(node)
			}
			switch latestBlock(using: endpoint, retry: deadline) {
			case .failure(let error): return .failure(error)
			case .success(let block):
				switch readStored(eoa: rawEoa, at: block, using: endpoint, retry: deadline) {
				case .failure(let error): return .failure(error)
				case .success(let stored): return .success(JudgementRead(block: block, stored: stored))
				}
			}
		}
	}

	/// The chain id check of one node, asked once per judgement. A chain id that is not CoNET L1 is an answer (never retried); an answer whose shape is
	/// wrong, or any failed call, is retried.
	static func judgementChainCheck(using configuration: Configuration, deadline: RetryDeadline) -> Result<Void, Error> {
		guard configuration.chainId == 224422 else { return .failure(ReadError.disagreement("chain_id")) }
		switch rpcBudgeted("eth_chainId", [], using: configuration, deadline: deadline) {
		case .failure(let error): return .failure(error)
		case .success(let value):
			guard let text = value as? String else { return .failure(ReadError.malformed) }
			guard quantity(text) == configuration.chainId else { return .failure(ReadError.disagreement("chain_id")) }
			return .success(())
		}
	}

	/// The result of `judgementRead`: the block the reads were made at, and what they read.
	struct JudgementRead: Equatable {
		var block: String
		var stored: StoredRead
	}

	// MARK: - Calls

	/// 4-byte selector: keccak256 of the canonical signature.
	static func selector(_ signature: String) -> [UInt8] {
		Array(BeamioNativeEthSigner.keccak256(Array(signature.utf8)).prefix(4))
	}

	/// An address as a 32-byte ABI word (left padded).
	static func addressWord(_ address: String) -> [UInt8] {
		let hex = Array(address.lowercased().dropFirst(2).utf8)
		var bytes: [UInt8] = []
		var i = 0
		while i + 1 < hex.count {
			bytes.append(UInt8(String(decoding: hex[i ... i + 1], as: UTF8.self), radix: 16) ?? 0)
			i += 2
		}
		return [UInt8](repeating: 0, count: 32 - bytes.count) + bytes
	}

	static func hex(_ bytes: [UInt8]) -> String {
		"0x" + bytes.map { String(format: "%02x", $0) }.joined()
	}

	static func bytes(fromHex text: String) -> [UInt8]? {
		var t = text
		if t.hasPrefix("0x") || t.hasPrefix("0X") { t = String(t.dropFirst(2)) }
		guard t.count % 2 == 0 else { return nil }
		var out: [UInt8] = []
		out.reserveCapacity(t.count / 2)
		var index = t.startIndex
		while index < t.endIndex {
			let next = t.index(index, offsetBy: 2)
			guard let b = UInt8(t[index ..< next], radix: 16) else { return nil }
			out.append(b)
			index = next
		}
		return out
	}

	/// JSON-RPC DATA values require the 0x prefix; other callers also decode bare key material.
	static func rpcBytes(fromHex text: String) -> [UInt8]? {
		guard text.hasPrefix("0x") else { return nil }
		return bytes(fromHex: text)
	}

	/// Reads a 32-byte word at `offset`, as an unsigned integer that must fit in Int.
	static func word(_ data: [UInt8], at offset: Int) -> Int? {
		guard offset >= 0, offset <= data.count, data.count - offset >= 32 else { return nil }
		let slice = data[offset ..< offset + 32]
		guard slice.prefix(24).allSatisfy({ $0 == 0 }) else { return nil }
		var value: UInt64 = 0
		for b in slice.suffix(8) { value = (value << 8) | UInt64(b) }
		return Int(exactly: value)
	}

	/// An ABI `string` whose head word is at `headOffset` (relative to `data`).
	static func string(_ data: [UInt8], headOffset: Int) -> String? {
		guard headOffset >= 0, headOffset <= Int.max - 32,
		      let (value, _) = decodedString(data, headOffset: headOffset, minimumOffset: headOffset + 32) else { return nil }
		return value
	}

	/// A standalone ABI string has one head word and exactly one padded tail.
	static func singleString(_ data: [UInt8]) -> String? {
		guard word(data, at: 0) == 32,
		      let (value, end) = decodedString(data, headOffset: 0, minimumOffset: 32), end == data.count else { return nil }
		return value
	}

	/// The dynamic tail must start after the head, be word aligned, and include its zero padding in the answer.
	static func decodedString(_ data: [UInt8], headOffset: Int, minimumOffset: Int) -> (String, Int)? {
		guard data.count % 32 == 0, let start = word(data, at: headOffset), start >= minimumOffset,
		      start % 32 == 0, start <= data.count, data.count - start >= 32,
		      let length = word(data, at: start), length <= data.count - start - 32 else { return nil }
		let from = start + 32
		let padding = (32 - length % 32) % 32
		guard padding <= data.count - from - length,
		      data[(from + length) ..< (from + length + padding)].allSatisfy({ $0 == 0 }),
		      let value = String(bytes: data[from ..< from + length], encoding: .utf8) else { return nil }
		return (value, from + length + padding)
	}

	/// The result of `_pgpKeys(address)`: (string, string, string, bool). An existing record has its stored text; its key ID may be empty, and the
	/// caller key judgement decides that answer (`readStored`).
	static func decodePGPKeysStored(_ data: [UInt8]) -> (pgpKeyID: String, stored: String, exists: Bool)? {
		guard data.count >= 128, data.count % 32 == 0,
		      let keyOffset = word(data, at: 0), keyOffset == 128,
		      let (keyID, keyEnd) = decodedString(data, headOffset: 0, minimumOffset: 128),
		      let publicOffset = word(data, at: 32), publicOffset == keyEnd,
		      let (stored, publicEnd) = decodedString(data, headOffset: 32, minimumOffset: 128),
		      let encryptedOffset = word(data, at: 64), encryptedOffset == publicEnd,
		      let (encrypted, encryptedEnd) = decodedString(data, headOffset: 64, minimumOffset: 128), encryptedEnd == data.count,
		      let existsWord = word(data, at: 96), existsWord == 0 || existsWord == 1,
		      (existsWord == 0 && keyID.isEmpty && stored.isEmpty && encrypted.isEmpty) ||
		      (existsWord == 1 && !stored.isEmpty)
		else { return nil }
		return (keyID, stored, existsWord == 1)
	}

	/// The result of `_pgpKeys(address)` as bare armor: the stored text must be a registered public key (`bareArmor(fromStored:)`), or nil. The identity
	/// reads keep requiring a key ID for an existing record; only the caller key judgement reads a record without one.
	static func decodePGPKeys(_ data: [UInt8]) -> (pgpKeyID: String, publicArmor: String, exists: Bool)? {
		guard let keys = decodePGPKeysStored(data), !(keys.exists && keys.pgpKeyID.isEmpty),
		      let publicArmor = bareArmor(fromStored: keys.stored)
		else { return nil }
		return (keys.pgpKeyID, publicArmor, keys.exists)
	}

	/// The registered public key as bare armor. The contract holds the armor either as it is or as the base64 text of the armor (the PWA registers the base64 form, which starts with
	/// `LS0tLS1CRUdJTiBQR1AgUFVCTElDIEtFWSBC`). Empty stays empty (no record). Text that starts with `-----BEGIN` is kept. Anything else must be strict base64 whose decoding is text that starts with
	/// the public key header; otherwise the answer is malformed (a read failure, never a missing record). The result is always bare armor.
	static func bareArmor(fromStored stored: String) -> String? {
		if stored.isEmpty { return "" }
		let header = "-----BEGIN PGP PUBLIC KEY BLOCK"
		if stored.hasPrefix(header) { return stored }
		// any other text that starts like an armor (a private key block, another block type) is not a registered public key
		if stored.hasPrefix("-----BEGIN") { return nil }
		guard let decoded = Data(base64Encoded: stored), let text = String(data: decoded, encoding: .utf8), text.hasPrefix(header) else { return nil }
		return text
	}

	/// The one RPC call of the reads.
	/// The answer is returned unchanged in every build.
	static func rpc(_ method: String, _ params: [Any], using config: Configuration? = nil) -> Result<Any, Error> {
		return rpcUnlogged(method, params, using: config)
	}

	/// The body of `rpc`, unchanged.
	static func rpcUnlogged(_ method: String, _ params: [Any], using config: Configuration? = nil, within seconds: TimeInterval? = nil) -> Result<Any, Error> {
		guard let configuration = config ?? Self.configuration, configuration.isUsable else { return .failure(ReadError.unconfigured) }
		let requestID = UUID().uuidString
		let body: [String: Any] = ["jsonrpc": "2.0", "id": requestID, "method": method, "params": params]
		guard let payload = try? JSONSerialization.data(withJSONObject: body) else { return .failure(ReadError.malformed) }
		let answer = seconds.map { boundedTransport(configuration.rpcURL, payload, within: $0) } ?? transport(configuration.rpcURL, payload)
		switch answer {
		case .failure(let error): return .failure(error)
		case .success(let raw):
			guard let object = try? JSONSerialization.jsonObject(with: raw) as? [String: Any] else {
				return .failure(ReadError.malformed)
			}
			guard object["jsonrpc"] as? String == "2.0", object["id"] as? String == requestID,
			      (object["result"] != nil) != (object["error"] != nil) else { return .failure(ReadError.malformed) }
			if let errorValue = object["error"] {
				guard let error = errorValue as? [String: Any], error["code"] is Int,
				      error["message"] is String else { return .failure(ReadError.malformed) }
				return .failure(ReadError.rpc((error["message"] as? String) ?? "error"))
			}
			guard let result = object["result"], !(result is NSNull) else { return .failure(ReadError.malformed) }
			return .success(result)
		}
	}

	/// One read of the configured node: the snapshot and the block it was read at.
	public struct Single: Equatable {
		public var snapshot: Snapshot
		/// The block the calls were made at, as a JSON-RPC quantity.
		public var block: String
	}

	/// Reads the record and the backup of `eoa` from the one configured node, at one block (0.1.15, the first identity). The node must answer with the
	/// configured chain id first. Any failure (an RPC error, a timeout, an empty or malformed answer, another chain id) is an error: a read that failed is
	/// never a snapshot that says "not registered".
	public static func readSingle(eoa rawEoa: String) -> Result<Single, Error> {
		guard let configuration, configuration.isUsable else { return .failure(ReadError.unconfigured) }
		switch validatedBlock(using: configuration) {
		case .failure(let error): return .failure(error)
		case .success(let block):
			switch read(eoa: rawEoa, at: block, using: configuration) {
			case .failure(let error): return .failure(error)
			case .success(let snapshot): return .success(Single(snapshot: snapshot, block: block))
			}
		}
	}

	/// The same chain-id and fixed-block preflight shared by the PGP and registry reads.
	static func validatedBlock(using configuration: Configuration, retry: RetryDeadline? = nil) -> Result<String, Error> {
		guard configuration.chainId == 224422 else { return .failure(ReadError.disagreement("chain_id")) }
		guard case .success(let id) = rpcBudgeted("eth_chainId", [], using: configuration, deadline: retry), let text = id as? String,
		      quantity(text) == configuration.chainId
		else { return .failure(ReadError.disagreement("chain_id")) }
		return latestBlock(using: configuration, retry: retry)
	}

	/// Reads the record and the backup of `eoa` at one block. Any failure is an error; nothing is guessed.
	public static func read(eoa rawEoa: String) -> Result<Snapshot, Error> {
		readSingle(eoa: rawEoa).map { $0.snapshot }
	}

	/// The latest block of an endpoint, as a JSON-RPC quantity: 0x followed by hex digits, no leading zeros required, odd length allowed (0x1f4).
	static func latestBlock(using configuration: Configuration, retry: RetryDeadline? = nil) -> Result<String, Error> {
		switch rpcBudgeted("eth_blockNumber", [], using: configuration, deadline: retry) {
		case .failure(let error): return .failure(error)
		case .success(let value):
			guard let text = value as? String, quantity(text) != nil
			else { return .failure(ReadError.malformed) }
			return .success(text)
		}
	}

	static func quantity(_ text: String) -> Int? {
		guard text.hasPrefix("0x"), text.count > 2 else { return nil }
		let digits = text.dropFirst(2)
		guard digits.count == 1 || digits.first != "0", digits.allSatisfy({ $0.isASCII && $0.isHexDigit }) else { return nil }
		return Int(digits, radix: 16)
	}

	/// Reads the record and the backup of `eoa` at the given block, on the given endpoint.
	static func read(eoa rawEoa: String, at block: String, using configuration: Configuration) -> Result<Snapshot, Error> {
		let eoa = rawEoa.lowercased()
		guard configuration.isUsable else { return .failure(ReadError.unconfigured) }
		// _pgpKeys(address)
		let keysData = selector("_pgpKeys(address)") + addressWord(eoa)
		let keys: (pgpKeyID: String, publicArmor: String, exists: Bool)
		switch rpc("eth_call", [["to": configuration.contract, "data": hex(keysData)], block], using: configuration) {
		case .failure(let error): return .failure(error)
		case .success(let value):
			guard let text = value as? String, let raw = rpcBytes(fromHex: text), let decoded = decodePGPKeys(raw) else {
				return .failure(ReadError.malformed)
			}
			keys = decoded
		}
		// getEncryptedPrivateKey, read from msg.sender: `from` is the account.
		let backupData = selector("getEncryptedPrivateKey()")
		let backup: String
		switch rpc("eth_call", [["from": eoa, "to": configuration.contract, "data": hex(backupData)], block], using: configuration) {
		case .failure(let error): return .failure(error)
		case .success(let value):
			guard let text = value as? String, let raw = rpcBytes(fromHex: text), let decoded = singleString(raw) else {
				return .failure(ReadError.malformed)
			}
			backup = decoded
		}
		return .success(Snapshot(exists: keys.exists, publicArmor: keys.publicArmor, backupBase64: backup, pgpKeyID: keys.pgpKeyID))
	}

	/// What the caller key judgement reads from one answer: the record text as stored, not yet checked as an armor. Internal.
/// Only the judgement uses this; `read` keeps failing on a stored text that is not a registered public key (the identity flows depend on that).
struct StoredRead: Equatable {
		var exists: Bool
		var storedArmor: String
		var pgpKeyID: String
		/// The caller's mailbox route from `searchKey(callerEoa)`, read at the record's block.
		var route: BeamioOwnRouteCheck.ChainRoute
	}

	/// The same calls as `read`, plus `searchKey` for the caller's route, at the same block, in the same order. The record text is returned as stored: a text that is not a readable armor
	/// is an answer the chain gave, so the judgement decides it (deny_mismatch). Only a failed call or an answer that does not decode is a read failure.
	static func readStored(eoa rawEoa: String, at block: String, using configuration: Configuration, retry: RetryDeadline? = nil) -> Result<StoredRead, Error> {
		let eoa = rawEoa.lowercased()
		guard configuration.isUsable else { return .failure(ReadError.unconfigured) }
		// _pgpKeys(address)
		let keysData = selector("_pgpKeys(address)") + addressWord(eoa)
		let keys: (pgpKeyID: String, stored: String, exists: Bool)
		switch rpcBudgeted("eth_call", [["to": configuration.contract, "data": hex(keysData)], block], using: configuration, deadline: retry) {
		case .failure(let error): return .failure(error)
		case .success(let value):
			guard let text = value as? String, let raw = rpcBytes(fromHex: text), let decoded = decodePGPKeysStored(raw) else {
				return .failure(ReadError.undecodable)
			}
			keys = decoded
		}
		// The backup (getEncryptedPrivateKey) is not read here: the judgement does not use it.
		// searchKey(callerEoa): the caller's own mailbox route, at the same block as the record. A failed call or a reply that does not
		// decode is a read failure; an empty or unreadable route is carried as the answer, and the judgement decides it.
		guard let routeData = BeamioOwnRouteCheck.searchKeyCallData(eoa: eoa) else { return .failure(ReadError.undecodable) }
		let route: BeamioOwnRouteCheck.ChainRoute
		switch rpcBudgeted("eth_call", [["to": configuration.contract, "data": routeData], block], using: configuration, deadline: retry) {
		case .failure(let error): return .failure(error)
		case .success(let value):
			guard let text = value as? String else { return .failure(ReadError.malformed) }
			route = BeamioOwnRouteCheck.decodeSearchKeyResult(text)
		}
		return .success(StoredRead(exists: keys.exists, storedArmor: keys.stored, pgpKeyID: keys.pgpKeyID, route: route))
	}

	// MARK: - Compatibility shape for the former agreed read

	/// The former agreed-read result. `blockHash` now comes from the configured node only.
	public struct Agreed: Equatable {
		public var snapshot: Snapshot
		public var block: String
		public var blockHash: String
	}

	/// Source-compatible entry point. Uses the same checked single-node snapshot and block as `readSingle`.
	public static func readAgreed(eoa rawEoa: String) -> Result<Agreed, Error> {
		guard let configuration, configuration.isUsable else { return .failure(ReadError.unconfigured) }
		switch readSingle(eoa: rawEoa) {
		case .failure(let error): return .failure(error)
		case .success(let single):
			switch rpc("eth_getBlockByNumber", [single.block, false], using: configuration) {
			case .failure(let error): return .failure(error)
			case .success(let value):
				guard let object = value as? [String: Any], let hash = (object["hash"] as? String)?.lowercased(),
				      let number = object["number"] as? String, number == single.block,
				      hash.hasPrefix("0x"), hash.count == 66, hash.dropFirst(2).allSatisfy({ $0.isASCII && $0.isHexDigit })
				else { return .failure(ReadError.malformed) }
				return .success(Agreed(snapshot: single.snapshot, block: single.block, blockHash: hash))
			}
		}
	}

	// MARK: - The account registry (the owner of a BeamioTag)

	/// The AccountRegistry contract (0x-prefixed, 40 hex digits). It comes from the init payload like the AddressPGP contract (never from a page request). Nil: the registry read fails closed.
	public static var registryContract: String?

	public enum RegistryOwner: Equatable {
		/// No account holds the name.
		case free
		/// This address holds the name.
		case owner(String)
	}

	/// `getOwnerByAccountName(string)`: one checked CoNET node at one fixed block. Only a valid zero address means `free`.
	public static func registryOwnerAgreed(accountName: String) -> Result<RegistryOwner, Error> {
		guard let configuration, configuration.isUsable,
		      let registry = registryContract, registry.hasPrefix("0x"), registry.count == 42, registry.dropFirst(2).allSatisfy({ $0.isHexDigit }) else {
			return .failure(ReadError.unconfigured)
		}
		return registryOwnerAgreed(accountName: accountName, registry: registry, configuration: configuration)
	}

	static func registryOwnerAgreed(accountName: String, registry: String, configuration: Configuration) -> Result<RegistryOwner, Error> {
		let name = Array(accountName.utf8)
		let padded = [UInt8](repeating: 0, count: (32 - name.count % 32) % 32)
		let data = selector("getOwnerByAccountName(string)") + word(32) + word(name.count) + name + padded
		let registryConfiguration = Configuration(contract: registry, chainId: configuration.chainId, rpcURL: configuration.rpcURL)
		switch validatedBlock(using: registryConfiguration) {
		case .failure(let error): return .failure(error)
		case .success(let block):
			switch rpc("eth_call", [["to": registry, "data": hex(data)], block], using: registryConfiguration) {
			case .failure(let error): return .failure(error)
			case .success(let value):
				guard let text = value as? String, let raw = rpcBytes(fromHex: text), raw.count == 32,
				      raw.prefix(12).allSatisfy({ $0 == 0 }) else { return .failure(ReadError.malformed) }
				let address = raw[12 ..< 32]
				if address.allSatisfy({ $0 == 0 }) { return .success(.free) }
				return .success(.owner(hex(Array(address))))
			}
		}
	}

	/// A 32-byte big-endian word of a small number.
	static func word(_ n: Int) -> [UInt8] {
		[UInt8](repeating: 0, count: 24) + withUnsafeBytes(of: UInt64(n).bigEndian) { Array($0) }
	}

	// MARK: - The first-identity chain field (single RPC;, 2026-11-20)

	public enum ChainStatus: String, Equatable {
		case unregistered
		case registered
		case unknown
	}

	/// What the chain says about the account, for `pgpRestoreEvaluate.chain` and the first-identity eligibility. One RPC, the configured one: no second
	/// endpoint, no block cross-check, no fallback.
	/// - `registered`: the read shows a registration or a backup.
	/// - `unregistered`: the read succeeded and shows neither.
	/// - `unknown`: anything else: no configuration, a failed or timed-out call, a malformed answer, a chain id that is not the configured one.
	/// A stale node can answer `unregistered` for an identity that exists. The guards are in the create flow: the confirmation reads again, and a
	/// registration seen then is refused (`cas_conflict`).
	public static func chainStatus(eoa: String) -> ChainStatus {
		guard case .success(let snapshot) = read(eoa: eoa) else { return .unknown }
		return chainStatus(from: snapshot)
	}

	/// The same judgement from a snapshot that was just read from the configured endpoint (one read serves the restore evaluation and the field).
	/// The chain id is asked here; a chain id that is not the configured one is `unknown`.
	public static func chainStatus(from snapshot: Snapshot) -> ChainStatus {
		guard let configuration, configuration.isUsable, configuration.chainId == 224422 else { return .unknown }
		guard case .success(let id) = rpc("eth_chainId", [], using: configuration), let text = id as? String,
		      quantity(text) == configuration.chainId else { return .unknown }
		return snapshot.exists || !snapshot.backupBase64.isEmpty ? .registered : .unregistered
	}

	/// A `chain` value as a page or a stored answer gives it: anything outside the enumeration is `unknown` (fail closed).
	public static func chainStatus(raw: String?) -> ChainStatus {
		raw.flatMap { ChainStatus(rawValue: $0) } ?? .unknown
	}
}
