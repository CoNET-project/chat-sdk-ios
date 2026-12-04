import Foundation

/// Fail-closed preflight for repairing a mailbox route on an existing PGP identity.
/// This gate deliberately has no writer: the deployed route setters can overwrite a concurrent route.
enum BeamioRouteSupplementGate {
	static func read(owner rawOwner: String) -> Swift.Result<ChainRead, Error> {
		let owner = rawOwner.lowercased()
		guard let call = AddressPGPChainCall.searchKey(owner: owner),
		      let configuration = AddressPGPChain.configuration, configuration.isUsable,
		      isAddress(owner) else { return .failure(AddressPGPChain.ReadError.unconfigured) }
		guard case .success(let chainID) = AddressPGPChain.rpc("eth_chainId", [], using: configuration),
		      let chainText = chainID as? String,
		      AddressPGPChain.quantity(chainText) == configuration.chainId else {
			return .failure(AddressPGPChain.ReadError.disagreement("chain_id"))
		}
		// No fallback to latest: if this RPC does not support the finalized tag, the result remains unknown.
		let finalityReply: Any
		switch AddressPGPChain.rpc("eth_getBlockByNumber", ["finalized", false], using: configuration) {
		case .failure(let error): return .failure(error)
		case .success(let value): finalityReply = value
		}
		guard let finalityObject = finalityReply as? [String: Any],
		      let block = finalityObject["number"] as? String,
		      AddressPGPChain.quantity(block) != nil,
		      let finalityHash = finalityObject["hash"] as? String,
		      normalizeHash(finalityHash) != nil else { return .failure(AddressPGPChain.ReadError.malformed) }
		let snapshot: AddressPGPChain.Snapshot
		switch AddressPGPChain.read(eoa: owner, at: block, using: configuration) {
		case .failure(let error): return .failure(error)
		case .success(let value): snapshot = value
		}
		let slotReply: Any
		switch AddressPGPChain.rpc("eth_call", [["to": configuration.contract, "data": call], block], using: configuration) {
		case .failure(let error): return .failure(error)
		case .success(let value): slotReply = value
		}
		guard let slotText = slotReply as? String,
		      let slotBytes = AddressPGPChain.rpcBytes(fromHex: slotText), slotBytes.count == 32 else {
			return .failure(AddressPGPChain.ReadError.malformed)
		}
		let blockReply: Any
		switch AddressPGPChain.rpc("eth_getBlockByNumber", [block, false], using: configuration) {
		case .failure(let error): return .failure(error)
		case .success(let value): blockReply = value
		}
		guard let blockObject = blockReply as? [String: Any],
		      let blockHash = blockObject["hash"] as? String,
		      blockObject["number"] as? String == block,
		      blockHash.lowercased() == finalityHash.lowercased(),
		      normalizeHash(blockHash) != nil else { return .failure(AddressPGPChain.ReadError.malformed) }
		let identity = snapshot.exists ? BeamioPGPBackup.keyIdentity(armor: snapshot.publicArmor).map {
			Identity(fingerprint: $0.fingerprint.uppercased(), encryptionSubkeyID: $0.subkeyKeyID.uppercased())
		} : nil
		return .success(ChainRead(owner: owner, identityBlockNumber: block, identityBlockHash: blockHash,
		                         routeBlockNumber: block, routeBlockHash: blockHash, evidence: .finalizedPinned, identity: identity,
		                         routeSlot: AddressPGPChain.hex(slotBytes)))
	}

	private enum AddressPGPChainCall {
		static func searchKey(owner: String) -> String? {
			guard AddressPGPChainCall.validOwner(owner) else { return nil }
			return AddressPGPChain.hex(AddressPGPChain.selector("userRouteHash(address)") + AddressPGPChain.addressWord(owner))
		}
		private static func validOwner(_ value: String) -> Bool { value.hasPrefix("0x") && value.count == 42 && value.dropFirst(2).allSatisfy(\.isHexDigit) }
	}

	struct Identity: Equatable {
		let fingerprint: String
		let encryptionSubkeyID: String
	}

	struct LocalKey: Equatable {
		let owner: String
		let privateKeyParsed: Bool
		let privateIdentity: Identity?
		let publicIdentity: Identity?
	}

	struct Route: Equatable {
		let keyID: String
		let armor: String
		let identity: Identity?
		let guardianValidated: Bool
	}

	enum BlockEvidence: Equatable {
		case latestPinned
		case finalizedPinned
	}

	/// Reads of `_pgpKeys(owner)` and `userRouteHash(owner)` pinned to the same block hash.
	/// `routeSlot` is the raw ABI word, not `searchKey`'s lossy empty-route projection.
	struct ChainRead: Equatable {
		let owner: String
		let identityBlockNumber: String
		let identityBlockHash: String
		let routeBlockNumber: String
		let routeBlockHash: String
		var evidence: BlockEvidence = .latestPinned
		let identity: Identity?
		let routeSlot: String
	}

	enum Result: Equatable {
		/// The latest pinned block has a zero route slot. This is diagnostic only and cannot qualify a write.
		case routeMissingAtLatestNoWrite
		/// A finalized pinned block has a zero route slot. A route-only atomic writer is still required before any write.
		case routeMissingAtFinalizedNoWrite
		case routeAlreadyMatches
		case conflict
		case unknown
	}

	static func classify(owner rawOwner: String, local: LocalKey?, chain: ChainRead?, target: Route? = nil) -> Result {
		let owner = rawOwner.lowercased()
		guard isAddress(owner), let local, let chain else { return .unknown }
		guard local.owner.lowercased() == owner, chain.owner.lowercased() == owner else { return .conflict }
		guard local.privateKeyParsed,
		      let privateIdentity = local.privateIdentity,
		      let publicIdentity = local.publicIdentity,
		      privateIdentity == publicIdentity,
		      let chainIdentity = chain.identity else { return .unknown }
		guard privateIdentity == chainIdentity else { return .conflict }
		guard validBlock(chain.identityBlockNumber, chain.identityBlockHash),
		      validBlock(chain.routeBlockNumber, chain.routeBlockHash),
		      chain.identityBlockNumber.lowercased() == chain.routeBlockNumber.lowercased(),
		      chain.identityBlockHash.lowercased() == chain.routeBlockHash.lowercased(),
		      validWord(chain.routeSlot) else { return .unknown }
		guard let slot = normalizeHash(chain.routeSlot) else { return .unknown }
		if slot == String(repeating: "0", count: 64) {
			return chain.evidence == .finalizedPinned ? .routeMissingAtFinalizedNoWrite : .routeMissingAtLatestNoWrite
		}
		guard let target, target.guardianValidated, validKeyID(target.keyID),
		      let routeIdentity = target.identity,
		      routeIdentity.encryptionSubkeyID.uppercased() == target.keyID.uppercased(),
		      target.armor.contains("BEGIN PGP PUBLIC KEY BLOCK"),
		      !target.armor.contains("PRIVATE KEY BLOCK") else { return .unknown }
		let targetHash = "0x" + BeamioNativeEthSigner.keccak256(Array(target.keyID.utf8))
			.map { String(format: "%02x", $0) }.joined()
		guard let requested = normalizeHash(targetHash) else { return .unknown }
		return slot == requested ? .routeAlreadyMatches : .conflict
	}

	private static func isAddress(_ value: String) -> Bool {
		value.hasPrefix("0x") && value.count == 42 && value.dropFirst(2).allSatisfy(\.isHexDigit)
	}

	private static func validBlock(_ number: String, _ hash: String) -> Bool {
		number.hasPrefix("0x") && number.dropFirst(2).count > 0 && number.dropFirst(2).allSatisfy(\.isHexDigit)
			&& normalizeHash(hash) != nil
	}

	private static func validWord(_ value: String) -> Bool {
		guard value.hasPrefix("0x"), value.dropFirst(2).count == 64,
		      value.dropFirst(2).allSatisfy(\.isHexDigit) else { return false }
		return true
	}

	private static func validKeyID(_ value: String) -> Bool {
		value.count == 16 && value.allSatisfy(\.isHexDigit) && value != String(repeating: "0", count: 16)
	}

	private static func normalizeHash(_ value: String) -> String? {
		guard value.hasPrefix("0x"), value.dropFirst(2).count == 64,
		      value.dropFirst(2).allSatisfy(\.isHexDigit) else { return nil }
		return value.dropFirst(2).lowercased()
	}
}
