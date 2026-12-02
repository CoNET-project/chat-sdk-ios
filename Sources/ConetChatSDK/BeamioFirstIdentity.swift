import Foundation

/// The first-identity judgement (frozen protocol §13): a new chat key may be made only when this account has no old chat key on this
/// device (`legacy` ABSENT) and the chain has no registration (`chain` unregistered). Both are judged here, natively; the page's own signals do not
/// count. Nothing is read from the page, nothing is written, and the answer is not kept: it is judged again at every use.
///
/// A source proven to belong to this account that cannot be read gives UNREADABLE; an unowned pre-D5 item is retained outside this judgement.
public enum BeamioFirstIdentity {
	public enum Legacy: String, Equatable {
		case absent = "ABSENT"
		case present = "PRESENT"
		case unreadable = "UNREADABLE"
	}

	/// Replaced in tests. Production: the single-RPC chain read.
	static var chainProbe: (String) -> AddressPGPChain.ChainStatus = { AddressPGPChain.chainStatus(eoa: $0) }

	/// Whether this device holds an old chat private key of `eoa`, or something that stops a new one.
	/// PRESENT: a source owned by this account confirms it. UNREADABLE: a source in this account's scope cannot be read.
	/// An unscoped item without a proven owner is retained but cannot count for this account.
	public static func legacy(eoa rawEoa: String) -> Legacy {
		let eoa = rawEoa.lowercased()
		var unreadable = false
		switch BeamioChatPgpKeychain.recordState(eoa: eoa) {
		case .present: return .present
		case .unreadable: unreadable = true
		case .absent: break
		}
		// Other workspaces have account-scoped K names too; an item of another EOA is irrelevant.
		switch BeamioChatPgpKeychain.otherWorkspaceState(eoa: eoa) {
		case .present: return .present
		case .unreadable: unreadable = true
		case .absent: break
		}
		// The plain pre-D5 item participates only if its stored recipientEoa confirms this account.
		switch BeamioChatPgpKeychain.plainLegacyRecordState(eoa: eoa) {
		case .present: return .present
		case .unreadable: unreadable = true
		case .absent: break
		}
		// the migration copy, marker or a run that failed
		if BeamioPgpMigrationImport.state(eoa: eoa) != .none { return .present }
		// a new identity in progress, or a restore that did not finish
		// (a prepared identity that holds no key yet is this very flow's own mark, not an old key)
		if let pending = BeamioChatPgpKeychain.loadPending(eoa: eoa), !pending.privateArmor.isEmpty { return .present }
		if BeamioChatPgpKeychain.restoreIncomplete(eoa: eoa) { return .present }
		return unreadable ? .unreadable : .absent
	}

	public static func chain(eoa: String) -> AddressPGPChain.ChainStatus { chainProbe(eoa.lowercased()) }

	/// `pgpIdentityCreate` may make a first identity only when both fields say so. Judged by the native layer at the prepare and again at the
	/// confirmation (a fresh single-RPC read each time), whatever the page says.
	public static func firstIdentityEligible(eoa: String) -> Bool { firstIdentityRefusal(eoa: eoa) == nil }

	/// The refusal code of a first identity, or nil when it may go on. The chain is read first: a registration seen now is `cas_conflict` (the chain
	/// is not empty any more, nothing is generated or written), an unreadable chain is `pgp_source_unavailable`. Then the device: an old chat key, or
	/// a source that cannot be read, is `not_eligible`.
	public static func firstIdentityRefusal(eoa: String) -> String? {
		switch chain(eoa: eoa) {
		case .registered: return "cas_conflict"
		case .unknown: return "pgp_source_unavailable"
		case .unregistered: break
		}
		return legacy(eoa: eoa) == .absent ? nil : "not_eligible"
	}
}
