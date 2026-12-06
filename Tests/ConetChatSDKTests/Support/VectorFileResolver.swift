import CryptoKit
import Foundation
import XCTest

/// Batch 4: the file an env-gated vector test reads. The environment path wins when it is set (the harness may point at another copy).
/// Otherwise the vector comes from the test bundle (a registered copy, digest-checked against `BundledVectorFile.registered`) or from
/// `EmbeddedVectors` (a byte copy, digest-checked here and written to a per-run temporary folder). A name with no source here returns nil,
/// and the caller skips with the reason. No vector is skipped for a missing environment variable while a source is present.
enum VectorFileResolver {
	/// Environment variable → base name of a registered copy in the test bundle (`Resources/<name>.json`).
	static let bundled: [String: String] = [
		"CHAT_ROUTE_REGISTER_VECTORS": "chat-route-register-vectors.v1",
		"CHAT_ROUTE_DECISION_VECTORS": "chat-route-decision-vectors.v1",
		"PGP_BACKUP_VECTORS": "pgp-backup-compat-vectors.v1",
		"PGP_RESTORE_VECTORS": "pgp-restore-acceptance-vectors.v1",
		"NATIVE_RECOVERY_VECTORS": "native-recovery-vectors.v1",
		"NATIVE_OPEN_VECTORS": "native-open-vectors.v1",
		"PASSCODE_VECTORS": "passcode-vectors.v1",
	]

	/// Environment variable → file name of an `EmbeddedVectors` entry.
	static let embedded: [String: String] = [
		"GATE_STATE_VECTORS": "gate-state-vectors.v2.json",
		"DERIVATION_VECTORS": "derivation-vectors.v1.json",
		"MNEMONIC_DERIVATION_VECTORS": "mnemonic-derivation-vectors.v1.json",
		"PGP_BRIDGE_VECTORS": "pgp-bridge-command-vectors.v1.json",
		"IDENTITY_PUBLIC_VECTORS": "identity-public-vectors.v1.json",
		"GOSSIP_SIGN_VECTORS": "gossip-sign-vectors.v1.json",
		"DOMAIN_TAG_VECTORS": "domain-tags-vectors.v1.json",
		"PAGE_RECORD_REFUSE_VECTORS": "page-record-refuse-vectors.v1.json",
		"NO_KEY_REJECT_VECTORS": "no-key-reject-vectors.v1.json",
		"IMPORT_UPGRADE_VECTORS": "import-upgrade-vectors.v1.json",
		"PGP_PURPOSE_VECTORS": "pgp-purpose-vectors.v1.json",
		"NATIVE_ACCOUNT_CREATE_VECTORS": "native-account-create-vectors.v1.json",
		"NEGATIVE_TESTS": "negative-tests-v2.json",
		"SENDKEY_VECTORS": "sendkey-vectors.json",
		"IDENTITY_VECTORS": "identity-native-keys-vectors.v1.json",
		"IDENTITY_CLEAR_G0B_VECTORS": "identity-clear-g0-plan-b-vectors.v1.json",
		"PGP_INTEROP_VECTORS": "pgp-native-interop-vectors.v1.json",
		"PASSCODE_TOKENS": "passcode-tokens.v1.json",
		"SHELL_RECORD_SHAPE_VECTORS": "shell-record-shape-and-kr04-write-vectors.v2.json",
		// The v1 file named by the tests' skip messages and headers (its digest is pinned by ShellRecordGateExceptionTests).
		"PGP_MIGRATION_VECTORS": "pgp-migration-vectors.v1.json",
	]

	/// The path of the vector for `env`, or nil when this build has no source for it. A present but wrong copy throws (a test failure).
	static func path(_ env: String) throws -> String? {
		let process = ProcessInfo.processInfo.environment
		if let p = process[env] ?? process["TEST_RUNNER_" + env], !p.isEmpty { return p }
		if let base = bundled[env] {
			let url = try XCTUnwrap(Bundle.module.url(forResource: base, withExtension: "json"), "bundled \(base).json")
			let data = try Data(contentsOf: url)
			let want = try XCTUnwrap(BundledVectorFile.registered[base], "a registered digest for \(base)")
			XCTAssertEqual(BundledVectorFile.digest(data), want, "\(base): the file differs from the registered digest")
			return url.path
		}
		guard let file = embedded[env] else { return nil }
		let entry = try XCTUnwrap(EmbeddedVectors.all.first { $0.file == file }, "an embedded entry for \(file)")
		let data = Data(entry.text.utf8)
		XCTAssertEqual(BundledVectorFile.digest(data), entry.sha256, "\(file): the embedded copy differs from its source digest (\(entry.provenance))")
		let folder = FileManager.default.temporaryDirectory.appendingPathComponent("beamio-batch4-vectors", isDirectory: true)
		try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
		let url = folder.appendingPathComponent(file)
		try data.write(to: url, options: .atomic)
		return url.path
	}
}
