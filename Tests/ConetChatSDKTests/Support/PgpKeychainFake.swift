import Foundation
@testable import ConetChatSDK

/// Batch 4 part 2, test target only. The PGP keychain's test memory (BeamioChatPgpKeychain.memory) is not in Sources. These helpers reach the
/// same records through the Security fake, where the product keeps them: the generic-password service of the PGP keychain, account -> value.
/// Used only by tests that run under SecurityFakeTestCase.
enum PgpKeychainFake {
	static let service = "com.beamio.beamio.chat-pgp"

	/// The PGP service items, account -> bytes (the account is the name the product stores under, e.g. a per-account key or a legacy name).
	static func values() -> [String: Data] {
		Dictionary(SecurityFakeStore.genericItems(service: service).map { ($0.key, $0.value) }, uniquingKeysWith: { first, _ in first })
	}

	/// Writes one text value under `account` (UTF-8), as the legacy layout stores it.
	static func set(_ account: String, _ value: String) {
		SecurityFakeStore.putGeneric(service: service, account: account, value: Data(value.utf8))
	}

	/// Writes raw bytes under `account`.
	static func setData(_ account: String, _ value: Data) {
		SecurityFakeStore.putGeneric(service: service, account: account, value: value)
	}

	/// The K service (the non-active workspace keys and the EOA index): the product reads its items from this service, not from `service`.
	static let kService = "com.beamio.beamio.chat-pgp-k"

	/// Writes a K item under `account` in the K service (the service the product enumerates for K records).
	static func setK(_ account: String, _ value: String) {
		SecurityFakeStore.putGeneric(service: kService, account: account, value: Data(value.utf8))
	}

	static func remove(_ account: String) {
		SecurityFakeStore.removeGeneric(service: service, account: account)
	}
}
