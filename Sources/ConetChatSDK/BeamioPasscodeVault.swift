import CommonCrypto
import CryptoKit
import Foundation

/// The passcode layer P: AES-256-GCM, 96-bit IV, 128-bit tag. The hardware layer is `BeamioPasscodeHardwareKeyStoring`.
public enum BeamioPasscodeWrap {
	public static func aadH(eoa: String) -> Data { Data("beamio-native-wallet-v1|h|\(eoa.lowercased())".utf8) }
	public static func aadP(eoa: String) -> Data { Data("beamio-native-wallet-v1|p|\(eoa.lowercased())|v1".utf8) }
	/// The mnemonic sealed in a passcode record (frozen protocol §7.1). Same on Android.
	public static func aadM(eoa: String) -> Data { Data("beamio-native-wallet-v1|m|\(eoa.lowercased())|v1".utf8) }

	public static func seal(_ plain: Data, key: SymmetricKey, aad: Data) throws -> Data {
		guard let combined = try AES.GCM.seal(plain, using: key, authenticating: aad).combined else {
			throw BeamioPasscodeError.wrapFailed
		}
		return combined
	}

	public static func open(_ combined: Data, key: SymmetricKey, aad: Data) throws -> Data {
		try AES.GCM.open(try AES.GCM.SealedBox(combined: combined), using: key, authenticating: aad)
	}
}

public enum BeamioPasscodeError: Error, Equatable {
	case wrapFailed
	case noRecord
	case wrongPasscode
	case recordInvalid
	case hardwareUnavailable
}

/// Retired (rule 6): nothing in the SDK calls this any more; kept only so that callers still compile. The page owns the retry count and the cooldown.
/// Backoff: consecutive failures f. f ≤ 4 no cooldown; 5: 30 s; 6: 60 s; 7: 300 s; 8: 900 s; 9 and more: 3600 s.
public enum BeamioPasscodeBackoff {
	public static func cooldownSeconds(consecutiveFailures f: Int) -> Int {
		switch f {
		case ...4: return 0
		case 5: return 30
		case 6: return 60
		case 7: return 300
		case 8: return 900
		default: return 3600
		}
	}
}

/// One wallet record per account on this device. `device` holds the bundle wrapped by H only;
/// `passcode` holds it wrapped by P around H. No passcode, no derived key and no plaintext key is in it.
/// The failure count is kept with the record (item 4).
public struct BeamioPasscodeRecord: Codable, Equatable {
	public var version: Int = 1
	public var mode: String
	public var salt: Data?
	public var blob: Data
	public var failures: Int = 0
	public var lastFailureAt: Double?
	/// The mnemonic sealed under the same P key as the key bundle, with the `|m|` AAD (frozen protocol §7.1). nil: no mnemonic in this record
	/// (a record written before the shell passcode protocol, or a device record).
	public var mnemonicBlob: Data?
}

/// A Keychain lookup distinguishes an absent account from a lookup failure. Callers must not use an access error as a missing record.
public enum BeamioPasscodeRecordRead: Equatable {
	case absent
	case present(Data)
	case unavailable
}

/// Where records are kept. Production: Keychain, ThisDeviceOnly (BeamioPasscodeKeychain.swift). Tests: memory.
public protocol BeamioPasscodeRecordStoring: AnyObject {
	func readRecord(eoa: String) -> Data?
	func readRecordState(eoa: String) -> BeamioPasscodeRecordRead
	func writeRecord(eoa: String, _ data: Data) -> Bool
	func deleteRecord(eoa: String)
	/// Whether any record of this store exists, for any account. A store that cannot enumerate answers true (fail closed).
	func hasAnyRecord() -> Bool
	/// The account names of every record of this store. nil: the store cannot list them (fail closed).
	func enumerateRecordOwners() -> [String]?
	/// The creation time of every record of this store (Y.163 第 5 項), from the attributes only. nil: the store cannot list them.
	func enumerateRecordCreations() -> [BeamioChatKeyCreation]?
}

extension BeamioPasscodeRecordStoring {
	/// Legacy test stores that only expose an optional answer cannot report an access error; production stores must override this method.
	public func readRecordState(eoa: String) -> BeamioPasscodeRecordRead {
		if let data = readRecord(eoa: eoa) { return .present(data) }
		return .absent
	}
	/// A store with no records of its own (a test store). The product store overrides it.
	public func hasAnyRecord() -> Bool { false }
	/// A store that cannot list its records answers nil (fail closed). The product store overrides it.
	public func enumerateRecordOwners() -> [String]? { nil }
	public func enumerateRecordCreations() -> [BeamioChatKeyCreation]? { nil }
}

/// The hardware layer H for an account. Production: a Secure Enclave P-256 key that wraps with ECIES, or the Keychain
/// fallback where no Secure Enclave exists (BeamioPasscodeKeychain.swift). The AAD is bound into the wrapped data.
public protocol BeamioPasscodeHardwareKeyStoring: AnyObject {
	/// True for a Secure Enclave key (non-exportable). False for the Keychain fallback, which does not have that property.
	var isSecureEnclave: Bool { get }
	func hasKey(eoa: String) -> Bool
	func createKey(eoa: String) -> Bool
	func wrap(_ plain: Data, eoa: String, aad: Data) throws -> Data
	func unwrap(_ blob: Data, eoa: String, aad: Data) throws -> Data
	func deleteKey(eoa: String)
	/// Whether H of this account exists: `absent` only when the lookup confirmed that there is none. A lookup that failed in any other way is
	/// `unknown` (a locked device, a busy Keychain): not "missing" (keep the data; frozen protocol §3.3).
	func keyState(eoa: String) -> BeamioPasscodeHardwareKeyState
}

public enum BeamioPasscodeHardwareKeyState: Equatable {
	case present
	case absent
	case unknown
}

extension BeamioPasscodeHardwareKeyStoring {
	/// A store that cannot tell a failed lookup from a missing key answers from `hasKey`.
	public func keyState(eoa: String) -> BeamioPasscodeHardwareKeyState { hasKey(eoa: eoa) ? .present : .absent }
}

/// Enable, change, disable and unlock on a record. The passcodes are byte arrays owned by the caller, who wipes them.
public final class BeamioPasscodeVault {
	public enum ProtectionState: Equatable {
		case absent
		case device
		case passcode
		case unavailable
	}
	public enum Outcome: Error, Equatable {
		case ok
		case policy(String)
		case wrong
		case backoff(Int)
		case noRecord
		case unavailable
		case failed
	}

	let records: BeamioPasscodeRecordStoring
	let hardware: BeamioPasscodeHardwareKeyStoring
	/// The staging records of the shell passcode writes (frozen protocol §9.1): a separate store, so that a staged record is never taken for
	/// another account's record when the owners are listed.
	let staging: BeamioPasscodeRecordStoring
	private let now: () -> Date

	public init(records: BeamioPasscodeRecordStoring, hardware: BeamioPasscodeHardwareKeyStoring,
	            staging: BeamioPasscodeRecordStoring = BeamioPasscodeKeychainRecords.staging,
	            now: @escaping () -> Date = { Date() }) {
		self.records = records
		self.hardware = hardware
		self.staging = staging
		self.now = now
	}

	/// `passcodeStatus`: whether a passcode is set. Lock state belongs to `BeamioPasscodeSession`.
	public func isSet(eoa: String) -> Bool {
		protectionState(eoa: eoa) == .passcode
	}

	/// The passcode-record read status; lookup failures stay unavailable rather than looking like no record.
	public func protectionState(eoa: String) -> ProtectionState {
		switch records.readRecordState(eoa: eoa.lowercased()) {
		case .absent: return .absent
		case .unavailable: return .unavailable
		case .present(let data):
			guard let record = try? JSONDecoder().decode(BeamioPasscodeRecord.self, from: data) else { return .unavailable }
			switch record.mode {
			case "device": return .device
			case "passcode": return .passcode
			default: return .unavailable
			}
		}
	}

	/// Kept for source compatibility only. rule 6: the SDK keeps no cooldown, so this is always 0 (an attempt may always be made;
	/// the page owns the retry count and the cooldown).
	public func cooldownLeft(eoa: String) -> Int {
		return 0
	}
}
