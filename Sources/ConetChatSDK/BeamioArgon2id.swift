import CArgon2
import Foundation

/// Argon2id (version 0x13) over the vendored official reference implementation (Sources/CArgon2, pinned in PROVENANCE.md). The SDK has no Argon2 code of
/// its own. The derived bytes are the AES-256-GCM key of the mnemonic cipher v3 (m = 32 MiB, t = 3, p = 1, 32-byte output). The caller
/// wipes the password and the output after use. Run it on a background queue: m = 32 MiB takes about a tenth of a second or more.
enum BeamioArgon2id {
	enum Failure: Error, Equatable {
		/// The reference implementation refused the parameters (its error code).
		case refused(Int32)
	}

	static func derive(password: [UInt8], salt: [UInt8], memoryKiB: UInt32, iterations: UInt32, parallelism: UInt32, outputLength: Int) -> Result<[UInt8], Failure> {
		var out = [UInt8](repeating: 0, count: outputLength)
		let code: Int32 = out.withUnsafeMutableBytes { o in
			password.withUnsafeBytes { p in
				salt.withUnsafeBytes { s in
					argon2id_hash_raw(iterations, memoryKiB, parallelism, p.baseAddress, password.count, s.baseAddress, salt.count, o.baseAddress, outputLength)
				}
			}
		}
		guard code == 0 else {
			BeamioNativeWallet.wipe(&out)
			return .failure(.refused(code))
		}
		return .success(out)
	}

	/// The mnemonic cipher v3 parameters: m = 32768 KiB, t = 3, p = 1, 32 bytes.
	static func deriveV3Key(passcode: [UInt8], salt: [UInt8]) -> Result<[UInt8], Failure> {
		derive(password: passcode, salt: salt, memoryKiB: 32768, iterations: 3, parallelism: 1, outputLength: 32)
	}

}
