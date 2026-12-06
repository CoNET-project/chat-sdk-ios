import CryptoKit
import XCTest
@testable import ConetChatSDK


/// Native recovery-phrase import (P-MNEMONIC, spec): English list, no passphrase, m/44'/60'/0'/0/0, account 0.
///
/// Only public test phrases: the BIP-39 "abandon" phrases, the Hardhat "test … junk" phrase, and phrases built from all-zero
/// and all-0xFF entropy. The expected accounts and keys are ethers v6 `Wallet.fromPhrase` output (not from this code).
/// No user material. Phrases are never printed by these tests.
final class BeamioMnemonicImportTests: XCTestCase {
	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
	}

	/// Store with failure injection for the write and read-back paths.
	final class InjectedStore: BeamioChatWalletKeyStoring {
		func enumerateKeyOwners() -> [String]? { Array(keys.keys) }
		var keys: [String: Data] = [:]
		var failWrite = false
		var corruptReadBack = false
		var deletes = 0
		func write(eoa: String, key: Data) -> Bool {
			if failWrite { return false }
			keys[eoa.lowercased()] = key
			return true
		}
		func read(eoa: String) -> Data? {
			guard let k = keys[eoa.lowercased()] else { return nil }
			return corruptReadBack ? Data(repeating: 0xEE, count: k.count) : k
		}
		func delete(eoa: String) { deletes += 1; keys[eoa.lowercased()] = nil }
		func migrationMarkerExists(eoa: String) -> Bool { false }
		func setMigrationMarker(eoa: String) -> Bool { true }
	}

	private let twelveZero = wordPhrase("abandon", 12, then: "about")
	private let twelveZeroAccount = "0x9858effd232b4033e47d90003d41ec34ecaeda94"
	private let twelveZeroKey = "1ab42cc412b618bdea3a599e3c9bae199ebf030895b039e9db1e30dafb12b727"

	/// (phrase, lower-case account, private key hex). Reference: ethers v6 `Wallet.fromPhrase`, path m/44'/60'/0'/0/0.
	private var vectors: [(name: String, phrase: String, account: String, key: String)] {
		[
			("12 words, zero entropy", twelveZero, twelveZeroAccount, twelveZeroKey),
			("12 words, Hardhat test phrase", "test test test test test test test test test test test junk",
			 "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266",
			 "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"),
			("15 words, zero entropy", wordPhrase("abandon", 15, then: "address"),
			 "0x54be88525b024a20229fe7f6f62dc0884e4aaa0a",
			 "89fe6cf31a686f718017d664b08f75a51b706edc85edd6c67b1d2b56da628964"),
			("18 words, zero entropy", wordPhrase("abandon", 18, then: "agent"),
			 "0x197a1bee163923815ba58ead0f14b3fcd8c5926d",
			 "7baa95e968e65395b2b4cc341885bcfbc0d820571af180c65cc9c5019551c669"),
			("21 words, zero entropy", wordPhrase("abandon", 21, then: "admit"),
			 "0x15cc2210a0afbb1a2d80dd3d585aa94eba6c10e0",
			 "01a17b608fed85bf7a3ce6ffc0f8f9edd862bda09d1395eb0335edb336d9acae"),
			("24 words, zero entropy", wordPhrase("abandon", 24, then: "art"),
			 "0xf278cf59f82edcf871d630f28ecc8056f25c1cdb",
			 "1053fae1b3ac64f178bcc21026fd06a3f4544ec2f35338b001f02d1d8efa3d5f"),
			("12 words, 0xFF entropy", wordPhrase("zoo", 12, then: "wrong"),
			 "0xfc2077ca7f403cbeca41b1b0f62d91b5ea631b5e",
			 "7af65ba4dd53f23495dcb04995e96f47c243217fc279f10795871b725cd009ae"),
			("24 words, 0xFF entropy", wordPhrase("zoo", 24, then: "vote"),
			 "0x1959f5f4979c5cd87d5cb75c678c770515cb5e0e",
			 "105434ca932be16664cb5e44e5b006728577dd757440d068e6d15ef52c15a82f"),
		]
	}

	private func hex(_ bytes: [UInt8]) -> String { bytes.map { String(format: "%02x", $0) }.joined() }

	private func keyData(_ keyHex: String) -> Data {
		var out: [UInt8] = []
		var i = keyHex.startIndex
		while i < keyHex.endIndex {
			let j = keyHex.index(i, offsetBy: 2)
			out.append(UInt8(keyHex[i ..< j], radix: 16) ?? 0)
			i = j
		}
		return Data(out)
	}

	/// The derived key of a phrase, or the derivation result when it is not a key.
	private func derive(_ phrase: String) -> BeamioMnemonicDerivation.Derivation {
		BeamioMnemonicDerivation.derive(phrase: phrase)
	}

	private func expectInvalidMnemonic(_ phrase: String, _ note: String, file: StaticString = #filePath, line: UInt = #line) {
		guard case .invalidMnemonic = derive(phrase) else {
			return XCTFail("\(note): expected invalidMnemonic", file: file, line: line)
		}
	}

	override func tearDown() {
		NativeAccountPointerIsolation.end()
		super.tearDown()
	}

}
