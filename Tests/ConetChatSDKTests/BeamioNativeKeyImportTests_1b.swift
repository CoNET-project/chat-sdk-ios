import XCTest
@testable import ConetChatSDK

final class BeamioNativeKeyImportTestsIndependent: XCTestCase {
	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
	}

	/// In-memory store that counts its writes.
	final class InjectedStore: BeamioChatWalletKeyStoring {
		func enumerateKeyOwners() -> [String]? { Array(keys.keys) }
		var keys: [String: Data] = [:]
		var writes = 0
		func write(eoa: String, key: Data) -> Bool {
			writes += 1
			keys[eoa.lowercased()] = key
			return true
		}
		func read(eoa: String) -> Data? { keys[eoa.lowercased()] }
		func delete(eoa: String) { keys[eoa.lowercased()] = nil }
		func migrationMarkerExists(eoa: String) -> Bool { false }
		func setMigrationMarker(eoa: String) -> Bool { true }
	}

	private let keyHex = String(repeating: "11", count: 32)
	private let eoa = "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"

	override func tearDown() {
		NativeAccountPointerIsolation.end()
		super.tearDown()
	}

	// J395 退役：testImportsAKeyThatDerivesTheAccount。以私钥导入成功为前提；只有私钥的账户不再导入。
	// J395 退役：testAcceptsPrefixAndSurroundingWhitespace。以私钥导入成功为前提；只有私钥的账户不再导入。

	func testRejectsMalformedText() {
		let store = InjectedStore()
		for bad in ["", "zz", String(repeating: "1", count: 63), String(repeating: "g", count: 64), "0x"] {
			XCTAssertEqual(BeamioNativeKeyImport.importPrivateKey(text: bad, expectedEoa: eoa, store: store), .invalidFormat, bad)
		}
		XCTAssertTrue(store.keys.isEmpty)
	}

	func testRefusesAKeyThatDoesNotDeriveTheAccount() {
		let store = InjectedStore()
		let other = "0x1111111111111111111111111111111111111111"
		XCTAssertEqual(BeamioNativeKeyImport.importPrivateKey(text: keyHex, expectedEoa: other, store: store), .addressMismatch)
		XCTAssertTrue(store.keys.isEmpty, "nothing is written for a mismatched key")
	}

	// J395 退役：testNeverOverwritesAnExistingKey。以私钥导入成功后的已存在应答为前提。
	// 不覆盖的不变式由 testAPrivateKeyAloneIsNotImportedAndWritesNothing 覆盖（含已有记录的情形）。
	// J395 退役：testWriteFailureIsReported。以私钥导入的写入步骤为前提。
	// J395 退役：testFailedReadBackDeletesTheWrite。以私钥导入的写入与读回步骤为前提。

	func testWhitespaceInsideTheTextIsInvalidFormat() {
		let store = InjectedStore()
		let spaced = String(keyHex.prefix(30)) + " " + String(keyHex.dropFirst(30))
		XCTAssertEqual(BeamioNativeKeyImport.importPrivateKey(text: spaced, expectedEoa: eoa, store: store), .invalidFormat)
		XCTAssertTrue(store.keys.isEmpty)
	}

	func testZeroAndTheCurveOrderAreInvalidKey() {
		let store = InjectedStore()
		let zero = String(repeating: "0", count: 64)
		let order = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"
		XCTAssertEqual(BeamioNativeKeyImport.importPrivateKey(text: zero, expectedEoa: eoa, store: store), .invalidKey)
		XCTAssertEqual(BeamioNativeKeyImport.importPrivateKey(text: order, expectedEoa: eoa, store: store), .invalidKey)
		XCTAssertTrue(store.keys.isEmpty)
	}

	// J395 退役：testWithoutAnAccountTheKeyDerivesItsOwn。以私钥导入成功为前提；只有私钥的账户不再导入。

	/// J395（不再支持仅密钥账户）：只给私钥时不导入。经任一入口调用，都不写入，调用前后读回相等，应答既不是 imported 也不是 ok。
	/// 具体应答值不在此规定。
	func testAPrivateKeyAloneIsNotImportedAndWritesNothing() {
		for hasRecord in [false, true] {
			for viaReport in [false, true] {
				let store = InjectedStore()
				if hasRecord { store.keys[eoa] = Data(repeating: 0x22, count: 32) }
				let before = store.read(eoa: eoa)
				let outcome = viaReport
					? BeamioNativeKeyImport.importPrivateKeyReport(text: keyHex, expectedEoa: eoa, store: store).outcome
					: BeamioNativeKeyImport.importPrivateKey(text: keyHex, expectedEoa: eoa, store: store)
				let label = "hasRecord=\(hasRecord) viaReport=\(viaReport)"
				XCTAssertNotEqual(outcome, .imported, label)
				XCTAssertNotEqual(outcome.code, "ok", label)
				XCTAssertEqual(store.read(eoa: eoa), before, "\(label): the record is the same before and after")
				XCTAssertEqual(store.writes, 0, "\(label): nothing is written")
			}
		}
	}

	func testTheCancelledResultHasItsCodeAndNoMessage() {
		XCTAssertEqual(BeamioNativeKeyImport.Outcome.cancelled.code, "cancelled")
		XCTAssertNil(BeamioNativeKeyImport.userMessage(for: .cancelled))
	}
}
