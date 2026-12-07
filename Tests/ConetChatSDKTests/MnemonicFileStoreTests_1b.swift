import Foundation
import XCTest
@testable import ConetChatSDK

/// The mnemonic set store as files (SPEC-v5 section 8.1). Synthetic phrases and envelopes only. No reader uses this store yet.
final class MnemonicFileStoreTests_1b: XCTestCase {
	private let eoaA = "0xd49251e1e9f4d4d5bac808861fa4ce23053c986f"
	private let phraseA = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	private let phraseB = "legal winner thank year wave sausage worth useful legal winner thank yellow"
	private var dir: URL!
	private var store: BeamioMnemonicFileStore!

	override func setUp() {
		super.setUp()
		dir = FileManager.default.temporaryDirectory.appendingPathComponent("mnemonic-file-store-\(UUID().uuidString)", isDirectory: true)
		store = BeamioMnemonicFileStore(dir: dir)
	}

	override func tearDown() {
		try? FileManager.default.removeItem(at: dir)
		super.tearDown()
	}

	private func names() -> [String] {
		((try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []).sorted()
	}

	private func text(_ name: String) -> String? {
		guard let data = try? Data(contentsOf: dir.appendingPathComponent(name)) else { return nil }
		return String(data: data, encoding: .utf8)
	}

	/// A V4-shaped envelope in `Envelope.canonical` form: sorted keys, no white space, slashes escaped (synthetic; the bytes are not opened here).
	private var v4Canonical: Data {
		Data(#"{"alg":"AES-256-GCM","ct":"Y2lwaGVydGV4dC8rPT0=","eoa":"\#(eoaA)","iv":"aXZpdml2aXZpdml2","kdf":"argon2id\/m=32768\/t=3\/p=1\/dkLen=32","mode":"passcode","salt":"c2FsdHNhbHRzYWx0c2FsdA==","v":4}"#.utf8)
	}

	// MARK: - Names and content (Android mnemonic_sets_v1)

	func testAPlainWriteUsesTheAndroidNamesAndPlainContent() {
		XCTAssertEqual(store.writePlain(eoa: eoaA, phrase: phraseA), .stored(eoa: eoaA, kind: .plain, version: 1))
		XCTAssertEqual(names(), ["current.v1", "set.\(eoaA).plain.1.v1"])
		XCTAssertEqual(text("set.\(eoaA).plain.1.v1"), phraseA, "PLAIN content is the phrase text")
		XCTAssertEqual(text("current.v1"), "\(eoaA)|plain|1", "the pointer is eoa|kind|version")
	}

	func testAV3WriteUsesTheV3NameAndStoresTheCanonicalBytesUnchanged() {
		XCTAssertEqual(store.writeCipher(eoa: eoaA, canonical: v4Canonical), .stored(eoa: eoaA, kind: .v3, version: 1))
		XCTAssertEqual(names(), ["current.v1", "set.\(eoaA).v3.1.v1"])
		XCTAssertEqual(text("set.\(eoaA).v3.1.v1"), String(decoding: v4Canonical, as: UTF8.self), "the file holds the canonical bytes as given")
		XCTAssertEqual(text("current.v1"), "\(eoaA)|v3|1")
	}

	func testAKeyThatCannotNameAFileIsRefusedAndNothingIsWritten() {
		XCTAssertEqual(store.writePlain(eoa: "0xnot-an-address", phrase: phraseA), .refused)
		XCTAssertEqual(store.writeCipher(eoa: "0x" + String(repeating: "z", count: 40), canonical: v4Canonical), .refused)
		XCTAssertFalse(FileManager.default.fileExists(atPath: dir.path), "a refused key creates nothing")
	}

	// MARK: - Versions

	func testTheSamePhraseAgainAddsNoFileAndKeepsThePointer() {
		_ = store.writePlain(eoa: eoaA, phrase: phraseA)
		XCTAssertEqual(store.writePlain(eoa: eoaA, phrase: phraseA), .stored(eoa: eoaA, kind: .plain, version: 1))
		XCTAssertEqual(names(), ["current.v1", "set.\(eoaA).plain.1.v1"])
	}

	func testADifferentPhraseIsANewVersionAndTheOlderVersionStays() {
		_ = store.writePlain(eoa: eoaA, phrase: phraseA)
		XCTAssertEqual(store.writePlain(eoa: eoaA, phrase: phraseB), .stored(eoa: eoaA, kind: .plain, version: 2))
		XCTAssertEqual(text("set.\(eoaA).plain.1.v1"), phraseA, "the older version is never rewritten")
		XCTAssertEqual(text("current.v1"), "\(eoaA)|plain|2")
		XCTAssertEqual(store.writePlain(eoa: eoaA, phrase: phraseA), .stored(eoa: eoaA, kind: .plain, version: 1), "text of an older version moves the pointer back")
		XCTAssertEqual(names(), ["current.v1", "set.\(eoaA).plain.1.v1", "set.\(eoaA).plain.2.v1"], "no file is added for it")
	}

	func testAPlainAndAV3OfOneAccountKeepTheirOwnVersions() {
		_ = store.writePlain(eoa: eoaA, phrase: phraseA)
		_ = store.writeCipher(eoa: eoaA, canonical: v4Canonical)
		XCTAssertEqual(text("current.v1"), "\(eoaA)|v3|1")
		XCTAssertEqual(store.writePlain(eoa: eoaA, phrase: phraseA), .stored(eoa: eoaA, kind: .plain, version: 1))
		XCTAssertEqual(store.current(), .found(eoa: eoaA, kind: .plain, value: phraseA, version: 1))
		XCTAssertTrue(names().contains("set.\(eoaA).v3.1.v1"), "the v3 version stays")
	}

	// MARK: - Reading the current set

	func testCurrentIsAbsentWhenNothingIsStored() {
		XCTAssertEqual(store.current(), .absent)
	}

	func testSetFilesWithoutAPointerAreUnknownNotAbsent() throws {
		try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
		try Data(phraseA.utf8).write(to: dir.appendingPathComponent("set.\(eoaA).plain.1.v1"))
		XCTAssertEqual(store.current(), .unknown("pointer_missing"))
	}

	func testAnInvalidPointerIsUnknown() throws {
		try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
		try Data("garbage".utf8).write(to: dir.appendingPathComponent("current.v1"))
		XCTAssertEqual(store.current(), .unknown("pointer_invalid"))
	}

	func testAPointerNamingAMissingSetIsUnknown() throws {
		try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
		try Data("\(eoaA)|plain|3".utf8).write(to: dir.appendingPathComponent("current.v1"))
		XCTAssertEqual(store.current(), .unknown("set_missing"))
	}

	// MARK: - identity_cleared

	func testTheClearedMarkerHidesOlderSetsAndANewWriteReleasesIt() {
		_ = store.writePlain(eoa: eoaA, phrase: phraseA)
		XCTAssertTrue(store.markIdentityCleared())
		XCTAssertTrue(store.identityCleared())
		XCTAssertEqual(store.current(), .absent, "a set written before the clear is not re-adopted")
		XCTAssertEqual(store.writePlain(eoa: eoaA, phrase: phraseB), .stored(eoa: eoaA, kind: .plain, version: 2))
		XCTAssertFalse(store.identityCleared(), "a committed write releases the marker")
		XCTAssertEqual(store.current(), .found(eoa: eoaA, kind: .plain, value: phraseB, version: 2))
	}

	// MARK: - Protection and backup exclusion

	func testTheDirectoryAndTheFilesAreExcludedFromBackup() throws {
		_ = store.writePlain(eoa: eoaA, phrase: phraseA)
		for url in [dir!, dir.appendingPathComponent("set.\(eoaA).plain.1.v1"), dir.appendingPathComponent("current.v1")] {
			let excluded = try url.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup
			XCTAssertEqual(excluded, true, "\(url.lastPathComponent) is excluded from backup")
		}
	}

	func testTheFilesCarryTheCompleteUntilFirstUserAuthenticationClass() throws {
		_ = store.writePlain(eoa: eoaA, phrase: phraseA)
		let probe = try FileManager.default.attributesOfItem(atPath: dir.appendingPathComponent("current.v1").path)[.protectionKey]
		// The simulator does not report a file protection class (the attribute reads nil there, with no error on the write). The class is checked on a device.
		if probe == nil { throw XCTSkip("the simulator reports no file protection class; the class is verified on a device, not here") }
		for name in ["set.\(eoaA).plain.1.v1", "current.v1"] {
			let attributes = try FileManager.default.attributesOfItem(atPath: dir.appendingPathComponent(name).path)
			XCTAssertEqual(attributes[.protectionKey] as? FileProtectionType, .completeUntilFirstUserAuthentication, name)
		}
	}
}
