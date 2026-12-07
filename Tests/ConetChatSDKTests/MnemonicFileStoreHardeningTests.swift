import Foundation
import XCTest
@testable import ConetChatSDK

/// I2-1 hardening of the mnemonic file store (SPEC-v5 section 8.1; store rule 1): a marker that cannot be released fails the write, a pointer to a missing
/// version is unknown, a version written before its pointer leaves the set in use unchanged, and concurrent writers leave a readable set. Synthetic phrases only.
final class MnemonicFileStoreHardeningTests: XCTestCase {
	private let eoaA = "0xd49251e1e9f4d4d5bac808861fa4ce23053c986f"
	private let phraseA = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	private let phraseB = "legal winner thank year wave sausage worth useful legal winner thank yellow"
	private var dir: URL!
	private var store: BeamioMnemonicFileStore!

	override func setUp() {
		super.setUp()
		dir = FileManager.default.temporaryDirectory.appendingPathComponent("mnemonic-file-hardening-\(UUID().uuidString)", isDirectory: true)
		store = BeamioMnemonicFileStore(dir: dir)
	}

	override func tearDown() {
		try? FileManager.default.removeItem(at: dir)
		super.tearDown()
	}

	// MARK: - F1: a version written before its pointer does not change the set in use

	/// F1: a stop after a version file is written and before the pointer moves leaves the set in use as it was.
	func testF1AVersionFileWithoutItsPointerLeavesTheSetInUseUnchanged() throws {
		XCTAssertEqual(store.writePlain(eoa: eoaA, phrase: phraseA), .stored(eoa: eoaA, kind: .plain, version: 1))
		try phraseB.write(to: dir.appendingPathComponent("set.\(eoaA).plain.2.v1"), atomically: false, encoding: .utf8)
		XCTAssertEqual(store.current(), .found(eoa: eoaA, kind: .plain, value: phraseA, version: 1))
	}

	// MARK: - F2: a pointer to a missing version is unknown, never absent

	func testF2APointerToAMissingVersionIsUnknownNotAbsent() throws {
		XCTAssertEqual(store.writePlain(eoa: eoaA, phrase: phraseA), .stored(eoa: eoaA, kind: .plain, version: 1))
		try FileManager.default.removeItem(at: dir.appendingPathComponent("set.\(eoaA).plain.1.v1"))
		XCTAssertEqual(store.current(), .unknown("set_missing"))
		XCTAssertEqual(store.writePlain(eoa: eoaA, phrase: phraseA), .stored(eoa: eoaA, kind: .plain, version: 1), "a further write restores the set")
		XCTAssertEqual(store.current(), .found(eoa: eoaA, kind: .plain, value: phraseA, version: 1))
	}

	// MARK: - F3: a marker that cannot be released fails the write

	/// F3: the marker stays, because its immutable flag forbids the removal. The write answers storage_write, never stored, and the marker stays.
	/// (FileManager.removeItem removes a directory with its contents, so a non-empty directory is not a removal failure.)
	func testF3AMarkerThatCannotBeReleasedFailsTheWrite() throws {
		try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
		let marker = dir.appendingPathComponent(BeamioMnemonicFileStore.identityClearedName)
		try Data("cleared".utf8).write(to: marker)
		try FileManager.default.setAttributes([.immutable: true], ofItemAtPath: marker.path)
		defer { try? FileManager.default.setAttributes([.immutable: false], ofItemAtPath: marker.path) }
		XCTAssertEqual(store.writePlain(eoa: eoaA, phrase: phraseA), .failed("storage_write"))
		XCTAssertTrue(store.identityCleared(), "the marker that could not be released is still present")
	}

	// MARK: - F6: the pointer moves only after the version is in place (test seam)

	#if BEAMIO_TEST_HOOKS
	/// F6: when the new version is in place, the pointer still names the set in use. A pointer that moved first would name a version that is not there yet.
	/// The seam is internal and is set only here; the production store is built by `init(dir:)`, which leaves it nil.
	func testF6ThePointerDoesNotMoveBeforeTheVersionIsInPlace() {
		XCTAssertEqual(store.writePlain(eoa: eoaA, phrase: phraseA), .stored(eoa: eoaA, kind: .plain, version: 1))
		let log = SeamLog()
		let pointerURL = dir.appendingPathComponent(BeamioMnemonicFileStore.pointerName)
		let versionTwo = dir.appendingPathComponent("set.\(eoaA).plain.2.v1")
		let seamStore = BeamioMnemonicFileStore(dir: dir, seam: { step in
			log.steps.append((step, try? String(contentsOf: pointerURL, encoding: .utf8), FileManager.default.fileExists(atPath: versionTwo.path)))
		})
		XCTAssertEqual(seamStore.writePlain(eoa: eoaA, phrase: phraseB), .stored(eoa: eoaA, kind: .plain, version: 2))
		XCTAssertEqual(log.steps.count, 1, "the seam sees the version write once")
		XCTAssertEqual(log.steps.first?.step, .versionInPlace)
		XCTAssertEqual(log.steps.first?.pointer, "\(eoaA)|plain|1", "the pointer still names the set in use when the new version is in place")
		XCTAssertEqual(log.steps.first?.versionExists, true)
		XCTAssertEqual(store.current(), .found(eoa: eoaA, kind: .plain, value: phraseB, version: 2))
	}

	#endif

	// MARK: - F5: concurrent writers (supporting evidence only)

	/// F5: two writers of one account at the same time leave a pointer to a readable set whose text is one of the two.
	func testF5ConcurrentWritersLeaveAReadableSetInUse() {
		let texts = [phraseA, phraseB]
		DispatchQueue.concurrentPerform(iterations: texts.count) { index in
			_ = store.writePlain(eoa: eoaA, phrase: texts[index])
		}
		guard case .found(_, _, let value, _) = store.current() else { return XCTFail("the set in use is readable: \(store.current())") }
		XCTAssertTrue(texts.contains(value))
	}
}

#if BEAMIO_TEST_HOOKS
/// What the write seam saw, in order (F6). A reference box so the escaping seam can record into it.
private final class SeamLog {
	var steps: [(step: BeamioMnemonicFileStore.WriteStep, pointer: String?, versionExists: Bool)] = []
}
#endif
