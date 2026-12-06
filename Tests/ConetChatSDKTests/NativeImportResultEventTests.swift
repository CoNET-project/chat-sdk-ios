import XCTest
@testable import ConetChatSDK

/// `nativeImportResult` (25.52Y.95 第 2 条, 25.52Y.97): the five wire codes, the eoa rule, and one result per opened page.
/// Synthetic key 0x11…11 only.
final class NativeImportResultEventTests: XCTestCase {
	override func setUp() {
		super.setUp()
		NativeAccountPointerIsolation.begin()
	}

	override func tearDown() {
		super.tearDown()
	}

	private let keyHex = String(repeating: "11", count: 32)
	private let eoa = "0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a"

	func testAnImportedKeyReportsItsDerivedAccountInLowerCase() {
		let store = BeamioNativeKeyImportTests.InjectedStore()
		let report = BeamioNativeKeyImport.importPrivateKeyReport(text: keyHex, expectedEoa: "", store: store)
		XCTAssertEqual(report.outcome, .imported)
		XCTAssertEqual(report.eoa, eoa)
	}

	func testAnExistingRecordReportsAlreadyExistsWithTheAccount() {
		let store = BeamioNativeKeyImportTests.InjectedStore()
		store.keys[eoa] = Data(repeating: 0x11, count: 32)
		let report = BeamioNativeKeyImport.importPrivateKeyReport(text: keyHex, expectedEoa: eoa, store: store)
		XCTAssertEqual(report.outcome, .alreadyPresent)
		XCTAssertEqual(report.eoa, eoa)
	}

	func testFailuresBeforeTheAccountIsKnownCarryNoEoa() {
		let store = BeamioNativeKeyImportTests.InjectedStore()
		XCTAssertEqual(BeamioNativeKeyImport.importPrivateKeyReport(text: "zz", expectedEoa: "", store: store),
		               .init(outcome: .invalidFormat, eoa: nil))
		let other = "0x" + String(repeating: "0", count: 40)
		let mismatch = BeamioNativeKeyImport.importPrivateKeyReport(text: keyHex, expectedEoa: other, store: store)
		XCTAssertEqual(mismatch.outcome, .addressMismatch)
		XCTAssertNil(mismatch.eoa)
		XCTAssertTrue(store.keys.isEmpty, "nothing is written by a refused import")
	}

	/// r2.5.18 第 59(6) 項: the page-result hooks belong to the removed import page, so they are deleted. The test asserts the removal.
	func testAnArmedPageSendsExactlyOneResult() {
		RemovedImportHostHooks.assertAbsent()
	}

	/// r2.5.18 第 59(6) 項: without an armed page there is no result hook to report to; the hooks are deleted, so the test asserts their absence.
	func testWithoutAnOpenedPageNothingIsSent() {
		RemovedImportHostHooks.assertAbsent()
	}

	func testAPageThatDidNotOpenArmsNothing() {
		var emitted: [[String: Any]] = []
		let emit: BeamioConetChatModule.WebEmit = { payload in
			emitted.append((payload["event"] as? [String: Any]) ?? payload)
		}
		BeamioConetChatModule.handleCommand(["type": "nativeImportOpen", "reqId": 78], emit: emit)
		RemovedImportHostHooks.assertAbsent()
		let drained = expectation(description: "main queue drained")
		DispatchQueue.main.async { drained.fulfill() }
		wait(for: [drained], timeout: 5)
		XCTAssertTrue(emitted.allSatisfy { $0["type"] as? String != "nativeImportResult" })
	}
}
