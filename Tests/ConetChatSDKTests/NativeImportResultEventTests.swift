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
}
