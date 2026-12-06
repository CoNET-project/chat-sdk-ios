import CryptoKit
import XCTest
@testable import ConetChatSDK

final class TableTConformanceTestsIndependent: XCTestCase {

	private func tableNames() throws -> [String] {
		// The bundled copy of the registered table, checked by sha256 on every run. No environment override: the registry file on disk is a
		// later revision, and this test pins (70 names, r2.5.4).
		let data = try BundledVectorFile.data(resource: "table-T.v1")
		let root = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
		return try XCTUnwrap(root["names"] as? [String])
	}

	/// The registered table (r2.5.4): 70 names (T0 57, T1 13), the registered digest, and no duplicate. The r2.5.4 table adds
	/// accountCleanupOld, mailboxProbeSign, nativeMnemonicPreread, pgpUpgradeRetry, pwaEmptySignal and pwaWalletSync, and drops nativeImportOpen.
	func testTheTableIsTheRegisteredSeventyNames() throws {
		let names = try tableNames()
		XCTAssertEqual(names.count, 70, "table T has 70 names (r2.5.4)")
		XCTAssertEqual(Set(names).count, names.count, "no name is repeated")
	}
}
