import Foundation
import XCTest
@testable import ConetChatSDK

// Batch 4 part 2 (verbatim from IdentityVectorTests, the private extension made internal).
extension Data {
	/// Replaces every occurrence of `pattern` with `replacement`.
	func replacingAll(_ pattern: Data, with replacement: Data) -> Data {
		var out = Data()
		var index = startIndex
		while let found = range(of: pattern, in: index ..< endIndex) {
			out.append(self[index ..< found.lowerBound])
			out.append(replacement)
			index = found.upperBound
		}
		out.append(self[index ..< endIndex])
		return out
	}
}
