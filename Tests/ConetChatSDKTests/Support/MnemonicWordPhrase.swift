import CryptoKit
import XCTest
@testable import ConetChatSDK

/// `count` copies of `word`, the last one replaced by `last`: a test phrase built from a public word.
func wordPhrase(_ word: String, _ count: Int, then last: String) -> String {
	(Array(repeating: word, count: count - 1) + [last]).joined(separator: " ")
}
