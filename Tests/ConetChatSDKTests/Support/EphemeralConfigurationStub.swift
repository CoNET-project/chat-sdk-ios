import Foundation
import XCTest
@testable import ConetChatSDK

// Batch 4 part 2 (verbatim from FragmentWriteRoundTripTests.swift, top-level part).
extension URLSessionConfiguration {
	@objc class func fragmentStubEphemeralConfiguration() -> URLSessionConfiguration {
		let config = fragmentStubEphemeralConfiguration()
		config.protocolClasses = [StubChatBackend.self] + (config.protocolClasses ?? [])
		return config
	}
}

enum EphemeralConfigurationStub {
	private static var swapped = false

	static func install() {
		guard !swapped else { return }
		guard let original = class_getClassMethod(URLSessionConfiguration.self, NSSelectorFromString("ephemeralSessionConfiguration")),
		      let replacement = class_getClassMethod(URLSessionConfiguration.self, #selector(URLSessionConfiguration.fragmentStubEphemeralConfiguration))
		else { return }
		method_exchangeImplementations(original, replacement)
		swapped = true
	}

	static func remove() {
		guard swapped else { return }
		guard let original = class_getClassMethod(URLSessionConfiguration.self, NSSelectorFromString("ephemeralSessionConfiguration")),
		      let replacement = class_getClassMethod(URLSessionConfiguration.self, #selector(URLSessionConfiguration.fragmentStubEphemeralConfiguration))
		else { return }
		method_exchangeImplementations(original, replacement)
		swapped = false
	}
}
