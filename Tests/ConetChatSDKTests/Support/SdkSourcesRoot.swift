import Foundation

/// The root of the SDK `Sources` folder that the source-scan tests read (the folder that holds `ConetChatSDK/`).
///
/// `SDK_SOURCES_ROOT` (passed to the test host as `TEST_RUNNER_SDK_SOURCES_ROOT`) overrides it. The run driver sets it to a file-by-file copy of
/// `Sources/` outside `~/Downloads`: the test host cannot read the checkout under `~/Downloads` (sandbox denial, NSCocoaErrorDomain Code=257), and the
/// copy's git tree hash is checked against the checkout before the run. When the variable is unset, the default is the `Sources` folder of the checkout
/// that holds the calling test file, which is the previous behaviour. The scan itself is unchanged; only the root is resolved here.
enum SdkSourcesRoot {
	static func url(testFile: StaticString = #filePath) -> URL {
		if let p = ProcessInfo.processInfo.environment["SDK_SOURCES_ROOT"], !p.isEmpty {
			return URL(fileURLWithPath: p, isDirectory: true)
		}
		return URL(fileURLWithPath: "\(testFile)")
			.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
			.appendingPathComponent("Sources", isDirectory: true)
	}
}
