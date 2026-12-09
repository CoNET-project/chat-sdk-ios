#!/bin/bash
# Runs the ConetChatSDK test scheme on an iOS Simulator.
# The test-only compiler flag (-D BEAMIO_TEST_HOOKS) is set here, so a run through this script compiles the test-only Sources blocks.
# Package.swift and Sources/ are not changed for the tests.
# Usage: SDK_TEST_DESTINATION='platform=iOS Simulator,id=<UDID>' SDK_TEST_DERIVED_DATA=<dir> scripts/run-sdk-ios-tests.sh [xcodebuild args...]
#   e.g. ... scripts/run-sdk-ios-tests.sh -only-testing:ConetChatSDKTests/SecurityRebindingVerificationTests test
# Pass build-for-testing or test as the last argument group; the script adds nothing else.
# Environment variables for the test host need the TEST_RUNNER_ prefix (xcodebuild strips it), e.g. TEST_RUNNER_GATE_STATE_VECTORS=<path>.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEST="${SDK_TEST_DESTINATION:?set SDK_TEST_DESTINATION to a simulator destination (platform=iOS Simulator,id=...)}"
DD="${SDK_TEST_DERIVED_DATA:?set SDK_TEST_DERIVED_DATA to a directory outside \$HOME/Downloads}"

case "$DD" in
	"$HOME/Downloads"|"$HOME/Downloads"/*)
		echo "refused: DerivedData must not be under \$HOME/Downloads (got: $DD)" >&2
		exit 2
		;;
esac

cd "$ROOT"
exec xcodebuild \
	-scheme ConetChatSDK \
	-destination "$DEST" \
	-derivedDataPath "$DD" \
	OTHER_SWIFT_FLAGS="-D BEAMIO_TEST_HOOKS -Xfrontend -enable-private-imports" \
	"$@"
