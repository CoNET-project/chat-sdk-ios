/// Test-only mapping notes for the `pgp-bridge-command-vectors.v1.json` copy held in `EmbeddedVectors`.
/// They were kept as a comment beside the copy; they now live here so the copy stays byte-identical to the
/// registered file. The `mapsTo` references in the vector body (P-01, P-02 for the PWA event cases) are read
/// by the tests only and add no production path.
enum PgpBridgeVectorMapping {
	static let mapsToNote = "mapsTo references P-01 and P-02 (PWA event cases); test-only, no production path"
}
