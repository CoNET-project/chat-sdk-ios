# Call-key vectors v3 (copied, unchanged)

- Source: beamio-UI commit `679144457c6066e6b1186855d63a60768a7cf7ef` (short `67914445`), branch `release/pwa-0.53.83-cand2-20261208`, file `src/services/vectors/firstContactChainTrust.v3.json`. Copied byte for byte with `cp` on 2026-12-08 (UTC). It is used only as the local basis for the full-suite run; before a formal build, re-pin to the pushed head of beamio-UI main.
- Previous copy (replaced by this one): beamio-UI branch `fix/fc74-deny-vector`, commit `b32685d0`, 54 cases, sha256 `0ffa356662c2c37e69347eed620d12633a0fec11efed58a3e282f8f9927841fe`.
- Previous source: the shared vector set of the call-key rule, source commit `0fe3e4aa1ef5a1cbcf8493e46cea01463f5b1cea` (sha256 `e0e8702a7a5fa1c45160fc522287cae0967570363e9d57f67fceccb83290c728`; FC-74 expected `pass_first_contact`, `send`). Superseded by the copy below.
- `firstContactChainTrust.v3.json`: 57 cases; sha256 `b8558b5f302d1799d6114873e39fa4144305426b2dc1de5875e1e254868026fe`. FC-74 expects `deny_mismatch`, `hold`, `firstPin` false. FC-75, FC-76 and FC-77 are the cases added in this copy.
- `callKeyVectorKeys.v3.json`: the named public keys the cases are built from (reference; not read by the test); sha256 `d95e4d4a6517b80db115b7bcce4d9b34959446d99078bbc94230ff43fe03b5c3`.
- The reference harness of the shared set (the PWA side) is not copied here.
- The v3 sha256 was computed with `shasum -a 256` on the source file and on this copy; the two values are equal. The shared set's `SHA256SUMS` was not compared.
- Do not edit these files. A new case is added in the test, not here.
