# Changelog

## 0.2.14

- The caller key judgement of an inbound call keeps only a passing or a denying verdict, for the replay window of that call. An unconfirmed verdict is never kept. A judgement is one round per key: a request for the same key while it runs joins that round and reads the chain no more.
- A judgement reads the caller's chain record within one budget: 8 seconds for the reject preparation (two primary attempts and one backup, with a per-step cap of 3.5, 1.5 and 3.0 seconds), 11 seconds for the standard path, and 4 seconds for the accept recheck. The retries follow the primary-then-backup schedule; the backup is asked only after the primary phase.
- The first verdict is announced at once. An unconfirmed verdict closes the window on the shell without ringing; the cold pull and the accept entry each allow one recheck of an unconfirmed call. Only a deny ends the call stage; an unconfirmed call keeps it, so a passing recheck can still build the call.
- Offline pass: an incoming offer that was verified and admitted passes when both chain nodes fail with transport errors only, the whole schedule was used, and this device holds a valid `openpgp:` pin of 40 hex digits for the caller on chain 224422. The pass covers that call only, for the window of that call. Nothing is written and no pin is updated. It is not offered on the public cold-start entry.
- The public interface is unchanged. `BeamioConetChatProtocol.formalVersion` stays `0.2.3`, as in 0.2.13. `Package.swift` still uses `X19.xcframework.zip` of `v0.2.11`.

## 0.2.13 (tag `v0.2.13`)

- A media frame is one attempt whose budget is at most 1.0 second. Its timed-out (`uncertain`) failure is no verdict on the entry: over plain HTTP it writes no degrade and no pending mark, so it cannot count toward the global https-only rule; over https it takes a 2-second cooldown instead of the 120-second removal, and the entry stays in the warm and hot pools. A single attempt with a longer budget, and every other attempt, keep their rules, as do interception, redirect and not-sent results. The global https-only window is logged once per window with `os_log` at the default level, with counts only.
- The public interface is unchanged. `BeamioConetChatProtocol.formalVersion` stays `0.2.3`, as in 0.2.12. `Package.swift` still uses `X19.xcframework.zip` of `v0.2.11`.

## 0.2.12 (tag `v0.2.12`)

- A passcode standing is kept per account as `BeamioPasscodeStanding`: `confirmedNoPasscode`, `locked` or `unknown`. `BeamioPasscodeSession.persistedStanding(eoa:)` reports it, and `mayAcceptWithoutPage(eoa:)` is true only for `confirmedNoPasscode`. An absent vault no longer means "no passcode": an account without a readable confirmation is `unknown`. `locked` and `unknown` are never accepted without the page.
- The public API gains `BeamioPasscodeStanding` (with its three cases), `persistedStanding(eoa:)` and `mayAcceptWithoutPage(eoa:)`. These six symbols are listed in `scripts/public-api-allowlist.json`.
- `BeamioConetChatProtocol.formalVersion` stays `0.2.3`, as in 0.2.11. `Package.swift` still uses `X19.xcframework.zip` of `v0.2.11` (sha256 `e9680be3…`).

## 0.2.11 (tag `v0.2.11`)

- The X-19 framework is rebuilt with its DWARF kept (the build no longer strips with `-s -w`), so a crash in X-19 code can be symbolicated from a dSYM of the app. The framework is now a static library (`libX19.a` with `Headers/` and a module map, `LibraryPath` in `Info.plist`), so Xcode embeds no `X19.framework` and injects no stub into the app. Its artifact is `X19.xcframework.zip` of release `v0.2.11`, pinned by `scripts/x19/X19.artifact.lock` and `Package.swift`.
- The public interface is unchanged. `BeamioConetChatProtocol.formalVersion` stays `0.2.3`, as in 0.2.10.

## 0.2.10 (tag `v0.2.10`)

- A call offer, ringing, reject, timeout, end or accept that is authentic and well formed but past its expiry is confirmed to the mailbox, so the sender's copy is not delivered again. The call signal itself stays refused: nothing is stored and nothing reaches the page. A signal that is still valid, not yet valid, or not proven is not confirmed.
- `BeamioConetChatProtocol.formalVersion` stays `0.2.3`, as in 0.2.9.

## 0.2.9 (tag `v0.2.9`)

- `chatFileUpload` accepts `kind` "voice" for a voice message or a single audio file. A voice upload runs in its own lane of `ChatFileDocument`, with its own tickets, reqId set and engine, apart from PDF and video. Hello declares `chat.voiceUpload.v1` right after `chat.fileUpload.v1`; it is recognition only, not a command.
- `BeamioConetChatProtocol.formalVersion` stays `0.2.3`, as in 0.2.8.

## 0.2.8 (tag `v0.2.8`)

- A send starts each attempt while any of its time budget remains. A single media attempt with a budget under 1.5 seconds is sent, not refused before the first byte. The 1.5-second window still bounds the plain attempt of a send that may fall back to https.
- A plain-HTTP 2xx reply is judged by its body. A body whose first non-blank character is `<` is an interception, and may fall back to https once. Any other 2xx body is the node's answer, whatever its Content-Type: a JSON reply with `ok` false is a business answer, and a JSON or empty reply is delivered. Nodes answer with a `text/html` header and a JSON or empty body, so the header alone no longer triggers a fallback.
- `BeamioConetChatProtocol.formalVersion` stays `0.2.3`, as in 0.2.7.

## 0.2.7 (tag `v0.2.7`)

- Node selection tries plain HTTP to a public IPv4 entry first and falls back to https on its domain. A plain attempt that fails before the response header falls back within the call's time budget, so the https attempt always gets at least 1.5 seconds.
- An https response that redirects or returns an error status is refused without a fallback. A plain response that is not an event stream is treated as an interception and retried over https.
- A failed stream attempt no longer carries its response head or body into the next attempt.
- Warm-up probes run only while the SDK is active. A network path change clears stale node marks and warms again; the first path reading after start keeps the warm entries.
- The device roster is served from memory after the first read and refreshed by every roster write. An empty roster read is not kept, so the next read loads the roster again.
- Voice latency sampling restarts when the transport of a node changes.
- Inbound generation is announced on an idempotent init as well.
- `BeamioConetChatProtocol.formalVersion` stays `0.2.3`, as in 0.2.6.

## 0.2.6 (tag `v0.2.6`)

- Inbound chat lines are deduplicated per verified sender and `sendId`. A second arrival of the same pair is not stored or shown again, whatever its armor.
- The chat mailbox guard passes exactly one legal video or pdf chat attachment. Video and pdf MIME checks match what the PWA producer can emit (`video/` prefix, `application/pdf` or a `.pdf` name, case-sensitive prefix).
- `BeamioConetChatProtocol.formalVersion` stays `0.2.3`, as in 0.2.5.

## 0.2.5 (tag `v0.2.5`)

- Adds `chatFileUpload` for chat PDF and video (single file) uploads, declared in hello as `chat.fileUpload.v1`. The wire matches `chatImageUpload` plus a `kind` field that accepts only `pdf` or `video`. `ChatFileDocument` (`init`, `invalidate`) and `handleFileUpload` are public; the public API allowlist and freeze pins are updated to match.
- `BeamioConetChatProtocol.formalVersion` stays `0.2.3`. Aligning that constant with the tag series is still an open protocol decision.

## Voice V4 iOS SDK candidate (unreleased, 2026-12-02)

- The complete read-only contract fixture is refreshed (manifest SHA256 `40de227917770da59b59ee382ae18cb536ab71e5ad06db212126364c7dd41073`). `decodeRelayBlob` accepts the relay's SSE `B` frame only with the verified local session id, AES key and channel. It applies the GCM/AAD, header, direction, length and padding checks. Positive cases for all four channels pass, as do rejections for a wrong session id, key, channel, tag or length. The host must bind these arguments to the signed offer, or accept and apply the replay window after decoding.
- The complete read-only contract and vectors are replaced (manifest SHA256 `c7cbc8380c434aa9d7d6d674944ff5281c431e7a2f80a782dd0e11b94c9e4a0d`). `buildVerifiedAccept` signs the callee's two auth records, four channel-bound pay records and full accept through the account-scoped wallet signer. It checks the live host generation before and after each signature, then verifies the entire result against the original signed offer. `verifyReceivedAccept` checks the caller's original in-memory offer against the bridge copy and re-verifies all signatures, pay records and the live generation. The SDK exposes the offer signature text hash for `voiceV4AcceptReady`.
- The host still owns the wait ledger, generation rotation, one-time callback intent, protected chat delivery, four-channel HTTP/SSE readiness and terminal event. SDK hello alone does not prove the native run path is ready.
- The complete read-only Voice V4 fixture is synchronized (manifest SHA256 `760c1bb46d6206d0796bdd606365705cbf87e842c269b8803d2ba147f03b623c`). The generic ChatDaemon hello vector is restored to its own protocol baseline; the iOS V4 capability lists for each build configuration are checked against the authoritative platform vector.
- The external unlock phase stays closed to `load|input`; `awaiting_unlock` is an internal host wait state. The host/PWA path sends one `incomingCallUnlockShown` only after the matching `load` input is operable, never resends it for `input`, and never treats Shown as authorization. The SDK does not emit the UI event; its bind and authorize entries remain gated by the host's matching unlock ACK and resumed answer intent. A fixture test checks this handoff order.
- The media and shared media/control header replay gates use one 64-position window constant. `H-63` is included; `H-64`, duplicates and `0xffffffff` are rejected, with no 32-bit wrap comparison or advancement on invalid input. Boundary vectors exercise both gates.
- The signed control `at` window is now 60 seconds past and 5 seconds future, inclusive. The control gate accepts signed `ready`, applies one sequence per incoming channel, and makes authenticated `end` terminal exactly once. CVC2 decoding verifies locator, HMAC over locator plus blob, AES-GCM with `CVC2|locator` AAD, the big-endian 24-byte header, payload length, zero padding, media kind and channel direction before exposing payload. Sequence `0xffffffff` is rejected.
- `FrameSequence.admitDecodedControl` consumes a decoded control payload and commits its CVC2 header sequence together with the signed control sequence only after both pass. `admitDecodedMedia` shares the same per-channel header replay window; invalid signatures and duplicate headers leave both control and header state unchanged. The older body-only `admitControl` entry remains for compatibility and is not the complete entry.
- For an incoming call, the host calls native `bindIncomingCall` only after the answer intent, then waits for the PWA unlock ACK before authorizing and preparing an accept. The SDK's existing native bind/authorize methods do not replace the PWA UI unlock gate; callers must fail closed on unknown or failed unlock results.
- Added strict V4 offer, accept, pay and preconnection signal schemas; canonical EIP-191 signing and signer recovery; authenticated control replay checks; and decrypted CVC2 media sequence handling. The signed chat mailbox rejects V3, unknown voice names, media commands and oversized call signals. Production inbound voice is checked after outer envelope verification and before call handover or storage.
- Reused the four `BeamioVoiceEphemeral` entries. `Prepare` keeps the original key on duplicate sid, has a 10-second deadline, and cancels its own generation after timeout or `Forget`; `Forget` is idempotent. `TempSig` limits UTF-8 input to 4096 bytes, and `DecryptInner` returns `unknown_sid` after a key is gone. Inner encryption requires the authenticated temporary OpenPGP fingerprint; recipient key ID selects exactly one local temporary key. No private key is returned through the bridge.
- Added the frozen `voice-v4` vectors to the iOS test resources. The iOS V4 capability vector preserves all preexisting iOS capabilities in order and appends `voiceCallV4`; `hello` continues to read the running host app's installed version and build from `Bundle.main`. This candidate does not change a production service or ship a shell.

## 0.1.15 (tag `v0.1.15`)

- Production Sources hold 25 `#if BEAMIO_TEST_HOOKS` blocks in 13 files. The internal PGP keychain injection point `BeamioChatPgpKeychain.keyStore` is not behind an `#if`. Package.swift still excludes 191 test suites by name; the excluded suites are neither compiled nor run.
- Three-platform alignment: realtime inbound voice must pass `verifyOffer` before handover; failures are dropped silently. Offers with `callId == sessionId` are rejected. Codec strings that contain `\n` or `\r` are rejected. Hello drops `shell.chat.local-first.v1` and ships 20 capabilities. Shared admission vectors live in `offer-admission-shared.json` (sha256 `89ddd4cbacdd65d1f1a0cf4e752c0b8854062d48de653ddf9bf9445d22d28263`).
- Non-offer voice inbound admission matches Android/PWA — accept uses acceptShape (no recover); ringing/reject/timeout/end require PreconnectGuard plus pre-connect CallStage; failures drop the whole frame. CallControl observer kinds are unchanged.
- Control frames bind to the retained call (call protocol; Android parity). `BeamioVoiceV4CallStage` keeps outbound or `verifyOffer`-admitted inbound offers (cap 1000, expiry = offer `expiresAt`). Pure `BeamioVoiceV4InboundAdmission.admit` is shared by `handleInbound` and tests; ringing/reject/timeout/end without a live retained preconnect row are dropped. Outbound controls use `BeamioVoiceV4OutgoingGuard` (internal). `CallStage.clear()` runs on session reset, account isolate, and destroy (also clearIdentity). Accept stays shape-only in the SDK; host `verifyReceivedAccept` still owns recover. The shared Android vectors for this path have no published sha256 yet, so none is recorded here. Without a host `voiceV4MarkActive` call, post-connect chat `voice_end` is not dropped (`isPreconnect` stays true).
- Product stops Keychain passcode-layer writes. `BeamioPasscodeSession.vault` defaults to nil, so a leftover passcode record is not a lock, and `beginSupersede` / `endSupersede` neither copy nor delete it. `passcodeRun` answers `unknown_command`. Phrase and v3 `pwaWalletSync` stay. Hello still omits `wallet.passcode.v1`.
- The six passcode bridge commands (`passcodeProvision`, `passcodeUnlock`, `passcodeChange`, `passcodeDisable`, `nativeRepairProvide`, `passcodeStatus`) and `passcodeRun` answer `unknown_command`. Hello drops `wallet.passcode.v1` and ships 20 capabilities. Dead write paths are removed: the passcode runner, overlay and presenter, the shell passcode write and read functions, and the vault's enable, change, disable and unlock. `BeamioPasscodeVault` keeps only the read seam that injected tests use. A `pwaWalletSync` v3 envelope that the passcode does not open returns `unlock_failed`, writes nothing and does not replace the existing record; the plaintext sync and a correct passcode are unchanged. Old Keychain passcode records are neither read for use nor deleted by this path.
- The outgoing voice guard applies the text pattern only to a payload that does not parse as a JSON object (Android `malformedVoice`). A `voice_message_v1` bubble, top-level or nested, is sent. Accept, ringing, reject, timeout and voice_end compare the inner `from` with the recovered outer address without case (the outer address is EIP-55). A non-attach `init` clears the retained voice calls only when the previous account differs (Android parity); account isolation and destroy still clear them.
- The key store judges a key only from a mnemonic set (its phrase) or a v3 envelope held by the session. A published `walletKey` item alone, and any record of the retired passcode layer (a passcode record or a device record), are not key sources: the account reads as absent and the old items are neither read, moved nor deleted. The passcode layer is no longer written, and account cleanup no longer enumerates or deletes it or the H layer (`environment` passcode items are nil).
- A mnemonic pointer that cannot be read is unreadable, never absent (a second read that fails counts as the first). A damaged or unopenable v3 envelope is absent and its bytes are kept. Strict base64 of the voice guard is pinned by tests (MIME line wraps, the ASCII whitespace set, a BOM before base64 and non-decodable strings). No change to the PWA.
- Inbound call-control signals are read once from the signed `text` (strict base64, the same rule everywhere). The call signal that admission judges is the one handed to the call layer: the signal, its type, callId and sessionId come from that object, and a frame whose admission fails is dropped whole, with no hand-over and no pending record. Only end and timeout reach the call layer; ringing, accept, reject and offer do not.
- A valid plaintext wallet sync is accepted over a damaged plaintext mnemonic set. The damaged bytes are kept under a copy name that carries the owner account, so the owner lock applies to the copy; no existing copy is changed or deleted, and copies in the earlier name form are left as they are.
- Offer-admission failure codes are for SDK functions and tests only; they are not bridged and do not appear in shell-visible replies.
- Includes `wallet.credential.v1` (every iOS build). First identity checks local legacy PGP keys by EOA. A K item or scoped legacy key for another account cannot block a new account. An unscoped item from an earlier version participates only when its `recipientEoa` names the current account; an item without a proven owner is retained and never imported for that account. Inbound decryption continues to select the active key by session EOA.
- The call-signal path now keeps a leading BOM: before this change, a BOM before base64 did not stop a call signal from being handed over on iOS. Foundation's JSON parse dropped a leading U+FEFF of a string (value or key), and `String(data:encoding:)` dropped it from decoded base64, so a signed end or timeout with a leading BOM was handed over on iOS while Android keeps the frame as an ordinary line. The call-signal path now keeps the leading BOM of every string, decodes base64 strictly with the BOM kept, and reads only a string `text`. The call-signal judgement does not read `message`. The outer signature check still falls back to `message` when `text` is absent; this is a known difference, to be handled in the next version. The shared inbound pipeline vector (Android, 18 cases, sha256 78abdf81…) agrees case by case at the routing layer, after the outer signature check.

First identity in every build, aligned with the Android SDK 0.2.34. A host only has to update the SDK version: the
host's single RPC endpoint keeps working, and the SDK uses its own default node when the host gives none.

### Version numbers

- The Swift package is released by tag (`v0.1.x`). The protocol constant `BeamioConetChatProtocol.formalVersion` is a separate number: it stays `0.2.3`
  and is reported as `sdkVersion` in `hello`. The tag series and that constant are not aligned yet. This release does not change the constant
  (`HelloShippedListTests` and the hello vector depend on it); aligning them is a protocol decision that is still open.

### First identity (on in Release)

- Enabled in every build. There is no emergency switch and no quiet period.
- One CoNET public RPC node for the read: `https://rpc1.conet.network` (the node the Android SDK uses by default), unless the shell gives another.
  The node must answer with chain id 224422. An RPC error, a timeout, an empty or malformed answer, or another chain id is unknown and the run retries;
  it is never read as "not registered". The two-endpoint agreed read is not used by the first identity.
- The account registry tag check in `accountCreateRegister` also uses that one checked node at one fixed block. A missing second endpoint no longer
  returns `not_ready`; an RPC failure or invalid answer still returns `not_ready` and cannot mean an unoccupied tag.
- Every RPC in these reads has a unique request ID. Responses must echo that ID, declare JSON-RPC 2.0, and contain exactly one of `result` or `error`.
  Chain quantities, the pinned block response, and ABI strings and booleans are checked for shape, bounds and field consistency. An invalid answer
  remains unknown, so first identity retries without making or posting a key and an account name is not treated as free.
- The strict RPC data and standalone ABI string checks stay on chain read results. Shared decoding still accepts bare hex key material and strings
  inside larger ABI tuples; existing account binding and recovery reads verify the JSON-RPC version and response ID before decoding.
- The Beamio API origin defaults to `https://beamio.ca`.
- The chain already holds a registration for the account and the device does not hold that key: the backup is opened with the account key and checked
  against the chain key. Rotation is allowed only for an explicit missing backup, authenticated decryption failure, invalid recovered private key, or
  fingerprint/subkey mismatch. A generic decrypt error, unsupported format, unavailable parser, wallet key failure, or contradictory chain fields
  changes nothing and retries. The chain is read again before a recovery activation or rotation POST; a changed snapshot is re-evaluated.
- A candidate and its route are saved and read back before POST. Activation keeps a durable old-record snapshot and commit marker, and rolls back and
  verifies the old record after a failed write. Startup reconciles an incomplete activation before ordinary cleanup. Existing local keys, including
  keys without a route, are retained for historical ciphertext. An unknown original route remains pending until a verified repair contract exists.
- Pending identities use one versioned Keychain item. Existing Keychain items are updated in place; Add is used only after ItemNotFound. Terminal
  first-identity status waits per account for a reconnected event sink. Backup decoding accepts protocol ASCII whitespace and distinguishes format
  uncertainty from authenticated decryption failure for rotation decisions.
- A prepared identity whose private key was lost is not used: the chain is read first, and nothing is generated before that read.
- An unreadable local key is never overwritten.
- The passcode lock does not stop the run. An identity that exists (same key on the chain) is reconciled silently: no `registered`.

### Status events (`firstIdentityStatus`)

- `identity.first.status.v1` is declared in the shipped `hello` list, in every build.
- `registering` is sent only before the first step that makes or sends a key.
- `registered` and `failed` are terminal for the account in this process; nothing is reported for it afterwards. `failed` is only for a refused
  request (4xx but 409). A conflict is no longer a failure: it is recovered or rotated.
- `retry_later` for a step that did not finish. `identity_pending` is sent at most once per schedule: after three stuck windows (not ready, or submitted
  and not visible), after four minutes without an event, when the plan is used up, when the account is not unlocked (`awaiting_unlock`), and for a chain
  key this device does not hold.
- The reason whitelist adds `local_key_missing`, `local_key_unreadable`, `recovery_required`, `awaiting_unlock` and `rotated`.

### Known limits

- The registered shared vector `chat-daemon-vectors.v1.json` (sha256 `ce5fad63…`) lists 18 iOS names; the shipped list now has 19. The conformance test
  `HelloShippedListTests.testTheSharedVectorFileIsTheRegisteredOneAndItsIosListIsTheShippedList` fails until the spec publishes a new vector and its
  sha is registered. The vector file was not edited.
- Any local key that the chain shows as absent is retained (`record_unregistered`), including an unrouted key. A confirmed historical route repair
  needs a separate server contract; a newly chosen route is not treated as an already registered route.

## Unreleased (planned tag `v0.1.14`)

Behaviour changes in this line, for the hosts and shells that integrate the SDK.

### Mnemonic ownership

- The app owns the mnemonic. A plaintext mnemonic, a v3 passcode envelope, and an envelope with its passcode are each saved and become the current account, whatever the state of the current record (unreadable, half-written, or holding an older version).
- A request that carries both a plaintext and a passcode envelope is handled as the envelope only. The plaintext is not saved, not used, and not echoed.
- An identical record is not written again. A different record of the same name that is damaged or unreadable is written over; a damaged record is first kept beside the new one.
- Superseded plaintext copies and the cleanup of an old account are paused. Old records are kept and are not deleted.
- After a successful sync the SDK runs its existing warm-up.

### Trust and sequence

- The SDK trusts the request source (`trustedOrigin`). Format and address checks of the phrase, the envelope, the passcode, and the account named by the page are no longer refusals.
- A sequence number is information only. A request with an older or malformed sequence is accepted.

### Locks

- The preread answer does not depend on the storage lock. A locked store is read as it is; only an unknown snapshot is unknown.
- Chat commands and first-identity registration are not refused because a passcode lock is set. Operations that need a key still fail when no key is held.

### Known limits

- An envelope whose passcode does not open, or whose phrase derives another address, is saved and becomes current. No key is held for it.
- A copy of a damaged record may remain in the keychain until it is removed by a later release.
