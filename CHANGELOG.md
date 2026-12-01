# Changelog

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
