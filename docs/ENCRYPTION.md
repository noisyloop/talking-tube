# Encryption

## Can we use Signal's encryption?

**Yes, the protocol. Not the library.**

### The Signal *protocol*: yes, and that's what this does

Signal publishes its specifications openly (X3DH, PQXDH, Double Ratchet,
Sesame, XEdDSA), and anyone may implement them. Shadow already did this in
Rust; Talking Tube ports that code into `tt-crypto` for DMs.

### `libsignal` (Signal's own Rust code): not used

* **License.** It's AGPL-3.0. Talking Tube is MIT. Linking it would make the
  whole program AGPL.
* **Not a public library.** It isn't on crates.io, Signal says it doesn't
  support outside use, and the API changes without notice.
* **Tied to Signal's service**: phone-number accounts, Signal's servers,
  their sealed-sender certificates.

### Other options

| Option | What it gives | License | Notes |
|---|---|---|---|
| **Shadow's code, ported** (used) | X3DH + Double Ratchet, since upgraded to PQXDH | MIT (yours) | Readable; not audited |
| `vodozemac` (Matrix) | Olm (Double Ratchet) + Megolm (sender keys) | Apache-2.0 | Audited; not Signal-wire-compatible |
| `openmls` | MLS (RFC 9420) | MIT | For big channels later |

## What's implemented

| Piece | Where | Notes |
|---|---|---|
| Identity | `identity.rs` | Ed25519 identity, X25519 DH key signed by it |
| PQXDH | `pqxdh.rs` | 3 or 4 DHs plus ML-KEM-1024, HKDF; AD binds both identities |
| Double Ratchet | `ratchet.rs` | Out-of-order delivery, skipped-key cap; message keys mix in SPQR ("Triple Ratchet") |
| SPQR | `spqr.rs` | Post-quantum ratchet: ML-KEM-768 epochs, sent in 256-byte chunks |
| DM sessions | `session.rs` | Prekey messages until the first reply; several sessions per peer to survive both sides starting at once |
| Sender keys | `sender_keys.rs` | Per-sender chain + Ed25519 signature, generations |
| Padding | `padding.rs` | Plaintext padded to 256-byte blocks |
| Safety numbers | `safety.rs` | 60 digits from SHA-512 of both keys |

Primitives: X25519, ML-KEM-1024 and ML-KEM-768 (FIPS 203, RustCrypto `ml-kem`), Ed25519
(strict verification), HKDF-SHA256, HMAC-SHA256, AES-256-GCM.

### PQXDH: the post-quantum handshake

Follows [Signal's PQXDH spec](https://signal.org/docs/specifications/pqxdh/).
Bob's prekey bundle now also carries a signed **ML-KEM-1024 prekey**. Alice
encapsulates to it, gets a shared secret `SS` and a ciphertext `CT`, and
feeds `SS` into the same HKDF as the X25519 outputs:

```text
SK = HKDF(F || DH1 || DH2 || DH3 [|| DH4] || SS)
```

`CT` travels in every prekey message until Bob replies, and Bob decapsulates
it to get `SS`.

* **What it protects against:** "harvest now, decrypt later". Someone who
  records today's traffic and later gets a quantum computer can recover the
  X25519 secrets, but not `SS`, so they still can't derive `SK` or any message key.
* **What it doesn't:** authentication still rests on X25519/Ed25519, so it
  doesn't stop an attacker who has a quantum computer *during* the handshake.
  And on its own it can't *heal*: see SPQR below.
* **KEM prekeys come in two kinds,** both signed by the device key: one-time
  keys (deleted after their first successful use) and a **last-resort** key
  the relay hands out when the one-time ones run out. All KEM prekey ids come
  from one counter, so the two kinds never share an id.
* **ML-KEM-1024, not 768,** to match the spec and Signal. Public key and
  ciphertext are 1568 bytes each. That's why the client uploads 25 one-time
  KEM prekeys at a time instead of 50, and the relay keeps at most 200.
* **Signatures are domain-separated.** KEM prekeys are signed under their own
  label, which names the KEM, so a signature on an X25519 prekey can't be
  passed off as one on a KEM key, or the other way around. The spec requires this.
* **Downgrade:** the bundle *must* contain a KEM prekey. There's no fallback
  to plain X3DH, so a malicious relay can't strip it.
* **One addition to the spec:** the HKDF `info` also includes
  `SHA-256(PQPK || CT)`. That way the session key is tied to the exact KEM
  key and ciphertext without relying on ML-KEM's binding properties, which
  the published analyses of PQXDH flagged as subtle.
* **Implicit rejection:** a tampered `CT` doesn't fail decapsulation. It
  produces an unrelated secret, and the first AEAD decryption fails instead,
  before any one-time prekey is deleted.
* **ML-KEM private keys** are stored as their 64-byte FIPS 203 seed, not the
  3168-byte expanded form.
* **Upgrading:** an old `store.json` gets KEM prekeys when it's loaded. An
  old client and a new one can't start sessions with each other: the frames
  and bundles changed. Sessions that already exist keep working.

### SPQR: the post-quantum ratchet

After PQXDH, every key in the session descends from `SK`, which a quantum
attacker who only recorded traffic can't get. So PQXDH alone already keeps
a passive recorder out. What's missing is **healing**. Suppose the attacker
gets hold of the session state once, for example from a stolen phone or a
copied `store.json`. The Double Ratchet normally locks them out again after
the next round trip, because each turn mixes in a fresh X25519 secret. But
X25519 secrets can be computed from public keys with a quantum computer, so
against that attacker the lock-out never happens.

SPQR (`spqr.rs`, after [Signal's SPQR](https://signal.org/docs/specifications/spqr/))
runs a third ratchet beside the Double Ratchet:

* It moves in **epochs**. In each one, one side makes a fresh ML-KEM-768 key
  pair and sends `ek`, and the other encapsulates to it and sends `ct`. The
  shared secret, plus a hash of `ek || ct`, goes into the next epoch's secret.
  The two sides take turns making the key pair.
* Each epoch secret gives one hash chain per direction, stepped per message
  and indexed by `(epoch, n)` in the header, so late and reordered messages work.
* **Every message key mixes both ratchets** (Signal's "Triple Ratchet"):
  `mk = HKDF(mk_double_ratchet || mk_spqr)`. To read a message, an attacker
  needs both halves.
* **Sparse.** `ek` is 1184 bytes and `ct` is 1088, so they're sent in 256-byte
  chunks, one per message, repeated round-robin until the other side has all
  of them. An epoch takes about ten round trips of conversation. A message
  grows by about 350 bytes of JSON at most.
* **Nobody sends in an epoch the other side can't compute yet.** The side
  that sent `ek` moves on as soon as it decapsulates. The side that sent `ct`
  keeps using the old epoch until a message arrives in the new one, which is
  the acknowledgement.
* Chunks are only taken from messages that decrypted, and the SPQR header is
  part of the authenticated data, so chunks can't be injected or altered.

What it buys: an attacker who steals the state once is locked out after the
next epoch that uses fresh randomness they never saw, even with a quantum
computer (tested in `stolen_state_stops_working_after_new_epochs`). Until
then they can read along, just as with the classical ratchet.

Simplifications compared with Signal's SPQR:
* **Plain repetition instead of erasure codes.** Lost messages delay an
  epoch by a few messages instead of hardly at all.
* **No incremental ML-KEM.** Signal sends the key's header first so the
  other side can start encapsulating early. We wait for the whole `ek`.
* **Both sides need traffic.** If only one side talks, the epoch doesn't
  change (the classical ratchet has the same limitation).
* **Channels aren't covered.** Sender keys are delivered over these DM
  sessions, so they get the post-quantum handshake, but a sender-key chain
  itself doesn't heal: it only changes when the sender rotates it (for
  example, when someone leaves).

Upgrading: DM sessions from before SPQR are dropped when the store loads.
The next DM to that person starts a new session automatically.

### Fixes over Shadow's version

* **Transactional decrypt.** Shadow's ratchet advanced its state before
  checking the AEAD tag, so one forged message could knock a session out of
  sync. Now decryption works on a copy and only saves it on success. Tested
  in `forged_message_does_not_break_the_session`.
* **Identity binding.** Shadow published the X25519 identity key unsigned.
  Now it's signed by the Ed25519 key (`IdentityCert`), and the relay and
  peers check that.
* **Session AD.** Every DM authenticates both identities as associated data.
* **One-time prekeys** are deleted only after the first message authenticates.
* **Low-order points** are rejected (`was_contributory`).
* **KDF_CK constants** match the spec (message key 0x01, chain key 0x02).

## Groups: sender keys

Each member has one sender key per community. On join it goes to everyone
over DMs; on leave/kick/ban **everyone** makes a new generation and sends it
to the remaining members. Each message is encrypted once and signed with
the sender's per-key Ed25519 key, so members can't forge each other (they
all know each other's chain keys; only the sender has the signing key).

Trade-offs, compared with the pairwise ratchet:
* No break-in recovery: a stolen chain key reads that sender's later
  messages until the next rotation.
* Rotation on every removal costs one DM per member per member: O(n²).
* MLS fixes both. The relay's per-community ordering is what MLS needs, so
  it can be added as another backend.

## Logging in

The relay sends `Challenge { relay, nonce }`. The client refuses unless
`relay` matches the URL it dialed, then signs
`"tt-relay-auth-v2" || len(url) || url || nonce` with its device key. Binding
the URL stops a malicious relay from forwarding another relay's challenge
and logging in there as you.

## What the relay sees

It can't read anything, but it sees metadata:
* device keys, IP addresses, when each device is online,
* who DMs whom, and when,
* which devices subscribe to which community ID, and who posts there when,
* padded sizes and each payload's deletion time.

It doesn't see message text, names, channel IDs, member lists or roles.

## Not done yet

* **SPQR's extras:** erasure-coded chunks and incremental ML-KEM (see above).
* **Healing for channels.** Periodic sender-key rotation, or MLS, so a stolen
  sender key stops working without waiting for someone to leave.
* **Sealed sender** for DMs, so the relay doesn't learn the sender (Shadow has it).
* **Header encryption** in the Double Ratchet.
* **Signed prekey rotation.** One signed prekey is used forever right now.
* **Zeroizing** secret keys in memory, and an encrypted store on disk.
* An **audit**. None of this has been reviewed by anyone else.
