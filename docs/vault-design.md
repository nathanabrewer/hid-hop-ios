# HID-HOP vault, sync and recovery design

Status: design draft, 2026-11-08. Nothing here is implemented. Read this
alongside [FIDO2 implementation and security limits](fido2.md) and the
[shared core README](../shared/hidhop-core/README.md).

## 1. Goals and non-goals

Goals:

- Replace a password manager for one person across their own devices: store
  logins, fill them on iOS through AutoFill, and later type them through the
  dongle.
- Ciphertext only leaves the app. The vault and audit log live in the
  customer's own iCloud (CloudKit private database). We run no servers and hold
  no keys.
- The vault key can be unwrapped by any one of: an enrolled phone (Secure
  Enclave + Face ID), an enrolled HID-HOP dongle, or the recovery kit.
- An audit log of vault use that shows gaps and edits.
- Phase 1 ships phone-only. Adding a dongle later must not require
  re-encrypting or migrating the vault.

Non-goals for this design: sharing between people, family or team vaults,
browser extensions, a web client, and protecting a device that is already
compromised while it is unlocked.

Update 2026-11-09: family vaults and the browser extension are now in scope,
designed in [password-manager-v1.md](password-manager-v1.md), which also
re-orders the phases in §11.

## 2. Threat model

Assets: item plaintext (passwords, notes), the vault root key (VRK), the
recovery secret, the audit log's integrity, and metadata (which sites, how many
items, when used).

| Adversary | What they get | What this design does | What remains |
|---|---|---|---|
| **Lost or stolen phone, locked** | Device with SE key, local ciphertext cache | VRK unwrap requires the SE key under `.biometryCurrentSet`. No passcode fallback by default. Revoke from another device and rotate. | A thief who also knows the passcode can enrol their own face only by resetting Face ID, which invalidates our key. If we allow passcode fallback (open question), a known passcode unlocks the vault. |
| **Stolen phone, unlocked, in hand** | Live app session | Short session lock (default 5 min, immediately on background for reveal), Face ID before every reveal/copy/fill | Anything shown during the window is exposed. Not preventable. |
| **Lost dongle (today, plain flash)** | Dongle | Dongle unwrap needs physical touch, and should need an on-dongle PIN (open question). Without iCloud access the dongle alone yields nothing: the wrapped VRK lives in iCloud. | **Dongle + iCloud access = full vault** if no PIN. Key is in plaintext NVS. SWD or published nRF52 APPROTECT glitch attacks can extract it. Do not market today's dongle as a hardware vault. |
| **Lost dongle (Stick A, ATECC608B)** | Dongle | Wrap key cannot be extracted. Unwrap needs touch (+ PIN). | A PIN retry limit enforced by MCU firmware can still be bypassed by someone who can reflash or glitch the MCU (see §9). |
| **Stolen iCloud account** (phished Apple ID, family member with the password) | All CloudKit ciphertext, wrap records, audit log; iCloud Drive files including a recovery kit stored there | Everything is encrypted by the app. Default recovery needs kit **and** a memorized passphrase, run through Argon2id. Can delete or roll back data. | With a kit-only recovery (the owner's current setup) **iCloud compromise = vault compromise**. With kit + weak passphrase, offline guessing succeeds eventually. Deleting the whole zone is detectable only by devices that remember it. |
| **Malicious app on the same phone** | iOS sandbox boundary; shared system BLE bond; pasteboard | Keychain/SE keys bound to our access group. Dongle vault service requires an app-layer signature from our SE key, not just the LE bond (any app on the phone can use the system bond). Pasteboard copies are `localOnly` with 60 s expiry. Sensitive views hidden on screen capture. | A jailbroken or OS-level compromise defeats everything on that device. |
| **Network observer near the dongle** | BLE traffic | Vault traffic only on the LESC level-4 service plus an app-layer AEAD channel. The legacy HID command path (BLE encryption disabled today) must never carry credentials. | Typed passwords go to whatever computer the dongle is plugged into, by design. |
| **Apple** (insider, compelled, breached) | Ciphertext, record metadata (counts, sizes, timestamps, zone names). Without Advanced Data Protection: iCloud Drive contents, so a recovery kit stored there. Apple also controls iOS, the SE, Face ID and app distribution. | App-level encryption; random record names; padded ciphertext; recommend ADP. | Apple is trusted for the platform. A compelled malicious OS or re-signed binary defeats this design, and every other iOS password manager. Metadata is visible. |
| **Us (HID-HOP) compromised** | Signing keys for the app and firmware | No servers, no copies of keys, documented formats so data can be exported and read without us | A malicious app update can exfiltrate the vault at the next unlock. A malicious dongle firmware update can misuse dongle keys (and extract them from today's flash). The app is fully trusted by construction. Mitigations are process-level: protected signing keys, two-person release, published source and formats, signed firmware with anti-rollback on Stick A. |

Out of scope: physical coercion, a compromised computer receiving typed
passwords, and side channels on the phone.

## 3. Key hierarchy

### 3.1 Primitives

| Use | Algorithm | Notes |
|---|---|---|
| AEAD | **AES-256-GCM**, 96-bit random nonce, 128-bit tag | Hardware AES on Apple and ARMv8 Android; CryptoKit and RustCrypto `aes-gcm`. A fresh key per item write keeps nonce reuse risk negligible. GCM is not key-committing, so wraps include an explicit commitment (§3.4). |
| KDF | **HKDF-SHA256** (RFC 5869) | All `info` strings start `hidhop/vault/v1/`. |
| Key agreement | **P-256 ECDH**, ECIES-style | Same curve as the iOS Secure Enclave, Android StrongBox and the ATECC608B. |
| Signatures | **ECDSA P-256 / SHA-256** | Audit entries, roster, dongle events. |
| Password KDF | **Argon2id**, m = 256 MiB, t = 3, p = 1, 16-byte salt, 32-byte output | Runs in the main app only, never in the AutoFill extension (memory limit). Calibrate at setup to 1-2 s. Floor m = 128 MiB, t = 4 on 3 GB devices. Parameters are stored with the wrap, so they can be raised later. PBKDF2 is not used. If Argon2id were unavailable, the documented fallback would be PBKDF2-HMAC-SHA256 with 600,000 iterations. |
| Randomness | `SecRandomCopyBytes` (iOS), `getrandom` (Rust) | |

Format and crypto code lives in a new Rust crate, `hidhop-vault` (std, not
`no_std`), so iOS and Android produce byte-identical records. It uses RustCrypto
`aes-gcm`, `hkdf`, `sha2`, `p256`, `argon2`, `zeroize` and deterministic CBOR,
with test vectors in `fixtures/`. Swift keeps Secure Enclave, Keychain, Face ID
and CloudKit. Swift buffers cannot be guaranteed to zeroize; Rust-owned buffers
can.

### 3.2 Tree

```
VRK  (256-bit random, per vault, per epoch)
 ├─ K_itemwrap = HKDF(VRK, salt=vaultID, info="…/item-key-wrap")
 │     └─ IK (256-bit random, fresh on every item write) → encrypts item payload
 ├─ K_audit    = HKDF(VRK, salt=vaultID, info="…/audit")      → audit segments
 ├─ K_roster   = HKDF(VRK, salt=vaultID, info="…/roster-mac") → HMAC on roster
 ├─ K_history  = HKDF(VRK, salt=vaultID, info="…/epoch-history") → wraps older VRKs
 └─ K_commit   = HKDF(VRK, salt=vaultID, info="…/commit")     → key commitment

VRK is wrapped (ECIES) separately to each recipient public key:
   device SE key | dongle key | recovery key
```

The VRK is always random. It is never derived from a passphrase, a device or a
dongle. This keeps phase 1 compatible with dongles: a dongle is just one more
wrap record.

### 3.3 One wrap construction for every recipient

All three wrap kinds use the same ECIES construction, so any unlocked device can
wrap a new VRK to every recipient **without that recipient being present**. That
matters for rotation after revocation.

```
e  ← random P-256 key
Z  = ECDH(e, R_pub)                       // R = recipient
KEK = HKDF-SHA256(ikm=Z, salt=e_pub‖R_pub,
                  info="hidhop/vault/v1/wrap/" ‖ kind ‖ vaultID ‖ epoch)
C  = AES-256-GCM(KEK, nonce, VRK, aad=wrapHeader)
```

Unwrapping needs `ECDH(R_priv, e_pub)`, computed by the recipient's hardware:

| Recipient | Where R_priv lives | Unwrap gate |
|---|---|---|
| Device | `SecureEnclave.P256.KeyAgreement.PrivateKey`, access control `[.privateKeyUsage, .biometryCurrentSet]`, `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`, shared keychain group with the AutoFill extension | Face ID |
| Dongle | Today: P-256 scalar in NVS flash, derived from a new dedicated slot. Stick A: ATECC608B private-key slot, generated on chip | Physical touch (+ on-dongle PIN, open question) |
| Recovery | Not stored. Derived when needed: `seed = HKDF(ikm = RS ‖ Argon2id(passphrase, salt_r), info="…/recovery-p256")`, then scalar by rejection sampling (`counter` appended until 1 ≤ s < n) | Kit + passphrase |

`RS` is the 128-bit recovery secret printed in the kit, encoded as 26 Crockford
base32 characters plus a 2-character checksum, prefixed `HH1-`. In kit-only
mode (the owner's setup) the passphrase input is empty. The record notes the
mode, so the app warns about it.

Today's dongle must not reuse a FIDO2 slot root for vault unwrap. Add a vault key
that is domain-separated and enrolled separately, so erasing or rotating FIDO
credentials and vault access stay independent.

### 3.4 Key commitment and vault pinning

`VaultHeader.commit = HMAC-SHA256(K_commit, vaultID ‖ epoch)`. After unwrapping,
a device checks the commitment before using the VRK. Each device stores
`(vaultID, epoch, commit)` locally and only accepts a new epoch through a
rotation record authenticated by the previous epoch's `K_roster`. This blocks
**vault substitution**: someone with the iCloud account replacing the zone with
a vault they control, so the user saves new passwords into it.

### 3.5 Encrypted blob format

```
byte 0     format version (1)
byte 1     algorithm id (1 = AES-256-GCM)
bytes 2-5  key epoch (u32 LE)
bytes 6-17 nonce
rest       ciphertext ‖ tag
AAD = "hidhop/vault/v1" ‖ vaultID ‖ recordType ‖ recordName ‖ epoch ‖ schemaVersion
```

Item plaintext is deterministic CBOR, padded to the next 256-byte boundary
(1 KiB minimum) to blur size. Binding the AAD to `recordName` stops ciphertext
being moved between records.

## 4. CloudKit schema

One custom zone per vault (`v-<random 128-bit hex>`) in the private database.
Custom zones give atomic multi-record saves and change tokens. Use
`CKSyncEngine` (iOS 17+). Record names are random UUIDs, never derived from
content. Do not use CloudKit `encryptedValues` for our blobs. They add a second
key that Apple manages through iCloud Keychain, and a Keychain reset makes those
fields unreadable. That is a new way to lose data with little added protection.

| Record type | Cardinality | Fields (plaintext unless noted) | Mutability |
|---|---|---|---|
| `VaultHeader` | 1 | `vaultID`, `formatVersion`, `minReaderVersion`, `minWriterVersion`, `epoch`, `commit`, `recoveryPub`, `recoveryMode`, `argon2Params`, `salt_r` | CAS (`ifServerRecordUnchanged`) |
| `Roster` | 1 | blob: list of `{memberID, kind, pubKeyAgree, pubKeySign, name, addedAt, addedBy, status}` + `rosterVersion`; HMAC with `K_roster` | CAS |
| `KeyWrap` | 1 per recipient per epoch | `memberID`, `kind`, `epoch`, `e_pub`, `C`, `wrapHeader` | create-only; deleted on revocation |
| `EpochHistory` | 1 per epoch > 0 | blob: previous VRK under `K_history` of the new epoch | create-only |
| `Item` | 1 per item | `epoch`, `wrappedIK` (under `K_itemwrap`), `payload` blob, `schemaVersion`, `tombstone` | CAS + merge |
| `AuditSegment` | many | `chainID` (opaque), `firstSeq`, `lastSeq`, blob under `K_audit`, `segmentHash` | create-only |
| `AuditHead` | 1 per chain | `chainID`, `seq`, `hash`, signature | CAS, `seq` must increase |
| `EnrollRequest` | transient | `requestID`, new device public keys, `nonce`, `expiresAt` | deleted after use |

Encrypted item payload: `type`, `title`, `urls[]`, `username`, `password`,
`notes`, `totpSeed?`, `fieldClocks{field: HLC}`, `revision`, `modifiedBy`,
`passwordHistory[]` (last 10).

Metadata Apple still sees: the number of items and devices, approximate sizes,
modification times, and the audit cadence.

### 4.1 Conflict handling

- **Items**: on `serverRecordChanged`, decrypt both versions and merge per field
  by hybrid logical clock (HLC: wall-clock ms + counter + memberID tiebreak). If
  both sides changed `password`, the higher HLC wins and the other value goes
  into `passwordHistory`, with a "conflicting edit" badge. A password value is
  never silently dropped. Edit beats delete: a concurrent edit resurrects the
  item. Tombstones are kept for 90 days.
- **Header / Roster**: compare-and-swap with retry. Roster changes are
  monotonic: members are added, or marked revoked, and never removed from the
  list. Merging is a union, with "revoked" winning.
- **KeyWrap, AuditSegment, EpochHistory**: immutable, so no conflicts.
- **Rollback**: anyone with the iCloud account can replace an `Item` with an
  older valid ciphertext, for example an old password. Each device keeps a
  per-item `revision` high-water mark and flags regressions. A newly enrolled
  device has no history and cannot detect a rollback that happened before it
  joined. This is an accepted limit.
- **Quota**: CloudKit writes count against the customer's iCloud storage. When
  writes fail on quota, they queue locally and the app shows a persistent
  warning. Local data is never discarded.
- **Account change** (`CKAccountChanged`, different Apple ID): lock the vault,
  stop syncing, and keep the local cache separate. Never merge two accounts.

### 4.2 Local storage

The app and the AutoFill extension share an App Group SQLite database holding
the same encrypted blobs (file protection `complete`). It is never plaintext at
rest. A decrypted search index exists in memory only while unlocked. The
extension reads the local cache. It does not talk to CloudKit.

## 5. Device enrollment and revocation

### 5.1 Enrolment paths

New device B first generates two SE keys: key agreement (Face ID gated) and
audit signing (`.privateKeyUsage` only, so background logging works).

| Path | Steps | Binding against an attacker in iCloud |
|---|---|---|
| **Approve from device A** | B shows a QR code: `vaultID?`, `H(B_agreePub ‖ B_signPub)`, nonce. B posts an `EnrollRequest`. A scans the QR code, fetches the request, checks the hash, asks for Face ID, wraps VRK to B, adds B to the roster and logs `device.enroll`. | The QR code is the out-of-band channel. If B has no camera path, fall back to a 6-digit comparison code derived from the same hash. |
| **Dongle** | B pairs with the dongle (physical pairing window, as today), sends an app-signed unwrap request for the dongle's `KeyWrap`, the user touches the dongle (+ PIN), B gets the VRK, then wraps to itself and updates the roster. | Physical possession of the dongle. |
| **Recovery kit** | B enters RS (scan the kit's QR code or type it) and the passphrase, derives the recovery private key (Argon2id, main app), unwraps, wraps to itself, and logs `recovery.used`. All other devices show a prominent alert. | Knowledge of RS + passphrase. |

Every enrolment is logged. Every existing device shows a notification the next
time it syncs. That notice is the main way to detect an iCloud-plus-kit
attacker.

### 5.2 Revocation

From any unlocked device, mark the member `revoked` in the roster, then
**rotate**:

1. Generate VRK′ (epoch + 1), write `EpochHistory` (old VRK under VRK′).
2. Wrap VRK′ to every remaining member and to `recoveryPub`. ECIES makes this
   possible without the dongle or the kit being present.
3. Re-wrap every item's IK under `K_itemwrap′` and update `commit`, all in one
   atomic zone save, batched when there are more than 400 records.
4. Delete the revoked member's wraps and log `device.revoke` / `key.rotate`.

Honest limit: all of a customer's devices share one Apple ID, so a revoked
device can still **read CloudKit**. Revocation is cryptographic only. The
revoked device already holds the old VRK and every old IK, so it can read every
item as it was at revocation. Rotation protects **future edits only**, because
each write uses a fresh IK. The real remedy for a stolen device is changing the
passwords that matter, and the app should offer a "change these passwords"
checklist after revocation. Deleting a wrap record does not help against someone
who already copied it. Retiring a factor that may be compromised therefore
always requires rotation.

## 6. Recovery

### 6.1 Recovery kit

The kit is a PDF the customer saves or prints. It contains the vault ID, `RS` as
text and a QR code, the date, and instructions. It never contains the
passphrase.

- **Customer default**: kit + memorized passphrase. Passphrase strength is
  checked (zxcvbn score ≥ 3, or a generated 5-word phrase is offered). Setup
  recommends Advanced Data Protection and recommends keeping the kit outside the
  same iCloud (printed, or a different account).
- **Kit-only mode** (the owner's current setup): allowed, with an explicit
  warning that anyone who can read that iCloud Drive and CloudKit can open the
  vault. Without ADP, Apple can too.
- **Drills**: a memorized secret used only for recovery gets forgotten. The app
  asks for it every 30 days for the first 3 months, then every 6 months. The
  check is done locally against `recoveryPub`, offline. Failing a drill prompts
  a reset of the passphrase while a device still works.

### 6.2 Combinations

"Device" means any enrolled phone with working Face ID. "iCloud" means access to
the Apple ID that holds the zone.

| Device | Dongle | Kit | Passphrase | iCloud | Outcome |
|:-:|:-:|:-:|:-:|:-:|---|
| ✓ | any | any | any | ✓ | Normal. Re-enrol whatever is missing. Generate a new kit if the old one is lost or exposed (rotate). |
| ✗ (lost) | ✓ | any | any | ✓ | Recover via dongle onto a new phone. Revoke the lost phone. |
| ✗ | ✗ | ✓ | ✓ | ✓ | Recover via kit. Revoke the lost phone and dongle. |
| ✗ | ✗ | ✓ | ✗ | ✓ | **Lost.** Nobody, including us, can recover. (Kit-only mode: recovered.) |
| ✗ | ✗ | ✗ | ✓ | ✓ | **Lost.** RS has 128 bits and cannot be guessed. |
| ✓ | any | any | any | ✗ | The vault is readable from the device's local cache. Export a local encrypted backup, or move to a new Apple ID by creating a new zone from the cached data. |
| ✗ | any | any | any | ✗ | **Lost**, unless Apple account recovery restores the Apple ID. With ADP, Apple needs the customer's ADP recovery key or recovery contact. |
| Face ID reset (new face) | ✓ or kit | | | ✓ | The device key is invalidated (`biometryCurrentSet`). Re-enrol this device via dongle, kit or another device. |

Attacker combinations:

| Attacker holds | Result |
|---|---|
| iCloud only | Ciphertext only. Can delete data (detected) or roll back items (partly detected). |
| iCloud + kit (default mode) | Must guess the passphrase offline at about 1-2 s per guess per core (Argon2id 256 MiB). A 5-word phrase holds. A short dictionary word does not. |
| iCloud + kit (kit-only mode) | **Full compromise.** |
| iCloud + dongle (no dongle PIN) | **Full compromise.** |
| iCloud + dongle + PIN enforced on the dongle | Must guess the PIN within the retry limit. Today's firmware limit can be bypassed by extracting flash. |
| Unlocked phone in hand | Whatever the session exposes until auto-lock. |

Optional opt-in setting for later: require **phone AND dongle** for unlock, by
wrapping VRK under `HKDF(Z_device ‖ Z_dongle)` instead of separate wraps. It
narrows theft scenarios and makes losing either factor a recovery event.

## 7. Audit log

### 7.1 Structure

Each device and each dongle owns **one hash chain**. Concurrent appends from
several devices would fork a single global chain, so there is one chain per
member. On a phone, the app and the AutoFill extension share that device's
chain through the App Group SQLite database (`BEGIN IMMEDIATE` serializes
writers).

Entry (deterministic CBOR):

```
{ v: 1,
  chain: chainID (16 B),        seq: u64 (0,1,2,…),
  prev: SHA-256 of entry seq-1  (32 zero bytes at seq 0),
  hlc: {ms, counter},           type: u16,
  subject: itemID or memberID,  detail: {method, domain, dongleID, …},
  witness: [{chain, seq, hash}] // latest heads seen from other chains
}
hash = SHA-256("hidhop/audit/v1" ‖ cbor(entry))
sig  = ECDSA-P256(device audit key, hash)
```

Event types: `vault.unlock{method}`, `item.reveal`, `item.copy`,
`item.autofill{domain, app}`, `item.typed{dongleID}`, `item.create/edit/delete`,
`device.enroll/revoke`, `dongle.enroll/revoke`, `recovery.used`,
`recovery.rotated`, `key.rotate`, `export`, `settings.change`,
`dongle.assert` (mirrored from the dongle chain), `log.anomaly`.

**Write-ahead rule**: the entry is signed and committed locally **before** a
secret is revealed, copied, filled or sent to the dongle. If the local append
fails, the action fails.

Entries are grouped into `AuditSegment` records, up to 64 entries or 24 hours,
encrypted under `K_audit` of the current epoch. Old epochs stay readable through
`EpochHistory`. After each upload the device updates its signed `AuditHead`.

### 7.2 Dongle chain

The dongle keeps a ring buffer of FIDO2 assertion and vault-unwrap events in
flash: `{counter, bootCount, rpIdHash, slot, UP flag, op}`, chained the same way
and signed with a dongle audit key. The dongle has no clock. The phone stamps the
time it received the events and records them in a `dongle.assert` entry that
witnesses the dongle's head. The phone reads events over the vault GATT service
and acknowledges up to counter N, after which the dongle may reclaim them. A
full buffer before a sync shows up as a counter gap. The phone maps `rpIdHash`
to a site name only when the vault holds a matching URL.

### 7.3 Verification

Run on every sync and on demand ("Verify log"):

1. Each chain's signatures verify against the roster key that was valid at that
   `seq` (the roster records `addedAt` and `revokedAt` per member).
2. `seq` is contiguous from 0 and every `prev` matches.
3. `AuditHead.seq` ≥ the device's locally remembered head for that chain.
   Otherwise the tail was truncated or rolled back.
4. Every `witness` reference resolves to an existing entry with the same hash.
   If chain A references B@k while B's stored chain ends before k, B was
   truncated.
5. Dongle counters are contiguous across ingests.

Failures produce a `log.anomaly` entry and a visible banner. The app does not
attempt automatic repair.

### 7.4 Honest limits

- The log records use **through HID-HOP software and dongles**. Someone who has
  obtained the VRK and the ciphertext decrypts offline with no log entry. A
  compromised or modified client can skip logging. "Everything accessed is
  logged" overstates this (open question).
- The log detects deletion and editing. It does not prevent them. An iCloud
  attacker can delete the whole zone. Only devices that remember the old heads
  notice. A new device enrolled afterwards sees a clean, empty history.
- Entries from a stolen phone that never synced are not visible.
- Timestamps come from the devices. HLC order is reliable within a chain, and
  only approximate across chains.
- FIDO sign-ins with other authenticators or passkeys are not logged.

## 8. BLE vault service (phase 2)

This is a new GATT service following the `4100` key-slot model: LESC security
level 4, write-with-response only, no read-key opcode. Inside the LE link, the
app and the dongle run an app-layer channel:

- When the dongle is enrolled, the app registers its SE **app-auth public key**
  with the dongle. The registration requires a touch, and is stored in a list of
  up to 4 phones.
- Every request is `ECDSA(appAuthKey, opcode ‖ dongleNonce ‖ payload)`. Any app
  on the phone can reach the dongle through the shared system bond. Without this
  signature, a malicious app could request unwraps.
- `UNWRAP(e_pub, phoneEphemeralPub)`: after touch (+ PIN), the dongle computes
  `Z = ECDH(d, e_pub)` and returns it encrypted under
  `HKDF(ECDH(d_session, phoneEphemeral))`. The phone finishes HKDF and the AES
  unwrap.
- `TYPE_CREDENTIAL`: a multi-packet, lossless, AEAD-sealed delivery with an
  explicit length and a target-mode check. It replaces the legacy 64-byte
  keyboard-text command for secrets (see the README limits on truncation and
  UTF-8).
- `READ_AUDIT(fromCounter)` / `ACK_AUDIT(counter)`.

The dongle should **not** expose CTAP over BLE for this. Firmware deliberately
keeps FIDO USB-only. iOS's native security-key support covers NFC, USB and
Lightning, and support for the hmac-secret/PRF extension on external keys has
not been verified. CTAP 2.1 `hmac-secret` remains useful later for a desktop
client, as a fourth wrap kind (`fido-prf`) using the same KeyWrap record.

## 9. Today's dongle vs Stick A

| Aspect | nRF52840 dongle today | Stick A (ATECC608B) |
|---|---|---|
| Vault key storage | P-256 scalar in plaintext NVS. Logical erase only. Extractable via SWD or APPROTECT glitch | Private key generated in an SE slot, never readable |
| ECDH for unwrap | RustCrypto `p256` on the MCU | SE `ECDH` command. Output encrypted to the MCU with the IO protection key, so it is not in clear on the I²C bus |
| Audit signing | Flash key, firmware counter | SE P-256 key + SE monotonic counter (about 2 M increments, decades at normal use) |
| PIN retry limit | Firmware counter in flash, bypassable by extraction | Still MCU-enforced, unless the PIN is made the SE slot's authorization secret. That needs its own design. Do not claim tamper-proof PIN limits without it. |
| Genuine-device check | None (fido2.md: no attestation) | SE identity key + certificate from a manufacturing CA lets the app reject counterfeits. Needs an offline CA (open question). |
| Firmware trust | Unsigned updates possible | Signed boot/update with anti-rollback required. Otherwise malicious firmware can still *use* SE keys without a touch, though it cannot extract them. |
| Wrap format | ECIES P-256 | **Identical** |

Migration: enrol Stick A as a new dongle member, then revoke the plain-flash
dongle **with rotation**, because its key was extractable and its old wrap may
have been copied. No item re-encryption is needed beyond IK re-wrapping.

Recommendation: in customer builds, label plain-flash dongle wraps "development
security" and do not offer them by default.

## 10. Versioning and migration

- `formatVersion` per blob. `minReaderVersion` / `minWriterVersion` in the
  header. An app below `minWriterVersion` opens the vault **read-only** and asks
  for an update. Below `minReaderVersion`, it refuses to open.
- Schema changes inside the payload are additive CBOR keys, and unknown keys are
  preserved on rewrite. Records are migrated lazily when next written.
- Crypto changes (new AEAD or KDF): a new `algorithm id`, then rotation. Readers
  support all ids from the last two major versions.
- Argon2 parameters can be raised by re-deriving at the next successful recovery
  drill and replacing the recovery wrap. `recoveryPub` changes, so the change is
  written as a CAS on the header.
- Domain strings carry `v1`. Changing one is a format version bump with a
  migration path, never an edit in place (the same rule as the FIDO credential
  ID domains).
- Export: an encrypted file (same blob format, wrapped to a fresh export
  passphrase) and a plain CSV that requires an explicit warning. Both are
  logged.

## 11. Phased build plan

| Phase | Scope | Exit criteria |
|---|---|---|
| **0. Core** | `hidhop-vault` crate: blob format, ECIES wrap, HKDF tree, Argon2id, CBOR item model, audit entry hashing and verification, test vectors; Swift FFI | Vectors pass in Rust, Swift and Kotlin. Fuzzing of the parsers. An external review of the wrap construction is scheduled. |
| **1. Phone-only vault + AutoFill** (iOS 17+) | SE device wrap (Face ID), recovery kit + passphrase (kit-only mode as an option), CloudKit zone via CKSyncEngine, item CRUD, AutoFill Credential Provider extension for passwords (local cache, Face ID per fill, `item.autofill` logged before return), local audit chain + upload, import from 1Password/CSV. Roster, `KeyWrap.kind` and `recoveryPub` exist from day one, so the dongle is purely additive. | Fill works in Safari and apps. Recovery tested on a wiped phone. Log verification detects deleted segments in tests. |
| **1b. Multi-device** | QR enrolment, revocation + rotation, conflict merge, rollback flags | Two phones editing offline merge without losing a password. |
| **2. Dongle factor (today's hardware, dev label)** | Vault GATT service, app-auth keys, dongle wrap, dongle PIN, `TYPE_CREDENTIAL`, dongle audit ring + sync | Enrol/recover via dongle. A malicious-app test (second app using the bond) is refused. |
| **3. Stick A** | SE backend for vault/audit keys, IO protection key, attestation, signed firmware, migration from the plain-flash dongle | Plain-flash dongle retired with rotation. SE keys verified non-readable. |
| **4. Android** | Same core. StrongBox key agreement keys, Google Drive `appDataFolder` storage (no CKSyncEngine equivalent, so an append-only object log polled with the changes API), Android Autofill service | Interop vectors pass. An Android-only vault survives a reinstall + recovery. |
| **5. Later** | Passkeys in the credential provider, TOTP, CTAP 2.1 `hmac-secret` desktop wrap, optional phone-AND-dongle mode | — |

## 12. Risks

1. **The app is the security boundary.** A bug or malicious update in the app
   or the extension exposes everything. Crypto code must be small, in Rust, and
   reviewed by someone outside the project before customers store real
   passwords.
2. **Kit-only recovery in iCloud** turns any Apple ID compromise into a vault
   compromise.
3. **Today's dongle** gives possession-based access with extractable keys.
   Dongle + iCloud without a PIN is a full compromise.
4. **Revocation is weak** against a device that shares the Apple ID. Password
   rotation is the real fix.
5. **Audit claims** must match §7.4.
6. **Data loss** is likelier than theft for most customers: forgotten
   passphrases, a lost Apple ID, Face ID resets. Drills and multiple factors
   matter more than extra crypto.
7. **AutoFill identity store**: populating `ASCredentialIdentityStore` (for
   QuickType suggestions) gives domains and usernames to iOS outside our
   encryption.
8. **Novel code**: ECIES wrap, rosters and audit chains are well understood
   patterns, but this implementation is new and unaudited.

## 13. Open questions for the owner

1. **Your kit-only recovery in iCloud**: do you accept that iCloud compromise
   (and Apple, without ADP) equals vault compromise? The alternatives are adding
   a passphrase, or keeping the kit outside iCloud. Should ADP be required for
   kit-only mode?
2. **Passcode fallback** when Face ID fails: off (recommended, protects against
   passcode-observing thieves) or on (fewer lockouts)?
3. **Dongle PIN**: require an on-dongle PIN for unwrap? The recommendation is
   yes for enrolment and recovery, and no daily friction, since the phone
   handles daily unlock.
4. **Logging claim**: change the customer wording to "every access through
   HID-HOP apps and dongles is logged; missing or altered entries are
   detected"?
5. **QuickType suggestions** (`ASCredentialIdentityStore`): on by default,
   off, or opt-in?
6. **Minimum iOS 17** (CKSyncEngine, current credential-provider APIs): is that
   acceptable?
7. **Mixed iPhone + Android households**: one vault across both needs a store
   both can reach (CloudKit Web Services from Android, or Drive on iOS). Support
   it, or keep one vault per platform?
8. **Stick A attestation**: is running an offline manufacturing CA acceptable
   under "we run no servers"?
9. **Plain-flash dongle** in customer builds: hide it, or offer it with a
   "development security" label?
10. **Audit retention**: keep forever (it uses customer iCloud quota) or
    compact after N months into signed summaries? May customers delete the log
    (deletion would itself be logged and visible)?
11. **Rollback limit**: is per-device revision tracking (no protection for
    newly enrolled devices) acceptable, or do you want periodic signed vault
    snapshots so new devices can check against them?
12. **Phone-AND-dongle mode**: build it as an opt-in in phase 5, or not at
    all?
