# HID-HOP password manager: first release and family vaults

Status: design, 2026-11-09. Nothing here is implemented.

This document records the decisions that turn two earlier designs into one
first release, and adds what both left out: **sharing vaults with family**.
Read it with:

- [Vault, sync and recovery design](vault-design.md) (this repo): key
  hierarchy, CloudKit schema, enrolment, recovery, audit log. Referred to below
  as **VD**.
- [Password and code fill design](../../hid-hop-firmware/docs/password-fill-design.md)
  (`hid-hop-firmware`): field detection, origin matching, typing safety rules,
  keyboard layouts. Referred to below as **FD**.

Where this document and VD or FD disagree, this one is newer and wins.

## 1. Why now

The owner's browser password manager extension had to be turned off, so this
moves from "later" to "next". The aim is everyday use for the owner and the
family, with no new costs: an iPhone, the Apple developer account already in
use, iCloud, a HID-HOP dongle and Chrome.

## 2. Decisions (2026-11-09)

| # | Decision | Replaces |
|---|---|---|
| D1 | **The dongle types.** Every browser fill is typed by the dongle as a USB keyboard. The password never enters the extension or the page's JavaScript before it appears as keystrokes. DOM fill is not built. | FD §3.4 offered DOM fill as an option; FD open question 3 is answered: type only. |
| D2 | **One browser extension.** The Cryptnox card extension (`hid-hop-cryptnox-helper/extension/`) becomes *the* HID-HOP extension. Card passkeys, the dongle, and password fill are features of one extension with one native helper. | FD §3.3 planned a separate extension reaching the dongle over WebHID. |
| D3 | **Native messaging, not WebHID.** The extension already talks to a native helper (`com.hidhop.cryptnox`). The helper reaches the dongle over its existing USB serial port. No fifth USB interface, no browser device-picker prompt. | FD §3.3 recommendation (A first, C later) is reversed: C now, A not planned. |
| D4 | **Family sharing is in scope.** Shared vaults with other Apple IDs (section 4). | VD §1 listed sharing and family vaults as non-goals. |
| D5 | **Scope of the first release**: section 6. | VD §11 and FD §12 phase orders are re-sequenced there. |

`ykman` and other vendor-specific tools are out of scope everywhere. HID-HOP
speaks open standards under its own name and never presents itself as another
vendor's product.

## 3. The fill path, end to end

```
 Chrome page                       Mac                        Dongle                 iPhone
 ───────────                       ───                        ──────                 ──────
 content script ──(1) focus──▶ background ──(2)──▶ native helper ──(3) serial──▶ firmware ──(4) BLE──▶ app
                                                                                                   │ Face ID,
                                                                                                   │ pick item
 field still focused? ◀──(7) ready?── helper ◀──(6)── firmware ◀──(5) sealed secret ───────────────┘
 yes ──────────────────────────────────▶ helper ──▶ firmware: button pressed? ──▶ types into the field
 focus lost at any point ──abort──────▶ helper ──▶ firmware stops between keys, all keys up
```

1. **Detect.** The content script (all frames) classifies the focused field per
   FD §3.1, including the visibility checks against clickjacking. It sends only
   `{field_kind, form_shape}` to the background. It never sends values.
2. **Origin.** The background takes the origin from `sender.origin` and the
   frame's own URL, never from the page (FD §3.2; the extension already does
   this for WebAuthn). It adds the keyboard layout from
   `navigator.keyboard.getLayoutMap()` and a random `fill_id`. It opens a
   **persistent** native-messaging port (`chrome.runtime.connectNative`).
   Today's helper is started per message, which can't carry a later abort.
3. **Helper → dongle.** A new JSONL command on the existing serial port:
   `{"cmd":"fill_req","id":"…","origin":"https://github.com","frame":"https://github.com","field":"password","layout":"en-US"}`.
   The helper holds the port for the length of the fill. The signing console's
   Web Serial session and the helper cannot both hold the port, so the helper
   reports "dongle busy" instead of waiting.
4. **Dongle → phone.** The firmware forwards the request to the phone over the
   BLE vault service (VD §8). The dongle doesn't interpret the origin.
5. **Phone.**
   - It matches the origin against **all vaults the person can open**, personal
     and shared (PSL registrable domain, FD §3.2).
   - It shows *"Password for sam@ on github.com, from Family vault?"* and asks
     for Face ID. A mismatch shows the full-screen warning from FD §3.2. No match
     means no suggestion, only search.
   - It writes the audit entry first (VD §7.1, write-ahead rule).
   - It sends the secret as one `TYPE_CREDENTIAL` frame: AEAD-sealed,
     multi-packet, with an explicit length, as a raw key sequence already mapped
     for the reported layout (FD §7, Keyboard layouts).
6. **Dongle.** It checks every character can be typed before sending the first
   key (FD §7 rule 7), reads Caps Lock (rule 8), then blinks and waits up to
   10 s for a button press that comes after the request (rule 1).
7. **Last check.** The dongle asks the helper "still ready?". The extension
   answers yes only if the same element in the same frame of the same tab still
   has focus and the tab is visible. Then the dongle types. Any `blur`,
   navigation, tab switch or window switch sends `fill_abort`, and the dongle
   stops between keys and releases every key (rules 3 and 4).

Never Enter, at most 128 characters, the rate limits: all as in FD §7.

Without the extension (another browser, a native app, a pre-boot screen), the
user picks the item on the phone and the dongle types after the button press,
logged `origin_source=none` (FD §5, the manual path). That path stays, because
it works on machines where nothing can be installed.

### 3.1 New messages

| Hop | Message | Direction | Fields |
|---|---|---|---|
| content → background | `fill.focus` / `fill.blur` | ↑ | `field_kind`, `form_shape`, element token (random, per element) |
| background ↔ helper | `fill_req`, `fill_ready?`, `fill_ready`, `fill_abort`, `fill_done` | both | `id`, `origin`, `frame`, `field`, `layout`; `outcome` on done |
| helper ↔ dongle (serial JSONL) | same names as `cmd` | both | same |
| dongle ↔ phone (BLE vault service) | `FILL_REQUEST`, `TYPE_CREDENTIAL`, `FILL_RESULT` | both | VD §8 framing; `FILL_RESULT` carries the outcome and the dongle fill counter |

The helper and the extension never see the secret. The serial port only ever
carries requests, readiness and outcomes.

## 4. Family vaults

### 4.1 What the user gets

- Everyone has a **personal vault** (VD, unchanged) and can belong to any
  number of **shared vaults** ("Family", "Parents", "Kids' games").
- The owner of a shared vault invites people with an iMessage link, and
  confirms each one with a 6-digit code on both phones. They can make a member
  **editor** or **viewer**, and can remove them.
- Shared items appear in fills next to personal ones, labelled with their vault.
- A family member doesn't need a dongle. On their own iPhone, the app fills
  through iOS AutoFill (VD phase 1). The dongle and the extension add typing on
  their computers.
- No extra cost: CloudKit sharing is free, and the shared data counts against
  the vault owner's iCloud storage (kilobytes).

### 4.2 Building on VD's key hierarchy

The key idea is the **person key**, the same idea 1Password calls a keyset: one
key per person, held inside that person's own vault, so every device they have
gets it automatically.

```
Personal vault VRK (VD §3)
  └─ item "person key": P-256 key-agreement private key + P-256 signing key
         ▲ public halves published to every shared vault the person joins

Shared vault VRK_s (256-bit random, per shared vault, per epoch)
  ├─ same HKDF tree as VD §3.2 (item wrap, audit, roster, history, commit)
  └─ wrapped (VD §3.3 ECIES, new kind = "person") to each member's person key
```

- **One wrap per person, not per device.** When a member adds a new iPhone, it
  enrols into their personal vault (VD §5), gets the person key from there, and
  can open every shared vault. No other family member has to act.
- The same ECIES construction as VD §3.3, with `kind = "person"`. Any member who
  can open the vault can wrap a new epoch to every member without them being
  present, which is what removal needs (section 4.5).
- Key commitment and vault pinning (VD §3.4) apply per shared vault.
- The person key is a software key inside the vault, not a Secure Enclave key:
  SE keys can't leave a device, and a person has several devices. It is
  protected the way every vault item is: by the personal VRK, which each device
  unwraps with its own SE key under Face ID.

### 4.3 CloudKit layout

- A shared vault is **one custom zone in its owner's private database**, shared
  as a whole with a zone-wide `CKShare` (iOS 15+). Members see it in their
  shared database. `CKSyncEngine` (iOS 17+) syncs both databases.
- Same record types as VD §4, plus:

| Record type | Fields | Notes |
|---|---|---|
| `JoinRequest` | `requestID`, person `agreePub`, `signPub`, display name, `expiresAt` | Posted by an invitee after accepting the share. Deleted once approved or expired. |
| `Roster` (extended) | members gain `kind = person`, `role = owner/editor/viewer`, `appleParticipantID` | Roster still HMAC'd with `K_roster` (VD §4). |

- Item records in a shared vault carry an **author signature**:
  `ECDSA(person signKey, hash(recordName ‖ epoch ‖ payload blob))`. In a
  personal vault only the person's own devices write. In a shared vault any
  editor can, and without this, one member could make an edit look like
  someone else's.
- Do not use CloudKit `encryptedValues` here either (VD §4 reasoning applies).

### 4.4 Inviting a member

1. **Create the share.** The owner creates the shared vault (new VRK_s, new zone,
   roster with the owner as first member). They tap **Invite**, which opens
   `UICloudSharingController`, and send the link by iMessage. CloudKit permission
   is set to read-write for editors and read-only for viewers.
2. **Request to join.** The invitee taps the link. The app opens, accepts the
   share, and posts a `JoinRequest` with their person public keys.
3. **Approve with a code.** The owner's phone shows the request with a 6-digit
   code derived from `H(agreePub ‖ signPub ‖ vaultID)`. The invitee's phone shows
   the same code. They compare it in person or on a call, and the owner approves
   with Face ID.
4. **Wrap.** The owner wraps VRK_s to the invitee's person key, adds them to the
   roster, and logs `member.add`.
5. **Open.** The invitee's devices unwrap and the vault opens.

The code comparison in step 3 is what stops someone with access to the owner's
iCloud, or to the share link, from slipping in their own key. A forwarded link
alone gets the receiver nothing: no approval means no wrap.

### 4.5 Roles and removal

- **Editor / viewer** is enforced by CloudKit, because a read-only participant
  can't write to the zone. The UI also hides editing.
  - **Honest limit:** a viewer can still see, copy and fill every password in
    the vault. "Viewer" means "can't change", not "can't see". Secrets that a
    member shouldn't see go in a different vault.
- **Removing a member:**
  1. The owner removes them from the `CKShare`. Unlike revoking your own device
     (VD §5.2), this really ends their access to the data from now on.
  2. The owner marks them `removed` in the roster.
  3. The owner **rotates**: new epoch, wrap to the remaining members, re-wrap
     item keys (VD §5.2 steps 1-4).
  4. The app offers a "change these passwords" checklist for the items the
     removed member could read. They may have copies, as with any password
     manager.
- **Leaving:** a member can leave on their own. Same steps; the next owner
  action rotates.
- **Owner transfer:** CloudKit can't move a zone to another Apple ID. To hand a
  vault over, an editor creates a new shared vault, copies the items in
  (re-encrypted under the new VRK), invites the others, and the old vault is
  deleted. The app does this as one guided action.

### 4.6 Moving items between vaults

Moving or copying an item between vaults decrypts it and re-encrypts it under
the target vault's keys, as a new record. That's a create in the target, then a
tombstone in the source. Both are logged. Items are never shared one by one;
the vault is the unit of sharing, which keeps the permission model to one
sentence.

### 4.7 Audit in a shared vault

- Edits and membership changes (`item.create/edit/delete`, `member.add/remove`,
  `key.rotate`) are logged in the shared vault's own chains: one per member
  device (VD §7.1), visible to every member.
- **Fills of shared items are logged in the filler's personal log only.**
  Family members don't see when someone else signed in to the streaming
  account. This is the default, and open question 2 asks whether to change it.

### 4.8 What happens when…

| Situation | Result |
|---|---|
| A member loses their phone | Their personal-vault recovery (VD §6) brings back the person key, and with it every shared vault. Nobody else has to act. |
| A member's iCloud is compromised | The attacker gets ciphertext plus the shared zone. Without the person key (inside the member's personal vault) they can't read it. VD §2's iCloud row applies to that member's personal vault. |
| The owner's Apple ID is lost or deleted | The zone goes with it. Members keep their local encrypted caches. One of them uses "take over this vault" to create a new zone from the cache and re-invite the others. Edits made by others since their last sync are lost. |
| Two members edit the same item offline | VD §4.1 per-field merge, unchanged. Passwords are never silently dropped. |
| A child without an iPhone | Not supported in the first release (an iPhone with the app is required). A shared iPad works like any member device. |
| An Android family member | Not supported (VD open question 7 still applies). |

## 5. Distribution to family

- **TestFlight** first. It's free with the developer account and covers family
  and friends. Builds expire after 90 days, so a family member who doesn't open
  TestFlight for a while has to update.
- App Store later, for customers. Shared vaults need nothing from Apple's own
  Family Sharing group: any Apple IDs can share a CloudKit zone.

## 6. First release scope

The order is re-sequenced from VD §11 and FD §12 to deliver browser fill and
family sharing first, and leave the dongle as a vault *unlock* factor for later.
Typing doesn't require the dongle to hold any vault key.

| Step | What | Repo | Done when |
|---|---|---|---|
| 1 | `hidhop-vault` Rust core (VD phase 0) plus person keys, `kind = person` wraps, author signatures | `hid-hop-ios` (shared crate) | Test vectors pass in Rust and Swift. Parsers fuzzed. |
| 2 | Personal vault on iPhone (VD phase 1 without the AutoFill extension): Secure Enclave wrap, recovery kit, CloudKit, add/edit/search, **password generator** (FD §7: 20+ chars `[A-Za-z0-9]` by default), **import from 1Password** (`.1pux` and CSV) | `hid-hop-ios` | The owner's 1Password export is imported and every item opens on a second device enrolled by QR code. |
| 3 | Typing hardened (FD phase 1): button press per fill, `CMD_KEYBOARD_KEYSEQ`, layout check before the first key, Caps Lock, watchdog, rate limits, fill counter; BLE vault service with `FILL_REQUEST` / `TYPE_CREDENTIAL` / `FILL_RESULT` and the app-auth signature (VD §8) | `hid-hop-firmware`, `hid-hop-ios` | Manual fill from the phone types a 128-character generated password on US and German layouts, and an unmappable character is refused before any key. |
| 4 | Extension and helper: field detection, origin, persistent port, `fill_*` messages, focus abort; extension renamed to HID-HOP | `hid-hop-cryptnox-helper` | Fill on 10 real sign-in pages (including a cross-origin login frame and a React form). A focus change mid-typing stops within one key. A look-alike domain gets no suggestion. |
| 5 | **Family vaults** (section 4) | `hid-hop-ios` | Owner + one family member: invite with code, both fill a shared item, viewer can't edit, removal rotates and the removed phone can no longer sync. |
| 6 | iOS AutoFill provider for passwords (VD phase 1's extension) | `hid-hop-ios` | Family members without a dongle fill in Safari and apps on their iPhone. |

**Later, unchanged from VD/FD:** save-on-submit in the extension, TOTP, the
dongle as a vault unlock factor (VD phase 2), Stick A's secure element (VD
phase 3), the macOS helper for native apps, and camera read-from-screen.

## 7. Risks added by this document

1. **Shared vaults widen the blast radius.** A member's compromised personal
   vault exposes every shared vault they're in. Keep high-value items
   (banking, the owner's root accounts) out of shared vaults, and say so in the
   UI.
2. **A trusted helper process.** The native helper is a Python script today. It
   never sees secrets (section 3.1), but it decides when typing may start. A
   malicious process on the Mac posing as the helper could ask the dongle to type
   into the wrong place. That's bounded by the phone prompt (which shows the
   origin), the button press, and FD's rate limits. The helper should become a
   signed binary before anyone else uses it.
3. **Serial port contention** with the signing console (section 3, step 3).
4. **The owner's Apple ID is a single point of failure** for each shared vault
   (section 4.8). The take-over path must be tested, not just designed.

## 8. Open questions for the owner

1. **Who may invite:** only a vault's owner (recommended), or editors too?
2. **Fill visibility:** keep fills of shared items private to the person who
   filled (recommended), or show them to everyone in the vault?
3. **Shared-vault Face ID:** same rules as personal items, or always Face ID for
   shared items even when the item is marked "quick" (FD §2)?
4. **Item ownership on removal:** items a removed member created stay in the
   vault (recommended), or go with them?
5. **Helper as a signed binary:** before family use, or only before customer
   use?
6. **The Cryptnox extension's owner session:** hand step 4 to the session that
   owns `hid-hop-cryptnox-helper`, or move that repo's ownership here?
