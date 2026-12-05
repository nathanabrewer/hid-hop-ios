# The vault in the app: what is built

Status: 2026-11-14. Builds and runs in the simulator; 52 package tests pass.
Not yet used on the phone with a real dongle.

This is the first working slice of the password manager designed in
[password-manager-v1.md](password-manager-v1.md) and
[vault-design.md](vault-design.md) (**VD**). It is a local vault on one phone.
Sync, family sharing and the iOS AutoFill provider are not built.

## Where things are

| Part | Location |
|---|---|
| Model, storage format, crypto, import, one-time codes, site rules, fill rules | `VaultKit/` (Swift package `HIDHopVault`, no UI, tests run on macOS with `swift test`) |
| Session, typing through the dongle, acting on a paired browser | `BLEHIDBridge/BLEHIDBridge/Vault/VaultSession.swift` |
| Screens | `BLEHIDBridge/BLEHIDBridge/Vault/Vault*Views.swift` |
| Acknowledged typing, relayed lines | `Services/BLEManager.swift` (`type(_:on:abort:)`, `BrowserRelay`) |

## What the app does

- **Vault tab**, first and default, with or without a vault: it is the part
  of the app that works with no dongle. Face ID is asked for as soon as it is
  on screen. Bluetooth permission is asked for only when a dongle is first
  searched for, not at launch.
- **Search first.** Every row has one-tap buttons for username, password and
  one-time code. With a dongle connected and unlocked a tap types; without
  one it copies (this phone only, cleared after a minute).
- **Item screen:** every field with show, type and copy; live one-time code
  with its countdown; websites; custom sections; notes; attached files
  (decrypted to a temporary file for Quick Look, removed afterwards);
  earlier passwords.
- **Import** from a 1Password `.1pux` export: every account and vault, all
  item categories, custom sections and fields, one-time-code seeds, tags,
  favourites, archived items, password history, the rest of a saved web form,
  and attached files. Unknown categories and field types are kept as text.
  Importing the same export again updates in place. Also CSV from 1Password,
  Chrome, Bitwarden and LastPass. The app is offered for `.1pux` files sent by
  AirDrop or opened from Files, and deletes the copy it was handed.
- **A paired browser** puts the login for the focused field on top; one tap
  signs in. See [browser-context.md](browser-context.md).
- **One-time codes kept here.** In an item's edit screen, the QR button scans
  the code a site shows when two-step sign-in is set up and stores the secret
  in the item; a new item takes its name and account from the code. The
  phone then makes the codes itself.
- **Codes sent by text message.** When a paired browser reports a
  one-time-code field for a matched login, the card shows a field iOS fills
  from Messages with one tap, and the code is typed through the dongle. An
  app cannot read messages by itself; this is the route iOS allows.
- **Carrying a sign-in through.** After one tap, the password follows the
  username and the code follows the password, and Enter is pressed after the
  last field of each step when the browser confirms the form can be
  submitted. Enter is a setting ("Press Enter to sign in").
- A password containing a character the dongle's US key table cannot type is
  refused before the first key, with the character named.
- **AutoFill on the phone** (built 2026-11-15, not yet seen working on a
  phone). HID-HOP is a password provider for iOS: tapping a login field in
  Safari or another app offers this vault's logins, above the keyboard or
  under its key button, and Face ID fills the one chosen. One-time codes the
  same way on iOS 18 and later. Turn it on from Vault settings, "Turn on
  AutoFill", or in iOS Settings under passwords and AutoFill. See below.
- **Try a FIDO2 card** (Settings): holds an NFC security card through what a
  website asks of one. Not yet run on a real card.

## AutoFill

`BLEHIDBridge/AutoFill/` is a second program inside the app, an AutoFill
Credential Provider extension (`com.brewer.hidhop.autofill`). iOS runs it
when a login is wanted.

- **It shares the vault, read-only.** The vault's folder is in an app group
  container (`group.com.brewer.hidhop`) both programs can reach. A vault made
  before this existed is moved there once by the app: copied, compared byte
  for byte, put in place with one rename, and only then removed from the old
  place (`VaultMigration`). The move waits for the phone to be unlocked.
- **It shares this phone's key.** A copy of the wrapped Secure Enclave key is
  kept in a Keychain group both programs can read. Using it still takes Face
  ID in whichever program asks.
- **What it offers.** Logins saved for the same host, then for the same site
  by the public suffix list, same scheme only (`AutoFillMatcher`). A login
  found by searching the rest of the vault is filled only after a warning
  that it is saved for somewhere else.
- **Suggestions above the keyboard.** For these iOS keeps a list of sites,
  usernames and item numbers, outside the vault's encryption, never passwords
  or codes. Off unless switched on in Vault settings; off, iOS is given
  nothing and logins are under the key button.
- **Read-only, strictly.** The extension opens the vault with a store that
  cannot write. See [vault-access.md](vault-access.md) §3a.
- Not in it yet: saving or updating a login from the extension, and passkeys.

## Setting the phone up

Vault settings, "Set up this phone" (also offered at the top of the vault
until AutoFill is on or it is waved away) is a checklist for the three iOS
settings that decide where passwords and codes go:

1. **Fill passwords from HID-HOP.** The one thing the app can see for itself.
2. **One place for everything.** Opens iOS's AutoFill & Passwords page. iOS
   does not let an app see other apps' switches, so this step carries a tick
   the user sets.
3. **Set up codes in HID-HOP.** The app registers for `otpauth:` links, which
   is what puts it in iOS's "Set Up Codes In" list. The app learns it is the
   chosen one only when a link arrives; "Check it" opens a made-up setup code
   and sees whether it comes back.

A setup link that arrives is never saved by itself, since any web page can
offer one. A sheet lists the likely logins (`SetupCodeMatcher`), the user
picks one or makes a new login, and replacing a secret asks first and keeps
the old one in the item under "Replaced". The sheet then shows the live code,
because sites ask for one to finish setting up.

Seen in the simulator: the checklist, the sheet, and that iOS routes an
`otpauth:` link to the app chosen in Settings (Apple's Passwords there). Not
yet seen: HID-HOP listed under "Set Up Codes In" on a phone.

## Storage, and how it differs from VD

Kept from VD: a random 256-bit root key per vault; one ECIES wrap (P-256,
HKDF-SHA256, AES-256-GCM) per recipient, with a key commitment checked after
unwrap; this phone's key made in the Secure Enclave under
`[.privateKeyUsage, .biometryCurrentSet]`; a fresh key for every item write;
the blob layout and associated data of VD §3.5; padding to 256-byte steps; a
recovery code (`HH1-…`, 128 bits with a checksum) as a second recipient.

Different for now:

| VD | Here | Why |
|---|---|---|
| Rust `hidhop-vault` crate | Swift with CryptoKit | Fastest route to a usable vault on audited primitives. The file is marked `format: 0`; the Rust core reads it once and rewrites. |
| Deterministic CBOR payloads | JSON payloads (`schema: 0`) | Same reason. |
| CloudKit zone, multi-device | Files in the app's shared container, one phone | Not built. The vault is in device backups; the phone's key is not, so a restore needs the recovery code. |
| Recovery kit + passphrase (Argon2id) | Kit-only recovery code | VD's "kit-only mode". |
| Audit chain written before every fill | Not built | Fills are not logged. |
| AEAD channel to the dongle (`TYPE_CREDENTIAL`), button press per fill | The existing keyboard command over the bonded link, phone tap only | Needs firmware. |

**The vault exists only on this phone until sync is built.** The recovery code
opens it after a Face ID reset or a restore from backup; nothing recovers it
if the phone and its backups are both gone. Keep the 1Password export or
1Password itself until then.

## Not built

Sync and a second device; family vaults; passkeys; the audit log;
save-on-submit from the browser; keyboard layouts other than US; a vault
unlock by dongle.

## Defaults that favour protection

Changed 2026-11-16 after the owner's rule that security is never loosened for
convenience. Each is a switch the owner can turn the other way.

- The vault locks when the app is left. A longer time can be chosen.
- Suggestions above the keyboard are off.
- The recovery code sheet has no Copy button: the code is written down.

Left as the owner set them: "Press Enter to sign in" is on.
