# HID-HOP as a passkey provider: plan

Status: plan, 2026-11-08. Nothing here is built. Read it with
[vault-design.md](vault-design.md) (vault keys, sync, recovery) and
[fido2.md](fido2.md) (the dongle's authenticator).

## 1. Why

Some sites, banks in particular, will not take a USB security key at all.
In testing tonight, Capital One refused a YubiKey, and a Wells Fargo user
report says the same. These sites take **platform passkeys**: ones the phone
or computer provides through its own passkey sheet (iCloud Keychain, Google
Password Manager, 1Password). FIDO certification does not help here, because
the YubiKey is fully certified and was still refused.

Since iOS 17 and macOS 14, a third-party app can be a passkey provider. If
HID-HOP is one, these sites see a normal platform passkey. We still decide
where the key lives and what it takes to use it, and that is where the dongle
earns its place.

This is also the main path to the product goal (a hardware-backed alternative
to 1Password): passkeys, then passwords, through the same provider.

## 2. What the user sees

- **Registering on the iPhone:** a site offers to create a passkey, and the
  iOS sheet lists **HID-HOP** next to iCloud Keychain. Pick it, Face ID, done.
- **Signing in on the iPhone:** the sheet offers the HID-HOP passkey. Face ID,
  plus the dongle's rule if one is set (§4), and you're in.
- **Signing in on any computer:** the browser's built-in "use a phone or
  tablet" shows a QR code. Scan it, pick HID-HOP, Face ID. Nothing is installed
  on the computer; it only needs Bluetooth on for the proximity check.
- **Signing in on a computer with no Bluetooth:** plug in the dongle and use
  its own USB passkeys, as today.
- **Every use is logged** in Activity, the same as dongle sign-ins.

## 3. Two kinds of HID-HOP passkey

| | **Synced (vault)** | **Hardware (dongle)** |
|---|---|---|
| Private key lives in | The encrypted vault (vault-design.md), on the phone, backed up to the owner's iCloud | The dongle (derived from its slot root; later the ATECC608B) |
| Signs on | The phone, after unwrapping with the Secure Enclave and Face ID | The dongle, over Bluetooth, after a button press |
| Survives a lost phone | Yes, via vault recovery | Yes, if the dongle survives |
| Survives a lost dongle | Yes | No, unless backed up (backup model A/B is still undecided) |
| Backup flags (BE/BS) in authenticator data | BE=1, BS=1 (like iCloud Keychain and 1Password) | BE=0 |
| Works with the dongle away | Yes, unless the "require dongle" rule is on | No |

Recommendation: **synced is the default** (it's what banks expect and it
recovers cleanly), with an optional per-site **"require my dongle"** rule. Offer
**hardware** as the strongest choice for high-value sites once Phase 3 exists.

## 4. The dongle's role

- **Require my dongle (synced keys):** the provider signs only after the
  dongle answers a fresh challenge over Bluetooth and the user presses its
  button. This is enforced by our app, not by cryptography: a fully compromised
  phone could skip it. Be honest about that in the UI. The vault design can make
  it stronger by wrapping a per-site key share to the dongle.
- **Hardware keys:** the dongle signs the assertion itself. The phone passes
  the RP ID and client-data hash, and the dongle builds the authenticator data
  and signs it after a button press. The phone is trusted to report the RP ID
  (iOS has already checked it against the origin before calling the provider).
  The button press and the audit log limit what a compromised phone can do.
- **The audit log** gets a record for every provider sign-in, so the
  transparency promise covers phone passkeys too.

## 5. Platform pieces (iOS / macOS)

- An AutoFill credential provider **extension** in the app, with the
  `com.apple.developer.authentication-services.autofill-credential-provider`
  entitlement, and passkey support declared in the extension's Info.plist
  (`ASCredentialProviderExtensionCapabilities` → `ProvidesPasskeys`).
- `ASCredentialProviderViewController` passkey entry points: registration
  (`prepareInterface(forPasskeyRegistration:)`), assertion
  (`prepareInterfaceToProvideCredential(for:)` /
  `provideCredentialWithoutUserInteraction(for:)`), returning
  `ASPasskeyRegistrationCredential` / `ASPasskeyAssertionCredential`.
- `ASCredentialIdentityStore`: register each passkey's identity so iOS can list
  it in the sheet and QuickType bar.
- Shared state between the app and the extension: an app group plus a shared
  Keychain access group for the vault and the Secure Enclave key.
- **Our own AAGUID** in attested credential data, and attestation `none`
  (providers don't attest). This is the free model ID from the certification
  discussion.
- The Mac can come later: the same extension in a Mac app puts HID-HOP in the
  Mac's sheet directly. Not required, since the QR path covers computers.

API names are from Apple's AuthenticationServices docs as I understand them;
confirm against the current SDK in Phase 0.

## 6. Phases

**Phase 0: validate first (days, mostly no code)**
1. **Will the banks take a third-party provider?** Save a 1Password passkey at
   Capital One and Wells Fargo. If either accepts only Apple and Google (an
   AAGUID allowlist), we learn it before building anything.
2. **Spike: can the extension reach the dongle?** Extensions are short-lived
   and memory-capped. Test a CoreBluetooth connection from the extension to an
   already-bonded dongle (the main app may hold the connection). The fallback is
   handing off to the main app, which is clumsier.
3. Check the current SDK names and entitlement setup (§5).

**Phase 1: software provider MVP (~1–2 weeks)**
- Extension and entitlement; register and sign in with ES256 keys kept in the
  vault (or, before the vault exists, in Keychain behind the Secure Enclave and
  Face ID).
- Works at webauthn.io and passkeys.io on the iPhone and via the QR code on a
  Mac.
- Identity store, a passkey list in the Credentials tab, delete.
- Audit records on the phone.

**Phase 2: the dongle rule (~1 week)**
- "Require my dongle" per passkey: challenge plus button press over BLE before
  signing.
- Provider sign-ins written to the dongle's audit log (new firmware command).

**Phase 3: dongle-held keys (~2 weeks, firmware + app)**
- New firmware phone-path command "sign for RP" behind a fresh button press
  (today's phone path deliberately refuses signing; this widens it on purpose
  and only with the button). Keys derived from the slot root, the same as the
  dongle's non-resident credentials. Credential ID marks it as dongle-held.
- Moves into the ATECC608B when Stick A exists.

**Phase 4: backup and recovery (depends on the vault work)**
- Synced passkeys ride the vault's recovery (kit + passphrase).
- Hardware passkeys follow the pending backup decision (spare key vs encrypted
  root backup).

**Phase 5: passwords through the same provider**
- Password AutoFill from the vault (the vault design's phase 1 overlaps here).

## 7. Risks and open questions

- **AAGUID allowlists:** a bank may accept only Apple and Google passkeys.
  Phase 0 test 1 settles it for our two targets; other banks vary.
- **Extension limits:** time and memory caps, and BLE from the extension, are
  unproven (Phase 0 test 2).
- **Phone trust for hardware keys:** the dongle signs for whatever RP the phone
  names. Mitigated by the button press, Face ID, and the audit log. The dongle
  has no screen to show the site.
- **"Require my dongle" on synced keys is policy, not cryptography,** unless
  the vault wraps a key share to the dongle. Say so in the UI.
- **Recovery comes first.** Synced passkeys depend on the vault and its
  recovery design being right. Don't ship synced passkeys before recovery works.
- **Apple review:** a credential provider needs a clear privacy story. Ours is
  good (no servers, the owner's own iCloud), but write it up early.
- **Android** needs its own provider (Credential Manager) later.

## 8. First step

Run Phase 0 test 1 (a 1Password passkey at Capital One and Wells Fargo) and
test 2 (the BLE spike). Both are cheap, and their results decide whether
Phase 1 goes ahead as written.
