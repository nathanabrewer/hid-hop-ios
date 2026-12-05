# Milestones

## 2026-12-03: the vault on a phone with a real vault

Build 6012c39 (installed 2026-12-01) on an iPhone holding a real vault.
Seen working:

- **Vault:** opens with Face ID and shows its logins.
- **Manage dongles:** the dongle list and its actions.
- **Secure element screen.**
- **AutoFill in Safari:** fills a login from the vault.

Not yet on a phone: backup and restore (simulator only).

## 2026-11-09: phone-connected security key, hardware-verified

iOS `master` with the firmware (`hid-hop-firmware` tag of the same name), on an
iPhone 16 Pro Max and the Raytac dongle. Seen working:

- **Activity:** every sign-in arrives as a notification the moment the dongle
  logs it, and is listed with its exact time (or a time window when no phone
  saw that power session).
- **Settings → Security key:** change the PIN the browser asks for; the retry
  count is shown.
- **Settings → Approve with Face ID:** browser sign-ins are verified by Face ID
  on the phone instead of the PIN; with it off, the browser asks for the PIN.
- **Settings is honest:** controls that did nothing were removed (listed as
  Planned), "Show site names" works, and the Bluetooth app PIN is labelled as
  such.
- **Review fixes** (7a79a0b): sync can no longer skip records, Face ID answers
  expire with their ask, background restore becomes ready, the PIN exchange is
  token-safe, and the CBOR decoder is bounds-safe.

Built but not yet verified: several dongles at once (needs a second dongle),
and background relaunch. Not pushed.
