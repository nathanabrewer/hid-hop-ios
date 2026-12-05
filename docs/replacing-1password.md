# Replacing 1Password on the iPhone: what is left

Status: 2026-11-15. A list of gaps, in the order proposed for closing them.
Items 2 and 3 were built the same day, at the owner's request, ahead of item
1; they have not yet been seen working on the phone. The rest is not started.

The goal: HID-HOP must be able to replace 1Password on iOS completely. Today it replaces one part of it well (find a login and get
it into a computer) and has most of the data, and it does not yet do the
thing 1Password is used for most on a phone: filling in logins on the phone
itself.

## What already matches

| 1Password on iOS | HID-HOP today |
|---|---|
| Unlock with Face ID, lock after a while | Yes. The key is in the Secure Enclave. |
| Search, favourites, vault and category filters, archived items | Yes. No filter by tag yet. |
| Every item type and its fields, notes, attached files, password history | Imported from a 1PUX export and shown. |
| One-time codes | Yes: made on the phone, live countdown, scan a setup QR code. |
| Generate a password | Yes: 20 letters and digits. No options for length or symbols yet. |
| Copy a value | Yes: this phone only, cleared after a minute. |
| Get a login into a computer | Better than 1Password where the dongle is plugged in: typed, with the browser saying which field has focus. |

## Not built, in proposed order

1. **A second copy of the vault.** The vault exists only on this phone. The
   phone's own backups hold it, but its key does not travel, so a restore
   needs the recovery code. Before 1Password is switched off there has to be
   an encrypted backup the owner controls (a file to iCloud Drive or Files,
   opened by the recovery code), and an export back out to 1PUX or CSV so the
   data is never trapped here. Small, and it removes the one way everything
   could be lost.

2. **AutoFill on the phone.** *Built; see `vault-app.md`.* The suggestions above the keyboard in Safari
   and in apps. This is an AutoFill Credential Provider extension: a second
   small program inside the app that iOS asks for a login. It needs the vault
   moved to storage both programs can reach (an app group) and the Secure
   Enclave key shared between them, which means moving the owner's real vault
   once, carefully. This is the piece that makes HID-HOP a password manager
   on the phone and not only a remote for the computer.

3. **One-time codes through AutoFill.** *Built with 2.* iOS 18 lets a provider hand over the
   code along with the password. Follows from 2.

4. **Saving and updating logins.** Offer to save a login just used, and to
   update one whose password changed. In AutoFill's own sheet on the phone;
   from the browser extension on the computer (save-on-submit, already in the
   earlier design).

5. **Passkeys.** Since iOS 17 a provider can create and use passkeys. 1Password
   does; a 1PUX export does not include them, so existing passkeys have to be
   made again site by site whichever manager replaces it.

6. **Editing everything.** Today only logins can be created, and other item
   types can be read but only partly edited. Needed: create and edit cards,
   identities, notes and the rest; add and remove sections, fields and
   attached files; move an item between vaults; rename and delete vaults;
   filter by tag; generator options.

7. **More than one device.** A second phone, an iPad, the Mac. This is the
   CloudKit design in `vault-design.md`, with enrolment by QR code. Until it
   exists, item 1's backup file is the only way onto another device.

8. **Family vaults.** Designed in `password-manager-v1.md`, needs 7.

9. **A check on the passwords themselves.** Reused and weak passwords can be
   found on the phone with no outside service. Breached-password checks need
   one (the k-anonymity lookup 1Password uses), which is a decision.

## Not planned

Autofill of payment cards into web forms (iOS reserves it), an Apple Watch
app, Travel Mode, and 1Password's developer tools (SSH agent, command line).

## Before switching 1Password off

- Items 1 and 2 done and used for a few weeks alongside 1Password.
- A fresh 1PUX import shortly before, so nothing saved in the meantime is lost.
- Passkeys held in 1Password listed and re-created.
