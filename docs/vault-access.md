# What opens a vault

Status: 2026-11-16. The list and recovery codes are built and tested. The
dongle entry exists in the vault format and is tested against a stand-in; no
dongle can be added yet, for the reason in section 4.

The first version of this was reviewed the same day and found unsafe to
install: [reviews/vault-access-security-review-2026-11-16.md](reviews/vault-access-security-review-2026-11-16.md).
Section 3a is what that changed. Its fifteen rules are tests in
`VaultKit/Tests/HIDHopVaultTests/ReviewRuleTests.swift` where code can check
them.

## 1. The rule

A vault has a list of the things allowed to open it. Each entry opens the
vault by itself. The owner decides what is on the list.

"Nothing that is not on the list can open it" holds because of three things
together, not the list alone: an entry only works if it was made with the
vault's key; the list is sealed under that key, so an entry added to the file
by hand is noticed; and the phone remembers which vault it last opened, so
older files, where a removed entry still worked, are refused (section 3a).

Two rules hold the list to the standard of its strongest entry:

- **Nothing weaker than the phone's Secure Enclave key goes on it.** That key
  can be used but never read out. A key that could be read out of a device
  would make that device the easiest way into the vault. A recovery code is
  the one exception, and it is an informed one: 128 random bits, held by the
  owner on paper, never stored by the app.
- **Security settings are not loosened to make something work.** If a device
  cannot meet the first rule, it is not offered, with the reason shown.

## 2. What is built

| | State |
|---|---|
| The list itself (`VaultStore.wraps`, shown under Vault settings, "What opens this vault") | Built |
| Face ID on this phone | Built (from the start) |
| Several recovery codes, each named, each opening the vault by itself | Built |
| Removing an entry | Built, as a change of the vault's key (section 3) |
| Face ID again before the list changes | Built |
| A dongle secure-element entry in the format, opened from the key agreement's result | Built on the phone side, tested with a software stand-in |
| A dongle that can be added | Not built (section 4) |
| More than one vault | Not built (section 5) |

Each entry is one wrap of the vault's key to a P-256 public key
(`vault-design.md` §3.3). Adding an entry needs only the public key, so it
does not disturb the others.

## 3. Removing an entry is a key change

Deleting an entry's record would not remove it: someone holding that key and
an old copy of the record could still work out the vault's key. So removal:

1. makes a new vault key (the key number, "epoch", goes up by one);
2. encrypts every login again under it, each with a fresh key of its own;
3. gives the new key only to the entries that stay;
4. writes all of that to a journal first, then replaces the files. A crash
   halfway leaves a vault that finishes the change the next time it is opened,
   by the app or by the AutoFill extension.

Attached files are sealed under their own keys, kept inside their logins, and
are not rewritten. A removed party who had the vault open could already read
them; removal protects files attached afterwards.

What a removed key can still open is a copy of the vault's files from before
the removal, such as an old backup, and not on this phone (section 3a). The
app says so when asked to remove something.

The last remaining entry cannot be removed. Nor can the last entry that is
not a phone: a phone is the thing most likely to be lost, so the only
recovery code can be replaced but not removed.

## 3a. What keeps the list honest

- **The list is sealed.** The header is a plain file. A MAC over every entry,
  under a key derived from the vault's key, is checked each time the vault
  opens; a mismatch refuses to open. A key change hands the new key only to
  the entries verified at open, plus those added since in the same session.
  A vault from before the seal is sealed the first time it is opened.
- **The phone remembers its vault.** The vault's id, key number and
  commitment are kept in the Keychain. The phone opens exactly that vault, or
  the one a key change it started leads to. Older files, or a different vault
  wrapped to this phone's public key, are refused. A stripped seal is refused.
  The record is written before a key change touches any file.
- **A key change's journal is tied to where it starts.** It names the header
  it was made from and is sealed under the old and the new key. It is applied
  only at unlock, only over that exact header, and only when the key just
  unwrapped vouches for it. An old journal, or one nobody with the key made,
  changes nothing.
- **An unfinished change blocks other writes.** If the files of a key change
  cannot all be written, nothing else is written until they are, so nothing
  saved afterwards can be overwritten when the change completes.
- **The AutoFill extension never writes.** If it finds a change half done it
  says so and asks for the app to be opened.
- **A header that cannot be read is not "no vault".** While the phone is
  locked the files are unreadable. The app then shows the vault as locked,
  and a new vault is never made while a header file is on disk.
- **A damaged logins file is an error, not an empty vault.** The file from
  before each write is kept beside it.
- **Changing the list takes more than Face ID saying yes.** The Secure
  Enclave has to use this phone's vault key for the person just checked, and
  the result has to lead to the vault's key. Deleting the vault is behind the
  same check.
- **No software key on a phone.** The key held in software, used by the
  simulator, is compiled out of phone builds along with the path that skips
  Face ID.

Not closed: a login's record replaced by an older record of the same login
under the same key (an old password brought back) is not detected.

## 4. The dongle

### What is wanted

The dongle's secure element as one of the things that can open the vault,
with the dongle's several key slots in mind.

### How it fits

- A dongle entry names a dongle and one of its **key slots**. The slot holds a
  P-256 private key made inside the secure element. The vault holds a wrap to
  that slot's public key.
- To open the vault the phone sends the wrap's public half to the dongle. The
  secure element does the key agreement with the slot's private key and hands
  back the 32-byte result, after the dongle's PIN and a touch. The phone
  finishes the unwrap (`VaultStore.unlock(memberID:sharedSecret:)`). The
  private key never leaves the element; the vault's key never enters the
  dongle.
- **Slots and vaults are independent.** One slot can be on several vaults'
  lists, or each vault can have its own slot, or both: a second slot can be a
  spare for the first. The Stick A's secure element (ATECC608B) has room for
  several private-key slots. Today's eight slots are a different thing: they
  are security-key (FIDO2) roots kept in ordinary memory.

### What has to be true before a dongle is accepted

1. **The key is in a secure element.** Stick A. The dongle in use today has
   none, and is not offered.
2. **The phone can check that claim.** A dongle saying "my key is in a secure
   element" is not evidence. The element signs a statement about the slot
   with a key the project certified when it provisioned the stick, and the
   phone checks the chain. On this hardware "certified" can only mean that:
   provisioned by the project, not vouched for by the chip's maker. That
   needs a signing key of ours kept offline (`vault-design.md`, open
   question 8).
3. **The PIN limit holds against someone holding the dongle.** Counted by the
   firmware, a retry limit can be reset by reflashing. The PIN has to be what
   the element itself requires before it uses the slot.
4. **The firmware is signed** and cannot be rolled back. Otherwise different
   firmware could ask the element to use the key with no PIN or touch.
5. **The request comes from this app.** Any app on the phone can reach a
   bonded dongle, so requests are signed with a key of the app's that the
   dongle was given, with a touch, when it was added.
6. **The reply is private.** The element's answer for one entry is the same
   every time, and with a copy of the header it is the vault's key. It must
   travel sealed to the phone, end to end, not just over the Bluetooth link.
7. **The touch means "open the vault"** and cannot be mistaken for, or
   collected by, a website sign-in on the same dongle.
8. **The statement from the element covers how the key was made** and how
   its slot is configured, not only that a key exists.

Whether the ATECC608B can itself limit wrong PIN attempts (condition 3) is
not settled and needs the datasheet before the board is relied on for it.

Until all of these hold, adding a dongle would weaken the vault, so there is no
button for it, and the two functions that would add or use a dongle entry
are not reachable from the app. None of the eight is built. 1 needs the board; 2 to 5 are
firmware and app work that can start before it arrives and be tested on the
bench when it does.

### Both required

"Phone and dongle together" (both needed every time) is a different
construction: the vault's key is wrapped under a key made from both
agreements, not wrapped twice. It is in `vault-design.md` §6.2 and not built.

## 5. More than one vault

Each vault would have its own key and its own list. Then:

- the same recovery code can be put on several vaults' lists. The code leads
  to a different key for each vault, so the lists cannot be matched up by
  someone holding the files;
- or each vault can have its own code, held by a different person;
- a dongle slot can be on one vault's list or several.

Today the app holds one vault; the vault names that came from 1Password
("Personal", "Family") are labels inside it. Separate vaults are the same
work that family sharing needs, and are not started.

## 6. Decisions for the owner

1. Is a recovery code on paper acceptable as the one entry that is not
   hardware? The alternative for losing the phone is a second device or a
   dongle, neither of which exists yet.
2. Running an offline signing key so that phones can check a dongle's secure
   element (requirement 2).
3. Whether the dongle is a spare way in, or required together with the phone,
   or the owner's choice per vault.
