# Vault backup, check and restore

Status: 2026-12-03, design revision 3. Revision 1 (e0efb67) had an
adversarial security review (findings F1-F14), and so did revision 2
(0093198; N1-N16). This revision stands on its own and answers both, as
section 12 lists. The review of this revision as built (V1-V12) is answered
in the same table, and so is the re-check of those fixes (W1-W8), and so is
the review of that hardening (X1-X8, updated 2026-12-04). The summary of the
reviews is `docs/reviews/vault-backup-security-review-2026-12-03.md`.
VaultKit builds the design (`VaultBackup.swift`, `BackupTests.swift`) and
the app's screens are in the same unit (`VaultBackupViews.swift`).

It closes goal 2 of the vault (`password-manager-v1.md`): the vault exists only
on one phone, and if that phone is lost, so are its logins.

Read with [vault-design.md](vault-design.md) (**VD**) §3 and §6,
[vault-access.md](vault-access.md) (what opens a vault; removing an entry is a
key change) and [vault-app.md](vault-app.md) (what is built).

## 1. What it does

- **Make a backup.** The owner types one or more of the vault's recovery
  codes. The app builds the file, seals it once for each code typed, writes
  it into a folder the owner picks, reads it back from there and runs the
  full restore check on what came back. Nothing is uploaded by the app.
- **Check a backup.** Any time, on any phone with the app: pick a file, type
  a code that sealed it. The app opens it in memory, checks the seal,
  decrypts every login and file, and says what it holds. Nothing is written.
- **Restore a backup.** On a phone that has no vault it knows: pick the file,
  type a code that sealed it, see what it holds, and confirm with Face ID.
  The restored vault gets a new key, held by this phone, the typed code and
  any further code typed then, and by nothing else unless the owner ticks it.

Not in this unit: restoring over a vault this phone knows (section 7), a
plain export (CSV), and the iOS 26 credential exchange (section 11).

## 2. Who must not be able to do what

| Who | Holds | Must not |
|---|---|---|
| A stranger | Any backup file, write access where backups are kept, possibly a device backup | Read anything; have a file of their own making accepted |
| A removed party: a sold phone, a retired code, anything that once had the vault open | The vault's key as it was then, an older copy of the files | Read anything saved after the removal; have a file of their own making accepted under a code they do not hold |
| Someone holding a current recovery code | The code | (Nothing to stop: a code opens the vault. It is kept on paper, away from the backups.) |

## 3. The seal

Every entry on the vault's list is a wrap made from a public key alone (VD
§3.3), and everything derived from the vault's key (the list's seal, the
commitment) is held by every past holder of that key. None of those can
prove that a file is the owner's. The only secret the owner holds that a
removed party does not is a current recovery code, and the app never stores
one. So the owner types a code when making a backup, and the file is sealed
with it:

```
K_seal = HKDF-SHA256(ikm = code secret, salt = vaultID,
                     info = "hidhop/vault/v1/backup-seal/" ‖ u8 1)
seal   = HMAC-SHA256(K_seal, SHA-256(every byte before the seal count))
```

- **Several seals.** The owner may type each code they hold; each adds a
  seal, up to eight. The cover lists only the entries of codes that sealed,
  in the order of the seals. "Made and checked" names every code that can
  restore the file.
- **Strict.** Only a code that sealed the file opens it. Any other code,
  current or not, is answered "this code did not seal this backup", before
  anything inside the file is read. A file that opened with a code that did
  not seal it would be one a removed party could make.
- **Who can seal.** Made only on the phone that holds the vault, while it is
  open, after the app has checked that each typed code opens a recovery
  entry on the live vault's list at its current key number, and after the
  pieces have been opened again under the live key. A code made before
  backups existed seals too: the owner's existing code works, and the vault
  needs no change first.
- **The code on the phone.** It is typed in a secure field with the system
  keyboard, on a screen hidden when the app leaves the foreground. The text
  is turned into the seal key and the code's private key and dropped. The
  code, the seal key and the derived key are never written, logged or put in
  the Keychain; VaultKit takes the code as an argument and writes nothing
  while making a backup (`testMakingABackupWritesNothing`).

What remains, and is said rather than closed:
- someone who holds a current code is trusted, as above;
- an older genuine backup put in place of a newer one passes; the restore
  screen shows the date it was made and its key number;
- a code retired because it leaked, if typed at restore, accepts a file its
  finder made. A restore cannot tell a retired code from a current one. The
  names and dates shown at restore come from inside the file and are not
  presented as a defence. Each recovery sheet carries the code's name and
  the date it was made, and a replaced code gets a new name with the
  phone's local date (and " (2)" and so on if that name is taken),
  so the owner can keep track of their own paper. A check word computed from
  the code alone, printed on the sheet and shown at restore, is proposed and
  not built.

## 4. File format

```
"HHBK"                      magic
u8                          format version (1)
16 bytes                    vaultID (fixed offset: the seal key's salt)
u32 LE + bytes              cover (JSON, at most 64 KiB)
u32 LE count                pieces, at least 1, at most 4096
count × (u32 LE + bytes)    pieces, each a VD §3.5 blob, at most 1 MiB + 34
u8 n                        number of seals, 1 to 8, equal to the cover's codes
n × 32 bytes                the seals, in the cover's order
```

The seal covers every byte before `n`. `n` is not covered itself, and must
equal the number of entries in the cover, which is.

**Cover**: only what is needed before anything is decrypted: format,
backupID (16 random bytes), key number, and for each sealing code its member
id, ephemeral public key, recipient public key, sealed key and key number.
No names, no dates, no phone entries. It must be canonical JSON (sorted keys,
no other fields, no duplicates): it is decoded and encoded again and must
give the same bytes, or it is refused. A cover that lists one entry id or
one public key twice is refused.

**Pieces**: AES-256-GCM, random nonce, under

```
K_backup = HKDF-SHA256(ikm = vault key, salt = vaultID,
                       info = "hidhop/vault/v1/backup/" ‖ u8 16 ‖ backupID)
AAD      = "hidhop/vault/v1/backup-piece" ‖ SHA-256(every byte before the piece count)
           ‖ u32 index ‖ u32 count
```

Each piece's own key-number field must equal the cover's. The pieces joined
are a stream of records, each `u8 type ‖ u32 LE length ‖ bytes`: one manifest
(made, app version, phone name, logins, files, key number), one header (the
vault's header, complete, as sealed by the live vault), one logins file, one
record per attached file (16-byte id then the file's bytes), one end record;
then zeros up to a 64 KiB boundary, each checked to be zero. Each type
appears in that order; anything else is refused. The padding hides the
number of logins only to within a few dozen, and the size of attached files
not at all.

Parsing refuses, before allocating: a cover over 64 KiB, a count of 0 or
over 4096, a piece over its limit, a seal count outside 1-8 or other than the
cover's, bytes after the seals, and a file over 192 MiB. The whole file is
held in memory, several times over while a backup is made, so a vault whose
logins and files come to more than 128 MiB is refused with a plain message
rather than half-made. The app does not read a file over that same 192 MiB
into memory at all: the limit is one number, `VaultBackup.maxFileBytes`, used
by VaultKit and the app alike.

## 5. Making a backup

1. Refused while a key change is unfinished, while the vault was opened
   read-only, while it awaits adoption (§8), and while it carries a format
   this build does not know (§10). Allowed with a damaged key-change file
   (§10): that is the first step out of that state.
2. Face ID (the phone's key, as for list changes).
3. The owner types one or more codes; each must open a recovery entry on the
   live vault's list at its current key number, or nothing is made. A code
   typed twice counts once; more than eight is refused as such, not as a
   wrong code.
4. Everything is read from what was verified at open: the header sealed
   afresh from memory, the logins from memory, attached files from disk. A
   login that names a missing file refuses the backup.
5. The file is built, its pieces opened again under the live key, and the
   seals added. Nothing is written to the vault or the pin.
6. Written straight into a folder the owner picks, named
   `HID-HOP vault <date>.hhvault`. The name is a label, never trusted: the
   restore screen shows what is inside. No copy is kept in the app's own
   space; if the system needs one, it is removed before the message. Choosing
   "On My iPhone" warns that it does not survive losing the phone.
7. Read back from there and checked by the full restore check with a typed
   code (seal, cover entry, pieces, records, header, every login and file),
   not by comparing hashes. Then: "Written and read back on this phone,
   sealed with <code names>". Where the system reports upload state for the
   file, the app waits for it and says so; where it does not, it says it
   cannot see whether the copy has left the phone. A failed read-back says a
   file was left there that must not be relied on.
8. The app keeps a record of the backup (id, date, key number, the names of
   the codes that sealed it) in the Keychain, on this device only, so it can
   show at any time whether a backup exists that a code now on the list can
   restore, and after a key change which backups a removed entry can still
   open.

**Replacing a code** is ordered: the new code is added, a backup sealed by
it is made and read back, and only then is the old code retired. The screen
says not to destroy the old sheet before that. A backup is asked for at once
after every restore, adoption and code change.

## 6. Checking and restoring

Check, anywhere: parse; find the typed code's entry in the cover and verify
its seal; unwrap the entry; open the pieces; read the records in order; check
the header inside against the cover (vault id, key number, the sealing
entries), its commitment and its list's seal; open every login and every file
a login names; report files no login names. Any failure refuses; nothing is
written.

Restore:

1. **A vault this phone knows is never replaced.** A pin on this phone and a
   header in either folder the app knows (the shared one and the earlier
   one) refuses the restore. So does a header, in either folder, whose list
   has a device entry made to the key this phone holds now, pin or no pin:
   that key opens the vault, so it is this phone's (the same rule that lets
   such a phone open it without adoption, §8). The phone's key's public
   half is read for this with no prompt allowed (the context forbids
   one). That this read needs no Face ID is what the SDK leads one to
   expect: making a Secure Enclave key's handle and reading its public
   half use no private-key operation. It has not been seen on hardware;
   it is a bench item (§13). A key that is there and cannot be read
   refuses the restore, since it may open a vault here. A header that
   cannot be read counts, for both rules, and so does a pin that cannot be
   read: "cannot read" is never taken for "there is none". The rule is in
   VaultKit (`VaultBackup.restore` takes the phone's current public key;
   `checkRestorable` gives the app the same answer before it offers a
   restore). When the rule refuses, the app says why, in plain words
   (`VaultSession.restoreRefusal`), and "this phone's key could not be
   checked" when the key could not be read: on the "no vault" screen
   "Restore from a backup" stays, and tapping it shows the reason; on the
   lock screen the reason stands where the restore button would be.
2. **A copy this phone does not know is set aside, never deleted.** A phone
   set up from a device backup has the vault's files and no pin. Its files,
   a folder with files and no header, and a plain file where the folder
   should be are moved to `<folder>.aside-<id>` byte for byte, only once the
   restored vault is built. A folder that cannot be listed refuses the
   restore before anything moves; an empty one is removed only as empty.

   **Each folder says what set it aside.** One file is added to a folder
   as it is set aside, `set-aside.json`: that a restore set it aside, when,
   and the pin of the vault that restore was making. It is noted as
   finished as soon as the restored vault is in place; a stop between the
   rename and that note is caught at the next launch, where the vault in
   place has that pin (`removeLeftovers`). The move to the shared folder
   writes the same file into what it sets aside, saying it was the move. A
   plain file or a link set aside gets none, and nothing is ever written
   through a link. The file is not sealed: whoever can write the folder can
   write it, so it shapes only the app's wording and what the app offers to
   remove, never what opens a vault. It is removed from a folder that is
   put back, or moved back by a failed restore.

   **What the app says about them.** The app lists every `.aside-` folder
   it finds (`VaultBackup.setAsideCopies`) with what its header shows,
   read without a key: when that vault was made and how many entries its
   list has. A folder is called "a restore that did not finish" only when
   its marker says a restore set it aside and that restore's pending pin is
   still recorded, or its vault never reached its place. Anything else (a
   finished restore's, the move's, and a folder with no marker, which is
   one set aside before markers existed) is described neutrally, as an
   earlier copy of a vault.

   **Removing and putting back.** Only what a finished restore set aside
   is offered for removal, once the restored vault has opened with Face ID
   in a later session; nothing else set aside is removed by the app. A
   put-back is offered only when nothing at all is in the folder's place:
   a restore stopped between the set-aside and the rename (the app ended
   there) leaves that, and so does deleting a vault. It goes back only when
   nothing at all is in its place (`VaultBackup.putBack`); anything there
   refuses it, and nothing is deleted. The put-back first clears what a
   stopped restore left (step 8). If a restore's pending pin is still
   recorded after that, with no vault in place (step 8 keeps the staging
   folder until that pin is gone, so this should not happen; the check
   stays in case it does), the put-back is refused
   (`restoreUnfinished`), the app says so, and nothing moves: a vault put
   back under that pin may not be the one the phone then expects, and with
   a vault in place the pin would never be cleared. Restoring a backup
   replaces the record; the folder stays set aside, unchanged. What is put
   back opens as any vault found there does.
3. Face ID must be set up. The restore's new key is made after Face ID and
   saved before the restore begins, beside the key the phone holds now,
   under a name of its own, never over it. It becomes the phone's key (the
   old one deleted, the new one moved to the usual name) only after the
   restore has returned. A restore that fails deletes it and puts the
   phone's entry id back, so the phone's key is as it was. A stop (the app
   ended) leaves it waiting: at the next launch, where leftovers are
   cleared (step 8), it becomes the phone's key if a vault in place lists
   it as a device entry, which means the restore got as far as its rename,
   and is deleted if none does; a header that cannot be read leaves it for
   a later launch. An adoption and a same-phone key change keep their new
   key the same way (§8, §9).
4. The full check.
5. A pin for the same vault at a higher key number, or at the same number
   with another key, says "This backup is older than the vault this phone
   last had"; a pin for another vault says so. Either needs an explicit
   confirmation.
6. Shown: made on (date), on (phone name), key number, sealed by (code
   names), logins, files, and every other entry on its list, unticked.
   Dongle entries are shown and never kept: no dongle can be added today.
7. Built in `<folder>.restoring-<id>`: the files as they are in the backup;
   opened from the code as a first open (§8), with the list proved by the
   seal; then adopted in one key change. The vault id is kept (the other
   codes' keys and the attached files are bound to it); the key number is
   the backup's plus one; the list holds this phone, the typed code, codes
   typed now, and what was ticked.
   The staged folder's `header.previous.json` and `items.previous.json`
   (the backup's own state) are removed before it is moved into place.
8. Then, in order: the set-aside of step 2; the pin recorded as pending and
   marked as a restore's (the earlier pin, if any, stays current); the
   folder moved into place in one rename; the vault opened, which makes the
   pin current. A failure at any of these puts everything back: the
   restored folder out, the set-aside folders in place, the pin as it was.
   A stop before the rename leaves a staging folder and a pending pin. The
   staging folder is the only proof that the restore stopped before its
   rename, so it is kept until that pin is gone (`removeLeftovers`). At
   the next launch the pin is read first: a launch that cannot read it (a
   phone not yet unlocked, or the AutoFill extension) removes and changes
   nothing. The pending pin is cleared (or, when the phone had a vault
   before, saved without its restore part) only if it is marked as a
   restore's, a staging folder was found, and no folder the app knows holds
   a vault. The pin is then read again, and the staging folder is removed,
   never adopted, only if that read succeeds and no longer shows the
   restore's pending pin; a refused save leaves both for a later launch. A
   staging folder beside no restore's pending pin, or beside the vault that
   pin names, is removed straight away. A real key change's pending pin is
   never touched there. A waiting key is settled there too (step 3).

The restored vault always gets a new key, so a file someone else made, a
planted entry, and the file's own key open nothing saved afterwards.

Two phones restored from one backup are two vaults with one id and one key
number. Nothing is reused (their keys differ), and the warning in step 5
compares the key as well as the number; a lineage id to tell them apart on
screen is proposed and not built.

## 7. Not offered: restoring over a vault this phone knows

A phone with a live vault cannot restore a backup onto itself in this unit,
and deleting the vault is never presented as a step towards it: a failed
restore would then leave nothing. A backup is restored onto another phone, or
checked on this one. Restoring over a live vault, setting it aside until the
restored one has opened in a later session, is a later unit with its own
review.

## 8. Opening on a phone with no pin

A new phone set up from a device backup has the vault's files and no pin
(the pin and the phone's key are "this device only"). The sealed restore of
§6 is the recommended path there. The other path, opening that copy with a
code, is a first open:

1. **It writes nothing.** No pin, no journal carried out, no save, no change
   to the list, until it is adopted. Closing the app there leaves the next
   open a first open again. A pin that cannot be read refuses the open
   rather than making it a first open.
2. A list whose seal does not hold is refused. A list with no seal (made by
   a build from before lists were sealed) opens as a first open like any
   other: adoption keeps nothing from it anyway. A copy at the highest key
   number is refused rather than adopted.
3. **The adoption writes no pin until it is done.** Its journal is written
   first, and the pin only once the change has been carried out, naming the
   adopted vault. A stop anywhere before that leaves no pin, so the next
   open from the code is a first open again and a new adoption replaces the
   journal. What is at `rotation.json` is looked at before anything is
   written (§10): a journal this build reads is replaced by the adoption's;
   a JSON object it does not read, or a file it cannot read, refuses the
   adoption; bytes that are not a JSON object are moved aside to
   `rotation.damaged-<local date and time>.json` (made unique), never
   deleted, and the adoption goes on; anything that is not a plain file
   refuses it. If the stop came after the logins
   file was replaced and before the header, the next first open reads the
   logins kept beside it (`items.previous.json`), for reading only, and
   that file is not replaced again until a key change is complete. Damaged
   bytes moved aside count as a journal being there: an adoption that set
   them aside and stopped before writing its own journal leaves no
   `rotation.json`, and the key change those bytes stood for is still
   unfinished, so the next first open takes the same fallback, under the
   same key and with the same checks.
   An adoption tried again in the same session first finishes the earlier
   try's change, which records a pin; from then on its own change records
   its pending pin before any file changes, like any key change, so a stop
   in it never leaves the pin behind the header on disk.
4. **Adoption** is one key change in one journal, behind Face ID with this
   phone's new key: this phone, the typed code, and further codes the owner
   types. The new key is stored under a waiting name, beside the phone's
   key, before the change can write its journal, and becomes the phone's
   key once the adoption returns. From the moment the journal is written
   the change is decided and the next open carries it out, even if the
   call that started it failed, so a key left waiting is settled from what
   is on disk, with no key (`VaultBackup.listing(ofWaitingKey:in:)`): on
   the list of a vault in place, it becomes the phone's key; on the list of
   a pending journal this build reads field for field and that starts from
   the header in place, it stays, and is settled again after the open that
   carries the change out; on no list, it is deleted and the phone's
   earlier entry id put back; anything that cannot be read leaves it.
   Settling runs at launch, after every open, and after a change that
   failed. A Face ID open that carries out such a change and then finds the
   phone's key no longer listed makes the waiting key the phone's key and
   tries it once, under the same Face ID check. Nothing is kept on a tick: the list on a copy cannot be proved, and
   its names and dates may have been written by a removed party. The screen
   lists the entries that were on the copy and says they were not carried
   over; another phone is added again from that phone.
5. The screen says plainly that the copy cannot be proved to be the owner's.
   A whole vault made by someone who knows the code's public key opens on
   this path; after adoption its maker holds nothing of what is saved later.

## 9. A phone that makes a new key

`addDeviceWrap` never replaces an entry made to a different key. With a pin
on this phone (the same phone, Face ID was reset), the new key is one
journaled key change whose list holds the new entry under a new id and lacks
the old one; it is confirmed with Face ID with the new key, and the screen
says which entry was removed and why. Its new key waits beside the
phone's key from before the change can write its journal, and is settled
as an adoption's is (§8.4). With no pin, §8.

## 10. Older builds and new fields

- **Newer format:** a header whose `format` is above the newest this build
  opens (`VaultStore.newestFormat`, 0) is refused before any key is used and
  before the app asks for Face ID: a later format may wrap the vault's key
  in a way this build cannot unwrap, and a failed unwrap would read as "this
  phone's key does not open the vault". `format` is read on its own, with a
  one-field decoder, before the rest of the header, wherever the header is
  read (`formatOnDisk`, `loadHeader`, `newerOnDisk`): a later format that
  renames or drops a field this build requires is still newer, never
  damaged, so it is never deleted. A header with no `format`, or one that
  is not a whole number, is damage, and so is a `format` below zero: no
  version writes one, and such a header does not open (deleting it or
  making a backup of it is still refused, as for a newer vault). The lock screen and AutoFill say
  "made by a newer version, update the app" and offer nothing else; the
  vault cannot be deleted, set aside by a restore, or replaced by a new one.
  Test: `testAVaultInANewerFormatIsRefusedBeforeAnyKeyIsUsed`. (The
  post-quantum wrap design, `vault-hybrid-wrap.md` §9, needs this in every
  build before any format-1 vault exists.)
- **Version gate:** a header or entry with a field this build does not know,
  in a format it does, opens for reading with "Update HID-HOP to
  change this vault"; every write, backups included, is refused, and so is
  deleting the vault (which is also refused while a copy awaits adoption).
  An unfinished key change found on such a vault is neither carried out nor
  removed. A journal is read strictly: a JSON object that is not a journal
  this build reads (fields it does not know, in itself or in the header it
  carries, or a shape it does not decode) blocks writes and stays where it
  is. That includes an object that is no journal at all, such as `{}`: it
  blocks every write and every backup for good, by design, since this
  build cannot tell it from a newer build's unfinished change. Whoever can
  write the vault's folder can do that; it is a known limit. A `rotation.json` that is not a plain file (a folder or a link)
  refuses the open as damaged. Every later build keeps the gate.
- **Journals are JSON objects.** Every build writes its key-change file as a
  JSON object, and every later build will. So bytes there that are not a
  JSON object are damage, never a newer format, and are told apart from
  one: a newer format says "update the app", and for damage that would be
  false.
- **A damaged key-change file.** Found at an ordinary open, it is never
  carried out, removed or overwritten, and the vault opens under the header
  on disk. The change it stood for therefore never takes effect: if it
  removed a code or a phone, that code or phone still opens the vault. The
  app says so with the way out, which ends it, since a restore keeps only
  the codes typed. Item saves and key changes are refused with their own
  message, not "update the app". Making a backup is allowed: the vault opened under
  a header this build reads in full, and nothing has been written since, so
  the backup is faithful. Deleting the vault is allowed: it is the owner's
  explicit choice. The way out, which the app says: make a backup and let
  the app check it, delete the vault, restore the backup. This is the one
  place the app points to deleting a vault, and only with a checked backup
  first (compare §7). At adoption, such bytes are moved aside to a dated
  name, as §8.3 says; a JSON object this build does not read refuses the
  adoption (`newerFormat`) before anything is written, since it may be a
  newer build's unfinished change. A known limit: damaged bytes found by an
  ordinary open after the logins file was already replaced leave no way
  in, since only a first open falls back to `items.previous.json`; the
  vault does not open and the way out cannot start. It needs storage
  damage to a file written atomically.
- **The format number is not sealed (a known limit).** In format 0 no seal
  covers `format`, so one changed byte (0 to 1) makes this build's own
  vault read as newer: it does not open here, is not deleted, and is not
  set aside by a restore. Nothing is lost while the app stays installed:
  the files are untouched, and an update cannot make them worse. The lock
  screen says that deleting the app deletes the vault on this phone, so
  keep it installed and update it. The gate stays as it is. Format 1's
  list seal covers `format` (`vault-hybrid-wrap.md` §4.4).
- **Nothing new in the header.** This revision adds no field to the vault's
  header: backups need no identity key, and making one writes nothing. The
  owner's vault is backed up exactly as it is.
- **The previous header is kept** beside the new one at every header write
  (`header.previous.json`), as the logins file already was.
- **Builds from before the gate** drop unknown fields. The first build that
  adds a header field will also rename a required one, so that those builds
  refuse the header rather than rewrite it.

## 11. Later, each reviewed on its own

Restoring over a live vault (§7). A plain export (CSV, and a form 1Password
reads), behind Face ID with a plain warning. The iOS 26 credential exchange.
Backups into the app's own iCloud Drive folder, so older ones can be listed
and deleted. Sync (VD §4). Streaming make and check for large attached files.
The check word (§3) and the lineage id (§6).

## 12. The reviews' findings and what changed

| Finding | Answer |
|---|---|
| F1 identity key outlives removals | Seals by typed codes (§3); restore and adoption end in a new key (§6, §8); no identity key at all. |
| F2 no pin, stripped seal, planted entry | Unsealed list refused; a first open writes nothing; nothing kept on a tick (§8). |
| F3 older builds strip fields | Version gate; nothing new in the header (§10). |
| F4 restore deletes the live vault | Never over a vault this phone knows; deleting is never a step (§6, §7). |
| F5 the phone's new key | One journaled key change, new id, Face ID (§9). |
| F6 device backups | First opens write nothing and are adopted (§8); the sealed restore sets the copy aside (§6). |
| F7 the cover | Sealing codes' key material only (§4). |
| F8 stops and leftovers | Staging, pending pin, one rename, leftovers cleared (§6). |
| F9 what is copied | From memory as verified; refused during a change; missing file refuses (§5). |
| F10 the first backup | Any current code seals; no change first (§3). |
| F11 format | Prefix in the AAD; limits; framed records (§4). |
| F12 destinations | Folder picker, read-back, upload state, "On My iPhone" (§5); the list below. |
| F13 a retired code | Not presented as recognisable; named and dated sheets (§3). |
| F14 size | Records; honest padding; in-memory limit (§4). |
| N1 a pinless open writes | A first open writes nothing until adopted (§8). |
| N2 the carried copy blocks the sealed restore | It is set aside, never deleted (§6 step 2). |
| N3 one backup, one code | Several seals; strict; ordered replacement; records show what restores (§3, §5). |
| N4 identity refusal | No identity key. |
| N5 header writes before a backup | Nothing new in the header; previous header kept; rule for the first new field (§10). |
| N6 a routinely typed code | Secure field, hidden screen, never stored (§3). |
| N7 names and dates | Not a defence; new dated name on replace; check word proposed (§3). |
| N8 the read-back | Folder picker, full check on what came back, "on this phone", upload state (§5). |
| N9 key number and lineage | Backup's plus one; vault id kept; warning compares the key; lineage proposed (§6). |
| N10 ticks on a copy | Nothing kept on a tick without a seal; codes are typed (§8). |
| N11 stops | Phone key saved first; aside after building; pending pin cleared (§6). |
| N12 dongle refuses restore | Shown, never kept (§6 step 6). |
| N13 the record and the name | Keychain, this device only; the name is a label (§5). |
| N14 format residue | vaultID at a fixed offset; what the seal covers; zeros checked; piece key number checked (§4). |
| N15 revision 1's identity | Gone; this text stands alone. |
| N16 same-phone change without Face ID | Face ID with the new key (§9). |
| V1 a failed adoption left the copy pinned | No pin until the adoption is done; a `rotation.json` that is not a file refuses it (§8.3). |
| V2 leftovers cleared a real change's pin | Every folder checked; only a restore's marked pin, with its staging folder found (§6 step 8). |
| V3 the gate missed the journal | Nothing carried out or removed on a gated vault; journals decoded strictly; delete gated (§10). |
| V4 an unreadable pin taken for none | Reading the pin can fail, and failure refuses (§6 step 1, §8.1). |
| V5 no way back after the set-aside | Rollback at every step; listing failures refuse; set-aside folders listed (§6 steps 2, 8). |
| V6 the app drove the old flows | Adoption screen, Face ID rekey, ordered code replacement in the same unit (§5, §8, §9). |
| V7 unsealed copies refused | Opened as first opens, adoption only (§8.2). The phone's own key with no pin is still treated as the same phone: both are this-device-only items, so one without the other should not occur. The re-check accepted this on the condition that it holds both ways, which W2 adds: a vault this phone's key opens is one this phone knows for restore too. |
| V8 key number overflow | Refused, never a crash (§8.2). |
| V9 size | Limits stated and enforced (§4). |
| V10 names and the one-step replace | Local date, unique names; the app no longer uses the one-step replace; more than eight codes named as such (§3, §5). |
| V11 the backup's state left in the restored folder | Removed before the rename (§6 step 7). |
| V12 weak tests | Strengthened, and the review's thirteen added (§13). |
| W1 an adoption retried in one session ended refused | `VaultStore.changeKey` records the pending pin whenever a pin exists by then, an adoption's change included; with no pin yet an adoption still records nothing first (§8.3). The app makes a new key for every try and stores it only after `adopt` returns, so the earlier try's change is not taken as the adoption. Test: `testAnAdoptionTriedAgainInOneSessionIsNeverRefusedAtTheNextLaunch`, with a tests-only count (`keyChangesBeforeFailure`) so the second change alone is stopped. |
| W2 restore deleted the phone's key before it knew it should | VaultKit: `VaultBackup.restore` takes the phone's current public key and refuses (`alreadyExists`) when it is a device entry on a header in any folder given, or a header there cannot be read; `checkRestorable` and `listing` give the app the same rule. App: `canRestoreHere` uses it, reading the key's public half without Face ID; the restore's key waits under its own Keychain name, becomes the phone's key only after `restore` returns, and is deleted on failure with the entry id put back; a waiting key is settled at launch (§6 steps 1, 3). Test: `testARestoreIsRefusedOverAVaultThePhonesOwnKeyOpensWithNoPin`. |
| W3 any unreadable `rotation.json` made the vault read-only for good | Damage (not a JSON object) is told apart from a newer format: the file is kept, saves and key changes are refused as `keyChangeFileDamaged`, a backup and deletion are allowed, and the way out is stated in the app and here (§10). Tests: `testADamagedKeyChangeFileAllowsABackupAndDeletionAndNothingElse`; `ReviewRuleTests.testAJournalNoKeyOfThisVaultMadeChangesNothing` now expects the damage state for non-JSON bytes and a newer format for a JSON object. |
| W4 "Delete the vault" deleted the key when the vault stayed | `VaultSession.deleteVault` clears the phone's keys, the index and the AutoFill list only when `destroy` returned; a refusal shows its reason and changes nothing. App only. |
| W5 a stop between the set-aside and the rename left no way back | `VaultBackup.putBack` moves a set-aside folder back only when nothing is in its place; the "no vault" screen lists set-aside folders and offers it, then reads the vault afresh (§6 step 2). Test: `testASetAsideCopyIsPutBackOnlyWhenNothingIsInItsPlace`. |
| W6 adoption overwrote a journal this build cannot read | A JSON object that is not a journal this build reads refuses the adoption (`newerFormat`) before anything is written; bytes that are not a JSON object are moved aside to a dated name and kept; a file that cannot be read refuses (§8.3, §10). Tests: `testAdoptionRefusesANewerKeyChangeFileAndSetsDamagedBytesAside`; `testAKeyChangeFileThatIsNotAFileStopsAdoptionBeforeAnythingIsWritten`, whose unreadable file is now refused and, once readable, moved aside rather than replaced. |
| W7 the app named codes by the UTC date | The app uses `VaultStore.datedCodeName(_:in:)` with the phone's time zone; its own UTC function is gone. The sheet shows the name as the list has it. Test (VaultKit's function): `testTwoReplacementsOnOneDayGetDifferentNames`. |
| W8 moving the vault during an adoption's Face ID prompt | `VaultSession.adoptSharedHome` does nothing while a copy is open for adoption or an adoption is under way (a flag from the Face ID prompt to the result). App only. |
| Size: two limits for one file | The app's 512 MB read limit is gone; it uses `VaultBackup.maxFileBytes` (§4). Test: `testABackupAtTheSizeLimitIsMadeAndOneOverIsRefusedPlainly`. |
| X1 the restore check reads the Secure Enclave key's public half with prompts forbidden, not seen on hardware | Still fails closed: a key that is there and cannot be read refuses the restore. The refusal is now shown, as "this phone's key could not be checked" (X5). §6 step 1 no longer states the read as fact: it is expected from the SDK and is a bench item (§13). No stored copy of the public key until the bench result. App and doc only. |
| X2 an adoption that set damaged bytes aside and stopped lost the logins fallback | `VaultStore.open` takes the first-open fallback to `items.previous.json` when a `rotation.damaged-*` file is present as well as when `rotation.json` is, under the same key and with the same checks; the order of the set-aside is unchanged (§8.3). Test: `testAnAdoptionStoppedAfterSettingDamagedBytesAsideLeavesTheCopyOpenable` (probe P1). |
| X3 "newer" only when the header decodes as this build's | `format` is read alone first (`VaultStore.format(of:)`, a one-field decoder) in `formatOnDisk`, `loadHeader` (which throws `newerFormat` and keeps nothing of that header) and `newerOnDisk`, so `madeByNewerVersion`, `exists`, `destroy` and the restore's check treat it as a newer vault. A missing or non-integer `format` stays damaged (§10). A `format` below zero, which used to open (probe P3), is now damaged at open; deleting it and backing it up stay refused, under the newer-format message. Test: `testANewerHeaderThatDoesNotDecodeHereIsStillANewerVault` (probe P2): formats 1 and 2 with renamed, dropped and replaced fields, zero key uses, no delete, restore refused; format -1 refused at open and not deleted. |
| X4 `format` is not sealed | The gate is unchanged. The lock screen's newer-format text adds that deleting the app deletes the vault on this phone, so keep it installed and update it. Recorded as a known limit (§10). `vault-hybrid-wrap.md` §4.4 (branch `feature/pq-wrap-design`) has format 1's list seal cover `format`. App and doc only. |
| X5 a refused restore said nothing | `VaultSession.restoreRefusal` gives the `checkRestorable` refusal in plain words, or "this phone's key could not be checked". The "no vault" screen keeps "Restore from a backup" and shows the reason when it is tapped; the lock screen shows it where the restore button would be; `restore` says it too (§6 step 1). App only. |
| X6 every `.aside-` folder was called an unfinished restore | A marker, `set-aside.json`, is written into each folder at its set-aside: by `VaultBackup.restore` ("restore", with the pin of the vault it was making, noted as finished after the rename or at the next launch) and by `VaultMigration.move` ("move"). `VaultBackup.setAsideCopies` describes each folder: "a restore that did not finish" only by the rule in §6 step 2, otherwise an earlier copy with its header's date and number of entries. Only what a finished restore set aside is offered for removal; a put-back only with nothing in its place; the marker leaves a folder that goes back (§6 step 2). Test: `testASetAsideFolderSaysWhatSetItAside`. Changed expectation: `testACopyThatCameWithThePhonesBackupIsSetAside` compares a set-aside folder without its marker, and checks the marker. |
| X7 a stale restore pin refused the vault put back (raised to Medium) | `VaultBackup.removeLeftovers` reads the pin first and changes nothing when it cannot; it removes a staging folder only after the restore's pending pin is cleared (or saved without its restore part) and a second read shows it gone, or when the pin is no restore's pending pin. So a launch that cannot read the pin no longer loses the proof that the restore stopped before its rename (§6 step 8). The staging condition for clearing the pin is kept. `VaultBackup.putBack` now takes the pin store, clears leftovers first, and while a restore's pending pin is still recorded with no vault in place refuses (`restoreUnfinished`; `pinUnreadable` when the pin cannot be read); nothing moves, and the app says so (§6 step 2). Tests: `testAStoppedRestoreSurvivesALaunchThatCannotReadThePin` (probe P6), `testAPutBackUnderAStaleRestorePinIsRefusedAndNothingMoves`. Changed expectation: `testLeftoversNeverClearAPinTheyCannotProveIsARestores` now expects the staging folder kept when the pin cannot be read, and when another vault's header is in place. |
| X8 a change that failed after its journal dropped the new key | The app's adoption and same-phone key change (`rekeyDevice`, `addDeviceWrap`) store the new key under the waiting name before the change and make it the phone's key after it returns; a failure settles it from disk. Settling uses `VaultBackup.listing(ofWaitingKey:in:)`: on the list in place, promoted; on a pending journal's list (read strictly, starting from the header in place), kept and settled again after the open that carries it out; on no list, deleted with the entry id put back. Settling also runs after every open, and a Face ID open that carried out such a change tries the promoted key once (§8.4, §9). Test (VaultKit): `testAWaitingKeyIsFoundInAPendingChangeAndThenInPlace` (probe P4). The app part is checked by building. |
| W3 wording (hardening review §3.2) | The app's text for a damaged key-change file says the last change to what opens the vault may not have taken effect, so a code or phone removed then may still open it, and that the way out ends that. Recorded as known limits (§10): a damaged journal with the logins already replaced has no fallback on an ordinary open; a JSON object that is not a journal blocks writes and backups for good, by design. |
| P5 an adoption retried with the pin store failing | No change was needed: with the second try's pin save refused, or the pin unreadable, the next launch opens the vault from the code (as this phone's when a pin names it, as a first open when none does), never `notTheVaultThisPhoneKnows`. Test: `testARetriedAdoptionWithThePinStoreFailingIsNeverRefusedAtTheNextLaunch`. |

Where a backup can go, and what that exposes: iCloud Drive (the account, and
the provider without Advanced Data Protection; anyone in the account can
replace it or put an older one back); On My iPhone (no protection against
losing the phone); a USB drive (deleting does not erase); AirDrop (a lasting
copy on another device); a Mac (its backups and search index). The app cannot
know older copies were deleted. For a code believed to be in someone else's
hands, the honest instruction is that every password in backups from that
code's time is changed.

## 13. Tests

`BackupTests.swift`: the round trip; every code that sealed a file restores
it and no other code does; a changed byte, piece, seal or count refused; the
limits; a forged file from a removed party refused; a planted entry dropped
after restore; a dongle shown and never kept; a restore never over a vault
this phone knows; a carried copy and a headerless folder set aside byte for
byte; a refused restore writes nothing; the older and other-vault warnings;
leftovers and their pending pin cleared; no backup during a change or with a
file missing; a backup from before a key change still opens with the removed
code (the stated limit); the existing vault backed up as it is; making a
backup writes nothing; a replaced code's new name; the previous header kept;
a first open writes nothing and adoption keeps typed codes only; a stopped
adoption resumes only from the code; a carried journal not carried out; a
stripped seal and a planted entry refused with no pin; a swapped copy's maker
holds nothing after adoption; a new phone key is one key change; an unknown
field stops every write. From the review of revision 3: an adoption stopped
at each step; a `rotation.json` that is a folder or a link; a real key
change's pending pin kept by the leftover clean-up; a gated vault with a
journal left byte for byte; every public writing function refused on a
gated vault and on one awaiting adoption; an unreadable pin refusing
restore and code opens; a restore failing at each step after the set-aside
and putting everything back; an unlistable folder; the highest key number;
the size limit; repeated and excess cover entries and wrong seal lengths;
two codes named on one day; the warning with a pending pin. From the
re-check: an adoption retried in one session, stopped at each step of each
try; a restore refused over a vault the phone's own key opens with no pin;
a damaged key-change file allowing a backup and deletion and nothing else,
with the way out end to end, and a newer one refusing all of it; a
set-aside folder put back only when nothing is in its place; adoption
refusing a newer key-change file and moving damaged bytes aside. From the
review of the hardening: an adoption stopped after moving damaged bytes
aside, then opened from the code with its logins; a newer header that does
not decode here refused before any key is used and never deleted, and one
with no format damaged; an adoption retried with the pin store failing;
a stopped restore kept whole through a launch that cannot read the pin,
then cleared, put back and opened; a put-back refused under a stale
restore pin; set-aside folders described
by their markers; a waiting key found in a pending key change and then in
place.

On a phone: a backup made on one phone (invented logins) restored on
another, then Face ID opens it there. Seen in the simulator first, then on
the bench's test iPhone. Never with real vault data on a simulator: its key
is held in software. For the bench, with invented data: whether the shared
container is in device backups; whether a "this device only" pin survives
removing the app or a phone-to-phone transfer; whether the folder picker
allows writing and reading back, and what it reports about upload; that
reading the phone's key's public half for the restore check asks for no
Face ID; that a restore ended after its rename leaves the new key waiting
and the next launch makes it the phone's key. From the review of the
hardening (X1, X8): that reading the phone's key's public half with prompts
forbidden works, and asks for nothing, with a valid key, after Face ID is
set up again, and after the app is removed and installed again, noting
whether it throws; that an adoption, and a same-phone key change, ended
after its journal leave the new key waiting, and that the next Face ID
open, or the code, carries the change out and makes it the phone's key;
that a Face ID check is reused for the one retry with that key, without a
second prompt.

## 14. For an existing vault

- The recovery code a vault already has can seal its first backup; no new
  code and no change to the vault are needed before a checked backup exists.
- Installing this build on a phone that holds the only copy of a vault is
  itself an install without a checked safety copy. The first such install
  needs the vault owner's explicit acceptance of that risk.
