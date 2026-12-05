# Browser context: how the phone learns which login field has focus

Status: built 2026-11-14, tested in software end to end with a stand-in for
the dongle. Not yet run on a real dongle and phone. It narrows and partly
replaces the fill path in [password-manager-v1.md](password-manager-v1.md) §3.
Where the two disagree, this one is newer.

The design was reviewed adversarially while it was being built:
[reviews/browser-context-security-review-2026-11-14.md](reviews/browser-context-security-review-2026-11-14.md).
Section 8 lists what was taken from that review and what was not.

## 1. What it is for

When Chrome has focus in a login field on a site the vault has a login for,
that login is on top in the phone app and one tap signs in. The browser never
holds a password, username or one-time code and never fills the page. The
secret only travels phone → dongle → keystrokes.

**A message from the browser says where focus is. It is never permission to
type.** A person approves each sign-in on the phone. The reason is in §7: the
key that makes the browser's messages believable is kept on the computer.

## 2. The path (works on firmware `d36f0e3`, no reflash)

```
content script ─▶ extension background ─▶ native helper ─▶ USB serial ─▶ dongle ─▶ BLE notify ─▶ iPhone app
   focus, field kind,       builds the            relays one         existing {"to":"phone"}
   form shape (no values)   keyed message         fixed line shape   passthrough, unchanged
```

There is no channel back from the phone to the browser on today's firmware.
The phone acts on the computer only through the keyboard, and hears the result
only through the next browser message.

Code: `hid-hop-cryptnox-helper/extension/` (`fieldguard.js`, `context-bg.js`,
`hopctx.js`, `pair.html`), `helper/dongle_link.py`; in this repo
`VaultKit/Sources/HIDHopVault/` (`BrowserContext.swift`, `FillPlanner.swift`,
`SiteAddress.swift`) and `BLEHIDBridge/BLEHIDBridge/Vault/VaultSession.swift`.

## 3. The message

### 3.1 Framing

The dongle relays at most 62 bytes per line to the phone
(`CONFIG_BT_L2CAP_TX_MTU=65`), so a message is binary, base64url, and split:

```
{"to":"phone","c":"<tag><index><count><up to 38 base64url characters>"}
```

`tag` is one character shared by the parts of a message. The phone keeps parts
per tag for up to eight tags and one second, so a stray line on the serial
port cannot knock out a message that is halfway in. The helper refuses to
write any line that is not exactly this shape, so the extension can never be
used to send the dongle one of its own commands (which include typing).

### 3.2 Contents (version 2, big-endian)

Version 1 had a tab token that did not change with the origin and no flag 8.
The phone's rules rely on both, so it does not accept version 1.

| Bytes | Field | Meaning |
|---|---|---|
| 1 | version | `2` |
| 4 | `ts` | Unix time in seconds on the computer. |
| 4 | `n` | Counter, up by one per message. Reserved in blocks in the extension so it never repeats across restarts. |
| 1 | kind | `u` username, `p` password, `n` new password, `o` one-time code, `x` focus left, `h` hello (answers a pairing). |
| 1 | flags | 1 the form shows a username field, 2 a password field, 4 a code field, 8 Enter in the field would sign in (see §4), 32 a frame above this one has another origin, 64 the field is hidden or covered, 128 the field already has content. |
| 1 | state | 1 the user clicked or tabbed into the field, 2 a real `type=password` input, 4 the content changed since the message before, 8 the browser itself confirms the whole field is in view. |
| 2 | element | Random per focused element. |
| 2 | tab | Random per browser tab and origin. A new one is drawn whenever the origin reported in a tab changes, including on coming back to an earlier one. |
| 1 | count | 4 for a focused field, 0 for `x` and `h`. |
| 8 each | fingerprints | Four slots; unused ones are random, so every focus message is 57 bytes and the size says nothing about the host. |
| 8 | MAC | `HMAC-SHA256(K_mac, every byte before this)[0..8]` |

Values and lengths of fields are never sent.

### 3.3 Site fingerprints

The site comes from Chrome's own origin for the reporting frame
(`sender.origin`), never from the page or the content script. Sandboxed,
`data:`, `file:` and extension documents have no site and are not reported.

Names reported, four at most: the page's own host (with its port when that is
not the scheme's own) first, then the host cut to its last four, three and two
labels. With a port, the plain host is one of those cuts.

```
digest      = HMAC-SHA256(K_site, "https://name")[0..16]      fixed per pairing
fingerprint = HMAC-SHA256(K_fp, ts ‖ n ‖ digest)[0..8]        different every message
```

- The phone computes digests for the host and site name of every login and
  looks for them. The first slot must equal a saved host for an **exact**
  match. A saved site name may match any slot, and that is only a **same
  site** match.
- The extension needs no public-suffix list. The phone owns that rule: a login
  may match as "same site" only on its registrable domain, and only if the
  list has no rule below that domain. So `evil.github.io` never matches a
  login for `someone.github.io`, and nothing under `amazonaws.com` matches
  except the exact host.
- The scheme is inside the digest: an `https` login never matches `http`.
- While the vault is locked the phone matches against a stored index of
  digests, not addresses, so it can raise a notification without unlocking.

What this buys, stated plainly: nothing between the extension and the app (the
helper, the serial port, the dongle, a second phone on the same dongle) learns
a site, and the app is never handed the address of a page it has no login for.
What it does not buy: the phone holds the key, so the app could test guesses;
it simply does not. And it protects nothing from software on the computer
that can read the browser's profile.

### 3.4 Freshness

The phone drops a message when any of these holds:
- the MAC fails (checked before anything else is read);
- it arrived through a different dongle than the pairing was made on;
- its counter is not higher than every counter accepted before (saved before
  the message is acted on);
- its clock is more than 120 s from the phone's, or it arrived more than 3 s
  later than the quickest recent message did. The second test is what catches
  a genuine message that was held back and released later; it is relative, so
  a computer whose clock is simply wrong still works.

`K_site`, `K_fp`, `K_mac` = HKDF-SHA256 of the pairing key with `info`
`hidhop/ctx/v1/site`, `/fp`, `/mac`.

## 4. What the extension reports, and when

- A frame claims a field only while that field is the element that really has
  the keyboard (through open shadow roots), the document has focus and the tab
  is visible. A remembered element, or a field in a page whose focus has moved
  into a frame, is not reported.
- Focus events a page dispatches itself are ignored.
- Only the active tab of the focused window counts. A background tab that
  focuses a field by script says nothing.
- "User-directed" is set only for a trusted click on the field or its label,
  or Tab from a field that had it. Autofocus and script focus never set it.
- "Hidden" (flag 64) comes from the page-side checks: size, opacity, and what
  is drawn at the field's centre. "Confirmed in view" (state 8) is the
  browser's own answer (IntersectionObserver v2), which also sees covering
  elements that ignore the pointer. It says no for harmless overlaps too, such
  as a "show password" button on the field's edge, so it is reported as its
  own fact and required only where nobody is asked (§5.3).
- Flag 8, "Enter would sign in", needs all of: the field is in a form; the
  form's default button (its first submit button in document order, which is
  the one Enter activates) is enabled and in view, and its text does not say
  delete, remove, deactivate, close, transfer, pay, send, post, publish or
  resend; and every visible control of the form is a username, password or
  code field with something in it, or a checkbox. A search box, a comment box
  or an empty field means it is not set.
- A change goes out at once, four a second at most. The same state is repeated
  every second. "Focus left" goes out once, on blur, tab switch, navigation,
  page hide and window change.

## 5. What the phone does

### 5.1 No message, no context

With no message for 2.5 seconds, no field is taken to have focus: the offer is
withdrawn and any typing in progress stops before its next chunk.

### 5.2 One tap, one sign-in

The matched login is shown at the top of the vault. Tapping it approves one
sign-in:
- one username, one password and one code, each once and in that order:
  typing the password retires the username, and typing the code retires the
  rest, so a page reached after signing in cannot collect what was left;
- for that login, from that browser, in that tab, on the origin the tap was
  made for. The tab token changes with the origin, so a move to another host,
  even one of the same site, ends the approval;
- on a host that is not exactly the saved one, fields follow only for a login
  saved for the site as a whole (its own name or `www.`). A login saved for
  one named host is for that host: services that give each customer a host
  under their own domain are mostly not on the public-suffix list, so another
  customer's host looks like the same site. There the tap types the field
  asked for and each further field is offered;
- for 30 seconds from the tap. Typing does not extend it;
- each element is typed into once, whatever it later claims to be.

Under an approval the phone types each of those fields as it takes focus. Tab
is sent after the username when the form shows a password field.

Still only offered, even under an approval: when the app is not in front or
the vault is locked; a field in a frame from another origin; a field that
already has content; a "password" field that is not a real password input.
The card on the phone says which of these is holding a field back.

An approval used to require the exactly saved host for every field. On the
first hardware run that stopped the password following the username wherever
a login is saved for one host of a site and signed in on another, which is
most sites. The tap is made on a card that already says "saved for another
address on this site", so the person has accepted that; what the approval
must not do is travel to a different origin afterwards, and the tab token now
sees to that. The second review then narrowed it to logins saved for the
whole site, as above.

A notification tap approves by itself only for an exactly saved address. For
any other the app opens on the card, which names the saved host, and waits.

Never typed into by a sign-in: a hidden field, a new-password field.

With the phone locked or the app in the background, a notification says only
that a saved login matches (no site, no account). Tapping it and passing Face
ID is the approval, if that same field still has focus.

### 5.2a Enter (a setting, on by default at the owner's request)

Earlier designs said Enter is never sent, because Enter in the wrong place
publishes what was just typed or confirms something nobody meant to. With a
browser following along the bad cases can be excluded one by one, and the
design now carries the sign-in through.

With "Press Enter to sign in" on, the phone sends one Enter after a field
only when every one of these holds:
- the field was typed to the end under an approval a person started, still
  in force for that browser, tab and login, and the field was empty before;
- Tab was not sent after it;
- a report arrived **after** the dongle acknowledged the last keys, for the
  same element in the same tab, with content, flag 8 set, not framed and not
  hidden. A report already in hand is never used: it may describe a page the
  typing has since left;
- the browser has reported that field's content changing since typing began;
- after a username: the form shows no password field. After a password: this
  approval typed the username, or the form shows a username field. After a
  code: this approval typed the password. So a lone "confirm your password"
  box is typed into and never confirmed;
- at most three per approval, within two seconds of the typing.

Any report for anything else while the gate is armed closes it, as do
locking, leaving the app and switching the setting off. If, after Enter, that
field's content changes without the phone typing (a suggestion list that took
the Enter), the approval ends.

### 5.2b Codes that arrive by text message

iOS does not let an app read messages. It does offer a code from Messages
above the keyboard for a field marked as a one-time-code field. When the
browser reports a code field for a matched login, the card shows such a
field, named for that login.

- The code is typed only into the code field the browser reports for that
  login right now, not framed, not hidden and empty. With no such field in
  focus, nothing is typed anywhere. A page the vault has no login for gets no
  help collecting a code.
- It is typed the moment iOS hands it over only as the next step of a sign-in
  in progress: that tab had that login's password typed under an approval in
  the last three minutes. Otherwise it waits for the button.
- ASCII digits only, 4 to 8, one code per field. It is cleared when sent,
  when the card goes away and when the app leaves the screen.

### 5.2c Keeping a site's one-time codes

In an item's edit screen the QR button scans a site's two-step setup code.
Only an `otpauth://totp/` link is accepted, with an algorithm the app knows;
replacing a secret already in the item asks first; nothing else in the item
is taken from the code except, for a new item, its name and account.

### 5.3 Starting without a tap (off by default)

"Start sign-ins without a tap" is a setting, and each login must also be
marked for it. Then a sign-in starts by itself only with every one of: app in
front and unlocked; one matching login; the exact saved host over https; a
field the user clicked or tabbed into; the browser confirming it is in view; a
real password input for a password; an empty field; not framed by another
origin. At most three per unlock, and one per login per five minutes. It is
then bounded like any approval.

This setting carries the risk in §7 and the app says so where it is turned on.

### 5.4 Typing that checks itself

A fill that follows the browser goes to the dongle the pairing was made on,
in chunks, each sent only after the dongle confirms the one before.
- Between chunks it stops if focus left the field, the field became hidden, or
  the messages stopped.
- A password's first four characters go alone. The rest is typed only after
  the browser reports that field's content changing. If focus was somewhere
  else after all, four characters went there and the rest never does.

### 5.5 A tap that disagrees with the browser

Choosing a login by hand while the browser reports a login field on a site
that login is not saved for is the look-alike case. The phone says so and
types only after a second, explicit confirmation. The same for a field the
browser reports as hidden.

Without a paired browser (another browser, an app, a login screen) the user
picks the login and taps username, password or code. That path depends on
none of the above.

## 6. Pairing

1. On the extension's pairing page, click **Start pairing**. The page takes
   keys for one minute, reads them by key position (so the layout does not
   matter), has no text box and shows nothing typed.
2. On the phone, **Pair a browser** makes a new 32-byte key and the dongle
   types it: 64 hex characters and 8 check characters.
3. The extension derives its three keys, stores them as non-extractable
   CryptoKeys in its own IndexedDB (never the key itself, and not where a
   content script can reach), and answers with a hello through the dongle.
4. The phone keeps the pairing only if the hello arrives within 15 seconds
   through the same dongle. Until then, and otherwise, the key is nothing.
5. The phone then tells the browser so, the only way it can: the dongle types
   eight hex characters, `HMAC-SHA256(K_mac, 0x00 ‖ "paired")[0..4]`, which the
   pairing page is waiting for. When they check out the page shows "Paired.
   The phone confirmed it." Without them it says the phone has not confirmed.

After pairing the browser hears nothing more from the phone. Its popup and
toolbar icon therefore show what this side knows and no more: whether it is
paired and whether the phone confirmed, whether a dongle is plugged in (asked
of the helper, without opening the port), and when it last sent a message.
The icon is greyed when not paired, has a green dot when paired with a dongle
plugged in, and an amber dot when paired but nothing can reach a dongle.

A key typed into the wrong place, or captured on the way, therefore never
becomes a pairing. Each pairing is bound to its dongle.

## 7. Known limits

- **The key is on the computer.** Any program running as the user can read the
  browser's profile, and so the stored keys, and can write lines to the serial
  port. It can then make the phone *offer* any login in the vault at a moment
  of its choosing. With taps required it still needs the person to tap while
  that program has the keyboard. With "start without a tap" on, for the logins
  marked for it, it needs nothing. This is why that setting is off, per-login,
  and rationed.
- **The dongle relays to one phone.** Firmware `d36f0e3` sends relayed lines
  to its most recent connection only. With two phones on one dongle, one of
  them hears nothing.
- **Field kinds are the page's word.** A page chooses its markup. The "real
  password input" and "user-directed" bits narrow this; they do not remove it.
- **Same site is not same owner.** Sites that host other people's content
  under their own domain and are not on the public-suffix list (some help-desk
  and single-sign-on hosts) can match as "same site". Such a match is never
  typed without its own tap and is labelled as a different address.
- **What an observer of the line sees:** that a login field of a given kind
  took focus, when, and its flags. Not the site.
- **Typing:** the dongle's US keyboard table (a password with a character it
  cannot type is refused whole before the first key); no abort inside a chunk;
  no button press on the dongle per fill.
- **Enter:** whether a form "has a submit button" is the page's markup, like
  the field kinds. Pages built without a form element get no Enter.
- **Denial:** anything that can write to the serial port can flood it and
  stall the phone's view of focus. It cannot make the phone type.
- **Not verified:** the whole path on a real dongle and phone; Chrome's own
  behaviour for a few cases the review read from the spec rather than ran.

## 8. From the review

Taken: a context never starts typing by itself (default); bounded, non-renewing
approvals bound to tab, browser and exact host; exact-host and https for any
tap-free start; deep-active-element and trusted-event checks; one-second
repeats and a 2.5-second lifetime; a self-checking first chunk; fills go to the
pairing's dongle; origin from `sender.origin` only, with the port; fixed-size
messages; relative lateness; counter blocks; reassembly per tag; non-extractable
keys outside content-script reach; sender checks on extension messages; armed,
layout-independent pairing with a timed hello; no site in notifications; the
mismatch warning; word-boundary matching for one-time-code fields.

Changed since, after the first run on hardware (2026-11-14): approvals are
bound to the origin through the tab token instead of to an exactly saved
host; Enter exists as a setting (§5.2a); codes from text messages (§5.2b).
Those three changes had their own review,
[reviews/browser-context-security-review-2026-11-14-followup.md](reviews/browser-context-security-review-2026-11-14-followup.md),
and §5.2 to §5.2c are written to its rules. Not taken from it: a per-login
"all addresses of this site" switch (the `www.` rule covers the common case),
and testing how Chrome's own suggestion list treats the Enter, which needs
hardware.

Not taken, and why:
- *Sealing the whole message, and adding the host encrypted to the site's
  digest so the phone can show the real host.* More bytes per message than the
  62-byte link carries comfortably. Worth doing with the firmware change below.
- *The browser's visibility check as the only source of "hidden".* It reports
  ordinary password fields with a "show" button as covered. It is carried as
  its own bit instead (§4).
- *Chunks of four throughout.* Only the first chunk of a password is four; the
  rest are twelve, checked between chunks.
- *Marking a pairing dead after a large counter jump.* A program that can do
  that already holds the key.

Next, in firmware: a phone → computer message so the extension can show
"typing", abort on focus loss inside a chunk, and move focus or press the
page's own button; relay to the phone that asked; a larger notify size.
