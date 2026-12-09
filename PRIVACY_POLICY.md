# Privacy Policy for HID-HOP

**Last updated: December 8, 2026**

This policy covers the app as it is being built. Some features it describes
arrive in versions after the one now in the App Store.

## In short

HID-HOP is an open-source project. The HID-HOP app ("the app") has no
account, no server, no analytics, no advertising and no tracking. It makes no
network requests of its own. Nothing you keep in it is sent to the project or
to anyone else.

## What the app keeps on your phone

- **Your vault**: the logins, notes, one-time code secrets and files you put
  in it. They are stored encrypted on this phone, in storage the app shares
  only with its own AutoFill extension. The vault opens with Face ID or with
  one of your recovery codes. The project never receives it and cannot open
  it.
- **Your settings**, such as touchpad sensitivity and haptic feedback.
- **The dongles you have paired and your browser pairings**, so the app can
  reconnect to them.
- **What the app reads from your dongle**, such as its sign-in log.

## Where data goes, and only when you use the feature

- **Your HID-HOP dongle, over Bluetooth.** Keystrokes, mouse and media
  commands, a login you choose to type, and the requests that manage the
  dongle. The connection is direct between your phone and your dongle.
- **The app or website you sign in to, through iOS AutoFill.** Only the login
  or one-time code you pick, after Face ID.
- **The HID-HOP browser extension, if you pair it.** Your computer's browser
  tells the app, through your dongle, which site and which kind of field has
  focus. A login goes only from the phone to the dongle, as keystrokes: after
  you approve it on the phone, or, if you turn on "Start sign-ins without a
  tap" and mark that login for it, by itself when you click into that
  login's field on its saved site while the app is open and unlocked.
- **Files you choose.** A vault backup is written only to a folder you pick,
  sealed with your recovery codes. An import reads only the export file you
  pick.
- **The clipboard.** A password you copy goes on this phone's clipboard only,
  not to your other devices, and is cleared after 60 seconds.
- **Backups of the whole phone.** iCloud or computer backups of your phone
  include the app's files: the vault's files, still encrypted, and the app's
  settings.

## Permissions

- **Bluetooth**: only to talk to your HID-HOP dongle.
- **Face ID**: to open your vault, to confirm changes to it, and, if you turn
  it on, to approve a security key sign-in from this phone.
- **Camera**: to scan the QR code a site shows when you set up one-time
  codes. The app reads the code. It does not save the picture.
- **Motion**: to move the cursor in tilt mode, while you use it. Motion data
  is not kept.
- **NFC**: to read a FIDO2 card you hold to the phone, to check that it works
  as a security key.
- **Notifications**: alerts made on the phone itself, such as new entries in
  your dongle's sign-in log. No notification comes from a server.

## Age range

Where the law requires it, the app asks Apple's Declared Age Range service
for an age range once. The answer is not kept, shown, sent or used to change
anything in the app.

## Children's privacy

The app collects no data from anyone, including children.

## Changes to this policy

If this policy changes, the new version will be posted at this address with a
new date.

## Contact

For questions about this privacy policy, open an issue:
[github.com/nathanabrewer/hid-hop-ios/issues](https://github.com/nathanabrewer/hid-hop-ios/issues)
