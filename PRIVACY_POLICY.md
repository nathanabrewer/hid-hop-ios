# Privacy Policy for HID-HOP

**Last updated: December 8, 2026**

This policy covers the app as it is being built. Some features it describes
arrive in versions after the one now in the App Store.

## In short

The HID-HOP app ("the app") has no account, no server, no analytics, no
advertising and no tracking. It makes no network requests of its own. Nothing
you keep in it is sent to the project. What it gives iOS, your dongle or your
browser, and only when you use the feature, is listed below. The app's source
code is published so that anyone can read and audit it.

## What the app keeps on your phone

- **Your vault**: the logins, notes, one-time code secrets and files you put
  in it. They are stored encrypted on this phone, in storage the app shares
  only with its own AutoFill extension. The vault opens with Face ID or with
  one of your recovery codes. The project never receives it and cannot open
  it.
- **Your settings**, such as touchpad sensitivity and haptic feedback.
- **The dongles you have paired and your browser pairings**, so the app can
  reconnect to them.
- **The PIN of each dongle you unlock**, in this phone's Keychain, so the app
  can reconnect without asking you again. It is not synced to your other
  devices.
- **What the app reads from your dongle**, such as its sign-in log.

## Where data goes, and only when you use the feature

- **Your HID-HOP dongle, over Bluetooth.** Keystrokes, mouse and media
  commands, a login you choose to type, and the requests that manage the
  dongle. The connection is direct between your phone and your dongle.
- **The app or website you sign in to, through iOS AutoFill.** Only the login
  or one-time code you pick, after Face ID.
- **iOS, if you turn on suggestions above the keyboard.** The app gives iOS
  each login's site address and username (or the login's name, if it has no
  username), so iOS can offer it in Safari and in apps. Never a password or a
  code. With suggestions off, iOS is given nothing.
- **The HID-HOP browser extension, if you pair it.** Your computer's browser
  tells the app, through your dongle, which site and which kind of field has
  focus. A login goes only from the phone to the dongle, as keystrokes: after
  you approve it on the phone, or, if you turn on "Start sign-ins without a
  tap" and mark that login for it, by itself when you click into that
  login's field on its saved site while the app is open and unlocked.
- **Files you choose.** A vault backup is written only to a folder you pick,
  sealed with your recovery codes. If that folder is in iCloud Drive or another
  cloud service, the backup is stored there. An import reads only the export
  file you pick.
- **The clipboard.** A password you copy goes on this phone's clipboard only,
  not to your other devices, and is cleared after 60 seconds. A tap on Paste
  reads the clipboard once and types what it holds on your computer through
  the dongle.
- **Backups of the whole phone.** iCloud or computer backups of your phone
  include the app's files: the vault's files, still encrypted, the app's copy
  of your dongle's sign-in log, the dongles you have paired, and the app's
  settings. Saved dongle PINs, browser pairings and the key Face ID guards
  belong to this phone and are not restored to another one.
- **Links you tap.** A few links in the app (to the project on GitHub, to the
  Public Suffix List the app uses, and to two sites that test security keys)
  open in your browser, only when you tap them.
- **A made-up setup code, if you tap "Check it"** under "Choose the app for
  setup codes". The app opens a setup link with a random secret, so you can
  see which app iOS gives setup codes to. It holds nothing of yours.

## Permissions

- **Bluetooth**: only to talk to your HID-HOP dongle.
- **Face ID**: to open your vault, to confirm changes to it, and to fill a
  login through AutoFill. Erasing the app's data asks for Face ID or your
  phone's passcode.
- **Camera**: to scan the QR code a site shows when you set up one-time
  codes. The app reads the code. It does not save the picture.
- **Motion**: to move the cursor in tilt mode, while you use it. Motion data
  is not kept.
- **NFC**: to read a FIDO2 card you hold to the phone, to check that it works
  as a security key.
- **Notifications**: alerts made on the phone itself, such as new entries in
  your dongle's sign-in log. No notification comes from a server. A sign-in
  alert can name the site. Whether iOS shows that on the lock screen depends
  on your notification preview setting.

## Age range

Each time the app starts, until a request has been answered, it asks Apple's
Declared Age Range service whether the law where you are requires an age
range. Only if it does, the app asks for one, with a single age gate, and
Apple handles that request. The answer is not kept, shown, sent or used to
change anything in the app.

## Deleting your data

**Delete the vault**, in Vault settings, removes the vault, this phone's keys
for it, your browser pairings, this phone's list of backups and the list of
logins it gave iOS. Backup files stay where you saved them. **Erase HID-HOP
from this phone** removes the vault, the app's Keychain items, its files and
settings, its notifications and the list of logins it gave iOS. If HID-HOP is
switched off for AutoFill, iOS won't let it clear that list. After Delete the
vault the app tells you so, and iOS keeps the list until HID-HOP is switched
on again and the app is next opened, which clears it. The erase tells you
too, and asks you to switch HID-HOP on and erase again.

## Children's privacy

The app collects no data from anyone, including children.

## Changes to this policy

If this policy changes, the new version will be posted at this address with a
new date.

## Contact

For questions about this privacy policy, open an issue:
[github.com/nathanabrewer/hid-hop-ios/issues](https://github.com/nathanabrewer/hid-hop-ios/issues)
