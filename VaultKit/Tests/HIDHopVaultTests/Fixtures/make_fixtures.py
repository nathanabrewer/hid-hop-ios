#!/usr/bin/env python3
"""Builds the test fixtures. Every value here is made up.

    python3 make_fixtures.py        # writes sample.1pux next to this file and
                                    # prints the browser-context test vector
"""
import hashlib, hmac, json, struct, zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def field(title, kind, value, fid=""):
    return {"title": title, "id": fid or title.replace(" ", "_"), "value": {kind: value},
            "guarded": False, "multiline": False, "dontGenerate": False,
            "inputTraits": {"keyboard": "default", "correction": "default", "capitalization": "default"}}


def item(uuid, category, title, details, overview=None, fav=0, state="active", created=1700000000, updated=1710000000):
    ov = {"subtitle": "", "title": title, "url": "", "urls": [], "tags": [], "ps": 0, "pbe": 0.0, "pgrng": False}
    ov.update(overview or {})
    d = {"loginFields": [], "notesPlain": "", "sections": [], "passwordHistory": []}
    d.update(details)
    return {"uuid": uuid, "favIndex": fav, "createdAt": created, "updatedAt": updated, "state": state,
            "categoryUuid": category, "details": d, "overview": ov}


PDF = b"%PDF-1.4 fake passport scan " + bytes(range(256)) * 8
KEYFILE = b"-----BEGIN FAKE LICENSE-----\nABCDEF\n-----END FAKE LICENSE-----\n"

personal = [
    item("login0001", "001", "GitHub", {
        "loginFields": [
            {"value": "octo-sam", "id": "", "name": "login", "fieldType": "T", "designation": "username"},
            {"value": "correct horse battery staple 9!", "id": "", "name": "password", "fieldType": "P", "designation": "password"},
            {"value": "on", "id": "", "name": "remember_me", "fieldType": "C"},
        ],
        "notesPlain": "Recovery codes are in the safe.\nSecond line.",
        "sections": [
            {"title": "", "name": "add more", "fields": [
                field("one-time password", "totp", "otpauth://totp/GitHub:octo-sam?secret=JBSWY3DPEHPK3PXP&issuer=GitHub", "TOTP_1"),
                field("recovery email", "email", {"email_address": "sam@example.org", "provider": None}),
            ]},
            {"title": "Security questions", "name": "Section_q", "fields": [
                field("first pet", "concealed", "Biscuit"),
                field("signed up", "date", 1262347200),
                field("support line", "phone", "+1 555 0100"),
                field("license file", "file", {"fileName": "license.key", "documentId": "docfile0001", "decryptedSize": len(KEYFILE)}),
            ]},
        ],
        "passwordHistory": [{"value": "old-password-1", "time": 1600000000}, {"value": "old-password-2", "time": 1650000000}],
    }, {"subtitle": "octo-sam", "url": "https://github.com/login", "tags": ["dev", "work/code"],
        "urls": [{"label": "website", "url": "https://github.com/login"}, {"label": "gist", "url": "https://gist.github.com"}]},
        fav=1),
    item("login0002", "001", "Bücher Shop", {
        "loginFields": [
            {"value": "sam@example.org", "id": "", "name": "email", "fieldType": "E", "designation": "username"},
            {"value": "pässwört", "id": "", "name": "pw", "fieldType": "P", "designation": "password"},
        ]}, {"url": "https://www.example.co.uk/account", "urls": [{"label": "", "url": "https://www.example.co.uk/account"}]}),
    item("pass0001", "005", "Garage door code", {"password": "4812"}),
    item("note0001", "003", "Wi-Fi at the cabin", {"notesPlain": "SSID: Cabin\nKey: pinecone-42"}, state="archived"),
    item("card0001", "002", "Visa", {"sections": [{"title": "", "name": "", "fields": [
        field("cardholder name", "string", "Sam Example", "cardholder"),
        field("type", "creditCardType", "visa", "type"),
        field("number", "creditCardNumber", "4111111111111111", "ccnum"),
        field("verification number", "concealed", "123", "cvv"),
        field("expiry date", "monthYear", 202912, "expiry"),
    ]}]}),
    item("ident0001", "004", "Sam Example", {"sections": [{"title": "Address", "name": "address", "fields": [
        field("address", "address", {"street": "1 Main St", "city": "Springfield", "country": "us", "zip": "12345", "state": "IL"}),
        field("gender", "gender", "male"),
    ]}]}),
    item("doc0001", "006", "Passport scan", {"documentAttributes": {"fileName": "passport.pdf", "documentId": "docpass0001", "decryptedSize": len(PDF)}}),
    item("ssh0001", "114", "Deploy key", {"sections": [{"title": "", "name": "", "fields": [
        field("private key", "sshKey", {"privateKey": "-----BEGIN PRIVATE KEY-----\nFAKE\n-----END PRIVATE KEY-----\n",
              "metadata": {"privateKey": "", "publicKey": "ssh-ed25519 AAAAFAKE", "fingerprint": "SHA256:fake", "keyType": "ed25519"}}),
    ]}]}),
    item("odd0001", "999", "Future category", {"sections": [{"title": "", "name": "", "fields": [field("hologram", "hologram", {"a": 1})]}]}),
]
family = [
    item("login0003", "001", "Streaming", {"loginFields": [
        {"value": "family@example.org", "id": "", "name": "user", "fieldType": "T", "designation": "username"},
        {"value": "popcorn-TIME-77", "id": "", "name": "pass", "fieldType": "P", "designation": "password"}]},
        {"url": "stream.example.com", "urls": [{"label": "", "url": "stream.example.com"}], "tags": ["family"]}),
]
export = {"accounts": [{"attrs": {"accountName": "Example Family", "name": "Sam", "email": "sam@example.org",
                                  "uuid": "ACCT", "domain": "https://example.1password.com/"},
                        "vaults": [{"attrs": {"uuid": "v1", "desc": "", "name": "Personal", "type": "P"}, "items": personal},
                                   {"attrs": {"uuid": "v2", "desc": "", "name": "Family", "type": "U"}, "items": family}]}]}

with zipfile.ZipFile(HERE / "sample.1pux", "w") as z:
    z.writestr("export.attributes", json.dumps({"version": 3, "description": "1Password Unencrypted Export", "createdAt": 1710000000}),
               compress_type=zipfile.ZIP_DEFLATED)
    z.writestr("export.data", json.dumps(export), compress_type=zipfile.ZIP_DEFLATED)
    z.writestr("files/docpass0001__passport.pdf", PDF, compress_type=zipfile.ZIP_DEFLATED)
    z.writestr("files/docfile0001__license.key", KEYFILE, compress_type=zipfile.ZIP_STORED)
print("wrote", HERE / "sample.1pux", (HERE / "sample.1pux").stat().st_size, "bytes")


# ---- browser-context vector (docs/browser-context.md), computed independently of the Swift and JS code
def hkdf(key, info, n=32):
    prk = hmac.new(b"\0" * 32, key, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()[:n]


K = bytes(range(32))
ks, kf, km = (hkdf(K, b"hidhop/ctx/v1/" + leaf) for leaf in (b"site", b"fp", b"mac"))
ts, n, kind, flags, state, element, tab = 1794650000, 1042, ord("p"), 3, 3, 0x9C1F, 0x51A7
sites = ["https://login.example.co.uk", "https://example.co.uk", "https://co.uk"]
filler = bytes(range(0xA0, 0xA8))                       # the one unused slot (random in the extension)
msg = struct.pack(">BIIBBBHHB", 2, ts, n, kind, flags, state, element, tab, 4)
for s in sites:
    d = hmac.new(ks, s.encode(), hashlib.sha256).digest()[:16]
    msg += hmac.new(kf, struct.pack(">II", ts, n) + d, hashlib.sha256).digest()[:8]
msg += filler
msg += hmac.new(km, msg, hashlib.sha256).digest()[:8]
print("context message:", msg.hex())
print("site digest    :", hmac.new(ks, sites[1].encode(), hashlib.sha256).digest()[:16].hex())
print("pairing text   :", (K + hashlib.sha256(K).digest()[:4]).hex())
