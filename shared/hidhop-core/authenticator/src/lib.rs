//! Experimental non-resident CTAP2 authenticator. No transport or key-export operation.
//! The caller supplies fresh hardware entropy and physical presence for each request.
#![no_std]
#![forbid(unsafe_code)]

use hmac::{Hmac, Mac};
use minicbor::{encode::write::Cursor, Decoder, Encoder};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const SLOTS: usize = 8;
pub const HANDLE_LEN: usize = 50;
pub const MAX_MESSAGE: usize = 1024;
pub const NEED_TOUCH: u8 = 0x2f;
const INVALID: u8 = 0x12;
const MISSING: u8 = 0x14;
const NO_CREDENTIALS: u8 = 0x2e;
type Enc<'a> = Encoder<Cursor<&'a mut [u8]>>;

fn mac(root: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Hmac::<Sha256>::new_from_slice(root).expect("HMAC accepts 32 bytes");
    for part in parts {
        h.update(part);
    }
    h.finalize().into_bytes().into()
}

/// Internal dongle key generation, never a transport response. `random` must
/// come from a successful local CSPRNG call; a contribution cannot replace it.
/// Rejecting an all-zero sample is a sanity check, not an RNG health test.
pub fn generate_master_key(
    random: &[u8; 32],
    contribution: Option<&[u8; 32]>,
    slot: u8,
) -> Option<Zeroizing<[u8; 32]>> {
    if slot as usize >= SLOTS || random.iter().all(|b| *b == 0) {
        return None;
    }
    let context = [slot, u8::from(contribution.is_some())];
    let extra: &[u8] = contribution.map_or(&[], |bytes| bytes.as_slice());
    let result = Zeroizing::new(mac(random, &[b"HIDHOP/FIDO2/master/v1", &context, extra]));
    if result.iter().all(|b| *b == 0) {
        None
    } else {
        Some(result)
    }
}

fn credential_key(root: &[u8; 32], rp: &[u8; 32], nonce: &[u8]) -> Result<SigningKey, u8> {
    // Rejection sampling avoids modulo bias; the retry is effectively never needed.
    for counter in 0u8..=255 {
        let scalar = Zeroizing::new(mac(root, &[b"HIDHOP/FIDO2/key/v1", rp, nonce, &[counter]]));
        if let Ok(key) = SigningKey::from_slice(scalar.as_ref()) {
            return Ok(key);
        }
    }
    Err(0x7f)
}

fn handle(root: &[u8; 32], slot: u8, rp: &[u8; 32], nonce: &[u8; 32]) -> [u8; HANDLE_LEN] {
    let mut id = [0u8; HANDLE_LEN];
    id[0] = 1;
    id[1] = slot;
    id[2..34].copy_from_slice(nonce);
    let tag = mac(root, &[b"HIDHOP/FIDO2/handle/v1", rp, &id[..34]]);
    id[34..].copy_from_slice(&tag[..16]);
    id
}

fn valid_handle(root: &[u8; 32], slot: u8, rp: &[u8; 32], id: &[u8]) -> bool {
    if id.len() != HANDLE_LEN || id[0] != 1 || id[1] != slot {
        return false;
    }
    let mut h = Hmac::<Sha256>::new_from_slice(root).expect("valid key length");
    h.update(b"HIDHOP/FIDO2/handle/v1");
    h.update(rp);
    h.update(&id[..34]);
    h.verify_truncated_left(&id[34..]).is_ok()
}

fn map(d: &mut Decoder<'_>) -> Result<u64, u8> {
    d.map().map_err(|_| INVALID)?.ok_or(INVALID)
}
fn array(d: &mut Decoder<'_>) -> Result<u64, u8> {
    d.array().map_err(|_| INVALID)?.ok_or(INVALID)
}
fn skip(d: &mut Decoder<'_>) -> Result<(), u8> {
    d.skip().map_err(|_| INVALID)
}

struct Request<'a> {
    rp: &'a str,
    hash: &'a [u8],
    list: &'a [u8],
    es256: bool,
    user: bool,
    up: bool,
}

fn parse(data: &[u8], make: bool) -> Result<Request<'_>, u8> {
    let mut d = Decoder::new(data);
    let mut r = Request {
        rp: "",
        hash: &[],
        list: &[],
        es256: false,
        user: false,
        up: true,
    };
    let mut seen = 0u32;
    for _ in 0..map(&mut d)? {
        let key = d.u32().map_err(|_| INVALID)?;
        if key < 32 {
            if seen & (1 << key) != 0 {
                return Err(INVALID);
            }
            seen |= 1 << key;
        }
        match (make, key) {
            (true, 1) | (false, 2) => r.hash = d.bytes().map_err(|_| INVALID)?,
            (false, 1) => r.rp = d.str().map_err(|_| INVALID)?,
            (true, 2) => {
                let mut found = false;
                for _ in 0..map(&mut d)? {
                    if d.str().map_err(|_| INVALID)? == "id" {
                        if found {
                            return Err(INVALID);
                        }
                        found = true;
                        r.rp = d.str().map_err(|_| INVALID)?;
                    } else {
                        skip(&mut d)?;
                    }
                }
            }
            (true, 3) => {
                for _ in 0..map(&mut d)? {
                    if d.str().map_err(|_| INVALID)? == "id" {
                        if r.user {
                            return Err(INVALID);
                        }
                        let id = d.bytes().map_err(|_| INVALID)?;
                        if id.is_empty() || id.len() > 64 {
                            return Err(INVALID);
                        }
                        r.user = true;
                    } else {
                        skip(&mut d)?;
                    }
                }
            }
            (true, 4) => {
                for _ in 0..array(&mut d)? {
                    let mut alg = 0;
                    let mut typ = "";
                    for _ in 0..map(&mut d)? {
                        match d.str().map_err(|_| INVALID)? {
                            "alg" => alg = d.i32().map_err(|_| INVALID)?,
                            "type" => typ = d.str().map_err(|_| INVALID)?,
                            _ => skip(&mut d)?,
                        }
                    }
                    r.es256 |= alg == -7 && typ == "public-key";
                }
            }
            (true, 5) | (false, 3) => {
                let start = d.position();
                skip(&mut d)?;
                r.list = &data[start..d.position()];
            }
            (true, 7) | (false, 5) => {
                for _ in 0..map(&mut d)? {
                    let name = d.str().map_err(|_| INVALID)?;
                    let value = d.bool().map_err(|_| INVALID)?;
                    if (name == "rk" || name == "uv") && value {
                        return Err(0x2b);
                    }
                    if make && name == "up" {
                        return Err(0x2c);
                    }
                    if !make && name == "up" {
                        r.up = value;
                    }
                }
            }
            // No clientPIN protocol: do not silently ignore verification requests.
            (true, 8..=9) | (false, 6..=7) => return Err(0x2b),
            _ => skip(&mut d)?,
        }
    }
    if d.position() != data.len() {
        return Err(INVALID);
    }
    if r.rp.is_empty() || r.hash.is_empty() || (make && !r.user) {
        return Err(MISSING);
    }
    if r.rp.len() > 253 || r.hash.len() != 32 {
        return Err(INVALID);
    }
    if make && !r.es256 {
        return Err(0x26);
    }
    Ok(r)
}

fn find_handle<'a>(
    list: &'a [u8],
    root: &[u8; 32],
    slot: u8,
    rp: &[u8; 32],
) -> Result<Option<&'a [u8]>, u8> {
    if list.is_empty() {
        return Ok(None);
    }
    let mut d = Decoder::new(list);
    let mut result = None;
    for _ in 0..array(&mut d)? {
        let mut id = &[][..];
        let mut typ = "";
        for _ in 0..map(&mut d)? {
            match d.str().map_err(|_| INVALID)? {
                "id" => id = d.bytes().map_err(|_| INVALID)?,
                "type" => typ = d.str().map_err(|_| INVALID)?,
                _ => skip(&mut d)?,
            }
        }
        if typ == "public-key" && valid_handle(root, slot, rp, id) && result.is_none() {
            result = Some(id);
        }
    }
    if d.position() != list.len() {
        return Err(INVALID);
    }
    Ok(result)
}

fn info(e: &mut Enc<'_>) -> Result<(), u8> {
    e.map(5)
        .and_then(|e| {
            e.u8(1)?
                .array(1)?
                .str("FIDO_2_0")?
                .u8(3)?
                .bytes(&[0u8; 16])?
                .u8(4)?
                .map(2)?
                .str("rk")?
                .bool(false)?
                .str("up")?
                .bool(true)?
                .u8(5)?
                .u32(MAX_MESSAGE as u32)?
                .u8(10)?
                .array(1)?
                .map(2)?
                .str("alg")?
                .i8(-7)?
                .str("type")?
                .str("public-key")
        })
        .map(|_| ())
        .map_err(|_| 0x7f)
}

fn process(
    roots: &[[u8; 32]; SLOTS],
    occupied: u8,
    active: u8,
    input: &[u8],
    nonce: &[u8; 32],
    touched: bool,
    e: &mut Enc<'_>,
) -> Result<(), u8> {
    if input == [4] {
        return info(e);
    }
    let make = match input.first() {
        Some(1) => true,
        Some(2) => false,
        _ => return Err(1),
    };
    let r = parse(&input[1..], make)?;
    if active as usize >= SLOTS || occupied & (1 << active) == 0 {
        return Err(NO_CREDENTIALS);
    }
    let root = &roots[active as usize];
    let rp: [u8; 32] = Sha256::digest(r.rp.as_bytes()).into();
    let existing = find_handle(r.list, root, active, &rp)?;
    if !make && existing.is_none() {
        return Err(NO_CREDENTIALS);
    }
    if (make || r.up) && !touched {
        return Err(NEED_TOUCH);
    }
    if make && existing.is_some() {
        return Err(0x19);
    }
    let id = if make {
        handle(root, active, &rp, nonce)
    } else {
        existing.unwrap().try_into().map_err(|_| INVALID)?
    };
    let key = credential_key(root, &rp, &id[2..34])?;
    let mut auth = [0u8; 256];
    auth[..32].copy_from_slice(&rp);
    auth[32] = if make {
        0x41
    } else {
        u8::from(r.up && touched)
    };
    // Silent USB preflight gets UP=0; it cannot be upgraded to a valid WebAuthn
    // login because the flags are signed. UV is NEVER asserted.
    // signCount remains zero: this implementation does not provide a counter.
    if make {
        auth[53..55].copy_from_slice(&(HANDLE_LEN as u16).to_be_bytes());
        auth[55..55 + HANDLE_LEN].copy_from_slice(&id);
        let public = key.verifying_key().to_encoded_point(false);
        let mut cose = Encoder::new(Cursor::new(&mut auth[55 + HANDLE_LEN..]));
        cose.map(5)
            .and_then(|e| {
                e.i8(1)?
                    .i8(2)?
                    .i8(3)?
                    .i8(-7)?
                    .i8(-1)?
                    .i8(1)?
                    .i8(-2)?
                    .bytes(public.x().unwrap())?
                    .i8(-3)?
                    .bytes(public.y().unwrap())
            })
            .map_err(|_| 0x7f)?;
        let len = 55 + HANDLE_LEN + cose.writer().position();
        e.map(3)
            .and_then(|e| {
                e.u8(1)?
                    .str("none")?
                    .u8(2)?
                    .bytes(&auth[..len])?
                    .u8(3)?
                    .map(0)
            })
            .map_err(|_| 0x7f)?;
    } else {
        let mut signed = [0u8; 69];
        signed[..37].copy_from_slice(&auth[..37]);
        signed[37..].copy_from_slice(r.hash);
        let sig: Signature = key.sign(&signed);
        let der = sig.to_der();
        e.map(3)
            .and_then(|e| {
                e.u8(1)?
                    .map(2)?
                    .str("id")?
                    .bytes(&id)?
                    .str("type")?
                    .str("public-key")?
                    .u8(2)?
                    .bytes(&auth[..37])?
                    .u8(3)?
                    .bytes(der.as_bytes())
            })
            .map_err(|_| 0x7f)?;
    }
    Ok(())
}

/// Returns a CTAP status byte plus CBOR. Output never contains roots/private scalars.
/// `touched` MUST be fresh physical user presence bound to this exact USB request.
pub fn respond(
    roots: &[[u8; 32]; SLOTS],
    occupied: u8,
    active: u8,
    input: &[u8],
    nonce: &[u8; 32],
    touched: bool,
    out: &mut [u8],
) -> usize {
    if out.is_empty() {
        return 0;
    }
    out.fill(0);
    if input.is_empty() || input.len() > MAX_MESSAGE {
        out[0] = 3;
        return 1;
    }
    let mut e = Encoder::new(Cursor::new(&mut out[1..]));
    match process(roots, occupied, active, input, nonce, touched, &mut e) {
        Ok(()) => 1 + e.writer().position(),
        Err(status) => {
            out.fill(0);
            out[0] = status;
            1
        }
    }
}
