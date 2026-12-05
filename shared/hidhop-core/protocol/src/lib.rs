//! Existing HID-HOP v1 wire protocol. No allocation, OS, transport, or vault.
#![no_std]
#![forbid(unsafe_code)]

pub const MAX_PACKET: usize = 128;
pub const MAX_TEXT: usize = 64;
pub const MAX_NAME: usize = 20;
pub const MAX_PIN: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    UnsupportedCommand = 1,
    InvalidArgument = 2,
    BufferTooSmall = 3,
    InvalidFrame = 4,
}

/// An owned, bounded packet; neither encoder nor transport retains input memory.
pub struct Packet {
    bytes: [u8; MAX_PACKET],
    len: usize,
}

impl Packet {
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

fn byte(value: i64) -> Result<u8, Error> {
    u8::try_from(value).map_err(|_| Error::InvalidArgument)
}

fn se_slot(value: i64) -> Result<u8, Error> {
    match value {
        0..=15 => Ok(value as u8),
        _ => Err(Error::InvalidArgument),
    }
}

/// One status-light setting: a value below `count`, as the firmware defines
/// them (docs/STATUS-LIGHT.md in the firmware repository).
fn light_value(value: i64, count: i64) -> Result<u8, Error> {
    if (0..count).contains(&value) {
        Ok(value as u8)
    } else {
        Err(Error::InvalidArgument)
    }
}

/// A value in `0..count`, for the sign-in log's burst slots (16), burst
/// halves (2) and site entries (8).
fn below(value: i64, count: i64) -> Result<u8, Error> {
    if (0..count).contains(&value) {
        Ok(value as u8)
    } else {
        Err(Error::InvalidArgument)
    }
}

/// The sign-in log's new format (docs/AUDIT-LOG-TOUCHLESS.md, section 4, in
/// the firmware repository): sizes of the answers, checked exactly.
pub const LOG_STATS_LEN: usize = 27;
/// Stats from firmware that gives each log a random identity: the 27 bytes
/// above, then the 8-byte log id at offset 27.
pub const LOG_STATS_ID_LEN: usize = 35;
pub const LOG_ID_LEN: usize = 8;
pub const LOG_UPDATED_MAX: usize = 13;
pub const LOG_BURST_HALF: usize = 52;
pub const LOG_SITE_LEN: usize = 36;
pub const LOG_RECORD_LEN: usize = 60;
pub const LOG_BURST_SLOTS: i64 = 16;
pub const LOG_SITES: i64 = 8;

/// The log id carried by a stats body (0xF2): `Some` for the 35 bytes of
/// firmware that gives each log an identity, `None` for the 27 bytes of
/// firmware before it (and for anything else).
pub fn log_id(stats: &[u8]) -> Option<[u8; LOG_ID_LEN]> {
    if stats.len() != LOG_STATS_ID_LEN {
        return None;
    }
    let mut id = [0u8; LOG_ID_LEN];
    id.copy_from_slice(&stats[LOG_STATS_LEN..LOG_STATS_ID_LEN]);
    Some(id)
}

fn action(value: i64) -> Result<u8, Error> {
    match value {
        0..=2 => Ok(value as u8),
        _ => Err(Error::InvalidArgument),
    }
}

/// Encode one command. Arguments are semantic values, not pre-encoded payloads.
///
/// mouseMove: dx,dy; click: buttons,action; scroll: vertical,horizontal;
/// type/combo: modifiers + data; key: modifiers,keycode,action;
/// media: usage,action; ping: timestamp,sequence; GPIO set: index,state.
/// Name/PIN commands use data. Commands without a payload ignore arguments.
/// Secure element: info (0xe8) has no payload; challenge (0xea): slot + 32
/// data bytes; public key (0xec): slot. Slots are 0..15. For their replies
/// (0xe9, 0xeb, 0xed) `decode` checks only the frame; the native side parses
/// the payload and joins the two frames of a successful answer.
/// Status light: get (0xee) has no payload; set (0xef): mode (0..3), motion
/// (0..1). The reply (0xf0) is status, mode, motion: exactly three bytes,
/// returned as values 0..2 for the native side to interpret.
/// Sign-in log, new format: announce (0xf1) carries the format, which must be
/// 2; stats (0xf3) has no payload; updated since (0xf4): since u32, from_seq
/// u32; one burst half (0xf6): index 0..15, part 0..1; one site entry
/// (0xf8): index 0..15, entry 0..7.
///
/// The legacy byte truncation limits are intentionally preserved. This is not
/// Unicode text delivery: the current firmware's keyboard-type command is ASCII.
pub fn encode(command: u8, args: [i64; 3], data: &[u8]) -> Result<Packet, Error> {
    let [a, b, c] = args;
    let mut packet = Packet {
        bytes: [0; MAX_PACKET],
        len: 2,
    };
    packet.bytes[0] = command;
    let p = &mut packet.bytes[2..];
    let len = match command {
        0x01 => {
            let x = i16::try_from(a).map_err(|_| Error::InvalidArgument)?;
            let y = i16::try_from(b).map_err(|_| Error::InvalidArgument)?;
            p[..2].copy_from_slice(&x.to_le_bytes());
            p[2..4].copy_from_slice(&y.to_le_bytes());
            4
        }
        0x02 => {
            p[0] = byte(a)?;
            p[1] = action(b)?;
            2
        }
        0x03 => {
            p[0] = i8::try_from(a).map_err(|_| Error::InvalidArgument)? as u8;
            p[1] = i8::try_from(b).map_err(|_| Error::InvalidArgument)? as u8;
            2
        }
        0x04 | 0x05 | 0x42 | 0x4a | 0x81 | 0x83 | 0x84 | 0x85 | 0x86 | 0xd0 | 0xe8 | 0xee | 0xf3 => 0,
        // Announce the sign-in log's new format for this connection. Format 2
        // is the only one defined; anything else would leave the connection
        // on today's ops while the app believed otherwise, so it is refused.
        0xf1 => {
            if a != 2 {
                return Err(Error::InvalidArgument);
            }
            p[0] = 2;
            1
        }
        // Records updated since an update counter, paged by sequence number.
        0xf4 => {
            let since = u32::try_from(a).map_err(|_| Error::InvalidArgument)?;
            let from = u32::try_from(b).map_err(|_| Error::InvalidArgument)?;
            p[..4].copy_from_slice(&since.to_le_bytes());
            p[4..8].copy_from_slice(&from.to_le_bytes());
            8
        }
        // Half of one burst: slot, then part.
        0xf6 => {
            p[0] = below(a, LOG_BURST_SLOTS)?;
            p[1] = below(b, 2)?;
            2
        }
        // One entry of a burst's silent-site list: slot, then entry.
        0xf8 => {
            p[0] = below(a, LOG_BURST_SLOTS)?;
            p[1] = below(b, LOG_SITES)?;
            2
        }
        // Status light: mode (normal, dim, quiet, dark), then motion (on,
        // reduced). A value the dongle does not define is refused here so it
        // can never be sent; the dongle would answer it with "bad request".
        0xef => {
            p[0] = light_value(a, 4)?;
            p[1] = light_value(b, 2)?;
            2
        }
        // Secure-element challenge: slot (0..15), then exactly 32 challenge
        // bytes. A short or long challenge, or a slot the element does not
        // have, is refused here so it can never be sent: the dongle hashes a
        // fixed-size message and answers anything else with "bad request".
        0xea => {
            if data.len() != 32 {
                return Err(Error::InvalidArgument);
            }
            p[0] = se_slot(a)?;
            p[1..33].copy_from_slice(data);
            33
        }
        // Secure-element public key for one slot (0..15).
        0xec => {
            p[0] = se_slot(a)?;
            1
        }
        // FIDO2 audit-log fetch: one record by ring index (u16, little-endian).
        0xd1 => {
            let idx = u16::try_from(a).map_err(|_| Error::InvalidArgument)?;
            p[..2].copy_from_slice(&idx.to_le_bytes());
            2
        }
        // Phone clock for the dongle's time anchor: unix seconds (u32), ms (u16).
        0xd4 => {
            let secs = u32::try_from(a).map_err(|_| Error::InvalidArgument)?;
            let ms = u16::try_from(b).ok().filter(|ms| *ms < 1000).ok_or(Error::InvalidArgument)?;
            p[..4].copy_from_slice(&secs.to_le_bytes());
            p[4..6].copy_from_slice(&ms.to_le_bytes());
            6
        }
        // One fragment of a CTAP PIN-management request:
        // offset (u16), total length (u16), then up to 56 bytes.
        0xda => {
            let off = u16::try_from(a).map_err(|_| Error::InvalidArgument)?;
            let total = u16::try_from(b).map_err(|_| Error::InvalidArgument)?;
            if data.is_empty() || data.len() > 56 || off as usize + data.len() > total as usize {
                return Err(Error::InvalidArgument);
            }
            p[..2].copy_from_slice(&off.to_le_bytes());
            p[2..4].copy_from_slice(&total.to_le_bytes());
            p[4..4 + data.len()].copy_from_slice(data);
            4 + data.len()
        }
        // Offer phone verification (Face ID) to the dongle: enabled (0/1).
        0xdc => {
            p[0] = match a {
                0 | 1 => a as u8,
                _ => return Err(Error::InvalidArgument),
            };
            1
        }
        // Answer to a verification ask: ask id (1..255), approved (0/1).
        0xde => {
            p[0] = match u8::try_from(a) {
                Ok(id) if id != 0 => id,
                _ => return Err(Error::InvalidArgument),
            };
            p[1] = match b {
                0 | 1 => b as u8,
                _ => return Err(Error::InvalidArgument),
            };
            2
        }
        // Time anchor by index (u8, 0 = newest power session).
        0xd6 => {
            p[0] = byte(a)?;
            1
        }
        0x20 | 0x22 => {
            let limit = if command == 0x20 { MAX_TEXT } else { 6 };
            let n = data.len().min(limit);
            p[0] = byte(a)?;
            p[1] = n as u8;
            p[2..2 + n].copy_from_slice(&data[..n]);
            2 + n
        }
        0x21 | 0x23 => {
            p[0] = byte(a)?;
            p[1] = byte(b)?;
            p[2] = action(c)?;
            3
        }
        0x24 => {
            let usage = u16::try_from(a).map_err(|_| Error::InvalidArgument)?;
            p[..2].copy_from_slice(&usage.to_le_bytes());
            p[2] = action(b)?;
            3
        }
        0x40 => {
            let timestamp = u32::try_from(a).map_err(|_| Error::InvalidArgument)?;
            let sequence = u32::try_from(b).map_err(|_| Error::InvalidArgument)?;
            p[..4].copy_from_slice(&timestamp.to_le_bytes());
            p[4..8].copy_from_slice(&sequence.to_le_bytes());
            8
        }
        0x46..=0x48 => {
            let limit = if command == 0x46 { MAX_NAME } else { MAX_PIN };
            let n = data.len().min(limit);
            p[0] = n as u8;
            p[1..1 + n].copy_from_slice(&data[..n]);
            1 + n
        }
        0x80 | 0x82 => {
            p[0] = byte(a)?;
            p[1] = byte(b)?;
            2
        }
        _ => return Err(Error::UnsupportedCommand),
    };
    packet.bytes[1] = len as u8;
    packet.len += len;
    Ok(packet)
}

/// Decoded fields; text borrows the caller's packet for the duration of parsing.
/// Field order follows protocol.h. Unknown commands have no interpreted fields.
#[derive(Debug, PartialEq, Eq)]
pub struct Response<'a> {
    pub command: u8,
    pub values: [u32; 5],
    pub text: &'a [u8],
}

pub fn decode(frame: &[u8]) -> Result<Response<'_>, Error> {
    if frame.len() < 2 || frame.len() > MAX_PACKET || frame[1] as usize + 2 != frame.len() {
        return Err(Error::InvalidFrame);
    }
    let p = &frame[2..];
    let expected = match frame[0] {
        0x41 | 0x43 => Some(8),
        0x49 | 0xe0 => Some(2),
        0x87 => Some(7),
        0xd2 => Some(8),
        0xd5 => Some(7),
        0xf0 => Some(3),
        0xfa => Some(LOG_RECORD_LEN),
        0xfb => Some(2),
        _ => None,
    };
    if expected.is_some_and(|n| p.len() != n) {
        return Err(Error::InvalidFrame);
    }
    let mut r = Response {
        command: frame[0],
        values: [0; 5],
        text: &[],
    };
    let u16_at = |i: usize| u16::from_le_bytes([p[i], p[i + 1]]) as u32;
    let u32_at = |i: usize| u32::from_le_bytes([p[i], p[i + 1], p[i + 2], p[i + 3]]);
    match r.command {
        0x41 => {
            r.values[0] = u32_at(0);
            r.values[1] = u32_at(4);
        }
        0x43 => {
            for (i, value) in p[..4].iter().enumerate() {
                r.values[i] = *value as u32;
            }
            r.values[4] = u32_at(4);
        }
        0x49 | 0xe0 => {
            r.values[0] = p[0] as u32;
            r.values[1] = p[1] as u32;
        }
        0x4b => {
            if p.is_empty() || p[0] as usize > MAX_NAME || p[0] as usize + 1 != p.len() {
                return Err(Error::InvalidFrame);
            }
            r.text = &p[1..];
        }
        0x87 => {
            r.values = [p[0] as u32, p[1] as u32, p[2] as u32, u16_at(3), u16_at(5)];
        }
        // FIDO2 audit-log info: count (u16), next_seq (u32), boot (u16).
        0xd2 => {
            r.values[0] = u16_at(0);
            r.values[1] = u32_at(2);
            r.values[2] = u16_at(6);
        }
        // FIDO2 audit-log record: the raw record, 60 bytes (47 if older
        // firmware wrote it), empty if the index is out of range. A record may
        // never grow past MAX_TEXT: older apps decode it with this same bound.
        0xd3 => {
            if p.len() > MAX_TEXT {
                return Err(Error::InvalidFrame);
            }
            r.text = p;
        }
        // Time state: boot (u16), uptime_ms (u32), stored anchors (u8).
        0xd5 => {
            r.values[0] = u16_at(0);
            r.values[1] = u32_at(2);
            r.values[2] = p[6] as u32;
        }
        // Status light settings in force: status, mode, motion. The values
        // are passed on as they came; the native side decides what an
        // unfamiliar one means.
        0xf0 => {
            r.values[0] = p[0] as u32;
            r.values[1] = p[1] as u32;
            r.values[2] = p[2] as u32;
        }
        // One 12-byte time anchor (empty if index out of range).
        0xd7 => {
            if !p.is_empty() && p.len() != 12 {
                return Err(Error::InvalidFrame);
            }
            r.text = p;
        }
        // Pushed log event: count (u16), next_seq (u32), boot (u16), then the
        // new 47-byte record when the phone holds an unlocked session.
        0xd8 => {
            if p.len() != 8 && p.len() != 8 + 47 {
                return Err(Error::InvalidFrame);
            }
            r.values[0] = u16_at(0);
            r.values[1] = u32_at(2);
            r.values[2] = u16_at(6);
            r.text = &p[8..];
        }
        // Sign-in log stats, new format: 27 bytes from firmware before the
        // log id, 35 with it, nothing else. The first five fields are
        // returned as values: format, count, next_seq, boot, update. The
        // whole body is the text, for the native side to read the totals,
        // the open burst, the epochs and the log id (see `log_id`) at their
        // fixed offsets.
        0xf2 => {
            if p.len() != LOG_STATS_LEN && p.len() != LOG_STATS_ID_LEN {
                return Err(Error::InvalidFrame);
            }
            r.values = [p[0] as u32, u16_at(1), u32_at(3), u16_at(7), u32_at(9)];
            r.text = p;
        }
        // Records updated since a counter: next_from (u32, 0xFFFFFFFF when
        // done), n (u8, at most 13), then n sequence numbers (u32 each).
        0xf5 => {
            if p.len() < 5 {
                return Err(Error::InvalidFrame);
            }
            let n = p[4] as usize;
            if n > LOG_UPDATED_MAX || p.len() != 5 + 4 * n {
                return Err(Error::InvalidFrame);
            }
            r.values[0] = u32_at(0);
            r.values[1] = n as u32;
            r.text = &p[5..];
        }
        // Half a burst: slot, part, then 52 bytes; only slot and part when the
        // slot holds no burst.
        0xf7 => {
            if p.len() != 2 && p.len() != 2 + LOG_BURST_HALF {
                return Err(Error::InvalidFrame);
            }
            if p.len() > 2 && (p[0] as i64 >= LOG_BURST_SLOTS || p[1] > 1) {
                return Err(Error::InvalidFrame);
            }
            r.values[0] = p[0] as u32;
            r.values[1] = p[1] as u32;
            r.text = &p[2..];
        }
        // One silent-site entry: slot, entries, entry, then the 36-byte
        // entry only when entry < entries.
        0xf9 => {
            if p.len() != 3 && p.len() != 3 + LOG_SITE_LEN {
                return Err(Error::InvalidFrame);
            }
            if p[1] as i64 > LOG_SITES {
                return Err(Error::InvalidFrame);
            }
            if p.len() > 3 && (p[0] as i64 >= LOG_BURST_SLOTS || p[2] >= p[1]) {
                return Err(Error::InvalidFrame);
            }
            r.values[0] = p[0] as u32;
            r.values[1] = p[1] as u32;
            r.values[2] = p[2] as u32;
            r.text = &p[3..];
        }
        // A record pushed on every write, new or in place: the whole 60 bytes.
        0xfa => {
            r.values[0] = u32_at(1);
            r.text = p;
        }
        // A burst event: what (2 begun, 3 written, 4 site list written), slot.
        0xfb => {
            r.values[0] = p[0] as u32;
            r.values[1] = p[1] as u32;
        }
        // Verification ask pushed by the dongle: ask id (u8), then the RP ID.
        0xdd => {
            if p.is_empty() || p[0] == 0 || p.len() - 1 > 58 {
                return Err(Error::InvalidFrame);
            }
            r.values[0] = p[0] as u32;
            r.text = &p[1..];
        }
        // One fragment of a CTAP response: offset (u16), total (u16), bytes.
        0xdb => {
            if p.len() < 5 || p.len() - 4 > MAX_TEXT {
                return Err(Error::InvalidFrame);
            }
            r.values[0] = u16_at(0);
            r.values[1] = u16_at(2);
            if r.values[0] as usize + (p.len() - 4) > r.values[1] as usize {
                return Err(Error::InvalidFrame);
            }
            r.text = &p[4..];
        }
        _ => {}
    }
    Ok(r)
}
