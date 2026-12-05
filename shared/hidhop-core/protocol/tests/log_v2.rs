//! The sign-in log's new format (docs/AUDIT-LOG-TOUCHLESS.md, section 4, in
//! the firmware repository): every request is built exactly, and every answer
//! is decoded only at its exact length.
use hidhop_protocol::{decode, encode, log_id, Error, MAX_TEXT};

fn frame(command: u8, body: &[u8]) -> Vec<u8> {
    let mut f = vec![command, body.len() as u8];
    f.extend_from_slice(body);
    f
}

/// Every body length from 0 to 126 other than `ok` is refused.
fn only_lengths(command: u8, ok: &[usize]) {
    for n in 0..=126usize {
        let f = frame(command, &vec![0u8; n]);
        if ok.contains(&n) {
            continue;
        }
        assert_eq!(decode(&f), Err(Error::InvalidFrame), "0x{command:02x} with {n} bytes");
    }
}

#[test]
fn announce_carries_format_two_only() {
    assert_eq!(encode(0xf1, [2, 9, 9], &[1, 2, 3]).unwrap().as_bytes(), [0xf1, 1, 2]);
    for bad in [i64::MIN, -1, 0, 1, 3, 255, 256, i64::MAX] {
        assert_eq!(encode(0xf1, [bad, 0, 0], &[]).err(), Some(Error::InvalidArgument), "{bad}");
    }
}

#[test]
fn stats_request_has_no_payload() {
    assert_eq!(encode(0xf3, [7, 7, 7], &[1, 2, 3]).unwrap().as_bytes(), [0xf3, 0]);
}

#[test]
fn updated_since_is_two_little_endian_words() {
    assert_eq!(
        encode(0xf4, [0x0403_0201, 0, 0], &[]).unwrap().as_bytes(),
        [0xf4, 8, 1, 2, 3, 4, 0, 0, 0, 0]
    );
    assert_eq!(
        encode(0xf4, [0, u32::MAX as i64, 0], &[]).unwrap().as_bytes(),
        [0xf4, 8, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]
    );
    for bad in [-1, u32::MAX as i64 + 1, i64::MAX, i64::MIN] {
        assert_eq!(encode(0xf4, [bad, 0, 0], &[]).err(), Some(Error::InvalidArgument));
        assert_eq!(encode(0xf4, [0, bad, 0], &[]).err(), Some(Error::InvalidArgument));
    }
}

#[test]
fn burst_and_site_requests_stay_in_range() {
    for index in 0..16 {
        for part in 0..2 {
            assert_eq!(
                encode(0xf6, [index, part, 9], &[]).unwrap().as_bytes(),
                [0xf6, 2, index as u8, part as u8]
            );
        }
        for entry in 0..8 {
            assert_eq!(
                encode(0xf8, [index, entry, 9], &[]).unwrap().as_bytes(),
                [0xf8, 2, index as u8, entry as u8]
            );
        }
    }
    for bad in [-1, 16, 255, 256, i64::MAX, i64::MIN] {
        assert_eq!(encode(0xf6, [bad, 0, 0], &[]).err(), Some(Error::InvalidArgument));
        assert_eq!(encode(0xf8, [bad, 0, 0], &[]).err(), Some(Error::InvalidArgument));
    }
    for bad in [-1, 2, 255] {
        assert_eq!(encode(0xf6, [0, bad, 0], &[]).err(), Some(Error::InvalidArgument));
    }
    for bad in [-1, 8, 255] {
        assert_eq!(encode(0xf8, [0, bad, 0], &[]).err(), Some(Error::InvalidArgument));
    }
}

#[test]
fn answers_and_pushes_can_never_be_sent() {
    for id in [0xf2, 0xf5, 0xf7, 0xf9, 0xfa, 0xfb] {
        assert_eq!(encode(id, [0; 3], &[]).err(), Some(Error::UnsupportedCommand), "0x{id:02x}");
    }
}

fn stats_body() -> Vec<u8> {
    let mut body = vec![2u8];
    body.extend(64u16.to_le_bytes()); // count
    body.extend(1234u32.to_le_bytes()); // next_seq
    body.extend(77u16.to_le_bytes()); // boot
    body.extend(0x0102_0304u32.to_le_bytes()); // update
    body.extend(1000u32.to_le_bytes()); // requests_total
    body.extend(9u32.to_le_bytes()); // silent_total
    body.extend(3u32.to_le_bytes()); // bursts_total
    body.push(0xff); // open burst
    body.push(1); // epochs
    body
}

#[test]
fn stats_without_a_log_id_are_27_bytes() {
    let body = stats_body();
    assert_eq!(body.len(), 27);
    let f = frame(0xf2, &body);
    let r = decode(&f).unwrap();
    assert_eq!(r.command, 0xf2);
    assert_eq!(r.values, [2, 64, 1234, 77, 0x0102_0304]);
    assert_eq!(r.text, body.as_slice());
    assert_eq!(log_id(r.text), None);
}

#[test]
fn stats_with_a_log_id_are_35_bytes() {
    let mut body = stats_body();
    let id = [0x5a, 0x01, 0xc3, 0x7e, 0x00, 0x99, 0x42, 0xf0];
    body.extend(id);
    assert_eq!(body.len(), 35);
    let f = frame(0xf2, &body);
    let r = decode(&f).unwrap();
    assert_eq!(r.values, [2, 64, 1234, 77, 0x0102_0304]);
    assert_eq!(r.text, body.as_slice());
    assert_eq!(log_id(r.text), Some(id));
}

#[test]
fn stats_of_any_other_length_are_refused() {
    only_lengths(0xf2, &[27, 35]);
    assert_eq!(log_id(&[0u8; 34]), None);
    assert_eq!(log_id(&[0u8; 36]), None);
}

#[test]
fn updated_list_is_five_plus_four_n() {
    let done_frame = frame(0xf5, &[0xff, 0xff, 0xff, 0xff, 0]);
    let done = decode(&done_frame).unwrap();
    assert_eq!(done.values, [u32::MAX, 0, 0, 0, 0]);
    assert!(done.text.is_empty());

    let mut body = 40u32.to_le_bytes().to_vec();
    body.push(13);
    for seq in 27u32..40 {
        body.extend(seq.to_le_bytes());
    }
    let r_frame = frame(0xf5, &body);
    let r = decode(&r_frame).unwrap();
    assert_eq!(r.values, [40, 13, 0, 0, 0]);
    assert_eq!(r.text.len(), 52);
    assert_eq!(&r.text[..4], 27u32.to_le_bytes());

    // n says one thing and the length another, or n is above 13.
    for n in 0..=20usize {
        for extra in [-4i64, -1, 1, 4] {
            let len = 5 + 4 * n as i64 + extra;
            if len < 0 || len > 126 {
                continue;
            }
            let mut b = vec![0u8; len as usize];
            if b.len() > 4 {
                b[4] = n as u8;
            }
            assert_eq!(decode(&frame(0xf5, &b)), Err(Error::InvalidFrame), "n {n} len {len}");
        }
        let mut b = vec![0u8; 5 + 4 * n];
        b[4] = n as u8;
        if n <= 13 {
            assert!(decode(&frame(0xf5, &b)).is_ok(), "n {n}");
        } else if b.len() <= 126 {
            assert_eq!(decode(&frame(0xf5, &b)), Err(Error::InvalidFrame), "n {n}");
        }
    }
    for n in 0..5 {
        assert_eq!(decode(&frame(0xf5, &vec![0u8; n])), Err(Error::InvalidFrame));
    }
}

#[test]
fn burst_half_is_two_or_fifty_four() {
    let none_frame = frame(0xf7, &[5, 1]);
    let none = decode(&none_frame).unwrap();
    assert_eq!(none.values, [5, 1, 0, 0, 0]);
    assert!(none.text.is_empty());

    let mut body = vec![15u8, 0];
    body.extend((0..52).map(|i| i as u8));
    let r_frame = frame(0xf7, &body);
    let r = decode(&r_frame).unwrap();
    assert_eq!(r.values, [15, 0, 0, 0, 0]);
    assert_eq!(r.text, &body[2..]);

    only_lengths(0xf7, &[2, 54]);
    // A half of a burst that cannot exist.
    for (index, part) in [(16u8, 0u8), (255, 0), (0, 2), (0, 255)] {
        let mut b = vec![index, part];
        b.extend([0u8; 52]);
        assert_eq!(decode(&frame(0xf7, &b)), Err(Error::InvalidFrame), "{index} {part}");
    }
}

#[test]
fn site_entry_is_three_or_thirty_nine() {
    let empty_frame = frame(0xf9, &[3, 0, 0]);
    let empty = decode(&empty_frame).unwrap();
    assert_eq!(empty.values, [3, 0, 0, 0, 0]);
    assert!(empty.text.is_empty());

    let mut body = vec![3u8, 8, 7];
    body.extend([0xab; 36]);
    let r_frame = frame(0xf9, &body);
    let r = decode(&r_frame).unwrap();
    assert_eq!(r.values, [3, 8, 7, 0, 0]);
    assert_eq!(r.text, &[0xab; 36]);

    only_lengths(0xf9, &[3, 39]);
    // More than eight entries, an entry past the list, or a slot past 15.
    assert_eq!(decode(&frame(0xf9, &[0, 9, 9])), Err(Error::InvalidFrame));
    for (index, entries, entry) in [(0u8, 9u8, 0u8), (0, 2, 2), (0, 0, 0), (16, 1, 0)] {
        let mut b = vec![index, entries, entry];
        b.extend([0u8; 36]);
        assert_eq!(decode(&frame(0xf9, &b)), Err(Error::InvalidFrame), "{index} {entries} {entry}");
    }
}

#[test]
fn record_push_is_the_whole_sixty_bytes() {
    let mut rec = [0u8; 60];
    rec[0] = 2;
    rec[1..5].copy_from_slice(&4242u32.to_le_bytes());
    let r_frame = frame(0xfa, &rec);
    let r = decode(&r_frame).unwrap();
    assert_eq!(r.values, [4242, 0, 0, 0, 0]);
    assert_eq!(r.text, rec);
    only_lengths(0xfa, &[60]);
}

#[test]
fn burst_push_is_two_bytes() {
    let r_frame = frame(0xfb, &[3, 12]);
    let r = decode(&r_frame).unwrap();
    assert_eq!(r.values, [3, 12, 0, 0, 0]);
    only_lengths(0xfb, &[2]);
}

#[test]
fn fetched_record_stays_within_older_apps_bound() {
    for n in [0usize, 47, 60, MAX_TEXT] {
        let r_frame = frame(0xd3, &vec![2u8; n]);
    let r = decode(&r_frame).unwrap();
        assert_eq!(r.text.len(), n);
    }
    for n in [MAX_TEXT + 1, 100, 126] {
        assert_eq!(decode(&frame(0xd3, &vec![2u8; n])), Err(Error::InvalidFrame), "{n}");
    }
}

#[test]
fn ctap_status_frames_stay_two_bytes() {
    // The phone's PIN request waits for a press (0x08), or a second request
    // was refused while the first waits (0x04).
    for status in [0x08u8, 0x04] {
        let f = [0xe0, 2, status, 0xda];
        let r = decode(&f).unwrap();
        assert_eq!(r.values, [status as u32, 0xda, 0, 0, 0]);
    }
}
