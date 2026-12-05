use hidhop_protocol::{decode, encode, Error, MAX_PACKET};

fn hex(s: &str) -> Vec<u8> {
    if s == "-" {
        return vec![];
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn firmware_command_fixtures() {
    for line in include_str!("../../fixtures/commands.tsv")
        .lines()
        .filter(|s| !s.starts_with('#'))
    {
        let f: Vec<_> = line.split('|').collect();
        let packet = encode(
            u8::from_str_radix(f[1], 16).unwrap(),
            [
                f[2].parse().unwrap(),
                f[3].parse().unwrap(),
                f[4].parse().unwrap(),
            ],
            &hex(f[5]),
        )
        .unwrap();
        assert_eq!(packet.as_bytes(), hex(f[6]), "{}", f[0]);
        assert_eq!(packet.as_bytes()[1] as usize + 2, packet.as_bytes().len());
    }
}

#[test]
fn firmware_response_fixtures() {
    for line in include_str!("../../fixtures/responses.tsv")
        .lines()
        .filter(|s| !s.starts_with('#'))
    {
        let f: Vec<_> = line.split('|').collect();
        let bytes = hex(f[1]);
        let parsed = decode(&bytes).unwrap();
        assert_eq!(
            parsed.command,
            u8::from_str_radix(f[2], 16).unwrap(),
            "{}",
            f[0]
        );
        let values: Vec<u32> = f[3].split(',').map(|s| s.parse().unwrap()).collect();
        assert_eq!(parsed.values.as_slice(), values);
        assert_eq!(parsed.text, hex(f[4]));
    }
}

#[test]
fn malformed_responses_never_get_interpreted() {
    for line in include_str!("../../fixtures/invalid-responses.txt")
        .lines()
        .filter(|s| !s.starts_with('#'))
    {
        assert_eq!(decode(&hex(line)), Err(Error::InvalidFrame), "{line}");
    }
}

#[test]
fn all_command_ids_and_integer_extremes_are_bounded() {
    for id in 0..=255 {
        for value in [i64::MIN, -32769, -129, -1, 0, 2, 255, 32768, i64::MAX] {
            if let Ok(packet) = encode(id, [value; 3], &[0x41; 512]) {
                assert!(packet.as_bytes().len() <= MAX_PACKET);
                assert_eq!(packet.as_bytes().len(), packet.as_bytes()[1] as usize + 2);
            }
        }
    }
    assert!(matches!(
        encode(1, [32768, 0, 0], &[]),
        Err(Error::InvalidArgument)
    ));
    assert!(matches!(
        encode(0x21, [0, 4, 3], &[]),
        Err(Error::InvalidArgument)
    ));
    assert!(matches!(
        encode(0x99, [0; 3], &[]),
        Err(Error::UnsupportedCommand)
    ));
}

#[test]
fn secure_element_requests_are_exact() {
    assert_eq!(encode(0xe8, [9, 9, 9], &[1, 2, 3]).unwrap().as_bytes(), [0xe8, 0]);
    assert_eq!(encode(0xec, [15, 0, 0], &[]).unwrap().as_bytes(), [0xec, 1, 15]);
    let challenge = [0x5a; 32];
    let packet = encode(0xea, [2, 0, 0], &challenge).unwrap();
    assert_eq!(packet.as_bytes().len(), 35);
    assert_eq!(&packet.as_bytes()[..3], [0xea, 33, 2]);
    assert_eq!(&packet.as_bytes()[3..], challenge);
    // The challenge is never truncated or padded, and the slot is one byte.
    for n in [0, 1, 31, 33, 64] {
        assert!(matches!(encode(0xea, [0; 3], &vec![0; n]), Err(Error::InvalidArgument)));
    }
    for slot in [-1, 16, 255, 256] {
        assert!(matches!(encode(0xea, [slot, 0, 0], &challenge), Err(Error::InvalidArgument)));
        assert!(matches!(encode(0xec, [slot, 0, 0], &[]), Err(Error::InvalidArgument)));
    }
    // Replies are responses only: the app can never send them.
    for id in [0xe9, 0xeb, 0xed] {
        assert!(matches!(encode(id, [0; 3], &challenge), Err(Error::UnsupportedCommand)));
    }
    // One 35-byte part of a successful answer passes the frame check untouched.
    let mut reply = vec![0xeb, 35, 0, 2, 1];
    reply.extend([0u8; 32]);
    assert_eq!(decode(&reply).unwrap().command, 0xeb);
}

#[test]
fn status_light_requests_are_exact() {
    assert_eq!(encode(0xee, [9, 9, 9], &[1, 2, 3]).unwrap().as_bytes(), [0xee, 0]);
    for mode in 0..4 {
        for motion in 0..2 {
            assert_eq!(
                encode(0xef, [mode, motion, 9], &[1, 2, 3]).unwrap().as_bytes(),
                [0xef, 2, mode as u8, motion as u8]
            );
        }
    }
    // Only values the firmware defines can be sent.
    for bad in [-1, 4, 255, 256, i64::MAX, i64::MIN] {
        assert!(matches!(encode(0xef, [bad, 0, 0], &[]), Err(Error::InvalidArgument)));
    }
    for bad in [-1, 2, 255, 256, i64::MAX, i64::MIN] {
        assert!(matches!(encode(0xef, [0, bad, 0], &[]), Err(Error::InvalidArgument)));
    }
    // The reply is a response only: the app can never send it.
    assert!(matches!(encode(0xf0, [0; 3], &[]), Err(Error::UnsupportedCommand)));
    // Status, mode, motion, exactly; values are passed on uninterpreted.
    let reply = decode(&[0xf0, 3, 0x06, 0x03, 0x01]).unwrap();
    assert_eq!((reply.command, reply.values), (0xf0, [6, 3, 1, 0, 0]));
    assert_eq!(decode(&[0xf0, 3, 0, 9, 7]).unwrap().values, [0, 9, 7, 0, 0]);
    for n in [0usize, 1, 2, 4, 5] {
        let mut frame = vec![0xf0, n as u8];
        frame.extend(vec![0u8; n]);
        assert_eq!(decode(&frame), Err(Error::InvalidFrame), "{n}");
    }
}

#[test]
fn legacy_byte_limits_and_signed_values_are_preserved() {
    let text = [0xab; 1000];
    for (id, limit, prefix) in [
        (0x20, 64, 2),
        (0x22, 6, 2),
        (0x46, 20, 1),
        (0x47, 8, 1),
        (0x48, 8, 1),
    ] {
        let p = encode(id, [0; 3], &text).unwrap();
        assert_eq!(p.as_bytes().len(), 2 + prefix + limit);
        assert_eq!(p.as_bytes()[1 + prefix], limit as u8);
    }
}

#[test]
fn every_header_and_truncation_is_checked_without_panics() {
    for command in 0..=255 {
        for size in 0..=130 {
            let mut data = vec![0u8; size];
            if size >= 2 {
                data[0] = command;
                data[1] = (size - 2) as u8;
            }
            let _ = decode(&data);
        }
    }
}
