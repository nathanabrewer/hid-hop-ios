use hidhop_authenticator::{respond, HANDLE_LEN, NEED_TOUCH};
use minicbor::{encode::write::Cursor, Decoder, Encoder};
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use sha2::{Digest, Sha256};

fn request(command: u8, build: impl FnOnce(&mut Encoder<Cursor<&mut [u8]>>)) -> Vec<u8> {
    let mut b = [0u8; 1024];
    b[0] = command;
    let mut e = Encoder::new(Cursor::new(&mut b[1..]));
    build(&mut e);
    let n = e.writer().position() + 1;
    b[..n].to_vec()
}
fn make(rp: &str, exclude: Option<&[u8]>, rk: bool) -> Vec<u8> {
    request(1, |e| {
        e.map(if exclude.is_some() { 6 } else { 5 })
            .unwrap()
            .u8(1)
            .unwrap()
            .bytes(&[42; 32])
            .unwrap()
            .u8(2)
            .unwrap()
            .map(1)
            .unwrap()
            .str("id")
            .unwrap()
            .str(rp)
            .unwrap()
            .u8(3)
            .unwrap()
            .map(1)
            .unwrap()
            .str("id")
            .unwrap()
            .bytes(&[1])
            .unwrap()
            .u8(4)
            .unwrap()
            .array(1)
            .unwrap()
            .map(2)
            .unwrap()
            .str("alg")
            .unwrap()
            .i8(-7)
            .unwrap()
            .str("type")
            .unwrap()
            .str("public-key")
            .unwrap();
        if let Some(id) = exclude {
            e.u8(5).unwrap();
            list(e, id);
        }
        e.u8(7)
            .unwrap()
            .map(1)
            .unwrap()
            .str("rk")
            .unwrap()
            .bool(rk)
            .unwrap();
    })
}
fn list(e: &mut Encoder<Cursor<&mut [u8]>>, id: &[u8]) {
    e.array(1)
        .unwrap()
        .map(2)
        .unwrap()
        .str("id")
        .unwrap()
        .bytes(id)
        .unwrap()
        .str("type")
        .unwrap()
        .str("public-key")
        .unwrap();
}
fn get(rp: &str, id: &[u8]) -> Vec<u8> {
    request(2, |e| {
        e.map(3)
            .unwrap()
            .u8(1)
            .unwrap()
            .str(rp)
            .unwrap()
            .u8(2)
            .unwrap()
            .bytes(&[42; 32])
            .unwrap()
            .u8(3)
            .unwrap();
        list(e, id);
    })
}
fn run(input: &[u8], seed: u8, slot: u8, nonce: u8, touch: bool) -> Vec<u8> {
    let mut roots = [[0u8; 32]; 8];
    roots[slot as usize] = [seed; 32];
    let mut out = [0xa5; 1024];
    let len = respond(
        &roots,
        1 << slot,
        slot,
        input,
        &[nonce; 32],
        touch,
        &mut out,
    );
    out[..len].to_vec()
}
fn bytes_field(data: &[u8], wanted: u8) -> Vec<u8> {
    assert_eq!(data[0], 0);
    let mut d = Decoder::new(&data[1..]);
    for _ in 0..d.map().unwrap().unwrap() {
        let k = d.u8().unwrap();
        if k == wanted {
            return d.bytes().unwrap().to_vec();
        }
        d.skip().unwrap();
    }
    panic!("missing field");
}

#[test]
fn registration_and_assertion_are_verifiable_and_rp_bound() {
    let registered = run(&make("example.com", None, false), 7, 2, 11, true);
    let auth = bytes_field(&registered, 2);
    assert_eq!(&auth[..32], Sha256::digest(b"example.com").as_slice());
    assert_eq!(auth[32], 0x41);
    assert_eq!(&auth[33..37], &[0; 4]);
    let id = &auth[55..55 + HANDLE_LEN];
    let mut d = Decoder::new(&auth[55 + HANDLE_LEN..]);
    assert_eq!(d.map().unwrap(), Some(5));
    let mut point = [0u8; 65];
    point[0] = 4;
    for _ in 0..5 {
        match d.i8().unwrap() {
            -2 => point[1..33].copy_from_slice(d.bytes().unwrap()),
            -3 => point[33..].copy_from_slice(d.bytes().unwrap()),
            _ => d.skip().unwrap(),
        }
    }
    let public = VerifyingKey::from_sec1_bytes(&point).unwrap();
    assert_eq!(run(&get("example.com", id), 7, 2, 12, false), [NEED_TOUCH]);
    let assertion = run(&get("example.com", id), 7, 2, 12, true);
    let mut signed = bytes_field(&assertion, 2);
    assert_eq!(signed[32], 1); // Never asserts UV.
    signed.extend_from_slice(&[42; 32]);
    public
        .verify(
            &signed,
            &Signature::from_der(&bytes_field(&assertion, 3)).unwrap(),
        )
        .unwrap();
    assert_eq!(run(&get("evil.example", id), 7, 2, 12, true), [0x2e]);
    assert_eq!(run(&get("example.com", id), 8, 2, 12, true), [0x2e]);
    assert_eq!(run(&get("example.com", id), 7, 1, 12, true), [0x2e]);
    let mut tampered = id.to_vec();
    tampered[2] ^= 1;
    assert_eq!(run(&get("example.com", &tampered), 7, 2, 12, true), [0x2e]);
    assert_eq!(
        run(&make("example.com", Some(id), false), 7, 2, 12, false),
        [NEED_TOUCH]
    );
    assert_eq!(
        run(&make("example.com", Some(id), false), 7, 2, 12, true),
        [0x19]
    );
    // Restoring the same root to the same slot reproduces existing credentials.
    assert_eq!(run(&get("example.com", id), 7, 2, 99, true), assertion);
    let second = bytes_field(&run(&make("example.com", None, false), 7, 2, 12, true), 2);
    assert_ne!(&second[55..55 + HANDLE_LEN], id);
}

#[test]
fn no_export_commands_and_strict_limits() {
    for command in 0u8..=255 {
        if ![1, 2, 4].contains(&command) {
            assert_eq!(run(&[command], 7, 0, 1, true), [1]);
        }
    }
    assert_eq!(run(&make("example.com", None, true), 7, 0, 1, true), [0x2b]);
    assert_eq!(
        run(&make("example.com", None, false), 7, 0, 1, false),
        [NEED_TOUCH]
    );
    let mut trailing = make("example.com", None, false);
    trailing.push(0);
    assert_eq!(run(&trailing, 7, 0, 1, true), [0x12]);
    assert_eq!(run(&vec![0; 1025], 7, 0, 1, true), [3]);
    let mut tiny = [0u8; 1];
    assert_eq!(
        respond(&[[7; 32]; 8], 1, 0, &[4], &[0; 32], false, &mut tiny),
        1
    );
    assert_ne!(tiny[0], 0);
    let mut normal = [0; 1024];
    assert_eq!(
        respond(
            &[[7; 32]; 8],
            0,
            255,
            &make("example.com", None, false),
            &[0; 32],
            true,
            &mut normal
        ),
        1
    );
    assert_eq!(normal[0], 0x2e);
}

#[test]
fn malformed_input_corpus_never_panics_or_returns_secret() {
    let mut state = 0x87654321u32;
    for size in 0..1025 {
        let mut input = vec![0u8; size];
        for b in &mut input {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            *b = state as u8;
        }
        if !input.is_empty() {
            input[0] = if size % 2 == 0 { 1 } else { 2 };
        }
        let output = run(&input, 0xa7, 0, 1, true);
        assert!(!output.windows(32).any(|w| w == [0xa7; 32]));
    }
}
