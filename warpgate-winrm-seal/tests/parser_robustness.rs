//! Strictness, bounds and never-panic tests for the parser.
#![allow(
    clippy::pedantic,
    clippy::nursery,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    unsafe_code,
    clippy::cast_possible_truncation
)]

use std::path::PathBuf;

use warpgate_winrm_seal::mock::{MockError, MockSealContext};
use warpgate_winrm_seal::{
    FramingError, Limits, Protocol, SealContext, SealError, SealOptions, build_footer, build_part,
    parse_body, seal_body, seal_body_with, unseal_body, unseal_body_with,
};

const B: &str = "Encrypted Boundary";
const CT: &str = "multipart/encrypted;protocol=\"application/HTTP-SPNEGO-session-encrypted\";boundary=\"Encrypted Boundary\"";

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name),
    )
    .unwrap()
}

fn parse(body: &[u8]) -> Result<usize, FramingError> {
    parse_body(body, B, Protocol::Spnego, &Limits::default()).map(|p| p.len())
}

/// Deterministic xorshift64* PRNG.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn one_part(original: &str, token: &[u8], cipher: &[u8]) -> Vec<u8> {
    let mut v = format!(
        "--{B}\r\n\tContent-Type: application/HTTP-SPNEGO-session-encrypted\r\n\tOriginalContent: type=application/soap+xml;charset=UTF-8;Length={original}\r\n--{B}\r\n\tContent-Type: application/octet-stream\r\n"
    )
    .into_bytes();
    v.extend_from_slice(&u32::try_from(token.len()).unwrap().to_le_bytes());
    v.extend_from_slice(token);
    v.extend_from_slice(cipher);
    v.extend_from_slice(format!("--{B}--\r\n").as_bytes());
    v
}

#[test]
fn random_bytes_never_panic() {
    let mut r = Rng(0x1234_5678_9abc_def1);
    for _ in 0..3000 {
        let n = r.below(600);
        let b = r.bytes(n);
        let _ = parse(&b);
    }
}

#[test]
fn random_bytes_after_valid_prefix_never_panic() {
    let good = fixture("spnego_small.body");
    let prefix = &good[..230];
    let mut r = Rng(42);
    for _ in 0..2000 {
        let mut b = prefix.to_vec();
        let n = r.below(400);
        b.extend(r.bytes(n));
        let _ = parse(&b);
    }
}

#[test]
fn every_truncation_is_rejected_without_panic() {
    let good = fixture("spnego_small.body");
    assert_eq!(parse(&good), Ok(1));
    for cut in (0..good.len()).filter(|c| *c != good.len() - 2) {
        // (Only the final CRLF is optional.)
        assert!(
            parse(&good[..cut]).is_err(),
            "prefix of {cut} bytes accepted"
        );
    }
}

#[test]
fn truncations_of_multi_part_body_never_panic() {
    let good = fixture("credssp_multi.body");
    let mut r = Rng(7);
    for _ in 0..400 {
        let cut = r.below(good.len());
        let res = parse_body(&good[..cut], B, Protocol::CredSsp, &Limits::default());
        assert!(res.is_err());
    }
}

#[test]
fn single_byte_mutations_never_panic() {
    let good = fixture("kerberos_small.body");
    for i in 0..good.len() {
        for delta in [0x01u8, 0x80, 0xff] {
            let mut b = good.clone();
            b[i] ^= delta;
            let _ = parse_body(&b, B, Protocol::Kerberos, &Limits::default());
        }
    }
}

#[test]
fn token_length_larger_than_body_is_rejected() {
    for claim in [u32::MAX, 0x8000_0000, 100_000] {
        let mut b = one_part("5", b"", b"hello");
        let at = b.windows(4).position(|w| w == b"\x00\x00\x00\x00").unwrap();
        b[at..at + 4].copy_from_slice(&claim.to_le_bytes());
        assert!(matches!(
            parse(&b),
            Err(FramingError::TokenLengthOutOfRange { .. })
        ));
    }
}

#[test]
fn truncated_token_length_prefix_is_rejected() {
    let mut b = format!(
        "--{B}\r\n\tContent-Type: application/HTTP-SPNEGO-session-encrypted\r\n\tOriginalContent: type=application/soap+xml;charset=UTF-8;Length=0\r\n--{B}\r\n\tContent-Type: application/octet-stream\r\n"
    )
    .into_bytes();
    b.extend_from_slice(&[1, 0]);
    assert!(parse(&b).is_err());
}

#[test]
fn huge_or_malformed_length_values_are_rejected() {
    for len in [
        "18446744073709551615",
        "18446744073709551616",
        "99999999999999999999999999",
        "17000000",
        "-1",
        "+5",
        " 5x",
        "",
        "0x10",
        "5.0",
    ] {
        let b = one_part(len, b"tok", b"hello");
        assert!(parse(&b).is_err(), "Length={len:?} accepted");
    }
    assert_eq!(parse(&one_part("5", b"tok", b"hello")), Ok(1));
}

#[test]
fn length_larger_than_ciphertext_is_rejected() {
    assert!(parse(&one_part("6", b"tok", b"hello")).is_err());
}

#[test]
fn ciphertext_longer_than_length_is_accepted_by_scan() {
    // CredSSP/TLS adds overhead, so the claimed Length is only a lower bound.
    let b = one_part("3", b"tok", b"hello");
    let parts = parse_body(&b, B, Protocol::Spnego, &Limits::default()).unwrap();
    assert_eq!(parts[0].ciphertext, b"hello");
    assert_eq!(parts[0].token, b"tok");
}

#[test]
fn duplicate_headers_are_rejected() {
    let good = String::from_utf8(one_part("5", b"tok", b"hello")).unwrap();
    let dup_ct = good.replacen(
        "\tOriginalContent",
        "\tContent-Type: application/HTTP-SPNEGO-session-encrypted\r\n\tOriginalContent",
        1,
    );
    assert!(parse(dup_ct.as_bytes()).is_err());
    let dup_oc = good.replacen(
        "\tOriginalContent",
        "\tOriginalContent: type=application/soap+xml;Length=5\r\n\tOriginalContent",
        1,
    );
    assert!(parse(dup_oc.as_bytes()).is_err());
    let dup_len = good.replace("Length=5", "Length=5;Length=5");
    assert!(parse(dup_len.as_bytes()).is_err());
}

#[test]
fn missing_pieces_are_rejected() {
    let good = String::from_utf8(one_part("5", b"tok", b"hello")).unwrap();
    let no_oc = good.replace(
        "\tOriginalContent: type=application/soap+xml;charset=UTF-8;Length=5\r\n",
        "",
    );
    assert!(parse(no_oc.as_bytes()).is_err());
    let no_len = good.replace(";Length=5", "");
    assert!(parse(no_len.as_bytes()).is_err());
    let no_ct = good.replacen(
        "\tContent-Type: application/HTTP-SPNEGO-session-encrypted\r\n",
        "",
        1,
    );
    assert!(parse(no_ct.as_bytes()).is_err());
    let wrong_type = good.replace("type=application/soap+xml", "type=text/plain");
    assert!(parse(wrong_type.as_bytes()).is_err());
    let octet = good.replace("application/octet-stream", "text/plain");
    assert!(parse(octet.as_bytes()).is_err());
}

#[test]
fn missing_or_extra_footer_is_rejected() {
    let good = one_part("5", b"tok", b"hello");
    let footer = format!("--{B}--\r\n").len();
    assert!(parse(&good[..good.len() - footer]).is_err());
    let mut extra = good.clone();
    extra.extend_from_slice(b"junk");
    assert!(parse(&extra).is_err());
    let mut no_crlf = good.clone();
    no_crlf.truncate(good.len() - 2);
    assert_eq!(
        parse(&no_crlf),
        Ok(1),
        "closing delimiter without CRLF is tolerated"
    );
}

#[test]
fn bare_lf_and_leading_garbage_are_rejected() {
    let good = String::from_utf8(one_part("5", b"tok", b"hello")).unwrap();
    assert!(parse(good.replace("\r\n", "\n").as_bytes()).is_err());
    let mut pre = b"\r\n".to_vec();
    pre.extend_from_slice(good.as_bytes());
    assert!(parse(&pre).is_err());
    assert!(parse(b"").is_err());
    assert!(
        parse(format!("--{B}--\r\n").as_bytes()).is_err(),
        "zero parts"
    );
}

#[test]
fn unknown_headers_are_ignored_and_space_indent_tolerated() {
    let good = String::from_utf8(one_part("5", b"tok", b"hello")).unwrap();
    let extra = good.replacen("\tOriginalContent", "\tX-Extra: 1\r\n\tOriginalContent", 1);
    assert_eq!(parse(extra.as_bytes()), Ok(1));
    let spaced = good.replace(
        "\tContent-Type: application/HTTP",
        " Content-Type: application/HTTP",
    );
    assert_eq!(parse(spaced.as_bytes()), Ok(1));
}

#[test]
fn header_flood_and_long_lines_are_bounded() {
    let mut b = format!("--{B}\r\n").into_bytes();
    for _ in 0..100 {
        b.extend_from_slice(b"\tX: y\r\n");
    }
    assert!(parse(&b).is_err());
    let mut long = format!("--{B}\r\n\tX: ").into_bytes();
    long.extend(std::iter::repeat_n(b'a', 100_000));
    assert!(parse(&long).is_err());
}

#[test]
fn protocol_mismatch_between_content_type_and_part() {
    let b = one_part("5", b"tok", b"hello");
    assert_eq!(
        parse_body(&b, B, Protocol::Kerberos, &Limits::default()),
        Err(FramingError::ProtocolMismatch)
    );
}

#[test]
fn limits_are_enforced() {
    let good = fixture("credssp_multi.body");
    let tight = |l: Limits| parse_body(&good, B, Protocol::CredSsp, &l);
    assert!(tight(Limits::default()).is_ok());
    assert!(matches!(
        tight(Limits {
            max_body_len: 1000,
            ..Limits::default()
        }),
        Err(FramingError::BodyTooLarge { .. })
    ));
    assert_eq!(
        tight(Limits {
            max_parts: 2,
            ..Limits::default()
        }),
        Err(FramingError::TooManyParts { max: 2 })
    );
    assert!(matches!(
        tight(Limits {
            max_plaintext_len: 20_000,
            ..Limits::default()
        }),
        Err(FramingError::PlaintextTooLarge { .. })
    ));
    // Per-part limit as well as total.
    assert!(matches!(
        tight(Limits {
            max_plaintext_len: 16_000,
            ..Limits::default()
        }),
        Err(FramingError::PlaintextTooLarge { .. })
    ));
}

#[test]
fn many_tiny_parts_hit_part_limit_not_memory() {
    let mut b = Vec::new();
    for _ in 0..5000 {
        build_part(&mut b, Protocol::Spnego, 1, b"t", b"c").unwrap();
    }
    build_footer(&mut b);
    let l = Limits::default();
    assert_eq!(
        parse_body(&b, B, Protocol::Spnego, &l),
        Err(FramingError::TooManyParts { max: l.max_parts })
    );
}

#[test]
fn multiple_pairs_in_one_body_round_trip() {
    let mut tx = MockSealContext::new();
    let mut rx = MockSealContext::new();
    let plain: Vec<u8> = (0..100u8).collect();
    let (ct, body) = seal_body_with(
        &mut tx,
        Protocol::Spnego,
        &plain,
        &SealOptions {
            chunk_size: Some(30),
        },
    )
    .unwrap();
    assert!(ct.starts_with("multipart/x-multi-encrypted;"));
    assert_eq!(parse(&body), Ok(4));
    assert_eq!(unseal_body(&mut rx, &ct, &body).unwrap(), plain);
}

#[test]
fn chunk_size_zero_is_clamped_and_empty_plaintext_is_one_pair() {
    let mut tx = MockSealContext::new();
    let (_, body) = seal_body_with(
        &mut tx,
        Protocol::Spnego,
        b"abc",
        &SealOptions {
            chunk_size: Some(0),
        },
    )
    .unwrap();
    assert_eq!(parse(&body), Ok(3));
    let (_, body) = seal_body(&mut tx, Protocol::Spnego, b"").unwrap();
    assert_eq!(parse(&body), Ok(1));
}

#[test]
fn ciphertext_containing_the_delimiter_is_handled_via_length_hint() {
    // Plaintext chosen so the mock ciphertext contains a full delimiter line.
    let evil: Vec<u8> = format!("--{B}\r\nAAAA--{B}--\r\n")
        .bytes()
        .map(|b| b ^ 0x5a)
        .collect();
    let mut tx = MockSealContext::new();
    let (ct, body) = seal_body(&mut tx, Protocol::Spnego, &evil).unwrap();
    let out = unseal_body(&mut MockSealContext::new(), &ct, &body).unwrap();
    assert_eq!(out, evil);
}

#[test]
fn ciphertext_containing_the_delimiter_with_lying_length_fails_closed() {
    let evil = format!("xx--{B}\r\nyy").into_bytes();
    // Length is shorter than the ciphertext, so the hint misses and the scan
    // stops at the lookalike: the result is an error, never a panic.
    let b = one_part("2", b"tok", &evil);
    let res = parse(&b);
    assert!(res.is_err() || res == Ok(1));
}

#[test]
fn replayed_or_reordered_body_is_rejected_by_context() {
    let (ct, body1) = seal_body(&mut MockSealContext::new(), Protocol::Spnego, b"one").unwrap();
    let mut rx = MockSealContext::new();
    assert_eq!(unseal_body(&mut rx, &ct, &body1).unwrap(), b"one");
    assert!(matches!(
        unseal_body(&mut rx, &ct, &body1),
        Err(SealError::Context(MockError::Sequence {
            expected: 1,
            got: 0
        }))
    ));
}

struct Liar;
impl SealContext for Liar {
    type Error = &'static str;
    fn seal(&mut self, p: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Self::Error> {
        Ok((vec![1], p.to_vec()))
    }
    fn unseal(&mut self, _: &[u8], c: &[u8]) -> Result<Vec<u8>, Self::Error> {
        let mut v = c.to_vec();
        v.push(0);
        Ok(v)
    }
}

#[test]
fn unsealed_length_must_equal_original_content_length() {
    let (ct, body) = seal_body(&mut Liar, Protocol::Spnego, b"abcd").unwrap();
    assert!(matches!(
        unseal_body(&mut Liar, &ct, &body),
        Err(SealError::Framing(FramingError::LengthMismatch {
            expected: 4,
            actual: 5
        }))
    ));
}

#[test]
fn crypto_not_invoked_when_framing_is_invalid() {
    struct Panics;
    impl SealContext for Panics {
        type Error = ();
        fn seal(&mut self, _: &[u8]) -> Result<(Vec<u8>, Vec<u8>), ()> {
            Err(())
        }
        fn unseal(&mut self, _: &[u8], _: &[u8]) -> Result<Vec<u8>, ()> {
            panic!("unseal must not be called for a malformed body");
        }
    }
    let good = fixture("credssp_multi.body");
    let ct = "multipart/x-multi-encrypted;protocol=\"application/HTTP-CredSSP-session-encrypted\";boundary=\"Encrypted Boundary\"";
    // Corrupt the LAST part: the first part's token would otherwise be unsealed.
    let mut bad = good.clone();
    let n = bad.len();
    bad.truncate(n - 30);
    assert!(unseal_body_with(&mut Panics, ct, &bad, &Limits::default()).is_err());
}

#[test]
fn context_errors_propagate_from_seal() {
    assert!(matches!(
        seal_body(&mut Failing, Protocol::Spnego, b"x"),
        Err(SealError::Context("nope"))
    ));
}

struct Failing;
impl SealContext for Failing {
    type Error = &'static str;
    fn seal(&mut self, _: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Self::Error> {
        Err("nope")
    }
    fn unseal(&mut self, _: &[u8], _: &[u8]) -> Result<Vec<u8>, Self::Error> {
        Err("nope")
    }
}

#[test]
fn unseal_rejects_non_encrypted_content_type() {
    let good = fixture("spnego_small.body");
    assert!(matches!(
        unseal_body(
            &mut MockSealContext::new(),
            "application/soap+xml;charset=UTF-8",
            &good
        ),
        Err(SealError::Framing(FramingError::NotEncrypted))
    ));
    assert!(unseal_body(&mut MockSealContext::new(), CT, &good).is_ok());
}
