//! Byte-for-byte comparison with bodies produced by pypsrp 0.10.0 / pywinrm
//! 0.5.0 (`fixtures/gen_fixtures.py`, mock GSS identical to `MockSealContext`).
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

use warpgate_winrm_seal::mock::MockSealContext;
use warpgate_winrm_seal::{
    EncryptedContentType, Limits, Protocol, parse_body, seal_body, unseal_body,
};

const CASES: &[(&str, Protocol)] = &[
    ("spnego_small", Protocol::Spnego),
    ("kerberos_small", Protocol::Kerberos),
    ("credssp_small", Protocol::CredSsp),
    ("spnego_empty", Protocol::Spnego),
    ("spnego_large", Protocol::Spnego),
    ("credssp_multi", Protocol::CredSsp),
    ("credssp_exact16k", Protocol::CredSsp),
    ("credssp_16k_plus1", Protocol::CredSsp),
];

fn read(name: &str, ext: &str) -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(format!("{name}.{ext}"));
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

#[test]
fn builder_matches_reference_for_every_case() {
    for (name, proto) in CASES {
        let plain = read(name, "plain");
        let (ct, body) = seal_body(&mut MockSealContext::new(), *proto, &plain).unwrap();
        assert_eq!(
            ct.as_bytes(),
            read(name, "ct").as_slice(),
            "{name}: content-type"
        );
        assert!(body == read(name, "body"), "{name}: body differs");
    }
}

#[test]
fn parser_accepts_reference_bodies() {
    for (name, _) in CASES {
        let ct = String::from_utf8(read(name, "ct")).unwrap();
        let out = unseal_body(&mut MockSealContext::new(), &ct, &read(name, "body")).unwrap();
        assert!(out == read(name, "plain"), "{name}: plaintext differs");
    }
}

#[test]
fn pywinrm_bodies_equal_pypsrp_and_parse() {
    for name in ["spnego_small", "spnego_large", "spnego_empty"] {
        let theirs = read(&format!("pywinrm_{name}"), "body");
        assert!(theirs == read(name, "body"), "{name}");
        let ct = String::from_utf8(read(name, "ct")).unwrap();
        let out = unseal_body(&mut MockSealContext::new(), &ct, &theirs).unwrap();
        assert!(out == read(name, "plain"));
    }
}

fn part_count(name: &str, proto: Protocol) -> usize {
    let ct = EncryptedContentType::parse(&String::from_utf8(read(name, "ct")).unwrap()).unwrap();
    assert_eq!(ct.protocol, proto);
    let body = read(name, "body");
    parse_body(&body, &ct.boundary, proto, &Limits::default())
        .unwrap()
        .len()
}

#[test]
fn chunking_matches_reference_clients() {
    // Only CredSSP chunks, at 16384 bytes of original content.
    assert_eq!(part_count("credssp_multi", Protocol::CredSsp), 3);
    assert_eq!(part_count("credssp_exact16k", Protocol::CredSsp), 1);
    assert_eq!(part_count("credssp_16k_plus1", Protocol::CredSsp), 2);
    assert_eq!(part_count("spnego_large", Protocol::Spnego), 1);
    let ct = String::from_utf8(read("credssp_multi", "ct")).unwrap();
    assert!(ct.starts_with("multipart/x-multi-encrypted;"));
    let ct = String::from_utf8(read("credssp_exact16k", "ct")).unwrap();
    assert!(ct.starts_with("multipart/encrypted;"));
}

#[test]
fn header_layout_is_tab_prefixed_crlf_with_no_trailing_newline() {
    let body = read("spnego_small", "body");
    let head = b"--Encrypted Boundary\r\n\tContent-Type: application/HTTP-SPNEGO-session-encrypted\r\n\tOriginalContent: type=application/soap+xml;charset=UTF-8;Length=312\r\n--Encrypted Boundary\r\n\tContent-Type: application/octet-stream\r\n";
    assert!(body.starts_with(head));
    assert!(body.ends_with(b"--Encrypted Boundary--\r\n"));
    // No CRLF between the ciphertext and the closing delimiter.
    let tail = &body[body.len() - 24 - 3..];
    assert!(!tail.starts_with(b"\r\n"));
}
