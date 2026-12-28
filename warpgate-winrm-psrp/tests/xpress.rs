//! Xpress decompression: round trips through a test-only compressor, hostile input, and the real
//! Windows PowerShell 5.1 blocks.

mod common;
#[path = "common/xpress_enc.rs"]
mod xpress_enc;

use warpgate_winrm_psrp::xpress::{self, XpressError, decompress_stream};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn bytes(&mut self, n: usize, alphabet: u64) -> Vec<u8> {
        (0..n).map(|_| (self.next() % alphabet) as u8).collect()
    }
}

fn roundtrip(data: &[u8], max_match: usize) {
    let c = xpress_enc::compress_stream(data, max_match);
    let d = decompress_stream(&c, data.len() + 1);
    assert_eq!(d.error, None, "len {} max_match {max_match}", data.len());
    assert_eq!(d.data, data);
    assert!(xpress::looks_like_block_stream(&c));
}

#[test]
fn roundtrip_various() {
    let mut r = Rng(0x1234_5678_9abc_def1);
    for &(n, alpha) in &[
        (1usize, 256u64),
        (2, 256),
        (3, 2),
        (17, 4),
        (300, 256),
        (4096, 4),
        (4096, 256),
        (65535, 7),
        (65536, 2),
        (70000, 3),
        (200_000, 16),
    ] {
        roundtrip(&r.bytes(n, alpha), usize::MAX);
        roundtrip(&r.bytes(n, alpha), 18);
    }
}

#[test]
fn roundtrip_long_matches_use_extended_lengths() {
    roundtrip(&vec![0u8; 65536], usize::MAX); // one huge match (u16 length form)
    roundtrip(&vec![b'a'; 1000], usize::MAX); // 15 + byte form
    roundtrip(&vec![b'a'; 300], usize::MAX);
    let mut pat = Vec::new();
    for i in 0..300_000u32 {
        pat.push((i % 251) as u8);
    }
    roundtrip(&pat, usize::MAX);
    // text with repeated phrases
    let text = "the quick brown fox jumps over the lazy dog. ".repeat(2000);
    roundtrip(text.as_bytes(), usize::MAX);
}

#[test]
fn decompression_bomb_is_capped() {
    // 2000 blocks of 64 KiB zeros: ~ 130 MB of output from a few hundred KiB of input.
    let one = xpress_enc::compress_stream(&vec![0u8; 65536], usize::MAX);
    assert!(one.len() < 400, "bomb block is tiny ({})", one.len());
    let mut bomb = Vec::new();
    for _ in 0..2000 {
        bomb.extend_from_slice(&one);
    }
    let cap = 1 << 20;
    let d = decompress_stream(&bomb, cap);
    assert_eq!(d.error, Some(XpressError::TooLarge(cap)));
    assert!(d.data.len() <= cap);
}

#[test]
fn hostile_inputs_never_panic() {
    let mut r = Rng(42);
    let good = xpress_enc::compress_stream(&r.bytes(5000, 5), usize::MAX);
    // truncations at every length
    for n in 0..good.len() {
        let d = decompress_stream(&good[..n], 1 << 20);
        assert!(d.data.len() <= 1 << 20);
    }
    // bit flips
    for _ in 0..3000 {
        let mut v = good.clone();
        let i = (r.next() as usize) % v.len();
        v[i] ^= 1 << (r.next() % 8);
        let d = decompress_stream(&v, 1 << 20);
        assert!(d.data.len() <= 1 << 20);
    }
    // pure noise with plausible headers
    for _ in 0..2000 {
        let n = 5 + (r.next() as usize) % 2000;
        let mut v = r.bytes(n, 256);
        let body = (n - 4 - 1).min(65535) as u16;
        v[0..2].copy_from_slice(&(65535u16).to_le_bytes());
        v[2..4].copy_from_slice(&body.to_le_bytes());
        let _ = decompress_stream(&v, 1 << 20);
    }
}

#[test]
fn oversubscribed_table_is_rejected() {
    // all 512 symbols with length 1 cannot form a prefix code
    let mut v = vec![0xff, 0x00, 0xff, 0x01];
    v.extend(std::iter::repeat_n(0x11u8, 256));
    v.extend(std::iter::repeat_n(0u8, 4));
    // header says original 256 bytes, stored 260 -> inconsistent, make stored smaller than original
    let mut v2 = vec![0xff, 0x0f, 0x03, 0x01];
    v2.extend(std::iter::repeat_n(0x11u8, 256));
    v2.extend_from_slice(&[0, 0, 0, 0]);
    assert!(decompress_stream(&v, 100_000).error.is_some());
    assert_eq!(
        decompress_stream(&v2, 100_000).error,
        Some(XpressError::BadTable)
    );
}

#[test]
fn real_windows_blocks_decode_to_valid_fragments() {
    // Every server payload of a real PS 5.1 session decodes without error.
    let payloads = common::load_fixture("ps51_https_session.jsonl");
    let mut compressed = 0;
    let mut total = 0;
    for p in payloads
        .iter()
        .filter(|p| matches!(p.kind, warpgate_winrm_psrp::PayloadKind::Stream))
    {
        use base64::Engine as _;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(&p.b64)
            .unwrap();
        let d = decompress_stream(&raw, 64 << 20);
        assert_eq!(d.error, None);
        total += 1;
        if d.data.len() != raw.len() {
            compressed += 1;
        }
    }
    assert!(total > 5);
    assert!(
        compressed >= 1,
        "fixture should contain at least one really compressed block"
    );
}
