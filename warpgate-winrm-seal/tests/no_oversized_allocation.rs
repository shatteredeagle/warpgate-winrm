//! Parsing must not allocate in proportion to attacker-claimed lengths.
//! Kept as the only test in this binary so the counting allocator is not
//! disturbed by other threads.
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

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use warpgate_winrm_seal::mock::MockSealContext;
use warpgate_winrm_seal::{Limits, Protocol, parse_body, unseal_body};

struct Counting;
static LARGEST: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        LARGEST.fetch_max(l.size(), Ordering::Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        LARGEST.fetch_max(n, Ordering::Relaxed);
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static A: Counting = Counting;

fn msg(length: &str, token_len: u32, body_len: usize) -> Vec<u8> {
    let mut v = format!(
        "--Encrypted Boundary\r\n\tContent-Type: application/HTTP-SPNEGO-session-encrypted\r\n\tOriginalContent: type=application/soap+xml;charset=UTF-8;Length={length}\r\n--Encrypted Boundary\r\n\tContent-Type: application/octet-stream\r\n"
    )
    .into_bytes();
    v.extend_from_slice(&token_len.to_le_bytes());
    v.extend(std::iter::repeat_n(b'x', body_len));
    v.extend_from_slice(b"--Encrypted Boundary--\r\n");
    v
}

#[test]
fn hostile_claims_do_not_drive_allocation() {
    let hostile = [
        msg("18446744073709551615", u32::MAX, 10),
        msg("16000000", u32::MAX, 10),
        msg("16000000", 0, 10),
        msg("4000000000", 4, 10),
        msg("10", 0xffff_fff0, 10),
    ];
    // Build everything first; only measure parsing.
    LARGEST.store(0, Ordering::Relaxed);
    for b in &hostile {
        let _ = parse_body(
            b,
            "Encrypted Boundary",
            Protocol::Spnego,
            &Limits::default(),
        );
        let _ = unseal_body(
            &mut MockSealContext::new(),
            "multipart/encrypted;protocol=\"application/HTTP-SPNEGO-session-encrypted\";boundary=\"Encrypted Boundary\"",
            b,
        );
    }
    let largest = LARGEST.load(Ordering::Relaxed);
    assert!(
        largest < 8 * 1024,
        "largest allocation while parsing: {largest}"
    );
}
