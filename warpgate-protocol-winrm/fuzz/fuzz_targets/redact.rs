#![no_main]

use std::time::{Duration, Instant};

use libfuzzer_sys::fuzz_target;
use warpgate_db_entities::Parameters::WinRmCommandText;
use warpgate_protocol_winrm::redact::{TEXT_OFF, present, redact};

/// Redaction must stay linear so that a hostile script cannot stall the audit path. The check is
/// relative so that it does not depend on the machine: 32 copies of the text may take a bounded
/// multiple of one copy (about 32x if linear, about 1000x if quadratic), with a hard cap. Run it
/// with `--sanitizer none`: ASAN makes the timings too noisy and the regex crate is safe code.
const HARD_CAP: Duration = Duration::from_secs(8);

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);

    let start = Instant::now();
    let out = redact(&text);
    let one = start.elapsed();
    assert!(
        one < HARD_CAP,
        "redact took {one:?} for {} bytes",
        data.len()
    );
    // Each rule replaces a match by a short placeholder; growth is bounded by a small factor.
    assert!(
        out.len() <= text.len().saturating_mul(4) + 4096,
        "output grew {} -> {}",
        text.len(),
        out.len()
    );

    let big = text.repeat(32);
    let start = Instant::now();
    let _ = redact(&big);
    let many = start.elapsed();
    assert!(many < HARD_CAP, "x32 took {many:?} for {} bytes", big.len());
    assert!(
        many < one * 128 + Duration::from_millis(100),
        "superlinear: {} bytes took {one:?}, {} bytes took {many:?}",
        data.len(),
        big.len()
    );

    assert_eq!(present(WinRmCommandText::Off, &text), TEXT_OFF);
    assert_eq!(present(WinRmCommandText::Full, &text), text);
});
