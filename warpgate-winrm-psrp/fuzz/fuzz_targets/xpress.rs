#![no_main]

use libfuzzer_sys::fuzz_target;
use warpgate_winrm_psrp::xpress::{decompress_into, decompress_stream, looks_like_block_stream};

fuzz_target!(|data: &[u8]| {
    let [limit, bytes @ ..] = data else {
        return;
    };
    // From a tiny cap up to a few MiB, so that bombs hit it.
    let max_out = (usize::from(*limit) + 1) << (usize::from(*limit) % 16);
    let _ = looks_like_block_stream(bytes);
    let out = decompress_stream(bytes, max_out);
    assert!(out.data.len() <= max_out);
    let mut again = vec![0u8; 3];
    let _ = decompress_into(bytes, &mut again, max_out.max(3));
    assert!(again.len() <= max_out.max(3));
});
