#![no_main]

use libfuzzer_sys::fuzz_target;

// A body of several sealed messages, cut into arbitrary pieces, gives the same
// messages as the body read whole.
fuzz_target!(|data: &[u8]| {
    warpgate_protocol_winrm::fuzzing::sealed_framing(data);
});
