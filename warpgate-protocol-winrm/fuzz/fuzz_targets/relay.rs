#![no_main]

use libfuzzer_sys::fuzz_target;

// Arbitrary sequences of items from the target through the relay, with failing
// audit, recording and state: no panic, nothing held beyond the cap, one audit
// per answer, nothing of an answer released before its audit, permits conserved.
fuzz_target!(|data: &[u8]| {
    warpgate_protocol_winrm::fuzzing::relay_target(data);
});
