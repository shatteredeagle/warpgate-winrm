#![no_main]

use libfuzzer_sys::fuzz_target;
use warpgate_winrm_psrp::clixml::Limits;
use warpgate_winrm_psrp::fragment::{FragmentDecoder, FragmentEvent, FragmentLimits};
use warpgate_winrm_psrp::{Message, decode_body};

// Layout: [chunk size, tight] bytes. The bytes are pushed in chunks, then every reassembled
// message goes through the body decoder.
fuzz_target!(|data: &[u8]| {
    let [chunk, tight, bytes @ ..] = data else {
        return;
    };
    let limits = if tight & 1 != 0 {
        FragmentLimits {
            max_message_bytes: 256,
            max_open_objects: 2,
            max_fragment_len: 128,
        }
    } else {
        FragmentLimits::default()
    };
    let mut decoder = FragmentDecoder::new(limits);
    let mut events = Vec::new();
    for piece in bytes.chunks(usize::from(*chunk).max(1)) {
        decoder.push(piece, &mut events);
        assert!(decoder.open_objects() <= 64);
    }
    let clixml = Limits::default();
    for event in &events {
        if let FragmentEvent::Message { message, .. } = event {
            let _: &Message = message;
            let _ = message.payload_text();
            let _ = decode_body(message, &clixml);
        }
    }
    decoder.reset();
});
