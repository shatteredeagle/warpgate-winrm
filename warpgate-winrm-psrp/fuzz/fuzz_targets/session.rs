#![no_main]

use base64::Engine as _;
use libfuzzer_sys::fuzz_target;
use warpgate_winrm_psrp::fragment::FragmentLimits;
use warpgate_winrm_psrp::{Compression, Direction, PayloadKind, Session, SessionConfig};

// Layout: [flags, compression, split] payload. The payload is fed as base64 text and as raw
// bytes (in two pieces) to both directions of one session.
fuzz_target!(|data: &[u8]| {
    let [flags, compression, split, payload @ ..] = data else {
        return;
    };
    let mut cfg = SessionConfig {
        compression: match compression % 3 {
            0 => Compression::None,
            1 => Compression::Xpress,
            _ => Compression::Auto,
        },
        render_terminal: flags & 1 != 0,
        keep_payload: flags & 2 != 0,
        ..SessionConfig::default()
    };
    if flags & 4 != 0 {
        cfg.fragments = FragmentLimits {
            max_message_bytes: 512,
            max_open_objects: 2,
            max_fragment_len: 256,
        };
        cfg.max_decompressed = 4096;
        cfg.max_base64_len = 1024;
    }
    let kind = if flags & 8 != 0 {
        PayloadKind::Plain
    } else {
        PayloadKind::Stream
    };
    let mut session = Session::new(cfg);
    let text = base64::engine::general_purpose::STANDARD.encode(payload);
    for dir in [Direction::ClientToServer, Direction::ServerToClient] {
        if flags & 32 != 0 {
            session.set_work_budget(Some(usize::from(*split) * 64));
        }
        let _ = session.feed_base64(dir, kind, &text);
        let cut = usize::from(*split).min(payload.len());
        let (a, b) = payload.split_at(cut);
        // the two halves go to different channels when the flag says so: only one channel may
        // hold a message in progress
        let (first, second) = if flags & 64 != 0 { ("a", "b") } else { ("a", "a") };
        let _ = session.feed_bytes_on(dir, kind, first, a);
        let _ = session.feed_bytes_on(dir, kind, second, b);
        let _ = session.incomplete_objects(dir);
        if flags & 16 != 0 {
            session.reset(dir);
        }
    }
});
