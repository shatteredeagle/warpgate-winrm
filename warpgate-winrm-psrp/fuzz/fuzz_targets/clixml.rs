#![no_main]

use libfuzzer_sys::fuzz_target;
use warpgate_winrm_psrp::clixml::{Limits, Value, decode_escapes, parse};
use warpgate_winrm_psrp::text::{sanitize_for_terminal, value_to_text};
use warpgate_winrm_psrp::{HostCall, HostResponse, PipelineRequest};

fn walk(v: &Value) {
    let _ = value_to_text(v, 4096);
    let _ = HostCall::from_value(v);
    let _ = HostResponse::from_value(v);
    if let Some(req) = PipelineRequest::from_value(v) {
        let _ = req.command_text();
        let _ = req.command_text_bounded(64);
    }
    if let Some(req) = PipelineRequest::from_command_metadata(v) {
        let _ = req.command_text();
        let _ = req.command_text_bounded(64);
    }
}

fuzz_target!(|data: &[u8]| {
    let [mode, bytes @ ..] = data else {
        return;
    };
    let limits = if mode & 1 != 0 {
        Limits {
            max_depth: 4,
            max_nodes: 64,
            max_string_chars: 32,
            max_total_text: 256,
            max_type_tables: 2,
        }
    } else {
        Limits::default()
    };
    let parsed = parse(bytes, &limits);
    for v in &parsed.values {
        walk(v);
    }
    let text = String::from_utf8_lossy(bytes);
    let _ = sanitize_for_terminal(&decode_escapes(&text));
});
