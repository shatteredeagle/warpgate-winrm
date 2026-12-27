#![no_main]

use base64::Engine as _;
use http::HeaderValue;
use libfuzzer_sys::fuzz_target;
use warpgate_common::Secret;
use warpgate_protocol_winrm::fuzzing::{Presented, interpret, parse_basic, parse_route};

// Layout: [mode] bytes. The bytes are an `Authorization` header value (when it is a legal one),
// the same bytes as the decoded Basic credentials with and without a target in the path, and a
// request path.
fuzz_target!(|data: &[u8]| {
    let [mode, bytes @ ..] = data else {
        return;
    };
    if let Ok(header) = HeaderValue::from_bytes(bytes) {
        let _ = parse_basic(&header);
    }
    let text = String::from_utf8_lossy(bytes).into_owned();

    // `Basic <base64 of the text>` must decode back to the text when it has a user.
    let encoded = base64::engine::general_purpose::STANDARD.encode(text.as_bytes());
    if let Ok(header) = HeaderValue::from_str(&format!("Basic {encoded}")) {
        if let Some(decoded) = parse_basic(&header) {
            assert_eq!(decoded.expose_secret(), &text);
            let path_target = (mode & 1 != 0).then_some("srv");
            for path in [None, path_target] {
                if let Ok(Presented::Password {
                    username,
                    target_name,
                    ..
                }) = interpret(&decoded, path)
                {
                    assert!(!username.is_empty() && !target_name.is_empty());
                }
            }
            let _ = interpret(&decoded, Some(&text));
        }
    }

    let secret = Secret::new(text.clone());
    let _ = interpret(&secret, None);
    let _ = interpret(&secret, Some(""));

    if let Some(route) = parse_route(&text) {
        if let Some(target) = route.target_name {
            assert!(!target.is_empty() && !target.contains('/'));
        }
    }
});
