#![no_main]

use libfuzzer_sys::fuzz_target;
use warpgate_winrm_seal::mock::MockSealContext;
use warpgate_winrm_seal::{
    Limits, Protocol, content_type_header, parse_body, unseal_body, unseal_body_with,
};

// Layout: [protocol, boundary length] boundary body. The boundary is the one a hostile client
// would put in the Content-Type; the body is what follows.
fuzz_target!(|data: &[u8]| {
    let [proto, blen, rest @ ..] = data else {
        return;
    };
    let protocol = match proto % 3 {
        0 => Protocol::Spnego,
        1 => Protocol::Kerberos,
        _ => Protocol::CredSsp,
    };
    let blen = usize::from(*blen).min(rest.len());
    let (boundary, body) = rest.split_at(blen);
    let boundary = String::from_utf8_lossy(boundary);

    let tight = Limits {
        max_body_len: 4096,
        max_parts: 4,
        max_plaintext_len: 1024,
    };
    for limits in [Limits::default(), tight] {
        if let Ok(parts) = parse_body(body, &boundary, protocol, &limits) {
            let total: usize = parts.iter().map(|p| p.original_length).sum();
            assert!(total <= limits.max_plaintext_len);
            assert!(parts.len() <= limits.max_parts);
        }
    }

    // The same body through the whole unseal path with a mock context.
    let content_type = content_type_header(protocol, false);
    let mut ctx = MockSealContext::new();
    let _ = unseal_body(&mut ctx, &content_type, body);
    let mut ctx = MockSealContext::new();
    let _ = unseal_body_with(&mut ctx, &content_type, body, &tight);
});
