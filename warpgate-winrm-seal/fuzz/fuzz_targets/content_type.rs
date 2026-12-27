#![no_main]

use libfuzzer_sys::fuzz_target;
use warpgate_winrm_seal::mock::MockSealContext;
use warpgate_winrm_seal::{EncryptedContentType, is_encrypted_content_type, unseal_body};

// A hostile `Content-Type` header value.
fuzz_target!(|data: &[u8]| {
    let Ok(value) = std::str::from_utf8(data) else {
        return;
    };
    let encrypted = is_encrypted_content_type(value);
    if let Ok(ct) = EncryptedContentType::parse(value) {
        assert!(encrypted);
        assert!(!ct.boundary.is_empty() && !ct.boundary.ends_with(' '));
    }
    let unsealed = unseal_body(&mut MockSealContext::new(), value, b"");
    if !encrypted {
        // Not recognised as encrypted: unsealing must refuse it.
        assert!(unsealed.is_err());
    }
});
