#![no_main]

use libfuzzer_sys::fuzz_target;
use warpgate_winrm_gss::{
    AuthScheme, AuthorizationHeader, SequenceGuard, WrapHeader, channel_binding_hash,
    classify_token, tls_server_end_point_data, www_authenticate,
};

fuzz_target!(|data: &[u8]| {
    let _ = classify_token(data);
    let _ = channel_binding_hash(data);
    let _ = tls_server_end_point_data(data);

    if let Some(h) = WrapHeader::parse(data) {
        let mut guard = SequenceGuard::new();
        assert!(guard.accept(h.sequence).is_ok());
        assert!(guard.accept(h.sequence).is_err());
        assert!(guard.accept(h.sequence.wrapping_sub(1)).is_err() || h.sequence == 0);
    }

    for scheme in [AuthScheme::Negotiate, AuthScheme::Kerberos] {
        let header = www_authenticate(scheme, data);
        let back = AuthorizationHeader::parse(&header).expect("own output parses");
        assert_eq!(back.scheme, scheme);
        assert_eq!(back.token, data);
    }
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = AuthorizationHeader::parse(text);
    }
});
