#![no_main]

use libfuzzer_sys::fuzz_target;
use warpgate_winrm_gss::pac::{self, Sid};

fuzz_target!(|data: &[u8]| {
    // the PAC parser and the server signature check, on arbitrary bytes
    if let Ok(pac) = pac::parse(data) {
        let _ = pac.user_sid();
        let _ = format!("{pac:?}");
    }
    for (key, etype) in [([7u8; 32].as_slice(), 18), ([7u8; 16].as_slice(), 17)] {
        let _ = pac::verify_server_signature(data, key, etype);
        let _ = pac::examine(data, key, etype, &["alice".to_owned()], None);
    }
    // binary and text SIDs
    if let Ok((sid, used)) = Sid::parse(data) {
        assert!(used <= data.len());
        let text = sid.to_string();
        assert_eq!(text.parse::<Sid>().ok(), Some(sid));
    }
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = text.parse::<Sid>();
    }
});
