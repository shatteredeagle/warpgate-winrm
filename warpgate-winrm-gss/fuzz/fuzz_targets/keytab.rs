#![no_main]

use libfuzzer_sys::fuzz_target;
use warpgate_winrm_gss::{AcceptorOptions, KerberosAcceptor, keytab};

fuzz_target!(|data: &[u8]| {
    if let Ok(entries) = keytab::parse(data) {
        for e in &entries {
            let _ = e.principal();
            let _ = format!("{e:?}");
        }
    }
    let _ = keytab::parse_aes(data);
    if let Ok(acceptor) = KerberosAcceptor::from_keytab_bytes(data, AcceptorOptions::default()) {
        let _ = acceptor.realms();
        let _ = acceptor.key_info();
        let spns = acceptor.service_principals();
        let _ = acceptor.clone().restrict_to(&spns);
        let _ = acceptor
            .clone()
            .restrict_to(&["HTTP/x@Y".to_owned(), String::new()]);
        let _ = acceptor.with_keys_of(&acceptor);
    }
});
