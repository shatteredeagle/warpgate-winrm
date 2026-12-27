//! Parses the real lab keytab (lab data, not a secret of any real system).
//! Ignored by default: needs `warpgate.keytab` in `WARPGATE_TEST_LAB_DIR`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;

use warpgate_winrm_gss::{AcceptorOptions, AuthScheme, KerberosAcceptor, keytab};

fn lab_dir() -> PathBuf {
    std::env::var_os("WARPGATE_TEST_LAB_DIR")
        .map(PathBuf::from)
        .expect("WARPGATE_TEST_LAB_DIR must name the WinRM lab directory")
}

#[test]
#[ignore = "needs the WinRM lab: set WARPGATE_TEST_LAB_DIR (see tests/README-winrm.md)"]
fn parses_the_lab_keytab() {
    let path = lab_dir().join("warpgate.keytab");
    let data = std::fs::read(&path).unwrap();
    let entries = keytab::parse(&data).unwrap();
    assert_eq!(entries.len(), 1);
    let e = entries.first().unwrap();
    let realm =
        std::env::var("WARPGATE_TEST_LAB_REALM").unwrap_or_else(|_| "EXAMPLE.TEST".to_owned());
    let host = std::env::var("WARPGATE_TEST_LAB_SPN_HOST")
        .unwrap_or_else(|_| "warpgate.example.test".to_owned());
    assert_eq!(e.principal(), format!("HTTP/{host}@{realm}"));
    assert_eq!(e.etype, keytab::ETYPE_AES256_CTS_HMAC_SHA1_96);
    assert_eq!(e.kvno, 3);

    let acceptor = KerberosAcceptor::from_keytab_file(&path, AcceptorOptions::default()).unwrap();
    // the one HTTP key also stands for HOST on the same host
    assert_eq!(
        acceptor.service_principals(),
        [
            format!("HTTP/{host}@{realm}"),
            format!("HOST/{host}@{realm}")
        ]
    );
    acceptor.new_context(AuthScheme::Negotiate).unwrap();
    acceptor.new_context(AuthScheme::Kerberos).unwrap();
}
