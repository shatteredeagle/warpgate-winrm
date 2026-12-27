//! The target leg's Kerberos unsealing refuses a replayed or reordered answer.
//!
//! The client is Warpgate's own `NegotiateContext`; the "target" is the
//! `warpgate-winrm-gss` acceptor with the lab keytab, so this needs the lab KDC
//! (127.0.0.1:1088) and `WARPGATE_TEST_LAB_DIR`, but no Windows host. Ignored
//! by default; run with
//! `cargo test -p warpgate-protocol-winrm --test upstream_kerberos_sequence_lab -- --ignored`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use secrecy::SecretString;
use warpgate_protocol_winrm::client::{NegotiateContext, NegotiateSettings};
use warpgate_tls::TlsCryptoLevel;
use warpgate_winrm_gss::{
    AcceptOutcome, AcceptorOptions, AuthScheme, KerberosAcceptor, SealContext as _,
};
use warpgate_winrm_seal::SealContext as _;

/// A name of the lab, from the environment, or the neutral default.
fn lab_name(var: &str, default: &str) -> String {
    std::env::var(var).unwrap_or_else(|_| default.to_owned())
}

fn lab_dir() -> String {
    std::env::var("WARPGATE_TEST_LAB_DIR")
        .expect("WARPGATE_TEST_LAB_DIR must name the WinRM lab directory")
}

fn password() -> String {
    std::fs::read_to_string(format!("{}/creds.env", lab_dir()))
        .expect("creds.env in the lab directory")
        .lines()
        .find_map(|line| {
            line.strip_prefix("ALICE_PW=")
                .map(|value| value.trim().trim_matches(['"', '\'']).to_owned())
        })
        .expect("ALICE_PW in creds.env")
}

async fn established(password: String) -> (NegotiateContext, warpgate_winrm_gss::AcceptorContext) {
    let acceptor = KerberosAcceptor::from_keytab_file(
        std::path::Path::new(&format!("{}/warpgate.keytab", lab_dir())),
        AcceptorOptions::default(),
    )
    .unwrap();
    let mut server = acceptor.new_context(AuthScheme::Negotiate).unwrap();
    let mut client = NegotiateContext::new(NegotiateSettings {
        username: format!(
            "alice@{}",
            lab_name("WARPGATE_TEST_LAB_REALM", "EXAMPLE.TEST").to_lowercase()
        ),
        password: SecretString::from(password),
        spn: format!(
            "HTTP/{}",
            lab_name("WARPGATE_TEST_LAB_SPN_HOST", "warpgate.example.test")
        ),
        kdc_url: Some("tcp://127.0.0.1:1088".to_owned()),
        allow_ntlm_fallback: false,
        crypto_level: TlsCryptoLevel::Normal,
    })
    .unwrap();
    let mut from_server: Option<Vec<u8>> = None;
    for _ in 0..6 {
        let step = client.step(from_server.as_deref(), None).await.unwrap();
        if !step.token.is_empty() && !server.is_established() {
            match server.accept(&step.token).unwrap() {
                AcceptOutcome::Continue { token } | AcceptOutcome::Complete { token, .. } => {
                    from_server = Some(token);
                }
            }
        }
        if step.complete && server.is_established() {
            break;
        }
    }
    assert_eq!(client.mechanism(), "Kerberos");
    (client, server)
}

#[tokio::test]
#[ignore = "needs the WinRM lab: set WARPGATE_TEST_LAB_DIR (see tests/README-winrm.md)"]
async fn a_replayed_answer_is_refused_and_so_is_a_reordered_one() {
    let password = password();
    let (mut client, mut server) = established(password).await;

    // in order: fine
    let (t1, c1) = server.seal(b"<first/>").unwrap();
    let (t2, c2) = server.seal(b"<second/>").unwrap();
    let (t3, c3) = server.seal(b"<third/>").unwrap();
    assert_eq!(client.unseal(&t1, &c1).unwrap(), b"<first/>");
    // the same answer again
    assert!(
        client.unseal(&t1, &c1).is_err(),
        "a replayed answer was taken"
    );
    // a later answer, then an older one
    assert_eq!(client.unseal(&t3, &c3).unwrap(), b"<third/>");
    assert!(
        client.unseal(&t2, &c2).is_err(),
        "a reordered answer was taken"
    );
}
