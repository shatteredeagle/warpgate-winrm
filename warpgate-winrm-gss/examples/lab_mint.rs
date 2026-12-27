//! Mints Kerberos logins for the lab: prints `N` lines of `Negotiate <base64>` (or
//! `Kerberos <base64>`) for `alice@example.test` against `HTTP/warpgate.example.test`.
//! Each is a fresh AP-REQ (first token of the exchange), as a client would put in an
//! `Authorization` header. With a hex digest as the third argument the login is bound
//! to a TLS certificate (`tls-server-end-point`); without one it carries no channel
//! binding, which is what a client sends over plain HTTP.
//!
//! `cargo run -p warpgate-winrm-gss --example lab_mint -- negotiate 1 [cert-digest-hex]`
//!
//! `LAB_MINT_SPN=HTTP/other.example.test` asks for a ticket for another service name.
//! `LAB_MINT_USER=name LAB_MINT_PW=...` logs in as another lab account than alice.
//!
//! Needs an AD test domain KDC on 127.0.0.1:1088 (see tests/README-winrm.md) and `ALICE_PW` (or creds.env in `WARPGATE_TEST_LAB_DIR`).
//! Test tooling only: it prints no password.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

use base64::Engine as _;
use secrecy::SecretString;
use sspi::credssp::SspiContext;
use sspi::generator::NetworkRequest;
use sspi::network_client::NetworkClient;
use sspi::{
    AuthIdentity, BufferType, ClientRequestFlags, CredentialUse, Credentials, DataRepresentation,
    Kerberos, KerberosConfig, Negotiate, NegotiateConfig, SecurityBuffer, Sspi, SspiImpl as _,
    Username,
};

const KDC: &str = "tcp://127.0.0.1:1088";
const SPN: &str = "HTTP/warpgate.example.test";

/// The realm of the lab: `WARPGATE_TEST_LAB_REALM` or `EXAMPLE.TEST`.
fn lab_realm() -> String {
    std::env::var("WARPGATE_TEST_LAB_REALM").unwrap_or_else(|_| "EXAMPLE.TEST".to_owned())
}

/// The service name to ask a ticket for: `LAB_MINT_SPN` or [`SPN`].
fn spn() -> String {
    std::env::var("LAB_MINT_SPN").unwrap_or_else(|_| SPN.to_owned())
}

struct TcpKdc;

impl NetworkClient for TcpKdc {
    fn send(&self, request: &NetworkRequest) -> sspi::Result<Vec<u8>> {
        let addr = format!(
            "{}:{}",
            request.url.host_str().unwrap_or("127.0.0.1"),
            request.url.port().unwrap_or(88)
        );
        let io =
            |e: std::io::Error| sspi::Error::new(sspi::ErrorKind::InternalError, e.to_string());
        let mut s = TcpStream::connect(addr).map_err(io)?;
        s.set_read_timeout(Some(Duration::from_secs(10)))
            .map_err(io)?;
        s.write_all(&request.data).map_err(io)?;
        let mut len = [0u8; 4];
        s.read_exact(&mut len).map_err(io)?;
        let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
        s.read_exact(&mut body).map_err(io)?;
        let mut out = len.to_vec();
        out.extend(body);
        Ok(out)
    }
}

fn alice_password() -> String {
    if let Ok(p) = std::env::var("ALICE_PW") {
        return p;
    }
    let dir = PathBuf::from(
        std::env::var_os("WARPGATE_TEST_LAB_DIR")
            .expect("ALICE_PW or WARPGATE_TEST_LAB_DIR must be set"),
    );
    let env = std::fs::read_to_string(dir.join("creds.env")).expect("creds.env");
    env.lines()
        .find_map(|l| l.strip_prefix("ALICE_PW="))
        .expect("ALICE_PW")
        .trim()
        .trim_matches(['"', '\''])
        .to_owned()
}

fn bindings_for(digest: &[u8]) -> Vec<u8> {
    let mut data = b"tls-server-end-point:".to_vec();
    data.extend_from_slice(digest);
    let mut bindings = vec![0u8; 24];
    bindings.extend_from_slice(&(data.len() as u32).to_le_bytes());
    bindings.extend_from_slice(&32u32.to_le_bytes());
    bindings.extend(data);
    bindings
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let scheme = args.get(1).map_or("negotiate", String::as_str);
    let count: usize = args.get(2).and_then(|n| n.parse().ok()).unwrap_or(1);
    let digest = args.get(3).map(|hex| {
        (0..hex.len() / 2)
            .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
            .collect::<Vec<u8>>()
    });
    let password = std::env::var("LAB_MINT_PW").unwrap_or_else(|_| alice_password());
    let user = std::env::var("LAB_MINT_USER").unwrap_or_else(|_| "alice".to_owned());
    for _ in 0..count {
        let kcfg = KerberosConfig::new_with_kdc_url(KDC, "WORKSTATION".into());
        let mut ctx = if scheme == "kerberos" {
            SspiContext::Kerberos(Kerberos::new_client_from_config(kcfg).unwrap())
        } else {
            SspiContext::Negotiate(
                Negotiate::new_client(NegotiateConfig::new(
                    Box::new(kcfg),
                    Some("kerberos,!ntlm".into()),
                    "WORKSTATION".into(),
                ))
                .unwrap(),
            )
        };
        let identity = AuthIdentity {
            username: Username::parse(&format!("{user}@{}", lab_realm().to_lowercase())).unwrap(),
            password: SecretString::from(password.clone()),
        };
        let creds: Credentials = identity.into();
        let mut handle = ctx
            .acquire_credentials_handle()
            .with_credential_use(CredentialUse::Outbound)
            .with_auth_data(&creds)
            .execute(&mut ctx)
            .unwrap()
            .credentials_handle;
        let target = spn();
        let mut input = vec![SecurityBuffer::new(Vec::new(), BufferType::Token)];
        if let Some(digest) = &digest {
            input.push(SecurityBuffer::new(
                bindings_for(digest),
                BufferType::ChannelBindings,
            ));
        }
        let mut output = vec![SecurityBuffer::new(Vec::new(), BufferType::Token)];
        {
            let mut builder = ctx
                .initialize_security_context()
                .with_credentials_handle(&mut handle)
                .with_context_requirements(
                    ClientRequestFlags::ALLOCATE_MEMORY
                        | ClientRequestFlags::MUTUAL_AUTH
                        | ClientRequestFlags::CONFIDENTIALITY
                        | ClientRequestFlags::INTEGRITY,
                )
                .with_target_data_representation(DataRepresentation::Native)
                .with_target_name(&target)
                .with_input(&mut input)
                .with_output(&mut output);
            let mut generator = ctx.initialize_security_context_impl(&mut builder).unwrap();
            generator.resolve_with_client(&TcpKdc).unwrap();
        }
        let name = if scheme == "kerberos" {
            "Kerberos"
        } else {
            "Negotiate"
        };
        println!(
            "{name} {}",
            base64::engine::general_purpose::STANDARD.encode(&output[0].buffer)
        );
    }
}
