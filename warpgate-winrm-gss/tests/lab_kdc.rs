//! Full in-process handshake against the lab KDC.
//!
//! Ignored by default: needs an AD test domain (KDC on 127.0.0.1:1088, see tests/README-winrm.md) and `ALICE_PW`
//! (or `creds.env` in `WARPGATE_TEST_LAB_DIR`). Run with
//! `cargo test -p warpgate-winrm-gss --test lab_kdc -- --ignored --nocapture`.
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

use secrecy::SecretString;
use sspi::credssp::SspiContext;
use sspi::generator::NetworkRequest;
use sspi::network_client::{NetworkClient, NetworkProtocol};
use sspi::{
    AuthIdentity, BufferType, ClientRequestFlags, CredentialUse, Credentials, DataRepresentation,
    EncryptionFlags, Kerberos, KerberosConfig, Negotiate, NegotiateConfig, SecurityBuffer,
    SecurityBufferRef, SecurityStatus, Sspi, SspiImpl as _, Username,
};
use warpgate_winrm_gss::{
    AcceptOutcome, AcceptorOptions, AuthScheme, GssError, KerberosAcceptor, SealContext as _,
    classify_token,
};

const KDC: &str = "tcp://127.0.0.1:1088";
const SPN: &str = "HTTP/warpgate.example.test";

/// A name of the lab, from the environment, or the neutral default.
fn lab_name(var: &str, default: &str) -> String {
    std::env::var(var).unwrap_or_else(|_| default.to_owned())
}

/// The realm of the lab (`WARPGATE_TEST_LAB_REALM`) and the service name of the keytab.
fn lab_realm() -> String {
    lab_name("WARPGATE_TEST_LAB_REALM", "EXAMPLE.TEST")
}

fn lab_spn() -> String {
    lab_name("WARPGATE_TEST_LAB_SPN", SPN)
}

/// Minimal blocking TCP KDC transport (4-byte length framing).
struct TcpKdc;

impl NetworkClient for TcpKdc {
    fn send(&self, request: &NetworkRequest) -> sspi::Result<Vec<u8>> {
        assert_eq!(
            request.protocol,
            NetworkProtocol::Tcp,
            "lab KDC is reached over tcp"
        );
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

fn lab_dir() -> PathBuf {
    std::env::var_os("WARPGATE_TEST_LAB_DIR")
        .map(PathBuf::from)
        .expect("WARPGATE_TEST_LAB_DIR must name the WinRM lab directory")
}

fn alice_password() -> String {
    if let Ok(p) = std::env::var("ALICE_PW") {
        return p;
    }
    let env = std::fs::read_to_string(lab_dir().join("creds.env")).expect("creds.env");
    env.lines()
        .find_map(|l| l.strip_prefix("ALICE_PW="))
        .expect("ALICE_PW in creds.env")
        .trim()
        .trim_matches(['"', '\''])
        .to_owned()
}

fn acceptor() -> KerberosAcceptor {
    KerberosAcceptor::from_keytab_file(
        &lab_dir().join("warpgate.keytab"),
        AcceptorOptions::default(),
    )
    .unwrap()
}

struct Client {
    ctx: SspiContext,
    creds: Option<sspi::CredentialsBuffers>,
}

impl Client {
    fn new(scheme: AuthScheme) -> Self {
        let kcfg = KerberosConfig::new_with_kdc_url(KDC, "WORKSTATION".into());
        let mut ctx = match scheme {
            AuthScheme::Negotiate => SspiContext::Negotiate(
                Negotiate::new_client(NegotiateConfig::new(
                    Box::new(kcfg),
                    Some("kerberos,!ntlm".into()),
                    "WORKSTATION".into(),
                ))
                .unwrap(),
            ),
            AuthScheme::Kerberos => {
                SspiContext::Kerberos(Kerberos::new_client_from_config(kcfg).unwrap())
            }
        };
        let identity = AuthIdentity {
            username: Username::parse(&format!("alice@{}", lab_realm().to_lowercase())).unwrap(),
            password: SecretString::from(alice_password()),
        };
        let creds: Credentials = identity.into();
        let handle = ctx
            .acquire_credentials_handle()
            .with_credential_use(CredentialUse::Outbound)
            .with_auth_data(&creds)
            .execute(&mut ctx)
            .unwrap()
            .credentials_handle;
        Self { ctx, creds: handle }
    }

    /// One `InitializeSecurityContext` step; returns (status, token).
    fn step(&mut self, server_token: Option<&[u8]>) -> (SecurityStatus, Vec<u8>) {
        // The Kerberos client requires a non-empty input list on the first call.
        let mut input = vec![SecurityBuffer::new(
            server_token.unwrap_or_default().to_vec(),
            BufferType::Token,
        )];
        let mut output = vec![SecurityBuffer::new(Vec::new(), BufferType::Token)];
        let status = {
            let spn = lab_spn();
            let mut builder = self
                .ctx
                .initialize_security_context()
                .with_credentials_handle(&mut self.creds)
                .with_context_requirements(
                    ClientRequestFlags::ALLOCATE_MEMORY
                        | ClientRequestFlags::MUTUAL_AUTH
                        | ClientRequestFlags::CONFIDENTIALITY
                        | ClientRequestFlags::INTEGRITY,
                )
                .with_target_data_representation(DataRepresentation::Native)
                .with_target_name(&spn)
                .with_input(&mut input)
                .with_output(&mut output);
            let mut generator = self
                .ctx
                .initialize_security_context_impl(&mut builder)
                .unwrap();
            generator.resolve_with_client(&TcpKdc).unwrap().status
        };
        (status, std::mem::take(&mut output[0].buffer))
    }

    fn seal(&mut self, plain: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let sizes = self.ctx.query_context_sizes().unwrap();
        let mut token = vec![0u8; sizes.security_trailer as usize];
        let mut data = plain.to_vec();
        let mut b = [
            SecurityBufferRef::token_buf(&mut token),
            SecurityBufferRef::data_buf(&mut data),
        ];
        self.ctx
            .encrypt_message(EncryptionFlags::empty(), &mut b)
            .unwrap();
        (token, data)
    }

    fn unseal(&mut self, token: &[u8], cipher: &[u8]) -> Vec<u8> {
        let (mut token, mut data) = (token.to_vec(), cipher.to_vec());
        let mut b = [
            SecurityBufferRef::token_buf(&mut token),
            SecurityBufferRef::data_buf(&mut data),
        ];
        self.ctx.decrypt_message(&mut b).unwrap();
        data
    }
}

/// Run the handshake; returns the client's first token (for replay tests).
fn handshake(
    acceptor: &KerberosAcceptor,
    scheme: AuthScheme,
) -> (Client, warpgate_winrm_gss::AcceptorContext, Vec<u8>) {
    let mut client = Client::new(scheme);
    let mut server = acceptor.new_context(scheme).unwrap();
    let (status, first) = client.step(None);
    println!(
        "{scheme:?}: client first token {} bytes, status {status:?}",
        first.len()
    );
    assert!(!first.is_empty());
    assert_eq!(classify_token(&first), warpgate_winrm_gss::TokenKind::Other);

    let outcome = server.accept(&first).unwrap();
    let AcceptOutcome::Complete { token, principal } = outcome else {
        panic!("expected completion in one round, got {outcome:?}");
    };
    println!(
        "{scheme:?}: authenticated {principal}, reply token {} bytes",
        token.len()
    );
    assert_eq!(principal.name(), format!("alice@{}", lab_realm()));
    assert_eq!(server.principal(), Some(&principal));

    if status == SecurityStatus::ContinueNeeded {
        // Mutual auth: the client consumes the AP-REP.
        let (final_status, extra) = client.step(Some(&token));
        assert_eq!(final_status, SecurityStatus::Ok);
        assert!(extra.is_empty() || scheme == AuthScheme::Negotiate);
    }
    (client, server, first)
}

fn exercise_sealing(client: &mut Client, server: &mut warpgate_winrm_gss::AcceptorContext) {
    // Several messages in each direction, to exercise the sequence numbers; one large (PSRP-sized).
    for plain in [
        b"<s:Envelope>hello</s:Envelope>".to_vec(),
        vec![0x41; 1],
        vec![0x42; 600 * 1024],
    ] {
        let (t, c) = client.seal(&plain);
        assert_eq!(server.unseal(&t, &c).unwrap(), plain);
        let (t, c) = server.seal(&plain).unwrap();
        assert_eq!(client.unseal(&t, &c), plain);
    }
    // Tampering is detected.
    let (t, mut c) = client.seal(b"tamper me");
    c[0] ^= 1;
    assert!(server.unseal(&t, &c).is_err());
}

#[test]
#[ignore = "needs the WinRM lab: set WARPGATE_TEST_LAB_DIR (see tests/README-winrm.md)"]
fn negotiate_handshake_and_sealing() {
    let a = acceptor();
    let (mut client, mut server, _) = handshake(&a, AuthScheme::Negotiate);
    exercise_sealing(&mut client, &mut server);
}

#[test]
#[ignore = "needs the WinRM lab: set WARPGATE_TEST_LAB_DIR (see tests/README-winrm.md)"]
fn raw_kerberos_handshake_and_sealing() {
    let a = acceptor();
    let (mut client, mut server, _) = handshake(&a, AuthScheme::Kerberos);
    exercise_sealing(&mut client, &mut server);
}

#[test]
#[ignore = "needs the WinRM lab: set WARPGATE_TEST_LAB_DIR (see tests/README-winrm.md)"]
fn replayed_ap_req_is_rejected_across_connections() {
    let a = acceptor();
    for scheme in [AuthScheme::Negotiate, AuthScheme::Kerberos] {
        let (_c, _s, first) = handshake(&a, scheme);
        // A new connection (new context) of the same acceptor sees the same AP-REQ again.
        let mut second = a.new_context(scheme).unwrap();
        assert!(
            matches!(second.accept(&first), Err(GssError::Replay)),
            "{scheme:?}"
        );
        // A different acceptor (separate cache) would not notice: documents the cluster gap.
    }
}

#[test]
#[ignore = "needs the WinRM lab: set WARPGATE_TEST_LAB_DIR (see tests/README-winrm.md)"]
fn negotiate_token_is_rejected_by_a_kerberos_scheme_context_and_vice_versa() {
    let a = acceptor();
    let mut client = Client::new(AuthScheme::Negotiate);
    let (_, spnego) = client.step(None);
    let mut raw_ctx = a.new_context(AuthScheme::Kerberos).unwrap();
    assert!(raw_ctx.accept(&spnego).is_err());
}

/// Every scheme name x inner token combination: the acceptor routes by the
/// token, and the context framing (reply token, sealing) follows the token.
#[test]
#[ignore = "needs the WinRM lab: set WARPGATE_TEST_LAB_DIR (see tests/README-winrm.md)"]
fn the_inner_token_not_the_scheme_name_selects_the_mechanism() {
    let a = acceptor();
    for header in [AuthScheme::Negotiate, AuthScheme::Kerberos] {
        for framing in [AuthScheme::Negotiate, AuthScheme::Kerberos] {
            let mut client = Client::new(framing);
            let (status, first) = client.step(None);
            let mut server = a.new_context_for_token(header, &first).unwrap();
            assert_eq!(server.scheme(), framing);
            let AcceptOutcome::Complete { token, principal } = server.accept(&first).unwrap()
            else {
                panic!("{header:?} header, {framing:?} token: not complete");
            };
            assert_eq!(principal.name(), format!("alice@{}", lab_realm()));
            if status == SecurityStatus::ContinueNeeded {
                let (final_status, _) = client.step(Some(&token));
                assert_eq!(final_status, SecurityStatus::Ok, "{header:?}/{framing:?}");
            }
            exercise_sealing(&mut client, &mut server);
        }
    }
}
