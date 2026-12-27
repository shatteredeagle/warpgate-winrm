//! Hardening regression tests against the lab KDC :
//! sequence numbers of sealed messages, channel bindings of the login, and the
//! replay cache across a restart.
//!
//! Ignored by default: needs an AD test domain (KDC on 127.0.0.1:1088, see tests/README-winrm.md) and `ALICE_PW`
//! (or `creds.env` in `WARPGATE_TEST_LAB_DIR`). Run with
//! `cargo test -p warpgate-winrm-gss --test lab_hardening -- --ignored --nocapture`.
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
    tls_server_end_point_data,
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
    /// `SEC_CHANNEL_BINDINGS` bytes for the first token
    channel_bindings: Option<Vec<u8>>,
}

impl Client {
    fn new(scheme: AuthScheme) -> Self {
        Self::with_bindings(scheme, None)
    }

    fn with_bindings(scheme: AuthScheme, channel_bindings: Option<Vec<u8>>) -> Self {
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
        Self {
            ctx,
            creds: handle,
            channel_bindings,
        }
    }

    /// One `InitializeSecurityContext` step; returns (status, token).
    fn step(&mut self, server_token: Option<&[u8]>) -> (SecurityStatus, Vec<u8>) {
        // The Kerberos client requires a non-empty input list on the first call.
        let mut input = vec![SecurityBuffer::new(
            server_token.unwrap_or_default().to_vec(),
            BufferType::Token,
        )];
        if let Some(bindings) = &self.channel_bindings {
            input.push(SecurityBuffer::new(
                bindings.clone(),
                BufferType::ChannelBindings,
            ));
        }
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

/// `SEC_CHANNEL_BINDINGS` with `tls-server-end-point:<digest>` as application data.
fn bindings_for(digest: &[u8]) -> Vec<u8> {
    let data = tls_server_end_point_data(digest);
    let mut bindings = vec![0u8; 24];
    bindings.extend_from_slice(&(data.len() as u32).to_le_bytes());
    bindings.extend_from_slice(&32u32.to_le_bytes());
    bindings.extend(data);
    bindings
}

/// Logs a client in on a fresh acceptor context; returns both ends.
fn login(
    acceptor: &KerberosAcceptor,
    scheme: AuthScheme,
    bindings: Option<Vec<u8>>,
) -> (Client, warpgate_winrm_gss::AcceptorContext) {
    let mut client = Client::with_bindings(scheme, bindings);
    let mut server = acceptor.new_context(scheme).unwrap();
    let (status, first) = client.step(None);
    let AcceptOutcome::Complete { token, .. } = server.accept(&first).unwrap() else {
        panic!("not complete");
    };
    if status == SecurityStatus::ContinueNeeded {
        client.step(Some(&token));
    }
    (client, server)
}

const SCHEMES: [AuthScheme; 2] = [AuthScheme::Negotiate, AuthScheme::Kerberos];

#[test]
#[ignore = "needs the WinRM lab: set WARPGATE_TEST_LAB_DIR (see tests/README-winrm.md)"]
fn a_sealed_message_cannot_be_replayed_or_reordered() {
    let a = acceptor();
    for scheme in SCHEMES {
        let (mut client, mut server) = login(&a, scheme, None);
        let (t1, c1) = client.seal(b"<s:Envelope>first</s:Envelope>");
        let (t2, c2) = client.seal(b"<s:Envelope>second</s:Envelope>");
        assert!(server.unseal(&t1, &c1).is_ok(), "{scheme:?}");
        // the same token and ciphertext again
        assert!(
            matches!(server.unseal(&t1, &c1), Err(GssError::Sequence)),
            "{scheme:?}: a replay was accepted"
        );
        // and the context is dead: even the genuine next message is refused
        assert!(server.unseal(&t2, &c2).is_err(), "{scheme:?}");
        assert!(server.seal(b"x").is_err(), "{scheme:?}");
        assert!(server.principal().is_none(), "{scheme:?}");
    }
}

#[test]
#[ignore = "needs the WinRM lab: set WARPGATE_TEST_LAB_DIR (see tests/README-winrm.md)"]
fn an_older_message_after_a_newer_one_is_refused() {
    let a = acceptor();
    for scheme in SCHEMES {
        let (mut client, mut server) = login(&a, scheme, None);
        let (t1, c1) = client.seal(b"one");
        let (t2, c2) = client.seal(b"two");
        assert!(server.unseal(&t2, &c2).is_ok(), "{scheme:?}");
        assert!(
            matches!(server.unseal(&t1, &c1), Err(GssError::Sequence)),
            "{scheme:?}: a reordered message was accepted"
        );
    }
}

#[test]
#[ignore = "needs the WinRM lab: set WARPGATE_TEST_LAB_DIR (see tests/README-winrm.md)"]
fn the_client_leg_still_works_in_order() {
    let a = acceptor();
    for scheme in SCHEMES {
        let (mut client, mut server) = login(&a, scheme, None);
        for n in 0..20u8 {
            let plain = vec![n; 1 + usize::from(n) * 100];
            let (t, c) = client.seal(&plain);
            assert_eq!(server.unseal(&t, &c).unwrap(), plain);
            let (t, c) = server.seal(&plain).unwrap();
            assert_eq!(client.unseal(&t, &c), plain);
        }
    }
}

#[test]
#[ignore = "needs the WinRM lab: set WARPGATE_TEST_LAB_DIR (see tests/README-winrm.md)"]
fn a_login_is_bound_to_the_certificate_it_was_made_for() {
    let a = acceptor();
    let ours = [7u8; 32];
    let expected = tls_server_end_point_data(&ours);
    for scheme in SCHEMES {
        // made for this certificate
        let (_c, server) = login(&a, scheme, Some(bindings_for(&ours)));
        assert!(
            server.verify_channel_binding(&expected, true).is_ok(),
            "{scheme:?}"
        );
        assert!(
            server.verify_channel_binding(&expected, false).is_ok(),
            "{scheme:?}"
        );

        // made for another certificate: refused whatever the policy
        let (_c, server) = login(&a, scheme, Some(bindings_for(&[8u8; 32])));
        for required in [true, false] {
            assert!(
                matches!(
                    server.verify_channel_binding(&expected, required),
                    Err(GssError::ChannelBinding(_))
                ),
                "{scheme:?} required={required}"
            );
        }

        // made with no bindings (what a login for the plain-HTTP listener is)
        let (_c, server) = login(&a, scheme, None);
        assert!(
            matches!(
                server.verify_channel_binding(&expected, true),
                Err(GssError::ChannelBinding(_))
            ),
            "{scheme:?}: an unbound login was accepted where bindings are required"
        );
        assert!(
            server.verify_channel_binding(&expected, false).is_ok(),
            "{scheme:?}"
        );
    }
}

#[test]
#[ignore = "needs the WinRM lab: set WARPGATE_TEST_LAB_DIR (see tests/README-winrm.md)"]
fn an_ap_req_from_before_a_restart_is_refused() {
    let before = acceptor();
    let mut client = Client::new(AuthScheme::Negotiate);
    let (_, first) = client.step(None);
    // accepted once by the process that was running
    let mut context = before.new_context(AuthScheme::Negotiate).unwrap();
    assert!(context.accept(&first).is_ok());
    // a new process starts with an empty replay cache; it cannot tell that the
    // authenticator was used, so it must not take one that is older than itself
    // (the acceptor tolerates a client clock that is 10 s behind, so the
    // authenticator is made 12 s "in the past" by waiting for it)
    std::thread::sleep(std::time::Duration::from_secs(12));
    let after = acceptor();
    let mut context = after.new_context(AuthScheme::Negotiate).unwrap();
    let result = context.accept(&first);
    assert!(
        result.is_err(),
        "a replay across a restart was accepted: {result:?}"
    );
    // a fresh login on the new process works
    let (_c, _s) = login(&after, AuthScheme::Negotiate, None);
}
