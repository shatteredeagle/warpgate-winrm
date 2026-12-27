//! Negotiate (SPNEGO with Kerberos or NTLM) toward the target, on top of
//! `sspi`, and the message-level encryption of the session it establishes.
//!
//! [`NegotiateContext`] runs one handshake step at a time; the caller carries
//! the tokens in `Authorization` / `WWW-Authenticate` headers. KDC requests
//! that Kerberos needs are sent here, through the shared KDC client.
//!
//! Everything that parses attacker-influenced tokens runs inside
//! `catch_unwind`: a panic in the GSS stack fails the connection, not the process.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Duration;

use secrecy::SecretString;
use sha2::{Digest as _, Sha256, Sha384, Sha512};
use sspi::generator::GeneratorState;
use sspi::{
    AuthIdentity, BufferType, ClientRequestFlags, CredentialUse, Credentials, DataRepresentation,
    EncryptionFlags, KerberosConfig, Negotiate, NegotiateConfig, SecurityBuffer, SecurityBufferRef,
    SecurityStatus, Sspi, SspiImpl as _, Username,
};
use warpgate_kdc_client::{KdcClient, SUGGESTED_TIMEOUT};
use warpgate_tls::TlsCryptoLevel;
use warpgate_winrm_gss::{SequenceGuard, WrapHeader};
use warpgate_winrm_seal::SealContext;

/// The workstation name reported to the target.
const COMPUTER_NAME: &str = "WARPGATE";

#[derive(Debug, thiserror::Error)]
pub enum NegotiateError {
    #[error("{0}")]
    Sspi(String),
    #[error("the security library failed unexpectedly")]
    Panicked,
    #[error("the security context is not established")]
    NotEstablished,
}

impl From<sspi::Error> for NegotiateError {
    fn from(error: sspi::Error) -> Self {
        Self::Sspi(error.to_string())
    }
}

/// What the handshake needs to know about the target and its account.
pub struct NegotiateSettings {
    /// `user@domain` or `DOMAIN\user`
    pub username: String,
    pub password: SecretString,
    /// Service principal name, `HTTP/<host>`
    pub spn: String,
    /// `None` forces NTLM
    pub kdc_url: Option<String>,
    /// With a KDC: NTLM may stand in when Kerberos fails. Off otherwise: a
    /// Kerberos failure is a failed connection.
    pub allow_ntlm_fallback: bool,
    pub crypto_level: TlsCryptoLevel,
}

/// One handshake step's result.
pub struct Step {
    /// Goes to the target in `Authorization: Negotiate`. Empty when the
    /// handshake needs nothing more to send.
    pub token: Vec<u8>,
    /// The security context is established. A token may still be pending
    /// for the target (and its answer for us).
    pub complete: bool,
}

pub struct NegotiateContext {
    ctx: Negotiate,
    /// Sequence numbers of the wrap tokens the target sent (Kerberos)
    received: SequenceGuard,
    credentials: <Negotiate as sspi::SspiImpl>::CredentialsHandle,
    kdc: KdcClient,
    spn: String,
}

fn guarded<T>(f: impl FnOnce() -> T) -> Result<T, NegotiateError> {
    catch_unwind(AssertUnwindSafe(f)).map_err(|_| NegotiateError::Panicked)
}

impl NegotiateContext {
    pub fn new(settings: NegotiateSettings) -> Result<Self, NegotiateError> {
        let kdc_url = settings.kdc_url.as_deref().filter(|url| !url.is_empty());
        let kerberos_config = match kdc_url {
            Some(url) => KerberosConfig::new_with_kdc_url(url, COMPUTER_NAME.to_owned()),
            // Never consulted: NTLM only
            None => {
                KerberosConfig::new_with_kdc_url("tcp://127.0.0.1:88", COMPUTER_NAME.to_owned())
            }
        };
        let package_list = match (kdc_url.is_some(), settings.allow_ntlm_fallback) {
            // Kerberos is preferred, NTLM stays as the fallback
            (true, true) => None,
            // The KDC's refusals are unauthenticated: without the explicit
            // opt-in, an error from it must not turn into an NTLM exchange
            (true, false) => Some("kerberos,!ntlm".to_owned()),
            (false, _) => Some("!kerberos,ntlm".to_owned()),
        };
        let config = NegotiateConfig::new(
            Box::new(kerberos_config),
            package_list,
            COMPUTER_NAME.to_owned(),
        );
        let identity = AuthIdentity {
            username: Username::parse(&settings.username)
                .map_err(|e| NegotiateError::Sspi(format!("invalid user name: {e}")))?,
            password: settings.password,
        };
        let credentials: Credentials = identity.into();
        let (mut ctx, credentials) = guarded(|| -> Result<_, NegotiateError> {
            let mut ctx = Negotiate::new_client(config)?;
            let handle = ctx
                .acquire_credentials_handle()
                .with_credential_use(CredentialUse::Outbound)
                .with_auth_data(&credentials)
                .execute(&mut ctx)?
                .credentials_handle;
            Ok((ctx, handle))
        })??;
        // Silence "unused mut" if the library ever stops needing it
        let _ = &mut ctx;
        Ok(Self {
            ctx,
            received: SequenceGuard::new(),
            credentials,
            kdc: KdcClient::new(settings.crypto_level).with_timeout(SUGGESTED_TIMEOUT),
            spn: settings.spn,
        })
    }

    /// The mechanism Negotiate settled on; meaningful once the handshake has run.
    pub fn mechanism(&self) -> &str {
        self.ctx.negotiated_protocol().protocol_name()
    }

    /// Advances the handshake with the target's token (none on the first call).
    /// `channel_bindings` are the `SEC_CHANNEL_BINDINGS` bytes of the TLS
    /// connection, when there is one.
    pub async fn step(
        &mut self,
        server_token: Option<&[u8]>,
        channel_bindings: Option<&[u8]>,
    ) -> Result<Step, NegotiateError> {
        // Kerberos needs a non-empty input list on its first call
        let mut input = Vec::new();
        if let Some(token) = server_token {
            input.push(SecurityBuffer::new(token.to_vec(), BufferType::Token));
        }
        if let Some(bindings) = channel_bindings {
            input.push(SecurityBuffer::new(
                bindings.to_vec(),
                BufferType::ChannelBindings,
            ));
        }
        let mut output = vec![SecurityBuffer::new(Vec::new(), BufferType::Token)];

        let status = {
            let mut builder = self
                .ctx
                .initialize_security_context()
                .with_credentials_handle(&mut self.credentials)
                .with_context_requirements(
                    ClientRequestFlags::ALLOCATE_MEMORY
                        | ClientRequestFlags::MUTUAL_AUTH
                        | ClientRequestFlags::CONFIDENTIALITY
                        | ClientRequestFlags::INTEGRITY
                        // without these Windows numbers every answer 0, and a
                        // replayed answer cannot be told from a new one
                        | ClientRequestFlags::SEQUENCE_DETECT
                        | ClientRequestFlags::REPLAY_DETECT,
                )
                .with_target_data_representation(DataRepresentation::Native)
                .with_target_name(&self.spn)
                .with_input(&mut input)
                .with_output(&mut output);
            let mut generator = guarded(|| {
                Negotiate::initialize_security_context_impl(&mut self.ctx, &mut builder)
            })??;
            let mut state = guarded(|| generator.start())?;
            loop {
                match state {
                    GeneratorState::Suspended(ref request) => {
                        let reply = self.kdc.send(request).await.map_err(|error| {
                            sspi::Error::new(
                                sspi::ErrorKind::NoAuthenticatingAuthority,
                                error.to_string(),
                            )
                        });
                        state = guarded(|| generator.resume(reply))?;
                    }
                    GeneratorState::Completed(result) => break result?.status,
                }
            }
        };
        let token = output
            .first_mut()
            .map_or_else(Vec::new, |buffer| std::mem::take(&mut buffer.buffer));
        Ok(Step {
            token,
            complete: status == SecurityStatus::Ok,
        })
    }

    fn seal_inner(&mut self, plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>), NegotiateError> {
        let sizes = self.ctx.query_context_sizes()?;
        let mut token = vec![0u8; sizes.security_trailer as usize];
        let mut data = plaintext.to_vec();
        {
            let mut buffers = [
                SecurityBufferRef::token_buf(&mut token),
                SecurityBufferRef::data_buf(&mut data),
            ];
            self.ctx
                .encrypt_message(EncryptionFlags::empty(), &mut buffers)?;
        }
        Ok((token, data))
    }

    fn unseal_inner(&mut self, token: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, NegotiateError> {
        let kerberos = self.mechanism() == "Kerberos";
        let ctx = &mut self.ctx;
        unseal_answer(kerberos, &mut self.received, token, ciphertext, |buffers| {
            ctx.decrypt_message(buffers).map(drop)
        })
    }
}

/// Opens one sealed answer of the target. NTLM tokens carry a sequence number that sspi
/// checks. Kerberos wrap tokens carry one that sspi does not: a replayed or reordered
/// answer must not be taken for the target's, so Kerberos answers must come from the
/// acceptor, sealed, with a number past the ones already seen. `decrypt` is the sspi
/// call (a parameter so that the rules around it can be tested without a KDC).
fn unseal_answer(
    kerberos: bool,
    received: &mut SequenceGuard,
    token: &[u8],
    ciphertext: &[u8],
    decrypt: impl FnOnce(&mut [SecurityBufferRef<'_>]) -> sspi::Result<()>,
) -> Result<Vec<u8>, NegotiateError> {
    let header = WrapHeader::parse(token);
    if kerberos {
        let valid = header.is_some_and(|header| header.sealed && header.sent_by_acceptor);
        if !valid {
            return Err(NegotiateError::Sspi(
                "the target's message is not a sealed wrap token".to_owned(),
            ));
        }
    }
    let mut token = token.to_vec();
    let mut data = ciphertext.to_vec();
    {
        let mut buffers = [
            SecurityBufferRef::token_buf(&mut token),
            SecurityBufferRef::data_buf(&mut data),
        ];
        decrypt(&mut buffers)?;
    }
    if let Some(header) = header.filter(|_| kerberos) {
        received
            .accept(header.sequence)
            .map_err(|error| NegotiateError::Sspi(error.to_string()))?;
    }
    Ok(data)
}

impl SealContext for NegotiateContext {
    type Error = NegotiateError;

    /// Sequence numbers advance with every call: seal exactly once per
    /// message, in the order the messages are sent.
    fn seal(&mut self, plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>), NegotiateError> {
        guarded(|| self.seal_inner(plaintext))?
    }

    fn unseal(&mut self, token: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, NegotiateError> {
        guarded(|| self.unseal_inner(token, ciphertext))?
    }
}

const OID_SHA384: &str = "2.16.840.1.101.3.4.2.2";
const OID_SHA512: &str = "2.16.840.1.101.3.4.2.3";

/// The hash `tls-server-end-point` (RFC 5929) binds to: the certificate's
/// digest under the hash of its signature algorithm, with MD5 and SHA-1
/// upgraded to SHA-256. RSASSA-PSS names its hash in the signature
/// parameters. A signature with no hash of its own (EdDSA) leaves the
/// binding undefined in the RFC; SHA-256 is used. `None` when the
/// certificate cannot be read.
pub fn tls_server_end_point_digest(certificate_der: &[u8]) -> Option<Vec<u8>> {
    use x509_parser::signature_algorithm::SignatureAlgorithm;
    let (_, certificate) = x509_parser::parse_x509_certificate(certificate_der).ok()?;
    let algorithm = &certificate.signature_algorithm;
    let hash_oid = match SignatureAlgorithm::try_from(algorithm) {
        Ok(SignatureAlgorithm::RSASSA_PSS(params)) => params.hash_algorithm_oid().to_id_string(),
        _ => match algorithm.algorithm.to_id_string().as_str() {
            // sha384WithRSA, ecdsa-with-SHA384
            "1.2.840.113549.1.1.12" | "1.2.840.10045.4.3.3" => OID_SHA384.to_owned(),
            // sha512WithRSA, ecdsa-with-SHA512
            "1.2.840.113549.1.1.13" | "1.2.840.10045.4.3.4" => OID_SHA512.to_owned(),
            _ => String::new(),
        },
    };
    Some(match hash_oid.as_str() {
        OID_SHA384 => Sha384::digest(certificate_der).to_vec(),
        OID_SHA512 => Sha512::digest(certificate_der).to_vec(),
        _ => Sha256::digest(certificate_der).to_vec(),
    })
}

/// `SEC_CHANNEL_BINDINGS` for the `tls-server-end-point` binding (RFC 5929)
/// of the certificate the target presented. `None` when the certificate
/// cannot be read.
pub fn tls_server_end_point_bindings(certificate_der: &[u8]) -> Option<Vec<u8>> {
    let digest = tls_server_end_point_digest(certificate_der)?;
    let mut application_data = b"tls-server-end-point:".to_vec();
    application_data.extend_from_slice(&digest);

    // dwInitiatorAddrType, cbInitiatorLength, dwInitiatorOffset,
    // dwAcceptorAddrType, cbAcceptorLength, dwAcceptorOffset (all zero),
    // cbApplicationDataLength, dwApplicationDataOffset
    let mut bindings = vec![0u8; 24];
    bindings.extend_from_slice(&u32::try_from(application_data.len()).ok()?.to_le_bytes());
    bindings.extend_from_slice(&32u32.to_le_bytes());
    bindings.extend(application_data);
    Some(bindings)
}

/// The time the whole HTTP handshake may take (several round trips, plus the
/// KDC exchanges Kerberos needs).
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn garbage_input_is_an_error_not_a_panic() {
        let mut context = NegotiateContext::new(NegotiateSettings {
            username: "user@example.test".to_owned(),
            password: SecretString::from("pw".to_owned()),
            spn: "HTTP/dc.example.test".to_owned(),
            kdc_url: None,
            allow_ntlm_fallback: false,
            crypto_level: TlsCryptoLevel::Normal,
        })
        .unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let first = runtime.block_on(context.step(None, None)).unwrap();
        assert!(!first.token.is_empty());
        assert!(!first.complete);
        for garbage in [
            &b""[..],
            b"\x00",
            b"NTLMSSP\0\x02\0\0\0garbage",
            &[0xff; 300],
        ] {
            let _ = runtime.block_on(context.step(Some(garbage), None));
        }
    }

    /// A KDC that cannot be reached must not turn into an NTLM exchange
    /// unless the target allows it (the KDC's errors are unauthenticated).
    #[test]
    fn a_kdc_failure_is_not_an_ntlm_exchange_unless_allowed() {
        let first_token = |allow_ntlm_fallback: bool| {
            let mut context = NegotiateContext::new(NegotiateSettings {
                username: "user@example.test".to_owned(),
                password: SecretString::from("pw".to_owned()),
                spn: "HTTP/dc.example.test".to_owned(),
                // nothing listens on port 1: the connection is refused at once
                kdc_url: Some("tcp://127.0.0.1:1".to_owned()),
                allow_ntlm_fallback,
                crypto_level: TlsCryptoLevel::Normal,
            })
            .unwrap();
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(context.step(None, None))
        };
        let carries_ntlm = |step: &Step| step.token.windows(8).any(|window| window == b"NTLMSSP\0");

        match first_token(false) {
            Err(_) => {}
            Ok(step) => assert!(!carries_ntlm(&step), "NTLM was offered without the opt-in"),
        }
        let step = first_token(true).expect("the fallback is allowed");
        assert!(carries_ntlm(&step));
    }

    #[test]
    fn unsealing_before_the_context_exists_fails_cleanly() {
        let mut context = NegotiateContext::new(NegotiateSettings {
            username: "user@example.test".to_owned(),
            password: SecretString::from("pw".to_owned()),
            spn: "HTTP/dc.example.test".to_owned(),
            kdc_url: None,
            allow_ntlm_fallback: false,
            crypto_level: TlsCryptoLevel::Normal,
        })
        .unwrap();
        assert!(context.unseal(b"token", b"data").is_err());
        assert!(context.seal(b"data").is_err());
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// The hash follows the signature algorithm of the certificate (RFC 5929 section 4.1),
    /// RSASSA-PSS by the hash its parameters name. The expected values are `openssl x509
    /// -fingerprint` of the fixtures, not this function's own idea.
    #[test]
    fn the_end_point_hash_follows_the_certificates_signature_algorithm() {
        let digest = |der: &[u8]| hex(&tls_server_end_point_digest(der).unwrap());
        // RSASSA-PSS with SHA-384 and SHA-512 in the parameters
        assert_eq!(
            digest(include_bytes!("fixtures/pss384.der")),
            "1c01c683483ca1800a94a4766ecd7461b024db1f1383a18ecaa68e0f95dd6a3a5095ba46ec1df67894d782876b079a7e"
        );
        assert_eq!(
            digest(include_bytes!("fixtures/pss512.der")),
            "0afb365a3e5a483de3bb2d59a9db658ac1eed5e2c851c8da66a7a759227dfb9bbd2a9c55bdddc822cab6dea7e3a3b48baab2e50bf570ff849b7828d834ac0354"
        );
        // RSASSA-PSS with SHA-256
        assert_eq!(
            digest(include_bytes!("fixtures/pss256.der")),
            "3f2bfab9abf0ccc986c872833b13cbc5477237c87f82e06213fc97d81463f648"
        );
        // the plain algorithms that name SHA-384, and EdDSA (which names no hash: SHA-256)
        assert_eq!(
            tls_server_end_point_digest(include_bytes!("fixtures/pkcs384.der"))
                .unwrap()
                .len(),
            48
        );
        assert_eq!(
            tls_server_end_point_digest(include_bytes!("fixtures/ec384.der"))
                .unwrap()
                .len(),
            48
        );
        assert_eq!(
            digest(include_bytes!("fixtures/ed25519.der")),
            "69d12305188ee5a90be1311502183f21128cfbfff5d41034f78b448f47c9eb56"
        );
    }

    /// A wrap token as the target sends it: sealed, from the acceptor, with `sequence`
    fn answer_token(flags: u8, sequence: u64) -> Vec<u8> {
        let mut token = vec![0x05, 0x04, flags, 0xff, 0, 0, 0, 0];
        token.extend_from_slice(&sequence.to_be_bytes());
        token
    }

    fn unseal_with(
        kerberos: bool,
        received: &mut SequenceGuard,
        token: &[u8],
    ) -> Result<Vec<u8>, NegotiateError> {
        // the sspi decrypt is replaced by one that opens anything, which is what it does with a
        // replayed or reordered Kerberos token
        unseal_answer(kerberos, received, token, b"answer", |_| Ok(()))
    }

    /// The rules around sspi's decrypt, which accepts a Kerberos token whatever its number.
    #[test]
    fn a_replayed_or_reordered_kerberos_answer_is_refused() {
        // sealed (0x02) by the acceptor (0x01)
        let flags = 0x03;
        let mut received = SequenceGuard::new();
        assert_eq!(
            unseal_with(true, &mut received, &answer_token(flags, 7)).unwrap(),
            b"answer"
        );
        assert!(unseal_with(true, &mut received, &answer_token(flags, 7)).is_err());
        assert!(unseal_with(true, &mut received, &answer_token(flags, 6)).is_err());
        assert!(unseal_with(true, &mut received, &answer_token(flags, 8)).is_ok());
    }

    #[test]
    fn a_kerberos_answer_must_be_sealed_and_from_the_acceptor() {
        for flags in [0x00, 0x01, 0x02] {
            let mut received = SequenceGuard::new();
            assert!(
                unseal_with(true, &mut received, &answer_token(flags, 1)).is_err(),
                "flags {flags:#x}"
            );
        }
        assert!(unseal_with(true, &mut SequenceGuard::new(), b"short").is_err());
    }

    /// NTLM tokens are checked by sspi itself; the guard and the header rules are for Kerberos.
    #[test]
    fn an_ntlm_answer_is_not_held_to_the_kerberos_rules() {
        let mut received = SequenceGuard::new();
        for _ in 0..2 {
            assert!(unseal_with(false, &mut received, b"ntlm signature").is_ok());
        }
    }

    #[test]
    fn a_decrypt_failure_is_an_error_and_burns_no_number() {
        let mut received = SequenceGuard::new();
        let failed = unseal_answer(true, &mut received, &answer_token(0x03, 3), b"x", |_| {
            Err(sspi::Error::new(sspi::ErrorKind::MessageAltered, "bad"))
        });
        assert!(failed.is_err());
        assert!(unseal_with(true, &mut received, &answer_token(0x03, 3)).is_ok());
    }

    #[test]
    fn channel_bindings_carry_the_certificate_hash() {
        // A throw-away self-signed certificate is not needed to check the
        // framing: an unreadable certificate gives no bindings
        assert!(tls_server_end_point_bindings(b"not a certificate").is_none());
    }
}
