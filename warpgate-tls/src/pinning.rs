//! Certificate pinning (`ServerVerification::Pinned`) and the read-only
//! certificate fetch behind the admin "check certificate" button.
//!
//! A pin is the SHA-256 of the server's end-entity certificate (DER), the
//! value browsers and `openssl x509 -fingerprint -sha256` print. Pinning
//! replaces chain and host name verification: a self-signed certificate is
//! fine as long as it is the one the admin confirmed. The server still has to
//! prove that it holds the key (the handshake signature is checked).

use std::fmt::{self, Write as _};
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::{RustlsSetupError, ServerVerification, TlsCryptoLevel, configure_tls_connector};

/// Most fingerprints one pin may hold (current and next certificate, with room
/// to spare).
pub const MAX_PINS: usize = 8;

/// The SHA-256 fingerprint of a DER certificate.
pub fn certificate_sha256(der: &[u8]) -> [u8; 32] {
    Sha256::digest(der).into()
}

/// `AA:BB:...` as `openssl x509 -fingerprint` prints it.
pub fn format_fingerprint(sha256: &[u8; 32]) -> String {
    let mut out = String::with_capacity(95);
    for (i, byte) in sha256.iter().enumerate() {
        if i > 0 {
            out.push(':');
        }
        let _ = write!(out, "{byte:02X}");
    }
    out
}

/// Parses a list of SHA-256 fingerprints, one per item. Each is 64 hex digits,
/// optionally with `:` or `-` between bytes and an optional `sha256:` prefix;
/// case and surrounding whitespace do not matter. Duplicates are dropped.
pub fn parse_pins<S: AsRef<str>>(pins: &[S]) -> Result<Vec<[u8; 32]>, RustlsSetupError> {
    let mut parsed = Vec::new();
    for pin in pins {
        let pin = parse_pin(pin.as_ref())?;
        if !parsed.contains(&pin) {
            parsed.push(pin);
        }
    }
    if parsed.is_empty() {
        return Err(RustlsSetupError::InvalidPin(
            "the fingerprint is empty".into(),
        ));
    }
    if parsed.len() > MAX_PINS {
        return Err(RustlsSetupError::InvalidPin(format!(
            "at most {MAX_PINS} fingerprints are allowed"
        )));
    }
    Ok(parsed)
}

fn parse_pin(text: &str) -> Result<[u8; 32], RustlsSetupError> {
    let token = text.trim();
    let token = token
        .strip_prefix("sha256:")
        .or_else(|| token.strip_prefix("SHA256:"))
        .or_else(|| token.strip_prefix("SHA-256:"))
        .unwrap_or(token);
    let digits: String = token.chars().filter(|c| *c != ':' && *c != '-').collect();
    let invalid = || {
        RustlsSetupError::InvalidPin(format!(
            "`{token}` is not a SHA-256 fingerprint (64 hexadecimal digits, optionally separated by colons)"
        ))
    };
    if digits.len() != 64 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid());
    }
    let mut pin = [0u8; 32];
    for (byte, pair) in pin.iter_mut().zip(digits.as_bytes().chunks(2)) {
        let pair = std::str::from_utf8(pair).map_err(|_| invalid())?;
        *byte = u8::from_str_radix(pair, 16).map_err(|_| invalid())?;
    }
    Ok(pin)
}

/// The certificate a server presented is not the pinned one. Travels inside the
/// rustls error of the handshake (find it with [`pin_mismatch_in`]), so that the
/// caller can audit it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinMismatch {
    /// The pinned fingerprints, `AA:BB:..` form.
    pub expected: Vec<String>,
    /// The fingerprint of the certificate the server presented.
    pub actual: String,
}

impl fmt::Display for PinMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the server's certificate (SHA-256 {}) does not match the pinned fingerprint ({})",
            self.actual,
            self.expected.join(", ")
        )
    }
}

impl std::error::Error for PinMismatch {}

/// The [`PinMismatch`] behind a failed handshake, if that is why it failed.
pub fn pin_mismatch_in(error: &std::io::Error) -> Option<&PinMismatch> {
    let tls = error.get_ref()?.downcast_ref::<TlsError>()?;
    match tls {
        TlsError::InvalidCertificate(CertificateError::Other(other)) => {
            let inner: &(dyn std::error::Error + 'static) = &*other.0;
            inner.downcast_ref::<PinMismatch>()
        }
        _ => None,
    }
}

/// Accepts exactly the pinned end-entity certificates.
#[derive(Debug)]
pub struct PinnedVerifier {
    pins: Vec<[u8; 32]>,
    provider: Arc<CryptoProvider>,
}

impl PinnedVerifier {
    pub fn new(pins: Vec<[u8; 32]>, provider: Arc<CryptoProvider>) -> Self {
        Self { pins, provider }
    }
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let actual = certificate_sha256(end_entity.as_ref());
        if self.pins.contains(&actual) {
            return Ok(ServerCertVerified::assertion());
        }
        Err(TlsError::InvalidCertificate(CertificateError::Other(
            rustls::OtherError(Arc::new(PinMismatch {
                expected: self.pins.iter().map(format_fingerprint).collect(),
                actual: format_fingerprint(&actual),
            })),
        )))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// What the admin sees before pinning a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateSummary {
    pub subject: String,
    pub issuer: String,
    /// RFC 3339
    pub not_before: String,
    /// RFC 3339
    pub not_after: String,
    /// `AA:BB:..`
    pub sha256: String,
    /// DNS names and IP addresses of the subject alternative name extension
    pub subject_alt_names: Vec<String>,
    /// Certificates the server sent, the end-entity one included
    pub chain_length: usize,
    pub self_signed: bool,
}

/// Summarises the end-entity certificate of a presented chain.
pub fn summarize_chain(
    chain: &[CertificateDer<'_>],
) -> Result<CertificateSummary, RustlsSetupError> {
    let end_entity = chain.first().ok_or(RustlsSetupError::NoCertificates)?;
    let (_, cert) = X509Certificate::from_der(end_entity.as_ref())
        .map_err(|_| RustlsSetupError::Pki(webpki::Error::BadDer))?;
    let mut sans = Vec::new();
    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for name in &ext.value.general_names {
            match name {
                GeneralName::DNSName(dns) => sans.push((*dns).to_owned()),
                GeneralName::IPAddress(bytes) => {
                    if let Ok(octets) = <[u8; 4]>::try_from(*bytes) {
                        sans.push(std::net::Ipv4Addr::from(octets).to_string());
                    } else if let Ok(octets) = <[u8; 16]>::try_from(*bytes) {
                        sans.push(std::net::Ipv6Addr::from(octets).to_string());
                    }
                }
                _ => {}
            }
        }
    }
    let rfc3339 = |time: x509_parser::time::ASN1Time| {
        time.to_datetime()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default()
    };
    Ok(CertificateSummary {
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        not_before: rfc3339(cert.validity().not_before),
        not_after: rfc3339(cert.validity().not_after),
        sha256: format_fingerprint(&certificate_sha256(end_entity.as_ref())),
        subject_alt_names: sans,
        chain_length: chain.len(),
        self_signed: cert.subject() == cert.issuer(),
    })
}

/// Connects to `host:port`, completes a TLS handshake **without verifying
/// anything** and returns what the server presented. Nothing is sent after the
/// handshake: no HTTP request, no credentials. For the admin certificate check
/// only; the result is information for a human, never a trust decision.
pub async fn fetch_server_certificate(
    host: &str,
    port: u16,
    crypto_level: TlsCryptoLevel,
    limit: Duration,
) -> Result<CertificateSummary, FetchCertificateError> {
    let server_name = ServerName::try_from(host.to_owned())
        .map_err(|_| FetchCertificateError::InvalidHost(host.to_owned()))?;
    let config = configure_tls_connector(ServerVerification::Skip, crypto_level)?;
    let connector = TlsConnector::from(Arc::new(config));
    let chain = timeout(limit, async {
        let tcp = TcpStream::connect((host, port))
            .await
            .map_err(FetchCertificateError::Connect)?;
        let tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(FetchCertificateError::Handshake)?;
        let chain = tls
            .get_ref()
            .1
            .peer_certificates()
            .map(<[CertificateDer<'_>]>::to_vec)
            .unwrap_or_default();
        // dropped without a request: the connection is closed
        Ok::<_, FetchCertificateError>(chain)
    })
    .await
    .map_err(|_| FetchCertificateError::Timeout)??;
    Ok(summarize_chain(&chain)?)
}

#[derive(thiserror::Error, Debug)]
pub enum FetchCertificateError {
    #[error("`{0}` is not a valid host name or address")]
    InvalidHost(String),
    #[error("connecting failed: {0}")]
    Connect(std::io::Error),
    #[error("the TLS handshake failed: {0}")]
    Handshake(std::io::Error),
    #[error("timed out")]
    Timeout,
    #[error("the certificate cannot be read: {0}")]
    Certificate(#[from] RustlsSetupError),
}

#[cfg(test)]
mod tests {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::*;

    const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn fingerprints_are_read_in_the_usual_spellings() {
        let plain = parse_pins(&[SHA]).unwrap();
        assert_eq!(plain.len(), 1);
        let colons = SHA
            .as_bytes()
            .chunks(2)
            .map(|pair| std::str::from_utf8(pair).unwrap().to_uppercase())
            .collect::<Vec<_>>()
            .join(":");
        assert_eq!(parse_pins(&[&colons]).unwrap(), plain);
        assert_eq!(parse_pins(&[format!("sha256:{SHA}")]).unwrap(), plain);
        assert_eq!(parse_pins(&[format!("  {SHA}\n")]).unwrap(), plain);
        assert_eq!(parse_pins(&[SHA.to_uppercase()]).unwrap(), plain);
        assert_eq!(format_fingerprint(&plain[0]), colons);
        // several, with a duplicate
        let other = SHA.replace('0', "f");
        assert_eq!(
            parse_pins(&[SHA.to_owned(), other, SHA.to_owned()])
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn anything_else_is_not_a_fingerprint() {
        for bad in [
            "",
            "   ",
            "abc",
            &SHA[..62],
            &format!("{SHA}00"),
            &SHA.replace('0', "g"),
            "-----BEGIN CERTIFICATE-----",
            // two fingerprints in one item are not a list
            &format!("{SHA} {SHA}"),
            &format!("{SHA},{SHA}"),
        ] {
            assert!(
                matches!(parse_pins(&[bad]), Err(RustlsSetupError::InvalidPin(_))),
                "{bad}"
            );
        }
        let many = (0..=MAX_PINS)
            .map(|i| format!("{i:02x}{}", &SHA[2..]))
            .collect::<Vec<_>>();
        assert!(parse_pins(&many).is_err());
        assert!(parse_pins::<String>(&[]).is_err());
        // one bad item spoils the list
        assert!(parse_pins(&[SHA, "nope"]).is_err());
    }

    /// A TLS server with a self-signed certificate that nothing trusts. Replies
    /// to whatever arrives, so a handshake that completes can be told apart.
    async fn server() -> (u16, [u8; 32]) {
        let certified = rcgen::generate_simple_self_signed(vec![
            "winrm.test".to_owned(),
            "10.1.2.3".to_owned(),
        ])
        .unwrap();
        let der = certified.cert.der().clone();
        let fingerprint = certificate_sha256(der.as_ref());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));
        let config =
            rustls::ServerConfig::builder_with_provider(TlsCryptoLevel::Normal.crypto_provider())
                .with_protocol_versions(TlsCryptoLevel::Normal.protocol_versions())
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![der], key)
                .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acceptor.accept(tcp).await {
                        let mut buf = [0u8; 16];
                        let _ = tls.read(&mut buf).await;
                        let _ = tls.write_all(b"hello").await;
                    }
                });
            }
        });
        (port, fingerprint)
    }

    async fn connect(
        port: u16,
        verification: ServerVerification<'_>,
    ) -> Result<(), std::io::Error> {
        let config = configure_tls_connector(verification, TlsCryptoLevel::Normal).unwrap();
        let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
        let mut tls = TlsConnector::from(Arc::new(config))
            .connect(
                ServerName::try_from("not-the-certificate-name").unwrap(),
                tcp,
            )
            .await?;
        tls.write_all(b"x").await?;
        let mut reply = [0u8; 5];
        tls.read_exact(&mut reply).await?;
        assert_eq!(&reply, b"hello");
        Ok(())
    }

    #[tokio::test]
    async fn the_pinned_certificate_is_accepted_and_any_other_is_refused() {
        let (port, fingerprint) = server().await;
        let pin = format_fingerprint(&fingerprint);

        // not trusted by the roots, and the name is not the certificate's: the pin decides
        connect(
            port,
            ServerVerification::Pinned {
                pins: &[pin.clone()],
            },
        )
        .await
        .unwrap();
        assert!(
            connect(port, ServerVerification::SYSTEM_ROOTS)
                .await
                .is_err()
        );
        // a rollover list
        let list = [SHA.to_owned(), pin.clone()];
        connect(port, ServerVerification::Pinned { pins: &list })
            .await
            .unwrap();

        let error = connect(
            port,
            ServerVerification::Pinned {
                pins: &[SHA.to_owned()],
            },
        )
        .await
        .unwrap_err();
        let mismatch = pin_mismatch_in(&error).expect("a pin mismatch");
        assert_eq!(mismatch.actual, pin);
        assert_eq!(mismatch.expected.len(), 1);
        assert!(mismatch.to_string().contains("does not match the pinned"));
    }

    #[tokio::test]
    async fn a_bad_pin_is_a_setup_error_not_an_open_door() {
        let result = configure_tls_connector(
            ServerVerification::Pinned {
                pins: &["nope".to_owned()],
            },
            TlsCryptoLevel::Normal,
        );
        assert!(matches!(result, Err(RustlsSetupError::InvalidPin(_))));
    }

    #[tokio::test]
    async fn the_certificate_check_reports_what_the_server_presents() {
        let (port, fingerprint) = server().await;
        let summary = fetch_server_certificate(
            "127.0.0.1",
            port,
            TlsCryptoLevel::Normal,
            Duration::from_secs(10),
        )
        .await
        .unwrap();
        assert_eq!(summary.sha256, format_fingerprint(&fingerprint));
        assert_eq!(summary.chain_length, 1);
        assert!(summary.self_signed);
        assert!(summary.subject_alt_names.contains(&"winrm.test".to_owned()));
        assert!(summary.subject_alt_names.contains(&"10.1.2.3".to_owned()));
        assert!(summary.not_before < summary.not_after);
        assert!(!summary.subject.is_empty() && !summary.issuer.is_empty());

        let refused = fetch_server_certificate(
            "127.0.0.1",
            1,
            TlsCryptoLevel::Normal,
            Duration::from_secs(10),
        )
        .await;
        assert!(matches!(refused, Err(FetchCertificateError::Connect(_))));
    }
}
