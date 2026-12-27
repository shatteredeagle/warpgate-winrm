//! The TLS side of the WinRM listener: one certificate per TLS server name
//! (SNI), like the HTTP listener's `sni_certificates`.
//!
//! The first certificate is the default, served to clients that send no name
//! or one that no certificate carries. The others are chosen by the names in
//! their subject alternative names ([`SniCertResolver`]). Kerberos channel
//! binding (`tls-server-end-point`) is a hash of the certificate that the
//! connection presented, so it is computed per connection from the same choice.

use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::server::TlsStream;
use warpgate_tls::{
    HandshakeFuture, PostQuantumPreferringServerConfig, RustlsSetupError, SniCertResolver,
    TlsCertificateAndPrivateKey,
};

use crate::client;

#[derive(Clone)]
pub struct ListenerTls {
    config: PostQuantumPreferringServerConfig,
    resolver: Arc<SniCertResolver>,
}

impl ListenerTls {
    /// `certificates`: the default certificate first. An empty list is an error.
    pub fn new(
        certificates: Vec<TlsCertificateAndPrivateKey>,
        post_quantum_required: impl Fn() -> HandshakeFuture<bool> + Send + Sync + 'static,
    ) -> Result<Self, RustlsSetupError> {
        let resolver = Arc::new(SniCertResolver::new(certificates.into_iter())?);
        let config = PostQuantumPreferringServerConfig::without_client_auth(
            resolver.clone(),
            post_quantum_required,
        )?;
        Ok(Self { config, resolver })
    }

    /// The `tls-server-end-point` channel binding data of the certificate
    /// served for `server_name`, if its digest can be computed.
    pub fn channel_binding(&self, server_name: Option<&str>) -> Option<Arc<Vec<u8>>> {
        let certificate = self.resolver.select(server_name).cert.first()?;
        client::tls_server_end_point_digest(certificate.as_ref())
            .map(|digest| Arc::new(warpgate_winrm_gss::tls_server_end_point_data(&digest)))
    }

    /// Runs the handshake; also returns the channel binding of the
    /// certificate that this connection was given.
    pub async fn accept<S>(
        &self,
        stream: S,
    ) -> std::io::Result<(TlsStream<S>, Option<Arc<Vec<u8>>>)>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let stream = self.config.accept(stream).await?;
        let binding = self.channel_binding(stream.get_ref().1.server_name());
        Ok((stream, binding))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, RootCertStore};
    use tokio_rustls::TlsConnector;
    use warpgate_tls::{TlsCertificateAndPrivateKey, TlsCertificateBundle, TlsPrivateKey};

    use super::*;

    fn issue(names: &[&str]) -> (TlsCertificateAndPrivateKey, Vec<u8>) {
        let key = rcgen::generate_simple_self_signed(
            names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>(),
        )
        .unwrap();
        let der = key.cert.der().to_vec();
        (
            TlsCertificateAndPrivateKey {
                certificate: TlsCertificateBundle::from_bytes(key.cert.pem().into_bytes()).unwrap(),
                private_key: TlsPrivateKey::from_bytes(
                    key.signing_key.serialize_pem().into_bytes(),
                )
                .unwrap(),
            },
            der,
        )
    }

    fn client(trusted: &[&[u8]]) -> TlsConnector {
        let mut roots = RootCertStore::empty();
        for der in trusted {
            roots
                .add(rustls::pki_types::CertificateDer::from(der.to_vec()))
                .unwrap();
        }
        TlsConnector::from(Arc::new(
            ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
        ))
    }

    /// The certificate the listener presents to a client that asks for `name`
    /// and the binding the listener derived, trusting only `trusted`.
    async fn connect(
        listener: &ListenerTls,
        name: &str,
        trusted: &[&[u8]],
    ) -> Option<(Vec<u8>, Option<Arc<Vec<u8>>>)> {
        let (client_io, server_io) = tokio::io::duplex(65536);
        let (client, accepted) = tokio::join!(
            client(trusted).connect(ServerName::try_from(name.to_owned()).unwrap(), client_io),
            listener.accept(server_io),
        );
        let client = client.ok()?;
        let (_, binding) = accepted.ok()?;
        let presented = client.get_ref().1.peer_certificates()?.first()?.to_vec();
        Some((presented, binding))
    }

    fn listener(certificates: Vec<TlsCertificateAndPrivateKey>) -> ListenerTls {
        ListenerTls::new(certificates, || Box::pin(async { Ok(false) })).unwrap()
    }

    #[tokio::test]
    async fn each_server_name_gets_its_own_certificate_and_channel_binding() {
        let (default, default_der) = issue(&["default.example.test"]);
        let (alpha, alpha_der) = issue(&["alpha.example.test", "alpha-alias.example.test"]);
        let (beta, beta_der) = issue(&["beta.example.test"]);
        let listener = listener(vec![default, alpha, beta]);

        let mut bindings = Vec::new();
        for (name, expected) in [
            ("default.example.test", &default_der),
            ("alpha.example.test", &alpha_der),
            ("alpha-alias.example.test", &alpha_der),
            ("beta.example.test", &beta_der),
        ] {
            // trust only the expected certificate: the handshake only works if
            // the listener picked it
            let (presented, binding) = connect(&listener, name, &[expected])
                .await
                .unwrap_or_else(|| panic!("{name}: not served its own certificate"));
            assert_eq!(&presented, expected, "{name}");
            let digest = client::tls_server_end_point_digest(expected).unwrap();
            assert_eq!(
                binding.as_deref(),
                Some(&warpgate_winrm_gss::tls_server_end_point_data(&digest)),
                "{name}: the channel binding follows the presented certificate"
            );
            bindings.push(binding);
        }
        assert_ne!(bindings[0], bindings[1]);
        assert_ne!(bindings[1], bindings[3]);
        assert_eq!(bindings[1], bindings[2]);
    }

    #[tokio::test]
    async fn an_unknown_name_gets_the_default_certificate() {
        let (default, default_der) = issue(&["default.example.test", "unknown.example.test"]);
        let (alpha, alpha_der) = issue(&["alpha.example.test"]);
        let listener = listener(vec![default, alpha]);
        // `unknown.example.test` is in the default's names, so a client that asks
        // for it validates; an IP-literal client sends no SNI at all
        let (presented, _) = connect(&listener, "unknown.example.test", &[&default_der])
            .await
            .unwrap();
        assert_eq!(presented, default_der);
        assert!(
            connect(&listener, "unknown.example.test", &[&alpha_der])
                .await
                .is_none()
        );
        let no_sni = listener.channel_binding(None).unwrap();
        let default_digest = client::tls_server_end_point_digest(&default_der).unwrap();
        assert_eq!(
            *no_sni,
            warpgate_winrm_gss::tls_server_end_point_data(&default_digest)
        );
    }

    #[test]
    fn no_certificate_is_an_error() {
        assert!(ListenerTls::new(vec![], || Box::pin(async { Ok(false) })).is_err());
    }
}
