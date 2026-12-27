use ironrdp_connector::sspi::generator::NetworkRequest;
use ironrdp_connector::{ConnectorResult, custom_err, reason_err};
use ironrdp_tokio::NetworkClient;
use warpgate_kdc_client::KdcError;
use warpgate_tls::TlsCryptoLevel;

/// The shared KDC transport (`warpgate-kdc-client`) behind IronRDP's network
/// client interface. The error mapping keeps the messages and sources the RDP
/// connector reported before the transport moved into its own crate.
pub(super) struct KdcClient(warpgate_kdc_client::KdcClient);

impl KdcClient {
    pub(super) const fn new(crypto_level: TlsCryptoLevel) -> Self {
        Self(warpgate_kdc_client::KdcClient::new(crypto_level))
    }
}

impl NetworkClient for KdcClient {
    async fn send(&mut self, request: &NetworkRequest) -> ConnectorResult<Vec<u8>> {
        self.0.send(request).await.map_err(|error| match error {
            KdcError::PostQuantumRefused => reason_err!(
                "KDC",
                "the post-quantum policy allows only an https:// KDC proxy"
            ),
            KdcError::ProxyTlsSetup(e) => custom_err!("KDC proxy TLS setup", e),
            KdcError::ProxyClient(e) => custom_err!("KDC proxy client", e),
            KdcError::ProxySend(e) => custom_err!("failed to send KDC request over proxy", e),
            KdcError::ProxyStatus(e) => custom_err!("KdcProxy", e),
            KdcError::ProxyBody(e) => custom_err!("failed to receive KDC response", e),
            KdcError::ProxyBodyTooLarge => reason_err!(
                "KDC proxy",
                "the response is larger than {} bytes",
                warpgate_kdc_client::MAX_PROXY_REPLY
            ),
            KdcError::ProxyRedirected(status) => reason_err!(
                "KDC proxy",
                "the proxy answered with a redirect ({status}), which is not followed"
            ),
            KdcError::Tcp(e) => custom_err!("KDC request over TCP", e),
            KdcError::Udp(e) => custom_err!("KDC request over UDP", e),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use ironrdp_connector::sspi::network_client::NetworkProtocol;
    use ironrdp_connector::{ConnectorError, ConnectorErrorKind};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    use super::*;

    fn request(protocol: NetworkProtocol, url: &str, data: &[u8]) -> NetworkRequest {
        NetworkRequest {
            protocol,
            url: url.parse().unwrap(),
            data: data.to_vec(),
        }
    }

    async fn error(protocol: NetworkProtocol, url: &str) -> ConnectorError {
        KdcClient::new(TlsCryptoLevel::PostQuantumOnly)
            .send(&request(protocol, url, b""))
            .await
            .unwrap_err()
    }

    #[tokio::test]
    async fn a_tcp_reply_keeps_its_length_prefix() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("tcp://{}", listener.local_addr().unwrap());
        let kdc = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut received = [0; 7];
            stream.read_exact(&mut received).await.unwrap();
            stream.write_all(b"\0\0\0\x05reply").await.unwrap();
            received
        });

        let reply = KdcClient::new(TlsCryptoLevel::Normal)
            .send(&request(NetworkProtocol::Tcp, &url, b"\0\0\0\x03req"))
            .await
            .unwrap();
        assert_eq!(reply, b"\0\0\0\x05reply");
        assert_eq!(&kdc.await.unwrap(), b"\0\0\0\x03req");
    }

    #[tokio::test]
    async fn a_udp_reply_gains_a_length_prefix() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let url = format!("udp://{}", socket.local_addr().unwrap());
        let kdc = tokio::spawn(async move {
            let mut received = vec![0; 16];
            let (len, from) = socket.recv_from(&mut received).await.unwrap();
            socket.send_to(b"reply", from).await.unwrap();
            received.truncate(len);
            received
        });

        let reply = KdcClient::new(TlsCryptoLevel::Normal)
            .send(&request(NetworkProtocol::Udp, &url, b"req"))
            .await
            .unwrap();
        assert_eq!(reply, b"\0\0\0\x05reply");
        assert_eq!(kdc.await.unwrap(), b"req");
    }

    /// Nothing listens at these URLs. A request that is sent fails with a
    /// connect error
    #[tokio::test]
    async fn a_post_quantum_only_level_allows_only_an_https_kdc_proxy() {
        let sent = error(NetworkProtocol::Https, "https://127.0.0.1:1/KdcProxy").await;
        assert!(
            sent.source()
                .and_then(|source| source.downcast_ref::<reqwest::Error>())
                .is_some_and(reqwest::Error::is_connect)
        );

        for (protocol, url) in [
            (NetworkProtocol::Tcp, "tcp://127.0.0.1:1"),
            (NetworkProtocol::Udp, "udp://127.0.0.1:1"),
            (NetworkProtocol::Http, "http://127.0.0.1:1/KdcProxy"),
        ] {
            let refused = error(protocol, url).await;
            assert!(
                matches!(refused.kind(), ConnectorErrorKind::Reason(_)),
                "{url}"
            );
        }
    }
}
