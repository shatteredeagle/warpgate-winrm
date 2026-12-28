//! Sends the KDC requests that `sspi` yields while it builds Kerberos tokens:
//! over TCP or UDP to a KDC, or over HTTPS to a KDC proxy (MS-KKDCP). The
//! post-quantum TLS policy is honoured: a `PostQuantumOnly` level allows only
//! an `https://` KDC proxy, because TCP, UDP and plain HTTP cannot carry it.
//!
//! The RDP and WinRM targets both use this client.

#![forbid(unsafe_code)]

use std::io;
use std::net::Ipv4Addr;
use std::time::Duration;

use sspi::generator::NetworkRequest;
use sspi::network_client::NetworkProtocol;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;
use tracing::warn;
use warpgate_tls::{
    RustlsSetupError, ServerVerification, TlsCryptoLevel, UnencryptedHttp, http_client_builder,
};

const KDC_PORT: u16 = 88;
const MAX_TCP_REPLY: u32 = 1 << 20;
/// Largest body accepted from a KDC proxy, the same as over TCP.
pub const MAX_PROXY_REPLY: usize = 1 << 20;
/// The default maximum token size in Windows
const MAX_UDP_REPLY: usize = 48_000;
/// What [`KdcClient::with_timeout`] callers are advised to use: Windows waits
/// about 5 seconds per KDC, this also covers a slow link.
pub const SUGGESTED_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, thiserror::Error)]
pub enum KdcError {
    #[error("the post-quantum policy allows only an https:// KDC proxy")]
    PostQuantumRefused,
    #[error("KDC proxy TLS setup: {0}")]
    ProxyTlsSetup(#[source] RustlsSetupError),
    #[error("KDC proxy client: {0}")]
    ProxyClient(#[source] reqwest::Error),
    #[error("failed to send KDC request over proxy: {0}")]
    ProxySend(#[source] reqwest::Error),
    #[error("KdcProxy: {0}")]
    ProxyStatus(#[source] reqwest::Error),
    #[error("failed to receive KDC response: {0}")]
    ProxyBody(#[source] reqwest::Error),
    #[error("the KDC proxy's response is larger than {MAX_PROXY_REPLY} bytes")]
    ProxyBodyTooLarge,
    /// The proxy answered with a redirect. Following one would send the request (an AS-REQ
    /// with its encrypted timestamp, or a TGS-REQ) wherever the answer points, and `http://`
    /// proxies can be answered by anyone on the path.
    #[error("the KDC proxy answered with a redirect ({0}), which is not followed")]
    ProxyRedirected(reqwest::StatusCode),
    #[error("KDC request over TCP: {0}")]
    Tcp(#[source] io::Error),
    #[error("KDC request over UDP: {0}")]
    Udp(#[source] io::Error),
}

/// Post-quantum policy aware KDC client. Keeps its KDC proxy HTTP client
/// between requests.
pub struct KdcClient {
    crypto_level: TlsCryptoLevel,
    proxy: Option<reqwest::Client>,
    timeout: Option<Duration>,
}

impl KdcClient {
    pub const fn new(crypto_level: TlsCryptoLevel) -> Self {
        Self {
            crypto_level,
            proxy: None,
            timeout: None,
        }
    }

    /// Limits every exchange with a KDC. Without it a KDC that never answers
    /// holds the caller for as long as the operating system lets the socket wait.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Sends `request` and returns the reply in the framing sspi expects: for
    /// TCP and UDP the reply carries a 4 byte big-endian length prefix.
    pub async fn send(&mut self, request: &NetworkRequest) -> Result<Vec<u8>, KdcError> {
        match (request.protocol, self.crypto_level) {
            (NetworkProtocol::Https, _) | (NetworkProtocol::Http, TlsCryptoLevel::Normal) => {
                self.send_to_proxy(request).await
            }
            (NetworkProtocol::Tcp, TlsCryptoLevel::Normal) => {
                bounded(self.timeout, send_tcp(request))
                    .await
                    .map_err(KdcError::Tcp)
            }
            (NetworkProtocol::Udp, TlsCryptoLevel::Normal) => {
                bounded(self.timeout, send_udp(request))
                    .await
                    .map_err(KdcError::Udp)
            }
            (
                NetworkProtocol::Tcp | NetworkProtocol::Udp | NetworkProtocol::Http,
                TlsCryptoLevel::PostQuantumOnly,
            ) => {
                warn!(url = %request.url, "The post-quantum policy refuses this KDC");
                Err(KdcError::PostQuantumRefused)
            }
        }
    }

    async fn send_to_proxy(&mut self, request: &NetworkRequest) -> Result<Vec<u8>, KdcError> {
        let client = match self.proxy.take() {
            Some(client) => client,
            None => http_client_builder(
                ServerVerification::SYSTEM_ROOTS,
                self.crypto_level,
                UnencryptedHttp::Refuse,
            )
            .map_err(KdcError::ProxyTlsSetup)?
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(KdcError::ProxyClient)?,
        };
        let mut post = self
            .proxy
            .insert(client)
            .post(request.url.clone())
            .body(request.data.clone());
        if let Some(limit) = self.timeout {
            post = post.timeout(limit);
        }
        let response = post.send().await.map_err(KdcError::ProxySend)?;
        if response.status().is_redirection() {
            return Err(KdcError::ProxyRedirected(response.status()));
        }
        let mut response = response.error_for_status().map_err(KdcError::ProxyStatus)?;
        if response
            .content_length()
            .is_some_and(|length| length > MAX_PROXY_REPLY as u64)
        {
            return Err(KdcError::ProxyBodyTooLarge);
        }
        // read by chunks: a body without a length (chunked) must stop at the cap too
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(KdcError::ProxyBody)? {
            if body.len() + chunk.len() > MAX_PROXY_REPLY {
                return Err(KdcError::ProxyBodyTooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }
}

async fn bounded(
    limit: Option<Duration>,
    exchange: impl Future<Output = io::Result<Vec<u8>>>,
) -> io::Result<Vec<u8>> {
    match limit {
        Some(limit) => timeout(limit, exchange)
            .await
            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into())),
        None => exchange.await,
    }
}

fn kdc_address(request: &NetworkRequest) -> String {
    format!(
        "{}:{}",
        request.url.host_str().unwrap_or_default(),
        request.url.port().unwrap_or(KDC_PORT)
    )
}

/// Kerberos over TCP prefixes each message with its length. sspi sends the
/// request with the prefix and expects it on the reply
async fn send_tcp(request: &NetworkRequest) -> io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect(kdc_address(request)).await?;
    stream.write_all(&request.data).await?;

    let len = stream.read_u32().await?;
    if len > MAX_TCP_REPLY {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut body = vec![0; len as usize];
    stream.read_exact(&mut body).await?;

    let mut reply = len.to_be_bytes().to_vec();
    reply.extend(body);
    Ok(reply)
}

/// Kerberos over UDP has no length prefix. sspi sends the request without
/// one and expects one on the reply
async fn send_udp(request: &NetworkRequest) -> io::Result<Vec<u8>> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
    // Connected, so that the kernel drops datagrams from any other source: the
    // reply is not authenticated as a whole (a KRB-ERROR is not), and anyone
    // who can reach the port could otherwise answer in the KDC's place
    socket.connect(kdc_address(request)).await?;
    socket.send(&request.data).await?;

    let mut body = vec![0; MAX_UDP_REPLY];
    let len = socket.recv(&mut body).await?;
    body.truncate(len);

    let mut reply = u32::try_from(len)
        .map_err(io::Error::other)?
        .to_be_bytes()
        .to_vec();
    reply.extend(body);
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use tokio::net::TcpListener;

    use super::*;

    fn request(protocol: NetworkProtocol, url: &str, data: &[u8]) -> NetworkRequest {
        NetworkRequest {
            protocol,
            url: url.parse().unwrap(),
            data: data.to_vec(),
        }
    }

    async fn error(protocol: NetworkProtocol, url: &str) -> KdcError {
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

    /// A datagram from anywhere but the KDC is not a reply.
    #[tokio::test]
    async fn a_udp_reply_from_another_source_is_ignored() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let url = format!("udp://{}", socket.local_addr().unwrap());
        let impostor = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let kdc = tokio::spawn(async move {
            let mut received = vec![0; 16];
            let (_, from) = socket.recv_from(&mut received).await.unwrap();
            impostor.send_to(b"forged", from).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            socket.send_to(b"real", from).await.unwrap();
        });

        let reply = KdcClient::new(TlsCryptoLevel::Normal)
            .with_timeout(Duration::from_secs(5))
            .send(&request(NetworkProtocol::Udp, &url, b"req"))
            .await
            .unwrap();
        assert_eq!(reply, b"\0\0\0\x04real");
        kdc.await.unwrap();
    }

    #[tokio::test]
    async fn an_oversized_tcp_reply_is_refused() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("tcp://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(&[0xff; 8]).await.unwrap();
            stream.flush().await.unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
        });
        let error = KdcClient::new(TlsCryptoLevel::Normal)
            .send(&request(NetworkProtocol::Tcp, &url, b"x"))
            .await
            .unwrap_err();
        assert!(matches!(error, KdcError::Tcp(e) if e.kind() == io::ErrorKind::InvalidData));
    }

    /// A KDC proxy that answers with more than the cap, with a length and
    /// without one (chunked), is refused instead of read into memory.
    #[tokio::test]
    async fn an_oversized_kdc_proxy_reply_is_refused() {
        for chunked in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/KdcProxy", listener.local_addr().unwrap());
            tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = vec![0; 4096];
                let _ = stream.read(&mut request).await;
                let size = 2 * MAX_PROXY_REPLY;
                let head = if chunked {
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                        .to_owned()
                } else {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n"
                    )
                };
                let _ = stream.write_all(head.as_bytes()).await;
                let block = vec![b'x'; 64 * 1024];
                for _ in 0..size / block.len() {
                    if chunked {
                        let _ = stream
                            .write_all(format!("{:x}\r\n", block.len()).as_bytes())
                            .await;
                    }
                    if stream.write_all(&block).await.is_err() {
                        return;
                    }
                    if chunked {
                        let _ = stream.write_all(b"\r\n").await;
                    }
                }
            });
            let error = KdcClient::new(TlsCryptoLevel::Normal)
                .with_timeout(Duration::from_secs(10))
                .send(&request(NetworkProtocol::Http, &url, b"x"))
                .await
                .unwrap_err();
            assert!(
                matches!(error, KdcError::ProxyBodyTooLarge),
                "chunked={chunked}: {error}"
            );
        }
    }

    /// A redirect from the proxy is neither followed (not to another host, not from https to
    /// http, with the request body again) nor taken for a reply.
    #[tokio::test]
    async fn a_kdc_proxy_redirect_is_not_followed() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_url = format!("http://{}/elsewhere", target.local_addr().unwrap());
        let reached = Arc::new(AtomicUsize::new(0));
        let counter = reached.clone();
        tokio::spawn(async move {
            while let Ok((_stream, _)) = target.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
            }
        });
        for status in [301, 302, 307, 308] {
            let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/KdcProxy", proxy.local_addr().unwrap());
            let location = target_url.clone();
            tokio::spawn(async move {
                let (mut stream, _) = proxy.accept().await.unwrap();
                let mut request = vec![0; 4096];
                let _ = stream.read(&mut request).await;
                let _ = stream
                    .write_all(
                        format!(
                            "HTTP/1.1 {status} Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                        .as_bytes(),
                    )
                    .await;
            });
            let error = KdcClient::new(TlsCryptoLevel::Normal)
                .with_timeout(Duration::from_secs(10))
                .send(&request(NetworkProtocol::Http, &url, b"x"))
                .await
                .unwrap_err();
            assert!(
                matches!(error, KdcError::ProxyRedirected(code) if code.as_u16() == status),
                "{status}: {error}"
            );
        }
        assert_eq!(reached.load(Ordering::SeqCst), 0, "a redirect was followed");
    }

    #[tokio::test]
    async fn a_kdc_proxy_reply_within_the_cap_is_returned() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/KdcProxy", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = vec![0; 4096];
            let _ = stream.read(&mut request).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nreply",
                )
                .await;
        });
        let reply = KdcClient::new(TlsCryptoLevel::Normal)
            .with_timeout(Duration::from_secs(10))
            .send(&request(NetworkProtocol::Http, &url, b"x"))
            .await
            .unwrap();
        assert_eq!(reply, b"reply");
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
            assert!(
                matches!(error(protocol, url).await, KdcError::PostQuantumRefused),
                "{url}"
            );
        }
    }

    #[tokio::test]
    async fn a_silent_kdc_times_out_when_a_timeout_is_set() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("tcp://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        let error = KdcClient::new(TlsCryptoLevel::Normal)
            .with_timeout(Duration::from_millis(200))
            .send(&request(NetworkProtocol::Tcp, &url, b"x"))
            .await
            .unwrap_err();
        assert!(matches!(error, KdcError::Tcp(e) if e.kind() == io::ErrorKind::TimedOut));
    }
}
