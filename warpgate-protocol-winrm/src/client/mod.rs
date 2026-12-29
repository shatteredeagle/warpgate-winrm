//! The upstream leg: one connection to the target's WS-Man service per
//! client connection, authenticated with the target's stored account.
//!
//! Two authentication kinds (`TargetWinRmOptions.auth`):
//!
//! * `basic`: HTTP Basic on every request, TLS only.
//! * `negotiate`: SPNEGO (Kerberos when a KDC URL is set, NTLM otherwise).
//!   The handshake runs once per TCP connection, with empty-bodied requests,
//!   and the connection stays authenticated. Over TLS the requests then go
//!   as plain XML. Over plain HTTP (5985) every message is sealed with the
//!   session key (`multipart/encrypted`) and every answer unsealed, inside
//!   [`UpstreamClient::send`]: callers always see plaintext XML. The
//!   sequence numbers of the context are strict (NTLM), so a message is sealed
//!   exactly once and a context that may have lost step is never reused:
//!   the next request reconnects and authenticates again.
//!
//! A response body is returned as a stream. A `Receive` is a long poll that
//! the target answers when output is ready or its `OperationTimeout` ends, so
//! nothing here times out a response. A sealed response is a series of
//! complete sealed messages (the target's `Receive` answer is held open and
//! carries `FullDuplex/Keepalive` messages about every 40 seconds before the
//! real answer): each is unsealed as soon as it is complete and handed on as
//! one body frame of plaintext, up to [`MAX_SEALED_RESPONSE_BYTES`] each.

mod negotiate;
mod unsealed;

use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http_body::Frame;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited, StreamBody};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
pub use negotiate::{
    NegotiateContext, NegotiateError, NegotiateSettings, Step, tls_server_end_point_digest,
};
use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tracing::{debug, warn};
use warpgate_common::{
    TargetWinRmOptions, WinRmAskProtocol, WinRmTargetAuth, WinRmTargetNegotiateAuth,
};
use warpgate_core::Services;
use warpgate_tls::{RustlsSetupError, TlsMode, configure_http_tls_connector};
use warpgate_winrm_seal::{
    EncryptedContentType, Limits, Protocol, SealContext, SealError, is_encrypted_content_type,
    seal_body, unseal_body_with,
};
use zeroize::Zeroizing;

use self::negotiate::{HANDSHAKE_TIMEOUT, tls_server_end_point_bindings};
use crate::ephemeral::{CredentialCell, CredentialLease};

/// TCP connect and TLS handshake together.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);

/// Largest sealed response that is read into memory (the framing parser
/// accepts the same).
pub const MAX_SEALED_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Largest body of an authentication round (a challenge or a refusal page).
const MAX_AUTH_RESPONSE_BYTES: usize = 64 * 1024;

/// Rounds a Negotiate handshake may take (NTLM needs 3, Kerberos 2).
const MAX_AUTH_ROUNDS: usize = 8;

/// Request headers that are forwarded to the target. Everything else is
/// dropped: `Authorization` is replaced by the target's credentials, `Host`,
/// `Content-Length` and the connection management headers belong to this
/// connection, `Content-Encoding` is never forwarded (the listener refuses
/// encoded bodies), and `Accept-Encoding` is not forwarded so the response comes
/// back as plain XML that the audit tap can read.
const FORWARDED_HEADERS: [HeaderName; 4] = [
    header::CONTENT_TYPE,
    header::ACCEPT,
    header::ACCEPT_LANGUAGE,
    header::USER_AGENT,
];

#[derive(Debug, thiserror::Error)]
pub enum WinRmClientError {
    #[error("the target has no host")]
    NoHost,
    #[error(
        "plain HTTP to a WinRM target needs Negotiate authentication (Basic would send the password unprotected); use auth mode Negotiate or TLS on port 5986"
    )]
    PlainHttpRefused,
    #[error("resolving the target password failed: {0}")]
    Secret(String),
    #[error("the target has no stored password: it asks for one at connect")]
    NoStoredPassword,
    /// The credential the user supplied for the target is not held (any more): it expired, was
    /// withdrawn or was refused by the target. The request is not sent.
    #[error("no credential is held for the target")]
    NoCredential,
    #[error("the target username contains a colon, which Basic authentication cannot carry")]
    InvalidUsername,
    #[error("TLS setup for the target failed: {0}")]
    TlsSetup(#[from] RustlsSetupError),
    #[error("`{0}` is not a valid TLS server name")]
    ServerName(String),
    #[error("connecting to the target failed: {0}")]
    Connect(#[source] std::io::Error),
    #[error("TLS handshake with the target failed: {0}")]
    Tls(#[source] std::io::Error),
    /// The certificate pinned for the target is not the one it presented.
    #[error("the target's TLS certificate is not the pinned one: {0}")]
    PinMismatch(warpgate_tls::PinMismatch),
    #[error("connecting to the target timed out")]
    ConnectTimeout,
    #[error("HTTP error on the target connection: {0}")]
    Http(#[source] hyper::Error),
    #[error("reading the target response failed: {0}")]
    Body(#[source] hyper::Error),
    #[error("the request cannot be sent: {0}")]
    InvalidRequest(String),
    #[error("Negotiate authentication toward the target failed: {0}")]
    Negotiate(String),
    #[error("the target refused the stored credentials")]
    AuthRefused,
    /// The target dropped the connection (reset, end of stream, closed before it answered)
    /// while Warpgate was logging in. This says nothing about the credentials: the usual cause
    /// is plain HTTP sent to an HTTPS listener or the other way round.
    #[error("the target closed the connection during login (check the port and TLS mode)")]
    ConnectionClosed,
    #[error("authenticating to the target timed out")]
    AuthTimeout,
    #[error("the target's answer cannot be used: {0}")]
    BadSealedResponse(String),
}

/// Whether `error` is the target hanging up (reset, closed, cut short) rather than a protocol
/// failure.
fn connection_dropped(error: &hyper::Error) -> bool {
    if error.is_incomplete_message() || error.is_closed() || error.is_canceled() {
        return true;
    }
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            return matches!(
                io.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::BrokenPipe
            );
        }
        source = cause.source();
    }
    false
}

impl From<hyper::Error> for WinRmClientError {
    fn from(error: hyper::Error) -> Self {
        Self::Body(error)
    }
}

impl From<NegotiateError> for WinRmClientError {
    fn from(error: NegotiateError) -> Self {
        Self::Negotiate(error.to_string())
    }
}

/// A request for the target. Only the WS-Man relevant headers of `headers`
/// are forwarded, the body is forwarded byte for byte.
pub struct UpstreamRequest {
    pub headers: http::HeaderMap,
    pub body: Bytes,
}

pub type UpstreamBody = BoxBody<Bytes, WinRmClientError>;

/// Set (as a response extension) on an answer from a sealed target connection:
/// its body is then a series of complete messages, one frame each, and may hold
/// `Keepalive` messages. The body of any other answer is the target's bytes.
#[derive(Debug, Clone, Copy)]
pub struct SealedAnswer {
    /// The `Content-Length` of the target's answer, which covers its sealed messages (the
    /// body itself is the plaintext of each)
    pub announced_len: Option<u64>,
}

/// Set (as a response extension) on an answer to a sealed request that did not come back
/// sealed: the HTTP stack's own error status (its body is dropped), or the empty answer to an
/// `End` or `Cancel`. The link is not protected for such an answer, so anyone on it may have
/// sent it, and the audit says so when it acts on one (a 401 or 403 wipes the user's credential).
#[derive(Debug, Clone, Copy)]
pub struct UnsealedAnswer;

/// The `Authorization` user name for the target's account. A name that is
/// already qualified (`DOMAIN\user`, `user@domain`) is used as it is. With a
/// domain configured the result is the UPN `user@domain`: verified against
/// Windows Server 2022, Basic authentication answers 401 to `DOMAIN\user` for
/// a domain account and accepts the UPN. Negotiate takes the same name.
pub fn basic_username(options: &TargetWinRmOptions) -> String {
    qualified_username(options.username.as_str(), options.domain.as_deref())
}

/// [`basic_username`] for an account name that is not the target's own (the one a user
/// supplied for an ask-at-connect target).
fn qualified_username(user: &str, domain: Option<&str>) -> String {
    let domain = domain.map_or_default(str::trim);
    if domain.is_empty() || user.contains('\\') || user.contains('@') {
        user.to_owned()
    } else {
        format!("{user}@{domain}")
    }
}

/// The host name the Kerberos service name is built from: `spn_host` when
/// set, the connect address otherwise.
pub fn spn_host(host: &str, auth: &WinRmTargetNegotiateAuth) -> String {
    auth.spn_host
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or(host)
        .trim_matches(['[', ']'])
        .to_owned()
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

type RequestBody = BoxBody<Bytes, std::convert::Infallible>;
type Sender = http1::SendRequest<RequestBody>;

/// Where the target is and how to reach it. TLS settings are `None` for plain HTTP.
struct Endpoint {
    host: String,
    port: u16,
    host_header: HeaderValue,
    tls: Option<Arc<tokio_rustls::rustls::ClientConfig>>,
}

enum Auth {
    /// The `Authorization` header sent with every request
    Basic(HeaderValue),
    /// Basic with a credential the user supplied at connect time: the header is built for each
    /// request from the cell and dropped with the request, so that the connection never holds it
    BasicCell(BasicCellAuth),
    Negotiate(NegotiateSource),
}

struct BasicCellAuth {
    /// The account as sent, qualified with the target's domain where that applies
    username: String,
    source: SecretSource,
}

/// Where a request reads the password from: the cell, which stops serving once a wipe was
/// requested, or a lease on it, which an end-of-session cleanup holds so that the password
/// outlives that request until the cleanup is done.
enum SecretSource {
    Cell(Arc<CredentialCell>),
    Lease(CredentialLease),
}

impl SecretSource {
    const fn cell(&self) -> &Arc<CredentialCell> {
        match self {
            Self::Cell(cell) => cell,
            Self::Lease(lease) => lease.cell(),
        }
    }

    fn with_secret<R>(&self, f: impl FnOnce(&str) -> R) -> Option<R> {
        match self {
            Self::Cell(cell) => cell.with_secret(f),
            Self::Lease(lease) => lease.with_secret(f),
        }
    }
}

/// Bytes that are overwritten when the last reference to them goes: the backing store of an
/// `Authorization` value, so that a `HeaderValue` (which shares one `Bytes` between its clones)
/// does not leave the base64 of a password in freed memory.
struct WipedOnDrop(Vec<u8>);

impl AsRef<[u8]> for WipedOnDrop {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for WipedOnDrop {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

/// `Basic base64(username:password)` as a sensitive `HeaderValue` whose bytes are wiped when the
/// last clone is dropped. Every intermediate (the `user:password` pair, the base64 text) is
/// built in a buffer sized up front, so nothing is reallocated and left behind, and wiped before
/// this returns. What the HTTP stack copies out of the value (hyper's write buffer, rustls)
/// is outside this code's reach.
fn basic_authorization(username: &str, password: &str) -> Result<HeaderValue, WinRmClientError> {
    let mut pair = Zeroizing::new(Vec::with_capacity(username.len() + 1 + password.len()));
    pair.extend_from_slice(username.as_bytes());
    pair.push(b':');
    pair.extend_from_slice(password.as_bytes());
    let size = 6 + pair.len().div_ceil(3) * 4;
    // wiped on every path out of here, including the errors below
    let mut value = WipedOnDrop(Vec::with_capacity(size));
    value.0.extend_from_slice(b"Basic ");
    value.0.resize(size, 0);
    let unsendable = || WinRmClientError::InvalidRequest("the credential cannot be sent".into());
    let written = base64::engine::general_purpose::STANDARD
        .encode_slice(
            pair.as_slice(),
            value.0.get_mut(6..).ok_or_else(unsendable)?,
        )
        .map_err(|_| unsendable())?;
    value.0.truncate(6 + written);
    let mut authorization = HeaderValue::from_maybe_shared(Bytes::from_owner(value))
        .map_err(|_| WinRmClientError::InvalidRequest("the credential cannot be sent".into()))?;
    authorization.set_sensitive(true);
    Ok(authorization)
}

impl BasicCellAuth {
    /// The `Authorization` value for one request. It is assembled in zeroizing buffers that are
    /// wiped before this returns; the returned value is what the HTTP stack takes and is
    /// marked sensitive. `NoCredential` when the cell may no longer serve a request.
    fn authorization(&self) -> Result<HeaderValue, WinRmClientError> {
        let built = self
            .source
            .with_secret(|password| basic_authorization(&self.username, password));
        let authorization = built.ok_or(WinRmClientError::NoCredential)??;
        self.source.cell().note_use();
        Ok(authorization)
    }
}

/// What a fresh Negotiate context is made from. A new context is needed for
/// every TCP connection.
struct NegotiateSource {
    username: String,
    password: secrecy::SecretString,
    spn: String,
    kdc_url: Option<String>,
    allow_ntlm_fallback: bool,
    crypto_level: warpgate_tls::TlsCryptoLevel,
}

impl NegotiateSource {
    fn settings(&self) -> NegotiateSettings {
        NegotiateSettings {
            username: self.username.clone(),
            password: self.password.clone(),
            spn: self.spn.clone(),
            kdc_url: self.kdc_url.clone(),
            allow_ntlm_fallback: self.allow_ntlm_fallback,
            crypto_level: self.crypto_level,
        }
    }
}

/// How Warpgate authenticated (or failed to) to a Negotiate target; handed to
/// the observer given to [`UpstreamClient::connect_observed`] after every
/// handshake, so that it can be audited.
#[derive(Clone, Debug)]
pub struct TargetAuthEvent {
    /// `Kerberos` or `NTLM` when the handshake worked
    pub mechanism: Option<String>,
    /// The target is set up for Kerberos (it has a KDC URL)
    pub kerberos_expected: bool,
    /// NTLM was used although Kerberos was expected (only possible when the
    /// target allows the fallback)
    pub ntlm_fallback: bool,
    /// Why the handshake failed
    pub failure: Option<String>,
    /// The connection was refused before any login because the target's
    /// certificate is not the pinned one: `(host, port, what was seen)`
    pub pin_mismatch: Option<(String, u16, warpgate_tls::PinMismatch)>,
}

pub type AuthObserver = Arc<dyn Fn(TargetAuthEvent) + Send + Sync>;

/// One connection to the target, no pooling. Created per client connection.
pub struct UpstreamClient {
    /// Names this connection to the target in the debug log (a new one for every dial)
    conn_id: u64,
    endpoint: Endpoint,
    auth: Auth,
    observer: Option<AuthObserver>,
    sender: Sender,
    /// The Negotiate session of a plain HTTP connection, whose messages
    /// are sealed. `None` over TLS and for Basic.
    sealer: Option<SharedSealer>,
    /// The sealing sequence numbers may be out of step with the target (a
    /// request was cut short or answered unsealed), or a sealed answer is
    /// still being read: do not use this connection again. Shared with the
    /// body of the answer, which clears it when the answer ended in step.
    desynchronised: Arc<AtomicBool>,
}

// Names the target and the kind of login, never a credential.
impl std::fmt::Debug for UpstreamClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let auth = match &self.auth {
            Auth::Basic(_) => "basic",
            Auth::BasicCell(_) => "basic (supplied at connect)",
            Auth::Negotiate(_) => "negotiate",
        };
        f.debug_struct("UpstreamClient")
            .field("host", &self.endpoint.host)
            .field("port", &self.endpoint.port)
            .field("auth", &auth)
            .finish_non_exhaustive()
    }
}

/// The sealing context, shared between the connection and the body of a
/// sealed answer that is still being read.
type SharedSealer = Arc<Mutex<NegotiateContext>>;

/// The id of the next connection to a target, for the debug log.
fn next_conn_id() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

impl UpstreamClient {
    /// The id of the connection to the target that the next request goes on.
    pub const fn conn_id(&self) -> u64 {
        self.conn_id
    }

    /// Connects and authenticates. The password is resolved here (inline or
    /// from a secret backend). Every Negotiate handshake (also the ones of
    /// later reconnects) is reported to `observer`.
    pub async fn connect_observed(
        opts: &TargetWinRmOptions,
        services: &Services,
        observer: Option<AuthObserver>,
    ) -> Result<Self, WinRmClientError> {
        // An ask-at-connect target has no stored password; its callers must
        // supply the one they hold
        let password = opts
            .auth
            .password()
            .ok_or(WinRmClientError::NoStoredPassword)?
            .resolve(&*services.secret_backends)
            .await
            .map_err(|error| WinRmClientError::Secret(error.to_string()))?;
        Self::connect_with_password_observed(opts, secrecy_str(&password), observer).await
    }

    /// [`Self::connect_observed`] with a password that is already resolved.
    pub async fn connect_with_password(
        opts: &TargetWinRmOptions,
        password: &str,
    ) -> Result<Self, WinRmClientError> {
        Self::connect_with_password_observed(opts, password, None).await
    }

    pub async fn connect_with_password_observed(
        opts: &TargetWinRmOptions,
        password: &str,
        observer: Option<AuthObserver>,
    ) -> Result<Self, WinRmClientError> {
        if opts.host.is_empty() {
            return Err(WinRmClientError::NoHost);
        }
        let plain_http = opts.tls.mode == TlsMode::Disabled;

        let username = basic_username(opts);
        let auth = match &opts.auth {
            WinRmTargetAuth::Basic(_) => {
                // The password travels in a header, so only over TLS
                if plain_http {
                    return Err(WinRmClientError::PlainHttpRefused);
                }
                if !opts.tls.verify && !opts.tls.is_pinned() {
                    warn!(
                        host = %opts.host,
                        "Sending the target's stored password over HTTP Basic without verifying its certificate"
                    );
                }
                if username.contains(':') {
                    return Err(WinRmClientError::InvalidUsername);
                }
                let authorization = basic_authorization(&username, password)?;
                Auth::Basic(authorization)
            }
            // The password of such a target is not stored, so there is nothing
            // to authenticate with here
            // (the credential of such a target comes from a cell: `connect_with_cell`)
            WinRmTargetAuth::AskAtConnect(_) => return Err(WinRmClientError::NoStoredPassword),
            WinRmTargetAuth::Negotiate(negotiate) => {
                if !plain_http && !opts.tls.verify && !opts.tls.is_pinned() {
                    // NTLM and Kerberos never send the password, but a
                    // spoofed target still receives the account's proof and
                    // the commands that follow
                    warn!(
                        host = %opts.host,
                        "Authenticating to the WinRM target without verifying its certificate"
                    );
                }
                let kdc_url = negotiate
                    .kdc_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|url| !url.is_empty())
                    .map(str::to_owned);
                if plain_http && kdc_url.is_none() {
                    // once per target connection start, not per request
                    warn!(
                        host = %opts.host,
                        port = opts.port,
                        "Authenticating to the WinRM target with NTLM over plain HTTP: NTLM is weak (offline guessing of the account password from a captured exchange), and the connection is only message-encrypted. Use HTTPS on port 5986 or set a KDC URL for Kerberos"
                    );
                }
                let spn_host = spn_host(&opts.host, negotiate);
                if kdc_url.is_some() && spn_host.parse::<std::net::IpAddr>().is_ok() {
                    warn!(
                        host = %spn_host,
                        "Kerberos needs a host name for the target's service name, not an address: set the SPN host name"
                    );
                }
                Auth::Negotiate(NegotiateSource {
                    username,
                    password: secrecy::SecretString::from(password.to_owned()),
                    spn: format!("HTTP/{spn_host}"),
                    kdc_url,
                    allow_ntlm_fallback: negotiate.allow_ntlm_fallback,
                    crypto_level: opts.tls.crypto_level,
                })
            }
        };

        Self::open(opts, auth, observer).await
    }

    /// Connects to an ask-at-connect target with the credential a user supplied for it. Only
    /// Basic over TLS is supported. The password is not copied here: every request builds its
    /// `Authorization` header from `cell`, and fails with [`WinRmClientError::NoCredential`]
    /// when the cell was wiped, expired or refused in the meantime.
    pub async fn connect_with_cell(
        opts: &TargetWinRmOptions,
        cell: Arc<CredentialCell>,
        observer: Option<AuthObserver>,
    ) -> Result<Self, WinRmClientError> {
        if !cell.is_live() {
            return Err(WinRmClientError::NoCredential);
        }
        let account = cell.account().to_owned();
        Self::connect_ask(opts, &account, SecretSource::Cell(cell), observer).await
    }

    /// [`Self::connect_with_cell`] for the cleanup of a session that has ended: the lease keeps
    /// the password usable after the cell was told to wipe (and after its time to live), until
    /// the lease is dropped.
    pub async fn connect_with_lease(
        opts: &TargetWinRmOptions,
        lease: CredentialLease,
        observer: Option<AuthObserver>,
    ) -> Result<Self, WinRmClientError> {
        let account = lease.cell().account().to_owned();
        Self::connect_ask(opts, &account, SecretSource::Lease(lease), observer).await
    }

    async fn connect_ask(
        opts: &TargetWinRmOptions,
        account: &str,
        source: SecretSource,
        observer: Option<AuthObserver>,
    ) -> Result<Self, WinRmClientError> {
        if opts.host.is_empty() {
            return Err(WinRmClientError::NoHost);
        }
        let Some(ask) = opts.auth.ask_at_connect() else {
            return Err(WinRmClientError::InvalidRequest(
                "the target does not ask for a credential at connect".into(),
            ));
        };
        if ask.protocol != WinRmAskProtocol::Basic {
            return Err(WinRmClientError::Negotiate(
                "this authentication is not available for a credential supplied at connect".into(),
            ));
        }
        // The password travels in a header, so only over TLS
        if opts.tls.mode == TlsMode::Disabled {
            return Err(WinRmClientError::PlainHttpRefused);
        }
        // Defence in depth (the target form refuses this setting): a supplied password is never
        // sent to a certificate nobody checks
        if !opts.tls.verify && !opts.tls.is_pinned() {
            return Err(WinRmClientError::InvalidRequest(
                "a password supplied at connect is only sent to a target whose certificate is verified or pinned".into(),
            ));
        }
        let username = qualified_username(account, opts.domain.as_deref());
        if username.contains(':') {
            return Err(WinRmClientError::InvalidUsername);
        }
        Self::open(
            opts,
            Auth::BasicCell(BasicCellAuth { username, source }),
            observer,
        )
        .await
    }

    /// The cell this connection takes its password from, for a connection to an ask-at-connect
    /// target.
    pub const fn credential_cell(&self) -> Option<&Arc<CredentialCell>> {
        match &self.auth {
            Auth::BasicCell(auth) => Some(auth.source.cell()),
            Auth::Basic(_) | Auth::Negotiate(_) => None,
        }
    }

    async fn open(
        opts: &TargetWinRmOptions,
        auth: Auth,
        observer: Option<AuthObserver>,
    ) -> Result<Self, WinRmClientError> {
        let plain_http = opts.tls.mode == TlsMode::Disabled;
        let host = opts.host.trim_matches(['[', ']']).to_owned();
        let host_header = HeaderValue::from_str(&if opts.host.contains(':') {
            format!("[{host}]:{}", opts.port)
        } else {
            format!("{host}:{}", opts.port)
        })
        .map_err(|e| WinRmClientError::InvalidRequest(e.to_string()))?;
        let tls = if plain_http {
            None
        } else {
            Some(Arc::new(configure_http_tls_connector(
                opts.tls.verification(),
                opts.tls.crypto_level,
                true,
            )?))
        };
        let endpoint = Endpoint {
            host,
            port: opts.port,
            host_header,
            tls,
        };
        let (sender, sealer) = establish(&endpoint, &auth, observer.as_ref()).await?;
        Ok(Self {
            conn_id: next_conn_id(),
            endpoint,
            auth,
            observer,
            sender,
            sealer: sealer.map(|context| Arc::new(Mutex::new(context))),
            desynchronised: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Sends one request and returns the response with a streaming body (a
    /// frame per complete message for a sealed connection).
    ///
    /// A connection the target closed while idle (Windows drops idle
    /// keep-alive connections) is replaced before anything is sent. A request
    /// that failed on the wire is never resent: it may have run.
    pub async fn send(
        &mut self,
        req: UpstreamRequest,
    ) -> Result<http::Response<UpstreamBody>, WinRmClientError> {
        // Built first: a credential that is gone costs no connection to the target
        let cell_authorization = match &self.auth {
            Auth::BasicCell(auth) => Some(auth.authorization()?),
            Auth::Basic(_) | Auth::Negotiate(_) => None,
        };
        if self.desynchronised.load(Ordering::SeqCst)
            || self.sender.is_closed()
            || self.sender.ready().await.is_err()
        {
            debug!("Upstream connection closed, reconnecting");
            // The old context is gone before the new one exists, so a failed
            // reconnect cannot leave a stale one behind. The flag is new too:
            // the body of an answer still being read from the old connection
            // must not mark the new one.
            self.sealer = None;
            self.desynchronised = Arc::new(AtomicBool::new(true));
            let (sender, sealer) =
                establish(&self.endpoint, &self.auth, self.observer.as_ref()).await?;
            self.sender = sender;
            self.sealer = sealer.map(|context| Arc::new(Mutex::new(context)));
            self.desynchronised = Arc::new(AtomicBool::new(false));
            self.conn_id = next_conn_id();
            debug!(upstream = self.conn_id, "Upstream connection established");
        }

        let mut builder = http::Request::builder()
            .method(http::Method::POST)
            .uri("/wsman")
            .header(header::HOST, self.endpoint.host_header.clone());
        if let Auth::Basic(authorization) = &self.auth {
            builder = builder.header(header::AUTHORIZATION, authorization.clone());
        }
        if let Some(authorization) = cell_authorization {
            builder = builder.header(header::AUTHORIZATION, authorization);
        }
        if let Some(headers) = builder.headers_mut() {
            copy_forwarded_headers(&req.headers, headers);
            if !headers.contains_key(header::CONTENT_TYPE) {
                headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/soap+xml;charset=UTF-8"),
                );
            }
        }

        let documents = duplex_documents(&req.body);
        if self.sealer.is_some() {
            return self
                .send_sealed(builder, &req.body, documents.as_deref())
                .await;
        }
        // The documents of a Cancel and End pair go out as chunks of their own,
        // as Windows sent them: a target given both in one body never answers
        // the Cancel (every PowerShell session then took a minute to close)
        let body: RequestBody = match documents {
            Some(documents) => {
                StreamBody::new(futures::stream::iter(documents.into_iter().map(
                    |document| Ok::<_, std::convert::Infallible>(Frame::data(document)),
                )))
                .boxed()
            }
            None => Full::new(req.body).boxed(),
        };
        let request = builder
            .body(body)
            .map_err(|e| WinRmClientError::InvalidRequest(e.to_string()))?;
        let response = self
            .sender
            .send_request(request)
            .await
            .map_err(WinRmClientError::Http)?;
        Ok(response.map(|body| body.map_err(WinRmClientError::Body).boxed()))
    }

    /// The sealed round trip. Sealing advances the sequence numbers, so from
    /// the moment the body is sealed until its answer is unsealed to the end
    /// this connection is flagged: dropping the future or the answer's body
    /// (an admin kill, a client that left) or any failure makes the next
    /// request start a new connection.
    async fn send_sealed(
        &mut self,
        mut builder: http::request::Builder,
        plaintext: &[u8],
        documents: Option<&[Bytes]>,
    ) -> Result<http::Response<UpstreamBody>, WinRmClientError> {
        let Some(sealer) = self.sealer.clone() else {
            return Err(WinRmClientError::Negotiate("no security context".into()));
        };
        self.desynchronised.store(true, Ordering::SeqCst);
        // Windows sends the Cancel and End of a duplex operation as a chunked
        // request whose chunks are each a complete sealed body of one document;
        // a target handed both in one body never answers the Cancel
        let mut content_type = String::new();
        let mut sealed_documents = Vec::new();
        for document in documents.unwrap_or(&[]) {
            let (document_type, sealed) = seal_shared(&sealer, document)?;
            content_type = document_type;
            sealed_documents.push(Bytes::from(sealed));
        }
        let body: RequestBody = if sealed_documents.is_empty() {
            let (single_type, sealed) = seal_shared(&sealer, plaintext)?;
            content_type = single_type;
            Full::new(Bytes::from(sealed)).boxed()
        } else {
            chunked(sealed_documents)
        };
        if let Some(headers) = builder.headers_mut() {
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_str(&content_type)
                    .map_err(|e| WinRmClientError::InvalidRequest(e.to_string()))?,
            );
        }
        let request = builder
            .body(body)
            .map_err(|e| WinRmClientError::InvalidRequest(e.to_string()))?;
        let response = self
            .sender
            .send_request(request)
            .await
            .map_err(WinRmClientError::Http)?;
        let (mut parts, body) = response.into_parts();

        let content_type = parts
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let announced_len = parts
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse::<u64>().ok());
        parts.headers.remove(header::CONTENT_LENGTH);
        parts.headers.remove(header::CONTENT_ENCODING);
        parts.headers.remove(header::TRANSFER_ENCODING);

        if is_encrypted_content_type(&content_type) {
            let framing = EncryptedContentType::parse(&content_type)
                .map_err(|e| WinRmClientError::BadSealedResponse(e.to_string()))?;
            parts.headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/soap+xml;charset=UTF-8"),
            );
            let body = SealedResponseBody::new(
                body,
                &framing.boundary,
                content_type,
                sealer,
                self.desynchronised.clone(),
            )
            .with_message_cap(crate::server::relay::MAX_HELD + crate::server::relay::SEAL_OVERHEAD);
            parts.extensions.insert(SealedAnswer { announced_len });
            return Ok(http::Response::from_parts(parts, body.boxed()));
        }

        // Nothing sealed: the HTTP stack's own answer or an empty one
        let body = Limited::new(body, MAX_SEALED_RESPONSE_BYTES)
            .collect()
            .await
            .map_err(|e| WinRmClientError::BadSealedResponse(e.to_string()))?
            .to_bytes();
        if body.is_empty() && unsealed::is_empty_end_answer(plaintext, parts.status) {
            // What Windows answers to a Cancel and End pair, and to a lone Cancel or End
            // (lab: 204): no content, and so nothing it sealed. The sequence numbers stay in step, and
            // the connection goes on (this is no failure to log or retry).
            debug!(
                status = parts.status.as_u16(),
                "The target answered an End or Cancel with an empty answer it did not seal, which is accepted"
            );
            self.desynchronised.store(false, Ordering::SeqCst);
        } else if unsealed::is_teardown_fault(plaintext, parts.status, &body) {
            // A fault of the target's HTTP or WS-Man stack about a teardown request, which it
            // did not seal (see `unsealed`). It is passed on as an error status without its
            // body, and this connection is not used again: it stays flagged.
            debug!(
                status = parts.status.as_u16(),
                "The target answered a teardown request with an unsealed SOAP fault"
            );
        } else if parts.status.is_success()
            || parts.status == http::StatusCode::INTERNAL_SERVER_ERROR
        {
            // Data from a sealed session must come back sealed. Never hand
            // plaintext XML the target did not protect to the client, and
            // never take an empty answer for the target's reply to a request
            // that has one: on a plain-HTTP target the link is protected by
            // the sealing alone.
            return Err(WinRmClientError::BadSealedResponse(format!(
                "the target answered a sealed request in plaintext (HTTP {})",
                parts.status.as_u16()
            )));
        }
        // else: an error from the HTTP stack (401, 400, 413...). Whatever
        // body it has was not sealed, so it is dropped: the status is
        // passed on, the connection is not used again, and nothing of it
        // reaches the client as if the target had sealed it.
        parts.extensions.insert(UnsealedAnswer);
        let body = Full::new(Bytes::new())
            .map_err(|never| match never {})
            .boxed();
        Ok(http::Response::from_parts(parts, body))
    }
}

/// Seals one document with the shared context.
fn seal_shared(
    sealer: &SharedSealer,
    plaintext: &[u8],
) -> Result<(String, Vec<u8>), WinRmClientError> {
    let mut context = sealer
        .lock()
        .map_err(|_| WinRmClientError::Negotiate("the security context is unusable".into()))?;
    seal_body(&mut *context, Protocol::Spnego, plaintext)
        .map_err(|e| WinRmClientError::Negotiate(e.to_string()))
}

/// The body of a sealed answer: the answer is a series of complete sealed
/// messages, and each is unsealed and returned as one frame as soon as it is
/// complete. A message ends at its closing delimiter. The target holds a
/// long `Receive` answer open and sends `Keepalive` messages in it, so
/// waiting for the end of the HTTP body would hold them back from a client
/// that gives up on silence after about a minute.
///
/// `B` is the body of the HTTP answer and `C` the context that unseals it; the
/// connection to a target supplies hyper's body and the negotiated context, and a
/// test any body and a mock context.
pub struct SealedResponseBody<B = hyper::body::Incoming, C = NegotiateContext> {
    body: B,
    buffer: bytes::BytesMut,
    /// How much of `buffer` has been searched for the closing delimiter
    scanned: usize,
    closing: Vec<u8>,
    content_type: String,
    sealer: Arc<Mutex<C>>,
    desynchronised: Arc<AtomicBool>,
    done: bool,
    /// The largest message that is read into memory
    max_message: usize,
}

impl<B, C> SealedResponseBody<B, C> {
    /// The answer `body` of the target, framed with `boundary` and `content_type`.
    /// `desynchronised` is cleared when the body ends between two messages.
    pub fn new(
        body: B,
        boundary: &str,
        content_type: String,
        sealer: Arc<Mutex<C>>,
        desynchronised: Arc<AtomicBool>,
    ) -> Self {
        Self {
            body,
            buffer: bytes::BytesMut::new(),
            scanned: 0,
            closing: format!("--{boundary}--").into_bytes(),
            content_type,
            sealer,
            desynchronised,
            done: false,
            max_message: MAX_SEALED_RESPONSE_BYTES,
        }
    }

    /// Sets the largest sealed message that is read (the default is
    /// [`MAX_SEALED_RESPONSE_BYTES`]); a longer one ends the body with an error.
    #[must_use]
    pub const fn with_message_cap(mut self, max_message: usize) -> Self {
        self.max_message = max_message;
        self
    }

    /// The length of the first complete message in the buffer, if there is one.
    fn message_end(&mut self, ended: bool) -> Option<usize> {
        let start = self.scanned.saturating_sub(self.closing.len());
        let found = self
            .buffer
            .get(start..)?
            .windows(self.closing.len())
            .position(|window| window == self.closing.as_slice())
            .map(|at| start + at + self.closing.len());
        let Some(end) = found else {
            self.scanned = self.buffer.len();
            return None;
        };
        match self.buffer.get(end..end + 2) {
            Some(b"\r\n") => Some(end + 2),
            // The line end may still be on its way
            _ if self.buffer.len() < end + 2 && !ended => None,
            _ => Some(end),
        }
    }

    const fn fail(
        &mut self,
        error: WinRmClientError,
    ) -> Poll<Option<Result<Frame<Bytes>, WinRmClientError>>> {
        self.done = true;
        Poll::Ready(Some(Err(error)))
    }
}

impl<B, C> http_body::Body for SealedResponseBody<B, C>
where
    B: http_body::Body<Data = Bytes> + Unpin,
    B::Error: Into<WinRmClientError>,
    C: SealContext,
    C::Error: std::fmt::Display,
{
    type Data = Bytes;
    type Error = WinRmClientError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, WinRmClientError>>> {
        let this = &mut *self;
        let mut ended = false;
        loop {
            if this.done {
                return Poll::Ready(None);
            }
            if let Some(end) = this.message_end(ended) {
                let message = this.buffer.split_to(end).freeze();
                this.scanned = 0;
                let limits = Limits {
                    max_body_len: this.max_message,
                    ..Limits::default()
                };
                let plain = match this.sealer.lock() {
                    Ok(mut context) => {
                        unseal_body_with(&mut *context, &this.content_type, &message, &limits)
                            .map_err(|e: SealError<C::Error>| {
                                WinRmClientError::BadSealedResponse(e.to_string())
                            })
                    }
                    Err(_) => Err(WinRmClientError::Negotiate(
                        "the security context is unusable".into(),
                    )),
                };
                return match plain {
                    Ok(plain) => Poll::Ready(Some(Ok(Frame::data(Bytes::from(plain))))),
                    Err(error) => this.fail(error),
                };
            }
            if ended {
                // The body ended inside a message, or between messages
                if this.buffer.is_empty() {
                    // Every message was unsealed in step: the connection is
                    // usable for the next request
                    this.desynchronised.store(false, Ordering::SeqCst);
                    this.done = true;
                    return Poll::Ready(None);
                }
                return this.fail(WinRmClientError::BadSealedResponse(
                    "the sealed answer ended inside a message".into(),
                ));
            }
            let piece = match ready!(Pin::new(&mut this.body).poll_frame(cx)) {
                Some(Ok(frame)) => {
                    let Ok(data) = frame.into_data() else {
                        continue;
                    };
                    if this.buffer.len() + data.len() > this.max_message {
                        return this.fail(WinRmClientError::BadSealedResponse(
                            "a sealed message is too large".into(),
                        ));
                    }
                    data
                }
                Some(Err(error)) => return this.fail(error.into()),
                None => {
                    ended = true;
                    continue;
                }
            };
            this.buffer.extend_from_slice(&piece);
        }
    }
}

/// A request body of unknown length, so that it goes out chunked, one chunk
/// per piece.
fn chunked(pieces: Vec<Bytes>) -> RequestBody {
    StreamBody::new(futures::stream::iter(
        pieces
            .into_iter()
            .map(|piece| Ok::<_, std::convert::Infallible>(Frame::data(piece))),
    ))
    .boxed()
}

/// The documents of a body that holds a `Cancel` and an `End` (or more such
/// documents) back to back, which Windows sends as one chunk each. `None` for
/// every ordinary request.
fn duplex_documents(body: &Bytes) -> Option<Vec<Bytes>> {
    let pieces = warpgate_winrm_soap::split_documents(body, 4)?;
    if pieces.len() < 2 {
        return None;
    }
    Some(
        pieces
            .into_iter()
            .map(|piece| Bytes::copy_from_slice(piece))
            .collect(),
    )
}

const fn secrecy_str(secret: &warpgate_common::Secret<String>) -> &str {
    secret.expose_secret().as_str()
}

fn copy_forwarded_headers(from: &HeaderMap, to: &mut HeaderMap) {
    for name in &FORWARDED_HEADERS {
        // Several values of a name stay several values
        for value in from.get_all(name) {
            to.append(name.clone(), value.clone());
        }
    }
}

/// Opens a connection and, for Negotiate, authenticates it.
async fn establish(
    endpoint: &Endpoint,
    auth: &Auth,
    observer: Option<&AuthObserver>,
) -> Result<(Sender, Option<NegotiateContext>), WinRmClientError> {
    let report = |event: TargetAuthEvent| {
        if let Some(observer) = observer {
            observer(event);
        }
    };
    // a refused certificate is audited for every kind of authentication
    let report_pin_mismatch = |error: &WinRmClientError| {
        if let WinRmClientError::PinMismatch(mismatch) = error {
            warn!(
                host = %endpoint.host,
                port = endpoint.port,
                %mismatch,
                "Refusing the WinRM target: its certificate is not the pinned one"
            );
            report(TargetAuthEvent {
                mechanism: None,
                kerberos_expected: false,
                ntlm_fallback: false,
                failure: Some(error.to_string()),
                pin_mismatch: Some((endpoint.host.clone(), endpoint.port, mismatch.clone())),
            });
        }
    };
    if let Auth::BasicCell(auth) = auth {
        auth.source.cell().note_upstream_connection();
    }
    let Auth::Negotiate(source) = auth else {
        let (sender, _) = open_connection(endpoint)
            .await
            .inspect_err(report_pin_mismatch)?;
        return Ok((sender, None));
    };
    let kerberos_expected = source.kdc_url.is_some();
    let failed = |error: &WinRmClientError| TargetAuthEvent {
        mechanism: None,
        kerberos_expected,
        ntlm_fallback: false,
        failure: Some(error.to_string()),
        pin_mismatch: None,
    };
    let (mut sender, channel_bindings) = match open_connection(endpoint).await {
        Ok(opened) => opened,
        // not a failure of authentication: nothing to report, except a certificate that
        // is not the pinned one
        Err(error) => {
            report_pin_mismatch(&error);
            return Err(error);
        }
    };
    // Over TLS the Negotiate exchange is bound to the certificate the target presented. A
    // certificate that cannot be read (or none) must not turn into an exchange without the
    // binding, which a man in the middle could relay: the connection is refused.
    if let Err(error) = require_channel_binding(endpoint.tls.is_some(), channel_bindings.as_deref())
    {
        warn!(%error, "Refusing to authenticate to the WinRM target without channel binding");
        report(failed(&error));
        return Err(error);
    }
    let mut context = match NegotiateContext::new(source.settings()) {
        Ok(context) => context,
        Err(error) => {
            let error = WinRmClientError::from(error);
            report(failed(&error));
            return Err(error);
        }
    };
    let handshake = timeout(
        HANDSHAKE_TIMEOUT,
        authenticate(
            &mut sender,
            endpoint,
            &mut context,
            channel_bindings.as_deref(),
        ),
    )
    .await
    .map_err(|_| WinRmClientError::AuthTimeout)
    .and_then(|result| result);
    if let Err(error) = handshake {
        warn!(
            %error,
            spn = %source.spn,
            kerberos_expected,
            ntlm_fallback_allowed = source.allow_ntlm_fallback,
            "Could not authenticate to the WinRM target"
        );
        report(failed(&error));
        return Err(error);
    }
    let mechanism = context.mechanism().to_owned();
    debug!(
        mechanism = %mechanism,
        sealed = endpoint.tls.is_none(),
        "Authenticated to the WinRM target"
    );
    let ntlm_fallback = kerberos_expected && mechanism != "Kerberos";
    if ntlm_fallback {
        warn!(
            mechanism = %mechanism,
            spn = %source.spn,
            "A KDC is configured for the WinRM target but Negotiate fell back to another mechanism: check the host name of its service principal"
        );
    }
    report(TargetAuthEvent {
        mechanism: Some(mechanism),
        kerberos_expected,
        ntlm_fallback,
        failure: None,
        pin_mismatch: None,
    });
    // Over TLS the session needs no sealing; over plain HTTP it is mandatory
    let sealer = endpoint.tls.is_none().then_some(context);
    Ok((sender, sealer))
}

/// Over TLS the Negotiate login is bound to the certificate the target presented, and a binding
/// that could not be made (no certificate, or one that cannot be read) is an error, not a login
/// without binding. Plain HTTP has no certificate and seals instead.
fn require_channel_binding(tls: bool, bindings: Option<&[u8]>) -> Result<(), WinRmClientError> {
    if tls && bindings.is_none() {
        return Err(WinRmClientError::Negotiate(
            "the target's TLS certificate could not be read to bind the login to it".into(),
        ));
    }
    Ok(())
}

/// The Negotiate HTTP handshake: empty POSTs that carry the tokens, until the
/// security context is complete and the target has said what it has to say.
async fn authenticate(
    sender: &mut Sender,
    endpoint: &Endpoint,
    context: &mut NegotiateContext,
    channel_bindings: Option<&[u8]>,
) -> Result<(), WinRmClientError> {
    let mut server_token: Option<Vec<u8>> = None;
    for _ in 0..MAX_AUTH_ROUNDS {
        let step = context
            .step(server_token.as_deref(), channel_bindings)
            .await?;
        if step.token.is_empty() {
            return if step.complete {
                Ok(())
            } else {
                Err(WinRmClientError::Negotiate(
                    "the security library produced no token".into(),
                ))
            };
        }
        let mut authorization = HeaderValue::from_str(&format!(
            "Negotiate {}",
            base64::engine::general_purpose::STANDARD.encode(&step.token)
        ))
        .map_err(|e| WinRmClientError::InvalidRequest(e.to_string()))?;
        authorization.set_sensitive(true);
        let request = http::Request::builder()
            .method(http::Method::POST)
            .uri("/wsman")
            .header(header::HOST, endpoint.host_header.clone())
            .header(header::AUTHORIZATION, authorization)
            .header(header::CONTENT_TYPE, "application/soap+xml;charset=UTF-8")
            // The target answers 411 to a POST that does not say it is empty
            .header(header::CONTENT_LENGTH, "0")
            .body(Full::new(Bytes::new()).boxed())
            .map_err(|e| WinRmClientError::InvalidRequest(e.to_string()))?;
        // a connection that is gone says nothing about the credentials
        if sender.ready().await.is_err() {
            return Err(WinRmClientError::ConnectionClosed);
        }
        let response = sender.send_request(request).await.map_err(|error| {
            if connection_dropped(&error) {
                WinRmClientError::ConnectionClosed
            } else {
                WinRmClientError::Http(error)
            }
        })?;
        let (parts, body) = response.into_parts();
        // The body must be read for the connection to carry the next round
        let _ = Limited::new(body, MAX_AUTH_RESPONSE_BYTES).collect().await;

        server_token = negotiate_token(&parts.headers);
        if step.complete {
            // Our last token is out. A token back is the target's proof of
            // itself (mutual authentication) and goes through the context.
            if server_token.is_some() {
                continue;
            }
            return match parts.status.as_u16() {
                200 | 400 | 500 => Ok(()),
                _ => Err(WinRmClientError::AuthRefused),
            };
        }
        if server_token.is_none() {
            // No token to continue with: the target said no
            debug!(status = %parts.status, "The target ended the Negotiate handshake");
            return Err(WinRmClientError::AuthRefused);
        }
    }
    Err(WinRmClientError::Negotiate(
        "too many authentication rounds".into(),
    ))
}

/// The token of a `WWW-Authenticate: Negotiate <base64>` header.
fn negotiate_token(headers: &HeaderMap) -> Option<Vec<u8>> {
    headers
        .get_all(header::WWW_AUTHENTICATE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find_map(|value| {
            let (scheme, token) = value.trim().split_once(' ')?;
            if !scheme.eq_ignore_ascii_case("negotiate") {
                return None;
            }
            base64::engine::general_purpose::STANDARD
                .decode(token.trim())
                .ok()
                .filter(|token| !token.is_empty())
        })
}

async fn open_connection(
    endpoint: &Endpoint,
) -> Result<(Sender, Option<Vec<u8>>), WinRmClientError> {
    let host = endpoint.host.as_str();
    let connector = endpoint
        .tls
        .as_ref()
        .map(|tls| {
            ServerName::try_from(host.to_owned())
                .map(|name| (TlsConnector::from(tls.clone()), name))
                .map_err(|_| WinRmClientError::ServerName(host.to_owned()))
        })
        .transpose()?;
    let (stream, channel_bindings): (Box<dyn Io>, Option<Vec<u8>>) =
        timeout(CONNECT_TIMEOUT, async {
            let tcp = TcpStream::connect((host, endpoint.port))
                .await
                .map_err(WinRmClientError::Connect)?;
            tcp.set_nodelay(true).map_err(WinRmClientError::Connect)?;
            let Some((connector, server_name)) = connector else {
                return Ok::<_, WinRmClientError>((Box::new(tcp) as Box<dyn Io>, None));
            };
            let tls = connector.connect(server_name, tcp).await.map_err(|error| {
                match warpgate_tls::pin_mismatch_in(&error) {
                    Some(mismatch) => WinRmClientError::PinMismatch(mismatch.clone()),
                    None => WinRmClientError::Tls(error),
                }
            })?;
            let bindings = tls
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certificates| certificates.first())
                .and_then(|certificate| tls_server_end_point_bindings(certificate));
            Ok((Box::new(tls) as Box<dyn Io>, bindings))
        })
        .await
        .map_err(|_| WinRmClientError::ConnectTimeout)??;

    let (sender, connection) = http1::handshake(TokioIo::new(stream))
        .await
        .map_err(WinRmClientError::Http)?;
    tokio::spawn(async move {
        if let Err(error) = connection.await {
            warn!(%error, "Upstream WinRM connection ended with an error");
        }
    });
    Ok((sender, channel_bindings))
}

#[cfg(test)]
mod channel_binding_tests {
    use super::*;

    #[test]
    fn a_tls_login_without_a_channel_binding_is_refused() {
        assert!(require_channel_binding(true, None).is_err());
        assert!(require_channel_binding(true, Some(b"x")).is_ok());
        // plain HTTP has no certificate to bind to
        assert!(require_channel_binding(false, None).is_ok());
        // a leaf that cannot be read gives no binding
        assert!(negotiate::tls_server_end_point_bindings(b"not a certificate").is_none());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_basic_authorization_is_the_standard_value_and_sensitive() {
        for (user, password) in [
            ("alice@example.test", "p"),
            ("alice@example.test", "pa"),
            ("alice@example.test", "pas"),
            ("a", "p:a\"ss\\wérd\u{1F600}"),
        ] {
            let value = basic_authorization(user, password).unwrap();
            let expected = format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"))
            );
            assert_eq!(value.as_bytes(), expected.as_bytes());
            assert!(value.is_sensitive());
            // a clone shares the one allocation, which is the one that gets wiped
            let copy = value.clone();
            assert_eq!(copy.as_bytes().as_ptr(), value.as_bytes().as_ptr());
        }
    }

    #[test]
    fn the_authorization_store_is_zeroed_by_its_drop_code() {
        let mut store = WipedOnDrop(b"Basic c2VjcmV0".to_vec());
        let len = store.0.len();
        // `Drop` runs this same zeroize on the vector before it is freed
        zeroize::Zeroize::zeroize(&mut store.0);
        assert!(store.0.is_empty() || store.0.iter().all(|b| *b == 0));
        assert!(store.0.capacity() >= len);
    }

    #[test]
    fn a_cancel_and_end_pair_is_sent_as_two_documents() {
        let envelope = |action: &str| {
            format!("<s:Envelope xmlns:s=\"x\"><s:Header><a>{action}</a></s:Header></s:Envelope>")
        };
        let pair = Bytes::from(format!("{}{}", envelope("Cancel"), envelope("End")));
        let documents = duplex_documents(&pair).unwrap();
        assert_eq!(documents.len(), 2);
        assert_eq!(documents[0], Bytes::from(envelope("Cancel")));
        assert_eq!(documents[1], Bytes::from(envelope("End")));
        // Every ordinary request, and anything that is not whole documents, goes out as it is
        assert_eq!(duplex_documents(&Bytes::from(envelope("Receive"))), None);
        assert_eq!(duplex_documents(&Bytes::from_static(b"not xml")), None);
        assert_eq!(duplex_documents(&Bytes::new()), None);
    }

    #[test]
    fn basic_usernames() {
        let name = |json: &str| basic_username(&options(json));
        assert_eq!(name(r#"{"host":"h","username":"u"}"#), "u");
        assert_eq!(
            name(r#"{"host":"h","username":"u","domain":"example.test"}"#),
            "u@example.test"
        );
        assert_eq!(
            name(r#"{"host":"h","username":"u","domain":"EXAMPLE"}"#),
            "u@EXAMPLE"
        );
        assert_eq!(
            name(r#"{"host":"h","username":"EXAMPLE\\u","domain":"x"}"#),
            "EXAMPLE\\u"
        );
        assert_eq!(
            name(r#"{"host":"h","username":"u@a.b","domain":"x"}"#),
            "u@a.b"
        );
        assert_eq!(name(r#"{"host":"h","username":"u","domain":" "}"#), "u");
    }

    fn options(json: &str) -> TargetWinRmOptions {
        serde_json::from_str(json).unwrap()
    }

    /// Basic sends the stored password, so a target that says nothing about
    /// certificate checking gets it.
    #[test]
    fn upstream_tls_is_verified_unless_the_target_says_otherwise() {
        assert!(options(r#"{"host":"h"}"#).tls.verify);
        assert!(
            options(r#"{"host":"h","tls":{"mode":"required"}}"#)
                .tls
                .verify
        );
        assert!(
            !options(r#"{"host":"h","tls":{"mode":"required","verify":false}}"#)
                .tls
                .verify
        );
    }

    #[test]
    fn a_target_without_auth_is_a_basic_target() {
        let opts = options(r#"{"host":"h"}"#);
        assert!(matches!(opts.auth, WinRmTargetAuth::Basic(_)));
        let opts = options(
            r#"{"host":"h","auth":{"kind":"negotiate","password":"","spn_host":"srv.example.test"}}"#,
        );
        let auth = opts.auth.negotiate().unwrap();
        assert_eq!(auth.spn_host.as_deref(), Some("srv.example.test"));
        assert!(!auth.allow_ntlm_fallback);
    }

    /// The service name comes from `spn_host`, not from the address that is dialled.
    #[test]
    fn the_spn_host_defaults_to_the_host() {
        let name = |json: &str| {
            let opts = options(json);
            spn_host(&opts.host, opts.auth.negotiate().unwrap())
        };
        assert_eq!(
            name(r#"{"host":"dc.example.test","auth":{"kind":"negotiate","password":""}}"#),
            "dc.example.test"
        );
        assert_eq!(
            name(
                r#"{"host":"127.0.0.1","auth":{"kind":"negotiate","password":"","spn_host":"dc.example.test"}}"#
            ),
            "dc.example.test"
        );
        assert_eq!(
            name(r#"{"host":"h","auth":{"kind":"negotiate","password":"","spn_host":" "}}"#),
            "h"
        );
        assert_eq!(
            name(r#"{"host":"[fe80::1]","auth":{"kind":"negotiate","password":""}}"#),
            "fe80::1"
        );
    }

    #[test]
    fn the_negotiate_token_is_found_among_several_challenges() {
        let mut headers = HeaderMap::new();
        headers.append(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Negotiate"),
        );
        headers.append(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Kerberos"),
        );
        headers.append(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"WSMAN\""),
        );
        assert_eq!(negotiate_token(&headers), None);
        headers.append(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("negotiate AQID"),
        );
        assert_eq!(negotiate_token(&headers), Some(vec![1, 2, 3]));
        headers.clear();
        headers.append(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Negotiate not base64!"),
        );
        assert_eq!(negotiate_token(&headers), None);
    }

    /// Basic would put the password on a plain connection.
    #[tokio::test]
    async fn basic_over_plain_http_is_refused() {
        let opts =
            options(r#"{"host":"127.0.0.1","port":5985,"tls":{"mode":"disabled","verify":false}}"#);
        assert!(matches!(
            UpstreamClient::connect_with_password(&opts, "pw").await,
            Err(WinRmClientError::PlainHttpRefused)
        ));
    }
}
