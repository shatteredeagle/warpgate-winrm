//! The state of one client connection and its serving loop.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{Instrument, debug, info_span, warn};
use warpgate_common::helpers::net::PreAuth;
use warpgate_common::{Secret, TargetWinRmOptions};
use warpgate_core::{Services, State, UserSessionStateInit, WarpgateServerHandle};
use warpgate_winrm_gss::{AcceptorContext, AuthScheme};

use super::kerberos::KerberosState;
use super::runtime::Shared;
use super::{limits, listener_tls};
use crate::PROTOCOL_NAME;
use crate::cleanup::ShellCleaner;
use crate::client::UpstreamClient;
use crate::correlator::{ConnectionLease, LiveLimits, RequestCorrelator, WinRmTargetSession};
use crate::session_handle::{SessionEnd, WinRmSessionHandle};
use crate::shell_store::DbState;

/// Headers of the next request must arrive within this long of the previous
/// exchange ending, which is also how long a connection may be idle between
/// two requests (hyper runs the timer while the connection is idle). WinRM
/// clients reconnect, so this can be generous.
const HEADER_READ_TIMEOUT: Duration = Duration::from_mins(5);

/// How often a connection is looked at for an answer nobody reads.
const WATCH_INTERVAL: Duration = Duration::from_secs(5);

/// How long the client may leave a released answer unread before the connection is
/// cancelled (no poll of the body in that time).
pub(super) const RELEASE_STALL: Duration = Duration::from_secs(20);

/// How long the release of one answer may take, from its first byte to its last.
pub(super) const RELEASE_DEADLINE: Duration = Duration::from_secs(60);

/// A connection with no request in flight is not idle. A response body that is
/// still being produced or read counts as in flight too (see [`Activity::guard`]).
pub(super) struct Activity(Arc<ActivityState>);

struct ActivityState {
    started: Instant,
    last_ms: AtomicU64,
    in_flight: AtomicUsize,
    /// When the release of the current answer began, in milliseconds after
    /// `started` plus one; zero while no answer is being released
    release_started: AtomicU64,
    /// The watch found the release overdue and is closing the connection
    overdue: AtomicBool,
}

/// What is wrong with an answer that is being released.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReleaseOverdue {
    /// The client has not read for [`RELEASE_STALL`]
    Stalled,
    /// The release has gone on for [`RELEASE_DEADLINE`]
    Deadline,
}

impl Activity {
    fn new() -> Self {
        Self(Arc::new(ActivityState {
            started: Instant::now(),
            last_ms: AtomicU64::new(0),
            in_flight: AtomicUsize::new(0),
            release_started: AtomicU64::new(0),
            overdue: AtomicBool::new(false),
        }))
    }

    fn mark(&self) {
        self.0.mark();
    }

    #[cfg(test)]
    fn idle_for(&self) -> Option<Duration> {
        if self.0.in_flight.load(Ordering::SeqCst) > 0 {
            return None;
        }
        let now = self.0.now_ms();
        Some(Duration::from_millis(
            now.saturating_sub(self.0.last_ms.load(Ordering::Relaxed)),
        ))
    }

    /// Wraps the body of a response: the connection is in flight until the body
    /// is dropped, and every poll of it is activity.
    pub(super) fn guard<B>(&self, body: B) -> ActiveBody<B> {
        self.0.in_flight.fetch_add(1, Ordering::SeqCst);
        self.0.mark();
        ActiveBody {
            body,
            activity: self.0.clone(),
        }
    }

    /// The handle with which the relay says when it starts releasing an answer
    /// and when it is done. Only while an answer is being released can the
    /// connection be overdue: a long poll has a body that nobody polls, and that
    /// is no stall.
    pub(super) fn release_clock(&self) -> ReleaseClock {
        ReleaseClock(self.0.clone())
    }

    /// The watch is closing the connection because the release is overdue: the
    /// relay of the answer, dropped with it, says why it was not delivered.
    fn mark_overdue(&self) {
        self.0.overdue.store(true, Ordering::SeqCst);
    }

    /// Whether the answer that is being released is overdue, by the stall and
    /// deadline limits given.
    pub(super) fn release_overdue(
        &self,
        stall: Duration,
        deadline: Duration,
    ) -> Option<ReleaseOverdue> {
        self.0.release_overdue_at(self.0.now_ms(), stall, deadline)
    }
}

impl ActivityState {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn mark(&self) {
        self.last_ms.store(self.now_ms(), Ordering::Relaxed);
    }

    fn release_overdue_at(
        &self,
        now_ms: u64,
        stall: Duration,
        deadline: Duration,
    ) -> Option<ReleaseOverdue> {
        let began = self.release_started.load(Ordering::SeqCst).checked_sub(1)?;
        let since = |from: u64| Duration::from_millis(now_ms.saturating_sub(from));
        if since(began) >= deadline {
            Some(ReleaseOverdue::Deadline)
        } else if since(self.last_ms.load(Ordering::Relaxed)) >= stall {
            Some(ReleaseOverdue::Stalled)
        } else {
            None
        }
    }
}

/// Says when the release of an answer starts and ends.
#[derive(Clone)]
pub(super) struct ReleaseClock(Arc<ActivityState>);

impl ReleaseClock {
    pub(super) fn start(&self) {
        self.0.mark();
        self.0
            .release_started
            .store(self.0.now_ms().saturating_add(1), Ordering::SeqCst);
    }

    pub(super) fn end(&self) {
        self.0.release_started.store(0, Ordering::SeqCst);
        self.0.mark();
    }

    pub(super) fn overdue(&self) -> bool {
        self.0.overdue.load(Ordering::SeqCst)
    }
}

/// A response body that keeps its connection in flight and marks activity on
/// every poll, so that a connection serving a long answer is not idle and the
/// time since the client last read is known.
pub(super) struct ActiveBody<B> {
    body: B,
    activity: Arc<ActivityState>,
}

impl<B: http_body::Body + Unpin> http_body::Body for ActiveBody<B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        self.activity.mark();
        let polled = std::pin::Pin::new(&mut self.body).poll_frame(cx);
        if polled.is_ready() {
            self.activity.mark();
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.body.size_hint()
    }
}

impl<B> Drop for ActiveBody<B> {
    fn drop(&mut self) {
        self.activity.in_flight.fetch_sub(1, Ordering::SeqCst);
        self.activity.release_started.store(0, Ordering::SeqCst);
        self.activity.mark();
    }
}

pub(super) struct InFlight<'a>(&'a Activity);

impl<'a> InFlight<'a> {
    pub(super) fn new(activity: &'a Activity) -> Self {
        activity.0.in_flight.fetch_add(1, Ordering::SeqCst);
        activity.mark();
        Self(activity)
    }
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.0.in_flight.fetch_sub(1, Ordering::SeqCst);
        self.0.mark();
    }
}

/// Ends a joined connection (`own`) when the session it joined (`session_closed`) ends. The task
/// ends with the connection (`done`) too: it used to wait for the session to end, so each
/// connection that joined left a task behind for as long as the session lived.
pub(super) fn follow_session(
    session_closed: CancellationToken,
    own: CancellationToken,
    done: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        tokio::select! {
            () = session_closed.cancelled() => own.cancel(),
            () = own.cancelled() => {}
            () = done.cancelled() => {}
        }
    })
}

/// What a connection knows once its credentials have been accepted.
pub(super) struct Authenticated {
    /// How the connection authenticated.
    pub(super) credentials: Credentials,
    pub(super) path_target: Option<String>,
    pub(super) session: Arc<WinRmTargetSession>,
    /// Ends this connection when the session is closed.
    pub(super) session_closed: CancellationToken,
    /// The same token, with the reason the session ends for
    pub(super) session_end: SessionEnd,
    pub(super) _lease: ConnectionLease,
    /// Held when this connection opened the session, so the user session does
    /// not end with the connection.
    pub(super) _own_handle: Option<Arc<Mutex<WarpgateServerHandle>>>,
    pub(super) username: String,
    /// The user of the login, which every later login on the connection is
    /// checked against again.
    pub(super) user_id: warpgate_common::UserId,
    /// Created on the first request: the target is not dialled for a client
    /// that never sends one.
    pub(super) upstream: Option<UpstreamClient>,
    /// The target options `upstream` was dialled with: an edit of the target
    /// (address, credentials, pin, TLS) makes the next request dial again
    pub(super) upstream_options: Option<TargetWinRmOptions>,
}

impl Authenticated {
    /// The correlated session this connection belongs to, for the end that a failed re-check
    /// of its login causes.
    pub(super) fn session_ref(&self) -> super::login::SessionRef {
        super::login::SessionRef {
            end: self.session_end.clone(),
            id: warpgate_common::UserSessionId(self.session.observer.shared().subject().session_id),
        }
    }
}

/// Basic is sent with every request and must stay the same; a GSS login
/// belongs to the connection, and its context seals what passes over it.
pub(super) enum Credentials {
    /// The header of the login, and when it was last checked against the stored
    /// credentials (a password change, a lock or a narrowed address range
    /// must reach a connection that stays busy)
    Basic {
        header: Secret<String>,
        validated: std::time::Instant,
    },
    /// Shared with the response body of a sealed answer, which seals as it ends
    Gss(Arc<std::sync::Mutex<GssConnection>>),
}

pub(super) struct GssConnection {
    pub(super) ctx: AcceptorContext,
    pub(super) scheme: AuthScheme,
    /// The principal of the login, as stored credentials are matched by; set
    /// when the login completes. A later login on the connection must be this
    /// principal's too.
    pub(super) principal_key: String,
    /// Which `Authorization` header the context came from, so that a client
    /// that repeats its header on every request is not asked to log in again
    pub(super) login_id: [u8; 8],
    /// What the PAC of the login said, for the checks that repeat it
    pub(super) pac: warpgate_winrm_gss::pac::PacStatus,
    /// The principal as the audit log names it
    pub(super) principal: String,
    /// When the user and the credential were last looked up (at a login, or
    /// by the check that repeats while the connection is used)
    pub(super) validated: Instant,
}

pub(super) enum Phase {
    Anonymous,
    /// A multi-leg GSS exchange in progress
    Negotiating(Box<GssConnection>),
    Authenticated(Box<Authenticated>),
}

/// State of one client connection. One lives as long as the TCP connection
/// does, however many requests it carries.
pub(crate) struct ConnectionState {
    /// TLS listener, as opposed to plain HTTP (where only sealed Negotiate or
    /// Kerberos is accepted)
    pub(super) tls: bool,
    /// `tls-server-end-point` application data of the listener's certificate
    /// (TLS listener only): what a Kerberos login on this connection must be
    /// bound to
    pub(super) tls_binding: Option<Arc<Vec<u8>>>,
    /// Set once a login without channel binding was answered with a new
    /// challenge instead of a refusal (see [`ConnectionState::negotiate_step`])
    pub(super) binding_retry_offered: std::sync::atomic::AtomicBool,
    /// While this is in the future, a re-check of a login in use is not tried: the last one found
    /// the database not answering, and every request would wait for it again
    pub(super) recheck_paused_until: std::sync::Mutex<Option<std::time::Instant>>,
    pub(super) kerberos: Arc<KerberosState>,
    pub(super) login_guard: Arc<limits::LoginGuard>,
    pub(super) auth_gate: Arc<limits::AuthGate>,
    pub(super) remote_address: SocketAddr,
    /// The id of the user session this connection started with, which the
    /// audit events of its refused logins carry
    pub(super) session_id: warpgate_common::UserSessionId,
    pub(super) services: Services,
    pub(super) correlator: Arc<Mutex<RequestCorrelator>>,
    pub(super) state: DbState,
    pub(super) cleaner: ShellCleaner,
    /// Work that outlives the session that started it
    pub(super) background: TaskTracker,
    pub(super) live_limits: LiveLimits,
    /// Cancelled when the connection ends, so that what was started for it
    /// does not outlive it.
    pub(super) done: CancellationToken,
    /// This connection's own user session, until it either becomes the
    /// correlated session or is dropped for the one it joined.
    pub(super) handle: Mutex<Option<Arc<Mutex<WarpgateServerHandle>>>>,
    /// Cancelled when an admin ends this connection's own session.
    pub(super) own_closed: CancellationToken,
    /// `own_closed` with the reason it was cancelled for.
    pub(super) own_end: SessionEnd,
    pub(super) phase: Mutex<Phase>,
    pub(super) activity: Activity,
}

/// A client that goes away without closing the TLS session or between two
/// requests (Windows PowerShell does both) is normal, not an error to report.
fn is_client_disconnect(error: &hyper::Error) -> bool {
    use std::io::ErrorKind;
    if error.is_incomplete_message() || error.is_closed() || error.is_canceled() {
        return true;
    }
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            return matches!(
                io.kind(),
                ErrorKind::UnexpectedEof
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::BrokenPipe
            );
        }
        source = cause.source();
    }
    false
}

trait Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send> Io for T {}

pub(super) async fn serve_connection(
    services: Services,
    tls_config: Option<listener_tls::ListenerTls>,
    shared: Shared,
    stream: tokio::net::TcpStream,
    remote_address: SocketAddr,
    pre_auth: PreAuth,
) -> Result<()> {
    let (session_handle, own_end) = WinRmSessionHandle::new();
    let own_closed = own_end.token().clone();
    let (server_handle, stream) = State::register_user_session_with_stream(
        &services.state,
        PROTOCOL_NAME,
        UserSessionStateInit {
            remote_address: Some(remote_address),
            handle: Box::new(session_handle),
        },
        stream,
        pre_auth,
    )
    .await
    .context("registering session")?;
    // Erased: the wrapper's concrete type makes the compiler's Send analysis of
    // the connection future recurse without end
    let stream: std::pin::Pin<Box<dyn Io>> = Box::pin(stream);
    // Until a request authenticates and this becomes the correlated session (or
    // is dropped for the one it joins), the session is an attempt that leaves
    // nothing behind
    server_handle.lock().await.mark_provisional();
    let session_id = server_handle.lock().await.user_session_id();

    let span = info_span!("WinRM", session = %session_id, %remote_address);
    async move {
        let tls = tls_config.is_some();
        // ends what was started for this connection when it ends, however it ends
        let done = CancellationToken::new();
        let _done_guard = done.clone().drop_guard();
        // The channel binding is the hash of the certificate this connection was given
        let (stream, tls_binding): (std::pin::Pin<Box<dyn Io>>, _) = match tls_config {
            Some(config) => {
                let (stream, binding) = config.accept(stream).await.context("TLS handshake")?;
                (Box::pin(stream), binding)
            }
            None => (stream, None),
        };
        let state = Arc::new(ConnectionState {
            tls,
            tls_binding,
            binding_retry_offered: std::sync::atomic::AtomicBool::new(false),
            recheck_paused_until: std::sync::Mutex::new(None),
            kerberos: shared.kerberos,
            login_guard: shared.login_guard,
            auth_gate: shared.auth_gate,
            remote_address,
            session_id,
            services,
            correlator: shared.correlator,
            state: shared.state,
            cleaner: shared.cleaner,
            background: shared.background,
            live_limits: shared.live_limits,
            done: done.clone(),
            handle: Mutex::new(Some(server_handle)),
            own_closed: own_closed.clone(),
            own_end,
            phase: Mutex::new(Phase::Anonymous),
            activity: Activity::new(),
        });
        let service = {
            let state = state.clone();
            service_fn(move |request| {
                let state = state.clone();
                async move {
                    // the supply route is not WS-Man: it never reaches the WS-Man path
                    if super::route::parse_management_route(request.uri().path()).is_some() {
                        state.handle_credential(request).await
                    } else {
                        state.handle(request).await
                    }
                }
            })
        };
        let connection = hyper::server::conn::http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(HEADER_READ_TIMEOUT)
            .serve_connection(TokioIo::new(stream), service);

        // ends the connection when the client does not read an answer that is being released
        let watch = async {
            loop {
                tokio::time::sleep(WATCH_INTERVAL).await;
                if let Some(overdue) = state
                    .activity
                    .release_overdue(RELEASE_STALL, RELEASE_DEADLINE)
                {
                    warn!(
                        ?overdue,
                        "The client does not read an answer that was audited: closing the connection"
                    );
                    state.activity.mark_overdue();
                    return;
                }
            }
        };
        tokio::select! {
            result = connection => match result {
                Err(error) if is_client_disconnect(&error) => {
                    debug!(%error, source = ?std::error::Error::source(&error), "WinRM client dropped the connection");
                    Ok(())
                }
                // a client that was idle between two requests for the header timeout
                Err(error) if error.is_timeout() => {
                    debug!("Closing an idle WinRM connection");
                    Ok(())
                }
                // closed on purpose: the session ended while a request waited
                Err(error) if error.is_user() => {
                    debug!("WinRM connection closed: the session ended");
                    Ok(())
                }
                other => other.context("HTTP connection"),
            },
            () = own_closed.cancelled() => {
                warn!("WinRM connection ended: the session was closed");
                Ok(())
            }
            () = watch => Ok(())
        }
    }
    .instrument(span)
    .await
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use http_body_util::{BodyExt, StreamBody};

    use super::*;

    fn bytes_body(
        parts: Vec<&'static [u8]>,
    ) -> impl http_body::Body<Data = Bytes, Error = std::convert::Infallible> + Unpin {
        StreamBody::new(futures::stream::iter(parts.into_iter().map(|part| {
            Ok::<_, std::convert::Infallible>(http_body::Frame::data(Bytes::from_static(part)))
        })))
    }

    #[tokio::test]
    async fn a_body_keeps_the_connection_in_flight_until_it_is_dropped() {
        let activity = Activity::new();
        assert!(activity.idle_for().is_some());
        let mut body = activity.guard(bytes_body(vec![b"ab", b"cd"]));
        assert!(
            activity.idle_for().is_none(),
            "a pending answer is no idle connection"
        );
        let mut seen = Vec::new();
        while let Some(frame) = body.frame().await {
            seen.extend_from_slice(&frame.unwrap().into_data().unwrap());
        }
        assert_eq!(seen, b"abcd");
        assert!(
            activity.idle_for().is_none(),
            "still in flight until it is dropped"
        );
        drop(body);
        assert!(activity.idle_for().is_some());
    }

    #[tokio::test]
    async fn a_dropped_body_leaves_no_release_running() {
        let activity = Activity::new();
        let clock = activity.release_clock();
        let body = activity.guard(bytes_body(vec![b"x"]));
        clock.start();
        assert!(activity.0.release_started.load(Ordering::SeqCst) > 0);
        drop(body);
        assert_eq!(activity.0.release_started.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn no_release_is_overdue_while_none_is_running() {
        let activity = Activity::new();
        // a long poll: a body nobody polls, for longer than any limit
        let state = &activity.0;
        let far = 10 * 60 * 1000;
        assert_eq!(
            state.release_overdue_at(far, RELEASE_STALL, RELEASE_DEADLINE),
            None
        );
    }

    #[test]
    fn a_release_is_overdue_when_the_client_stops_reading_or_takes_too_long() {
        let activity = Activity::new();
        let state = &activity.0;
        let ms = |s: u64| s * 1000;
        // release began at 100 s and the client read last at 105 s
        state.release_started.store(ms(100) + 1, Ordering::SeqCst);
        state.last_ms.store(ms(105), Ordering::Relaxed);
        let at = |now| state.release_overdue_at(ms(now), RELEASE_STALL, RELEASE_DEADLINE);
        assert_eq!(at(110), None);
        assert_eq!(at(124), None);
        assert_eq!(at(125), Some(ReleaseOverdue::Stalled));
        // reading goes on, so only the deadline can end it
        state.last_ms.store(ms(155), Ordering::Relaxed);
        assert_eq!(at(159), None);
        assert_eq!(at(160), Some(ReleaseOverdue::Deadline));
        assert!(RELEASE_STALL < RELEASE_DEADLINE);
    }

    #[tokio::test]
    async fn a_joined_connection_stops_following_when_it_ends() {
        let session = CancellationToken::new();
        let own = CancellationToken::new();
        let done = CancellationToken::new();
        let task = follow_session(session.clone(), own.clone(), done.clone());
        tokio::task::yield_now().await;
        assert!(!task.is_finished());
        // the connection ends first; the session lives on
        done.cancel();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("the task must end with the connection")
            .unwrap();
        assert!(!own.is_cancelled() && !session.is_cancelled());

        // while the connection lives, the end of the session ends it
        let task = follow_session(session.clone(), own.clone(), CancellationToken::new());
        session.cancel();
        task.await.unwrap();
        assert!(own.is_cancelled());
    }
}
