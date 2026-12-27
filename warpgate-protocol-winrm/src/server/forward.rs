//! The stretch of a request between its audit and the hand-over of the target's answer to the
//! relay.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use warpgate_core::Services;

use super::record::record_exchange;
use crate::audit::{Refusal, RefusalKind, RequestInfo};
use crate::client::{UpstreamBody, UpstreamClient, UpstreamRequest, WinRmClientError};
use crate::correlator::WinRmTargetSession;
use crate::recording::Exchange;

/// Closes a request that was audited and then did not get as far as the relay: the connection
/// to the target failed, the target refused the stored credentials, or the client left while
/// the request was being sent.
///
/// The audit of a request has effects that expect an end: a decoder slot is held until the
/// answer is audited or lost, and the exchange is recorded only when there is an answer. Dropped
/// without [`Self::handed_over`], the guard gives the slot back, says in an event that the
/// request was not forwarded, and records the request with the reason. A request that was
/// already on its way when the guard is dropped without a reason (the client left) was
/// forwarded: that is a different event, because the target may have acted on it.
pub(super) struct ForwardGuard {
    session: Arc<WinRmTargetSession>,
    services: Services,
    closed: CancellationToken,
    info: RequestInfo,
    request_xml: Bytes,
    /// Why the request did not go on, when something said so
    reason: Option<&'static str>,
    /// The request is being sent, or was
    sent: bool,
    armed: bool,
}

/// A connection to the target that requests can be sent on.
pub(super) trait Upstream: Send + 'static {
    type Request: Send + 'static;
    type Answer: Send + 'static;
    type Error: Send + 'static;

    fn send(
        &mut self,
        request: Self::Request,
    ) -> impl Future<Output = Result<Self::Answer, Self::Error>> + Send;
}

impl Upstream for UpstreamClient {
    type Request = UpstreamRequest;
    type Answer = http::Response<UpstreamBody>;
    type Error = WinRmClientError;

    fn send(
        &mut self,
        request: UpstreamRequest,
    ) -> impl Future<Output = Result<Self::Answer, WinRmClientError>> + Send {
        Self::send(self, request)
    }
}

/// Why a detached forward has no answer.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum NoAnswer<E> {
    /// The request failed on the wire
    Failed(E),
    /// The client had left and the target did not answer within the bound
    TimedOut,
}

/// What a detached forward ends with: the connection, its result, and what the request still
/// holds.
pub(super) struct Landed<U: Upstream, P> {
    pub upstream: U,
    pub result: Result<U::Answer, NoAnswer<U::Error>>,
    pub held: P,
}

/// Sends a request on a task of the session, so that the request leaving does not cancel it.
///
/// The target acts on what it has received whether or not anybody waits for the answer, and a
/// request that made something (a `Create` makes a shell) must be answered for. The receiver
/// gets the result as long as it is there. When it has gone, the send is given `bound` to end,
/// and then `orphaned` is called with what the request held and the answer, to deal with it.
pub(super) fn forward_detached<U, P, F>(
    tasks: &TaskTracker,
    mut upstream: U,
    request: U::Request,
    held: P,
    bound: Duration,
    orphaned: F,
) -> oneshot::Receiver<Landed<U, P>>
where
    U: Upstream,
    P: Send + 'static,
    F: FnOnce(P, U::Answer) + Send + 'static,
{
    let (mut tx, rx) = oneshot::channel();
    tasks.spawn(async move {
        let result = {
            let send = upstream.send(request);
            tokio::pin!(send);
            tokio::select! {
                result = &mut send => result.map_err(NoAnswer::Failed),
                () = tx.closed() => match tokio::time::timeout(bound, send).await {
                    Ok(result) => result.map_err(NoAnswer::Failed),
                    Err(_) => Err(NoAnswer::TimedOut),
                },
            }
        };
        if let Err(Landed { held, result, .. }) = tx.send(Landed {
            upstream,
            result,
            held,
        }) && let Ok(answer) = result
        {
            orphaned(held, answer);
        }
    });
    rx
}

/// The reason of a request that the client left before it was sent.
/// What is recorded of a request that was sent and whose client left.
const CLIENT_LEFT: &str = "the client left before the answer was delivered";

const REASON_NOT_SENT: &str = "the client left before the request was sent";

/// What a guard that was dropped armed tells about its request.
#[derive(Debug, PartialEq, Eq)]
enum Closing {
    /// The target did not get the request, or gave no usable answer
    NotForwarded(&'static str),
    /// The request was sent and no answer was delivered: the client left, the session ended, or
    /// the target did not answer. `why` says which when something said so.
    Sent { why: Option<&'static str> },
}

/// The reasons that only apply to a request that was already on the wire (the request
/// handler gives these words).
const REASON_NO_ANSWER: &str = "the target did not answer";
const REASON_SESSION_ENDED: &str = "the session ended before the target answered";
/// A `Receive` that waits on the target is ended because the client's `Disconnect` of its
/// shell was refused (see `crate::pending_receives`).
pub(super) const REASON_SHELL_DISCONNECTED: &str =
    "the shell was disconnected before the target answered";

fn closing(reason: Option<&'static str>, sent: bool) -> Closing {
    match (reason, sent) {
        // the target may have acted on a request that was sent, whatever came of the answer
        (None, true) => Closing::Sent { why: None },
        (
            Some(why @ (REASON_NO_ANSWER | REASON_SESSION_ENDED | REASON_SHELL_DISCONNECTED)),
            true,
        ) => Closing::Sent { why: Some(why) },
        (Some(reason), _) => Closing::NotForwarded(reason),
        (None, false) => Closing::NotForwarded(REASON_NOT_SENT),
    }
}

impl ForwardGuard {
    pub fn new(
        session: &Arc<WinRmTargetSession>,
        services: &Services,
        closed: &CancellationToken,
        info: &RequestInfo,
        request_xml: &Bytes,
    ) -> Self {
        Self {
            session: session.clone(),
            services: services.clone(),
            closed: closed.clone(),
            info: info.clone(),
            request_xml: request_xml.clone(),
            reason: None,
            sent: false,
            armed: true,
        }
    }

    /// Says why the request is not going on, for the return that follows.
    pub const fn fails(&mut self, reason: &'static str) {
        self.reason = Some(reason);
    }

    /// The request is about to be sent: the target may act on it from here on.
    pub const fn sending(&mut self) {
        self.sent = true;
    }

    /// The request is answered here and leaves no row of its own: used only for a request that is
    /// never audited when it is forwarded either (a bare `End`).
    pub const fn answered_quietly(&mut self) {
        self.armed = false;
    }

    /// The relay answers for the request from here on.
    pub const fn handed_over(&mut self) {
        self.armed = false;
    }
}

impl Drop for ForwardGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let session = self.session.clone();
        let services = self.services.clone();
        let closed = self.closed.clone();
        let info = self.info.clone();
        let request_xml = self.request_xml.clone();
        let closing = closing(self.reason, self.sent);
        self.session.tasks.spawn(async move {
            let fault = match closing {
                Closing::NotForwarded(reason) => {
                    let refusal = Refusal {
                        kind: RefusalKind::NotForwarded,
                        status: 502,
                        reason,
                    };
                    let observed = info.clone();
                    // an observer that cannot be used is reported by the request that finds it so
                    let _ = session
                        .observer
                        .with(move |observer| {
                            observer.on_request_not_forwarded(&observed, &refusal)
                        })
                        .await;
                    format!("warpgate: request not forwarded: {reason}")
                }
                Closing::Sent { why } => {
                    let observed = info.clone();
                    let _ = session
                        .observer
                        .with(move |observer| observer.on_client_left(&observed))
                        .await;
                    match why {
                        Some(why) => {
                            format!("warpgate: the request was sent and has no answer: {why}")
                        }
                        None => format!("warpgate: {CLIENT_LEFT}"),
                    }
                }
            };
            let exchange = Exchange {
                time: Some(time::OffsetDateTime::now_utc()),
                action: info.action,
                resource_uri: info.resource_uri,
                shell_id: info.shell_id,
                command_id: info.command_id,
                request_xml,
                fault: Some(fault),
                ..Exchange::default()
            };
            // a failed recording ends the session, as for every exchange
            let _ = record_exchange(&services, &session, &closed, exchange).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// A target that answers after `delay` and counts what it was sent.
    struct Slow {
        delay: Duration,
        sent: Arc<AtomicUsize>,
    }

    impl Upstream for Slow {
        type Request = ();
        type Answer = &'static str;
        type Error = ();

        async fn send(&mut self, _: ()) -> Result<&'static str, ()> {
            self.sent.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(self.delay).await;
            Ok("answer")
        }
    }

    fn slow(delay: u64) -> (Slow, Arc<AtomicUsize>) {
        let sent = Arc::new(AtomicUsize::new(0));
        (
            Slow {
                delay: Duration::from_secs(delay),
                sent: sent.clone(),
            },
            sent,
        )
    }

    #[tokio::test(start_paused = true)]
    async fn a_waiting_request_is_handed_the_answer() {
        let tasks = TaskTracker::new();
        let (upstream, _) = slow(2);
        let rx = forward_detached(&tasks, upstream, (), 7, Duration::from_secs(60), |_, _| {
            panic!("somebody is waiting")
        });
        let landed = rx.await.unwrap();
        assert_eq!(landed.held, 7);
        assert_eq!(landed.result.ok(), Some("answer"));
    }

    #[tokio::test(start_paused = true)]
    async fn the_answer_of_a_request_that_left_is_dealt_with() {
        let tasks = TaskTracker::new();
        let (upstream, sent) = slow(10);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let rx = forward_detached(&tasks, upstream, (), 7, Duration::from_secs(60), {
            let seen = seen.clone();
            move |held, answer| seen.lock().unwrap().push((held, answer))
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        // the client leaves while the target is still working
        drop(rx);
        tasks.close();
        tasks.wait().await;
        assert_eq!(sent.load(Ordering::SeqCst), 1);
        assert_eq!(*seen.lock().unwrap(), vec![(7, "answer")]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_target_that_never_answers_a_request_that_left_is_given_up_on() {
        let tasks = TaskTracker::new();
        let (upstream, sent) = slow(3600);
        let dealt_with = Arc::new(AtomicUsize::new(0));
        let began = tokio::time::Instant::now();
        let rx = forward_detached(&tasks, upstream, (), (), Duration::from_secs(60), {
            let dealt_with = dealt_with.clone();
            move |(), _| {
                dealt_with.fetch_add(1, Ordering::SeqCst);
            }
        });
        drop(rx);
        tasks.close();
        tasks.wait().await;
        assert_eq!(sent.load(Ordering::SeqCst), 1);
        // the send was cut at the bound, not waited out, and nothing was dealt with
        assert!(
            began.elapsed() < Duration::from_secs(120),
            "{:?}",
            began.elapsed()
        );
        assert_eq!(dealt_with.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_request_the_client_left_is_closed_by_whether_it_was_sent() {
        assert_eq!(closing(None, true), Closing::Sent { why: None });
        assert_eq!(closing(None, false), Closing::NotForwarded(REASON_NOT_SENT));
        // a request that was sent and got no answer is not one that was not forwarded
        for why in [
            REASON_NO_ANSWER,
            REASON_SESSION_ENDED,
            REASON_SHELL_DISCONNECTED,
        ] {
            assert_eq!(closing(Some(why), true), Closing::Sent { why: Some(why) });
            assert_eq!(closing(Some(why), false), Closing::NotForwarded(why));
        }
        // a reason that says the target acted on nothing stands, sent or not
        assert_eq!(
            closing(Some("the target refused the stored credentials"), true),
            Closing::NotForwarded("the target refused the stored credentials")
        );
    }
}
