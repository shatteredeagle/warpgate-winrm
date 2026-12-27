//! Writing exchanges to the session's recording.

use tokio_util::sync::CancellationToken;
use warpgate_core::Services;

use crate::correlator::{ObserverCell, RecordingFailed, WinRmTargetSession};
use crate::recording::Exchange;

/// Writes `exchange` to the session's recording and waits for the writer: a slow disk slows the
/// proxy down rather than losing exchanges. If the recording fails, the session ends for that
/// reason (as SSH closes a session that cannot be recorded), not as an administrator's kill.
pub(super) async fn record_exchange(
    services: &Services,
    session: &WinRmTargetSession,
    closed: &CancellationToken,
    exchange: Exchange,
) -> Result<(), RecordingFailed> {
    let result = session.record(&services.recordings, exchange).await;
    recording_outcome(&session.observer, closed, result)
}

/// What a failed recording write means for the session: a recorded session must not go on
/// unrecorded, so the session ends.
pub(super) fn recording_outcome(
    observer: &ObserverCell,
    closed: &CancellationToken,
    result: Result<(), RecordingFailed>,
) -> Result<(), RecordingFailed> {
    if result.is_err() {
        tracing::error!("WinRM session recording failed, closing the session");
        observer.end_for_recording_failure(closed);
    }
    result
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;
    use warpgate_common::{TargetId, UserId};

    use super::*;
    use crate::audit::{ExchangeObserver, SessionAuditContext};
    use crate::session_handle::{EndReason, SessionEnd};

    fn observer() -> ObserverCell {
        ObserverCell::new(ExchangeObserver::new(SessionAuditContext {
            session_id: Uuid::nil(),
            user_id: UserId(Uuid::nil()),
            username: "user".into(),
            target_id: TargetId(Uuid::nil()),
            target_name: "target".into(),
            client_ip: None,
        }))
    }

    #[test]
    fn a_recording_failure_ends_the_session_for_that_reason() {
        let observer = observer();
        let end = SessionEnd::new(CancellationToken::new());
        observer.end_session_on_failure(end.clone());
        assert!(recording_outcome(&observer, end.token(), Ok(())).is_ok());
        assert!(!end.is_ended());
        assert_eq!(
            recording_outcome(&observer, end.token(), Err(RecordingFailed)),
            Err(RecordingFailed)
        );
        assert!(end.is_ended(), "the session ends, as SSH's does");
        assert_eq!(
            end.reason(),
            Some(EndReason::RecordingFailed),
            "and is not taken for an administrator's kill"
        );
    }

    #[test]
    fn a_session_not_open_yet_still_ends() {
        let closed = CancellationToken::new();
        let _ = recording_outcome(&observer(), &closed, Err(RecordingFailed));
        assert!(closed.is_cancelled());
    }
}
