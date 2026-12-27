//! What the relay needs of the session's recording.

use std::future::Future;

use bytes::Bytes;

use super::hold::HeldBody;
use super::keepalive::KeepaliveLog;
use crate::audit::RequestInfo;
use crate::audit_port::ExchangeMeta;
pub use crate::correlator::RecordingFailed;
use crate::recording::Exchange;

/// The recording of a session, as the commit phase writes it.
pub trait RecordPort: Send + Sync {
    /// Waits for the terminal writes that other connections of the session have
    /// started (they share one recorder), so that the terminal rows of an
    /// earlier answer come before this one's.
    fn flush_terminals(&self) -> impl Future<Output = Result<(), RecordingFailed>> + Send;

    /// Writes the exchange. Returns when the writer has taken it: the line is queued, not yet
    /// stored.
    fn record(
        &self,
        exchange: Exchange,
    ) -> impl Future<Output = Result<(), RecordingFailed>> + Send;
}

/// What the exchange of an answer is made of besides what the audit says.
pub struct ExchangeParts<'a> {
    pub info: &'a RequestInfo,
    pub request_xml: &'a Bytes,
    pub status: u16,
    pub held: &'a HeldBody,
    pub keepalives: &'a KeepaliveLog,
    /// The `MaxEnvelopeSize` the request was forwarded with, when it was lowered
    pub forwarded_max_envelope_size: Option<u32>,
    /// A note on why the answer was not released, for a refusal
    pub fault: Option<String>,
}

/// The exchange to record for an answer: the held chunks are shared, not
/// copied. `meta` is what the audit returned, or its default when the answer was
/// refused before it ran; the Keepalive counts are the relay's own.
pub fn answer_exchange(parts: &ExchangeParts<'_>, mut meta: ExchangeMeta) -> Exchange {
    meta.keepalives_forwarded = parts.keepalives.forwarded();
    meta.keepalives_dropped = parts.keepalives.dropped();
    meta.forwarded_max_envelope_size = parts.forwarded_max_envelope_size;
    Exchange {
        time: Some(time::OffsetDateTime::now_utc()),
        action: parts.info.action.clone(),
        resource_uri: parts.info.resource_uri.clone(),
        shell_id: parts.info.shell_id.clone(),
        command_id: parts.info.command_id.clone(),
        request_xml: parts.request_xml.clone(),
        response: parts.held.clone_chunks(),
        http_status: Some(parts.status),
        fault: parts.fault.clone(),
        meta,
        keepalive_documents: parts.keepalives.documents().to_vec(),
    }
}
