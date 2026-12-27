//! Exchange recording (`RecordingKind::WinRm`): one NDJSON line per exchange
//! plus an index, modelled on the Kubernetes recorder.
//!
//! `data.ndjson` lines are [`WinRmRecordingItem`]; `index.ndjson` lines are
//! [`WinRmIndexEntry`] (the same fields without the bodies, plus the `offset`
//! and `length` of the data line). The session metadata is `{"type":"winrm"}`.
//!
//! Writing goes through the core recording writer and is awaited: when its
//! queue is full the proxy waits (backpressure) rather than dropping exchanges,
//! and a write that fails is reported to the caller, which ends the session
//! (as SSH does).

use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::Result;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::Mutex;
use warpgate_common::TargetSessionId;
use warpgate_core::recordings::{
    NDJsonRecordingWriter, Recorder, RecordingWriterOpener, SessionRecordings,
};
use warpgate_db_entities::Recording::RecordingKind;

use crate::audit_port::ExchangeMeta;

/// Largest response body stored in a recording: the largest answer the relay holds. Bodies
/// above it are cut and flagged as truncated. Request bodies are never cut: the proxy refuses
/// requests above its own limit (at most 4 MiB), so what is recorded is what the target
/// received, and padding cannot push a command out of the recording.
pub const MAX_RECORDED_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Session metadata of a WinRM recording.
#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "type")]
pub enum SessionRecordingMetadata {
    #[serde(rename = "winrm")]
    WinRm,
}

/// Session metadata of the terminal recording of one PowerShell shell
/// (`RecordingKind::Terminal`; the exchanges of the same session are in the
/// `winrm` recording).
#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "type")]
pub enum TerminalRecordingMetadata {
    #[serde(rename = "winrm-powershell")]
    PowerShell {
        shell_id: String,
        resource_uri: String,
        /// The recording does not start where the shell does: another node (or an
        /// earlier run of this one) saw its beginning
        partial: bool,
    },
}

/// A data line.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct WinRmRecordingItem {
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    pub action: Option<String>,
    pub resource_uri: Option<String>,
    pub shell_id: Option<String>,
    pub command_id: Option<String>,
    pub http_status: Option<u16>,
    pub fault: Option<String>,
    pub request_xml: String,
    #[serde(default)]
    pub request_truncated: bool,
    pub response_xml: String,
    #[serde(default)]
    pub response_truncated: bool,
    /// The Keepalive documents of the target that were forwarded ahead of the
    /// answer, as it sent them
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_keepalive_xml: Option<String>,
    #[serde(flatten)]
    pub answer: AnswerFacts,
}

/// What the relay and the audit know about an answer besides its bytes. The
/// data line and the index line both carry it.
#[derive(Serialize, Deserialize, Debug, Default, Clone, PartialEq, Eq)]
pub struct AnswerFacts {
    /// The position of the answer's audit in its session
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub audit_seq: u64,
    /// The `MessageID` of the audited answer this one repeats
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay_of: Option<String>,
    /// The `MaxEnvelopeSize` the request was forwarded with, when it was lowered
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forwarded_max_envelope_size: Option<u32>,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub keepalives_forwarded: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub keepalives_dropped: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub ring_dropped: u32,
    /// Every stream of the answer reached the terminal recording
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub terminal_covered: bool,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub operation_timeout_faults: u32,
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde skip_serializing_if passes a reference"
)]
const fn is_zero_u32(value: &u32) -> bool {
    *value == 0
}

#[allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde skip_serializing_if passes a reference"
)]
const fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

impl From<&ExchangeMeta> for AnswerFacts {
    fn from(meta: &ExchangeMeta) -> Self {
        Self {
            audit_seq: meta.audit_seq,
            replay_of: meta.replay_of.clone(),
            forwarded_max_envelope_size: meta.forwarded_max_envelope_size,
            keepalives_forwarded: meta.keepalives_forwarded,
            keepalives_dropped: meta.keepalives_dropped,
            ring_dropped: meta.ring_dropped,
            terminal_covered: meta.terminal_covered,
            operation_timeout_faults: meta.operation_timeout_faults,
        }
    }
}

/// An index line.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct WinRmIndexEntry {
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    pub action: Option<String>,
    pub resource_uri: Option<String>,
    pub shell_id: Option<String>,
    pub command_id: Option<String>,
    pub http_status: Option<u16>,
    pub fault: Option<String>,
    pub offset: u64,
    pub length: usize,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub response_truncated: bool,
    #[serde(flatten)]
    pub answer: AnswerFacts,
}

/// Text of `bytes` cut to `cap` bytes at a character boundary, and whether
/// it was cut. Invalid UTF-8 is replaced.
pub fn cap_body(bytes: &[u8], cap: usize) -> (String, bool) {
    let truncated = bytes.len() > cap;
    let mut text = String::from_utf8_lossy(bytes.get(..cap).unwrap_or(bytes)).into_owned();
    if truncated {
        // a cut multi-byte character became U+FFFD at the end
        while text.ends_with('\u{FFFD}') {
            text.pop();
        }
    }
    (text, truncated)
}

/// One exchange as the relay hands it over: the response is the chunks that were
/// held, so that the recording makes no copy of them before it writes.
#[derive(Debug, Clone, Default)]
pub struct Exchange {
    pub time: Option<OffsetDateTime>,
    pub action: Option<String>,
    pub resource_uri: Option<String>,
    pub shell_id: Option<String>,
    pub command_id: Option<String>,
    pub request_xml: Bytes,
    /// The answer's chunks, in order
    pub response: Vec<Bytes>,
    pub http_status: Option<u16>,
    /// Fault code and subcode, if the response was a fault.
    pub fault: Option<String>,
    pub meta: ExchangeMeta,
    /// The documents of the target's Keepalives that were forwarded ahead of
    /// the answer, each as sent
    pub keepalive_documents: Vec<Bytes>,
}

impl Exchange {
    fn facts(&self) -> AnswerFacts {
        AnswerFacts::from(&self.meta)
    }

    fn into_item(self, bodies: bool) -> WinRmRecordingItem {
        let answer = self.facts();
        let time = self.time.unwrap_or_else(OffsetDateTime::now_utc);
        let (request_xml, response_xml, response_truncated, keepalives) = if bodies {
            let (response_xml, truncated) = chunks_text(&self.response, MAX_RECORDED_BODY_BYTES);
            let keepalives = (!self.keepalive_documents.is_empty())
                .then(|| chunks_text(&self.keepalive_documents, usize::MAX).0);
            (
                String::from_utf8_lossy(&self.request_xml).into_owned(),
                response_xml,
                truncated,
                keepalives,
            )
        } else {
            (String::new(), String::new(), false, None)
        };
        WinRmRecordingItem {
            time,
            action: self.action,
            resource_uri: self.resource_uri,
            shell_id: self.shell_id,
            command_id: self.command_id,
            http_status: self.http_status,
            fault: self.fault,
            request_xml,
            request_truncated: false,
            response_xml,
            response_truncated,
            response_keepalive_xml: keepalives,
            answer,
        }
    }
}

/// Text of `chunks` cut to `cap` bytes at a character boundary, and whether it
/// was cut. Invalid UTF-8 is replaced.
fn chunks_text(chunks: &[Bytes], cap: usize) -> (String, bool) {
    let total: usize = chunks.iter().map(Bytes::len).sum();
    let take = total.min(cap);
    let mut bytes = Vec::with_capacity(take);
    for chunk in chunks {
        let room = take - bytes.len();
        if room == 0 {
            break;
        }
        bytes.extend_from_slice(chunk.get(..room.min(chunk.len())).unwrap_or_default());
    }
    if total <= cap {
        return match String::from_utf8(bytes) {
            Ok(text) => (text, false),
            Err(error) => (
                String::from_utf8_lossy(error.as_bytes()).into_owned(),
                false,
            ),
        };
    }
    let (text, _) = cap_body(&bytes, take);
    (text, true)
}

/// The two NDJSON files of one recording.
struct Writers {
    data: NDJsonRecordingWriter,
    index: NDJsonRecordingWriter,
    next_offset: u64,
}

impl Writers {
    async fn write(&mut self, item: WinRmRecordingItem) -> warpgate_core::recordings::Result<()> {
        let length = self.data.write_json_line(&item).await?;
        // the offset moves with the data line, before the next await: a write that is cancelled
        // between the two lines leaves a line without an index entry, and no later entry
        // pointing short
        let offset = self.next_offset;
        self.next_offset += length as u64;
        self.index
            .write_json_line(&WinRmIndexEntry {
                time: item.time,
                action: item.action,
                resource_uri: item.resource_uri,
                shell_id: item.shell_id,
                command_id: item.command_id,
                http_status: item.http_status,
                fault: item.fault,
                offset,
                length,
                response_truncated: item.response_truncated,
                answer: item.answer,
            })
            .await?;
        Ok(())
    }
}

/// The recorder as the storage layer sees it. [`WinRmRecorder`] wraps it.
pub struct WinRmRecordingWriters(Writers);

impl Recorder for WinRmRecordingWriters {
    fn kind() -> RecordingKind {
        RecordingKind::WinRm
    }

    async fn new(opener: &RecordingWriterOpener) -> warpgate_core::recordings::Result<Self> {
        Ok(Self(Writers {
            data: opener.open_ndjson_data().await?,
            index: opener.open_index().await?,
            next_offset: 0,
        }))
    }
}

/// Writes exchanges through the core recording writer, which blocks when its
/// queue (1024 entries) is full: a slow disk slows the proxy down instead of
/// losing exchanges (SSH records the same way, inline). Dropping the recorder
/// finishes the recording.
pub struct WinRmRecorder {
    writers: Mutex<Writers>,
    /// The global `record_winrm_bodies` parameter, refreshed by the session
    /// before each write. Off keeps the metadata of an exchange only.
    bodies: AtomicBool,
}

impl WinRmRecorder {
    /// `None` when recording is disabled.
    pub async fn start(
        recordings: &SessionRecordings,
        session_id: &TargetSessionId,
    ) -> Result<Option<Self>> {
        let Some(WinRmRecordingWriters(writers)) = recordings
            .start::<WinRmRecordingWriters, _>(session_id, SessionRecordingMetadata::WinRm)
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(Self {
            writers: Mutex::new(writers),
            bodies: AtomicBool::new(true),
        }))
    }

    /// Sets whether request and response bodies are kept (the global
    /// `record_winrm_bodies` parameter).
    pub fn set_record_bodies(&self, on: bool) {
        self.bodies.store(on, Ordering::Relaxed);
    }

    /// Writes one exchange, waiting for room in the writer's queue. Returns once the writer has
    /// taken the line, not once it is stored.
    pub async fn record(&self, exchange: Exchange) -> warpgate_core::recordings::Result<()> {
        let item = exchange.into_item(self.bodies.load(Ordering::Relaxed));
        self.writers.lock().await.write(item).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_terminal_metadata_has_the_agreed_shape() {
        let json = serde_json::to_string(&TerminalRecordingMetadata::PowerShell {
            shell_id: "S".into(),
            resource_uri: "http://schemas.microsoft.com/powershell/Microsoft.PowerShell".into(),
            partial: false,
        })
        .unwrap();
        assert_eq!(
            json,
            r#"{"type":"winrm-powershell","shell_id":"S","resource_uri":"http://schemas.microsoft.com/powershell/Microsoft.PowerShell","partial":false}"#
        );
    }

    #[test]
    fn a_partial_terminal_recording_says_so() {
        let json = serde_json::to_string(&TerminalRecordingMetadata::PowerShell {
            shell_id: "S".into(),
            resource_uri: "uri".into(),
            partial: true,
        })
        .unwrap();
        assert!(json.ends_with(r#""partial":true}"#), "{json}");
    }

    #[test]
    fn metadata_only_items_carry_no_bodies() {
        let item = Exchange {
            action: Some("a".into()),
            resource_uri: Some("r".into()),
            shell_id: Some("S".into()),
            command_id: Some("C".into()),
            request_xml: Bytes::from_static(b"<req>secret</req>"),
            response: vec![Bytes::from_static(b"<resp>secret</resp>")],
            http_status: Some(500),
            fault: Some("f".into()),
            ..Default::default()
        }
        .into_item(false);
        assert!(item.request_xml.is_empty() && item.response_xml.is_empty());
        assert_eq!(item.action.as_deref(), Some("a"));
        assert_eq!(item.resource_uri.as_deref(), Some("r"));
        assert_eq!(item.shell_id.as_deref(), Some("S"));
        assert_eq!(item.command_id.as_deref(), Some("C"));
        assert_eq!(item.http_status, Some(500));
        assert_eq!(item.fault.as_deref(), Some("f"));
    }

    #[test]
    fn short_bodies_are_whole() {
        assert_eq!(cap_body(b"<a/>", 100), ("<a/>".to_owned(), false));
    }

    #[test]
    fn long_bodies_are_cut_on_a_character_boundary() {
        let (text, cut) = cap_body("aé".repeat(10).as_bytes(), 4);
        assert!(cut);
        assert_eq!(text, "aéa");
    }

    #[test]
    fn items_and_index_use_the_agreed_field_names() {
        let item = answer(chunks_of(MAX_RECORDED_BODY_BYTES + 1, 4096), covered()).into_item(true);
        assert!(item.response_truncated && !item.request_truncated);
        let json = serde_json::to_value(&item).unwrap();
        for key in [
            "time",
            "action",
            "resource_uri",
            "shell_id",
            "command_id",
            "http_status",
            "fault",
            "request_xml",
            "response_xml",
            "request_truncated",
            "response_truncated",
        ] {
            assert!(json.get(key).is_some(), "{key}");
        }
        let back: WinRmRecordingItem = serde_json::from_value(json).unwrap();
        assert_eq!(back, item);
        assert_eq!(
            serde_json::to_string(&SessionRecordingMetadata::WinRm).unwrap(),
            r#"{"type":"winrm"}"#
        );
    }

    #[test]
    fn a_request_is_recorded_whole_however_it_is_padded() {
        let mut request = b"<pad>".to_vec();
        request.extend(std::iter::repeat_n(b' ', 3 * MAX_RECORDED_BODY_BYTES));
        request.extend_from_slice(b"net user evil</pad>");
        let item = Exchange {
            request_xml: Bytes::from(request.clone()),
            response: chunks_of(2 * MAX_RECORDED_BODY_BYTES, 64 * 1024),
            meta: covered(),
            ..Exchange::default()
        }
        .into_item(true);
        assert!(!item.request_truncated);
        assert!(item.request_xml.ends_with("net user evil</pad>"));
        assert_eq!(item.request_xml.len(), request.len());
        assert!(item.response_truncated, "responses stay bounded");
    }

    fn answer(response: Vec<Bytes>, meta: ExchangeMeta) -> Exchange {
        Exchange {
            action: Some("a".into()),
            request_xml: Bytes::from_static(b"<req/>"),
            response,
            http_status: Some(200),
            meta,
            ..Exchange::default()
        }
    }

    fn chunks_of(len: usize, size: usize) -> Vec<Bytes> {
        let mut left = len;
        let mut chunks = Vec::new();
        while left > 0 {
            let n = left.min(size);
            chunks.push(Bytes::from(vec![b'x'; n]));
            left -= n;
        }
        chunks
    }

    fn covered() -> ExchangeMeta {
        ExchangeMeta {
            terminal_covered: true,
            ..ExchangeMeta::default()
        }
    }

    #[test]
    fn an_answer_is_recorded_whole_up_to_what_the_relay_holds() {
        // a PowerShell answer that reached the terminal recording, a replay, and an error
        // page are all kept in full: the terminal text is a rendering, not the answer
        for meta in [
            covered(),
            ExchangeMeta {
                replay_of: Some("uuid:1".into()),
                ..ExchangeMeta::default()
            },
            ExchangeMeta::default(),
        ] {
            let item = answer(chunks_of(400_000, 16 * 1024), meta).into_item(true);
            assert_eq!(item.response_xml.len(), 400_000);
            assert!(!item.response_truncated);
        }
        let item = answer(chunks_of(4 << 20, 64 * 1024), covered()).into_item(true);
        assert_eq!(item.response_xml.len(), 4 << 20);
        assert!(!item.response_truncated && item.answer.terminal_covered);
        let item =
            answer(chunks_of((4 << 20) + 1, 64 * 1024), ExchangeMeta::default()).into_item(true);
        assert_eq!(item.response_xml.len(), 4 << 20);
        assert!(item.response_truncated);
    }

    #[test]
    fn a_cut_never_splits_a_character_across_chunks() {
        let text = "é".repeat(MAX_RECORDED_BODY_BYTES);
        let bytes = text.into_bytes();
        let chunks: Vec<Bytes> = bytes.chunks(1001).map(Bytes::copy_from_slice).collect();
        let item = answer(chunks, covered()).into_item(true);
        assert!(item.response_truncated);
        assert!(item.response_xml.chars().all(|c| c == 'é'));
        assert!(item.response_xml.len() <= MAX_RECORDED_BODY_BYTES);
    }

    #[test]
    fn with_bodies_off_the_facts_stay_and_no_body_is_kept() {
        let mut exchange = answer(
            chunks_of(1000, 100),
            ExchangeMeta {
                audit_seq: 9,
                keepalives_forwarded: 2,
                keepalives_dropped: 1,
                terminal_covered: true,
                ..ExchangeMeta::default()
            },
        );
        exchange.keepalive_documents =
            vec![Bytes::from_static(b"<ka/>"), Bytes::from_static(b"<ka/>")];
        let item = exchange.into_item(false);
        assert!(item.request_xml.is_empty() && item.response_xml.is_empty());
        assert_eq!(item.response_keepalive_xml, None);
        assert!(item.answer.terminal_covered);
        assert_eq!(
            (
                item.answer.audit_seq,
                item.answer.keepalives_forwarded,
                item.answer.keepalives_dropped
            ),
            (9, 2, 1)
        );
    }

    #[test]
    fn every_forwarded_keepalive_document_is_recorded_outside_the_response_cap() {
        let mut exchange = answer(chunks_of(300 * 1024, 4096), covered());
        exchange.keepalive_documents = (0..5)
            .map(|n| Bytes::from(format!("<ka n=\"{n}\"/>")))
            .collect();
        let item = exchange.into_item(true);
        let kept = item.response_keepalive_xml.unwrap();
        for n in 0..5 {
            assert!(kept.contains(&format!("<ka n=\"{n}\"/>")));
        }
    }

    #[test]
    fn the_answer_facts_are_in_the_data_line_and_in_the_index_line() {
        let item = answer(
            chunks_of(10, 10),
            ExchangeMeta {
                audit_seq: 3,
                replay_of: Some("m".into()),
                forwarded_max_envelope_size: Some(3_932_160),
                keepalives_forwarded: 1,
                keepalives_dropped: 2,
                ring_dropped: 4,
                terminal_covered: true,
                operation_timeout_faults: 1,
            },
        )
        .into_item(true);
        let json = serde_json::to_value(&item).unwrap();
        for key in [
            "audit_seq",
            "replay_of",
            "forwarded_max_envelope_size",
            "keepalives_forwarded",
            "keepalives_dropped",
            "ring_dropped",
            "terminal_covered",
            "operation_timeout_faults",
        ] {
            assert!(json.get(key).is_some(), "{key}");
        }
        let back: WinRmRecordingItem = serde_json::from_value(json).unwrap();
        assert_eq!(back, item);
        // an answer that has none of them carries none of the keys
        let plain =
            serde_json::to_value(answer(chunks_of(1, 1), ExchangeMeta::default()).into_item(true))
                .unwrap();
        assert!(plain.get("audit_seq").is_none() && plain.get("terminal_covered").is_none());
        // lines written before the facts existed still read
        let old = r#"{"time":"2026-01-01T00:00:00Z","action":null,"resource_uri":null,"shell_id":null,"command_id":null,"http_status":200,"fault":null,"request_xml":"","response_xml":""}"#;
        let line: WinRmRecordingItem = serde_json::from_str(old).unwrap();
        assert_eq!(line.answer, AnswerFacts::default());
    }
}
