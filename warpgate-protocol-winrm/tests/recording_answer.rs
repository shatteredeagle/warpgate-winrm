//! An answer is recorded from the chunks that were held, with the facts the relay and the audit
//! know about it, and a line of the largest size the relay holds is read back through the index
//! the way the admin recording reader reads it (by the byte range of its index line).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bytes::Bytes;
use sea_orm::ActiveValue::Set;
use sea_orm::{ActiveModelTrait, Database, IntoActiveModel};
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::{GlobalParams, NodeId, TargetId, TargetSessionId, UserSessionId};
use warpgate_core::recordings::SessionRecordings;
use warpgate_db_entities::Parameters::{self, ConfigMigrationValues, set_config_migration_values};
use warpgate_db_migrations::migrate_database;
use warpgate_protocol_winrm::audit_port::ExchangeMeta;
use warpgate_protocol_winrm::recording::{
    Exchange, WinRmIndexEntry, WinRmRecorder, WinRmRecordingItem,
};

struct Harness {
    recordings: SessionRecordings,
    session_id: TargetSessionId,
    root: tempfile::TempDir,
}

async fn harness() -> Harness {
    set_config_migration_values(ConfigMigrationValues::default());
    let db = Database::connect("sqlite::memory:").await.unwrap();
    migrate_database(&db).await.unwrap();
    let root = tempfile::tempdir().unwrap();
    let mut parameters = Parameters::Entity::get(&db)
        .await
        .unwrap()
        .into_active_model();
    parameters.recordings_enable = Set(true);
    parameters.update(&db).await.unwrap();
    let params = GlobalParams::new(root.path().join("warpgate.yaml"), false).unwrap();
    let recordings = SessionRecordings::new(db.clone(), &params, NodeId(Uuid::new_v4()));
    let session_id = TargetSessionId(Uuid::new_v4());
    warpgate_db_entities::TargetSession::ActiveModel {
        id: Set(session_id),
        user_session_id: Set(UserSessionId(Uuid::new_v4())),
        target_snapshot: Set("{}".into()),
        target_id: Set(TargetId(Uuid::new_v4())),
        started: Set(OffsetDateTime::now_utc()),
        ..Default::default()
    }
    .insert(&db)
    .await
    .unwrap();
    Harness {
        recordings,
        session_id,
        root,
    }
}

fn read(root: &std::path::Path, name: &str) -> Vec<u8> {
    fn find(dir: &std::path::Path, name: &str) -> Option<std::path::PathBuf> {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                if let Some(found) = find(&path, name) {
                    return Some(found);
                }
            } else if path.file_name().is_some_and(|n| n == name) {
                return Some(path);
            }
        }
        None
    }
    std::fs::read(find(root, name).unwrap()).unwrap()
}

fn answer(len: usize, meta: ExchangeMeta) -> Exchange {
    // an answer held in 64 KiB chunks
    let mut left = len;
    let mut response = Vec::new();
    while left > 0 {
        let n = left.min(64 * 1024);
        response.push(Bytes::from(vec![b'x'; n]));
        left -= n;
    }
    Exchange {
        action: Some(
            "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/ReceiveResponse".into(),
        ),
        shell_id: Some("S".into()),
        request_xml: Bytes::from_static(b"<req/>"),
        response,
        http_status: Some(200),
        meta,
        keepalive_documents: vec![Bytes::from_static(b"<keepalive/>")],
        ..Exchange::default()
    }
}

#[tokio::test]
async fn a_four_mib_answer_round_trips_through_the_index_range() {
    let h = harness().await;
    let recorder = WinRmRecorder::start(&h.recordings, &h.session_id)
        .await
        .unwrap()
        .unwrap();
    let meta = ExchangeMeta {
        audit_seq: 4,
        keepalives_forwarded: 1,
        keepalives_dropped: 2,
        ..ExchangeMeta::default()
    };
    recorder
        .record(answer(4 * 1024 * 1024, meta))
        .await
        .unwrap();
    recorder
        .record(answer(
            300 * 1024,
            ExchangeMeta {
                terminal_covered: true,
                ..ExchangeMeta::default()
            },
        ))
        .await
        .unwrap();
    drop(recorder);
    h.recordings.shutdown().await;

    let data = read(h.root.path(), "data.ndjson");
    let index: Vec<WinRmIndexEntry> = String::from_utf8(read(h.root.path(), "index.ndjson"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(index.len(), 2);
    // the first line, about 4 MiB, by the range its index line names
    let first = &index[0];
    assert!(first.length > 4 * 1024 * 1024 && first.length < 9 * 1024 * 1024);
    let offset = usize::try_from(first.offset).unwrap();
    let line = &data[offset..offset + first.length];
    assert_eq!(line.last(), Some(&b'\n'));
    let item: WinRmRecordingItem = serde_json::from_slice(line).unwrap();
    assert_eq!(item.response_xml.len(), 4 * 1024 * 1024);
    assert!(
        !item.response_truncated,
        "an answer nothing else records is kept whole"
    );
    assert_eq!(item.response_keepalive_xml.as_deref(), Some("<keepalive/>"));
    assert_eq!(
        (
            item.answer.audit_seq,
            item.answer.keepalives_forwarded,
            item.answer.keepalives_dropped
        ),
        (4, 1, 2)
    );
    assert_eq!(
        first.answer, item.answer,
        "the index carries the same facts"
    );

    // one that reached the terminal recording is kept whole as well
    let second = &index[1];
    let offset = usize::try_from(second.offset).unwrap();
    let item: WinRmRecordingItem =
        serde_json::from_slice(&data[offset..offset + second.length]).unwrap();
    assert_eq!(item.response_xml.len(), 300 * 1024);
    assert!(!item.response_truncated && !second.response_truncated);
    assert!(item.answer.terminal_covered);
}

#[tokio::test]
async fn with_bodies_off_an_answer_keeps_its_facts_and_no_bytes() {
    let h = harness().await;
    let recorder = WinRmRecorder::start(&h.recordings, &h.session_id)
        .await
        .unwrap()
        .unwrap();
    recorder.set_record_bodies(false);
    recorder
        .record(answer(
            1000,
            ExchangeMeta {
                audit_seq: 9,
                terminal_covered: true,
                keepalives_forwarded: 3,
                ..ExchangeMeta::default()
            },
        ))
        .await
        .unwrap();
    drop(recorder);
    h.recordings.shutdown().await;
    let text = String::from_utf8(read(h.root.path(), "data.ndjson")).unwrap();
    let item: WinRmRecordingItem = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    assert!(item.request_xml.is_empty() && item.response_xml.is_empty());
    assert_eq!(item.response_keepalive_xml, None);
    assert!(item.answer.terminal_covered);
    assert_eq!(
        (item.answer.audit_seq, item.answer.keepalives_forwarded),
        (9, 3)
    );
}
