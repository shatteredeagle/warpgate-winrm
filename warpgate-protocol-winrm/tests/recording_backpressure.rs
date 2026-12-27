//! The exchange recorder writes through the core writer and waits for it: nothing is dropped
//! when exchanges arrive faster than the writer takes them (the private 256 item queue used to
//! drop them), and a recording that cannot be written is reported, not hidden.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use sea_orm::ActiveValue::Set;
use sea_orm::{ActiveModelTrait, Database, IntoActiveModel};
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::{GlobalParams, NodeId, TargetId, TargetSessionId, UserSessionId};
use warpgate_core::recordings::SessionRecordings;
use warpgate_db_entities::Parameters::{self, ConfigMigrationValues, set_config_migration_values};
use warpgate_db_migrations::migrate_database;
use warpgate_protocol_winrm::recording::{Exchange, WinRmRecorder};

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

fn exchange(n: usize) -> Exchange {
    Exchange {
        action: Some(format!("action-{n}")),
        request_xml: format!("<req n=\"{n}\"/>").into(),
        response: vec![vec![b'r'; 512].into()],
        http_status: Some(200),
        ..Exchange::default()
    }
}

fn recorded_lines(root: &std::path::Path) -> usize {
    fn walk(dir: &std::path::Path, out: &mut usize) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.file_name().is_some_and(|name| name == "data.ndjson") {
                *out += std::fs::read_to_string(&path).unwrap().lines().count();
            }
        }
    }
    let mut lines = 0;
    walk(root, &mut lines);
    lines
}

#[tokio::test]
async fn a_burst_far_over_the_old_queue_is_recorded_in_full() {
    let h = harness().await;
    let recorder = WinRmRecorder::start(&h.recordings, &h.session_id)
        .await
        .unwrap()
        .unwrap();
    let recorder = std::sync::Arc::new(recorder);
    // 3000 exchanges from 50 concurrent tasks, 12 times the old queue
    let mut tasks = vec![];
    for task in 0..50 {
        let recorder = recorder.clone();
        tasks.push(tokio::spawn(async move {
            for n in 0..60 {
                recorder.record(exchange(task * 100 + n)).await.unwrap();
            }
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    drop(recorder);
    h.recordings.shutdown().await;
    assert_eq!(recorded_lines(h.root.path()), 3000);
}

#[tokio::test]
async fn a_recording_that_can_no_longer_be_written_is_reported_to_the_caller() {
    let h = harness().await;
    let recorder = WinRmRecorder::start(&h.recordings, &h.session_id)
        .await
        .unwrap()
        .unwrap();
    recorder.record(exchange(0)).await.unwrap();
    // the storage side ends (shutdown makes every writer finish)
    h.recordings.shutdown().await;
    let mut failed = false;
    for n in 1..2000 {
        if recorder.record(exchange(n)).await.is_err() {
            failed = true;
            break;
        }
    }
    assert!(
        failed,
        "writes after the writer has ended must fail, not vanish"
    );
}

/// `record_winrm_bodies` off keeps the metadata of every exchange (nothing is dropped, the
/// writer is still waited for) but not the bodies, and a failed write still reports.
#[tokio::test]
async fn bodies_off_still_records_every_exchange_without_bodies() {
    let h = harness().await;
    let recorder = WinRmRecorder::start(&h.recordings, &h.session_id)
        .await
        .unwrap()
        .unwrap();
    recorder.set_record_bodies(false);
    for n in 0..1500 {
        recorder.record(exchange(n)).await.unwrap();
    }
    h.recordings.shutdown().await;
    assert_eq!(recorded_lines(h.root.path()), 1500);
    let mut failed = false;
    for n in 0..2000 {
        if recorder.record(exchange(n)).await.is_err() {
            failed = true;
            break;
        }
    }
    assert!(failed, "a write after the writer ended must still fail");
    fn contents(dir: &std::path::Path, out: &mut String) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                contents(&path, out);
            } else if path.file_name().is_some_and(|name| name == "data.ndjson") {
                out.push_str(&std::fs::read_to_string(&path).unwrap());
            }
        }
    }
    let mut text = String::new();
    contents(h.root.path(), &mut text);
    assert!(text.contains("action-7"), "metadata is kept");
    assert!(!text.contains("<req n="), "request bodies are not");
}
