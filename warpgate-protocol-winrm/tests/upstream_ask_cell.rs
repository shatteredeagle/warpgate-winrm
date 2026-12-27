//! `UpstreamClient::connect_with_cell` against the Python fake WS-Man server
//! (`tests/winrm_fake_server.py`, see `upstream_fake_server.rs` for how it is started): the
//! password of an ask-at-connect target is read from the cell for every request, and a cell
//! that was wiped sends nothing.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use http_body_util::BodyExt;
use tokio::process::{Child, Command};
use uuid::Uuid;
use warpgate_common::TargetWinRmOptions;
use warpgate_protocol_winrm::client::{UpstreamClient, UpstreamRequest, WinRmClientError};
use warpgate_protocol_winrm::ephemeral::{
    CredentialCell, CredentialKey, EphemeralSecret, EphemeralVault, WipeReason,
};

/// A password with the characters that break naive handling: a colon, quotes, a percent sign,
/// non-ASCII.
const CANARY: &str = "Zq:\"7%gärlic-canary-58123";

struct Fake {
    child: Child,
    port: u16,
    dir: PathBuf,
}

impl Drop for Fake {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Fake {
    async fn start(extra: &[&str]) -> Self {
        let script = PathBuf::from(std::env::var("WINRM_FAKE_SERVER").unwrap_or_else(|_| {
            format!(
                "{}/../tests/winrm_fake_server.py",
                env!("CARGO_MANIFEST_DIR")
            )
        }));
        let python =
            PathBuf::from(std::env::var("WINRM_FAKE_PYTHON").unwrap_or_else(|_| "python3".into()));
        assert!(script.exists(), "the fake WS-Man server does not exist");
        let dir = std::env::temp_dir().join(format!("winrm-fake-ask-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let ready = dir.join("ready");
        let child = Command::new(python)
            .arg("-I")
            .arg(&script)
            .arg("--cert-dir")
            .arg(dir.join("certs"))
            .arg("--log")
            .arg(dir.join("log.jsonl"))
            .arg("--ready-file")
            .arg(&ready)
            .args(extra)
            .stdout(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut fake = Self {
            child,
            port: 0,
            dir,
        };
        for _ in 0..100 {
            if let Ok(text) = std::fs::read_to_string(&ready)
                && let Ok(port) = text.trim().parse()
            {
                fake.port = port;
                return fake;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("fake server did not start");
    }

    /// The fake's certificate, trusted by the options below (a supplied password is never sent
    /// to a certificate nobody checks).
    fn ca(&self) -> String {
        std::fs::read_to_string(self.dir.join("certs/winrm.crt.pem")).unwrap()
    }

    /// An ask-at-connect target on the fake. `username` is empty: the user supplies the account.
    fn options(&self) -> TargetWinRmOptions {
        serde_json::from_value(serde_json::json!({
            "host": "127.0.0.1",
            "port": self.port,
            "username": "",
            "auth": {"kind": "ask_at_connect", "protocol": "basic", "ttl_minutes": 60},
            "tls": {"mode": "preferred", "verify": true, "ca": self.ca()},
        }))
        .unwrap()
    }

    /// The `Authorization` of every request the fake saw, decoded to `account:password`.
    fn credentials_seen(&self) -> Vec<String> {
        let text = std::fs::read_to_string(self.dir.join("log.jsonl")).unwrap_or_default();
        text.lines()
            .filter_map(|line| {
                let entry: serde_json::Value = serde_json::from_str(line).ok()?;
                // header names go out in lower case
                let header = entry["headers"]
                    .as_object()?
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))?
                    .1
                    .as_str()?
                    .to_owned();
                let encoded = header.strip_prefix("Basic ")?;
                let raw = base64::engine::general_purpose::STANDARD
                    .decode(encoded)
                    .ok()?;
                String::from_utf8(raw).ok()
            })
            .collect()
    }
}

fn cell(account: &str, password: &str) -> Arc<CredentialCell> {
    let key = CredentialKey::new(Uuid::new_v4(), Uuid::new_v4());
    EphemeralVault::global()
        .put(
            key,
            account.to_owned(),
            EphemeralSecret::from_string(password.to_owned()),
            Duration::from_secs(3600),
        )
        .unwrap()
        .cell
}

async fn identify(client: &mut UpstreamClient) -> Result<u16, WinRmClientError> {
    let response = client
        .send(UpstreamRequest {
            headers: http::HeaderMap::new(),
            body: Bytes::from_static(b"<x/>"),
        })
        .await?;
    let status = response.status().as_u16();
    let _ = response.into_body().collect().await;
    Ok(status)
}

/// Every event and span of the run, with all its fields, as text.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<String>>);

impl tracing::field::Visit for Captured {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write as _;
        let _ = write!(self.0.lock().unwrap(), " {}={value:?}", field.name());
    }
}

impl tracing::Subscriber for Captured {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, attributes: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        attributes.record(&mut self.clone());
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, values: &tracing::span::Record<'_>) {
        values.record(&mut self.clone());
    }
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        self.0.lock().unwrap().push('\n');
        event.record(&mut self.clone());
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

#[tokio::test]
async fn the_header_is_built_from_the_cell_for_every_request() {
    let fake = Fake::start(&["--password", CANARY]).await;
    let cell = cell("winuser", CANARY);
    let mut client = UpstreamClient::connect_with_cell(&fake.options(), cell.clone(), None)
        .await
        .unwrap();
    for _ in 0..3 {
        // 400 or 200: the fake only answers a request it recognises, but never 401 for a
        // password it was started with
        assert_ne!(identify(&mut client).await.unwrap(), 401);
    }
    let seen = fake.credentials_seen();
    assert_eq!(seen.len(), 3, "{seen:?}");
    assert!(seen.iter().all(|pair| pair == &format!("winuser:{CANARY}")));
    let stats = cell.stats();
    assert_eq!(stats.uses, 3);
    assert_eq!(stats.upstream_connections, 1);
}

#[tokio::test]
async fn a_cell_wiped_between_requests_sends_nothing_and_says_so() {
    let fake = Fake::start(&["--password", CANARY]).await;
    let cell = cell("winuser", CANARY);
    let mut client = UpstreamClient::connect_with_cell(&fake.options(), cell.clone(), None)
        .await
        .unwrap();
    assert_ne!(identify(&mut client).await.unwrap(), 401);
    cell.wipe(WipeReason::Explicit);
    let error = identify(&mut client).await.unwrap_err();
    assert!(matches!(error, WinRmClientError::NoCredential), "{error}");
    assert_eq!(
        fake.credentials_seen().len(),
        1,
        "no request reached the target"
    );
    // and no new connection is made with it
    let again = UpstreamClient::connect_with_cell(&fake.options(), cell, None).await;
    assert!(matches!(again, Err(WinRmClientError::NoCredential)));
}

#[tokio::test]
async fn a_target_that_does_not_ask_cannot_be_dialled_with_a_cell() {
    let fake = Fake::start(&[]).await;
    let mut options = fake.options();
    options.auth = serde_json::from_value(
        serde_json::json!({"kind": "basic", "password": "fake-winrm-password"}),
    )
    .unwrap();
    let result = UpstreamClient::connect_with_cell(&options, cell("winuser", "x"), None).await;
    assert!(result.is_err());
}

#[tokio::test]
async fn the_password_is_nowhere_in_output_errors_or_debug() {
    let output = Captured::default();
    let _guard = tracing::subscriber::set_default(output.clone());

    let fake = Fake::start(&["--password", "something else"]).await;
    let cell = cell("winuser", CANARY);
    let mut client = UpstreamClient::connect_with_cell(&fake.options(), cell.clone(), None)
        .await
        .unwrap();
    // the target refuses this password: the answer is passed on as it is
    assert_eq!(identify(&mut client).await.unwrap(), 401);
    let debug_client = format!("{client:?}");
    let debug_cell = format!("{cell:?}");
    cell.mark_rejected();
    let error = identify(&mut client).await.unwrap_err();
    let error_text = format!("{error} {error:?}");

    let logged = output.0.lock().unwrap().clone();
    for (what, text) in [
        ("tracing output", logged.as_str()),
        ("client debug", debug_client.as_str()),
        ("cell debug", debug_cell.as_str()),
        ("error text", error_text.as_str()),
    ] {
        assert!(!text.contains(CANARY), "{what} has the password");
        assert!(!text.contains("gärlic"), "{what} has part of the password");
        // nor the encoded form of the pair
        let encoded = base64::engine::general_purpose::STANDARD.encode(format!("winuser:{CANARY}"));
        assert!(
            !text.contains(&encoded),
            "{what} has the encoded credential"
        );
    }
}

#[tokio::test]
async fn a_lease_serves_the_cleanup_of_a_session_after_the_wipe_was_requested() {
    let fake = Fake::start(&["--password", CANARY]).await;
    let cell = cell("winuser", CANARY);
    let lease = cell.lease().unwrap();
    cell.wipe(WipeReason::SessionEnded);
    // the cell serves nothing new, the lease still does
    assert!(matches!(
        UpstreamClient::connect_with_cell(&fake.options(), cell.clone(), None).await,
        Err(WinRmClientError::NoCredential)
    ));
    let mut client = UpstreamClient::connect_with_lease(&fake.options(), lease, None)
        .await
        .unwrap();
    assert_ne!(identify(&mut client).await.unwrap(), 401);
    assert_eq!(fake.credentials_seen(), vec![format!("winuser:{CANARY}")]);
    drop(client);
    // the last lease gone: zeroized
    assert!(cell.with_secret(|_| ()).is_none());
}

#[tokio::test]
async fn the_first_refusal_during_cleanup_stops_it_and_no_shell_gets_the_password_again() {
    use tokio::time::Instant;
    use warpgate_common::{TargetId, UserId};
    use warpgate_protocol_winrm::cleanup::{CleanupOutcome, close_shells};
    use warpgate_protocol_winrm::shells::AttachedShell;

    // the target refuses this password
    let fake = Fake::start(&["--password", "something else"]).await;
    let cell = cell("winuser", CANARY);
    let lease = cell.lease().unwrap();
    let mut client = UpstreamClient::connect_with_lease(&fake.options(), lease, None)
        .await
        .unwrap();
    let shell = |id: &str| AttachedShell {
        user: UserId(Uuid::new_v4()),
        target: TargetId(Uuid::new_v4()),
        shell_id: id.to_owned(),
        resource_uri: None,
        client_session_id: None,
        commands: vec!["CMD-1".into()],
        needs_credential: true,
    };
    let shells = [shell("S1"), shell("S2"), shell("S3")];
    let outcomes = close_shells(
        &mut client,
        "https://127.0.0.1/wsman",
        &shells,
        Instant::now() + Duration::from_secs(30),
    )
    .await;
    // nothing is retried with a refused password: all shells are impossible, none asked again
    assert!(
        outcomes
            .iter()
            .all(|outcome| *outcome == CleanupOutcome::Impossible),
        "{outcomes:?}"
    );
    assert_eq!(
        fake.credentials_seen().len(),
        1,
        "only the first request reached the target"
    );
    assert!(cell.is_rejected());
    assert_eq!(cell.stats().refusals, 1);
    // a later sweeper cannot take a lease on a refused cell
    assert!(cell.lease().is_none());
}
