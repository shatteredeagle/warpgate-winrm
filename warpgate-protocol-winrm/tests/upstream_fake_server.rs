//! `UpstreamClient`, the observer and the relay's way of auditing against the Python fake WS-Man
//! server (`tests/winrm_fake_server.py`).
//!
//! The server is started as a subprocess with `python3` from `PATH`, which has
//! to import `cryptography`. Set `WINRM_FAKE_PYTHON` to another interpreter
//! and `WINRM_FAKE_SERVER` to another copy of the script. The tests fail, with
//! the reason, when the interpreter or the script is missing.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::BodyExt;
use tokio::process::{Child, Command};
use uuid::Uuid;
use warpgate_common::{TargetId, TargetWinRmOptions, UserId};
use warpgate_core::logging::WinRmAuditEvent;
use warpgate_protocol_winrm::audit::{
    ExchangeObserver, HttpMeta, ParsedRequest, RequestInfo, ResponseAudit, SessionAuditContext,
};
use warpgate_protocol_winrm::cleanup::{CleanupOutcome, close_over};
use warpgate_protocol_winrm::client::{UpstreamClient, UpstreamRequest, WinRmClientError};
use warpgate_protocol_winrm::shells::ShellRegistry;
use warpgate_protocol_winrm::state::{LocalState, ShellAccess, StatePort};
use warpgate_winrm_soap::{Limits, Operation, parse_envelope};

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
        assert!(
            script.exists(),
            "the fake WS-Man server {} does not exist: set WINRM_FAKE_SERVER",
            script.display()
        );
        let has_cryptography = std::process::Command::new(&python)
            .args(["-c", "import cryptography"])
            .output()
            .is_ok_and(|output| output.status.success());
        assert!(
            has_cryptography,
            "{} cannot import `cryptography`: install it or set WINRM_FAKE_PYTHON to an interpreter that has it",
            python.display()
        );
        let dir = std::env::temp_dir().join(format!("winrm-fake-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let ready = dir.join("ready");
        let child = Command::new(python)
            .arg("-I")
            .arg(&script)
            .args(["--cert-dir"])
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

    fn ca(&self) -> String {
        std::fs::read_to_string(self.dir.join("certs/winrm.crt.pem")).unwrap()
    }

    fn options(&self, tls: serde_json::Value) -> TargetWinRmOptions {
        serde_json::from_value(serde_json::json!({
            "host": "127.0.0.1",
            "port": self.port,
            "username": "winuser",
            "tls": tls,
        }))
        .unwrap()
    }

    async fn client(&self) -> UpstreamClient {
        UpstreamClient::connect_with_password(
            &self.options(serde_json::json!({"mode": "preferred", "verify": false})),
            "fake-winrm-password",
        )
        .await
        .unwrap()
    }
}

const NS: &str = r#"xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell""#;
const CMD: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd";
const PS: &str = "http://schemas.microsoft.com/powershell/Microsoft.PowerShell";
const SHELL: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/";

fn envelope(resource: &str, action: &str, shell: Option<&str>, body: &str) -> String {
    let sel = shell
        .map(|id| {
            format!(
                r#"<w:SelectorSet><w:Selector Name="ShellId">{id}</w:Selector></w:SelectorSet>"#
            )
        })
        .unwrap_or_default();
    format!(
        r#"<s:Envelope {NS}><s:Header><a:To>http://x/wsman</a:To><w:ResourceURI s:mustUnderstand="true">{resource}</w:ResourceURI><a:Action s:mustUnderstand="true">{action}</a:Action><a:MessageID>uuid:{}</a:MessageID><w:OperationTimeout>PT60S</w:OperationTimeout>{sel}</s:Header><s:Body>{body}</s:Body></s:Envelope>"#,
        Uuid::new_v4()
    )
}

fn create_req(resource: &str, body: &str) -> String {
    envelope(
        resource,
        "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create",
        None,
        body,
    )
}

const SHELL_BODY: &str = r#"<rsp:Shell><rsp:InputStreams>stdin</rsp:InputStreams><rsp:OutputStreams>stdout stderr</rsp:OutputStreams></rsp:Shell>"#;

async fn send(client: &mut UpstreamClient, xml: &str) -> (u16, Bytes) {
    let response = client
        .send(UpstreamRequest {
            headers: http::HeaderMap::new(),
            body: Bytes::from(xml.to_owned()),
        })
        .await
        .unwrap();
    let status = response.status().as_u16();
    (
        status,
        response.into_body().collect().await.unwrap().to_bytes(),
    )
}

/// An observer with the shell table it and the state port share, and the events it emitted.
struct Audit {
    observer: ExchangeObserver,
    shells: Arc<ShellRegistry>,
    events: Arc<Mutex<Vec<WinRmAuditEvent>>>,
}

/// Audits a request as the request path does: the shell table says what it knows of the shell
/// the request names, and takes the effects of the request.
fn observe(audit: &mut Audit, xml: &[u8]) -> RequestInfo {
    let parsed = ParsedRequest::parse(Bytes::copy_from_slice(xml));
    let who = audit.observer.owner();
    let access = parsed
        .shell_id()
        .map_or(ShellAccess::UNKNOWN, |id| audit.shells.access(who, id));
    let (info, effects) = audit
        .observer
        .on_request(parsed, &HttpMeta::default(), &access);
    LocalState::new(audit.shells.clone()).enqueue(who, effects);
    info
}

fn observer_with(
    shells: Arc<ShellRegistry>,
    user: UserId,
    target: TargetId,
    session: Uuid,
) -> Audit {
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = events.clone();
    Audit {
        observer: ExchangeObserver::with_sink(
            SessionAuditContext {
                session_id: session,
                user_id: user,
                username: "alice".into(),
                target_id: target,
                target_name: "fake".into(),
                client_ip: None,
            },
            Box::new(move |e| sink.lock().unwrap().push(e)),
        ),
        shells,
        events,
    }
}

fn observer() -> (Audit, Arc<Mutex<Vec<WinRmAuditEvent>>>) {
    let audit = observer_with(
        Arc::new(ShellRegistry::new()),
        UserId(Uuid::new_v4()),
        TargetId(Uuid::new_v4()),
        Uuid::new_v4(),
    );
    let events = audit.events.clone();
    (audit, events)
}

/// One audited round trip: the answer is audited and its effects are stored before the caller
/// has it, as the relay does.
async fn audited(client: &mut UpstreamClient, audit: &mut Audit, xml: &str) -> (u16, Bytes) {
    let info = observe(audit, xml.as_bytes());
    let (status, body) = send(client, xml).await;
    let chunks = [body.clone()];
    let scanned = ResponseAudit::begin(&info, status).scan(&chunks);
    let audited = audit
        .observer
        .audit_answer(scanned, &chunks)
        .expect("the answer can be audited");
    LocalState::new(audit.shells.clone())
        .persist(audit.observer.owner(), audited.effects)
        .await
        .unwrap();
    audit.events.lock().unwrap().extend(audited.after_state);
    (status, body)
}

fn shell_id(body: &[u8]) -> String {
    match parse_envelope(body, &Limits::default()).unwrap().classify() {
        Operation::ShellCreated(c) => c.shell_id.unwrap(),
        other => panic!("not a shell: {other:?}"),
    }
}

#[tokio::test]
async fn identify_and_winrs_lifecycle_with_audit() {
    let fake = Fake::start(&[]).await;
    let mut client = fake.client().await;
    let (mut observer, events) = observer();

    let identify = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd"><s:Header/><s:Body><wsmid:Identify/></s:Body></s:Envelope>"#;
    let (status, body) = audited(&mut client, &mut observer, identify).await;
    assert_eq!(status, 200);
    assert!(matches!(
        parse_envelope(&body, &Limits::default())
            .unwrap()
            .classify(),
        Operation::Identify { response: true }
    ));

    let (_, body) = audited(&mut client, &mut observer, &create_req(CMD, SHELL_BODY)).await;
    let shell = shell_id(&body);

    let command = envelope(
        CMD,
        &format!("{SHELL}Command"),
        Some(&shell),
        r#"<rsp:CommandLine><rsp:Command>echo</rsp:Command><rsp:Arguments>hi there</rsp:Arguments></rsp:CommandLine>"#,
    );
    let (_, body) = audited(&mut client, &mut observer, &command).await;
    let Operation::CommandStarted {
        command_id: Some(cid),
    } = parse_envelope(&body, &Limits::default())
        .unwrap()
        .classify()
    else {
        panic!("no command id")
    };

    let receive = envelope(
        CMD,
        &format!("{SHELL}Receive"),
        Some(&shell),
        &format!(
            r#"<rsp:Receive><rsp:DesiredStream CommandId="{cid}">stdout stderr</rsp:DesiredStream></rsp:Receive>"#
        ),
    );
    let (status, body) = audited(&mut client, &mut observer, &receive).await;
    assert_eq!(status, 200);
    assert!(String::from_utf8_lossy(&body).contains("CommandState/Done"));

    let delete = envelope(
        CMD,
        "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete",
        Some(&shell),
        "",
    );
    let (status, _) = audited(&mut client, &mut observer, &delete).await;
    assert_eq!(status, 200);

    let events = events.lock().unwrap();
    assert!(matches!(
        events.as_slice(),
        [
            WinRmAuditEvent::ShellOpened { shell_id: Some(s), .. },
            WinRmAuditEvent::CommandStarted { kind: "cmd", command, command_id: None, .. },
            WinRmAuditEvent::CommandAccepted { kind: "cmd", .. },
            WinRmAuditEvent::CommandFinished { exit_code: Some(0), .. },
        ] if *s == shell && command == "echo hi there"
    ));
}

#[tokio::test]
async fn psrp_style_create_and_faults() {
    let fake = Fake::start(&[]).await;
    let mut client = fake.client().await;
    let (mut observer, events) = observer();

    let body = r#"<rsp:Shell><creationXml xmlns="http://schemas.microsoft.com/powershell">AAAA</creationXml></rsp:Shell>"#;
    let (status, resp) = audited(&mut client, &mut observer, &create_req(PS, body)).await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&resp));
    let _ = shell_id(&resp);

    // unknown shell: a SOAP fault with HTTP 500
    let receive = envelope(
        CMD,
        &format!("{SHELL}Receive"),
        Some("00000000-0000-0000-0000-000000000000"),
        r#"<rsp:Receive><rsp:DesiredStream CommandId="X">stdout</rsp:DesiredStream></rsp:Receive>"#,
    );
    let (status, _) = audited(&mut client, &mut observer, &receive).await;
    assert_eq!(status, 500);
    let events = events.lock().unwrap();
    assert!(matches!(events[0], WinRmAuditEvent::ShellOpened { .. }));
    assert!(matches!(
        events.last(),
        Some(WinRmAuditEvent::RequestRejected { status: 500, fault: Some(f), .. }) if f.contains("InvalidSelectors")
    ));
}

#[tokio::test]
async fn wrong_password_is_a_401_not_a_client_error() {
    let fake = Fake::start(&[]).await;
    let mut client = UpstreamClient::connect_with_password(
        &fake.options(serde_json::json!({"mode": "preferred", "verify": false})),
        "nope",
    )
    .await
    .unwrap();
    let response = client
        .send(UpstreamRequest {
            headers: http::HeaderMap::new(),
            body: Bytes::from_static(b"<x/>"),
        })
        .await
        .unwrap();
    assert_eq!(response.status(), 401);
    assert!(response.headers().contains_key("www-authenticate"));
    // the connection stays usable for the next request
    let response = client
        .send(UpstreamRequest {
            headers: http::HeaderMap::new(),
            body: Bytes::from_static(b"<x/>"),
        })
        .await
        .unwrap();
    assert_eq!(response.status(), 401);
}

#[tokio::test]
async fn tls_verification_modes() {
    let fake = Fake::start(&[]).await;
    let connect = |tls: serde_json::Value| {
        let options = fake.options(tls);
        async move {
            UpstreamClient::connect_with_password(&options, "fake-winrm-password")
                .await
                .map(|_| ())
        }
    };
    // verify on, self-signed, no custom CA: refused
    let err = connect(serde_json::json!({"mode": "preferred", "verify": true}))
        .await
        .unwrap_err();
    assert!(matches!(err, WinRmClientError::Tls(_)), "{err}");
    // verify off: fine
    connect(serde_json::json!({"mode": "preferred", "verify": false}))
        .await
        .unwrap();
    // verify on with the server's certificate as the custom CA
    connect(serde_json::json!({"mode": "preferred", "verify": true, "ca": fake.ca()}))
        .await
        .unwrap();
    // plain HTTP is refused (the password would travel in clear)
    let err = connect(serde_json::json!({"mode": "disabled", "verify": false}))
        .await
        .unwrap_err();
    assert!(matches!(err, WinRmClientError::PlainHttpRefused));
}

#[tokio::test]
async fn domain_forms_in_basic_credentials() {
    let fake = Fake::start(&["--username", "winuser@EXAMPLE"]).await;
    let mut options = fake.options(serde_json::json!({"mode": "preferred", "verify": false}));
    options.domain = Some("EXAMPLE".into());
    let mut client = UpstreamClient::connect_with_password(&options, "fake-winrm-password")
        .await
        .unwrap();
    let (status, _) = send(&mut client, "<x/>").await;
    assert_ne!(status, 401, "user@domain must be accepted");

    // a DNS domain gives a UPN too
    let fake = Fake::start(&["--username", "winuser@example.test"]).await;
    let mut options = fake.options(serde_json::json!({"mode": "preferred", "verify": false}));
    options.domain = Some("example.test".into());
    let mut client = UpstreamClient::connect_with_password(&options, "fake-winrm-password")
        .await
        .unwrap();
    let (status, _) = send(&mut client, "<x/>").await;
    assert_ne!(status, 401);
}

#[tokio::test]
async fn slow_receive_streams_without_an_early_timeout() {
    let fake = Fake::start(&["--receive-delay", "12"]).await;
    let mut client = fake.client().await;
    let (_, body) = send(&mut client, &create_req(CMD, SHELL_BODY)).await;
    let shell = shell_id(&body);
    let command = envelope(
        CMD,
        &format!("{SHELL}Command"),
        Some(&shell),
        r#"<rsp:CommandLine><rsp:Command>echo</rsp:Command><rsp:Arguments>late</rsp:Arguments></rsp:CommandLine>"#,
    );
    let (_, body) = send(&mut client, &command).await;
    let Operation::CommandStarted {
        command_id: Some(cid),
    } = parse_envelope(&body, &Limits::default())
        .unwrap()
        .classify()
    else {
        panic!()
    };
    let receive = envelope(
        CMD,
        &format!("{SHELL}Receive"),
        Some(&shell),
        &format!(
            r#"<rsp:Receive><rsp:DesiredStream CommandId="{cid}">stdout</rsp:DesiredStream></rsp:Receive>"#
        ),
    );

    let started = Instant::now();
    let response = client
        .send(UpstreamRequest {
            headers: http::HeaderMap::new(),
            body: Bytes::from(receive),
        })
        .await
        .unwrap();
    let all = response.into_body().collect().await.unwrap().to_bytes();
    assert!(
        started.elapsed() >= Duration::from_secs(12),
        "{:?}",
        started.elapsed()
    );
    assert!(String::from_utf8_lossy(&all).contains("CommandState/Done"));
}

// ---- cleanup of the shells of an ended session ----

impl Fake {
    /// (action suffix, shell id, command id) of every request the target logged
    fn logged(&self) -> Vec<(String, String, Option<String>)> {
        let text = std::fs::read_to_string(self.dir.join("log.jsonl")).unwrap_or_default();
        text.lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .filter_map(|entry| {
                let action = entry["action"].as_str()?.rsplit('/').next()?.to_owned();
                let shell = entry["selectors"]["ShellId"].as_str()?.to_owned();
                let command = entry["body"].as_str().and_then(|body| {
                    let at = body.find("Signal CommandId=\"")? + "Signal CommandId=\"".len();
                    Some(body[at..].split('"').next()?.to_owned())
                });
                Some((action, shell, command))
            })
            .collect()
    }
}

fn observer_in(
    shells: &Arc<ShellRegistry>,
    user: UserId,
    target: TargetId,
    session: Uuid,
) -> Audit {
    observer_with(shells.clone(), user, target, session)
}

fn far() -> tokio::time::Instant {
    tokio::time::Instant::now() + Duration::from_secs(30)
}

/// The shells that a killed session had open are signalled and deleted on the
/// target; those another session of the same user uses, and detached ones, are not.
#[tokio::test]
async fn a_killed_sessions_shells_are_closed_on_the_target_and_others_are_not() {
    let fake = Fake::start(&[]).await;
    let shells = Arc::new(ShellRegistry::new());
    let (user, target) = (UserId(Uuid::new_v4()), TargetId(Uuid::new_v4()));
    let (killed, alive) = (Uuid::new_v4(), Uuid::new_v4());
    let mut first = observer_in(&shells, user, target, killed);
    let mut second = observer_in(&shells, user, target, alive);
    let mut client = fake.client().await;

    // the killed session: a cmd shell with a running command, a PowerShell
    // shell, a shell it detached, and a shell that the other session took over
    let (_, body) = audited(&mut client, &mut first, &create_req(CMD, SHELL_BODY)).await;
    let cmd_shell = shell_id(&body);
    let command = envelope(
        CMD,
        &format!("{SHELL}Command"),
        Some(&cmd_shell),
        r#"<rsp:CommandLine><rsp:Command>slowcmd</rsp:Command></rsp:CommandLine>"#,
    );
    let (_, body) = audited(&mut client, &mut first, &command).await;
    let Operation::CommandStarted {
        command_id: Some(command_id),
    } = parse_envelope(&body, &Limits::default())
        .unwrap()
        .classify()
    else {
        panic!("no command id")
    };
    let ps_body = r#"<rsp:Shell><creationXml xmlns="http://schemas.microsoft.com/powershell">AAAA</creationXml></rsp:Shell>"#;
    let (_, body) = audited(&mut client, &mut first, &create_req(PS, ps_body)).await;
    let ps_shell = shell_id(&body);
    let (_, body) = audited(&mut client, &mut first, &create_req(CMD, SHELL_BODY)).await;
    let detached_shell = shell_id(&body);
    let disconnect = envelope(
        CMD,
        "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Disconnect",
        Some(&detached_shell),
        "",
    );
    observe(&mut first, disconnect.as_bytes());
    let (_, body) = audited(&mut client, &mut first, &create_req(CMD, SHELL_BODY)).await;
    let taken_over = shell_id(&body);
    let reconnect = envelope(
        CMD,
        "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Reconnect",
        Some(&taken_over),
        "",
    );
    observe(&mut second, reconnect.as_bytes());

    let attached = shells.take_attached(killed);
    let mut ids: Vec<_> = attached.iter().map(|s| s.shell_id.clone()).collect();
    ids.sort();
    let mut expected = vec![
        cmd_shell.to_ascii_uppercase(),
        ps_shell.to_ascii_uppercase(),
    ];
    expected.sort();
    assert_eq!(ids, expected);
    // the shells are out of the registry whatever follows
    assert!(!shells.is_owner(user, target, &cmd_shell));
    assert!(shells.is_owner(user, target, &detached_shell));
    assert!(shells.is_owner(user, target, &taken_over));

    let options = fake.options(serde_json::json!({"mode": "preferred", "verify": false}));
    let outcomes = close_over(
        UpstreamClient::connect_with_password(&options, "fake-winrm-password"),
        "https://127.0.0.1/wsman",
        &attached,
        far(),
    )
    .await;
    assert!(
        outcomes.iter().all(|o| *o
            == CleanupOutcome::Ok {
                already_gone: false
            }),
        "{outcomes:?}"
    );

    let logged = fake.logged();
    let did = |action: &str, shell: &str| {
        logged
            .iter()
            .any(|(a, s, _)| a == action && s.eq_ignore_ascii_case(shell))
    };
    assert!(did("Delete", &cmd_shell));
    assert!(did("Delete", &ps_shell));
    // the running command was told to terminate first
    let signal = logged
        .iter()
        .position(|(a, s, c)| {
            a == "Signal"
                && s.eq_ignore_ascii_case(&cmd_shell)
                && c.as_deref()
                    .is_some_and(|c| c.eq_ignore_ascii_case(&command_id))
        })
        .expect("no Signal for the running command");
    let delete = logged
        .iter()
        .position(|(a, s, _)| a == "Delete" && s.eq_ignore_ascii_case(&cmd_shell))
        .unwrap();
    assert!(signal < delete);
    // the other session's and the detached shell are untouched
    assert!(!did("Delete", &detached_shell));
    assert!(!did("Delete", &taken_over));
}

#[tokio::test]
async fn cleanup_failures_are_outcomes_not_errors() {
    let fake = Fake::start(&[]).await;
    let shells = Arc::new(ShellRegistry::new());
    let (user, target, session) = (
        UserId(Uuid::new_v4()),
        TargetId(Uuid::new_v4()),
        Uuid::new_v4(),
    );
    let mut observer = observer_in(&shells, user, target, session);
    let mut client = fake.client().await;
    let (_, body) = audited(&mut client, &mut observer, &create_req(CMD, SHELL_BODY)).await;
    let real = shell_id(&body);
    shells.register_in(
        user,
        target,
        "00000000-0000-0000-0000-00000000ABCD",
        Some(session),
        None,
    );
    let attached = shells.take_attached(session);
    assert_eq!(attached.len(), 2);
    let options = fake.options(serde_json::json!({"mode": "preferred", "verify": false}));

    // a password that was rotated since: every shell fails, nothing panics
    let outcomes = close_over(
        UpstreamClient::connect_with_password(&options, "rotated"),
        "https://127.0.0.1/wsman",
        &attached,
        far(),
    )
    .await;
    assert!(
        outcomes
            .iter()
            .all(|o| matches!(o, CleanupOutcome::Failed(reason) if reason.contains("401"))),
        "{outcomes:?}"
    );

    // a shell the target no longer has counts as closed
    let outcomes = close_over(
        UpstreamClient::connect_with_password(&options, "fake-winrm-password"),
        "https://127.0.0.1/wsman",
        &attached,
        far(),
    )
    .await;
    assert!(
        outcomes
            .iter()
            .all(|o| matches!(o, CleanupOutcome::Ok { .. }))
    );
    let ghost = attached
        .iter()
        .position(|s| s.shell_id.ends_with("ABCD"))
        .unwrap();
    assert_eq!(outcomes[ghost], CleanupOutcome::Ok { already_gone: true });
    let _ = real;

    // a deadline that is over: no shell is closed and nothing is sent; whether the time ran out before or while
    // it was asked depends on the clock, so both outcomes count
    let before = fake.logged().len();
    let outcomes = close_over(
        UpstreamClient::connect_with_password(&options, "fake-winrm-password"),
        "https://127.0.0.1/wsman",
        &attached,
        tokio::time::Instant::now(),
    )
    .await;
    assert!(
        outcomes
            .iter()
            .all(|o| matches!(o, CleanupOutcome::Timeout | CleanupOutcome::Unreached)),
        "{outcomes:?}"
    );
    assert_eq!(fake.logged().len(), before);
}

#[tokio::test]
async fn a_target_that_is_down_fails_every_shell() {
    let shells = Arc::new(ShellRegistry::new());
    let (user, target, session) = (
        UserId(Uuid::new_v4()),
        TargetId(Uuid::new_v4()),
        Uuid::new_v4(),
    );
    shells.register_in(user, target, "S1", Some(session), None);
    shells.register_in(user, target, "S2", Some(session), None);
    let attached = shells.take_attached(session);
    // nothing listens on this port
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let options: TargetWinRmOptions = serde_json::from_value(serde_json::json!({
        "host": "127.0.0.1", "port": port, "username": "winuser",
        "tls": {"mode": "preferred", "verify": false},
    }))
    .unwrap();
    let outcomes = close_over(
        UpstreamClient::connect_with_password(&options, "fake-winrm-password"),
        "https://127.0.0.1/wsman",
        &attached,
        far(),
    )
    .await;
    assert_eq!(outcomes.len(), 2);
    assert!(
        outcomes
            .iter()
            .all(|o| matches!(o, CleanupOutcome::NotAsked(_))),
        "{outcomes:?}"
    );
}
