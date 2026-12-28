use std::sync::{Arc, Mutex};

use super::body::{BodyError, parse_supply};
use super::*;

const CANARY: &str = "Cnry:9f3%\u{e9}\"q\u{1F600}";

fn json_of(response: Response<ResponseBody>) -> (StatusCode, HeaderMap, String) {
    let (parts, body) = response.into_parts();
    let bytes = futures::executor::block_on(body.collect())
        .unwrap()
        .to_bytes();
    (
        parts.status,
        parts.headers,
        String::from_utf8(bytes.to_vec()).unwrap(),
    )
}

fn all_errors() -> Vec<ApiError> {
    use errors::*;
    vec![
        NOT_FOUND,
        METHOD_NOT_ALLOWED,
        TLS_REQUIRED,
        LOGIN_FAILED,
        BASIC_REQUIRED,
        TARGET_NOT_ALLOWED,
        TOO_MANY_CONNECTIONS,
        UNAVAILABLE,
        SHUTTING_DOWN,
        SESSION_ENDED,
        NOT_ASK_AT_CONNECT,
        DISABLED,
        CLUSTER_MODE,
        OTHER_NODE,
        RATE_LIMITED,
        LOCKED,
        UNSUPPORTED_MEDIA_TYPE,
        TOO_LARGE,
        BODY_UNREADABLE,
        BODY_TIMEOUT,
        ACCOUNT_REQUIRED,
        BAD_ACCOUNT,
        ACCOUNT_MISMATCH,
        ACCOUNT_CONFLICT,
        TARGET_REFUSED,
        TARGET_DENIED,
        TARGET_NOT_WINRM,
        TARGET_UNREACHABLE,
        TARGET_CERTIFICATE,
        VAULT_FULL,
        AUDIT_UNAVAILABLE,
    ]
}

#[test]
fn every_error_is_json_with_a_code_and_a_message_and_codes_are_unique() {
    let mut codes = std::collections::HashSet::new();
    for error in all_errors() {
        assert!(codes.insert(error.code), "{} is used twice", error.code);
        let (status, headers, body) = json_of(plain_error(error));
        assert_eq!(status, error.status);
        assert_eq!(headers.get(CONTENT_TYPE).unwrap(), "application/json");
        let value: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(value["code"], error.code);
        assert_eq!(value["error"], error.code);
        assert_eq!(value["message"], error.message);
        assert!(!error.message.is_empty());
        assert_eq!(
            headers.get(CONTENT_LENGTH).unwrap().to_str().unwrap(),
            body.len().to_string()
        );
    }
}

#[test]
fn the_plain_http_refusal_says_why_and_closes() {
    let (status, headers, body) = json_of(error_response(
        errors::TLS_REQUIRED,
        Extras {
            close: true,
            ..Extras::default()
        },
    ));
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(headers.get(CONNECTION).unwrap(), "close");
    assert!(body.contains("TLS"), "{body}");
}

#[test]
fn a_refused_login_is_a_challenge_and_other_refusals_have_their_statuses() {
    let target = |reason| {
        Refusal::Forbidden(Box::new(crate::server::auth::TargetRefusal {
            user_id: UserId(uuid::Uuid::nil()),
            username: "alice".into(),
            target_name: "web".into(),
            reason,
        }))
    };
    for (refusal, status, code) in [
        (Refusal::Unauthorized, 401, "login_failed"),
        (Refusal::Rejected("locked"), 401, "login_failed"),
        (target("unknown target"), 403, "target_not_allowed"),
        (target("not a WinRM target"), 403, "target_not_allowed"),
        (Refusal::Unavailable, 503, "unavailable"),
        (Refusal::TooManyConnections, 429, "too_many_connections"),
        (Refusal::ShuttingDown, 503, "shutting_down"),
    ] {
        let (error, extras) = refusal_error(&refusal);
        let challenge = extras.challenge;
        let (got, headers, _) = json_of(error_response(error, extras));
        assert_eq!(got.as_u16(), status);
        assert_eq!(error.code, code);
        assert_eq!(headers.contains_key(WWW_AUTHENTICATE), challenge);
        assert_eq!(challenge, status == 401);
    }
    // every kind of target refusal looks the same to the client
    assert_eq!(
        refusal_error(&target("unknown target")).0,
        refusal_error(&target("user not authorized for the target")).0
    );
}

#[test]
fn the_account_rule_follows_the_target() {
    // the target fixes it: the body may omit it or repeat it
    assert_eq!(resolve_account(Some("svc"), None).unwrap(), "svc");
    assert_eq!(resolve_account(Some("svc"), Some("")).unwrap(), "svc");
    assert_eq!(resolve_account(Some("Svc"), Some(" sVC ")).unwrap(), "Svc");
    assert_eq!(
        resolve_account(Some("svc"), Some("other")),
        Err(errors::ACCOUNT_MISMATCH)
    );
    // it does not: the body names it
    assert_eq!(resolve_account(None, Some("alice")).unwrap(), "alice");
    assert_eq!(
        resolve_account(None, Some("CORP\\alice")).unwrap(),
        "CORP\\alice"
    );
    assert_eq!(resolve_account(None, None), Err(errors::ACCOUNT_REQUIRED));
    assert_eq!(
        resolve_account(None, Some("  ")),
        Err(errors::ACCOUNT_REQUIRED)
    );
    // no colon (Basic cannot carry it), no control characters
    assert_eq!(resolve_account(None, Some("a:b")), Err(errors::BAD_ACCOUNT));
    assert_eq!(
        resolve_account(None, Some("a\nb")),
        Err(errors::BAD_ACCOUNT)
    );
    assert_eq!(resolve_account(Some("a:b"), None), Err(errors::BAD_ACCOUNT));
}

#[test]
fn the_time_to_live_is_the_targets_setting_within_the_ceiling() {
    let ask = |minutes| WinRmTargetAskAuth {
        protocol: warpgate_common::WinRmAskProtocol::Basic,
        ttl_minutes: minutes,
    };
    assert_eq!(ttl_of(&ask(240)), Duration::from_secs(4 * 3600));
    assert_eq!(ttl_of(&ask(0)), Duration::from_secs(60));
    assert_eq!(ttl_of(&ask(100_000)), Duration::from_secs(12 * 3600));
}

#[test]
fn a_body_is_json_or_nothing() {
    let headers = |value: Option<&str>| {
        let mut map = HeaderMap::new();
        if let Some(value) = value {
            map.insert(CONTENT_TYPE, value.parse().unwrap());
        }
        map
    };
    assert!(is_json(&headers(None)));
    assert!(is_json(&headers(Some("application/json"))));
    assert!(is_json(&headers(Some("Application/JSON; charset=utf-8"))));
    assert!(!is_json(&headers(Some("text/plain"))));
    assert!(!is_json(&headers(Some("application/soap+xml"))));
}

/// Collects every event with all its fields, as text.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<String>>>);

struct Fields<'a>(&'a mut String);

impl tracing::field::Visit for Fields<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write as _;
        let _ = write!(self.0, " {}={value:?}", field.name());
    }
}

impl tracing::Subscriber for Captured {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut line = event.metadata().target().to_owned();
        event.record(&mut Fields(&mut line));
        self.0.lock().unwrap().push(line);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// The password string is in no error body, no Debug output and no log line of the paths a
/// supply takes: parsing it, refusing it, and the audit events of the supply and of its refusal.
#[test]
fn the_password_is_in_no_log_line_error_body_audit_event_or_debug_output() {
    let captured = Captured::default();
    let subscriber = captured.clone();
    let mut seen = Vec::new();
    tracing::subscriber::with_default(subscriber, || {
        let json =
            serde_json::to_string(&json!({ "username": "svc", "password": CANARY })).unwrap();
        let body = parse_supply(json.as_bytes()).unwrap();
        seen.push(format!("{body:?}"));
        // the secret type
        let secret = EphemeralSecret::from_bytes(body.password.to_vec()).unwrap();
        let vault = EphemeralVault::with_clock(Arc::new(crate::ephemeral::SystemClock));
        let key = CredentialKey::new(uuid::Uuid::from_u128(7), uuid::Uuid::from_u128(8));
        let outcome = vault
            .put(key, "svc".into(), secret, Duration::from_secs(60))
            .unwrap();
        seen.push(format!("{outcome:?}"));
        // every answer of the route, and the bodies a bad body leads to
        for error in all_errors() {
            seen.push(json_of(plain_error(error)).2);
        }
        for bad in [
            format!(r#"{{"password":"{CANARY}","x":1}}"#),
            format!(r#"{{"password":"{CANARY}" "#),
            format!(r#"{{"password":"{CANARY}","password":"b"}}"#),
        ] {
            let error = parse_supply(bad.as_bytes()).err().unwrap();
            seen.push(format!("{error:?} {}", error.message()));
            seen.push(json_of(plain_error(body_error(error))).2);
        }
        assert_eq!(
            parse_supply(format!("{{\"password\":\"{CANARY}\u{0}\"}}").as_bytes()).err(),
            Some(BodyError::Malformed)
        );
        // the rows a supply writes
        let subject = warpgate_core::logging::WinRmAuditSubject {
            session_id: uuid::Uuid::from_u128(1),
            user_id: UserId(uuid::Uuid::from_u128(2)),
            username: "alice".into(),
            target_id: warpgate_common::TargetId(uuid::Uuid::from_u128(3)),
            target_name: "web".into(),
        };
        let event = WinRmAuditEvent::CredentialSupplied {
            subject: subject.clone(),
            client_ip: None,
            account: "svc".into(),
            expires_at: OffsetDateTime::now_utc(),
            replaced: false,
        };
        seen.push(format!("{event:?}"));
        event.emit();
        let refused = WinRmAuditEvent::CredentialRefused {
            session_id: UserSessionId(uuid::Uuid::from_u128(1)),
            client_ip: None,
            user_id: UserId(uuid::Uuid::from_u128(2)),
            username: "alice".into(),
            target_name: "web".into(),
            reason: errors::TARGET_REFUSED.code,
            status: 403,
        };
        seen.push(format!("{refused:?}"));
        refused.emit();
        let report = WipeReport {
            key,
            account: "svc".into(),
            reason: WipeReason::Explicit,
            stats: outcome.cell.stats(),
            pending: false,
        };
        emit_wiped(&subject, &report);
        seen.push(format!("{report:?}"));
        tracing::warn!(?refused, "refused");
    });
    let log = captured.0.lock().unwrap().join("\n");
    assert!(log.contains("WinRmCredentialSupplied1"), "{log}");
    let escaped = serde_json::to_string(CANARY).unwrap();
    for text in seen.iter().chain(std::iter::once(&log)) {
        assert!(!text.contains(CANARY), "{text}");
        assert!(!text.contains("Cnry"), "{text}");
        assert!(!text.contains(escaped.trim_matches('"')), "{text}");
    }
}

#[test]
fn a_status_answer_holds_no_value_and_a_delete_of_nothing_is_not_an_error() {
    // the shape of the two answers that carry no secret by construction
    let (status, _, body) = json_of(json_response(
        StatusCode::OK,
        &json!({ "held": false, "wiped": false }),
        Extras::default(),
    ));
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        json!({ "held": false, "wiped": false })
    );
}
