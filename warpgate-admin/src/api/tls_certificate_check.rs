//! "Check certificate": what certificate does `host:port` present? The admin
//! looks at the answer and may pin the fingerprint in a target's TLS settings,
//! before the target is saved. Counterpart of `ssh_connection_test.rs`
//! (`check-host-key`).
//!
//! The endpoint connects to an address the admin submits, so it is a narrow
//! way to make Warpgate open a TCP connection and complete a TLS handshake.
//! What limits it:
//!
//! * it needs `TargetsEdit`, which already lets the admin create a target with
//!   any host and have Warpgate connect there;
//! * it sends nothing after the handshake and returns only the certificate
//!   fields, never raw bytes of the answer;
//! * it is rate limited per admin and every call is logged;
//! * the handshake times out after 10 seconds.

use std::collections::{HashMap, VecDeque};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use poem_openapi::payload::{Json, PlainText};
use poem_openapi::{ApiResponse, Object, OpenApi};
use tracing::info;
use warpgate_common::{AdminPermission, UserId, WarpgateError};
use warpgate_tls::{FetchCertificateError, TlsCryptoLevel, fetch_server_certificate};

use super::AdminContext;

pub struct Api;

const CHECKS_PER_MINUTE: usize = 10;
const WINDOW: Duration = Duration::from_secs(60);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Bounds the limiter's memory when many different admins check
const MAX_TRACKED_ADMINS: usize = 1024;

static RECENT_CHECKS: LazyLock<Mutex<HashMap<UserId, VecDeque<Instant>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Whether `admin` may run another check now, and records it if so.
fn allow_check(admin: UserId, now: Instant) -> bool {
    let Ok(mut recent) = RECENT_CHECKS.lock() else {
        return false;
    };
    if recent.len() >= MAX_TRACKED_ADMINS {
        recent.retain(|_, times| {
            times
                .back()
                .is_some_and(|last| now.duration_since(*last) < WINDOW)
        });
    }
    let times = recent.entry(admin).or_default();
    while times
        .front()
        .is_some_and(|first| now.duration_since(*first) >= WINDOW)
    {
        times.pop_front();
    }
    if times.len() >= CHECKS_PER_MINUTE {
        return false;
    }
    times.push_back(now);
    true
}

#[derive(Object)]
struct CheckTlsCertificateRequest {
    /// The host of the target being edited, as typed in the form
    #[oai(validator(min_length = 1, max_length = 253))]
    host: String,
    #[oai(validator(minimum(value = "1"), maximum(value = "65535")))]
    port: u16,
    /// The target's TLS crypto level; defaults to `Normal`
    crypto_level: Option<TlsCryptoLevel>,
}

#[derive(Object)]
struct CheckTlsCertificateResponseBody {
    subject: String,
    issuer: String,
    /// RFC 3339
    not_before: String,
    /// RFC 3339
    not_after: String,
    /// SHA-256 fingerprint of the certificate, `AA:BB:..`; this is the value
    /// to pin
    sha256: String,
    subject_alt_names: Vec<String>,
    /// Certificates the server sent, its own included
    chain_length: u32,
    self_signed: bool,
}

#[derive(ApiResponse)]
enum CheckTlsCertificateResponse {
    #[oai(status = 200)]
    Ok(Json<CheckTlsCertificateResponseBody>),
    #[oai(status = 429)]
    TooManyRequests(PlainText<String>),
    #[oai(status = 400)]
    BadRequest(PlainText<String>),
    /// The target could not be reached or did not complete a TLS handshake
    #[oai(status = 502)]
    Failed(PlainText<String>),
}

#[OpenApi]
impl Api {
    #[oai(
        path = "/tls/check-certificate",
        method = "post",
        operation_id = "check_tls_certificate"
    )]
    async fn api_check_certificate(
        &self,
        admin: AdminContext,
        body: Json<CheckTlsCertificateRequest>,
    ) -> Result<CheckTlsCertificateResponse, WarpgateError> {
        admin.require(AdminPermission::TargetsEdit)?;

        let host = body.host.trim().trim_matches(['[', ']']);
        if host.is_empty() {
            return Ok(CheckTlsCertificateResponse::BadRequest(PlainText(
                "The target has no host".into(),
            )));
        }
        let admin_id = admin.auth.user_id();
        info!(
            admin = %admin.auth.username().map_or("admin token", String::as_str),
            host = %host,
            port = body.port,
            "Checking the TLS certificate of a target"
        );
        if !allow_check(admin_id, Instant::now()) {
            return Ok(CheckTlsCertificateResponse::TooManyRequests(PlainText(
                format!(
                    "At most {CHECKS_PER_MINUTE} certificate checks per minute, try again shortly"
                ),
            )));
        }

        match fetch_server_certificate(
            host,
            body.port,
            body.crypto_level.unwrap_or_default(),
            HANDSHAKE_TIMEOUT,
        )
        .await
        {
            Ok(summary) => Ok(CheckTlsCertificateResponse::Ok(Json(
                CheckTlsCertificateResponseBody {
                    subject: summary.subject,
                    issuer: summary.issuer,
                    not_before: summary.not_before,
                    not_after: summary.not_after,
                    sha256: summary.sha256,
                    subject_alt_names: summary.subject_alt_names,
                    chain_length: u32::try_from(summary.chain_length).unwrap_or(u32::MAX),
                    self_signed: summary.self_signed,
                },
            ))),
            Err(error @ FetchCertificateError::InvalidHost(_)) => Ok(
                CheckTlsCertificateResponse::BadRequest(PlainText(error.to_string())),
            ),
            Err(error) => Ok(CheckTlsCertificateResponse::Failed(PlainText(
                error.to_string(),
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_are_limited_per_admin() {
        let (a, b) = (UserId(uuid::Uuid::new_v4()), UserId(uuid::Uuid::new_v4()));
        let start = Instant::now();
        for _ in 0..CHECKS_PER_MINUTE {
            assert!(allow_check(a, start));
        }
        assert!(!allow_check(a, start));
        // another admin is not affected
        assert!(allow_check(b, start));
        // the window moves on
        assert!(allow_check(a, start + WINDOW));
    }
}
