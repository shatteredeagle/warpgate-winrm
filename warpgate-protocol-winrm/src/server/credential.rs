//! The supply route: `PUT`, `GET` and `DELETE` on `/<target>/warpgate/credential`.
//!
//! A user of an ask-at-connect target gives Warpgate the Windows account password here, before
//! the PowerShell session starts. It is dispatched in front of the WS-Man path
//! ([`ConnectionState::handle_credential`]), so these requests are never forwarded to a target,
//! never recorded as WS-Man exchanges and never audited as shell traffic.
//!
//! What a request has to pass, in this order:
//! - the listener is TLS: the password is in the body, so plain HTTP is refused before anything
//!   else is read;
//! - the same Basic login as WS-Man (`user:target:password`, the target taken from the path),
//!   through [`ConnectionState::authenticate`]: login protection, the address block, the
//!   target authorisation, the approval and the audit identity are the ones of a WS-Man login.
//!   A request without a successful login of a user allowed on the target gets no answer
//!   about the target and its body is never read;
//! - the target is an ask-at-connect target, and (to supply) the kill-switch is on, this is the
//!   only live node, and no other node owns a live session of the user and target;
//! - the limits of [`limits::SupplyGuard`];
//! - the body (4 KiB, [`body`]) and the account name rule: the target's own `username` when it
//!   sets one, otherwise the body must name the account;
//! - one request to the target with the account and password ([`verify`]): refused (401 or 403)
//!   stores nothing;
//! - room in the audit queue is awaited before the cell is stored (no room: 503 and no cell);
//!   the account rule and the capacity are decided again under the vault's lock when it is
//!   stored, and the row `WinRmCredentialSupplied1` is queued once the cell is held, with the
//!   `replaced` the store reports.
//!
//! Answers are JSON `{"code": "...", "error": "...", "message": "..."}` (`error` repeats `code`).
//! Every text is fixed in this file: nothing taken from the request is repeated, the password
//! least of all. `GET` answers whether a credential is held and until when, never its value.

mod body;
mod verify;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{
    ALLOW, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, RETRY_AFTER, WWW_AUTHENTICATE,
};
use http::request::Parts;
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use sea_orm::EntityTrait;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tracing::{debug, warn};
use warpgate_common::{
    Secret, TargetWinRmOptions, UserId, UserSessionId, WINRM_ASK_MAX_TTL_MINUTES,
    WinRmTargetAskAuth,
};
use warpgate_core::logging::{WinRmAuditEvent, WinRmCredentialWipeReason};
use warpgate_db_entities::UserSession;

use self::body::{BodyError, ReadError, SupplyBody, parse_supply, read_limited};
use self::verify::{Verdict, verify};
use super::auth::{Presented, Refusal, SelectionError, interpret, parse_basic, printable};
use super::connection::{Authenticated, ConnectionState, Credentials, InFlight, Phase};
use super::limits::{self, SUPPLY_BODY_LIMIT, SupplyGuard, SupplyPermits, SupplyVerdict};
use super::response::{BASIC_CHALLENGE, ConnectionAborted, FinishResponse, ResponseBody, respond};
use super::route::{
    MANAGEMENT_METHODS, ManagementRoute, management_method_allowed, parse_management_route,
};
use crate::cluster_notice::another_node_is_alive;
use crate::correlator::WinRmTargetSession;
use crate::ephemeral::{
    CredentialKey, EphemeralSecret, EphemeralVault, MAX_CELLS, PutError, WipeReason, WipeReport,
};

/// How long a body may take to arrive.
const BODY_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a supply waits for room in the audit queue before it is refused.
const AUDIT_ROOM_WAIT: Duration = Duration::from_secs(2);
/// The most that is read to keep a connection usable after an early answer.
const DRAIN_LIMIT_BYTES: usize = 16 * 1024;
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// One answer of the route: the HTTP status, the machine-readable code and the text the wrapper
/// prints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ApiError {
    pub(super) status: StatusCode,
    pub(super) code: &'static str,
    pub(super) message: &'static str,
}

const fn api_error(status: StatusCode, code: &'static str, message: &'static str) -> ApiError {
    ApiError {
        status,
        code,
        message,
    }
}

/// Every refusal the route gives, so that the contract is in one place.
pub(super) mod errors {
    use http::StatusCode;

    use super::{ApiError, api_error};

    pub const NOT_FOUND: ApiError = api_error(
        StatusCode::NOT_FOUND,
        "not_found",
        "There is nothing at this address.",
    );
    pub const METHOD_NOT_ALLOWED: ApiError = api_error(
        StatusCode::METHOD_NOT_ALLOWED,
        "method_not_allowed",
        "Use PUT to supply, GET to look and DELETE to withdraw the credential.",
    );
    pub const TLS_REQUIRED: ApiError = api_error(
        StatusCode::FORBIDDEN,
        "tls_required",
        "The Windows password must only travel over TLS: use the HTTPS listener of Warpgate (port 5986), not plain HTTP.",
    );
    pub const LOGIN_FAILED: ApiError = api_error(
        StatusCode::UNAUTHORIZED,
        "login_failed",
        "The Warpgate login was not accepted: check the Warpgate user name and password.",
    );
    pub const BASIC_REQUIRED: ApiError = api_error(
        StatusCode::UNAUTHORIZED,
        "basic_required",
        "This connection logged in with Negotiate or Kerberos; the credential is supplied with the Warpgate user name and password (Basic) on a connection of its own.",
    );
    pub const TARGET_NOT_ALLOWED: ApiError = api_error(
        StatusCode::FORBIDDEN,
        "target_not_allowed",
        "This user may not use this target, or there is no such target.",
    );
    pub const TOO_MANY_CONNECTIONS: ApiError = api_error(
        StatusCode::TOO_MANY_REQUESTS,
        "too_many_connections",
        "Too many connections for this session or user.",
    );
    pub const UNAVAILABLE: ApiError = api_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "unavailable",
        "Warpgate could not do this now (a service it needs did not answer): try again in a moment.",
    );
    pub const SHUTTING_DOWN: ApiError = api_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "shutting_down",
        "This Warpgate node is shutting down: try again.",
    );
    pub const SESSION_ENDED: ApiError = api_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "session_ended",
        "This session was just ended: try again in a few seconds.",
    );
    pub const NOT_ASK_AT_CONNECT: ApiError = api_error(
        StatusCode::NOT_FOUND,
        "not_ask_at_connect",
        "This target does not ask for a password at connect time: connect to it directly, there is nothing to supply.",
    );
    pub const DISABLED: ApiError = api_error(
        StatusCode::FORBIDDEN,
        "disabled",
        "An administrator turned off credentials supplied at connect time on this Warpgate.",
    );
    pub const CLUSTER_MODE: ApiError = api_error(
        StatusCode::CONFLICT,
        "cluster_mode",
        "Ask-at-connect needs a single Warpgate node; this installation has several.",
    );
    pub const OTHER_NODE: ApiError = api_error(
        StatusCode::CONFLICT,
        "session_on_other_node",
        "A session of this user and target is open on another Warpgate node, which has to be the one that holds the credential.",
    );
    pub const RATE_LIMITED: ApiError = api_error(
        StatusCode::TOO_MANY_REQUESTS,
        "rate_limited",
        "Too many supplies for this target in a minute: try again shortly.",
    );
    pub const LOCKED: ApiError = api_error(
        StatusCode::TOO_MANY_REQUESTS,
        "blocked_after_refusals",
        "The target refused the account several times: supplies for this target are paused for ten minutes, to protect the account from being locked out.",
    );
    pub const UNSUPPORTED_MEDIA_TYPE: ApiError = api_error(
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "unsupported_media_type",
        "The body must be JSON (Content-Type: application/json).",
    );
    pub const TOO_LARGE: ApiError = api_error(
        StatusCode::PAYLOAD_TOO_LARGE,
        "payload_too_large",
        "The body is larger than 4 KiB.",
    );
    pub const BODY_UNREADABLE: ApiError = api_error(
        StatusCode::BAD_REQUEST,
        "bad_body",
        "The body could not be read.",
    );
    pub const BODY_TIMEOUT: ApiError = api_error(
        StatusCode::REQUEST_TIMEOUT,
        "body_timeout",
        "The body did not arrive in time.",
    );
    pub const ACCOUNT_REQUIRED: ApiError = api_error(
        StatusCode::BAD_REQUEST,
        "account_required",
        "This target does not fix the Windows account: the body must name it in \"username\".",
    );
    pub const BAD_ACCOUNT: ApiError = api_error(
        StatusCode::BAD_REQUEST,
        "bad_account",
        "The account name is empty, has a colon (Basic authentication cannot carry one) or has a control character.",
    );
    pub const ACCOUNT_MISMATCH: ApiError = api_error(
        StatusCode::FORBIDDEN,
        "account_mismatch",
        "This target fixes the Windows account, and the name supplied is another one.",
    );
    pub const ACCOUNT_CONFLICT: ApiError = api_error(
        StatusCode::CONFLICT,
        "account_conflict",
        "A credential for another account is held for this target. Withdraw it first (DELETE) or wait until it ends: shells belong to the account that made them.",
    );
    pub const TARGET_REFUSED: ApiError = api_error(
        StatusCode::FORBIDDEN,
        "target_refused",
        "The target refused the account or password.",
    );
    pub const TARGET_DENIED: ApiError = api_error(
        StatusCode::FORBIDDEN,
        "target_denied",
        "The target would not serve this account (403): nothing was stored. Check that the account may use WinRM on the target.",
    );
    pub const TARGET_NOT_WINRM: ApiError = api_error(
        StatusCode::BAD_GATEWAY,
        "target_not_winrm",
        "The target did not answer like a WinRM service, so the password could not be checked: nothing was stored. Ask an administrator.",
    );
    pub const TARGET_UNREACHABLE: ApiError = api_error(
        StatusCode::BAD_GATEWAY,
        "target_unreachable",
        "Warpgate could not reach the target to check the password: nothing was stored.",
    );
    pub const TARGET_CERTIFICATE: ApiError = api_error(
        StatusCode::BAD_GATEWAY,
        "target_certificate",
        "The target's TLS certificate is not the one pinned for it: nothing was stored. Ask an administrator.",
    );
    pub const VAULT_FULL: ApiError = api_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "vault_full",
        "This Warpgate node holds as many credentials as it may: try again later.",
    );
    pub const AUDIT_UNAVAILABLE: ApiError = api_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "audit_unavailable",
        "Warpgate cannot write its audit log now, so it does not take a credential: try again in a few seconds.",
    );
}

/// Extras of an answer besides the JSON body.
#[derive(Default, Clone, Copy)]
struct Extras {
    retry_after: Option<Duration>,
    close: bool,
    challenge: bool,
    allow: bool,
}

fn json_response(status: StatusCode, value: &Value, extras: Extras) -> Response<ResponseBody> {
    let bytes = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    let mut builder = respond(status)
        .header(CONTENT_TYPE, "application/json")
        .header(CONTENT_LENGTH, bytes.len())
        .header(http::header::CACHE_CONTROL, "no-store");
    if extras.close {
        builder = builder.header(CONNECTION, "close");
    }
    if extras.challenge {
        builder = builder.header(WWW_AUTHENTICATE, BASIC_CHALLENGE);
    }
    if extras.allow {
        builder = builder.header(ALLOW, MANAGEMENT_METHODS);
    }
    if let Some(wait) = extras.retry_after {
        builder = builder.header(RETRY_AFTER, wait.as_secs().max(1));
    }
    builder.finish(
        Full::new(Bytes::from(bytes))
            .map_err(|never| match never {})
            .boxed_unsync(),
    )
}

fn error_body(error: &ApiError) -> Value {
    json!({ "code": error.code, "error": error.code, "message": error.message })
}

fn error_response(error: ApiError, extras: Extras) -> Response<ResponseBody> {
    json_response(error.status, &error_body(&error), extras)
}

fn plain_error(error: ApiError) -> Response<ResponseBody> {
    error_response(error, Extras::default())
}

/// What a refused login is answered with (the audit rows of the refusal were written by the
/// login itself).
fn refusal_error(refusal: &Refusal) -> (ApiError, Extras) {
    match refusal {
        Refusal::Unauthorized | Refusal::Rejected(_) => (
            errors::LOGIN_FAILED,
            Extras {
                challenge: true,
                ..Extras::default()
            },
        ),
        Refusal::Forbidden(_) => (errors::TARGET_NOT_ALLOWED, Extras::default()),
        Refusal::Unavailable => (errors::UNAVAILABLE, Extras::default()),
        Refusal::TooManyConnections => (errors::TOO_MANY_CONNECTIONS, Extras::default()),
        Refusal::ShuttingDown => (
            errors::SHUTTING_DOWN,
            Extras {
                close: true,
                ..Extras::default()
            },
        ),
        Refusal::SessionEnded(_) => (
            errors::SESSION_ENDED,
            Extras {
                close: true,
                retry_after: Some(Duration::from_secs(10)),
                ..Extras::default()
            },
        ),
    }
}

/// The account a supply is for. The target's own `username` wins when it sets one (a supplied
/// name has to be the same, compared without regard to case); otherwise the body names it.
pub(super) fn resolve_account(
    fixed: Option<&str>,
    supplied: Option<&str>,
) -> Result<String, ApiError> {
    let supplied = supplied.map(str::trim).filter(|name| !name.is_empty());
    let account = match (fixed, supplied) {
        (Some(fixed), Some(supplied)) => {
            if fixed.to_lowercase() != supplied.to_lowercase() {
                return Err(errors::ACCOUNT_MISMATCH);
            }
            fixed
        }
        (Some(fixed), None) => fixed,
        (None, Some(supplied)) => supplied,
        (None, None) => return Err(errors::ACCOUNT_REQUIRED),
    };
    if account.contains(':') || account.chars().any(char::is_control) {
        return Err(errors::BAD_ACCOUNT);
    }
    Ok(account.to_owned())
}

/// The time a credential lives: the target's setting, never above the ceiling.
pub(super) fn ttl_of(ask: &WinRmTargetAskAuth) -> Duration {
    Duration::from_secs(u64::from(ask.ttl_minutes.clamp(1, WINRM_ASK_MAX_TTL_MINUTES)) * 60)
}

fn timestamp(at: OffsetDateTime) -> String {
    at.format(&Rfc3339).unwrap_or_default()
}

fn same_header(stored: &Secret<String>, presented: &Secret<String>) -> bool {
    use subtle::ConstantTimeEq;
    stored
        .expose_secret()
        .as_bytes()
        .ct_eq(presented.expose_secret().as_bytes())
        .into()
}

/// Reads (and drops) what is left of a request that was answered without being read, so that
/// the connection stays usable. A larger one ends the connection with the answer.
async fn drain_unread(body: Incoming, headers: &HeaderMap) {
    use hyper::body::Body as _;
    if body.is_end_stream() {
        return;
    }
    let length = headers
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok());
    if length.is_none_or(|length| length > DRAIN_LIMIT_BYTES) {
        return;
    }
    let _ = tokio::time::timeout(
        DRAIN_TIMEOUT,
        Limited::new(body, DRAIN_LIMIT_BYTES).collect(),
    )
    .await;
}

fn declared_length(headers: &HeaderMap) -> Option<usize> {
    headers
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok())
}

fn is_json(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_none_or(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("application/json"))
        })
}

/// Who a request is, once it logged in.
struct Who {
    user_id: UserId,
    username: String,
    session: Arc<WinRmTargetSession>,
    /// The target named in the path, as the client wrote it
    asked_target: String,
}

impl Who {
    fn key(&self) -> CredentialKey {
        CredentialKey::new(self.user_id.0, self.session.admitted.target().id.0)
    }

    fn subject(&self) -> warpgate_core::logging::WinRmAuditSubject {
        self.session.observer.shared().subject()
    }
}

impl ConnectionState {
    /// Answers a request to the supply route. Never fails: every outcome is an answer.
    pub(super) async fn handle_credential(
        self: &Arc<Self>,
        request: Request<Incoming>,
    ) -> Result<Response<ResponseBody>, ConnectionAborted> {
        let _in_flight = InFlight::new(&self.activity);
        let method = request.method().clone();
        let response = match self.credential_inner(request).await {
            Ok(response) | Err(response) => response,
        };
        debug!(
            %method,
            status = response.status().as_u16(),
            "Answered a credential request"
        );
        Ok(response)
    }

    async fn credential_inner(
        self: &Arc<Self>,
        request: Request<Incoming>,
    ) -> Result<Response<ResponseBody>, Response<ResponseBody>> {
        let Some(route) = parse_management_route(request.uri().path()) else {
            return Err(plain_error(errors::NOT_FOUND));
        };
        if !management_method_allowed(request.method()) {
            return Err(error_response(
                errors::METHOD_NOT_ALLOWED,
                Extras {
                    allow: true,
                    ..Extras::default()
                },
            ));
        }
        // Before anything is read or looked up: the password must not travel in clear
        if !self.tls {
            return Err(error_response(
                errors::TLS_REQUIRED,
                Extras {
                    close: true,
                    ..Extras::default()
                },
            ));
        }
        let (parts, body) = request.into_parts();
        let who = match self.credential_login(&parts, &route).await {
            Ok(who) => who,
            Err(response) => {
                drain_unread(body, &parts.headers).await;
                return Err(response);
            }
        };
        let options = who
            .session
            .options_now(self.services.config_provider.as_ref())
            .await;
        let mut body = Some(body);
        let answer = match options.auth.ask_at_connect() {
            None => self.not_ask(&who, &parts.method),
            Some(ask) => match parts.method {
                Method::GET => Ok(status_of(&who)),
                Method::DELETE => Ok(self.withdraw(&who)),
                _ => self.supply(&who, &options, ask, &parts, &mut body).await,
            },
        };
        if let Some(body) = body {
            drain_unread(body, &parts.headers).await;
        }
        answer
    }

    /// The same Basic login as a WS-Man request, on the connection's own state.
    async fn credential_login(
        self: &Arc<Self>,
        parts: &Parts,
        route: &ManagementRoute,
    ) -> Result<Who, Response<ResponseBody>> {
        let mut phase = self.phase.lock().await;
        let header = parts
            .headers
            .get(http::header::AUTHORIZATION)
            .ok_or_else(|| {
                error_response(
                    errors::LOGIN_FAILED,
                    Extras {
                        challenge: true,
                        ..Extras::default()
                    },
                )
            })?;
        let presented_header = header
            .to_str()
            .ok()
            .map(|value| Secret::new(value.to_owned()));
        let is_basic = presented_header.as_ref().is_some_and(|value| {
            value
                .expose_secret()
                .split_whitespace()
                .next()
                .is_some_and(|scheme| scheme.eq_ignore_ascii_case("basic"))
        });
        let challenge = || {
            error_response(
                errors::LOGIN_FAILED,
                Extras {
                    challenge: true,
                    ..Extras::default()
                },
            )
        };
        let Some(presented_header) = presented_header.filter(|_| is_basic) else {
            return Err(error_response(
                errors::BASIC_REQUIRED,
                Extras {
                    challenge: true,
                    ..Extras::default()
                },
            ));
        };

        if let Phase::Authenticated(connection) = &mut *phase {
            let user_id = connection.user_id;
            let session_ref = connection.session_ref();
            let Credentials::Basic { header, validated } = &mut connection.credentials else {
                return Err(error_response(
                    errors::BASIC_REQUIRED,
                    Extras {
                        challenge: true,
                        close: true,
                        ..Extras::default()
                    },
                ));
            };
            // Basic is sent every time and must stay the one the connection logged in with
            if !same_header(header, &presented_header)
                || connection.path_target.as_deref() != Some(route.target_name.as_str())
            {
                return Err(challenge());
            }
            if connection.session_closed.is_cancelled() {
                return Err(error_response(
                    errors::SESSION_ENDED,
                    Extras {
                        close: true,
                        ..Extras::default()
                    },
                ));
            }
            self.revalidate_basic(
                user_id,
                header,
                validated,
                Some(&route.target_name),
                &session_ref,
            )
            .await?;
            return Ok(who_of(connection, route));
        }

        // not logged in on this connection yet; an unfinished Negotiate exchange is dropped
        *phase = Phase::Anonymous;
        let Some(decoded) = parse_basic(header) else {
            return Err(challenge());
        };
        let presented = match interpret(&decoded, Some(&route.target_name)) {
            Ok(presented @ Presented::Password { .. }) => presented,
            // a ticket, or something that names no target: not a password login
            Ok(_) | Err(SelectionError::NoTarget | SelectionError::Malformed) => {
                return Err(challenge());
            }
        };
        let authenticated = self
            .authenticate(
                presented,
                Credentials::Basic {
                    header: presented_header,
                    validated: Instant::now(),
                },
                Some(route.target_name.clone()),
            )
            .await
            .map_err(|refusal| {
                let (error, extras) = refusal_error(&refusal);
                error_response(error, extras)
            })?;
        let who = who_of(&authenticated, route);
        *phase = Phase::Authenticated(Box::new(authenticated));
        Ok(who)
    }

    /// A request about a target that does not ask: only a supply is a refusal worth a row.
    fn not_ask(
        &self,
        who: &Who,
        method: &Method,
    ) -> Result<Response<ResponseBody>, Response<ResponseBody>> {
        if *method == Method::PUT {
            self.audit_supply_refused(who, &errors::NOT_ASK_AT_CONNECT);
        }
        Err(plain_error(errors::NOT_ASK_AT_CONNECT))
    }

    /// `DELETE`: wipes the credential now. No credential held is not an error.
    fn withdraw(&self, who: &Who) -> Response<ResponseBody> {
        let key = who.key();
        let vault = EphemeralVault::global();
        // what the row says is read before the wipe
        let cell = vault.get(&key);
        let removed = vault.remove(&key, WipeReason::Explicit);
        // read after the removal: a cleanup that still holds the password defers the zeroizing
        let report = cell.as_ref().map(|cell| WipeReport {
            key,
            account: cell.account().to_owned(),
            reason: WipeReason::Explicit,
            stats: cell.stats(),
            pending: cell.wipe_pending(),
        });
        if removed && let Some(report) = &report {
            emit_wiped(&who.subject(), report);
        }
        // "wiped" only when the password is zeroized; otherwise the wipe is pending until the
        // cleanup of the session's shells is done
        let pending = report.as_ref().is_some_and(|report| report.pending);
        let body = if pending {
            json!({ "held": false, "wiped": false, "wipe_pending": true })
        } else {
            json!({ "held": false, "wiped": removed })
        };
        json_response(StatusCode::OK, &body, Extras::default())
    }

    /// `PUT`: checks, verifies and stores a credential.
    async fn supply(
        &self,
        who: &Who,
        options: &TargetWinRmOptions,
        ask: &WinRmTargetAskAuth,
        parts: &Parts,
        body: &mut Option<Incoming>,
    ) -> Result<Response<ResponseBody>, Response<ResponseBody>> {
        let refuse = |error: ApiError| -> Response<ResponseBody> {
            self.audit_supply_refused(who, &error);
            plain_error(error)
        };
        let refuse_closing = |error: ApiError| -> Response<ResponseBody> {
            self.audit_supply_refused(who, &error);
            error_response(
                error,
                Extras {
                    close: true,
                    ..Extras::default()
                },
            )
        };

        if !self
            .services
            .config
            .lock()
            .await
            .store
            .winrm
            .ask_at_connect_enabled
        {
            EphemeralVault::global().set_enabled(false);
            return Err(refuse(errors::DISABLED));
        }
        EphemeralVault::global().set_enabled(true);
        match another_node_is_alive(&self.services.db).await {
            Ok(false) => {}
            Ok(true) => return Err(refuse(errors::CLUSTER_MODE)),
            Err(error) => {
                warn!(%error, "Could not read the node list for a credential supply");
                return Err(refuse(errors::UNAVAILABLE));
            }
        }
        match self.session_owned_elsewhere(who).await {
            Ok(false) => {}
            Ok(true) => return Err(refuse(errors::OTHER_NODE)),
            Err(error) => {
                warn!(%error, "Could not read the owner of a session for a credential supply");
                return Err(refuse(errors::UNAVAILABLE));
            }
        }

        let target_id = who.session.admitted.target().id.0;
        let guard = SupplyGuard::global();
        // The place of the refusal budget is held from here until the target has answered
        let permit = match guard.check(who.user_id.0, target_id) {
            Ok(permit) => SupplyPermits::new(permit),
            Err(verdict) => return Err(self.supply_budget_refusal(who, &verdict)),
        };

        if !is_json(&parts.headers) {
            return Err(refuse(errors::UNSUPPORTED_MEDIA_TYPE));
        }
        if declared_length(&parts.headers).is_some_and(|length| length > SUPPLY_BODY_LIMIT) {
            // not read, and not worth draining: the connection ends with the answer
            return Err(refuse_closing(errors::TOO_LARGE));
        }
        let Some(incoming) = body.take() else {
            return Err(refuse(errors::BODY_UNREADABLE));
        };
        let buffer = match read_limited(incoming, BODY_TIMEOUT).await {
            Ok(buffer) => buffer,
            Err(ReadError::TooLarge) => return Err(refuse_closing(errors::TOO_LARGE)),
            Err(ReadError::Timeout) => return Err(refuse_closing(errors::BODY_TIMEOUT)),
            Err(ReadError::Unreadable) => return Err(refuse_closing(errors::BODY_UNREADABLE)),
        };
        let parsed = parse_supply(&buffer);
        // the raw body is not needed any more: zeroized here, not at the end of the request
        drop(buffer);
        let SupplyBody {
            username,
            mut password,
        } = match parsed {
            Ok(parsed) => parsed,
            Err(error) => return Err(refuse(body_error(error))),
        };

        let account =
            resolve_account(options.fixed_ask_username(), username.as_deref()).map_err(refuse)?;
        let key = who.key();
        let vault = EphemeralVault::global();
        // A look before the slow check, to answer early; the store below checks again under
        // the vault's lock, which is the one that counts
        if let Some(cell) = vault.get(&key)
            && cell.account().to_lowercase() != account.to_lowercase()
        {
            return Err(refuse(errors::ACCOUNT_CONFLICT));
        }
        if vault.len() >= MAX_CELLS && vault.get(&key).is_none() {
            return Err(refuse(errors::VAULT_FULL));
        }

        // The Windows account has a budget of its own: it is the one the target locks out, and
        // other users may be sending for it
        let permit = match permit.with_account(guard, target_id, &account) {
            Ok(permit) => permit,
            Err(verdict) => return Err(self.supply_budget_refusal(who, &verdict)),
        };

        // One request to the target with the account and password: a refusal stores nothing
        let verdict = {
            let Ok(text) = std::str::from_utf8(&password) else {
                return Err(refuse(body_error(BodyError::NotUtf8)));
            };
            verify(options, &account, text).await
        };
        match verdict {
            Verdict::Accepted | Verdict::NotRefused => permit.accepted(),
            Verdict::Refused => {
                permit.refused();
                return Err(refuse(errors::TARGET_REFUSED));
            }
            Verdict::Denied => {
                // a 403 is not known to have failed a logon: the place goes back
                permit.accepted();
                return Err(refuse(errors::TARGET_DENIED));
            }
            Verdict::NotWsMan => {
                permit.accepted();
                return Err(refuse(errors::TARGET_NOT_WINRM));
            }
            Verdict::TimedOut | Verdict::Dropped => {
                // the target may have counted the password: the place stays
                permit.timed_out();
                return Err(refuse(errors::TARGET_UNREACHABLE));
            }
            Verdict::Unreachable => {
                permit.not_sent();
                return Err(refuse(errors::TARGET_UNREACHABLE));
            }
            Verdict::Certificate => {
                permit.not_sent();
                return Err(refuse(errors::TARGET_CERTIFICATE));
            }
        }

        // The row first: a credential that cannot be audited is not taken
        if super::response::audit_gate(AUDIT_ROOM_WAIT).await.is_err() {
            warn!(
                "The audit queue is full, a credential supply is refused until the database catches up"
            );
            return Err(plain_error(errors::AUDIT_UNAVAILABLE));
        }
        let ttl = ttl_of(ask);
        let expires_at = OffsetDateTime::now_utc() + ttl;
        let secret = EphemeralSecret::from_bytes(std::mem::take(&mut *password))
            .map_err(|_| refuse(body_error(BodyError::NotUtf8)))?;
        // The account and the capacity are decided under the vault's lock; the row is written
        // only once the credential is held, with what the store says about a replacement
        let outcome = match vault.put_for_account(key, account.clone(), secret, ttl) {
            Ok(outcome) => outcome,
            Err(PutError::AccountConflict) => return Err(refuse(errors::ACCOUNT_CONFLICT)),
            Err(PutError::Full) => return Err(refuse(errors::VAULT_FULL)),
        };
        // The room in the audit queue was awaited above, so this row is not lost to a full queue
        WinRmAuditEvent::CredentialSupplied {
            subject: who.subject(),
            client_ip: Some(self.remote_address.ip()),
            account,
            expires_at,
            replaced: outcome.replaced,
        }
        .emit();
        Ok(json_response(
            StatusCode::OK,
            &json!({
                "held": true,
                "account": outcome.cell.account(),
                "supplied_at": timestamp(outcome.cell.supplied_at()),
                "expires_at": timestamp(outcome.cell.expires_at()),
                "replaced": outcome.replaced,
            }),
            Extras::default(),
        ))
    }

    /// Whether the live session of the user, as this node knows it, belongs to another node.
    async fn session_owned_elsewhere(&self, who: &Who) -> Result<bool, sea_orm::DbErr> {
        let session = UserSessionId(who.subject().session_id);
        let row = UserSession::Entity::find_by_id(session)
            .one(&self.services.db)
            .await?;
        Ok(row
            .and_then(|row| row.node_id)
            .is_some_and(|owner| owner != self.services.cluster.node_id))
    }

    /// The answer to a supply that a budget does not allow, audited like the other refusals.
    fn supply_budget_refusal(&self, who: &Who, verdict: &SupplyVerdict) -> Response<ResponseBody> {
        let (error, retry_after) = match verdict {
            SupplyVerdict::RateLimited { retry_after } | SupplyVerdict::Busy { retry_after } => {
                (errors::RATE_LIMITED, *retry_after)
            }
            SupplyVerdict::Blocked { retry_after } => (errors::LOCKED, *retry_after),
        };
        self.audit_supply_refused(who, &error);
        error_response(
            error,
            Extras {
                retry_after: Some(retry_after),
                ..Extras::default()
            },
        )
    }

    /// Writes `WinRmCredentialRefused1`, at most a few per address and minute like the other
    /// refusals of an authenticated client, the rest summed up when the next minute begins.
    fn audit_supply_refused(&self, who: &Who, error: &ApiError) {
        let ip = self.remote_address.ip();
        let suppressed = match self.login_guard.refusal(ip, &limits::Limits::default()) {
            limits::FailureAudit::Skip => return,
            limits::FailureAudit::Write { suppressed } => suppressed,
        };
        let session_id = UserSessionId(who.subject().session_id);
        emit_refused(session_id, ip, who, error);
        if suppressed > 0 {
            WinRmAuditEvent::RefusalsSummary {
                session_id,
                client_ip: Some(ip),
                suppressed,
                window_seconds: limits::WINDOW.as_secs(),
            }
            .emit();
        }
    }
}

fn emit_refused(session_id: UserSessionId, ip: IpAddr, who: &Who, error: &ApiError) {
    WinRmAuditEvent::CredentialRefused {
        session_id,
        client_ip: Some(ip),
        user_id: who.user_id,
        username: who.username.clone(),
        target_name: printable(&who.asked_target),
        reason: error.code,
        status: error.status.as_u16(),
    }
    .emit();
}

/// `DELETE` and the audit: the row says the password is wiped only when it is zeroized.
fn emit_wiped(subject: &warpgate_core::logging::WinRmAuditSubject, report: &WipeReport) {
    WinRmAuditEvent::CredentialUsed {
        subject: subject.clone(),
        uses: report.stats.uses,
        upstream_connections: report.stats.upstream_connections,
        refusals: report.stats.refusals,
    }
    .emit();
    WinRmAuditEvent::CredentialWiped {
        subject: subject.clone(),
        reason: WinRmCredentialWipeReason::Explicit,
        pending: report.pending,
    }
    .emit();
}

fn who_of(connection: &Authenticated, route: &ManagementRoute) -> Who {
    Who {
        user_id: connection.user_id,
        username: connection.username.clone(),
        session: connection.session.clone(),
        asked_target: route.target_name.clone(),
    }
}

/// `GET`: whether a credential is held and until when. Never its value.
fn status_of(who: &Who) -> Response<ResponseBody> {
    let value = match EphemeralVault::global().get(&who.key()) {
        Some(cell) => json!({
            "held": true,
            "account": cell.account(),
            "supplied_at": timestamp(cell.supplied_at()),
            "expires_at": timestamp(cell.expires_at()),
        }),
        None => json!({ "held": false }),
    };
    json_response(StatusCode::OK, &value, Extras::default())
}

const fn body_error(error: BodyError) -> ApiError {
    ApiError {
        status: StatusCode::BAD_REQUEST,
        code: "bad_body",
        message: error.message(),
    }
}

#[cfg(test)]
mod tests;
