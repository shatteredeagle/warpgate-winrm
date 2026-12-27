//! The plain HTTP answers Warpgate gives itself (refusals, challenges, sealed
//! errors) and the texts the client is told. WS-Man faults are in [`super::respond`].

use std::sync::Arc;

use bytes::Bytes;
use http::header::{CONNECTION, CONTENT_LENGTH, WWW_AUTHENTICATE};
use http::{Response, StatusCode};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full};
use warpgate_winrm_seal::{Protocol as SealProtocol, seal_body};

use super::auth::Refusal;
use super::connection::GssConnection;
use super::kerberos::Sealer;
use super::respond;
use crate::audit::{Refusal as AuditRefusal, RefusalKind};

/// The challenge sent to every request that carries no valid credential.
pub const BASIC_CHALLENGE: &str = r#"Basic realm="WSMAN""#;

pub(super) type ResponseBody = UnsyncBoxBody<Bytes, std::io::Error>;

pub(super) fn empty_body() -> ResponseBody {
    Full::new(Bytes::new())
        .map_err(|never| match never {})
        .boxed_unsync()
}

fn text_body(text: &'static str) -> ResponseBody {
    Full::new(Bytes::from_static(text.as_bytes()))
        .map_err(|never| match never {})
        .boxed_unsync()
}

pub(super) fn respond(status: StatusCode) -> http::response::Builder {
    Response::builder().status(status)
}

/// Completes a response. A builder that failed (a header value that is not
/// valid) gives a bare 500, not the `200 OK` of a default response.
pub(super) trait FinishResponse {
    fn finish(self, body: ResponseBody) -> Response<ResponseBody>;
}

impl FinishResponse for http::response::Builder {
    fn finish(self, body: ResponseBody) -> Response<ResponseBody> {
        self.body(body).unwrap_or_else(|_| {
            let mut response = Response::new(empty_body());
            *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
            response
        })
    }
}

pub(super) fn plain(status: StatusCode, text: &'static str) -> Response<ResponseBody> {
    respond(status)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(CONTENT_LENGTH, text.len())
        .finish(text_body(text))
}

pub(super) fn challenge() -> Response<ResponseBody> {
    respond(StatusCode::UNAUTHORIZED)
        .header(WWW_AUTHENTICATE, BASIC_CHALLENGE)
        .header(CONTENT_LENGTH, 0)
        .finish(empty_body())
}

pub(super) const BASIC_ON_PLAIN_HTTP: &str = "Basic authentication is not accepted over plain HTTP. Use Negotiate or Kerberos (with message encryption), or connect over HTTPS\n";
pub(super) const PLAIN_NEEDS_SEALING: &str = "Plain HTTP requires message-level encryption (multipart/encrypted) after a Negotiate or Kerberos login\n";
pub(super) const BODY_NOT_SEALABLE: &str =
    "message encryption needs a Negotiate or Kerberos login\n";
pub(super) const KERBEROS_NOT_CONFIGURED: &str =
    "Kerberos login is not configured on this Warpgate\n";
pub(super) const KERBEROS_NEEDS_TARGET_PATH: &str =
    "Kerberos logins select the target in the URL: use /<target>/wsman\n";
pub(super) const NTLM_REFUSED: &str = "Warpgate does not accept NTLM. Connect with the server's DNS name (not its IP address) so that Kerberos is used, or use HTTPS with Basic authentication\n";
pub(super) const KERBEROS_REPLAY: &str = "This Kerberos authenticator was already used\n";
pub(super) const KERBEROS_FAILED: &str = "Kerberos authentication failed\n";
pub(super) const KERBEROS_TOO_MANY: &str =
    "Too many Kerberos logins from this address; try again in a minute\n";
pub(super) const KERBEROS_NOT_BOUND: &str = "This Kerberos login is not bound to this TLS connection: the client must send channel bindings (Extended Protection) over HTTPS\n";
pub(super) const KERBEROS_NOT_BOUND_RETRY: &str = "This Kerberos login is not bound to this TLS connection: send channel bindings (Extended Protection) over HTTPS, or log in again now that the server certificate is known\n";
pub(super) const KERBEROS_SID_MISMATCH: &str = "This Kerberos credential belongs to another account than the one that logged in (its SID differs, or the ticket carries no PAC): ask a Warpgate administrator to check the credential's bound SID\n";
pub(super) const KERBEROS_UNKNOWN_PRINCIPAL: &str =
    "This Kerberos principal is not linked to a Warpgate user\n";

pub(super) fn plain_status(
    status: StatusCode,
    text: &'static str,
    challenges: Vec<&'static str>,
) -> Response<ResponseBody> {
    let mut builder = respond(status)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(CONTENT_LENGTH, text.len());
    for value in challenges {
        builder = builder.header(WWW_AUTHENTICATE, value);
    }
    builder.finish(text_body(text))
}

/// Like [`plain`], and the connection is closed afterwards.
pub(super) fn plain_close(status: StatusCode, text: &'static str) -> Response<ResponseBody> {
    respond(status)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(CONTENT_LENGTH, text.len())
        .header(CONNECTION, "close")
        .finish(text_body(text))
}

/// The answer to a request that is not let in because the audit rows of earlier ones are
/// still waiting for the database. The connection is closed so that the retry starts afresh.
pub(super) fn audit_backlog_response() -> Response<ResponseBody> {
    let mut response = plain_close(
        StatusCode::SERVICE_UNAVAILABLE,
        "The audit log is behind, try again in a few seconds\n",
    );
    response.headers_mut().insert(
        http::header::RETRY_AFTER,
        http::HeaderValue::from_static("5"),
    );
    response
}

pub(super) fn refusal_response_for(refusal: Refusal) -> Response<ResponseBody> {
    match refusal {
        Refusal::Unauthorized | Refusal::Rejected(_) => challenge(),
        // the same answer whether the target exists, is a WinRM target or is
        // the user's: the audit log has the reason, the client does not
        Refusal::Forbidden(_) => plain(StatusCode::FORBIDDEN, "Forbidden\n"),
        Refusal::Unavailable => plain(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable\n"),
        Refusal::TooManyConnections => plain(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many connections for this session or user\n",
        ),
        // not a 401: clients take that for a refused credential. The connection is closed
        // so that the client's retry starts from a new one.
        Refusal::ShuttingDown => plain_close(
            StatusCode::SERVICE_UNAVAILABLE,
            "This node is shutting down, try again\n",
        ),
        Refusal::SessionEnded(_) => {
            let mut response = plain_close(
                StatusCode::SERVICE_UNAVAILABLE,
                "This session was just ended, try again in a few seconds\n",
            );
            response.headers_mut().insert(
                http::header::RETRY_AFTER,
                http::HeaderValue::from_static("10"),
            );
            response
        }
    }
}

/// A response whose body is `plaintext`, sealed. A sealing failure closes the
/// connection: the sequence numbers are no longer in step.
pub(super) fn sealed_response(
    gss: &Arc<std::sync::Mutex<GssConnection>>,
    protocol: SealProtocol,
    status: StatusCode,
    plaintext: &[u8],
    mutual: Option<&str>,
) -> Response<ResponseBody> {
    let sealed = gss.lock().map_err(|_| ()).and_then(|mut gss| {
        seal_body(&mut Sealer(&mut gss.ctx), protocol, plaintext).map_err(|_| ())
    });
    match sealed {
        Ok((content_type, sealed)) => {
            let mut builder = respond(status)
                .header(http::header::CONTENT_TYPE, content_type)
                .header(CONTENT_LENGTH, sealed.len());
            if let Some(value) = mutual {
                builder = builder.header(WWW_AUTHENTICATE, value);
            }
            builder.finish(
                Full::new(Bytes::from(sealed))
                    .map_err(|never| match never {})
                    .boxed_unsync(),
            )
        }
        Err(_) => plain_close(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not encrypt the response\n",
        ),
    }
}

/// Marks a response that is not to be sent: the connection is closed instead.
#[derive(Clone, Copy)]
pub(super) struct AbortConnection;

/// The error a request handler gives hyper to have the connection closed.
#[derive(Debug)]
pub(super) struct ConnectionAborted;

impl std::fmt::Display for ConnectionAborted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the connection was closed without an answer")
    }
}

impl std::error::Error for ConnectionAborted {}

/// What an administrator's kill does to a request that is waiting or arrives
/// on a connection of the ended session: the connection is closed, with no
/// answer. A 401 would be taken by PowerShell for a refused credential (it
/// asks for new ones or gives up with "access denied"), where a closed
/// connection is just a connection that dropped.
pub(super) fn session_ended() -> Response<ResponseBody> {
    let mut response = plain_close(StatusCode::SERVICE_UNAVAILABLE, "Session ended\n");
    response.extensions_mut().insert(AbortConnection);
    response
}

/// What the client is told when Warpgate refuses a request itself.
pub(super) fn refusal_response(
    refusal: &AuditRefusal,
    receive: bool,
    message_id: Option<&str>,
) -> Response<ResponseBody> {
    match refusal.kind {
        RefusalKind::Unauditable => plain(
            StatusCode::BAD_REQUEST,
            "Warpgate refuses requests it cannot audit: the request is malformed or uses an unsupported encoding\n",
        ),
        _ => {
            let new_id = uuid::Uuid::new_v4().to_string();
            fault_response(respond::fault_for_refusal(
                refusal, receive, message_id, &new_id,
            ))
        }
    }
}

/// A SOAP fault as the answer to a request: HTTP 500 with the fault as the body.
pub(super) fn fault_response(body: String) -> Response<ResponseBody> {
    respond(StatusCode::INTERNAL_SERVER_ERROR)
        .header(
            http::header::CONTENT_TYPE,
            "application/soap+xml;charset=UTF-8",
        )
        .header(CONTENT_LENGTH, body.len())
        .finish(
            Full::new(Bytes::from(body))
                .map_err(|never| match never {})
                .boxed_unsync(),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::auth;

    #[test]
    fn a_request_refused_for_the_audit_backlog_says_when_to_come_back() {
        let response = audit_backlog_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(response.headers().contains_key(http::header::RETRY_AFTER));
        assert_eq!(
            response.headers().get(CONNECTION).map(|v| v.as_bytes()),
            Some(&b"close"[..])
        );
    }

    #[test]
    fn the_client_cannot_tell_which_target_refusal_it_got() {
        let answer = |reason| {
            let response =
                refusal_response_for(Refusal::Forbidden(Box::new(auth::TargetRefusal {
                    user_id: warpgate_common::UserId(uuid::Uuid::nil()),
                    username: "alice".into(),
                    target_name: "web".into(),
                    reason,
                })));
            (response.status(), response.headers().clone())
        };
        let first = answer(auth::REASON_UNKNOWN_TARGET);
        assert_eq!(first.0, StatusCode::FORBIDDEN);
        for reason in [
            auth::REASON_NOT_WINRM_TARGET,
            auth::REASON_NOT_AUTHORIZED,
            auth::REASON_TICKET_OTHER_TARGET,
        ] {
            assert_eq!(answer(reason), first);
        }
        // a refused login is the plain challenge, whatever the reason
        let a = refusal_response_for(Refusal::Rejected("login refused: the account is locked"));
        let b = refusal_response_for(Refusal::Unauthorized);
        assert_eq!(a.status(), b.status());
        assert_eq!(a.headers(), b.headers());
    }

    #[test]
    fn a_killed_session_closes_connections_instead_of_answering_401() {
        let response = session_ended();
        assert!(response.extensions().get::<AbortConnection>().is_some());
        assert_ne!(response.status(), StatusCode::UNAUTHORIZED);
        // and a login that would restart it is a 503 with a retry hint, never a challenge
        let answer = refusal_response_for(Refusal::SessionEnded(Box::new(auth::TargetRefusal {
            user_id: warpgate_common::UserId(uuid::Uuid::nil()),
            username: "alice".into(),
            target_name: "web".into(),
            reason: "session ended",
        })));
        assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(answer.headers().get(WWW_AUTHENTICATE).is_none());
        assert!(answer.headers().contains_key(http::header::RETRY_AFTER));
    }

    #[test]
    fn a_fault_answer_is_a_500_soap_document_never_a_401() {
        let response = fault_response("<s:Envelope/>".to_owned());
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            response.headers().get(http::header::CONTENT_TYPE).unwrap(),
            "application/soap+xml;charset=UTF-8"
        );
        assert!(response.headers().get(WWW_AUTHENTICATE).is_none());
    }

    #[test]
    fn a_login_at_a_stopping_node_is_a_503_that_closes_the_connection() {
        let answer = refusal_response_for(Refusal::ShuttingDown);
        assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(answer.headers().get(CONNECTION).unwrap(), "close");
        assert!(answer.headers().get(WWW_AUTHENTICATE).is_none());
    }
}
