//! The one harmless request that checks a supplied password against the target.
//!
//! WS-Man over HTTP authenticates before it looks at the request, so a wrong account or
//! password is answered 401 whatever the request is. The request used is a WS-Identify
//! (`wsmid:Identify`) posted to `/wsman` with the Basic header: it names no resource, creates
//! nothing (no shell, no command, no session on the target), reads no configuration, and needs
//! no right beyond a successful login. It is what `Test-WSMan -Credential` sends. A good login
//! therefore proves the password but not that the account may open a shell: an account without
//! that right is refused later, by the target, with a SOAP fault that is not a credential
//! refusal.
//!
//! The password reaches the client as a borrowed `&str` of the zeroizing buffer; the client
//! builds the `Authorization` header from it in wiped buffers (`basic_authorization`), and the
//! header value is wiped when its last clone goes. What hyper copies into its write buffer and
//! rustls into its record buffers is freed with the connection but not cleared (a library
//! residual; the `zero-on-free` feature of the binary clears it).

use std::time::Duration;

use bytes::Bytes;
use http::StatusCode;
use http_body_util::BodyExt;
use tracing::warn;
use warpgate_common::{MaybeSecretRef, TargetWinRmOptions, WinRmTargetAuth, WinRmTargetBasicAuth};

use crate::client::{UpstreamClient, UpstreamRequest, WinRmClientError};

/// How long the whole check may take, connecting included.
pub const VERIFY_TIMEOUT: Duration = Duration::from_secs(20);

const IDENTIFY: &str = concat!(
    r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" "#,
    r#"xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd">"#,
    "<s:Header/><s:Body><wsmid:Identify/></s:Body></s:Envelope>"
);

/// What the target said.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Verdict {
    /// Answered the request: the login is good
    Accepted,
    /// 401: the account or the password is not accepted. This is the one answer that counts
    /// toward the lockout budget (it is what a Windows WinRM listener gives for a wrong
    /// password, and what the target counts as a failed logon).
    Refused,
    /// 403: the target will not serve this account (not allowed to use WinRM, a front end in
    /// the way). Nothing is stored, but it is not a wrong-password guess: the logon is not
    /// known to have failed on the target, so it does not count toward the lockout budget.
    Denied,
    /// An answer that is a WS-Man answer other than a refusal (a SOAP fault from a WinRM
    /// listener, with a 400 or 500 status): it did not refuse the login, which is all this
    /// check asks, so the credential is stored and the first command shows what else is wrong
    NotRefused,
    /// An answer that does not look like a WinRM listener (a 404, a web server's page, a
    /// proxy error): nothing proves the login was checked, so nothing is stored
    NotWsMan,
    /// No answer: not reachable, no TLS
    Unreachable,
    /// No answer in time. The target may have received the password and counted it, so the
    /// supply keeps its place in the lockout budget (see `SupplyPermit::timed_out`).
    TimedOut,
    /// The target's certificate is not the pinned one
    Certificate,
}

/// What the status of the target's answer, and whether its body is a WS-Man envelope, mean for
/// the login.
pub const fn classify(status: StatusCode, wsman_body: bool) -> Verdict {
    match status.as_u16() {
        401 => Verdict::Refused,
        403 => Verdict::Denied,
        200..=299 => Verdict::Accepted,
        // a WinRM listener answers an unusable request with a SOAP fault (500, sometimes 400)
        400 | 500 if wsman_body => Verdict::NotRefused,
        _ => Verdict::NotWsMan,
    }
}

/// Whether `body` is a SOAP envelope, the way every answer of a WinRM listener is. Only the
/// start is read; nothing of it is kept.
fn looks_like_wsman(body: &[u8]) -> bool {
    let text = String::from_utf8_lossy(body);
    text.contains("Envelope") && (text.contains("wsman") || text.contains("soap"))
}

/// Largest answer read to tell a WinRM listener from something else.
const ANSWER_LIMIT: usize = 64 * 1024;

/// The options to reach the target with the supplied account over Basic. The stored password
/// of a Basic target is not used by the client call, which takes the password it is given.
fn probe_options(options: &TargetWinRmOptions, account: &str) -> TargetWinRmOptions {
    let mut probe = options.clone();
    probe.username = account.to_owned();
    probe.auth = WinRmTargetAuth::Basic(WinRmTargetBasicAuth {
        password: MaybeSecretRef::default(),
    });
    probe
}

/// Sends the Identify with `account` and `password` and says what came back.
pub async fn verify(options: &TargetWinRmOptions, account: &str, password: &str) -> Verdict {
    // Defence in depth (the target form refuses this setting): the password is not sent to a
    // certificate nobody checks. Nothing reaches the target.
    if !options.tls.verify && !options.tls.is_pinned() {
        warn!(host = %options.host, "A supplied credential is not checked against a WinRM target whose certificate is neither verified nor pinned");
        return Verdict::Certificate;
    }
    let probe = probe_options(options, account);
    let attempt = async {
        let mut client = UpstreamClient::connect_with_password(&probe, password).await?;
        let response = client
            .send(UpstreamRequest {
                headers: http::HeaderMap::new(),
                body: Bytes::from_static(IDENTIFY.as_bytes()),
            })
            .await?;
        let (parts, body) = response.into_parts();
        let wsman = if matches!(parts.status.as_u16(), 400 | 500) {
            let bytes = http_body_util::Limited::new(body, ANSWER_LIMIT)
                .collect()
                .await
                .map_or_else(|_| Bytes::new(), http_body_util::Collected::to_bytes);
            looks_like_wsman(&bytes)
        } else {
            false
        };
        Ok::<_, WinRmClientError>((parts.status, wsman))
    };
    match tokio::time::timeout(VERIFY_TIMEOUT, attempt).await {
        Ok(Ok((status, wsman))) => classify(status, wsman),
        Ok(Err(WinRmClientError::PinMismatch(_))) => Verdict::Certificate,
        Ok(Err(error)) => {
            warn!(%error, host = %options.host, "Could not check a supplied credential against the WinRM target");
            Verdict::Unreachable
        }
        Err(_) => {
            warn!(host = %options.host, "Checking a supplied credential against the WinRM target timed out");
            Verdict::TimedOut
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_401_counts_as_a_wrong_password_and_403_is_denied_without_counting() {
        assert_eq!(classify(StatusCode::UNAUTHORIZED, false), Verdict::Refused);
        assert_eq!(classify(StatusCode::FORBIDDEN, false), Verdict::Denied);
        assert_eq!(classify(StatusCode::FORBIDDEN, true), Verdict::Denied);
        assert_eq!(classify(StatusCode::OK, false), Verdict::Accepted);
    }

    #[test]
    fn a_fault_from_a_wsman_listener_does_not_refuse_the_login() {
        assert_eq!(
            classify(StatusCode::INTERNAL_SERVER_ERROR, true),
            Verdict::NotRefused
        );
        assert_eq!(classify(StatusCode::BAD_REQUEST, true), Verdict::NotRefused);
    }

    #[test]
    fn answers_that_are_not_wsman_store_nothing() {
        for status in [
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::BAD_REQUEST,
            StatusCode::NOT_FOUND,
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::BAD_GATEWAY,
        ] {
            assert_eq!(classify(status, false), Verdict::NotWsMan, "{status}");
        }
        // a 404 or 503 with a SOAP-looking body is still not a listener's fault answer
        assert_eq!(classify(StatusCode::NOT_FOUND, true), Verdict::NotWsMan);
        assert_eq!(
            classify(StatusCode::SERVICE_UNAVAILABLE, true),
            Verdict::NotWsMan
        );
    }

    #[test]
    fn a_soap_envelope_is_told_from_a_web_page() {
        assert!(looks_like_wsman(
            br#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><s:Fault/></s:Body></s:Envelope>"#
        ));
        assert!(!looks_like_wsman(
            b"<html><body>Internal Server Error</body></html>"
        ));
        assert!(!looks_like_wsman(b""));
    }

    #[tokio::test]
    async fn a_target_without_certificate_checks_gets_no_password() {
        let options: TargetWinRmOptions = serde_json::from_str(
            r#"{"host":"127.0.0.1","port":1,"auth":{"kind":"ask_at_connect"},
                "tls":{"mode":"required","verify":false}}"#,
        )
        .unwrap();
        // refused before any connection is made (port 1 would be Unreachable otherwise)
        assert_eq!(verify(&options, "alice", "x").await, Verdict::Certificate);
    }

    #[test]
    fn the_identify_request_names_no_resource_and_makes_nothing() {
        for forbidden in [
            "Create",
            "Command",
            "Shell",
            "ResourceURI",
            "Get",
            "Put",
            "Enumerate",
        ] {
            assert!(!IDENTIFY.contains(forbidden), "{forbidden}");
        }
        assert!(IDENTIFY.contains("wsmid:Identify"));
    }

    #[test]
    fn the_probe_uses_the_supplied_account_and_a_basic_login() {
        let options: TargetWinRmOptions = serde_json::from_str(
            r#"{"host":"srv","port":5986,"username":"fixed","domain":"corp.example",
                "auth":{"kind":"ask_at_connect"},"tls":{"mode":"required","verify":true}}"#,
        )
        .unwrap();
        let probe = probe_options(&options, "alice");
        assert_eq!(probe.username, "alice");
        assert!(matches!(probe.auth, WinRmTargetAuth::Basic(_)));
        assert_eq!(probe.host, "srv");
        assert_eq!(crate::client::basic_username(&probe), "alice@corp.example");
    }
}
