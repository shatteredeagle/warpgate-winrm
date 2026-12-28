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
    /// The connection went away (reset, closed, cut short) after the request that carries the
    /// password was written. The target may have received and counted it, so the supply keeps
    /// its place in the lockout budget, like for [`Verdict::TimedOut`].
    Dropped,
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

/// Whether a failure of `send` may come after the request with the password was written. A
/// request that was refused before it left (it cannot be built, the target has no host, a
/// reconnect failed) sent nothing; a failure of the HTTP exchange itself (a reset, an end of
/// stream, a cut answer) may have come after the target read the `Authorization` header.
const fn password_may_have_been_sent(error: &WinRmClientError) -> bool {
    matches!(
        error,
        WinRmClientError::Http(_)
            | WinRmClientError::Body(_)
            | WinRmClientError::ConnectionClosed
            | WinRmClientError::BadSealedResponse(_)
    )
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
    // The error says whether the request with the password may have been written: connecting
    // (TCP, TLS) sends nothing of it, the request does
    let attempt = async {
        let mut client = UpstreamClient::connect_with_password(&probe, password)
            .await
            .map_err(|error| (false, error))?;
        let response = client
            .send(UpstreamRequest {
                headers: http::HeaderMap::new(),
                body: Bytes::from_static(IDENTIFY.as_bytes()),
            })
            .await
            .map_err(|error| (password_may_have_been_sent(&error), error))?;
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
        Ok::<_, (bool, WinRmClientError)>((parts.status, wsman))
    };
    match tokio::time::timeout(VERIFY_TIMEOUT, attempt).await {
        Ok(Ok((status, wsman))) => classify(status, wsman),
        Ok(Err((_, WinRmClientError::PinMismatch(_)))) => Verdict::Certificate,
        Ok(Err((true, error))) => {
            warn!(%error, host = %options.host, "The WinRM target dropped the connection after a supplied credential was sent");
            Verdict::Dropped
        }
        Ok(Err((false, error))) => {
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

    /// The Python fake WS-Man target (`tests/winrm_fake_server.py`), on a TLS port, with its
    /// own certificate that the options trust.
    struct Fake {
        child: tokio::process::Child,
        port: u16,
        dir: std::path::PathBuf,
    }

    impl Drop for Fake {
        fn drop(&mut self) {
            let _ = self.child.start_kill();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    impl Fake {
        async fn start(extra: &[&str]) -> Self {
            let script =
                std::path::PathBuf::from(std::env::var("WINRM_FAKE_SERVER").unwrap_or_else(|_| {
                    format!(
                        "{}/../tests/winrm_fake_server.py",
                        env!("CARGO_MANIFEST_DIR")
                    )
                }));
            let python = std::env::var("WINRM_FAKE_PYTHON").unwrap_or_else(|_| "python3".into());
            let dir =
                std::env::temp_dir().join(format!("winrm-fake-verify-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            let child = tokio::process::Command::new(python)
                .arg("-I")
                .arg(&script)
                .arg("--cert-dir")
                .arg(dir.join("certs"))
                .arg("--log")
                .arg(dir.join("log.jsonl"))
                .arg("--ready-file")
                .arg(dir.join("ready"))
                .args(extra)
                .stdout(std::process::Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let mut fake = Self {
                child,
                port: 0,
                dir,
            };
            for _ in 0..100 {
                if let Ok(text) = std::fs::read_to_string(fake.dir.join("ready"))
                    && let Ok(port) = text.trim().parse()
                {
                    fake.port = port;
                    return fake;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            panic!("fake server did not start");
        }

        fn options(&self, port: u16) -> TargetWinRmOptions {
            let ca = std::fs::read_to_string(self.dir.join("certs/winrm.crt.pem")).unwrap();
            serde_json::from_value(serde_json::json!({
                "host": "127.0.0.1",
                "port": port,
                "username": "",
                "auth": {"kind": "ask_at_connect", "protocol": "basic", "ttl_minutes": 60},
                "tls": {"mode": "preferred", "verify": true, "ca": ca},
            }))
            .unwrap()
        }
    }

    #[tokio::test]
    async fn a_reset_after_the_password_was_sent_keeps_the_place_but_no_connection_refunds_it() {
        const PASSWORD: &str = "fake-winrm-password";
        // the control: a good login is accepted, a wrong password is refused
        let good = Fake::start(&[]).await;
        let options = good.options(good.port);
        assert_eq!(
            verify(&options, "winuser", PASSWORD).await,
            Verdict::Accepted
        );
        assert_eq!(verify(&options, "winuser", "wrong").await, Verdict::Refused);

        // the target reads the request with the password and then resets the connection
        let resetting = Fake::start(&["--drop", "Identify"]).await;
        assert_eq!(
            verify(&resetting.options(resetting.port), "winuser", PASSWORD).await,
            Verdict::Dropped
        );

        // nothing listens: the connection never opened, so nothing carried the password
        let closed = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        assert_eq!(
            verify(&good.options(closed), "winuser", PASSWORD).await,
            Verdict::Unreachable
        );
    }

    #[test]
    fn only_a_failure_of_the_exchange_may_have_carried_the_password() {
        assert!(!password_may_have_been_sent(&WinRmClientError::NoHost));
        assert!(!password_may_have_been_sent(
            &WinRmClientError::InvalidRequest("x".into())
        ));
        assert!(!password_may_have_been_sent(
            &WinRmClientError::ConnectTimeout
        ));
        assert!(!password_may_have_been_sent(&WinRmClientError::Connect(
            std::io::Error::other("x")
        )));
        assert!(!password_may_have_been_sent(&WinRmClientError::Tls(
            std::io::Error::other("x")
        )));
        assert!(password_may_have_been_sent(
            &WinRmClientError::ConnectionClosed
        ));
        assert!(password_may_have_been_sent(
            &WinRmClientError::BadSealedResponse("x".into())
        ));
    }
}
