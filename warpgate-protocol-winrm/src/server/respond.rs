//! What Warpgate itself answers (not the target): request header checks and
//! the WS-Man fault for a shell the user does not own.

use http::HeaderMap;
use http::header::{CONTENT_ENCODING, CONTENT_TYPE, HeaderValue};

use crate::audit::RefusalKind;

/// The only content type forwarded to the target.
pub const SOAP_CONTENT_TYPE: &str = "application/soap+xml;charset=UTF-8";

/// Checks the headers that decide how the target would read the body.
///
/// The audit parser reads the body as UTF-8 SOAP and knows nothing of
/// compression or other charsets. Anything that could make the target read
/// something else is refused (415), so what is audited is what is executed:
/// - `Content-Encoding` other than `identity`, or repeated;
/// - a `Content-Type` other than `application/soap+xml`, repeated, or with a
///   charset other than UTF-8 or UTF-16 (a UTF-16 body is converted to UTF-8 when it is read, and
///   the forwarded request says UTF-8). (A missing one is accepted; the forwarded
///   request always carries [`SOAP_CONTENT_TYPE`].)
///
/// A `multipart/encrypted` body is allowed only when `allow_encrypted` (the
/// connection has a GSS login); its content is checked after unsealing.
pub fn check_content_headers(
    headers: &HeaderMap,
    allow_encrypted: bool,
) -> Result<(), &'static str> {
    let mut encodings = headers.get_all(CONTENT_ENCODING).iter();
    if let Some(first) = encodings.next() {
        let identity = first
            .to_str()
            .is_ok_and(|value| value.trim().eq_ignore_ascii_case("identity"));
        if !identity || encodings.next().is_some() {
            return Err("compressed or encoded request bodies are not supported");
        }
    }
    let mut types = headers.get_all(CONTENT_TYPE).iter();
    let Some(content_type) = types.next() else {
        return Ok(());
    };
    if types.next().is_some() {
        return Err("more than one Content-Type header");
    }
    let Ok(content_type) = content_type.to_str() else {
        return Err("unreadable Content-Type");
    };
    // A sealed body is checked when it is opened: what matters is the content
    // inside, which the audit parser reads like any other envelope
    if allow_encrypted && warpgate_winrm_seal::is_encrypted_content_type(content_type) {
        return Ok(());
    }
    let mut parts = content_type.split(';');
    let essence = parts.next().unwrap_or_default().trim();
    if !essence.eq_ignore_ascii_case("application/soap+xml") {
        return Err("only application/soap+xml requests are supported");
    }
    for parameter in parts {
        let Some((name, value)) = parameter.split_once('=') else {
            continue;
        };
        // UTF-16 is converted before anything reads the body (see `utf8_request`)
        if name.trim().eq_ignore_ascii_case("charset")
            && !["utf-8", "utf-16", "utf-16le", "utf-16be"]
                .iter()
                .any(|known| value.trim().trim_matches('"').eq_ignore_ascii_case(known))
        {
            return Err("only UTF-8 and UTF-16 requests are supported");
        }
    }
    Ok(())
}

pub const fn soap_content_type() -> HeaderValue {
    HeaderValue::from_static(SOAP_CONTENT_TYPE)
}

fn xml_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// The WS-Man fault answered to a request that names a shell the user does
/// not own. It is the fault Windows sends for an unknown shell
/// (`w:InvalidSelectors`, HTTP 500): the client treats the shell as gone and
/// learns nothing about whether it exists for someone else. The reason text
/// says Warpgate refused it.
pub fn shell_fault(relates_to: Option<&str>, message_id: &str) -> String {
    fault(
        relates_to,
        message_id,
        "w:InvalidSelectors",
        "Warpgate refused the request: the shell does not exist or was not created by this user.",
        "http://schemas.dmtf.org/wbem/wsman/1/wsman/faultDetail/UnexpectedSelectors",
    )
}

/// The WS-Man fault answered to a WMI/CIM or other non-shell request of a
/// target that does not allow them (`allow_wmi`), with a reason the client
/// shows.
pub fn non_shell_fault(relates_to: Option<&str>, message_id: &str) -> String {
    fault(
        relates_to,
        message_id,
        "w:AccessDenied",
        "Warpgate refused the request: WMI/CIM and other non-shell WS-Man requests are not allowed for this target. An administrator can allow them in the target's WinRM options (allow WMI/CIM requests).",
        "http://schemas.dmtf.org/wbem/wsman/1/wsman/faultDetail/UnexpectedSelectors",
    )
}

/// The WS-Man fault answered to a request Warpgate cannot audit (malformed,
/// or in an encoding it does not read). It is sent sealed on a sealed
/// connection, where a plaintext HTTP error would be a protocol violation
/// the client cannot show.
pub fn unauditable_fault(relates_to: Option<&str>, message_id: &str) -> String {
    fault(
        relates_to,
        message_id,
        "w:SchemaValidationError",
        "Warpgate refused the request: it cannot audit a request that is malformed or in an unsupported encoding.",
        "http://schemas.dmtf.org/wbem/wsman/1/wsman/faultDetail/MissingValues",
    )
}

/// The WS-Man fault answered to a request that names the id of a shell that exists or is being
/// closed (`w:AlreadyExists`).
pub fn shell_exists_fault(relates_to: Option<&str>, message_id: &str) -> String {
    fault(
        relates_to,
        message_id,
        "w:AlreadyExists",
        "Warpgate refused the request: a shell with this id exists or is being closed. Choose another id, or wait a moment and try again.",
        "http://schemas.dmtf.org/wbem/wsman/1/wsman/faultDetail/AmbiguousSelectors",
    )
}

/// The WS-Man fault answered to a request for a PowerShell shell that Warpgate cannot audit
/// because it audits as many as it can hold (`w:QuotaLimit`).
pub fn shell_limit_fault(relates_to: Option<&str>, message_id: &str) -> String {
    fault(
        relates_to,
        message_id,
        "w:QuotaLimit",
        "Warpgate refused the request: this session has as many PowerShell shells open as Warpgate can audit. Close shells you no longer use and try again.",
        "http://schemas.dmtf.org/wbem/wsman/1/wsman/faultDetail/MaxShellsPerUser",
    )
}

/// The WS-Man fault answered to a PowerShell request that continues a message whose start
/// Warpgate did not see on this node (`w:InternalError`).
pub fn continuation_unknown_fault(relates_to: Option<&str>, message_id: &str) -> String {
    fault(
        relates_to,
        message_id,
        "w:InternalError",
        "Warpgate refused the request: it continues a PowerShell message that was not started through this Warpgate node, so it cannot be audited. The shell can still be used; run the command again.",
        "http://schemas.dmtf.org/wbem/wsman/1/wsman/faultDetail/InvalidValues",
    )
}

/// The WS-Man fault answered to a request that Warpgate cannot audit whole: PowerShell data it
/// cannot decode, or a WS-Man action it does not know (`w:InternalError`). The reason is in the
/// audit event `WinRmRequestBlocked1`.
pub fn undecodable_fault(relates_to: Option<&str>, message_id: &str) -> String {
    fault(
        relates_to,
        message_id,
        "w:InternalError",
        "Warpgate refused the request: it carries data or an operation that Warpgate cannot read in full, so it cannot be audited. The shell can still be used. The reason is in the audit log (WinRmRequestBlocked1).",
        "http://schemas.dmtf.org/wbem/wsman/1/wsman/faultDetail/InvalidValues",
    )
}

/// The WS-Man fault answered to a request while Warpgate cannot tell whose shells exist
/// (`w:InternalError`).
pub fn state_unavailable_fault(relates_to: Option<&str>, message_id: &str) -> String {
    fault(
        relates_to,
        message_id,
        "w:InternalError",
        "Warpgate refused the request: it cannot check right now whose shell this is. Try again in a moment.",
        "http://schemas.dmtf.org/wbem/wsman/1/wsman/faultDetail/UnexpectedSelectors",
    )
}

/// The WS-Man fault answered to a `Receive` that Warpgate could not forward because the shell
/// state was unavailable: the routine end of a long poll (`w:TimedOut`, code 2150858793), after
/// which every client polls again. Nothing was dequeued from the target.
pub fn operation_timeout_fault(relates_to: Option<&str>, message_id: &str) -> String {
    let relates = relates_to.map_or_else(String::new, |id| {
        format!("<a:RelatesTo>{}</a:RelatesTo>", xml_escape(id))
    });
    format!(
        concat!(
            r#"<s:Envelope xml:lang="en-US" xmlns:s="http://www.w3.org/2003/05/soap-envelope" "#,
            r#"xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" "#,
            r#"xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" "#,
            r#"xmlns:f="http://schemas.microsoft.com/wbem/wsman/1/wsmanfault">"#,
            "<s:Header>",
            "<a:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:To>",
            "<a:Action>http://schemas.dmtf.org/wbem/wsman/1/wsman/fault</a:Action>",
            "<a:MessageID>uuid:{message_id}</a:MessageID>{relates}",
            "</s:Header><s:Body><s:Fault>",
            "<s:Code><s:Value>s:Receiver</s:Value>",
            "<s:Subcode><s:Value>w:TimedOut</s:Value></s:Subcode></s:Code>",
            r#"<s:Reason><s:Text xml:lang="en-US">{reason}</s:Text></s:Reason>"#,
            r#"<s:Detail><f:WSManFault Code="2150858793"><f:Message>{reason}</f:Message>"#,
            "</f:WSManFault></s:Detail>",
            "</s:Fault></s:Body></s:Envelope>"
        ),
        message_id = message_id,
        relates = relates,
        reason = "The WS-Management service cannot complete the operation within the time specified in OperationTimeout.",
    )
}

/// The WS-Man fault a real server answers to the pending `Receive` of a shell it disconnects
/// (`w:InternalError`, code 2150859230, measured against Windows Server 2022). Windows PowerShell
/// 5.1 takes it for the end of its `Disconnect`: `Disconnect-PSSession` returns and the session
/// is `Disconnected` until `Connect-PSSession`. A `w:TimedOut` fault would leave it `Broken`.
/// The reason is the refusal text, for a client that shows it.
pub fn receive_disconnected_fault(relates_to: Option<&str>, message_id: &str) -> String {
    let relates = relates_to.map_or_else(String::new, |id| {
        format!("<a:RelatesTo>{}</a:RelatesTo>", xml_escape(id))
    });
    format!(
        concat!(
            r#"<s:Envelope xml:lang="en-US" xmlns:s="http://www.w3.org/2003/05/soap-envelope" "#,
            r#"xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" "#,
            r#"xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" "#,
            r#"xmlns:f="http://schemas.microsoft.com/wbem/wsman/1/wsmanfault">"#,
            "<s:Header>",
            "<a:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:To>",
            "<a:Action>http://schemas.dmtf.org/wbem/wsman/1/wsman/fault</a:Action>",
            "<a:MessageID>uuid:{message_id}</a:MessageID>{relates}",
            "</s:Header><s:Body><s:Fault>",
            "<s:Code><s:Value>s:Receiver</s:Value>",
            "<s:Subcode><s:Value>w:InternalError</s:Value></s:Subcode></s:Code>",
            r#"<s:Reason><s:Text xml:lang="en-US">{reason}</s:Text></s:Reason>"#,
            r#"<s:Detail><f:WSManFault Code="2150859230"><f:Message>{reason}</f:Message>"#,
            "</f:WSManFault></s:Detail>",
            "</s:Fault></s:Body></s:Envelope>"
        ),
        message_id = message_id,
        relates = relates,
        reason = xml_escape(DISCONNECT_REFUSED_TEXT),
    )
}

/// The WS-Man fault answered when the target's answer cannot be audited and is not released
/// (it is larger than Warpgate holds, or the audit cannot run), where the refusal is known
/// before the response headers are sent.
pub fn answer_refused_fault(relates_to: Option<&str>, message_id: &str) -> String {
    fault(
        relates_to,
        message_id,
        "w:InternalError",
        "Warpgate could not audit the answer from the target, so the answer was not passed on. The output of this operation is lost; the shell can still be used.",
        "http://schemas.dmtf.org/wbem/wsman/1/wsman/faultDetail/UnexpectedSelectors",
    )
}

/// What an ask-at-connect target answers when no credential can be used for a request. `{target}`
/// is the target's name.
pub const NO_CREDENTIAL_TEXT: &str = "Warpgate: no Windows credential is held for target \"{target}\" on this server. Run Connect-WarpgateSession -Target {target} and try again.";
pub const CREDENTIAL_GONE_TEXT: &str = "Warpgate: the credential for target \"{target}\" expired or was withdrawn. Run Connect-WarpgateSession -Target {target} and try again.";
pub const CREDENTIAL_REFUSED_TEXT: &str = "Warpgate: the target refused the supplied credential for \"{target}\", it was wiped. Supply it again with Connect-WarpgateSession -Target {target}.";
pub const ASK_DISABLED_TEXT: &str = "Warpgate: an administrator turned off credentials supplied at connect time, so target \"{target}\" cannot be used.";

/// What the client is told for `Disconnect` of a shell on an ask-at-connect target: nobody could
/// close the shell once the credential is gone.
pub const DISCONNECT_REFUSED_TEXT: &str = "Warpgate: this target does not keep your credential, so Disconnect-PSSession is not available. Use Remove-PSSession, or ask an administrator to allow it.";

/// The same, as the audit row says it (fixed text).
pub const DISCONNECT_REFUSED_REASON: &str =
    "Disconnect is refused for a target that asks for its credential at connect";

/// The `Disconnect` action of a shell.
const DISCONNECT_ACTION_SUFFIX: &str = "/windows/shell/Disconnect";

/// Whether a WS-Man action is `Disconnect` of a shell.
pub fn is_disconnect_action(action: &str) -> bool {
    action.ends_with(DISCONNECT_ACTION_SUFFIX)
}

/// Why a request to an ask-at-connect target has no credential to go with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialFault {
    /// None was ever held on this node, or it is gone without trace
    NotHeld,
    /// It expired or was withdrawn while the connection was in use
    Gone,
    /// The target refused it just now
    Refused,
    /// The feature is turned off
    Disabled,
}

impl CredentialFault {
    /// The sentence for the client, with the target's name in it.
    #[allow(clippy::literal_string_with_formatting_args)]
    pub fn text(self, target: &str) -> String {
        match self {
            Self::NotHeld => NO_CREDENTIAL_TEXT,
            Self::Gone => CREDENTIAL_GONE_TEXT,
            Self::Refused => CREDENTIAL_REFUSED_TEXT,
            Self::Disabled => ASK_DISABLED_TEXT,
        }
        .replace("{target}", target)
    }

    /// Fixed text for the audit row and the log.
    pub const fn reason(self) -> &'static str {
        match self {
            Self::NotHeld => "no credential is held for the target",
            Self::Gone => "the credential for the target is gone",
            Self::Refused => "the target refused the supplied credential",
            Self::Disabled => "credentials supplied at connect are turned off",
        }
    }
}

/// The WS-Man fault for a request to an ask-at-connect target that has no usable credential.
/// HTTP 500 with a fault, never 401: a 401 makes PowerShell ask for a password again and report
/// "access denied", where a fault's reason text is shown to the person.
pub fn credential_fault(
    why: CredentialFault,
    target: &str,
    relates_to: Option<&str>,
    message_id: &str,
) -> String {
    fault(
        relates_to,
        message_id,
        "w:InternalError",
        &xml_escape(&why.text(target)),
        "http://schemas.dmtf.org/wbem/wsman/1/wsman/faultDetail/InvalidValues",
    )
}

/// The WS-Man fault for `Disconnect` of a shell on an ask-at-connect target.
pub fn disconnect_refused_fault(relates_to: Option<&str>, message_id: &str) -> String {
    fault(
        relates_to,
        message_id,
        "w:InternalError",
        &xml_escape(DISCONNECT_REFUSED_TEXT),
        "http://schemas.dmtf.org/wbem/wsman/1/wsman/faultDetail/InvalidValues",
    )
}

/// [`refusal_fault`] for a refusal as it was audited: the `Disconnect` refusal has a fault of its own.
pub fn fault_for_refusal(
    refusal: &crate::audit::Refusal,
    receive: bool,
    relates_to: Option<&str>,
    message_id: &str,
) -> String {
    if refusal.reason == DISCONNECT_REFUSED_REASON {
        return disconnect_refused_fault(relates_to, message_id);
    }
    refusal_fault(refusal.kind, receive, relates_to, message_id)
}

/// The fault Warpgate answers with when it refuses a request of the kind `kind`.
/// `receive`: the request is a `Receive`, which a client takes a timeout for, not an error, when
/// the shell state is unavailable.
pub fn refusal_fault(
    kind: RefusalKind,
    receive: bool,
    relates_to: Option<&str>,
    message_id: &str,
) -> String {
    match kind {
        RefusalKind::StateUnavailable if receive => operation_timeout_fault(relates_to, message_id),
        RefusalKind::Unauditable => unauditable_fault(relates_to, message_id),
        RefusalKind::ShellNotOwned | RefusalKind::ShellUnknown => {
            shell_fault(relates_to, message_id)
        }
        RefusalKind::NonShellDenied => non_shell_fault(relates_to, message_id),
        RefusalKind::StateUnavailable => state_unavailable_fault(relates_to, message_id),
        RefusalKind::ShellExists => shell_exists_fault(relates_to, message_id),
        RefusalKind::ShellLimit => shell_limit_fault(relates_to, message_id),
        RefusalKind::ContinuationUnknown => continuation_unknown_fault(relates_to, message_id),
        RefusalKind::Undecodable => undecodable_fault(relates_to, message_id),
        // never an answer to the client: it is told with an HTTP error
        RefusalKind::NotForwarded => state_unavailable_fault(relates_to, message_id),
    }
}

fn fault(
    relates_to: Option<&str>,
    message_id: &str,
    subcode: &str,
    reason: &str,
    detail: &str,
) -> String {
    let relates = relates_to.map_or_else(String::new, |id| {
        format!("<a:RelatesTo>{}</a:RelatesTo>", xml_escape(id))
    });
    format!(
        concat!(
            r#"<s:Envelope xml:lang="en-US" xmlns:s="http://www.w3.org/2003/05/soap-envelope" "#,
            r#"xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" "#,
            r#"xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd">"#,
            "<s:Header>",
            // Windows clients reject a response without a `To` ("the element a:To is
            // missing"), which hides the fault's reason text
            "<a:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:To>",
            "<a:Action>http://schemas.dmtf.org/wbem/wsman/1/wsman/fault</a:Action>",
            "<a:MessageID>uuid:{message_id}</a:MessageID>{relates}",
            "</s:Header><s:Body><s:Fault>",
            "<s:Code><s:Value>s:Sender</s:Value>",
            "<s:Subcode><s:Value>{subcode}</s:Value></s:Subcode></s:Code>",
            r#"<s:Reason><s:Text xml:lang="en-US">{reason}"#,
            "</s:Text></s:Reason>",
            "<s:Detail><w:FaultDetail>{detail}",
            "</w:FaultDetail></s:Detail>",
            "</s:Fault></s:Body></s:Envelope>"
        ),
        message_id = message_id,
        relates = relates,
        subcode = subcode,
        reason = reason,
        detail = detail,
    )
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use warpgate_winrm_soap::{Limits, Operation, parse_envelope};

    use super::*;

    #[test]
    fn the_credential_faults_name_the_target_and_the_wrapper() {
        for why in [
            CredentialFault::NotHeld,
            CredentialFault::Gone,
            CredentialFault::Refused,
        ] {
            let text = why.text("prod web");
            assert!(text.contains("\"prod web\"") || text.contains("-Target prod web"));
            assert!(
                text.contains("Connect-WarpgateSession -Target prod web"),
                "{text}"
            );
            assert!(text.starts_with("Warpgate: "));
        }
        assert_eq!(
            CredentialFault::NotHeld.text("srv1"),
            "Warpgate: no Windows credential is held for target \"srv1\" on this server. Run Connect-WarpgateSession -Target srv1 and try again."
        );
        // "stored" must not appear in the text shown to a user whose credential is not stored
        assert!(!CredentialFault::Refused.text("t").contains("stored"));
    }

    #[test]
    fn the_credential_fault_is_a_readable_soap_fault_with_the_target_escaped() {
        let xml = credential_fault(CredentialFault::NotHeld, "a<b&\"c", Some("uuid:1"), "m1");
        assert!(xml.contains("<s:Fault>"));
        assert!(xml.contains("a&lt;b&amp;&quot;c"));
        assert!(!xml.contains("a<b"));
        assert!(xml.contains("Connect-WarpgateSession"));
        assert!(xml.contains("<a:RelatesTo>uuid:1</a:RelatesTo>"));
    }

    #[test]
    fn a_receive_ended_by_a_refused_disconnect_gets_the_fault_a_real_server_sends() {
        let xml = receive_disconnected_fault(Some("uuid:ABC"), "m");
        assert!(xml.contains(r#"Code="2150859230""#));
        assert!(xml.contains("<s:Value>s:Receiver</s:Value>"));
        assert!(xml.contains("<s:Value>w:InternalError</s:Value>"));
        assert!(xml.contains("<a:RelatesTo>uuid:ABC</a:RelatesTo>"));
        assert!(xml.contains("Disconnect-PSSession is not available"));
        // a Windows client rejects an answer without a `To`
        assert!(xml.contains("<a:To>"));
        // not the routine end of a long poll: a client would poll again, and PowerShell 5.1
        // would leave the session `Broken`
        assert!(!xml.contains("w:TimedOut"));
        // the same fault, field for field, as the one Windows Server 2022 sent
        let real = include_str!(
            "../../../warpgate-winrm-soap/tests/fixtures/lab_ps51_psrp_receive_disconnected_resp.xml"
        );
        for part in [
            "<s:Value>s:Receiver</s:Value>",
            "<s:Value>w:InternalError</s:Value>",
            r#"Code="2150859230""#,
            "<a:Action>http://schemas.dmtf.org/wbem/wsman/1/wsman/fault</a:Action>",
        ] {
            assert!(real.contains(part) && xml.contains(part), "{part}");
        }
    }

    #[test]
    fn disconnect_has_a_fault_of_its_own() {
        let xml = disconnect_refused_fault(None, "m");
        assert!(xml.contains("Disconnect-PSSession is not available"));
        assert!(xml.contains("Remove-PSSession"));
        let refusal = crate::audit::Refusal {
            kind: RefusalKind::NotForwarded,
            status: 500,
            reason: DISCONNECT_REFUSED_REASON,
        };
        assert_eq!(fault_for_refusal(&refusal, false, None, "m"), xml);
        assert!(is_disconnect_action(
            "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Disconnect"
        ));
        assert!(!is_disconnect_action(
            "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive"
        ));
    }

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(
                http::HeaderName::from_static(name),
                HeaderValue::from_static(value),
            );
        }
        map
    }

    #[test]
    fn what_real_clients_send_is_accepted() {
        for value in [
            "application/soap+xml;charset=UTF-8",
            "application/soap+xml; charset=utf-8",
            "Application/SOAP+XML;charset=\"UTF-8\"",
            "application/soap+xml;charset=UTF-16",
            "application/soap+xml",
        ] {
            assert_eq!(
                check_content_headers(&headers(&[("content-type", value)]), false),
                Ok(()),
                "{value}"
            );
        }
        assert_eq!(check_content_headers(&HeaderMap::new(), false), Ok(()));
        assert_eq!(
            check_content_headers(&headers(&[("content-encoding", "identity")]), false),
            Ok(())
        );
    }

    #[test]
    fn anything_that_changes_how_the_body_is_read_is_refused() {
        for pairs in [
            vec![("content-encoding", "gzip")],
            vec![
                ("content-encoding", "identity"),
                ("content-encoding", "gzip"),
            ],
            vec![("content-type", "application/soap+xml;charset=ISO-8859-1")],
            vec![("content-type", "text/xml")],
            vec![(
                "content-type",
                "multipart/encrypted;protocol=\"application/HTTP-SPNEGO-session-encrypted\"",
            )],
            vec![
                ("content-type", "application/soap+xml;charset=UTF-8"),
                ("content-type", "application/soap+xml;charset=UTF-16"),
            ],
        ] {
            assert!(
                check_content_headers(&headers(&pairs), false).is_err(),
                "{pairs:?}"
            );
        }
    }

    #[test]
    fn a_sealed_body_is_allowed_only_for_a_gss_login() {
        let sealed = headers(&[(
            "content-type",
            "multipart/encrypted;protocol=\"application/HTTP-SPNEGO-session-encrypted\";boundary=\"Encrypted Boundary\"",
        )]);
        assert!(check_content_headers(&sealed, false).is_err());
        assert_eq!(check_content_headers(&sealed, true), Ok(()));
        // a content encoding is refused either way
        let encoded = headers(&[
            (
                "content-type",
                "multipart/encrypted;protocol=\"application/HTTP-Kerberos-session-encrypted\";boundary=\"Encrypted Boundary\"",
            ),
            ("content-encoding", "gzip"),
        ]);
        assert!(check_content_headers(&encoded, true).is_err());
    }

    #[test]
    fn a_receive_that_was_not_forwarded_is_answered_with_the_timeout_of_a_long_poll() {
        let xml = refusal_fault(RefusalKind::StateUnavailable, true, Some("uuid:1"), "ID");
        let envelope = parse_envelope(xml.as_bytes(), &Limits::default()).unwrap();
        let Operation::Fault(fault) = envelope.classify() else {
            panic!("not a fault");
        };
        assert_eq!(fault.wsman_code.as_deref(), Some("2150858793"));
        assert_eq!(fault.subcode.as_deref(), Some("w:TimedOut"));
        assert!(envelope.header.to.is_some());
        // any other request is told the state is unavailable
        let xml = refusal_fault(RefusalKind::StateUnavailable, false, None, "ID");
        let envelope = parse_envelope(xml.as_bytes(), &Limits::default()).unwrap();
        let Operation::Fault(fault) = envelope.classify() else {
            panic!("not a fault");
        };
        assert_eq!(fault.subcode.as_deref(), Some("w:InternalError"));
    }

    #[test]
    fn the_fault_is_a_wsman_fault_that_the_classifier_reads() {
        let xml = shell_fault(Some("uuid:1&<2>"), "00000000-0000-0000-0000-000000000000");
        let envelope = parse_envelope(xml.as_bytes(), &Limits::default()).unwrap();
        assert_eq!(envelope.header.relates_to.as_deref(), Some("uuid:1&<2>"));
        assert!(envelope.header.to.is_some(), "Windows clients require a To");
        let Operation::Fault(fault) = envelope.classify() else {
            panic!("not a fault");
        };
        assert_eq!(fault.code.as_deref(), Some("s:Sender"));
        assert_eq!(fault.subcode.as_deref(), Some("w:InvalidSelectors"));
        assert!(fault.reason.unwrap().starts_with("Warpgate refused"));
    }
}
