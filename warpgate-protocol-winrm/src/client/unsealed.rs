//! The one kind of answer on a sealed target connection that may arrive unsealed.
//!
//! On a plain-HTTP target the link is protected by the sealing alone, so every answer that
//! carries data must come back sealed: an unsealed `200` or `500` is refused as if a man in the
//! middle had stripped the protection (see `send_sealed`). A real Windows server does not seal
//! everything, though. When the WS-Man service refuses to run a request it can answer with a
//! SOAP fault of its own making, and the fault is not sealed (the HTTP stack and the service
//! send errors before or beside the security layer). The clean-up requests at the end of a
//! session are where this shows: Windows PowerShell and PowerShell 7 send a `Signal`, `End`,
//! `Cancel` or `Delete` for a shell or command that the target may already have dropped.
//!
//! Two kinds of unsealed answer are accepted, and nothing else.
//!
//! A. The empty answer to a lone `End` or `Cancel` (verified against Windows Server 2022: HTTP
//!    204, no body). Those two requests have no response message, so there is nothing for a
//!    man in the middle to strip: the status is exactly `204 No Content`, the body is empty and
//!    the request's action is `End` or `Cancel`. Nothing the target sealed was skipped, so the
//!    sequence numbers stay in step and the connection goes on, like after a Cancel and End
//!    pair. A forged one only hides that the target never saw an advisory request.
//!
//! B. A SOAP fault to a teardown request (from the specification and what a Windows service
//!    may do; NOT seen in the lab). The rule, which fails closed on everything else, is that an unsealed answer is accepted when
//! ALL of these hold:
//!
//! 1. the request it answers is a teardown request: its action is `End`, `Cancel`, `Signal` or
//!    `Delete`. No request that starts, feeds or reads anything (`Create`, `Command`, `Send`,
//!    `Receive`, `Connect`, `Disconnect`) is ever answered by an unsealed fault, so a forged
//!    one cannot make Warpgate believe that a shell was not opened or that no data came;
//! 2. the status is `500`, the status of a SOAP fault (an unsealed success is never accepted:
//!    that is exactly what stripping the sealing off a real answer looks like);
//! 3. the body is a well-formed SOAP envelope within the parser's limits (no DOCTYPE, bounded
//!    depth and size) whose body is a `Fault`.
//!
//! Even then the answer is only an error status for the caller: the fault's body is dropped (it
//! is unauthenticated text and must not be shown to the client or recorded as the target's),
//! the shell is not counted as deleted (a failed `Delete` is handled like any failed one), and
//! the connection is not used again, because the target did not seal anything and the sequence
//! numbers cannot be trusted to be in step.

use http::StatusCode;
use warpgate_winrm_soap::{Limits, Operation, parse_envelope, split_documents};

/// The most documents of a Cancel and End body (the same bound the request audit and the
/// sender of the pair use).
const MAX_DOCUMENTS: usize = 4;

/// The actions that end or abandon something, by the end of their URI.
const TEARDOWN_ACTIONS: [&str; 4] = [
    "/wsman/End",
    "/wsman/Cancel",
    "/windows/shell/Signal",
    "/transfer/Delete",
];

/// Whether `request` is one envelope whose action ends with one of `suffixes`.
fn has_action(request: &[u8], suffixes: &[&str]) -> bool {
    parse_envelope(request, &Limits::default())
        .ok()
        .and_then(|envelope| envelope.header.action)
        .is_some_and(|action| suffixes.iter().any(|suffix| action.ends_with(suffix)))
}

/// Applies `check` to the request: to each document when the body holds several (a Cancel and
/// End pair), and to the one envelope otherwise. Every document must pass.
fn every_document(request: &[u8], check: impl Fn(&[u8]) -> bool) -> bool {
    match split_documents(request, MAX_DOCUMENTS) {
        Some(pieces) if pieces.len() >= 2 => pieces.into_iter().all(check),
        _ => check(request),
    }
}

/// Whether every document of `request` is a teardown request.
fn is_teardown_request(request: &[u8]) -> bool {
    every_document(request, |document| has_action(document, &TEARDOWN_ACTIONS))
}

/// Whether an empty answer with `status` to the sealed `request` is what Windows answers a
/// lone `End` or `Cancel`, or a Cancel and End pair, with (rule A in the module documentation).
/// Every document of the request must be an `End` or `Cancel`: a body of several documents
/// that holds anything else never gets an unsealed empty answer. The caller checks that the
/// body is empty.
pub(super) fn is_empty_end_answer(request: &[u8], status: StatusCode) -> bool {
    status == StatusCode::NO_CONTENT
        && every_document(request, |document| {
            has_action(document, &["/wsman/End", "/wsman/Cancel"])
        })
}

/// Whether `body` is a well-formed SOAP envelope whose body is a SOAP `Fault` and nothing else:
/// an envelope that only carries a fault action, or a fault beside data, is not a fault.
fn is_soap_fault(body: &[u8]) -> bool {
    let Ok(envelope) = parse_envelope(body, &Limits::default()) else {
        return false;
    };
    let facts = &envelope.body;
    facts.fault.is_some()
        && facts.root.as_ref().is_some_and(|root| {
            root.local == "Fault"
                && root.namespace.as_deref() == Some("http://www.w3.org/2003/05/soap-envelope")
        })
        && facts.shell.is_none()
        && facts.command_line.is_none()
        && facts.signal.is_none()
        && facts.created.is_none()
        && facts.command_state.is_none()
        && facts.command_id.is_none()
        && facts.connect_xml.is_none()
        && facts.streams_total == 0
        && facts.desired_streams.is_empty()
        && matches!(envelope.classify(), Operation::Fault(_))
}

/// Whether an unsealed answer (`status`, `body`) to the sealed `request` is a fault that a
/// real target sends about a teardown request and that may be passed on as an error status:
/// the rule in the module documentation.
pub(super) fn is_teardown_fault(request: &[u8], status: StatusCode, body: &[u8]) -> bool {
    status == StatusCode::INTERNAL_SERVER_ERROR
        && !body.is_empty()
        && is_teardown_request(request)
        && is_soap_fault(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(action: &str) -> Vec<u8> {
        format!(
            "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" \
             xmlns:a=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\">\
             <s:Header><a:Action>{action}</a:Action></s:Header><s:Body/></s:Envelope>"
        )
        .into_bytes()
    }

    const FAULT: &[u8] = b"<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" \
        xmlns:a=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" \
        xmlns:w=\"http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd\">\
        <s:Header><a:Action>http://schemas.dmtf.org/wbem/wsman/1/wsman/fault</a:Action></s:Header>\
        <s:Body><s:Fault><s:Code><s:Value>s:Sender</s:Value><s:Subcode><s:Value>w:InvalidSelectors</s:Value></s:Subcode></s:Code>\
        <s:Reason><s:Text xml:lang=\"en-US\">The shell is gone</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>";

    const END: &str = "http://schemas.dmtf.org/wbem/wsman/1/wsman/End";
    const CANCEL: &str = "http://schemas.dmtf.org/wbem/wsman/1/wsman/Cancel";
    const SIGNAL: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Signal";
    const DELETE: &str = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete";
    const RECEIVE: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive";
    const CREATE: &str = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create";

    #[test]
    fn an_empty_204_is_accepted_for_end_and_cancel_only() {
        for action in [END, CANCEL] {
            assert!(is_empty_end_answer(
                &request(action),
                StatusCode::NO_CONTENT
            ));
            assert!(!is_empty_end_answer(&request(action), StatusCode::OK));
        }
        for action in [SIGNAL, DELETE, RECEIVE, CREATE] {
            assert!(!is_empty_end_answer(
                &request(action),
                StatusCode::NO_CONTENT
            ));
        }
        assert!(!is_empty_end_answer(b"<one/>", StatusCode::NO_CONTENT));
    }

    #[test]
    fn a_soap_fault_about_a_teardown_request_is_accepted() {
        for action in [END, CANCEL, SIGNAL, DELETE] {
            assert!(
                is_teardown_fault(&request(action), StatusCode::INTERNAL_SERVER_ERROR, FAULT),
                "{action}"
            );
        }
    }

    #[test]
    fn a_fault_about_any_other_request_is_refused() {
        for action in [RECEIVE, CREATE] {
            assert!(
                !is_teardown_fault(&request(action), StatusCode::INTERNAL_SERVER_ERROR, FAULT),
                "{action}"
            );
        }
        assert!(!is_teardown_fault(
            b"not xml",
            StatusCode::INTERNAL_SERVER_ERROR,
            FAULT
        ));
    }

    #[test]
    fn an_unsealed_success_is_never_accepted() {
        let success = b"<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\">\
            <s:Header/><s:Body/></s:Envelope>";
        for status in [StatusCode::OK, StatusCode::INTERNAL_SERVER_ERROR] {
            assert!(!is_teardown_fault(&request(DELETE), status, success));
        }
        // a fault body does not make a success status acceptable either
        for status in [
            StatusCode::OK,
            StatusCode::NO_CONTENT,
            StatusCode::BAD_REQUEST,
        ] {
            assert!(!is_teardown_fault(&request(DELETE), status, FAULT));
        }
    }

    #[test]
    fn a_malformed_or_empty_answer_is_refused() {
        let status = StatusCode::INTERNAL_SERVER_ERROR;
        for body in [
            &b""[..],
            b"<s:Envelope",
            b"plain text",
            b"<!DOCTYPE x [<!ENTITY a \"b\">]><s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body><s:Fault/></s:Body></s:Envelope>",
        ] {
            assert!(!is_teardown_fault(&request(END), status, body));
        }
    }

    fn pair(first: &str, second: &str) -> Vec<u8> {
        [request(first), request(second)].concat()
    }

    #[test]
    fn a_cancel_and_end_pair_answered_by_an_unsealed_fault_counts_as_teardown() {
        let status = StatusCode::INTERNAL_SERVER_ERROR;
        assert!(is_teardown_fault(&pair(CANCEL, END), status, FAULT));
        assert!(is_teardown_fault(&pair(END, CANCEL), status, FAULT));
        // one document that is no teardown spoils the pair
        assert!(!is_teardown_fault(&pair(CANCEL, RECEIVE), status, FAULT));
        assert!(!is_teardown_fault(&pair(RECEIVE, END), status, FAULT));
        let junk = [request(CANCEL), b"junk".to_vec()].concat();
        assert!(!is_teardown_fault(&junk, status, FAULT));
    }

    #[test]
    fn an_empty_204_for_a_pair_needs_every_document_to_be_end_or_cancel() {
        assert!(is_empty_end_answer(
            &pair(CANCEL, END),
            StatusCode::NO_CONTENT
        ));
        for other in [SIGNAL, DELETE, RECEIVE, CREATE] {
            assert!(!is_empty_end_answer(
                &pair(CANCEL, other),
                StatusCode::NO_CONTENT
            ));
            assert!(!is_empty_end_answer(
                &pair(other, END),
                StatusCode::NO_CONTENT
            ));
        }
        // and only exactly 204, not any empty success
        for status in [
            StatusCode::OK,
            StatusCode::ACCEPTED,
            StatusCode::RESET_CONTENT,
        ] {
            assert!(!is_empty_end_answer(&pair(CANCEL, END), status));
        }
    }

    #[test]
    fn a_fault_action_without_a_fault_body_is_refused() {
        let status = StatusCode::INTERNAL_SERVER_ERROR;
        let fault_action_with_data = b"<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" \
            xmlns:a=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" \
            xmlns:rsp=\"http://schemas.microsoft.com/wbem/wsman/1/windows/shell\">\
            <s:Header><a:Action>http://schemas.dmtf.org/wbem/wsman/1/wsman/fault</a:Action></s:Header>\
            <s:Body><rsp:ReceiveResponse><rsp:Stream Name=\"stdout\" CommandId=\"1\">QQ==</rsp:Stream>\
            </rsp:ReceiveResponse></s:Body></s:Envelope>";
        assert!(!is_soap_fault(fault_action_with_data));
        assert!(!is_teardown_fault(
            &request(END),
            status,
            fault_action_with_data
        ));
        let empty_body = b"<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" \
            xmlns:a=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\">\
            <s:Header><a:Action>http://schemas.dmtf.org/wbem/wsman/1/wsman/fault</a:Action></s:Header>\
            <s:Body/></s:Envelope>";
        assert!(!is_soap_fault(empty_body));
        assert!(is_soap_fault(FAULT));
    }
}
