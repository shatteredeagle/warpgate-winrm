//! The Keepalive predicate: the shape Windows sends is accepted, every deviation is not.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::PathBuf;

use warpgate_winrm_soap::{
    KEEPALIVE_MAX_BYTES, Limits, Operation, is_keepalive_message, parse_envelope, split_documents,
};

fn load(name: &str) -> Vec<u8> {
    fs::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name),
    )
    .unwrap()
}

/// The Keepalive documents of the fixtures: the leading documents of a body.
fn real_keepalives() -> Vec<Vec<u8>> {
    let mut found = vec![load("lab_ps7_target_keepalive_resp.xml")];
    let body = load("lab_target_receive_keepalive_then_answer_resp.xml");
    let parts = split_documents(&body, 8).unwrap();
    found.extend(parts[..parts.len() - 1].iter().map(|p| p.to_vec()));
    found
}

fn template() -> String {
    String::from_utf8(load("lab_ps7_target_keepalive_resp.xml")).unwrap()
}

fn accepted(xml: &str) -> bool {
    is_keepalive_message(&[xml.as_bytes()])
}

/// Replaces `from` (which must be in the template) with `to`.
fn mutate(from: &str, to: &str) -> String {
    let t = template();
    assert!(t.contains(from), "{from} not in the template");
    t.replacen(from, to, 1)
}

#[test]
fn every_real_keepalive_is_accepted_whole_or_in_pieces() {
    for keepalive in real_keepalives() {
        assert!(keepalive.len() <= KEEPALIVE_MAX_BYTES);
        assert!(is_keepalive_message(&[&keepalive]));
        for size in [1, 2, 7, 64, 500] {
            let pieces: Vec<&[u8]> = keepalive.chunks(size).collect();
            assert!(is_keepalive_message(&pieces), "pieces of {size}");
        }
        let envelope = parse_envelope(&keepalive, &Limits::default()).unwrap();
        assert!(matches!(
            envelope.classify(),
            Operation::Unknown { action: Some(a) } if a.ends_with("/wsman/Keepalive")
        ));
    }
}

#[test]
fn the_answers_of_the_fixtures_are_not_keepalives() {
    let body = load("lab_target_receive_keepalive_then_answer_resp.xml");
    let parts = split_documents(&body, 8).unwrap();
    assert!(!is_keepalive_message(&[parts.last().unwrap()]));
    for name in [
        "identify_resp.xml",
        "fault_timeout_resp.xml",
        "lab_ps7_psrp_receive_small_resp.xml",
    ] {
        assert!(!is_keepalive_message(&[load(name)]), "{name}");
    }
    // the two documents together are not one
    assert!(!is_keepalive_message(&[body]));
}

#[test]
fn a_header_that_differs_is_not_a_keepalive() {
    let template = template();
    let header_end = "</s:Header>";
    let cases = [
        // an extra element
        mutate(header_end, "<a:RelatesTo>uuid:6893C62A-CDA6-4E58-8D9D-062E43D5E8D5</a:RelatesTo></s:Header>"),
        mutate(header_end, "<a:Extra/></s:Header>"),
        mutate(header_end, "<w:SessionId>x</w:SessionId></s:Header>"),
        // a missing one
        template.replace("<a:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:To>", ""),
        // a repeated one
        mutate("<a:MessageID>", "<a:MessageID>uuid:6893C62A-CDA6-4E58-8D9D-062E43D5E8D5</a:MessageID><a:MessageID>"),
        // out of order
        mutate(
            "<a:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:To><w:ResourceURI",
            "<w:ResourceURI",
        )
        .replace("</w:ResourceURI>", "</w:ResourceURI><a:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:To>"),
        // other values
        mutate("role/anonymous", "role/anonymous/x"),
        mutate("FullDuplex", "Other"),
        mutate("wsman/Keepalive", "wsman/Keepalive2"),
        mutate("http://schemas.microsoft.com/wbem/wsman/1/wsman/Keepalive", "http://example.org/a/wsman/Keepalive"),
        mutate("<a:MessageID>uuid:", "<a:MessageID>uuid:uuid:uuid:"),
        mutate("<a:MessageID>uuid:", "<a:MessageID>"),
        mutate("<a:MessageID>uuid:", "<a:MessageID>hello uuid:"),
        mutate("</a:MessageID>", "tail</a:MessageID>"),
        mutate("</p:OperationID>", "</p:OperationID >").replace("<p:OperationID>uuid:uuid:", "<p:OperationID>uuid:uuid:Z"),
        // an empty element, one that has a child
        mutate("<a:MessageID>", "<a:MessageID/><a:MessageID>"),
        mutate("<a:To>", "<a:To><a:x/>"),
        // a different namespace
        mutate("http://schemas.xmlsoap.org/ws/2004/08/addressing", "http://schemas.xmlsoap.org/ws/2004/08/addressing2"),
        mutate("http://www.w3.org/2003/05/soap-envelope", "http://www.w3.org/2003/05/soap-envelope-2"),
        mutate("xmlns:p=\"http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd\"", "xmlns:p=\"http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd\""),
        // a namespace that is not one of the four, even when unused
        mutate("xmlns:p=", "xmlns:z=\"urn:free\" xmlns:p="),
    ];
    for (i, case) in cases.iter().enumerate() {
        assert!(!accepted(case), "case {i} was accepted: {case}");
    }
}

#[test]
fn free_content_is_not_a_keepalive() {
    let cases = [
        // body children, text, comments, PIs, CDATA, references
        mutate(
            "<s:Body></s:Body>",
            "<s:Body><x:Hidden xmlns:x=\"urn:x\"/></s:Body>",
        ),
        mutate("<s:Body></s:Body>", "<s:Body>text</s:Body>"),
        mutate("<s:Body></s:Body>", "<s:Body> </s:Body>"),
        mutate("<s:Body></s:Body>", "<s:Body><!--c--></s:Body>"),
        mutate("<s:Body></s:Body>", "<s:Body><![CDATA[x]]></s:Body>"),
        mutate("<s:Body></s:Body>", "<s:Body><?pi x?></s:Body>"),
        mutate("<s:Body></s:Body>", "<s:Body>&amp;</s:Body>"),
        mutate("<s:Body></s:Body>", "<s:Body/><s:Body/>"),
        mutate("<s:Header>", "<s:Header><!--c-->"),
        mutate("<s:Header>", "<s:Header> "),
        mutate("<s:Header>", "<s:Header><?pi x?>"),
        mutate("<a:MessageID>", "<a:MessageID><!--c-->"),
        mutate("<a:MessageID>uuid:", "<a:MessageID><![CDATA[uuid:"),
        mutate("</s:Header>", "</s:Header><!--c-->"),
        mutate("</s:Envelope>", "<!--c--></s:Envelope>"),
        mutate(
            "<s:Envelope",
            "<?xml version=\"1.0\" encoding=\"utf-8\"?><s:Envelope",
        ),
        mutate("<s:Envelope", "<!DOCTYPE s:Envelope><s:Envelope"),
        mutate("<s:Envelope", "<!-- c --><s:Envelope"),
        mutate("</s:Envelope>", "</s:Envelope><!--c-->"),
        // attributes
        mutate("<s:Header>", "<s:Header x=\"1\">"),
        mutate("<s:Body>", "<s:Body s:mustUnderstand=\"true\">"),
        mutate("<a:MessageID>", "<a:MessageID s:mustUnderstand=\"yes\">"),
        mutate("<a:MessageID>", "<a:MessageID a:mustUnderstand=\"true\">"),
        mutate("<a:MessageID>", "<a:MessageID id=\"x\">"),
        mutate("<s:Envelope", "<s:Envelope xml:lang=\"en-US\""),
        mutate("<s:Envelope", "<s:Envelope s:mustUnderstand=\"true\""),
        // a repeated attribute
        mutate(
            "<a:Action s:mustUnderstand=\"true\">",
            "<a:Action s:mustUnderstand=\"true\" s:mustUnderstand=\"true\">",
        ),
    ];
    for (i, case) in cases.iter().enumerate() {
        assert!(!accepted(case), "case {i} was accepted: {case}");
    }
}

#[test]
fn bytes_around_the_document_are_not_a_keepalive() {
    let t = template();
    for (before, after) in [
        (" ", ""),
        ("", " "),
        ("", "\n"),
        ("\r\n", ""),
        ("\u{feff}", ""),
        ("", "x"),
        ("x", ""),
        ("", "\0"),
    ] {
        assert!(
            !accepted(&format!("{before}{t}{after}")),
            "{before:?} {after:?}"
        );
    }
    // two documents, the second a copy of the first
    assert!(!accepted(&format!("{t}{t}")));
    // cut short
    assert!(!accepted(&t[..t.len() - 1]));
    assert!(!accepted(&t[..t.len() / 2]));
    assert!(!is_keepalive_message::<Vec<u8>>(&[]));
    assert!(!accepted(""));
}

#[test]
fn a_document_over_the_bound_is_not_a_keepalive() {
    // the same shape, longer than the bound by a long (still valid) set of prefixes
    let t = template();
    let padded = t.replace(
        "<s:Header>",
        &format!(
            "<s:Header xmlns:q=\"{}\">",
            "http://schemas.xmlsoap.org/ws/2004/08/addressing/".repeat(30)
        ),
    );
    assert!(padded.len() > KEEPALIVE_MAX_BYTES);
    assert!(!accepted(&padded));
    assert!(!accepted(&format!(
        "{}{}",
        &t[..t.len() - 1],
        " ".repeat(KEEPALIVE_MAX_BYTES)
    )));
}

#[test]
fn the_choice_of_prefixes_and_of_must_understand_does_not_matter() {
    let t = template();
    // other prefixes for the same namespaces, `false` instead of `true`
    let renamed = t
        .replace("<s:", "<soap:")
        .replace("</s:", "</soap:")
        .replace(" s:mustUnderstand", " soap:mustUnderstand")
        .replace("xmlns:s=", "xmlns:soap=")
        .replace("mustUnderstand=\"true\"", "mustUnderstand=\"false\"");
    assert!(accepted(&renamed));
    // an empty body written as one tag
    assert!(accepted(&t.replace("<s:Body></s:Body>", "<s:Body/>")));
    // upper and lower case digits of the id
    assert!(accepted(&t.replace("6893C62A", "6893c62a")));
}

/// Anything accepted equals the lab document once its two ids are blanked.
#[test]
fn an_accepted_document_is_the_template_but_for_its_ids() {
    fn blank(xml: &str) -> String {
        let mut out = String::new();
        let mut rest = xml;
        while let Some(i) = rest.find("uuid:") {
            out.push_str(&rest[..i]);
            let tail = rest[i..].trim_start_matches("uuid:");
            out.push_str("ID");
            rest = &tail[36..];
        }
        out.push_str(rest);
        out
    }
    let canon = blank(&template());
    for keepalive in real_keepalives() {
        assert_eq!(blank(std::str::from_utf8(&keepalive).unwrap()), canon);
    }
}
