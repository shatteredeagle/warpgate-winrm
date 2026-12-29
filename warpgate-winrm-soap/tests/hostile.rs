//! Hostile and malformed input: nothing may panic, work must stay bounded.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fmt::Write as _;
use std::time::{Duration, Instant};

use warpgate_winrm_soap::{Limits, ParseError, parse_envelope};

const ENV_OPEN: &str = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:r="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">"#;

/// xorshift64*: deterministic, no dependency.
struct Rng(u64);
impl Rng {
    const fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % (n as u64).max(1)).unwrap_or(0)
    }
}

fn corpus() -> Vec<Vec<u8>> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut v = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        v.push(std::fs::read(e.unwrap().path()).unwrap());
    }
    v
}

#[test]
fn random_bytes_never_panic() {
    let mut rng = Rng(0x1234_5678_9abc_def1);
    let limits = Limits::default();
    for _ in 0..2000 {
        let len = rng.below(600);
        let buf: Vec<u8> = (0..len)
            .map(|_| u8::try_from(rng.below(256)).unwrap_or(0))
            .collect();
        let _ = parse_envelope(&buf, &limits);
    }
}

#[test]
fn every_prefix_of_real_messages_is_handled() {
    let limits = Limits::default();
    for doc in corpus() {
        // Every truncation point of the first 3 KiB, then a sparse sample of the rest.
        let step_end = doc.len().min(3072);
        for n in (0..step_end).step_by(5) {
            let r = parse_envelope(doc.get(..n).unwrap_or_default(), &limits);
            if n < 10 {
                assert!(r.is_err());
            }
        }
        for n in (step_end..doc.len()).step_by(97) {
            let _ = parse_envelope(doc.get(..n).unwrap_or_default(), &limits);
        }
    }
}

#[test]
fn mutated_real_messages_never_panic() {
    let mut rng = Rng(42);
    let limits = Limits::default();
    let docs = corpus();
    for _ in 0..3000 {
        let mut d = docs.get(rng.below(docs.len())).cloned().unwrap_or_default();
        for _ in 0..=rng.below(6) {
            if d.is_empty() {
                break;
            }
            let i = rng.below(d.len());
            match rng.below(4) {
                0 => {
                    if let Some(b) = d.get_mut(i) {
                        *b = u8::try_from(rng.below(256)).unwrap_or(0);
                    }
                }
                1 => {
                    d.remove(i);
                }
                2 => d.insert(i, b"<>&\"';/=".get(rng.below(8)).copied().unwrap_or(b'<')),
                _ => {
                    let j = rng.below(d.len());
                    d.swap(i, j);
                }
            }
        }
        let _ = parse_envelope(&d, &limits);
    }
}

#[test]
fn entity_bomb_is_rejected_without_expansion() {
    let bomb = r#"<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;"><!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">]><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Header/><s:Body>&lol3;</s:Body></s:Envelope>"#;
    let t = Instant::now();
    assert!(matches!(
        parse_envelope(bomb.as_bytes(), &Limits::default()),
        Err(ParseError::DocType)
    ));
    assert!(t.elapsed() < Duration::from_secs(1));
}

#[test]
fn undeclared_entity_in_text_is_an_error_not_expanded() {
    let xml =
        format!("{ENV_OPEN}<s:Header><a:Action>&lol;</a:Action></s:Header><s:Body/></s:Envelope>");
    assert!(matches!(
        parse_envelope(xml.as_bytes(), &Limits::default()),
        Err(ParseError::BadEntity(_))
    ));
}

#[test]
fn invalid_char_ref_is_an_error() {
    let xml = format!(
        "{ENV_OPEN}<s:Header><a:Action>&#xFFFFFFFF;</a:Action></s:Header><s:Body/></s:Envelope>"
    );
    assert!(parse_envelope(xml.as_bytes(), &Limits::default()).is_err());
}

#[test]
fn deep_nesting_is_cut_off() {
    let mut xml = String::from(ENV_OPEN);
    xml.push_str("<s:Body>");
    for _ in 0..100_000 {
        xml.push_str("<x>");
    }
    let t = Instant::now();
    let r = parse_envelope(xml.as_bytes(), &Limits::default());
    assert!(matches!(r, Err(ParseError::TooDeep { .. })), "{r:?}");
    assert!(t.elapsed() < Duration::from_secs(1));
}

#[test]
fn too_many_elements_is_cut_off() {
    let mut xml = String::from(ENV_OPEN);
    xml.push_str("<s:Body>");
    for _ in 0..50_000 {
        xml.push_str("<x/>");
    }
    xml.push_str("</s:Body></s:Envelope>");
    let limits = Limits {
        max_elements: 1000,
        ..Limits::default()
    };
    assert!(matches!(
        parse_envelope(xml.as_bytes(), &limits),
        Err(ParseError::TooManyElements { .. })
    ));
}

#[test]
fn oversized_input_is_rejected_unscanned() {
    let limits = Limits {
        max_input_bytes: 1024,
        ..Limits::default()
    };
    let big = vec![b'a'; 2000];
    assert!(matches!(
        parse_envelope(&big, &limits),
        Err(ParseError::TooLarge {
            size: 2000,
            limit: 1024
        })
    ));
}

#[test]
fn huge_attribute_value_is_bounded() {
    let huge = "A".repeat(3_000_000);
    let xml = format!(
        r#"{ENV_OPEN}<s:Header><a:Action>x</a:Action><w:SelectorSet><w:Selector Name="{huge}">v</w:Selector></w:SelectorSet></s:Header><s:Body/></s:Envelope>"#
    );
    let t = Instant::now();
    let env = parse_envelope(xml.as_bytes(), &Limits::default()).unwrap();
    assert!(env.truncated);
    assert!(env.header.selectors.iter().all(|s| s.name.len() <= 1024));
    assert!(t.elapsed() < Duration::from_secs(2));
}

#[test]
fn many_attributes_are_bounded() {
    let mut attrs = String::new();
    for i in 0..50_000 {
        let _ = write!(attrs, r#" x{i}="1""#);
    }
    let xml = format!(r"{ENV_OPEN}<s:Header><w:Selector{attrs}/></s:Header><s:Body/></s:Envelope>");
    let t = Instant::now();
    let _ = parse_envelope(xml.as_bytes(), &Limits::default());
    assert!(t.elapsed() < Duration::from_secs(2));
}

#[test]
fn hidden_selector_name_behind_many_attributes_is_refused() {
    for plain in [false, true] {
        let mut attrs = String::new();
        for i in 0..70 {
            if plain {
                let _ = write!(attrs, r#" x{i}="1""#);
            } else {
                let _ = write!(attrs, r#" xmlns:a{i}="urn:{i}""#);
            }
        }
        let xml = format!(
            r#"{ENV_OPEN}<s:Header><w:SelectorSet><w:Selector{attrs} Name="ShellId">11111111-1111-1111-1111-111111111111</w:Selector></w:SelectorSet></s:Header><s:Body/></s:Envelope>"#
        );
        assert!(parse_envelope(xml.as_bytes(), &Limits::default()).is_err());
    }
}

#[test]
fn attributes_at_the_cap_are_still_read() {
    let mut attrs = String::new();
    for i in 0..63 {
        let _ = write!(attrs, r#" x{i}="1""#);
    }
    let xml = format!(
        r#"{ENV_OPEN}<s:Header><w:SelectorSet><w:Selector{attrs} Name="ShellId">11111111-1111-1111-1111-111111111111</w:Selector></w:SelectorSet></s:Header><s:Body/></s:Envelope>"#
    );
    let env = parse_envelope(xml.as_bytes(), &Limits::default()).unwrap();
    assert!(env.header.shell_id().is_some());
}

#[test]
fn many_namespace_declarations_are_refused_quickly() {
    let mut decls = String::new();
    for i in 0..20_000 {
        let _ = write!(decls, r#" xmlns:p{i}="urn:{i}""#);
    }
    let xml = format!(
        r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"{decls}><s:Header/><s:Body/></s:Envelope>"#
    );
    let t = Instant::now();
    // quick-xml itself refuses more than 256 declarations on one element.
    assert!(parse_envelope(xml.as_bytes(), &Limits::default()).is_err());
    assert!(t.elapsed() < Duration::from_secs(2));
}

#[test]
fn huge_text_is_truncated_not_stored() {
    let huge = "B".repeat(3_000_000);
    let xml = format!(r"{ENV_OPEN}<s:Header><a:To>{huge}</a:To></s:Header><s:Body/></s:Envelope>");
    let env = parse_envelope(xml.as_bytes(), &Limits::default()).unwrap();
    assert!(env.truncated);
    assert_eq!(env.header.to.map(|s| s.len()), Some(1024));
}

#[test]
fn many_entities_in_one_text_node_stay_bounded() {
    let xml = format!(
        "{ENV_OPEN}<s:Header><a:To>{}</a:To></s:Header><s:Body/></s:Envelope>",
        "&amp;".repeat(500_000)
    );
    let t = Instant::now();
    let env = parse_envelope(xml.as_bytes(), &Limits::default()).unwrap();
    assert!(env.truncated);
    assert!(env.header.to.is_some_and(|s| s.len() <= 1024));
    assert!(t.elapsed() < Duration::from_secs(2));
}

#[test]
fn non_envelope_roots_and_garbage() {
    let l = Limits::default();
    for input in [
        &b""[..],
        b"   ",
        b"not xml",
        b"<a/>",
        b"<s:Envelope/>",
        b"<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\">",
        b"<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"></x>",
        b"\xFF\xFE\x00",
        b"\xFF\xFE\x3C\xD8\x00\x00",
        b"\x00\x00\x00",
    ] {
        assert!(parse_envelope(input, &l).is_err(), "{input:?}");
    }
}

#[test]
fn invalid_utf8_in_text_is_an_error() {
    let mut xml = format!("{ENV_OPEN}<s:Header><a:To>").into_bytes();
    xml.extend([0xC3, 0x28]);
    xml.extend(b"</a:To></s:Header><s:Body/></s:Envelope>");
    assert!(parse_envelope(&xml, &Limits::default()).is_err());
}

fn envelope_with(header: &str, body: &str) -> Vec<u8> {
    format!("{ENV_OPEN}<s:Header>{header}</s:Header><s:Body>{body}</s:Body></s:Envelope>")
        .into_bytes()
}

const CMD_ACTION: &str =
    "<a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command</a:Action>";

#[test]
fn duplicate_commands_are_refused_not_resolved() {
    let limits = Limits::default();
    let body = "<r:CommandLine><r:Command>good.exe</r:Command><r:Command>evil.exe</r:Command></r:CommandLine>";
    let err = parse_envelope(&envelope_with(CMD_ACTION, body), &limits).unwrap_err();
    assert!(matches!(err, ParseError::Duplicate("Command")), "{err}");

    let body = "<r:CommandLine><r:Command>a</r:Command></r:CommandLine><r:CommandLine><r:Command>b</r:Command></r:CommandLine>";
    let err = parse_envelope(&envelope_with(CMD_ACTION, body), &limits).unwrap_err();
    assert!(matches!(err, ParseError::Duplicate("CommandLine")), "{err}");
}

#[test]
fn duplicate_header_facts_are_refused() {
    let limits = Limits::default();
    let two_actions = format!("{CMD_ACTION}{CMD_ACTION}");
    let err = parse_envelope(&envelope_with(&two_actions, ""), &limits).unwrap_err();
    assert!(matches!(err, ParseError::Duplicate("Action")), "{err}");

    let selectors = "<w:SelectorSet><w:Selector Name=\"ShellId\">A</w:Selector><w:Selector Name=\"shellid\">B</w:Selector></w:SelectorSet>";
    let err = parse_envelope(&envelope_with(selectors, ""), &limits).unwrap_err();
    assert!(matches!(err, ParseError::Duplicate("Selector")), "{err}");
    // several distinct selectors and several Arguments are normal
    let ok = "<w:SelectorSet><w:Selector Name=\"ShellId\">A</w:Selector><w:Selector Name=\"Other\">B</w:Selector></w:SelectorSet>";
    let body = "<r:CommandLine><r:Command>x</r:Command><r:Arguments>1</r:Arguments><r:Arguments>2</r:Arguments></r:CommandLine>";
    parse_envelope(&envelope_with(ok, body), &limits).unwrap();
}

#[test]
fn an_empty_repeat_is_a_repeat() {
    let limits = Limits::default();
    let uri = "http://schemas.microsoft.com/powershell/Microsoft.PowerShell";
    let cases = [
        (
            format!("{CMD_ACTION}<a:Action/>"),
            String::new(),
            "Action",
        ),
        (
            format!("{CMD_ACTION}<a:Action>  </a:Action>"),
            String::new(),
            "Action",
        ),
        (
            format!("<a:Action/>{CMD_ACTION}"),
            String::new(),
            "Action",
        ),
        (
            format!("<w:ResourceURI>{uri}</w:ResourceURI><w:ResourceURI/>"),
            String::new(),
            "ResourceURI",
        ),
        (
            "<a:To>http://h/wsman</a:To><a:To/>".to_owned(),
            String::new(),
            "To",
        ),
        (
            "<a:MessageID>uuid:1</a:MessageID><a:MessageID> </a:MessageID>".to_owned(),
            String::new(),
            "MessageID",
        ),
        (
            "<w:OperationTimeout>PT60S</w:OperationTimeout><w:OperationTimeout/>".to_owned(),
            String::new(),
            "OperationTimeout",
        ),
        (
            CMD_ACTION.to_owned(),
            "<r:CommandLine><r:Command>evil.exe</r:Command><r:Command/><r:Arguments>/c dir</r:Arguments></r:CommandLine>".to_owned(),
            "Command",
        ),
        (
            CMD_ACTION.to_owned(),
            "<r:CommandLine><r:Command/><r:Command>evil.exe</r:Command></r:CommandLine>".to_owned(),
            "Command",
        ),
        (
            "<w:SelectorSet><w:Selector Name=\"ShellId\">A</w:Selector><w:Selector Name=\"ShellId\"/></w:SelectorSet>".to_owned(),
            String::new(),
            "Selector",
        ),
    ];
    for (header, body, name) in cases {
        let err = parse_envelope(&envelope_with(&header, &body), &limits).unwrap_err();
        assert!(
            matches!(err, ParseError::Duplicate(n) if n == name),
            "{name}: {err}"
        );
    }
}

#[test]
fn more_arguments_than_the_cap_are_refused_not_dropped() {
    let limits = Limits::default();
    let command = |count: usize| {
        let arguments = "<r:Arguments>a</r:Arguments>".repeat(count);
        envelope_with(
            CMD_ACTION,
            &format!("<r:CommandLine><r:Command>x</r:Command>{arguments}</r:CommandLine>"),
        )
    };
    let env = parse_envelope(&command(limits.max_arguments), &limits).unwrap();
    assert_eq!(
        env.body.command_line.unwrap().arguments.len(),
        limits.max_arguments
    );
    let err = parse_envelope(&command(limits.max_arguments + 1), &limits).unwrap_err();
    assert!(
        matches!(err, ParseError::TooManyItems { what: "Arguments", limit } if limit == limits.max_arguments),
        "{err}"
    );
}

#[test]
fn a_selector_past_the_cap_is_refused_not_dropped() {
    let limits = Limits::default();
    let mut selectors = String::new();
    for i in 0..limits.max_items {
        write!(selectors, "<w:Selector Name=\"S{i}\">v</w:Selector>").unwrap();
    }
    selectors.push_str("<w:Selector Name=\"ShellId\">victim</w:Selector>");
    let xml = envelope_with(&format!("<w:SelectorSet>{selectors}</w:SelectorSet>"), "");
    let err = parse_envelope(&xml, &limits).unwrap_err();
    assert!(
        matches!(
            err,
            ParseError::TooManyItems {
                what: "Selector",
                ..
            }
        ),
        "{err}"
    );
}

#[test]
fn utf16_without_bom_and_foreign_declarations_are_refused() {
    let limits = Limits::default();
    let xml = String::from_utf8(envelope_with(CMD_ACTION, "")).unwrap();
    let utf16: Vec<u8> = xml.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let err = parse_envelope(&utf16, &limits).unwrap_err();
    assert!(matches!(err, ParseError::BadEncoding), "{err}");

    let declared = format!("<?xml version=\"1.0\" encoding=\"utf-16\"?>{xml}");
    let err = parse_envelope(declared.as_bytes(), &limits).unwrap_err();
    assert!(matches!(err, ParseError::BadEncoding), "{err}");
    let declared = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>{xml}");
    parse_envelope(declared.as_bytes(), &limits).unwrap();
    // UTF-16 with a BOM is decoded faithfully
    let mut bom = vec![0xFF, 0xFE];
    bom.extend(utf16);
    parse_envelope(&bom, &limits).unwrap();
}

#[test]
fn repeated_relates_to_is_legal_and_the_first_with_text_is_kept() {
    // WS-Addressing allows any number of them, each with its own RelationshipType
    let limits = Limits::default();
    for (headers, expected) in [
        (
            "<a:RelatesTo>uuid:1</a:RelatesTo><a:RelatesTo RelationshipType=\"x\">uuid:2</a:RelatesTo>",
            Some("uuid:1"),
        ),
        (
            "<a:RelatesTo/><a:RelatesTo>uuid:2</a:RelatesTo>",
            Some("uuid:2"),
        ),
        ("<a:RelatesTo/>", None),
    ] {
        let env = parse_envelope(&envelope_with(headers, ""), &limits).unwrap();
        assert_eq!(env.header.relates_to.as_deref(), expected, "{headers}");
    }
}

#[test]
fn a_connect_body_is_read_whatever_its_root_is_called() {
    let limits = Limits {
        max_payload_len: 1024 * 1024,
        ..Limits::default()
    };
    let uri = "<w:ResourceURI>http://schemas.microsoft.com/powershell/Microsoft.PowerShell</w:ResourceURI>";
    for body in [
        r#"<r:Connect><connectXml xmlns="http://schemas.microsoft.com/powershell">QUJD</connectXml></r:Connect>"#,
        r#"<r:Connect><creationXml xmlns="http://schemas.microsoft.com/powershell">QUJD</creationXml></r:Connect>"#,
        r#"<x:Anything xmlns:x="urn:x"><connectXml>QUJD</connectXml></x:Anything>"#,
    ] {
        let env = parse_envelope(&envelope_with(uri, body), &limits).unwrap();
        assert_eq!(env.body.connect_xml.as_deref(), Some("QUJD"), "{body}");
        assert!(!env.body.connect_xml_truncated);
    }
    // two of them: a reader that takes the other one sees another message
    let twice =
        r#"<r:Connect><connectXml>QUJD</connectXml><creationXml>REVG</creationXml></r:Connect>"#;
    let err = parse_envelope(&envelope_with(uri, twice), &limits).unwrap_err();
    assert!(matches!(err, ParseError::Duplicate("connectXml")), "{err}");
    // and one over the cap says so
    let tight = Limits {
        max_payload_len: 2,
        max_command_len: 2,
        ..Limits::default()
    };
    let env = parse_envelope(
        &envelope_with(uri, "<r:Connect><connectXml>QUJD</connectXml></r:Connect>"),
        &tight,
    )
    .unwrap();
    assert!(env.body.connect_xml_truncated);
}

#[test]
fn a_second_root_or_text_after_the_envelope_is_refused() {
    let limits = Limits::default();
    let end = "<a:Action>http://schemas.dmtf.org/wbem/wsman/1/wsman/End</a:Action>";
    let one = envelope_with(end, "");
    parse_envelope(&one, &limits).unwrap();
    // a second document would otherwise add its facts to the first one's
    let other = envelope_with(
        "",
        "<r:CommandLine><r:Command>evil.exe</r:Command></r:CommandLine>",
    );
    let two = [one.clone(), other].concat();
    let err = parse_envelope(&two, &limits).unwrap_err();
    assert!(matches!(err, ParseError::Duplicate("Envelope")), "{err}");
    // whitespace between and after documents is fine, other text is not
    let spaced = [one.clone(), b"\r\n  ".to_vec()].concat();
    parse_envelope(&spaced, &limits).unwrap();
    let junk = [one, b"junk".to_vec()].concat();
    assert!(parse_envelope(&junk, &limits).is_err());
}
