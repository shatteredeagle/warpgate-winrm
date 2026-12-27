//! `clamp_max_envelope_size` rewrites the number and nothing else.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use warpgate_winrm_soap::{Limits, ParseError, clamp_max_envelope_size, parse_envelope};

const NS: &str = r#"xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing""#;
const LIMIT: u64 = 3_932_160;

fn msg(header: &str) -> String {
    format!(
        "<s:Envelope {NS}><s:Header><a:To>http://h/wsman</a:To>{header}<a:Action>x</a:Action></s:Header><s:Body/></s:Envelope>"
    )
}

fn clamp(xml: &str) -> Option<String> {
    clamp_max_envelope_size(xml.as_bytes(), LIMIT)
        .unwrap()
        .map(|c| String::from_utf8(c.into_owned()).unwrap())
}

#[test]
fn absent_header_is_unchanged() {
    assert!(clamp(&msg("")).is_none());
}

#[test]
fn below_or_at_the_limit_is_unchanged() {
    for v in ["0", "1", "153600", "512000", "3932159", "3932160"] {
        let xml = msg(&format!(
            r#"<w:MaxEnvelopeSize s:mustUnderstand="true">{v}</w:MaxEnvelopeSize>"#
        ));
        assert!(clamp(&xml).is_none(), "{v}");
    }
}

#[test]
fn above_the_limit_only_the_digits_change() {
    for v in [
        "3932161",
        "4194304",
        "2147483647",
        "18446744073709551615",
        "00000099999999",
    ] {
        let head = r#"<w:MaxEnvelopeSize s:mustUnderstand="true">"#;
        let xml = msg(&format!("{head}{v}</w:MaxEnvelopeSize>"));
        let out = clamp(&xml).unwrap();
        assert_eq!(out, xml.replace(v, "3932160"), "{v}");
        let env = parse_envelope(out.as_bytes(), &Limits::default()).unwrap();
        assert_eq!(env.header.max_envelope_size, Some(LIMIT));
    }
}

#[test]
fn numbers_beyond_u64_are_clamped() {
    let big = "9".repeat(40);
    let xml = msg(&format!("<w:MaxEnvelopeSize>{big}</w:MaxEnvelopeSize>"));
    assert_eq!(clamp(&xml).unwrap(), xml.replace(&big, "3932160"));
}

#[test]
fn whitespace_and_prefixes_are_kept() {
    let xml = msg(
        "<p:MaxEnvelopeSize\n  s:mustUnderstand = 'true' >\r\n  5000000  \r\n</p:MaxEnvelopeSize>",
    );
    assert_eq!(clamp(&xml).unwrap(), xml.replace("5000000", "3932160"));
    let default_ns = format!(
        r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Header><MaxEnvelopeSize xmlns="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd">9999999</MaxEnvelopeSize></s:Header><s:Body/></s:Envelope>"#
    );
    assert_eq!(
        clamp(&default_ns).unwrap(),
        default_ns.replace("9999999", "3932160")
    );
    let soap11 = r#"<e:Envelope xmlns:e="http://schemas.xmlsoap.org/soap/envelope/" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"><e:Header><w:MaxEnvelopeSize>9999999</w:MaxEnvelopeSize></e:Header></e:Envelope>"#;
    assert_eq!(clamp(soap11).unwrap(), soap11.replace("9999999", "3932160"));
}

/// What the audit reads as the announced size of a request.
fn audited(xml: &str) -> Option<u64> {
    parse_envelope(xml.as_bytes(), &Limits::default())
        .unwrap()
        .header
        .max_envelope_size
}

#[test]
fn a_number_the_audit_reads_is_clamped_however_it_is_written() {
    for v in [
        "+5000000",
        " +5000000 ",
        "&#x35;000000",
        "&#53;000000",
        "5<!-- c -->000000",
        "<![CDATA[5000000]]>",
        "50<![CDATA[00]]>000",
        "5000000<x>1</x>",
        "5000000<x/>",
        "<?pi?>5000000",
        "\u{a0}5000000\u{a0}",
    ] {
        let xml = msg(&format!(
            "<w:MaxEnvelopeSize s:mustUnderstand=\"true\">{v}</w:MaxEnvelopeSize>"
        ));
        assert_eq!(audited(&xml), Some(5_000_000), "{v:?}");
        let clamped = clamp(&xml).unwrap_or_else(|| panic!("{v:?} is forwarded as it is"));
        assert_eq!(audited(&clamped), Some(LIMIT), "{v:?}");
        // the rest of the document is untouched
        assert!(clamped.contains("s:mustUnderstand=\"true\""), "{v:?}");
        assert!(clamped.ends_with("<s:Body/></s:Envelope>"), "{v:?}");
    }
}

#[test]
fn a_hidden_number_at_or_below_the_limit_is_unchanged() {
    for v in [
        "+3932160",
        "&#x33;932160",
        "3<!---->000",
        "<![CDATA[65536]]>",
    ] {
        let xml = msg(&format!("<w:MaxEnvelopeSize>{v}</w:MaxEnvelopeSize>"));
        assert!(clamp(&xml).is_none(), "{v:?}");
    }
}

#[test]
fn an_unknown_entity_in_the_value_is_refused() {
    let xml = msg("<w:MaxEnvelopeSize>&nbsp;5000000</w:MaxEnvelopeSize>");
    assert!(clamp_max_envelope_size(xml.as_bytes(), LIMIT).is_err());
}

#[test]
fn not_a_plain_number_is_unchanged() {
    for v in [
        "",
        "abc",
        "-5000000",
        "++5000000",
        "5000000.0",
        "5,000,000",
        "5000000 bytes",
        "0x7FFFFFFF",
        "&#x78;5000000",
        "5000000 <!-- c --> bytes",
    ] {
        let xml = msg(&format!("<w:MaxEnvelopeSize>{v}</w:MaxEnvelopeSize>"));
        assert!(clamp(&xml).is_none(), "{v:?}");
    }
    assert!(clamp(&msg("<w:MaxEnvelopeSize/>")).is_none());
}

#[test]
fn only_the_header_element_counts() {
    // other namespace, other position, other local name
    for header in [
        r#"<x:MaxEnvelopeSize xmlns:x="urn:other">9999999</x:MaxEnvelopeSize>"#,
        "<w:MaxEnvelopeSizeKb>9999999</w:MaxEnvelopeSizeKb>",
        "<w:Wrapper><w:MaxEnvelopeSize>9999999</w:MaxEnvelopeSize></w:Wrapper>",
        "<w:maxenvelopesize>9999999</w:maxenvelopesize>",
    ] {
        assert!(clamp(&msg(header)).is_none(), "{header}");
    }
    let in_body = format!(
        "<s:Envelope {NS}><s:Header/><s:Body><w:MaxEnvelopeSize>9999999</w:MaxEnvelopeSize></s:Body></s:Envelope>"
    );
    assert!(clamp(&in_body).is_none());
}

#[test]
fn duplicates_are_refused() {
    for header in [
        "<w:MaxEnvelopeSize>1</w:MaxEnvelopeSize><w:MaxEnvelopeSize>9999999</w:MaxEnvelopeSize>",
        "<w:MaxEnvelopeSize>9999999</w:MaxEnvelopeSize><p:MaxEnvelopeSize>1</p:MaxEnvelopeSize>",
        "<w:MaxEnvelopeSize/><w:MaxEnvelopeSize>9999999</w:MaxEnvelopeSize>",
        "<w:MaxEnvelopeSize>x</w:MaxEnvelopeSize><w:MaxEnvelopeSize/>",
    ] {
        let err = clamp_max_envelope_size(msg(header).as_bytes(), LIMIT).unwrap_err();
        assert!(
            matches!(err, ParseError::Duplicate("MaxEnvelopeSize")),
            "{header}"
        );
        // the full parser refuses the same requests
        let err = parse_envelope(msg(header).as_bytes(), &Limits::default()).unwrap_err();
        assert!(matches!(err, ParseError::Duplicate(_)), "{header}");
    }
}

#[test]
fn bom_is_kept_and_utf16_is_refused() {
    let xml = msg("<w:MaxEnvelopeSize>9999999</w:MaxEnvelopeSize>");
    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend_from_slice(xml.as_bytes());
    let out = clamp_max_envelope_size(&bytes, LIMIT).unwrap().unwrap();
    let mut want = vec![0xEF, 0xBB, 0xBF];
    want.extend_from_slice(xml.replace("9999999", "3932160").as_bytes());
    assert_eq!(out.as_ref(), want.as_slice());
    assert!(matches!(
        clamp_max_envelope_size(&[0xFF, 0xFE, b'<', 0], LIMIT),
        Err(ParseError::BadEncoding)
    ));
}

#[test]
fn broken_documents_are_errors() {
    for xml in [
        "<s:Envelope",
        &msg("<w:MaxEnvelopeSize>9999999</w:MaxEnvelopeSiz>"),
        "<!DOCTYPE a><a/>",
        &msg("<w:MaxEnvelopeSize>9999999</w:MaxEnvelopeSize>").replace("</s:Envelope>", ""),
    ] {
        assert!(
            clamp_max_envelope_size(xml.as_bytes(), LIMIT).is_err(),
            "{xml}"
        );
    }
}

#[test]
fn utf8_content_around_the_number_is_kept() {
    let xml = msg("<w:MaxEnvelopeSize>9999999</w:MaxEnvelopeSize>")
        .replace("http://h/wsman", "http://h/wsman/\u{e9}\u{1F600}");
    assert_eq!(clamp(&xml).unwrap(), xml.replace("9999999", "3932160"));
}

#[test]
fn the_clamped_request_parses_to_the_same_facts() {
    let xml = msg(
        r#"<w:MaxEnvelopeSize s:mustUnderstand="true">9999999</w:MaxEnvelopeSize><w:OperationTimeout>PT5S</w:OperationTimeout>"#,
    );
    let out = clamp(&xml).unwrap();
    let mut before = parse_envelope(xml.as_bytes(), &Limits::default()).unwrap();
    let after = parse_envelope(out.as_bytes(), &Limits::default()).unwrap();
    before.header.max_envelope_size = Some(LIMIT);
    assert_eq!(before, after);
    // clamping again changes nothing
    assert!(clamp(&out).is_none());
}

#[test]
fn every_real_request_fixture_is_unchanged_or_clamped_to_equal_facts() {
    let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "xml") {
            continue;
        }
        let bytes = std::fs::read(&path).unwrap();
        let Ok(env) = parse_envelope(&bytes, &Limits::default()) else {
            continue;
        };
        if bytes.starts_with(&[0xFF]) || bytes.starts_with(&[0xFE]) {
            continue;
        }
        // stock clients ask for 153600 or 512000: nothing to do at the real limit
        assert!(
            clamp_max_envelope_size(&bytes, LIMIT).unwrap().is_none(),
            "{}",
            path.display()
        );
        // with a low limit the number is lowered and the rest is equal
        let low = 1000;
        let clamped = clamp_max_envelope_size(&bytes, low).unwrap();
        match (env.header.max_envelope_size, clamped) {
            (Some(n), Some(out)) if n > low => {
                let mut want = env.clone();
                want.header.max_envelope_size = Some(low);
                assert_eq!(want, parse_envelope(&out, &Limits::default()).unwrap());
            }
            (_, None) => {}
            (n, c) => panic!("{}: {n:?} {}", path.display(), c.is_some()),
        }
    }
}
