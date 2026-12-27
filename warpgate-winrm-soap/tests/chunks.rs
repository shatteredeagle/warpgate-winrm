//! The chunk driver must give the same answer as the slice driver, however the message is cut.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::io::{BufRead, Read};
use std::path::PathBuf;

use warpgate_winrm_soap::{
    ChunkReader, Envelope, Limits, ParseError, StreamMeta, StreamSink, is_keepalive_message,
    parse_envelope, parse_envelope_chunks,
};

const ENV_OPEN: &str = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:r="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">"#;
const SIZES: [usize; 7] = [1, 2, 3, 7, 64, 1024, usize::MAX];

fn fixtures() -> Vec<(String, Vec<u8>)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "xml") {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            out.push((name, fs::read(&path).unwrap()));
        }
    }
    out.sort();
    assert!(out.len() > 10);
    out
}

fn cut(bytes: &[u8], size: usize) -> Vec<Vec<u8>> {
    if size >= bytes.len() {
        return vec![bytes.to_vec()];
    }
    bytes.chunks(size).map(<[u8]>::to_vec).collect()
}

#[derive(Default)]
struct Collect(Vec<(Option<String>, Option<String>, bool, bool, String)>);

impl StreamSink for Collect {
    fn stream(&mut self, meta: &StreamMeta<'_>, text: &str) {
        self.0.push((
            meta.name.map(str::to_owned),
            meta.command_id.map(str::to_owned),
            meta.end,
            meta.truncated,
            text.to_owned(),
        ));
    }
}

fn kind(e: &ParseError) -> String {
    format!("{e:?}")
}

/// Both drivers over `bytes` cut at `size`: same envelope, or the same error. With a sink the
/// payload goes to the sink and the envelope holds the facts only.
fn assert_same(bytes: &[u8], size: usize, limits: &Limits, what: &str) {
    let chunks = cut(bytes, size);
    let old = parse_envelope(bytes, limits);
    let new = parse_envelope_chunks(&chunks, limits, None);
    let mut sink = Collect::default();
    let sunk = parse_envelope_chunks(&chunks, limits, Some(&mut sink));
    match (&old, &new, &sunk) {
        (Ok(old), Ok(new), Ok(sunk)) => {
            assert_eq!(old, new, "{what} size {size}");
            let mut facts: Envelope = old.clone();
            for s in &mut facts.body.streams {
                s.data = None;
            }
            assert_eq!(facts, *sunk, "{what} size {size}: sunk facts");
            let kept: Vec<_> = old
                .body
                .streams
                .iter()
                .filter_map(|s| s.data.clone())
                .collect();
            let seen: Vec<_> = sink
                .0
                .iter()
                .take(kept.len())
                .map(|s| s.4.clone())
                .collect();
            if limits.max_stream_data_len > 0 {
                assert_eq!(kept, seen, "{what} size {size}: sink text");
            }
            assert_eq!(sink.0.len(), old.body.streams_total, "{what} size {size}");
        }
        (Err(a), Err(b), Err(c)) => {
            assert_eq!(kind(a), kind(b), "{what} size {size}");
            assert_eq!(kind(a), kind(c), "{what} size {size}");
        }
        _ => panic!("{what} size {size}: {old:?} vs {new:?} vs {sunk:?}"),
    }
}

fn with_streams() -> Limits {
    Limits {
        max_stream_data_len: 1 << 22,
        max_payload_len: 1 << 20,
        ..Limits::default()
    }
}

fn doc(header: &str, body: &str) -> Vec<u8> {
    format!("{ENV_OPEN}<s:Header>{header}</s:Header><s:Body>{body}</s:Body></s:Envelope>")
        .into_bytes()
}

fn stream_doc(text: &str) -> Vec<u8> {
    doc(
        "",
        &format!(
            r#"<r:ReceiveResponse><r:Stream Name="stdout" CommandId="C1">{text}</r:Stream></r:ReceiveResponse>"#
        ),
    )
}

#[test]
fn corpus_equals_the_slice_driver_at_every_chunk_size() {
    for (name, bytes) in fixtures() {
        for limits in [Limits::default(), with_streams()] {
            for size in SIZES {
                assert_same(&bytes, size, &limits, &name);
            }
        }
    }
}

#[test]
fn corpus_truncations_and_mutations_agree() {
    for (name, bytes) in fixtures() {
        // a sample of cut points: a full pass over a 150 KiB message is quadratic
        let step = (bytes.len() / 300).max(37);
        for cutoff in (0..bytes.len()).step_by(step) {
            let head = bytes.get(..cutoff).unwrap();
            for size in [1, 5, usize::MAX] {
                assert_same(head, size, &Limits::default(), &format!("{name} @{cutoff}"));
            }
        }
        for at in (0..bytes.len()).step_by(step + 4) {
            let mut m = bytes.clone();
            if let Some(b) = m.get_mut(at) {
                *b = b'<';
            }
            assert_same(&m, 3, &Limits::default(), &format!("{name} mut{at}"));
        }
    }
}

#[test]
fn receive_response_streams_reach_the_sink() {
    let (_, bytes) = fixtures()
        .into_iter()
        .find(|(n, _)| n == "psrp_receive_resp.xml")
        .unwrap();
    let mut sink = Collect::default();
    let env = parse_envelope_chunks(&cut(&bytes, 5), &with_streams(), Some(&mut sink)).unwrap();
    assert!(env.body.streams_total > 0);
    assert_eq!(sink.0.len(), env.body.streams_total);
    assert!(env.body.streams.iter().all(|s| s.data.is_none()));
    assert!(env.body.streams.iter().all(|s| s.data_len > 0));
}

#[test]
fn sink_sees_streams_beyond_the_kept_list() {
    let mut body = String::from("<r:ReceiveResponse>");
    for i in 0..10 {
        body.push_str(&format!(r#"<r:Stream Name="stdout">AAA{i}</r:Stream>"#));
    }
    body.push_str("</r:ReceiveResponse>");
    let limits = Limits {
        max_streams: 3,
        max_stream_data_len: 64,
        ..Limits::default()
    };
    let mut sink = Collect::default();
    let env = parse_envelope_chunks(&cut(&doc("", &body), 9), &limits, Some(&mut sink)).unwrap();
    assert_eq!(env.body.streams.len(), 3);
    assert_eq!(env.body.streams_total, 10);
    assert!(env.truncated);
    let texts: Vec<_> = sink.0.iter().map(|s| s.4.as_str()).collect();
    assert_eq!(texts[9], "AAA9");
    assert_eq!(texts.len(), 10);
}

#[test]
fn entities_in_streams_and_captured_text_across_every_split() {
    let stream = stream_doc("AB&amp;C&lt;D&#xD;E&#10;F&gt;&apos;&quot;G");
    let selector = doc(
        r#"<w:SelectorSet><w:Selector Name="ShellId">a&amp;b&lt;&#xD;&#10;</w:Selector></w:SelectorSet><w:OptionSet><w:Option Name="x">&quot;q&apos;</w:Option></w:OptionSet>"#,
        r#"<r:CommandLine><r:Command>dir &amp;&amp; echo &#x41;</r:Command></r:CommandLine>"#,
    );
    for (name, bytes) in [("stream", stream), ("captured", selector)] {
        for size in 1..=bytes.len().min(200) {
            assert_same(&bytes, size, &with_streams(), name);
        }
        // every pair: the cut falls between every two bytes
        for at in 1..bytes.len() {
            let (a, b) = bytes.split_at(at);
            let chunks = [a, b];
            let old = parse_envelope(&bytes, &with_streams()).unwrap();
            let new = parse_envelope_chunks(&chunks, &with_streams(), None).unwrap();
            assert_eq!(old, new, "{name} at {at}");
        }
    }
    let mut sink = Collect::default();
    parse_envelope_chunks(
        &cut(&stream_doc("AB&amp;C&lt;D&#xD;E&#10;F"), 1),
        &with_streams(),
        Some(&mut sink),
    )
    .unwrap();
    assert_eq!(sink.0.first().unwrap().4, "AB&C<D\rE\nF");
}

#[test]
fn unknown_entities_fail_in_both() {
    for text in ["a&bogus;b", "a&#xZZ;b", "a&#1114112;b", "a&#0;b"] {
        for bytes in [
            stream_doc(text),
            doc(
                "",
                &format!("<r:CommandLine><r:Command>{text}</r:Command></r:CommandLine>"),
            ),
            doc("", &format!("<r:Receive>{text}</r:Receive>")),
        ] {
            for size in [1, 2, 3, usize::MAX] {
                assert_same(&bytes, size, &with_streams(), text);
            }
        }
    }
    let err = parse_envelope_chunks(&cut(&stream_doc("a&bogus;b"), 1), &with_streams(), None)
        .unwrap_err();
    assert!(matches!(err, ParseError::BadEntity(ref n) if n == "bogus"));
}

#[test]
fn end_name_checks() {
    let cases: Vec<Vec<u8>> = vec![
        b"<a></b>".to_vec(),
        doc("", "<r:Receive></r:Other>"),
        doc("<a:To>x</a:Too>", ""),
        // the mismatching end tag name is split by every boundary
        format!("{ENV_OPEN}<s:Body><r:Receive></r:Receivee></s:Body></s:Envelope>").into_bytes(),
        // unclosed
        format!("{ENV_OPEN}<s:Body><r:Receive>").into_bytes(),
        format!("{ENV_OPEN}<s:Body></s:Body>").into_bytes(),
        // text and elements after the root
        format!("{ENV_OPEN}</s:Envelope> trailing").into_bytes(),
        format!("{ENV_OPEN}</s:Envelope><s:Envelope/>").into_bytes(),
        format!("{ENV_OPEN}</s:Envelope><!-- c --> ").into_bytes(),
        format!("{ENV_OPEN}</s:Envelope></s:Envelope>").into_bytes(),
    ];
    for bytes in &cases {
        for size in SIZES.into_iter().chain([4, 5, 6]) {
            assert_same(bytes, size, &Limits::default(), "end names");
        }
    }
    let unclosed = format!("{ENV_OPEN}<s:Body><r:Receive>").into_bytes();
    assert!(matches!(
        parse_envelope_chunks(&cut(&unclosed, 3), &Limits::default(), None),
        Err(ParseError::Truncated | ParseError::Xml(_))
    ));
    let mismatch = doc("", "<r:Receive></r:Other>");
    assert!(matches!(
        parse_envelope_chunks(&cut(&mismatch, 1), &Limits::default(), None),
        Err(ParseError::Xml(_))
    ));
}

#[test]
fn cdata_is_text() {
    let bytes = stream_doc("<![CDATA[AA&amp;BB<>]]>CC");
    let skipped = doc(
        "",
        "<r:CommandLine><r:Command><![CDATA[ping <h>]]></r:Command></r:CommandLine>",
    );
    for b in [&bytes, &skipped] {
        for size in SIZES.into_iter().chain([4, 5, 6, 8, 9, 10]) {
            assert_same(b, size, &with_streams(), "cdata");
        }
    }
    let mut sink = Collect::default();
    parse_envelope_chunks(&cut(&bytes, 2), &with_streams(), Some(&mut sink)).unwrap();
    assert_eq!(sink.0.first().unwrap().4, "AA&amp;BB<>CC");
}

#[test]
fn namespaces_are_resolved_the_same_way() {
    // an empty element declaring the namespace of a sibling must not leak it
    let leak = format!(
        "{ENV_OPEN}<s:Header><a:Action>x</a:Action></s:Header><s:Body><r:Receive><q:Dummy xmlns:q=\"http://schemas.microsoft.com/wbem/wsman/1/windows/shell\"/><q:DesiredStream>stdout</q:DesiredStream></r:Receive></s:Body></s:Envelope>"
    )
    .into_bytes();
    // default namespace declared on an Empty element
    let default_ns = format!(
        "{ENV_OPEN}<s:Body><r:Receive><DesiredStream xmlns=\"http://schemas.microsoft.com/wbem/wsman/1/windows/shell\"/><DesiredStream>stdout</DesiredStream></r:Receive></s:Body></s:Envelope>"
    )
    .into_bytes();
    // other prefixes for the same namespaces
    let prefixes = br#"<x:Envelope xmlns:x="http://www.w3.org/2003/05/soap-envelope" xmlns:y="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><x:Body><y:Receive><y:DesiredStream>stdout</y:DesiredStream></y:Receive></x:Body></x:Envelope>"#.to_vec();
    for bytes in [leak, default_ns, prefixes] {
        for size in SIZES.into_iter().chain([4, 5]) {
            assert_same(&bytes, size, &Limits::default(), "namespaces");
        }
    }
    let env = parse_envelope_chunks(
        &cut(
            &format!(
                "{ENV_OPEN}<s:Body><r:Receive><q:Dummy xmlns:q=\"urn:other\"/><q:DesiredStream>a</q:DesiredStream></r:Receive></s:Body></s:Envelope>"
            )
            .into_bytes(),
            3,
        ),
        &Limits::default(),
        None,
    )
    .unwrap();
    assert!(env.body.desired_streams.is_empty());
}

#[test]
fn skipped_text_has_no_cap() {
    for len in [64 * 1024, 1024 * 1024, 4 * 1024 * 1024 - 2048] {
        // an element nobody reads, like the content of a WMI answer
        let big = "x".repeat(len);
        let bytes = doc("", &format!("<r:Unknown>{big}</r:Unknown>"));
        let limits = Limits {
            max_input_bytes: 8 * 1024 * 1024,
            ..Limits::default()
        };
        for size in [4096, usize::MAX] {
            assert_same(&bytes, size, &limits, "skipped text");
        }
        let env = parse_envelope_chunks(&cut(&bytes, 4096), &limits, None).unwrap();
        assert!(!env.truncated);
    }
}

#[test]
fn declaration_bom_and_doctype() {
    let decl16 =
        format!("<?xml version=\"1.0\" encoding=\"utf-16\"?>{ENV_OPEN}</s:Envelope>").into_bytes();
    let decl8 =
        format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>{ENV_OPEN}</s:Envelope>").into_bytes();
    let mut bom = vec![0xEF, 0xBB, 0xBF];
    bom.extend_from_slice(&decl8);
    let doctype = format!("<!DOCTYPE a [<!ENTITY x \"y\">]>{ENV_OPEN}</s:Envelope>").into_bytes();
    for bytes in [&decl16, &decl8, &bom, &doctype] {
        for size in SIZES.into_iter().chain([4, 5]) {
            assert_same(bytes, size, &Limits::default(), "declaration");
        }
    }
    assert!(matches!(
        parse_envelope_chunks(&cut(&decl16, 7), &Limits::default(), None),
        Err(ParseError::BadEncoding)
    ));
    assert!(matches!(
        parse_envelope_chunks(&cut(&doctype, 7), &Limits::default(), None),
        Err(ParseError::DocType)
    ));
    parse_envelope_chunks(&cut(&bom, 1), &Limits::default(), None).unwrap();
}

#[test]
fn utf16_is_refused_by_the_chunk_driver() {
    let mut le = vec![0xFF, 0xFE];
    let mut be = vec![0xFE, 0xFF];
    for u in format!("{ENV_OPEN}</s:Envelope>").encode_utf16() {
        le.extend_from_slice(&u.to_le_bytes());
        be.extend_from_slice(&u.to_be_bytes());
    }
    let bare: Vec<u8> = "<\0s\0".bytes().collect();
    for bytes in [le, be, bare] {
        for size in [1, 2, 3, usize::MAX] {
            assert!(matches!(
                parse_envelope_chunks(&cut(&bytes, size), &Limits::default(), None),
                Err(ParseError::BadEncoding)
            ));
        }
    }
}

#[test]
fn duplicates_are_refused_in_both() {
    let cmd_action = "<a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/Create</a:Action>";
    let headers = [
        format!("{cmd_action}{cmd_action}"),
        "<a:To>x</a:To><a:To>y</a:To>".to_owned(),
        "<a:MessageID>u</a:MessageID><a:MessageID>v</a:MessageID>".to_owned(),
        "<w:OperationTimeout>PT5S</w:OperationTimeout><w:OperationTimeout>PT6S</w:OperationTimeout>"
            .to_owned(),
        "<w:ResourceURI>u</w:ResourceURI><w:ResourceURI>v</w:ResourceURI>".to_owned(),
        r#"<w:SelectorSet><w:Selector Name="ShellId">1</w:Selector><w:Selector Name="shellid">2</w:Selector></w:SelectorSet>"#.to_owned(),
        "<w:MaxEnvelopeSize>1</w:MaxEnvelopeSize><w:MaxEnvelopeSize>2</w:MaxEnvelopeSize>"
            .to_owned(),
        "<w:MaxEnvelopeSize>x</w:MaxEnvelopeSize><w:MaxEnvelopeSize>9999999999</w:MaxEnvelopeSize>"
            .to_owned(),
        "<w:MaxEnvelopeSize/><w:MaxEnvelopeSize>1</w:MaxEnvelopeSize>".to_owned(),
    ];
    for header in &headers {
        let bytes = doc(header, "");
        for size in SIZES {
            assert_same(&bytes, size, &Limits::default(), header);
        }
        assert!(matches!(
            parse_envelope_chunks(&cut(&bytes, 5), &Limits::default(), None),
            Err(ParseError::Duplicate(_))
        ));
    }
    let bodies = [
        "<r:CommandLine><r:Command>a</r:Command><r:Command>b</r:Command></r:CommandLine>",
        "<r:CommandLine/><r:CommandLine/>",
        "<r:Signal/><r:Signal/>",
        "<r:Shell/><r:Shell/>",
    ];
    for body in bodies {
        let bytes = doc("", body);
        for size in SIZES {
            assert_same(&bytes, size, &Limits::default(), body);
        }
    }
    let one = doc("<w:MaxEnvelopeSize>153600</w:MaxEnvelopeSize>", "");
    let env = parse_envelope_chunks(&cut(&one, 4), &Limits::default(), None).unwrap();
    assert_eq!(env.header.max_envelope_size, Some(153_600));
}

#[test]
fn limits_agree() {
    let tight = Limits {
        max_depth: 4,
        max_elements: 12,
        max_attributes: 2,
        max_items: 2,
        max_arguments: 2,
        max_string_len: 8,
        max_command_len: 16,
        max_payload_len: 16,
        max_streams: 2,
        max_stream_data_len: 8,
        ..Limits::default()
    };
    for (name, bytes) in fixtures() {
        for size in [1, 11, usize::MAX] {
            assert_same(&bytes, size, &tight, &name);
        }
        let small = Limits {
            max_input_bytes: bytes.len() - 1,
            ..Limits::default()
        };
        assert!(matches!(
            parse_envelope_chunks(&cut(&bytes, 13), &small, None),
            Err(ParseError::TooLarge { .. })
        ));
    }
}

#[test]
fn malformed_input_agrees() {
    let cases: Vec<&[u8]> = vec![
        b"",
        b" ",
        b"<",
        b"<a",
        b"<a b=",
        b"<a b='x",
        b"<!--",
        b"<![CDATA[",
        b"<?xml",
        b"\xFF\xFF",
        b"<a>\xC3</a>",
        b"plain text",
        b"<s:Envelope xmlns:s=\"x\"/>",
    ];
    for bytes in cases {
        for size in [1, 2, usize::MAX] {
            assert_same(bytes, size, &Limits::default(), "malformed");
        }
    }
    assert_eq!(
        kind(&parse_envelope_chunks::<Vec<u8>>(&[], &Limits::default(), None).unwrap_err()),
        kind(&parse_envelope(b"", &Limits::default()).unwrap_err())
    );
    let empties: [&[u8]; 3] = [b"", b"", b""];
    assert!(parse_envelope_chunks(&empties, &Limits::default(), None).is_err());
}

#[test]
fn chunk_reader_at_every_split() {
    let data: Vec<u8> = (0..=255).collect();
    for size in [1, 2, 3, 5, 100, 255, 256, 1000] {
        let mut chunks = cut(&data, size);
        // empty chunks anywhere are skipped
        chunks.insert(0, Vec::new());
        chunks.insert(chunks.len() / 2, Vec::new());
        chunks.push(Vec::new());
        let mut reader = ChunkReader::new(&chunks);
        assert_eq!(reader.remaining(), 256);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        assert_eq!(out, data);
        assert_eq!(reader.remaining(), 0);
        assert!(reader.fill_buf().unwrap().is_empty());

        // fill_buf / consume by odd steps
        let mut reader = ChunkReader::new(&chunks);
        let mut out = Vec::new();
        loop {
            let buf = reader.fill_buf().unwrap();
            if buf.is_empty() {
                break;
            }
            let n = buf.len().min(3);
            out.extend_from_slice(buf.get(..n).unwrap());
            reader.consume(n);
        }
        assert_eq!(out, data);
        // consuming past the end does nothing bad
        reader.consume(10);
        assert!(reader.fill_buf().unwrap().is_empty());
    }
}

#[test]
fn keepalive_needs_the_whole_message() {
    let keepalive = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/lab_ps7_target_keepalive_resp.xml"),
    )
    .unwrap();
    for size in [1, 7, 64, usize::MAX] {
        assert!(is_keepalive_message(&cut(&keepalive, size)));
    }
    // the header-level check of the parsed envelope agrees on the real document
    let env = parse_envelope(&keepalive, &Limits::default()).unwrap();
    assert!(env.is_keepalive(keepalive.len()));
    assert!(!env.is_keepalive(4096));

    // the same action with a body child is an answer, and so is garbage
    let with_child = String::from_utf8(keepalive.clone()).unwrap().replace(
        "<s:Body></s:Body>",
        "<s:Body><r:Hidden xmlns:r=\"urn:x\"/></s:Body>",
    );
    assert!(!is_keepalive_message(&[with_child.as_bytes()]));
    assert!(!is_keepalive_message(&[doc("", "").as_slice()]));
    assert!(!is_keepalive_message::<Vec<u8>>(&[]));
    assert!(!is_keepalive_message(&[
        b"not xml /wsman/Keepalive".as_slice()
    ]));
}

#[test]
fn session_id_is_captured_from_the_header() {
    let bytes = doc("<w:SessionId>uuid:ABC</w:SessionId>", "");
    for size in [1, 6, usize::MAX] {
        let env = parse_envelope_chunks(&cut(&bytes, size), &Limits::default(), None).unwrap();
        assert_eq!(env.header.session_id.as_deref(), Some("uuid:ABC"));
    }
}
