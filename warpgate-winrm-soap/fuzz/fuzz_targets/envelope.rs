#![no_main]

use libfuzzer_sys::fuzz_target;
use warpgate_winrm_soap::{
    KEEPALIVE_MAX_BYTES, Limits, StreamMeta, StreamSink, is_keepalive_message, parse_envelope,
    parse_envelope_chunks, parse_operation_timeout, split_documents, split_documents_bounded,
};

#[derive(Default)]
struct Count(usize);

impl StreamSink for Count {
    fn stream(&mut self, _meta: &StreamMeta<'_>, _text: &str) {
        self.0 += 1;
    }
}

// The first byte picks the limits (default, tight or generous) and the chunk size of the second
// driver, the rest is the request or response XML.
fuzz_target!(|data: &[u8]| {
    let Some((&mode, xml)) = data.split_first() else {
        return;
    };
    let limits = match mode % 3 {
        0 => Limits::default(),
        1 => Limits {
            max_depth: 4,
            max_elements: 64,
            max_attributes: 4,
            max_items: 4,
            max_arguments: 4,
            max_string_len: 32,
            max_command_len: 64,
            max_payload_len: 64,
            max_streams: 4,
            max_stream_data_len: 64,
            ..Limits::default()
        },
        _ => Limits {
            max_stream_data_len: 1 << 20,
            max_payload_len: 1 << 20,
            max_command_len: 1 << 20,
            ..Limits::default()
        },
    };
    let slice = parse_envelope(xml, &limits);
    if let Ok(envelope) = &slice {
        let _ = envelope.classify();
    }
    if let Some(parts) = split_documents(xml, 4096) {
        assert!(parts.len() > 1);
        let body = xml.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(xml);
        assert_eq!(parts.concat(), body);
        assert_eq!(split_documents_bounded(xml, 4096, xml.len()), Some(parts));
        for part in split_documents_bounded(xml, 4096, xml.len()).unwrap_or_default() {
            let _ = parse_envelope(part, &limits);
        }
    }
    assert!(
        split_documents_bounded(xml, 4096, xml.len().saturating_sub(1)).is_none() || xml.is_empty()
    );
    if let Ok(envelope) = &slice {
        repeat_is_refused(xml, envelope, &limits);
    }
    if let Ok(envelope) = &slice {
        if let Some(d) = envelope.header.operation_timeout_duration() {
            assert!(!d.is_zero() && d.as_secs() <= 86_400);
        }
    }
    // A document taken for a Keepalive parses and classifies as one, however it is cut
    if is_keepalive_message(&[xml]) {
        assert!(xml.len() <= KEEPALIVE_MAX_BYTES);
        let envelope = parse_envelope(xml, &Limits::default()).expect("a Keepalive parses");
        assert!(matches!(
            envelope.classify(),
            warpgate_winrm_soap::Operation::Unknown { action: Some(a) } if a.ends_with("/wsman/Keepalive")
        ));
        assert!(envelope.body.root.is_none());
        assert_eq!(envelope.header.selectors.len(), 0);
        for size in [1, 3, 17] {
            let pieces: Vec<&[u8]> = xml.chunks(size).collect();
            assert!(is_keepalive_message(&pieces));
        }
        // the same document with one byte added or removed at the end is not one
        assert!(!is_keepalive_message(&[&xml[..xml.len() - 1]]));
        let mut longer = xml.to_vec();
        longer.push(b' ');
        assert!(!is_keepalive_message(&[longer]));
    }
    let _ = parse_operation_timeout(&String::from_utf8_lossy(xml));

    // The chunk driver must agree however the message is cut: cut points come from the input
    // itself so that they fall inside tokens, names and entities.
    let seed = usize::from(mode / 3);
    let mut chunks: Vec<&[u8]> = Vec::new();
    let mut rest = xml;
    let mut i = seed;
    while !rest.is_empty() {
        let step = 1 + (i.wrapping_mul(7) ^ usize::from(rest.first().copied().unwrap_or(0))) % 70;
        let (head, tail) = rest.split_at(step.min(rest.len()));
        chunks.push(head);
        rest = tail;
        i += 1;
    }
    let chunked = parse_envelope_chunks(&chunks, &limits, None);
    let mut sink = Count::default();
    let sunk = parse_envelope_chunks(&chunks, &limits, Some(&mut sink));

    // UTF-16 is converted by the slice driver and refused by the chunk driver
    let utf16 = xml.starts_with(&[0xFF, 0xFE]) || xml.starts_with(&[0xFE, 0xFF]);
    if utf16 {
        assert!(matches!(
            chunked,
            Err(warpgate_winrm_soap::ParseError::BadEncoding)
        ));
        return;
    }
    match (slice, chunked, sunk) {
        (Ok(a), Ok(b), Ok(mut c)) => {
            assert_eq!(a, b);
            assert_eq!(sink.0, a.body.streams_total);
            for s in &mut c.body.streams {
                assert!(s.data.is_none());
            }
            let mut a = a;
            for s in &mut a.body.streams {
                s.data = None;
            }
            assert_eq!(a, c);
        }
        (Err(a), Err(b), Err(c)) => {
            assert_eq!(format!("{a:?}"), format!("{b:?}"));
            assert_eq!(format!("{a:?}"), format!("{c:?}"));
        }
        (a, b, c) => panic!("drivers disagree: {a:?} / {b:?} / {c:?}"),
    }
});

/// A header element that is already there is refused when one more copy, empty or not, is put
/// next to it: which copy a reader honours is not defined.
fn repeat_is_refused(xml: &[u8], envelope: &warpgate_winrm_soap::Envelope, limits: &Limits) {
    const ADDRESSING: &str = "http://schemas.xmlsoap.org/ws/2004/08/addressing";
    const WSMAN: &str = "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd";
    let header = &envelope.header;
    // comments, CDATA and processing instructions could hide the tag found below
    if xml.windows(2).any(|w| w == b"<!") || xml.windows(2).filter(|w| *w == b"<?").count() > 1 {
        return;
    }
    // the end of the opening tag of the Header element, found the plain way
    let Some(end) = xml.windows(7).position(|w| w == b"Header>") else {
        return;
    };
    let open = &xml[..end + 7];
    let Some(lt) = open.iter().rposition(|&b| b == b'<') else {
        return;
    };
    if open[lt + 1..end]
        .iter()
        .any(|b| b.is_ascii_whitespace() || *b == b'/')
    {
        return;
    }
    let present = [
        (header.action.is_some(), ADDRESSING, "Action"),
        (header.to.is_some(), ADDRESSING, "To"),
        (header.message_id.is_some(), ADDRESSING, "MessageID"),
        (header.resource_uri.is_some(), WSMAN, "ResourceURI"),
    ];
    for (present, ns, name) in present {
        if !present {
            continue;
        }
        for copy in [
            format!("<q:{name} xmlns:q=\"{ns}\"/>"),
            format!("<q:{name} xmlns:q=\"{ns}\"> </q:{name}>"),
        ] {
            let mut doubled = open.to_vec();
            doubled.extend_from_slice(copy.as_bytes());
            doubled.extend_from_slice(&xml[open.len()..]);
            // an insertion that lands inside an attribute value or a text changes nothing
            if let Ok(after) = parse_envelope(&doubled, limits) {
                assert!(after == *envelope, "a repeated {name} is accepted");
            }
        }
    }
}
