use std::borrow::Cow;

use quick_xml::NsReader;
use quick_xml::events::Event;
use quick_xml::name::ResolveResult;

use crate::ParseError;
use crate::parse::resolve_reference;

const SOAP_NS: [&[u8]; 2] = [
    b"http://www.w3.org/2003/05/soap-envelope",
    b"http://schemas.xmlsoap.org/soap/envelope/",
];
const WSMAN_NS: [&[u8]; 2] = [
    b"http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd",
    b"http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd",
];

fn is_in(resolved: &ResolveResult<'_>, set: &[&[u8]]) -> bool {
    matches!(resolved, ResolveResult::Bound(ns) if set.contains(&ns.as_ref()))
}

/// What was found for the one `MaxEnvelopeSize` header element.
struct Found {
    /// The byte range of its content, between the start tag and the end tag.
    content: (usize, usize),
    /// The byte range of its one text node, when that is all the content holds.
    plain: Option<(usize, usize)>,
    /// The text of the element as the audit reads it: character references resolved, CDATA
    /// included, comments and nested elements left out.
    text: String,
}

/// Lowers the `w:MaxEnvelopeSize` of one request to `limit`.
///
/// Returns `None` when nothing has to change: the header is absent, its text is not an unsigned
/// number, or the number is not above `limit`. The number is read as the audit reads it, so a
/// character reference, CDATA, a comment or a leading `+` inside the element does not hide it.
/// Otherwise the digits of the number are replaced and every other byte (prefixes, attributes
/// such as `mustUnderstand`, whitespace) is kept as it was; when the content is more than one
/// text node, all of the content becomes the new number. `xml` is one UTF-8 document (a body with several documents is split first,
/// see [`split_documents`](crate::split_documents)).
///
/// # Errors
///
/// A document that does not parse, and a header with two `MaxEnvelopeSize` elements
/// ([`ParseError::Duplicate`]): which one a reader honours is not defined, so the request cannot
/// be clamped faithfully.
pub fn clamp_max_envelope_size(
    xml: &[u8],
    limit: u64,
) -> Result<Option<Cow<'_, [u8]>>, ParseError> {
    if xml.starts_with(&[0xFF, 0xFE]) || xml.starts_with(&[0xFE, 0xFF]) {
        return Err(ParseError::BadEncoding);
    }
    let bom = if xml.starts_with(&[0xEF, 0xBB, 0xBF]) {
        3
    } else {
        0
    };
    let body = xml.get(bom..).unwrap_or_default();
    let mut reader = NsReader::from_reader(body);
    reader.config_mut().expand_empty_elements = false;

    let mut depth = 0usize;
    let mut in_envelope = false;
    let mut in_header = false;
    // Inside the element: its single text node, and how many events its content had.
    let mut inside = false;
    let mut range: Option<(usize, usize)> = None;
    let mut content_events = 0usize;
    let mut content_start = 0usize;
    let mut text = String::new();
    let mut found: Option<Found> = None;

    loop {
        let before = usize::try_from(reader.buffer_position()).unwrap_or(usize::MAX);
        let (resolved, event) = reader.read_resolved_event()?;
        let (soap, wsman) = (is_in(&resolved, &SOAP_NS), is_in(&resolved, &WSMAN_NS));
        let after = usize::try_from(reader.buffer_position()).unwrap_or(usize::MAX);
        match event {
            Event::Start(e) => {
                if inside {
                    content_events += 2;
                }
                depth += 1;
                let local = e.local_name();
                match depth {
                    1 => in_envelope = soap && local.as_ref() == b"Envelope",
                    2 => in_header = in_envelope && soap && local.as_ref() == b"Header",
                    3 if in_header && wsman && local.as_ref() == b"MaxEnvelopeSize" => {
                        if found.is_some() {
                            return Err(ParseError::Duplicate("MaxEnvelopeSize"));
                        }
                        inside = true;
                        range = None;
                        content_events = 0;
                        content_start = after;
                        text.clear();
                    }
                    _ => {}
                }
            }
            Event::Empty(e) => {
                if inside {
                    content_events += 2;
                } else if depth == 2
                    && in_header
                    && wsman
                    && e.local_name().as_ref() == b"MaxEnvelopeSize"
                {
                    if found.is_some() {
                        return Err(ParseError::Duplicate("MaxEnvelopeSize"));
                    }
                    found = Some(Found {
                        content: (after, after),
                        plain: None,
                        text: String::new(),
                    });
                }
            }
            Event::Text(t) if inside => {
                content_events += 1;
                range = Some((before, after));
                if depth == 3 {
                    text.push_str(&t.decode().map_err(quick_xml::Error::from)?);
                }
            }
            Event::CData(t) if inside => {
                content_events += 2;
                if depth == 3 {
                    text.push_str(&t.decode().map_err(quick_xml::Error::from)?);
                }
            }
            Event::GeneralRef(r) if inside => {
                content_events += 2;
                if depth == 3 {
                    text.push(resolve_reference(&r)?);
                }
            }
            Event::Comment(_) | Event::PI(_) if inside => {
                content_events += 2;
            }
            Event::End(_) => {
                if inside && depth == 3 {
                    inside = false;
                    found = Some(Found {
                        content: (content_start, before),
                        plain: range.filter(|_| content_events == 1),
                        text: std::mem::take(&mut text),
                    });
                }
                match depth {
                    1 => in_envelope = false,
                    2 => in_header = false,
                    _ => {}
                }
                depth = depth.saturating_sub(1);
            }
            Event::DocType(_) => return Err(ParseError::DocType),
            Event::Eof => break,
            _ => {}
        }
    }
    if depth != 0 {
        return Err(ParseError::Truncated);
    }

    let Some(found) = found else {
        return Ok(None);
    };
    // what `str::parse::<u64>` takes, after the trim the audit applies
    let trimmed = found.text.trim();
    let digits = trimmed.strip_prefix('+').unwrap_or(trimmed);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }
    // more digits than a `u64` holds is above any limit
    let above = digits.parse::<u64>().ok().is_none_or(|n| n > limit);
    if !above {
        return Ok(None);
    }
    let (from, to) = match found.plain.and_then(|(start, end)| body.get(start..end)) {
        Some(raw) => {
            let raw = std::str::from_utf8(raw).unwrap_or_default();
            let lead = raw.len() - raw.trim_start().len();
            let (start, _) = found.plain.unwrap_or_default();
            (start + lead, start + lead + raw.trim().len())
        }
        None => found.content,
    };
    let (from, to) = (bom + from, bom + to);
    let mut out = Vec::with_capacity(xml.len());
    out.extend_from_slice(xml.get(..from).unwrap_or_default());
    out.extend_from_slice(limit.to_string().as_bytes());
    out.extend_from_slice(xml.get(to..).unwrap_or_default());
    Ok(Some(Cow::Owned(out)))
}
