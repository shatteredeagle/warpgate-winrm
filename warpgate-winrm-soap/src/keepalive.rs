//! The Keepalive document of a Windows target, recognised by its exact shape.
//!
//! A target sends a Keepalive inside a long answer, ahead of the answer, so that the connection
//! is not taken for dead. A relay hands such a document on as it came, so what counts as one must
//! leave no room for content of its own: a document that is not exactly the shape Windows sends
//! is an ordinary document and goes through the audit like any answer.
//!
//! The shape (one document of 714 bytes on the wire, ids apart):
//!
//! ```xml
//! <s:Envelope xmlns:s=".../soap-envelope" xmlns:a=".../ws/2004/08/addressing"
//!     xmlns:w=".../wsman/1/wsman.xsd" xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd">
//!   <s:Header>
//!     <a:To>.../role/anonymous</a:To>
//!     <w:ResourceURI s:mustUnderstand="true">.../wsman/FullDuplex</w:ResourceURI>
//!     <a:Action s:mustUnderstand="true">.../wsman/Keepalive</a:Action>
//!     <a:MessageID>uuid:GUID</a:MessageID>
//!     <p:OperationID>uuid:uuid:GUID</p:OperationID>
//!   </s:Header>
//!   <s:Body></s:Body>
//! </s:Envelope>
//! ```
//!
//! Exactly these five header elements in this order, each with its fixed value (the two ids are
//! GUIDs behind one or two `uuid:` prefixes), an empty body, no text between elements, no comment,
//! processing instruction, declaration, CDATA, entity reference or DOCTYPE, nothing before or after
//! the document, and attributes only as namespace declarations of the four known namespaces and
//! `mustUnderstand` (`true` or `false`) on a header element.

use quick_xml::NsReader;
use quick_xml::events::{BytesStart, Event};
use quick_xml::name::ResolveResult;

/// A Keepalive document is at most this many bytes long.
pub const KEEPALIVE_MAX_BYTES: usize = 1024;

const SOAP: &[u8] = b"http://www.w3.org/2003/05/soap-envelope";
const ADDRESSING: &[u8] = b"http://schemas.xmlsoap.org/ws/2004/08/addressing";
const WSMAN: &[u8] = b"http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd";
const MS_WSMAN: &[u8] = b"http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd";

const ANONYMOUS: &str = "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous";
const FULL_DUPLEX: &str = "http://schemas.microsoft.com/wbem/wsman/1/wsman/FullDuplex";
const ACTION: &str = "http://schemas.microsoft.com/wbem/wsman/1/wsman/Keepalive";

/// Where the reader is in the one shape accepted.
#[derive(Clone, Copy, PartialEq, Eq)]
enum At {
    /// Before the `Envelope`
    Start,
    /// In the `Envelope`, before the `Header`
    Envelope,
    /// In the `Header`, before its n-th child (5: all there, expecting the end of the `Header`)
    Header(usize),
    /// Inside the n-th child of the `Header`
    Child(usize),
    /// After the `Header`, before the `Body`
    AfterHeader,
    /// Inside a `Body` that has a start tag
    Body,
    /// After the `Body`, expecting the end of the `Envelope`
    AfterBody,
    /// After the `Envelope`: only the end of input
    Done,
}

/// The header children in order: namespace, local name.
const HEADER: [(&[u8], &[u8]); 5] = [
    (ADDRESSING, b"To"),
    (WSMAN, b"ResourceURI"),
    (ADDRESSING, b"Action"),
    (ADDRESSING, b"MessageID"),
    (MS_WSMAN, b"OperationID"),
];

/// Whether `message`, which may arrive in pieces, is a Keepalive document of a Windows target.
#[must_use]
pub fn is_keepalive_message<B: AsRef<[u8]>>(chunks: &[B]) -> bool {
    let len: usize = chunks.iter().map(|c| c.as_ref().len()).sum();
    if len > KEEPALIVE_MAX_BYTES {
        return false;
    }
    match chunks {
        [only] => check(only.as_ref()),
        many => {
            let mut joined = Vec::with_capacity(len);
            for chunk in many {
                joined.extend_from_slice(chunk.as_ref());
            }
            check(&joined)
        }
    }
}

fn check(bytes: &[u8]) -> bool {
    // No byte outside the document: not whitespace, not a byte order mark
    if bytes.first() != Some(&b'<') || bytes.last() != Some(&b'>') {
        return false;
    }
    walk(bytes).is_some()
}

/// Reads the whole document; `None` at the first thing that is not the shape.
fn walk(bytes: &[u8]) -> Option<()> {
    let mut reader = NsReader::from_reader(bytes);
    reader.config_mut().expand_empty_elements = false;
    let mut at = At::Start;
    let mut text: Option<String> = None;
    loop {
        let (resolved, event) = reader.read_resolved_event().ok()?;
        match (at, event) {
            (At::Start, Event::Start(e)) if is(&resolved, &e, SOAP, b"Envelope") => {
                known_attributes(&reader, &e, false)?;
                at = At::Envelope;
            }
            (At::Envelope, Event::Start(e)) if is(&resolved, &e, SOAP, b"Header") => {
                known_attributes(&reader, &e, false)?;
                at = At::Header(0);
            }
            (At::Header(n), Event::Start(e)) if n < HEADER.len() => {
                let &(ns, local) = HEADER.get(n)?;
                if !is(&resolved, &e, ns, local) {
                    return None;
                }
                known_attributes(&reader, &e, true)?;
                text = None;
                at = At::Child(n);
            }
            (At::Child(_), Event::Text(t)) if text.is_none() => {
                text = Some(t.decode().ok()?.into_owned());
            }
            (At::Child(n), Event::End(_)) => {
                if !value_ok(n, text.take()?.as_str()) {
                    return None;
                }
                at = At::Header(n + 1);
            }
            (At::Header(n), Event::End(_)) if n == HEADER.len() => at = At::AfterHeader,
            (At::AfterHeader, Event::Empty(e)) if is(&resolved, &e, SOAP, b"Body") => {
                known_attributes(&reader, &e, false)?;
                at = At::AfterBody;
            }
            (At::AfterHeader, Event::Start(e)) if is(&resolved, &e, SOAP, b"Body") => {
                known_attributes(&reader, &e, false)?;
                at = At::Body;
            }
            (At::Body, Event::End(_)) => at = At::AfterBody,
            (At::AfterBody, Event::End(_)) => at = At::Done,
            (At::Done, Event::Eof) => return Some(()),
            // Anything else: text between elements, a comment, a processing instruction, a
            // declaration, CDATA, a reference, a second document, an unexpected element
            _ => return None,
        }
    }
}

fn is(resolved: &ResolveResult<'_>, e: &BytesStart<'_>, ns: &[u8], local: &[u8]) -> bool {
    matches!(resolved, ResolveResult::Bound(n) if n.as_ref() == ns)
        && e.local_name().as_ref() == local
}

/// Attributes of an element: declarations of the four known namespaces and, on a header child,
/// `mustUnderstand` in the SOAP namespace with the value `true` or `false`.
fn known_attributes(
    reader: &NsReader<&[u8]>,
    e: &BytesStart<'_>,
    header_child: bool,
) -> Option<()> {
    for attribute in e.attributes() {
        let attribute = attribute.ok()?;
        let key = attribute.key;
        let value = attribute.value.as_ref();
        if key.as_ref() == b"xmlns" || key.as_ref().starts_with(b"xmlns:") {
            if ![SOAP, ADDRESSING, WSMAN, MS_WSMAN].contains(&value) {
                return None;
            }
            continue;
        }
        let (ns, local) = reader.resolver().resolve_attribute(key);
        let soap = matches!(ns, ResolveResult::Bound(n) if n.as_ref() == SOAP);
        if !(header_child
            && soap
            && local.as_ref() == b"mustUnderstand"
            && (value == b"true" || value == b"false"))
        {
            return None;
        }
    }
    Some(())
}

/// The fixed value of the n-th header child, or for the ids the shape of one.
fn value_ok(n: usize, value: &str) -> bool {
    match n {
        0 => value == ANONYMOUS,
        1 => value == FULL_DUPLEX,
        2 => value == ACTION,
        _ => is_uuid_urn(value),
    }
}

/// `uuid:` or `uuid:uuid:` and then a GUID in its text form (Windows writes the id after a second
/// prefix in `OperationID`).
fn is_uuid_urn(value: &str) -> bool {
    let rest = value.strip_prefix("uuid:").unwrap_or(value);
    let guid = rest.strip_prefix("uuid:").unwrap_or(rest);
    if std::ptr::eq(rest, value) {
        return false;
    }
    guid.len() == 36
        && guid.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}
