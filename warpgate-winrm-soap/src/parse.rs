use std::borrow::Cow;
use std::io::{BufRead, Read};
use std::time::Duration;

use quick_xml::NsReader;
use quick_xml::events::{BytesRef, BytesStart, Event};
use quick_xml::name::ResolveResult;

use crate::envelope::{
    CommandLineFacts, CommandStateFacts, CreatedFacts, DesiredStream, ElementName, Envelope,
    FaultFacts, OptionEntry, Selector, ShellFacts, SignalFacts, StreamFacts,
};
use crate::{Limits, ParseError, ShellKind};

/// Parses the SOAP header and the few body facts the audit needs from the raw bytes of one
/// WS-Management request or response.
///
/// The parser is streaming, namespace aware (matching is by namespace URI, never by prefix) and
/// does bounded work: the input is scanned once, never re-parsed, and payload text (stream data,
/// PSRP fragments) is skipped, not copied. DOCTYPE declarations are rejected, so entity expansion
/// attacks cannot happen. It does not panic on any input.
///
/// UTF-8 (with or without BOM) and UTF-16 with BOM are accepted.
pub fn parse_envelope(bytes: &[u8], limits: &Limits) -> Result<Envelope, ParseError> {
    if bytes.len() > limits.max_input_bytes {
        return Err(ParseError::TooLarge {
            size: bytes.len(),
            limit: limits.max_input_bytes,
        });
    }
    let (text, utf16) = to_utf8(bytes)?;
    let mut reader = NsReader::from_reader(text.as_ref());
    reader.config_mut().expand_empty_elements = false;

    let mut st = State::new(limits, None);
    loop {
        let (resolved, event) = reader.read_resolved_event()?;
        if matches!(handle(&mut st, &resolved, event, utf16)?, Flow::Done) {
            break;
        }
    }
    st.finish()
}

/// What the driver loop does after an event.
enum Flow {
    Continue,
    Done,
}

/// One event of the document, shared by the slice driver and the chunk driver so that both
/// apply exactly the same rules.
fn handle(
    st: &mut State<'_>,
    resolved: &ResolveResult<'_>,
    event: Event<'_>,
    utf16: bool,
) -> Result<Flow, ParseError> {
    match event {
        Event::Start(e) => st.start(resolved, &e)?,
        Event::Empty(e) => {
            st.start(resolved, &e)?;
            st.end();
        }
        Event::End(_) => st.end(),
        Event::Text(t) => {
            let len = t.len();
            if st.stack.is_empty() && t.iter().any(|b| !b.is_ascii_whitespace()) {
                return Err(ParseError::NotAnEnvelope);
            }
            if st.wants_text() {
                let s = t.decode().map_err(quick_xml::Error::from)?;
                st.text(&s, len);
            }
        }
        Event::CData(t) => {
            let len = t.len();
            if st.wants_text() {
                let s = t.decode().map_err(quick_xml::Error::from)?;
                st.text(&s, len);
            }
        }
        Event::GeneralRef(r) => st.general_ref(&r)?,
        Event::DocType(_) => return Err(ParseError::DocType),
        Event::Eof => return Ok(Flow::Done),
        // Without a BOM the bytes are read as UTF-8, so a declaration of
        // anything else means a consumer may read the text differently.
        Event::Decl(d) => {
            if !utf16 && let Some(encoding) = d.encoding() {
                let encoding = encoding.map_err(quick_xml::Error::from)?;
                if !encoding.eq_ignore_ascii_case(b"utf-8") {
                    return Err(ParseError::BadEncoding);
                }
            }
        }
        Event::PI(_) | Event::Comment(_) => {}
    }
    Ok(Flow::Continue)
}

/// The payload of one `rsp:Stream` element, as seen by a [`StreamSink`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamMeta<'a> {
    /// `Name` attribute (`stdout`, `stderr`, `pr`, ...).
    pub name: Option<&'a str>,
    pub command_id: Option<&'a str>,
    /// `End="true"`
    pub end: bool,
    /// The text handed to the sink is a prefix: it was longer than
    /// [`Limits::max_stream_data_len`].
    pub truncated: bool,
}

/// Receives the text of every `rsp:Stream` element, in document order, while
/// [`parse_envelope_chunks`] runs. The text is the element's (entity-decoded, whitespace-trimmed)
/// content, at most [`Limits::max_stream_data_len`] bytes. The sink sees every stream; only the
/// list of kept [`StreamFacts`](crate::StreamFacts) is bounded by [`Limits::max_streams`].
pub trait StreamSink {
    fn stream(&mut self, meta: &StreamMeta<'_>, text: &str);
}

/// A [`BufRead`] over a message that arrived in pieces, without copying it.
#[derive(Debug, Clone)]
pub struct ChunkReader<'a, B> {
    chunks: &'a [B],
    index: usize,
    offset: usize,
}

impl<'a, B: AsRef<[u8]>> ChunkReader<'a, B> {
    #[must_use]
    pub const fn new(chunks: &'a [B]) -> Self {
        Self {
            chunks,
            index: 0,
            offset: 0,
        }
    }

    /// Bytes left to read.
    #[must_use]
    pub fn remaining(&self) -> usize {
        let rest = self.chunks.get(self.index..).unwrap_or_default();
        rest.iter()
            .map(|c| c.as_ref().len())
            .sum::<usize>()
            .saturating_sub(self.offset)
    }

    fn skip(&mut self, mut n: usize) {
        while n > 0 {
            let Ok(available) = self.fill_buf().map(<[u8]>::len) else {
                return;
            };
            if available == 0 {
                return;
            }
            let step = available.min(n);
            self.consume(step);
            n -= step;
        }
    }

    /// Up to the first `N` unread bytes, across chunk boundaries.
    fn peek<const N: usize>(&self) -> ([u8; N], usize) {
        let mut out = [0u8; N];
        let mut n = 0;
        let mut offset = self.offset;
        for chunk in self.chunks.get(self.index..).unwrap_or_default() {
            let bytes = chunk.as_ref().get(offset..).unwrap_or_default();
            offset = 0;
            for b in bytes {
                let Some(slot) = out.get_mut(n) else {
                    return (out, n);
                };
                *slot = *b;
                n += 1;
            }
        }
        (out, n)
    }
}

impl<B: AsRef<[u8]>> Read for ChunkReader<'_, B> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let available = self.fill_buf()?;
        let n = available.len().min(out.len());
        if let (Some(dst), Some(src)) = (out.get_mut(..n), available.get(..n)) {
            dst.copy_from_slice(src);
        }
        self.consume(n);
        Ok(n)
    }
}

impl<B: AsRef<[u8]>> BufRead for ChunkReader<'_, B> {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        while let Some(chunk) = self.chunks.get(self.index) {
            if self.offset < chunk.as_ref().len() {
                break;
            }
            self.index += 1;
            self.offset = 0;
        }
        Ok(self
            .chunks
            .get(self.index)
            .and_then(|c| c.as_ref().get(self.offset..))
            .unwrap_or_default())
    }

    fn consume(&mut self, amt: usize) {
        let len = self.chunks.get(self.index).map_or(0, |c| c.as_ref().len());
        self.offset = self.offset.saturating_add(amt).min(len);
    }
}

/// Parses a message that is held as a list of chunks, like [`parse_envelope`] does for one slice,
/// with the same rules and the same result. Used for answers, which arrive in pieces and are
/// held until the audit has run.
///
/// When a `sink` is given, the text of each `rsp:Stream` goes to the sink and
/// [`StreamFacts::data`](crate::StreamFacts::data) stays `None` (`data_len` and `streams_total`
/// are still counted); the sink is capped by [`Limits::max_stream_data_len`], and `0` hands over
/// empty text. Text that nothing asks for is skipped without a limit, so the transient memory is
/// the largest single text node.
///
/// Only UTF-8 (with or without BOM) is accepted: a UTF-16 byte order mark is
/// [`ParseError::BadEncoding`].
pub fn parse_envelope_chunks<'a, B: AsRef<[u8]>>(
    chunks: &[B],
    limits: &'a Limits,
    sink: Option<&'a mut dyn StreamSink>,
) -> Result<Envelope, ParseError> {
    parse_chunks_with(chunks, limits, sink, &mut Vec::new())
}

fn parse_chunks_with<'a, B: AsRef<[u8]>>(
    chunks: &[B],
    limits: &'a Limits,
    sink: Option<&'a mut dyn StreamSink>,
    buf: &mut Vec<u8>,
) -> Result<Envelope, ParseError> {
    let mut source = ChunkReader::new(chunks);
    let total = source.remaining();
    if total > limits.max_input_bytes {
        return Err(ParseError::TooLarge {
            size: total,
            limit: limits.max_input_bytes,
        });
    }
    let (head, n) = source.peek::<4>();
    let head = head.get(..n).unwrap_or_default();
    if head.starts_with(&[0xEF, 0xBB, 0xBF]) {
        source.skip(3);
    } else if head.starts_with(&[0xFF, 0xFE])
        || head.starts_with(&[0xFE, 0xFF])
        || head.contains(&0)
    {
        return Err(ParseError::BadEncoding);
    }
    let mut reader = NsReader::from_reader(source);
    reader.config_mut().expand_empty_elements = false;

    let mut st = State::new(limits, sink);
    loop {
        buf.clear();
        let (resolved, event) = reader.read_resolved_event_into(buf)?;
        if matches!(handle(&mut st, &resolved, event, false)?, Flow::Done) {
            break;
        }
    }
    st.finish()
}

/// Splits a UTF-8 request body that holds several XML documents one after the other (Windows'
/// own client sends a `Cancel` and an `End` of the same operation back to back in one POST) into
/// the byte range of each document. Returns `None` when the body is a single document, is not
/// UTF-8, has anything but whitespace between the documents, or holds more than `max` documents.
///
/// Only the splitting happens here; every piece must still go through [`parse_envelope`].
#[must_use]
pub fn split_documents(bytes: &[u8], max: usize) -> Option<Vec<&[u8]>> {
    split_documents_bounded(bytes, max, usize::MAX)
}

/// [`split_documents`] that also refuses a body longer than `max_bytes`, before any parsing.
#[must_use]
pub fn split_documents_bounded(bytes: &[u8], max: usize, max_bytes: usize) -> Option<Vec<&[u8]>> {
    if bytes.len() > max_bytes {
        return None;
    }
    let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let mut reader = quick_xml::Reader::from_reader(body);
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut pieces: Vec<&[u8]> = Vec::new();
    loop {
        match reader.read_event().ok()? {
            Event::Start(_) => depth += 1,
            Event::End(_) => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    let end = usize::try_from(reader.buffer_position()).ok()?;
                    pieces.push(body.get(start..end)?);
                    start = end;
                    if pieces.len() > max {
                        return None;
                    }
                }
            }
            Event::Empty(_) | Event::DocType(_) | Event::CData(_) if depth == 0 => return None,
            Event::Text(t) if depth == 0 && t.iter().any(|b| !b.is_ascii_whitespace()) => {
                return None;
            }
            Event::Eof => break,
            _ => {}
        }
    }
    (depth == 0 && pieces.len() > 1).then_some(pieces)
}

/// The text as UTF-8, and whether it was UTF-16 (marked by a BOM).
fn to_utf8(bytes: &[u8]) -> Result<(Cow<'_, [u8]>, bool), ParseError> {
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return Ok((Cow::Borrowed(rest), false));
    }
    let (rest, little) = if let Some(r) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        (r, true)
    } else if let Some(r) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        (r, false)
    } else {
        // UTF-16 without a BOM starts `<\0` or `\0<`; NUL is not XML anyway
        if bytes.iter().take(4).any(|b| *b == 0) {
            return Err(ParseError::BadEncoding);
        }
        return Ok((Cow::Borrowed(bytes), false));
    };
    let units = rest.as_chunks::<2>().0.iter().map(|c| {
        if little {
            u16::from_le_bytes(*c)
        } else {
            u16::from_be_bytes(*c)
        }
    });
    let s: Result<String, _> = char::decode_utf16(units).collect();
    s.map(|s| (Cow::Owned(s.into_bytes()), true))
        .map_err(|_| ParseError::BadEncoding)
}

// ---------------------------------------------------------------------------------------------
// Namespaces and element kinds

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Ns {
    Soap,
    Wsa,
    /// DMTF `wsman.xsd`
    Wsman,
    /// Microsoft `wsman.xsd` (`p:` / `wsmv:`)
    MsWsman,
    Shell,
    Transfer,
    WsmId,
    WsmanFault,
    Other,
}

impl Ns {
    fn from_resolved(r: &ResolveResult<'_>) -> Self {
        let ResolveResult::Bound(ns) = r else {
            return Self::Other;
        };
        match ns.as_ref() {
            b"http://www.w3.org/2003/05/soap-envelope"
            | b"http://schemas.xmlsoap.org/soap/envelope/" => Self::Soap,
            b"http://schemas.xmlsoap.org/ws/2004/08/addressing"
            | b"http://www.w3.org/2005/08/addressing" => Self::Wsa,
            b"http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" => Self::Wsman,
            b"http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd" => Self::MsWsman,
            b"http://schemas.microsoft.com/wbem/wsman/1/windows/shell" => Self::Shell,
            b"http://schemas.xmlsoap.org/ws/2004/09/transfer" => Self::Transfer,
            b"http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd" => Self::WsmId,
            b"http://schemas.microsoft.com/wbem/wsman/1/wsmanfault" => Self::WsmanFault,
            _ => Self::Other,
        }
    }

    const fn is_wsman(self) -> bool {
        matches!(self, Self::Wsman | Self::MsWsman)
    }
}

/// The elements we care about, decided from (parent, namespace URI, local name). Everything
/// else is `Other` and is skipped without allocation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Envelope,
    Header,
    Body,
    To,
    Action,
    MessageId,
    RelatesTo,
    SessionId,
    ResourceUri,
    OperationTimeout,
    MaxEnvelopeSize,
    CompressionType,
    Locale,
    DataLocale,
    SelectorSet,
    Selector,
    OptionSet,
    OptionEntry,
    // body
    BodyRoot,
    Shell,
    ShellId,
    ShellResourceUri,
    InputStreams,
    OutputStreams,
    CreationXml,
    ConnectXml,
    CompressionMode,
    CommandLine,
    Command,
    Arguments,
    Receive,
    DesiredStream,
    Send,
    ReceiveResponse,
    Stream,
    CommandState,
    ExitCode,
    Signal,
    SignalCode,
    CommandResponse,
    CommandIdText,
    ResourceCreated,
    ReferenceParameters,
    // fault
    Fault,
    FaultCode,
    FaultSubcode,
    FaultValue,
    FaultReason,
    FaultText,
    FaultDetail,
    WsmanFaultDetail,
    WsmanFault,
    WsmanFaultMessage,
    Other,
}

fn kind_of(parent: Option<Kind>, ns: Ns, local: &[u8]) -> Kind {
    use Kind as K;
    let Some(parent) = parent else {
        return if ns == Ns::Soap && local == b"Envelope" {
            K::Envelope
        } else {
            K::Other
        };
    };
    match (parent, ns, local) {
        (K::Envelope, Ns::Soap, b"Header") => K::Header,
        (K::Envelope, Ns::Soap, b"Body") => K::Body,

        (K::Header, Ns::Wsa, b"To") => K::To,
        (K::Header, Ns::Wsa, b"Action") => K::Action,
        (K::Header, Ns::Wsa, b"MessageID") => K::MessageId,
        (K::Header, Ns::Wsa, b"RelatesTo") => K::RelatesTo,
        (K::Header, n, b"SessionId") if n.is_wsman() => K::SessionId,
        (K::Header | K::ReferenceParameters, n, b"ResourceURI") if n.is_wsman() => K::ResourceUri,
        (K::Header, n, b"OperationTimeout") if n.is_wsman() => K::OperationTimeout,
        (K::Header, n, b"MaxEnvelopeSize") if n.is_wsman() => K::MaxEnvelopeSize,
        (K::Header, n, b"Locale") if n.is_wsman() => K::Locale,
        (K::Header, n, b"DataLocale") if n.is_wsman() => K::DataLocale,
        (K::Header, _, b"CompressionType") => K::CompressionType,
        (K::Header | K::ReferenceParameters, n, b"SelectorSet") if n.is_wsman() => K::SelectorSet,
        (K::SelectorSet, n, b"Selector") if n.is_wsman() => K::Selector,
        (K::Header, n, b"OptionSet") if n.is_wsman() => K::OptionSet,
        (K::OptionSet, n, b"Option") if n.is_wsman() => K::OptionEntry,

        (K::Body, Ns::Soap, b"Fault") => K::Fault,
        (K::Body, Ns::Shell, b"Shell") => K::Shell,
        (K::Body, Ns::Shell, b"CommandLine") => K::CommandLine,
        (K::Body, Ns::Shell, b"Receive") => K::Receive,
        (K::Body, Ns::Shell, b"Send") => K::Send,
        (K::Body, Ns::Shell, b"ReceiveResponse") => K::ReceiveResponse,
        (K::Body, Ns::Shell, b"Signal") => K::Signal,
        (K::Body, Ns::Shell, b"CommandResponse") => K::CommandResponse,
        (K::Body, Ns::Transfer, b"ResourceCreated") => K::ResourceCreated,
        (K::Body, _, _) => K::BodyRoot,

        (K::Shell, Ns::Shell, b"ShellId") => K::ShellId,
        (K::Shell, Ns::Shell, b"ResourceUri") => K::ShellResourceUri,
        (K::Shell, Ns::Shell, b"InputStreams") => K::InputStreams,
        (K::Shell, Ns::Shell, b"OutputStreams") => K::OutputStreams,
        (K::Shell, Ns::Shell, b"CompressionMode") => K::CompressionMode,
        // PSRP puts this in the `http://schemas.microsoft.com/powershell` namespace.
        (K::Shell, _, b"creationXml") => K::CreationXml,
        // The body of a `Connect` carries the same kind of payload as a Create; its element is
        // read whatever the root is called, so that a payload cannot hide from the audit
        (K::BodyRoot, _, b"connectXml" | b"creationXml") => K::ConnectXml,
        (K::CommandLine, Ns::Shell, b"Command") => K::Command,
        (K::CommandLine, Ns::Shell, b"Arguments") => K::Arguments,
        (K::Receive, Ns::Shell, b"DesiredStream") => K::DesiredStream,
        (K::Send | K::ReceiveResponse, Ns::Shell, b"Stream") => K::Stream,
        (K::ReceiveResponse, Ns::Shell, b"CommandState") => K::CommandState,
        (K::CommandState, Ns::Shell, b"ExitCode") => K::ExitCode,
        (K::Signal, Ns::Shell, b"Code") => K::SignalCode,
        (K::CommandResponse, Ns::Shell, b"CommandId") => K::CommandIdText,
        (K::ResourceCreated, Ns::Wsa, b"ReferenceParameters") => K::ReferenceParameters,

        (K::Fault, Ns::Soap, b"Code") => K::FaultCode,
        (K::FaultCode | K::FaultSubcode, Ns::Soap, b"Subcode") => K::FaultSubcode,
        (K::FaultCode | K::FaultSubcode, Ns::Soap, b"Value") => K::FaultValue,
        (K::Fault, Ns::Soap, b"Reason") => K::FaultReason,
        (K::FaultReason, Ns::Soap, b"Text") => K::FaultText,
        (K::Fault, Ns::Soap, b"Detail") => K::FaultDetail,
        (K::FaultDetail, n, b"FaultDetail") if n.is_wsman() => K::WsmanFaultDetail,
        (K::FaultDetail, Ns::WsmanFault, b"WSManFault") => K::WsmanFault,
        (K::WsmanFault, Ns::WsmanFault, b"Message") => K::WsmanFaultMessage,
        _ => K::Other,
    }
}

// ---------------------------------------------------------------------------------------------
// Parser state

/// An element whose direct text we are collecting.
struct Capture {
    kind: Kind,
    /// `stack.len()` at the element's own level.
    depth: usize,
    buf: String,
    /// Bytes of text seen, including text that was not stored (used for stream sizes).
    seen: usize,
    limit: usize,
    truncated: bool,
    /// Up to three attributes: meaning depends on `kind`.
    attrs: [Option<String>; 3],
}

struct State<'l> {
    limits: &'l Limits,
    sink: Option<&'l mut dyn StreamSink>,
    env: Envelope,
    stack: Vec<Kind>,
    cap: Option<Capture>,
    elements: usize,
    saw_envelope: bool,
    /// Root elements seen so far
    roots: usize,
    /// The first element seen twice where only one is meaningful.
    duplicate: Option<&'static str>,
    /// The single-valued elements met so far, whatever their text: an empty repeat is a repeat.
    seen_once: Vec<&'static str>,
    /// The first list that grew past its cap where dropping an item would change what is audited.
    over_cap: Option<&'static str>,
    saw_max_envelope_size: bool,
}

impl<'l> State<'l> {
    fn new(limits: &'l Limits, sink: Option<&'l mut dyn StreamSink>) -> Self {
        Self {
            limits,
            sink,
            saw_max_envelope_size: false,
            seen_once: Vec::new(),
            over_cap: None,
            env: Envelope::default(),
            stack: Vec::with_capacity(16),
            cap: None,
            elements: 0,
            saw_envelope: false,
            roots: 0,
            duplicate: None,
        }
    }

    /// The checks that need the whole document.
    fn finish(self) -> Result<Envelope, ParseError> {
        if !self.stack.is_empty() {
            return Err(ParseError::Truncated);
        }
        if !self.saw_envelope {
            return Err(ParseError::NotAnEnvelope);
        }
        if let Some(name) = self.duplicate {
            return Err(ParseError::Duplicate(name));
        }
        if let Some(what) = self.over_cap {
            return Err(ParseError::TooManyItems {
                what,
                limit: if what == "Arguments" {
                    self.limits.max_arguments
                } else {
                    self.limits.max_items
                },
            });
        }
        Ok(self.env)
    }

    fn note_duplicate(&mut self, name: &'static str) {
        self.duplicate.get_or_insert(name);
    }

    fn start(
        &mut self,
        resolved: &ResolveResult<'_>,
        e: &BytesStart<'_>,
    ) -> Result<(), ParseError> {
        let ns = Ns::from_resolved(resolved);
        self.elements += 1;
        if self.elements > self.limits.max_elements {
            return Err(ParseError::TooManyElements {
                limit: self.limits.max_elements,
            });
        }
        if self.stack.len() >= self.limits.max_depth {
            return Err(ParseError::TooDeep {
                limit: self.limits.max_depth,
            });
        }
        // An element with more attributes than the cap is refused, never partly read: the
        // attribute that was cut off could be the `Name` of the Selector that names the shell.
        let mut attrs = e.attributes();
        attrs.with_checks(false);
        if attrs
            .take(self.limits.max_attributes.saturating_add(1))
            .count()
            > self.limits.max_attributes
        {
            return Err(ParseError::TooManyItems {
                what: "Attributes",
                limit: self.limits.max_attributes,
            });
        }
        let kind = kind_of(self.stack.last().copied(), ns, e.local_name().as_ref());
        if kind == Kind::Envelope {
            self.saw_envelope = true;
        }
        if self.stack.is_empty() && kind != Kind::Envelope {
            return Err(ParseError::NotAnEnvelope);
        }
        // One message is one document: a second root element would be merged into the first
        // one's facts (a Cancel and End pair is split into its documents before it is read)
        if self.stack.is_empty() && self.roots > 0 {
            return Err(ParseError::Duplicate("Envelope"));
        }
        if self.stack.is_empty() {
            self.roots += 1;
        }
        self.stack.push(kind);
        let depth = self.stack.len();
        if depth == 3 && self.stack.get(1) == Some(&Kind::Body) && self.env.body.root.is_none() {
            let namespace = match resolved {
                ResolveResult::Bound(n) => {
                    Some(bounded_lossy(n.as_ref(), self.limits.max_string_len))
                }
                _ => None,
            };
            let local = bounded_lossy(e.local_name().as_ref(), 128);
            self.env.body.root = Some(ElementName { namespace, local });
        }
        self.on_start(kind, e);
        Ok(())
    }

    fn on_start(&mut self, kind: Kind, e: &BytesStart<'_>) {
        use Kind as K;
        let lim = self.limits;
        match kind {
            K::Locale => {
                let (v, t) = attr(e, Some(b"xml"), b"lang", lim.max_string_len, lim);
                self.env.header.locale = v;
                self.env.truncated |= t;
            }
            K::DataLocale => {
                let (v, t) = attr(e, Some(b"xml"), b"lang", lim.max_string_len, lim);
                self.env.header.data_locale = v;
                self.env.truncated |= t;
            }
            K::Shell | K::CommandLine | K::Signal | K::ResourceCreated | K::Fault => {
                self.on_body_start(kind, e);
            }
            K::CommandState => {
                let (command_id, t1) = attr(e, None, b"CommandId", lim.max_string_len, lim);
                let (state, t2) = attr(e, None, b"State", lim.max_string_len, lim);
                self.env.truncated |= t1 | t2;
                self.env.body.command_state = Some(CommandStateFacts {
                    command_id,
                    state,
                    exit_code: None,
                });
            }
            K::WsmanFault => {
                let (code, t) = attr(e, None, b"Code", lim.max_string_len, lim);
                self.env.truncated |= t;
                if let Some(f) = self.env.body.fault.as_mut() {
                    f.wsman_code = code;
                }
            }
            _ => {}
        }
        self.begin_capture(kind, e);
    }

    fn on_body_start(&mut self, kind: Kind, e: &BytesStart<'_>) {
        use Kind as K;
        let lim = self.limits;
        let seen_before = match kind {
            K::Shell => self.env.body.shell.is_some().then_some("Shell"),
            K::CommandLine => self
                .env
                .body
                .command_line
                .is_some()
                .then_some("CommandLine"),
            K::Signal => self.env.body.signal.is_some().then_some("Signal"),
            _ => None,
        };
        if let Some(name) = seen_before {
            self.note_duplicate(name);
        }
        let body = &mut self.env.body;
        match kind {
            K::Shell => {
                let (requested_id, t) = attr(e, None, b"ShellId", lim.max_string_len, lim);
                self.env.truncated |= t;
                self.env.body.shell = Some(ShellFacts {
                    requested_id,
                    ..ShellFacts::default()
                });
            }
            K::CommandLine => {
                let (id, t) = attr(e, None, b"CommandId", lim.max_string_len, lim);
                self.env.truncated |= t;
                self.env.body.command_line = Some(CommandLineFacts {
                    command_id: id,
                    ..CommandLineFacts::default()
                });
            }
            K::Signal => {
                let (id, t) = attr(e, None, b"CommandId", lim.max_string_len, lim);
                self.env.truncated |= t;
                self.env.body.signal = Some(SignalFacts {
                    command_id: id,
                    code: None,
                });
            }
            K::ResourceCreated => body.created = Some(CreatedFacts::default()),
            K::Fault => body.fault = Some(FaultFacts::default()),
            _ => {}
        }
    }

    fn begin_capture(&mut self, kind: Kind, e: &BytesStart<'_>) {
        use Kind as K;
        let lim = self.limits;
        let limit = match kind {
            K::To
            | K::Action
            | K::MessageId
            | K::RelatesTo
            | K::SessionId
            | K::ResourceUri
            | K::OperationTimeout
            | K::MaxEnvelopeSize
            | K::CompressionType
            | K::Selector
            | K::OptionEntry
            | K::ShellId
            | K::ShellResourceUri
            | K::InputStreams
            | K::OutputStreams
            | K::CompressionMode
            | K::DesiredStream
            | K::ExitCode
            | K::SignalCode
            | K::CommandIdText
            | K::FaultValue
            | K::FaultText
            | K::WsmanFaultDetail
            | K::WsmanFaultMessage => lim.max_string_len,
            K::Command => lim.max_command_len,
            K::CreationXml | K::ConnectXml | K::Arguments => {
                if self.in_powershell_shell() {
                    lim.max_payload_len.max(lim.max_command_len)
                } else {
                    lim.max_command_len
                }
            }
            // Streams are measured, and kept only when the caller asked for it.
            K::Stream => lim.max_stream_data_len,
            _ => return,
        };
        let mut attrs: [Option<String>; 3] = [None, None, None];
        let mut trunc = false;
        match kind {
            K::Selector | K::OptionEntry => {
                let (v, t) = attr(e, None, b"Name", lim.max_string_len, lim);
                attrs[0] = v;
                trunc |= t;
            }
            K::DesiredStream => {
                let (v, t) = attr(e, None, b"CommandId", lim.max_string_len, lim);
                attrs[1] = v;
                trunc |= t;
            }
            K::Stream => {
                for (i, n) in [b"Name".as_slice(), b"CommandId", b"End"]
                    .into_iter()
                    .enumerate()
                {
                    let (v, t) = attr(e, None, n, lim.max_string_len, lim);
                    if let Some(slot) = attrs.get_mut(i) {
                        *slot = v;
                    }
                    trunc |= t;
                }
            }
            _ => {}
        }
        self.env.truncated |= trunc;
        self.cap = Some(Capture {
            kind,
            depth: self.stack.len(),
            buf: String::new(),
            seen: 0,
            limit,
            truncated: false,
            attrs,
        });
    }

    /// The request is addressed to a PowerShell remoting resource (the header comes first).
    fn in_powershell_shell(&self) -> bool {
        self.env
            .header
            .resource_uri
            .as_deref()
            .is_some_and(|u| ShellKind::from_resource_uri(u).is_powershell())
    }

    fn wants_text(&self) -> bool {
        self.cap
            .as_ref()
            .is_some_and(|c| c.depth == self.stack.len())
    }

    fn text(&mut self, s: &str, raw_len: usize) {
        let Some(cap) = self.cap.as_mut() else { return };
        if cap.depth != self.stack.len() {
            return;
        }
        cap.seen = cap.seen.saturating_add(raw_len);
        push_bounded(&mut cap.buf, s, cap.limit, &mut cap.truncated);
    }

    fn general_ref(&mut self, r: &BytesRef<'_>) -> Result<(), ParseError> {
        let c = resolve_reference(r)?;
        if self.wants_text() {
            let mut b = [0u8; 4];
            self.text(c.encode_utf8(&mut b), 1);
        }
        Ok(())
    }

    fn end(&mut self) {
        let depth = self.stack.len();
        if self.cap.as_ref().is_some_and(|c| c.depth == depth)
            && let Some(cap) = self.cap.take()
        {
            self.commit(cap);
        }
        self.stack.pop();
    }

    fn parent(&self) -> Option<Kind> {
        let n = self.stack.len();
        n.checked_sub(2).and_then(|i| self.stack.get(i)).copied()
    }

    fn commit(&mut self, cap: Capture) {
        use Kind as K;
        let parent = self.parent();
        let lim = self.limits;
        let Capture {
            kind,
            buf,
            seen,
            truncated,
            attrs,
            ..
        } = cap;
        // stream text that was not asked for is not "cut"
        let truncated = truncated && (kind != K::Stream || lim.max_stream_data_len > 0);
        // The text of `rsp:Command` of a PowerShell shell is not audited: the pipeline is in
        // `Arguments`, and the first command's text that Windows puts here as well can be as
        // long as the script. A cut of it is only recorded.
        let unaudited_command_text = kind == K::Command && self.in_powershell_shell();
        self.env.truncated |= truncated && !unaudited_command_text;
        let [a0, a1, a2] = attrs;
        let text = buf.trim().to_owned();
        let some = |s: String| if s.is_empty() { None } else { Some(s) };
        let single: Option<&'static str> = match kind {
            K::To => Some("To"),
            K::Action => Some("Action"),
            K::MessageId => Some("MessageID"),
            K::OperationTimeout => Some("OperationTimeout"),
            K::ResourceUri if parent != Some(K::ReferenceParameters) => Some("ResourceURI"),
            K::Command => Some("Command"),
            K::ConnectXml => Some("connectXml"),
            _ => None,
        };
        if let Some(name) = single {
            // an empty or blank copy still erases the first one when it is stored, and a reader
            // that honours the first copy sees a value the audit does not
            if self.seen_once.contains(&name) {
                self.note_duplicate(name);
            } else {
                self.seen_once.push(name);
            }
        }
        if kind == K::Selector
            && !self.stack.contains(&K::ReferenceParameters)
            && self.env.header.selectors.iter().any(|s| {
                a0.as_deref()
                    .is_some_and(|n| s.name.eq_ignore_ascii_case(n))
            })
        {
            self.note_duplicate("Selector");
        }
        let env = &mut self.env;
        match kind {
            K::To => env.header.to = some(text),
            K::Action => env.header.action = some(text),
            K::MessageId => env.header.message_id = some(text),
            // WS-Addressing allows several; the first that says something is the one kept
            K::RelatesTo => {
                if env.header.relates_to.is_none() {
                    env.header.relates_to = some(text);
                }
            }
            K::SessionId => {
                if env.header.session_id.is_none() {
                    env.header.session_id = some(text);
                }
            }
            K::OperationTimeout => {
                env.header.operation_timeout_ms = parse_duration_ms(&text);
                env.header.operation_timeout = some(text);
            }
            K::MaxEnvelopeSize => {
                // a second one would let a request carry a value that a reader of the
                // other one does not see
                if std::mem::replace(&mut self.saw_max_envelope_size, true) {
                    self.duplicate.get_or_insert("MaxEnvelopeSize");
                }
                env.header.max_envelope_size = text.parse().ok();
            }
            K::CompressionType => env.header.compression_type = some(text),
            K::ResourceUri => {
                if parent == Some(K::ReferenceParameters) {
                    if let Some(c) = env.body.created.as_mut() {
                        c.resource_uri = some(text);
                    }
                } else {
                    env.header.resource_uri = some(text);
                }
            }
            K::Selector => {
                let name = a0.unwrap_or_default();
                let sel = Selector { name, value: text };
                let list = if self.stack.contains(&K::ReferenceParameters) {
                    env.body.created.as_mut().map(|c| &mut c.selectors)
                } else {
                    Some(&mut env.header.selectors)
                };
                if let Some(list) = list {
                    if list.len() < lim.max_items {
                        list.push(sel);
                    } else {
                        // a dropped selector could be the one that names the shell
                        env.truncated = true;
                        self.over_cap.get_or_insert("Selector");
                    }
                }
            }
            K::OptionEntry => {
                if env.header.options.len() < lim.max_items {
                    env.header.options.push(OptionEntry {
                        name: a0.unwrap_or_default(),
                        value: text,
                    });
                } else {
                    env.truncated = true;
                }
            }
            K::ShellId => {
                if let Some(s) = env.body.shell.as_mut() {
                    s.shell_id = some(text);
                }
            }
            K::ShellResourceUri => {
                if let Some(s) = env.body.shell.as_mut() {
                    s.resource_uri = some(text);
                }
            }
            K::InputStreams => {
                if let Some(s) = env.body.shell.as_mut() {
                    s.input_streams = some(text);
                }
            }
            K::OutputStreams => {
                if let Some(s) = env.body.shell.as_mut() {
                    s.output_streams = some(text);
                }
            }
            K::CompressionMode => {
                if let Some(s) = env.body.shell.as_mut() {
                    s.compression_mode = some(text);
                }
            }
            K::CreationXml => {
                if let Some(s) = env.body.shell.as_mut() {
                    s.creation_xml = some(text);
                    s.creation_xml_truncated = truncated;
                }
            }
            K::ConnectXml => {
                env.body.connect_xml = some(text);
                env.body.connect_xml_truncated = truncated;
            }
            K::Command => {
                if let Some(c) = env.body.command_line.as_mut() {
                    c.command = some(text);
                    if unaudited_command_text {
                        c.command_text_cut = truncated;
                    } else {
                        c.truncated |= truncated;
                    }
                }
            }
            K::Arguments => {
                if let Some(c) = env.body.command_line.as_mut() {
                    if c.arguments.len() < lim.max_arguments {
                        c.arguments.push(text);
                    } else {
                        // the command line would be audited without them
                        env.truncated = true;
                        self.over_cap.get_or_insert("Arguments");
                    }
                    c.truncated |= truncated;
                }
            }
            K::DesiredStream => {
                if env.body.desired_streams.len() < lim.max_items {
                    env.body.desired_streams.push(DesiredStream {
                        command_id: a1,
                        names: text,
                    });
                } else {
                    env.truncated = true;
                }
            }
            K::Stream => {
                env.body.streams_total = env.body.streams_total.saturating_add(1);
                let end = a2.is_some_and(|v| v.trim().eq_ignore_ascii_case("true") || v == "1");
                let sunk = self.sink.is_some();
                if let Some(sink) = self.sink.as_deref_mut() {
                    sink.stream(
                        &StreamMeta {
                            name: a0.as_deref(),
                            command_id: a1.as_deref(),
                            end,
                            truncated,
                        },
                        &text,
                    );
                }
                if env.body.streams.len() < lim.max_streams {
                    env.body.streams.push(StreamFacts {
                        name: a0,
                        command_id: a1,
                        end,
                        data_len: seen,
                        data: (lim.max_stream_data_len > 0 && !sunk).then_some(text),
                        data_truncated: truncated,
                    });
                } else {
                    env.truncated = true;
                }
            }
            K::ExitCode => {
                if let Some(c) = env.body.command_state.as_mut() {
                    c.exit_code = some(text);
                }
            }
            K::SignalCode => {
                if let Some(s) = env.body.signal.as_mut() {
                    s.code = some(text);
                }
            }
            K::CommandIdText => env.body.command_id = some(text),
            K::FaultValue => {
                if let Some(f) = env.body.fault.as_mut() {
                    // `Value` directly under `Code` is the code; under any `Subcode`, the subcode.
                    if parent == Some(K::FaultCode) {
                        f.code.get_or_insert(text);
                    } else if f.subcode.is_none() {
                        f.subcode = some(text);
                    }
                }
            }
            K::FaultText => {
                if let Some(f) = env.body.fault.as_mut()
                    && f.reason.is_none()
                {
                    f.reason = some(text);
                }
            }
            K::WsmanFaultDetail => {
                if let Some(f) = env.body.fault.as_mut() {
                    f.detail = some(text);
                }
            }
            K::WsmanFaultMessage => {
                if let Some(f) = env.body.fault.as_mut() {
                    f.wsman_message = some(text);
                }
            }
            _ => {}
        }
    }
}

/// The character a reference stands for: a numeric one, or one of the five predefined entities.
pub fn resolve_reference(r: &BytesRef<'_>) -> Result<char, ParseError> {
    let name = r.decode().map_err(quick_xml::Error::from)?;
    let resolved: Option<char> = match r.resolve_char_ref()? {
        Some(c) => Some(c),
        None => match name.as_ref() {
            "lt" => Some('<'),
            "gt" => Some('>'),
            "amp" => Some('&'),
            "apos" => Some('\''),
            "quot" => Some('"'),
            _ => None,
        },
    };
    resolved.ok_or_else(|| ParseError::BadEntity(name.chars().take(32).collect::<String>()))
}

fn bounded_lossy(bytes: &[u8], max: usize) -> String {
    let head = bytes.get(..max.min(bytes.len())).unwrap_or_default();
    String::from_utf8_lossy(head).into_owned()
}

/// Appends `s` to `buf` without exceeding `limit` bytes, cutting at a char boundary.
fn push_bounded(buf: &mut String, s: &str, limit: usize, truncated: &mut bool) {
    let room = limit.saturating_sub(buf.len());
    if s.len() <= room {
        buf.push_str(s);
        return;
    }
    if !s.is_empty() {
        *truncated = true;
    }
    let mut end = room;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    if let Some(head) = s.get(..end) {
        buf.push_str(head);
    }
}

/// Reads one attribute (matching prefix-less names, or `xml:` for `xml:lang`). Returns the value
/// and whether it was truncated. The start-tag handler has already refused an element with more than `max_attributes`.
fn attr(
    e: &BytesStart<'_>,
    prefix: Option<&[u8]>,
    local: &[u8],
    max_len: usize,
    lim: &Limits,
) -> (Option<String>, bool) {
    let mut attrs = e.attributes();
    attrs.with_checks(false);
    for a in attrs.take(lim.max_attributes).map_while(Result::ok) {
        let key = a.key;
        if key.local_name().as_ref() != local {
            continue;
        }
        let key_prefix = key.prefix().map(quick_xml::name::Prefix::into_inner);
        if key_prefix != prefix {
            continue;
        }
        let raw: &[u8] = a.value.as_ref();
        if raw.len() > max_len {
            // Do not unescape huge values; keep the head as-is.
            let mut end = max_len;
            while end > 0 && std::str::from_utf8(raw.get(..end).unwrap_or_default()).is_err() {
                end -= 1;
            }
            let head = raw.get(..end).unwrap_or_default();
            return (Some(String::from_utf8_lossy(head).into_owned()), true);
        }
        return match a.normalized_value(quick_xml::XmlVersion::Implicit1_0) {
            Ok(v) => (Some(v.into_owned()), false),
            Err(_) => (Some(String::from_utf8_lossy(raw).into_owned()), false),
        };
    }
    (None, false)
}

/// The longest operation timeout [`parse_operation_timeout`] reports.
const MAX_OPERATION_TIMEOUT: Duration = Duration::from_hours(24);

/// Parses a `w:OperationTimeout` value (`PT20S`, `PT180.000S`, `PT1M30S`, `P0DT0H1M30S`).
/// Returns `None` for an absent-looking, unparsable, zero or `Infinite` value; anything above
/// one day is reported as one day.
#[must_use]
pub fn parse_operation_timeout(s: &str) -> Option<Duration> {
    let ms = parse_duration_ms(s)?;
    if ms == 0 {
        return None;
    }
    Some(Duration::from_millis(ms).min(MAX_OPERATION_TIMEOUT))
}

/// Parses the subset of ISO 8601 durations WinRM uses: `PT20S`, `PT7200.000S`, `P0DT0H1M30S`.
fn parse_duration_ms(s: &str) -> Option<u64> {
    let s = s.trim().strip_prefix('P')?;
    let (date, time) = match s.split_once('T') {
        Some((d, t)) => (d, t),
        None => (s, ""),
    };
    let mut total = 0.0_f64;
    let mut num = String::new();
    for c in date.chars() {
        if c.is_ascii_digit() || c == '.' {
            num.push(c);
        } else if c == 'D' {
            total = num.parse::<f64>().ok()?.mul_add(86_400.0, total);
            num.clear();
        } else {
            return None;
        }
    }
    if !num.is_empty() {
        return None;
    }
    for c in time.chars() {
        if c.is_ascii_digit() || c == '.' {
            num.push(c);
        } else {
            let mult = match c {
                'H' => 3600.0,
                'M' => 60.0,
                'S' => 1.0,
                _ => return None,
            };
            total = num.parse::<f64>().ok()?.mul_add(mult, total);
            num.clear();
        }
    }
    if !num.is_empty() || !total.is_finite() || !(0.0..1.0e15).contains(&total) {
        return None;
    }
    Some((total * 1000.0).round() as u64)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    const OPEN: &str = r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:r="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><s:Body><r:Unknown>"#;
    const CLOSE: &str = "</r:Unknown></s:Body></s:Envelope>";

    #[test]
    fn event_buffer_is_bounded_by_the_largest_text_node() {
        for len in [64 * 1024, 1024 * 1024, 4 * 1024 * 1024 - 1024] {
            let limits = Limits::default();
            let mut xml = String::from(OPEN);
            xml.push_str(&"x".repeat(len));
            xml.push_str(CLOSE);
            // many small chunks: the text is gathered across `fill_buf` calls
            let chunks: Vec<&[u8]> = xml.as_bytes().chunks(1500).collect();
            let mut buf = Vec::new();
            parse_chunks_with(&chunks, &limits, None, &mut buf).unwrap();
            assert!(buf.capacity() >= len);
            // the text plus what amortised growth adds
            assert!(
                buf.capacity() <= len * 2 + 4096,
                "capacity {} for a text of {len}",
                buf.capacity()
            );
        }
    }

    #[test]
    fn many_small_text_nodes_do_not_accumulate() {
        let mut xml = String::from(OPEN);
        for _ in 0..20_000 {
            xml.push_str("abc&amp;<!-- c -->");
        }
        xml.push_str(CLOSE);
        let limits = Limits::default();
        let chunks: Vec<&[u8]> = xml.as_bytes().chunks(777).collect();
        let mut buf = Vec::new();
        parse_chunks_with(&chunks, &limits, None, &mut buf).unwrap();
        assert!(buf.capacity() <= 4096, "capacity {}", buf.capacity());
    }
}
