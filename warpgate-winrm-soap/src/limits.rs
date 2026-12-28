/// Bounds applied while parsing. Everything extracted from a message is capped so that audit
/// events stay small, and the amount of work done on one message is bounded by `max_input_bytes`
/// and `max_elements`.
///
/// When a string hits its cap it is cut at a character boundary and
/// [`Envelope::truncated`](crate::Envelope::truncated) is set.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(
    clippy::struct_field_names,
    reason = "the max_ prefix names what is limited"
)]
pub struct Limits {
    /// Larger inputs are rejected up front without being scanned.
    pub max_input_bytes: usize,
    /// Maximum element nesting depth.
    pub max_depth: usize,
    /// Maximum number of elements in the document.
    pub max_elements: usize,
    /// Attributes beyond this per element are ignored.
    pub max_attributes: usize,
    /// Cap on the number of items in each list (selectors, options, arguments, streams, ...).
    /// Items beyond it are dropped; list totals are kept where it matters.
    pub max_items: usize,
    /// Cap on the number of `rsp:Arguments` elements of one `Command` (a command line given
    /// as a program and a long list of arguments); more is a parse error, not a drop.
    pub max_arguments: usize,
    /// Cap (bytes) on ordinary strings: URIs, ids, option values, fault text.
    pub max_string_len: usize,
    /// Cap (bytes) on command lines, arguments, opaque PSRP payloads, and decoded PowerShell text.
    pub max_command_len: usize,
    /// Cap (bytes) on the base64 text of PSRP `creationXml` and command `Arguments` of PowerShell
    /// shells. Defaults to the same value as `max_command_len`, so nothing changes unless a caller
    /// that decodes PSRP raises it.
    pub max_payload_len: usize,
    /// Cap on the number of `rsp:Stream` elements kept per message (default as `max_items`).
    /// Windows sends one element per PSRP fragment, so a big output needs hundreds.
    pub max_streams: usize,
    /// Cap (bytes) on the base64 text kept for each `rsp:Stream` of a `Send` or `ReceiveResponse`.
    /// `0` (the default) keeps nothing, only the size.
    pub max_stream_data_len: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_input_bytes: 4 * 1024 * 1024,
            max_depth: 32,
            max_elements: 100_000,
            max_attributes: 64,
            max_items: 64,
            max_arguments: 256,
            max_string_len: 1024,
            max_command_len: 16 * 1024,
            max_streams: 64,
            max_payload_len: 16 * 1024,
            max_stream_data_len: 0,
        }
    }
}
