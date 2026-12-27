//! Plain data extracted from a SOAP envelope. Everything here is filled by
//! [`parse_envelope`](crate::parse_envelope); use [`Envelope::classify`] for the audit view.

use std::time::Duration;

/// A parsed WS-Management envelope: header facts plus a few body facts. The payload (stream
/// data, PSRP fragments) is deliberately not kept, only its size.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Envelope {
    pub header: Header,
    pub body: Body,
    /// True when any extracted string or list was cut because of a [`Limits`](crate::Limits) cap.
    pub truncated: bool,
}

/// SOAP header facts. All fields are `None`/empty when the header does not carry them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Header {
    /// `wsa:Action`
    pub action: Option<String>,
    /// `w:ResourceURI`
    pub resource_uri: Option<String>,
    /// `wsa:To`
    pub to: Option<String>,
    /// `wsa:MessageID`
    pub message_id: Option<String>,
    /// `wsa:RelatesTo`
    pub relates_to: Option<String>,
    /// `p:SessionId` (MS-WSMV), the client-chosen identifier shared by all requests of one
    /// client session. The first non-empty element wins.
    pub session_id: Option<String>,
    /// `w:OperationTimeout`, as sent (an ISO 8601 duration such as `PT20S`).
    pub operation_timeout: Option<String>,
    /// [`Self::operation_timeout`] in milliseconds, when it parses.
    pub operation_timeout_ms: Option<u64>,
    /// `w:MaxEnvelopeSize`
    pub max_envelope_size: Option<u64>,
    /// `CompressionType` (MS-WSMV), matched on the local name in any namespace.
    pub compression_type: Option<String>,
    /// `xml:lang` of `w:Locale`
    pub locale: Option<String>,
    /// `xml:lang` of `p:DataLocale`
    pub data_locale: Option<String>,
    /// `w:SelectorSet` entries in order (`ShellId`, ...).
    pub selectors: Vec<Selector>,
    /// `w:OptionSet` entries in order (`WINRS_CODEPAGE`, `WSMAN_CMDSHELL_OPTION_KEEPALIVE`, ...).
    pub options: Vec<OptionEntry>,
}

impl Envelope {
    /// Whether this envelope, which was `message_len` bytes long, is a `FullDuplex` keepalive: a
    /// target sends them inside a long answer to keep the connection from being taken for dead.
    /// This is the loose, header-level check; [`is_keepalive_message`](crate::is_keepalive_message) is the strict one a relay relies on.
    /// The `Action` alone is not enough: the body must have no child element and the whole
    /// message must be shorter than [`KEEPALIVE_MAX_LEN`], so a real answer cannot pass as one.
    #[must_use]
    pub fn is_keepalive(&self, message_len: usize) -> bool {
        message_len < KEEPALIVE_MAX_LEN
            && self.body.root.is_none()
            && self
                .header
                .action
                .as_deref()
                .is_some_and(|a| a.ends_with("/wsman/Keepalive"))
    }
}

/// Messages of this size or more are never keepalives.
pub const KEEPALIVE_MAX_LEN: usize = 4096;

impl Header {
    /// The request's operation timeout: `None` when the header is absent, `Infinite`, zero or
    /// unparsable; at most one day.
    #[must_use]
    pub fn operation_timeout_duration(&self) -> Option<Duration> {
        crate::parse_operation_timeout(self.operation_timeout.as_deref()?)
    }

    /// Value of the first selector called `name` (ASCII case-insensitive).
    pub fn selector(&self, name: &str) -> Option<&str> {
        find_selector(&self.selectors, name)
    }

    /// The `ShellId` selector.
    pub fn shell_id(&self) -> Option<&str> {
        self.selector("ShellId")
    }

    /// Value of the first option called `name` (ASCII case-insensitive).
    pub fn option(&self, name: &str) -> Option<&str> {
        self.options
            .iter()
            .find(|o| o.name.eq_ignore_ascii_case(name))
            .map(|o| o.value.as_str())
    }
}

pub fn find_selector<'a>(selectors: &'a [Selector], name: &str) -> Option<&'a str> {
    selectors
        .iter()
        .find(|s| s.name.eq_ignore_ascii_case(name))
        .map(|s| s.value.as_str())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selector {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionEntry {
    pub name: String,
    pub value: String,
}

/// An XML name with its resolved namespace URI (prefixes are never exposed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElementName {
    pub namespace: Option<String>,
    pub local: String,
}

/// Body facts. Which fields are set depends on the message; [`Envelope::classify`] knows how to
/// read them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Body {
    /// The first child element of `s:Body`.
    pub root: Option<ElementName>,
    /// `rsp:Shell` (Create request, Create response).
    pub shell: Option<ShellFacts>,
    /// The `connectXml` (or `creationXml`) of the body of a `Connect`: opaque base64 PSRP
    /// fragments, never decoded here. Possibly cut at the payload limit.
    pub connect_xml: Option<String>,
    /// `connect_xml` was cut.
    pub connect_xml_truncated: bool,
    /// `rsp:CommandLine`
    pub command_line: Option<CommandLineFacts>,
    /// `rsp:DesiredStream` entries of a Receive request.
    pub desired_streams: Vec<DesiredStream>,
    /// `rsp:Stream` entries of a Send request or ReceiveResponse. Only metadata is kept.
    pub streams: Vec<StreamFacts>,
    /// Number of `rsp:Stream` elements seen, including those dropped by `max_items`.
    pub streams_total: usize,
    /// `rsp:Signal`
    pub signal: Option<SignalFacts>,
    /// `rsp:CommandResponse/rsp:CommandId`
    pub command_id: Option<String>,
    /// `rsp:CommandState` of a ReceiveResponse.
    pub command_state: Option<CommandStateFacts>,
    /// `x:ResourceCreated` of a Create response.
    pub created: Option<CreatedFacts>,
    /// `s:Fault`
    pub fault: Option<FaultFacts>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShellFacts {
    /// The `ShellId` attribute of `rsp:Shell`: the id a client chose for the shell it asks to
    /// create (PowerShell clients do)
    pub requested_id: Option<String>,
    /// `rsp:ShellId` (responses only)
    pub shell_id: Option<String>,
    /// `rsp:ResourceUri` (responses only)
    pub resource_uri: Option<String>,
    /// `rsp:InputStreams`, as sent (space separated)
    pub input_streams: Option<String>,
    /// `rsp:OutputStreams`, as sent (space separated)
    pub output_streams: Option<String>,
    /// PSRP `creationXml`: opaque base64 of the session-capability and init-runspace-pool
    /// fragments, never decoded here. Possibly cut at `max_command_len`.
    pub creation_xml: Option<String>,
    /// `creation_xml` was cut at `max_command_len`.
    pub creation_xml_truncated: bool,
    /// `rsp:CompressionMode` of a Create response (`XpressCompression`, `NoCompression`).
    pub compression_mode: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommandLineFacts {
    /// The `CommandId` attribute (PSRP clients choose the command id themselves).
    pub command_id: Option<String>,
    /// `rsp:Command`
    pub command: Option<String>,
    /// Every `rsp:Arguments` element in order. For PSRP these are opaque base64 fragments.
    pub arguments: Vec<String>,
    /// `command` or an argument was cut at `max_command_len`.
    pub truncated: bool,
    /// `rsp:Command` of a PowerShell shell was cut at `max_command_len`. Not part of
    /// `truncated`: PowerShell puts the text of the first command there, which the pipeline in
    /// `Arguments` carries whole.
    pub command_text_cut: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DesiredStream {
    pub command_id: Option<String>,
    /// Space separated stream names, as sent (`stdout stderr`).
    pub names: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StreamFacts {
    /// `Name` attribute (`stdin`, `stdout`, `stderr`, `pr`, ...).
    pub name: Option<String>,
    pub command_id: Option<String>,
    /// `End="true"`
    pub end: bool,
    /// Length of the base64 text in bytes. Roughly `data_len * 3 / 4` bytes of payload.
    pub data_len: usize,
    /// The base64 text (whitespace as sent), when the parser was asked to keep it
    /// ([`Limits::max_stream_data_len`](crate::Limits::max_stream_data_len)).
    pub data: Option<String>,
    /// `data` is a prefix: the text was longer than the cap.
    pub data_truncated: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignalFacts {
    pub command_id: Option<String>,
    /// `rsp:Code`, the signal URI.
    pub code: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommandStateFacts {
    pub command_id: Option<String>,
    /// The `State` attribute, a URI ending in `Done`, `Running` or `Pending`.
    pub state: Option<String>,
    /// `rsp:ExitCode`, text as sent.
    pub exit_code: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CreatedFacts {
    /// `w:ResourceURI` under the reference parameters.
    pub resource_uri: Option<String>,
    /// Selectors under the reference parameters (`ShellId`).
    pub selectors: Vec<Selector>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FaultFacts {
    /// `s:Code/s:Value` as sent, with its prefix (`s:Sender`).
    pub code: Option<String>,
    /// First `s:Subcode/s:Value` as sent (`w:InvalidSelectors`).
    pub subcode: Option<String>,
    /// First `s:Reason/s:Text`.
    pub reason: Option<String>,
    /// `w:FaultDetail` URI.
    pub detail: Option<String>,
    /// `Code` attribute of the Microsoft `f:WSManFault` element (an HRESULT-like number).
    pub wsman_code: Option<String>,
    /// `f:Message` of the Microsoft `f:WSManFault` element.
    pub wsman_message: Option<String>,
}
