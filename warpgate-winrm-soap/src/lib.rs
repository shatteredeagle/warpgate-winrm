//! Header-level reader and classifier for WS-Management (WinRM) SOAP messages.
//!
//! This is the audit side of Warpgate's WinRM support: given the raw XML bytes of one request or
//! response it extracts the SOAP header facts and a few body facts, and classifies the message
//! into an [`Operation`] (shell create, command, receive, signal, fault, ...). It never rewrites
//! or re-serializes anything; the original bytes are what gets forwarded.
//!
//! ```
//! use warpgate_winrm_soap::{Limits, Operation, parse_envelope};
//!
//! # let xml = br#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
//! #   xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd">
//! #   <s:Header/><s:Body><wsmid:Identify/></s:Body></s:Envelope>"#;
//! let envelope = parse_envelope(xml, &Limits::default())?;
//! assert_eq!(envelope.classify(), Operation::Identify { response: false });
//! # Ok::<(), warpgate_winrm_soap::ParseError>(())
//! ```
//!
//! Scope: header, a handful of body facts, WinRS (`.../windows/shell/cmd`) command lines
//! including `powershell -EncodedCommand`. PowerShell remoting (PSRP) payloads are recognised
//! and tagged, and the raw base64 (`creationXml`, command `Arguments`, stream sizes) is exposed
//! as opaque data. Not handled: message-level encryption (`multipart/encrypted`) and the
//! payload decompression (that is `warpgate-winrm-psrp`); callers must hand in cleartext envelopes. The base64 text of PSRP payloads is kept only when [`Limits::max_payload_len`] and [`Limits::max_stream_data_len`] ask for it.
//!
//! Safety: parsing is a single streaming pass bounded by [`Limits`], DOCTYPE is rejected (so no
//! entity expansion), and no input makes it panic.

mod clamp;
mod classify;
mod envelope;
mod error;
mod keepalive;
mod limits;
mod parse;
mod powershell;

pub use clamp::clamp_max_envelope_size;
pub use classify::{
    CommandInfo, CommandState, FaultInfo, GenericInfo, GenericOp, Operation, ReceiveInfo,
    ReceiveResponseInfo, SendInfo, ShellCreateInfo, ShellCreatedInfo, ShellKind, SignalInfo,
    SignalKind,
};
pub use envelope::{
    Body, CommandLineFacts, CommandStateFacts, CreatedFacts, DesiredStream, ElementName, Envelope,
    FaultFacts, Header, OptionEntry, Selector, ShellFacts, SignalFacts, StreamFacts,
};
pub use error::ParseError;
pub use keepalive::{KEEPALIVE_MAX_BYTES, is_keepalive_message};
pub use limits::Limits;
pub use parse::{
    ChunkReader, StreamMeta, StreamSink, parse_envelope, parse_envelope_chunks,
    parse_operation_timeout, split_documents, split_documents_bounded,
};
pub use powershell::{DecodedPowerShell, decode_powershell_command};
