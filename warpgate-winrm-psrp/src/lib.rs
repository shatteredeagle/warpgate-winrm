//! PowerShell remoting (MS-PSRP) decoder for WinRM audit.
//!
//! Given the base64 payloads that WS-Man carries (`creationXml`, command `Arguments`, `rsp:Stream`
//! of `Send` and `Receive`), this crate rebuilds what happened inside a PowerShell session:
//!
//! 1. optional Xpress decompression ([`xpress`]);
//! 2. fragment reassembly per direction ([`fragment`]);
//! 3. message header decoding ([`message`]);
//! 4. a bounded, tolerant CLIXML parser ([`clixml`]);
//! 5. typed bodies: pipeline commands ([`pipeline`]), host calls ([`host`]), errors, state
//!    ([`body`]);
//! 6. a terminal-text renderer ([`render`]) that produces `PS> command` and the output.
//!
//! [`Session`] ties the steps together. Everything is streaming with hard memory bounds and no
//! input makes it panic. SecureString values never leave the parser.
//!
//! Compression, as observed with Windows PowerShell 5.1 against a Windows Server 2022 WinRM
//! service (HTTPS and plain HTTP alike): when the Create request carries
//! `<rsp:CompressionType>xpress`, the server answers with `<rsp:CompressionMode>XpressCompression`
//! and from then on both sides compress the data of their `Send` and `Receive` streams (client
//! stdin and server output), block by block. `creationXml` and command `Arguments` are never
//! compressed. A client started with `-NoCompression` sends no header and nothing is compressed.
//! pypsrp and pywinrm never send the header.
//!
//! ```
//! use warpgate_winrm_psrp::{Direction, PayloadKind, Session, SessionConfig, Event};
//!
//! let mut s = Session::new(SessionConfig::default());
//! // A server fragment stream carrying nothing (empty) yields no events.
//! assert!(s.feed_bytes(Direction::ServerToClient, PayloadKind::Stream, &[]).is_empty());
//! ```

pub mod body;
pub mod clixml;
pub mod fragment;
pub mod host;
pub mod message;
pub mod pipeline;
pub mod render;
pub mod seen;
pub mod session;
pub mod text;
pub mod xpress;

pub use body::{
    Body, Decoded, ErrorInfo, PipelineStateKind, ProgressInfo, RecordKind, decode_body,
};
pub use fragment::{DropReason, FragmentDecoder, FragmentEvent, FragmentLimits};
pub use host::{HostCall, HostResponse};
pub use message::{Destination, Guid, Message, MessageType};
pub use pipeline::{Argument, Command, PipelineRequest};
pub use render::{Direction, RenderOptions, Renderer};
pub use session::{Compression, Event, MessageEvent, PayloadKind, Problem, Session, SessionConfig};
