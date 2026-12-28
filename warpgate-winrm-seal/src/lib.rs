//! WinRM message-level encryption framing (MS-WSMV 2.2.9.1.1.2.2).
//!
//! On plain HTTP (port 5985) WinRM seals every SOAP envelope with the GSS
//! context established by Negotiate/Kerberos/CredSSP and wraps the result in a
//! `multipart/encrypted` body. This crate implements only that framing: it
//! builds and strictly parses the bodies and delegates the cryptography to a
//! [`SealContext`], so it has no dependency on `sspi` or any other GSS stack.
//!
//! Wire format of one message pair (CRLF line ends, TAB-indented header lines,
//! no blank line before the binary data, no CRLF after it):
//!
//! ```text
//! --Encrypted Boundary\r\n
//! \tContent-Type: application/HTTP-SPNEGO-session-encrypted\r\n
//! \tOriginalContent: type=application/soap+xml;charset=UTF-8;Length=<n>\r\n
//! --Encrypted Boundary\r\n
//! \tContent-Type: application/octet-stream\r\n
//! <u32 LE token length><token><ciphertext>
//! --Encrypted Boundary--\r\n          (after the last pair)
//! ```
//!
//! The request `Content-Type` is
//! `multipart/encrypted;protocol="<protocol>";boundary="Encrypted Boundary"`,
//! or `multipart/x-multi-encrypted;...` when several pairs follow each other.
//!
//! Entry points: [`seal_body`] / [`unseal_body`] (with `_with` variants taking
//! options or limits), and the lower-level [`parse_body`] / [`build_part`].

#![forbid(unsafe_code)]

mod build;
mod error;
#[cfg(any(test, feature = "test-util"))]
pub mod mock;
mod params;
mod parse;
mod protocol;
mod seal;

pub use build::{build_footer, build_part, content_type_header};
pub use error::{FramingError, SealError};
pub use params::{BOUNDARY, EncryptedContentType, is_encrypted_content_type};
pub use parse::{EncryptedPart, Limits, parse_body};
pub use protocol::Protocol;
pub use seal::{
    CHUNK_SIZE, SealContext, SealOptions, seal_body, seal_body_with, unseal_body, unseal_body_with,
};
