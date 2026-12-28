use std::fmt::Write as _;

use crate::error::FramingError;
use crate::params::BOUNDARY;
use crate::protocol::Protocol;

/// The request/response `Content-Type` for a sealed body.
pub fn content_type_header(protocol: Protocol, multi: bool) -> String {
    let media = if multi {
        "multipart/x-multi-encrypted"
    } else {
        "multipart/encrypted"
    };
    format!(
        "{media};protocol=\"{}\";boundary=\"{BOUNDARY}\"",
        protocol.as_str()
    )
}

/// Appends one message pair: both MIME parts, the token length prefix, the
/// token and the ciphertext. `original_length` is the `Length=` value (the
/// plaintext length, plus padding if the GSS mechanism pads).
pub fn build_part(
    out: &mut Vec<u8>,
    protocol: Protocol,
    original_length: usize,
    token: &[u8],
    ciphertext: &[u8],
) -> Result<(), FramingError> {
    let token_len = u32::try_from(token.len()).map_err(|_| FramingError::TokenTooLong)?;
    let mut head = String::new();
    // Writing to a String cannot fail.
    let _ = write!(
        head,
        "--{BOUNDARY}\r\n\tContent-Type: {}\r\n\tOriginalContent: type=application/soap+xml;charset=UTF-8;Length={original_length}\r\n--{BOUNDARY}\r\n\tContent-Type: application/octet-stream\r\n",
        protocol.as_str()
    );
    out.reserve(head.len() + 4 + token.len() + ciphertext.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(&token_len.to_le_bytes());
    out.extend_from_slice(token);
    out.extend_from_slice(ciphertext);
    Ok(())
}

/// Appends the closing delimiter.
pub fn build_footer(out: &mut Vec<u8>) {
    out.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
}
