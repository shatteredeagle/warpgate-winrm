use crate::error::FramingError;
use crate::params::{param, parse_params};
use crate::protocol::Protocol;

const MAX_LINE_LEN: usize = 512;
const MAX_HEADER_LINES: usize = 8;

/// Bounds enforced while parsing. All checks run before anything is
/// allocated or unsealed in proportion to attacker-claimed sizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    clippy::struct_field_names,
    reason = "the max_ prefix names what is limited"
)]
pub struct Limits {
    /// Maximum size of the whole encrypted body.
    pub max_body_len: usize,
    /// Maximum number of message pairs in one body.
    pub max_parts: usize,
    /// Maximum claimed plaintext length, per part and in total.
    pub max_plaintext_len: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_body_len: 16 * 1024 * 1024,
            max_parts: 1024,
            max_plaintext_len: 16 * 1024 * 1024,
        }
    }
}

/// One message pair, borrowing from the body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedPart<'a> {
    /// `Length=` from `OriginalContent` (plaintext length, validated against
    /// [`Limits`] but not yet against the unsealed data).
    pub original_length: usize,
    /// `charset=` from `OriginalContent`, if present. Not interpreted.
    pub charset: Option<String>,
    /// GSS token (RFC 4121 wrap header / NTLM signature / CredSSP trailer size).
    pub token: &'a [u8],
    pub ciphertext: &'a [u8],
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    const fn err(&self, reason: &'static str) -> FramingError {
        FramingError::Malformed {
            offset: self.pos,
            reason,
        }
    }

    fn rest(&self) -> &'a [u8] {
        self.buf.get(self.pos..).unwrap_or(&[])
    }

    /// Reads one CRLF-terminated line (CRLF excluded). A bare LF is an error.
    fn line(&mut self) -> Result<&'a [u8], FramingError> {
        let rest = self.rest();
        let window = rest.get(..rest.len().min(MAX_LINE_LEN + 2)).unwrap_or(rest);
        let Some(lf) = window.iter().position(|b| *b == b'\n') else {
            return Err(self.err("line not terminated within limit"));
        };
        let line = lf
            .checked_sub(1)
            .and_then(|cr| window.get(..cr).filter(|_| window.get(cr) == Some(&b'\r')))
            .ok_or_else(|| self.err("line ends in bare LF"))?;
        self.pos += lf + 1;
        Ok(line)
    }
}

/// `--boundary` followed by CRLF, or by `--` and then end of body / CRLF+end.
fn is_delimiter_at(buf: &[u8], at: usize, delim: &[u8]) -> bool {
    let Some(after) = buf.get(at..) else {
        return false;
    };
    let Some(tail) = after.strip_prefix(delim) else {
        return false;
    };
    tail.starts_with(b"\r\n") || closes_document(tail)
}

/// What follows a delimiter's `--boundary` when it is the closing one: `--`,
/// then the end of the body or a CRLF. Windows may follow the CRLF with another
/// complete document (the body of a request that carries two messages is two
/// bodies, each closed, one after the other).
fn closes_document(tail: &[u8]) -> bool {
    tail.strip_prefix(b"--")
        .is_some_and(|after| after.is_empty() || after.starts_with(b"\r\n"))
}

fn find_delimiter(buf: &[u8], from: usize, delim: &[u8]) -> Option<usize> {
    let mut i = from;
    while let Some(off) = buf.get(i..)?.iter().position(|b| *b == b'-') {
        i += off;
        if is_delimiter_at(buf, i, delim) {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn split_header(line: &[u8]) -> Result<(String, &str), &'static str> {
    let line = std::str::from_utf8(line).map_err(|_| "header is not UTF-8")?;
    let line = line.trim_start_matches(['\t', ' ']);
    let (name, value) = line.split_once(':').ok_or("header without colon")?;
    Ok((name.trim().to_ascii_lowercase(), value.trim()))
}

fn parse_length(s: &str, max: usize) -> Result<usize, FramingError> {
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(FramingError::BadContentType(
            "Length is not a decimal number",
        ));
    }
    let claimed: u64 = s
        .parse()
        .map_err(|_| FramingError::BadContentType("Length overflows"))?;
    match usize::try_from(claimed) {
        Ok(n) if n <= max => Ok(n),
        _ => Err(FramingError::PlaintextTooLarge { claimed, max }),
    }
}

/// Parses the `OriginalContent` value into (Length, charset).
fn parse_original_content(
    value: &str,
    max: usize,
) -> Result<(usize, Option<String>), FramingError> {
    let bad = FramingError::BadContentType;
    // The value starts with `type=...` and has no media type of its own, so
    // the generic parameter parser applies directly.
    let params = parse_params(value)?;
    if !param(&params, "type").is_some_and(|t| t.eq_ignore_ascii_case("application/soap+xml")) {
        return Err(bad("OriginalContent type is not application/soap+xml"));
    }
    let length = param(&params, "length").ok_or_else(|| bad("OriginalContent without Length"))?;
    Ok((
        parse_length(length, max)?,
        param(&params, "charset").map(str::to_owned),
    ))
}

/// Strictly parses an encrypted body into its message pairs.
///
/// `boundary` is the one from the `Content-Type` (without `--`); `protocol`
/// must match the protocol named in every pair. Requires CRLF line ends, the
/// closing `--boundary--` delimiter, and rejects anything else. The octet
/// stream's end is found by exact `Length=` first and by delimiter scan
/// otherwise (ciphertext may be longer than the plaintext, e.g. CredSSP/TLS).
///
/// Memory use is proportional to the number of parts (borrowed slices); no
/// claimed length is trusted for allocation.
pub fn parse_body<'a>(
    body: &'a [u8],
    boundary: &str,
    protocol: Protocol,
    limits: &Limits,
) -> Result<Vec<EncryptedPart<'a>>, FramingError> {
    if body.len() > limits.max_body_len {
        return Err(FramingError::BodyTooLarge {
            len: body.len(),
            max: limits.max_body_len,
        });
    }
    let mut delim = b"--".to_vec();
    delim.extend_from_slice(boundary.as_bytes());
    let mut cur = Cursor { buf: body, pos: 0 };
    let mut parts = Vec::new();
    let mut total: usize = 0;

    loop {
        // Closing delimiter: `--boundary--` with an optional CRLF, then EOF.
        if parts.is_empty() && cur.rest().is_empty() {
            return Err(cur.err("empty body"));
        }
        if let Some(tail) = cur.rest().strip_prefix(delim.as_slice())
            && let Some(tail) = tail.strip_prefix(b"--")
        {
            if parts.is_empty() {
                return Err(cur.err("no encrypted parts"));
            }
            let after = tail.strip_prefix(b"\r\n").unwrap_or(tail);
            if after.is_empty() {
                return Ok(parts);
            }
            // Another document follows the closed one: it must start with a
            // delimiter, anything else is data after the end
            if !after.starts_with(delim.as_slice())
                || !(tail.is_empty() || tail.starts_with(b"\r\n"))
            {
                return Err(cur.err("data after closing delimiter"));
            }
            cur.pos += delim.len() + 2 + (tail.len() - after.len());
            continue;
        }
        if parts.len() >= limits.max_parts {
            return Err(FramingError::TooManyParts {
                max: limits.max_parts,
            });
        }
        if cur.line()? != delim.as_slice() {
            return Err(cur.err("expected boundary delimiter"));
        }

        // Part 1: metadata headers up to the second delimiter.
        let mut part_protocol = None;
        let mut original = None;
        let mut lines = 0;
        loop {
            let line = cur.line()?;
            if line == delim.as_slice() {
                break;
            }
            lines += 1;
            if lines > MAX_HEADER_LINES {
                return Err(cur.err("too many header lines"));
            }
            let (name, value) = split_header(line).map_err(|r| cur.err(r))?;
            match name.as_str() {
                "content-type" => {
                    if part_protocol.replace(value.to_owned()).is_some() {
                        return Err(cur.err("duplicate Content-Type"));
                    }
                }
                "originalcontent" => {
                    let parsed = parse_original_content(value, limits.max_plaintext_len)?;
                    if original.replace(parsed).is_some() {
                        return Err(cur.err("duplicate OriginalContent"));
                    }
                }
                _ => {}
            }
        }
        let part_protocol = part_protocol.ok_or_else(|| cur.err("part without Content-Type"))?;
        if Protocol::parse(&part_protocol) != Some(protocol) {
            return Err(FramingError::ProtocolMismatch);
        }
        let (original_length, charset) =
            original.ok_or_else(|| cur.err("part without OriginalContent"))?;
        total = total
            .checked_add(original_length)
            .filter(|t| *t <= limits.max_plaintext_len)
            .ok_or_else(|| FramingError::PlaintextTooLarge {
                claimed: u64::try_from(original_length)
                    .unwrap_or(u64::MAX)
                    .saturating_add(u64::try_from(total).unwrap_or(u64::MAX)),
                max: limits.max_plaintext_len,
            })?;

        // Part 2: exactly one header line, then the binary data (no blank line).
        let line = cur.line()?;
        let (name, value) = split_header(line).map_err(|r| cur.err(r))?;
        if name != "content-type" || !value.eq_ignore_ascii_case("application/octet-stream") {
            return Err(cur.err("second part is not application/octet-stream"));
        }
        let rest = cur.rest();
        let prefix = rest
            .get(..4)
            .ok_or_else(|| cur.err("missing token length"))?;
        let mut len_bytes = [0u8; 4];
        len_bytes.copy_from_slice(prefix);
        let token_len = u32::from_le_bytes(len_bytes) as usize;
        let token_start = cur.pos + 4;
        let token_end = token_start
            .checked_add(token_len)
            .filter(|e| *e <= body.len())
            .ok_or_else(|| FramingError::TokenLengthOutOfRange {
                token_len: u64::from(u32::from_le_bytes(len_bytes)),
                available: body.len().saturating_sub(token_start),
            })?;

        // The ciphertext is not length-prefixed. Trust the claimed Length
        // only as a hint that is verified by finding a delimiter there.
        let hinted = token_end
            .checked_add(original_length)
            .filter(|e| is_delimiter_at(body, *e, &delim));
        let cipher_end = hinted
            .or_else(|| find_delimiter(body, token_end, &delim))
            .ok_or_else(|| cur.err("no closing delimiter after octet stream"))?;
        let (Some(token), Some(ciphertext)) = (
            body.get(token_start..token_end),
            body.get(token_end..cipher_end),
        ) else {
            return Err(cur.err("internal range error"));
        };
        if ciphertext.len() < original_length {
            return Err(cur.err("ciphertext shorter than OriginalContent Length"));
        }
        parts.push(EncryptedPart {
            original_length,
            charset,
            token,
            ciphertext,
        });
        cur.pos = cipher_end;
    }
}

#[cfg(test)]
mod concatenated_documents {
    use super::*;
    use crate::build::{build_footer, build_part};

    fn document(plaintext_len: usize, token: &[u8], ciphertext: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        build_part(
            &mut out,
            Protocol::Kerberos,
            plaintext_len,
            token,
            ciphertext,
        )
        .unwrap();
        build_footer(&mut out);
        out
    }

    #[test]
    fn two_closed_documents_in_one_body_are_two_parts() {
        let mut body = document(5, &[1, 2, 3], b"AAAAA");
        body.extend(document(4, &[4, 5], b"BBBB"));
        let parts = parse_body(
            &body,
            "Encrypted Boundary",
            Protocol::Kerberos,
            &Limits::default(),
        )
        .unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].token, [1, 2, 3]);
        assert_eq!(parts[0].ciphertext, b"AAAAA");
        assert_eq!(parts[1].token, [4, 5]);
        assert_eq!(parts[1].ciphertext, b"BBBB");
    }

    #[test]
    fn data_after_a_closed_document_that_is_not_a_document_is_refused() {
        let mut body = document(5, &[1, 2, 3], b"AAAAA");
        body.extend(b"garbage");
        assert!(
            parse_body(
                &body,
                "Encrypted Boundary",
                Protocol::Kerberos,
                &Limits::default()
            )
            .is_err()
        );
    }
}
