use crate::error::FramingError;
use crate::protocol::Protocol;

/// The boundary every known WinRM implementation uses (without the leading `--`).
pub const BOUNDARY: &str = "Encrypted Boundary";

const MAX_HEADER_VALUE_LEN: usize = 2048;
const MAX_BOUNDARY_LEN: usize = 70;

/// Parsed `Content-Type` of a sealed request or response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedContentType {
    /// `true` for `multipart/x-multi-encrypted`.
    pub multi: bool,
    pub protocol: Protocol,
    /// Boundary without the leading `--`.
    pub boundary: String,
}

/// Cheap check on the media type only (case-insensitive, parameters ignored).
pub fn is_encrypted_content_type(value: &str) -> bool {
    media_type_multi(value).is_some()
}

/// `Some(multi)` when the media type is one of the two encrypted types.
fn media_type_multi(value: &str) -> Option<bool> {
    let essence = value.split(';').next().unwrap_or("").trim();
    if essence.eq_ignore_ascii_case("multipart/encrypted") {
        Some(false)
    } else if essence.eq_ignore_ascii_case("multipart/x-multi-encrypted") {
        Some(true)
    } else {
        None
    }
}

impl EncryptedContentType {
    /// Parses e.g. `multipart/encrypted;protocol="application/HTTP-SPNEGO-session-encrypted";boundary="Encrypted Boundary"`.
    ///
    /// Media type, parameter names and the protocol value are case-insensitive;
    /// parameter values may be quoted (with backslash escapes) or bare.
    pub fn parse(value: &str) -> Result<Self, FramingError> {
        if value.len() > MAX_HEADER_VALUE_LEN {
            return Err(FramingError::BadContentType("header too long"));
        }
        let Some(multi) = media_type_multi(value) else {
            return Err(FramingError::NotEncrypted);
        };
        let rest = value.split_once(';').map_or("", |(_, r)| r);
        let params = parse_params(rest)?;
        let protocol = param(&params, "protocol")
            .ok_or(FramingError::BadContentType("missing protocol parameter"))?;
        let protocol = Protocol::parse(protocol)
            .ok_or_else(|| FramingError::UnknownProtocol(protocol.chars().take(80).collect()))?;
        let boundary = param(&params, "boundary")
            .ok_or(FramingError::BadContentType("missing boundary parameter"))?;
        validate_boundary(boundary)?;
        Ok(Self {
            multi,
            protocol,
            boundary: boundary.to_owned(),
        })
    }
}

fn validate_boundary(b: &str) -> Result<(), FramingError> {
    // RFC 2046 bchars (space allowed inside, not at the end).
    let ok_char = |c: char| c.is_ascii_alphanumeric() || "'()+_,-./:=? ".contains(c);
    if b.is_empty() || b.len() > MAX_BOUNDARY_LEN || b.ends_with(' ') || !b.chars().all(ok_char) {
        return Err(FramingError::BadContentType("invalid boundary"));
    }
    Ok(())
}

/// Looks up a parameter by lowercase name.
pub fn param<'a>(params: &'a [(String, String)], name: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c)
}

/// Parses `;`-separated `name=value` pairs. Names are lowercased; duplicates
/// are rejected; quoted values may contain `;` and backslash escapes.
/// Leading `;` and whitespace are skipped.
pub fn parse_params(s: &str) -> Result<Vec<(String, String)>, FramingError> {
    if s.len() > MAX_HEADER_VALUE_LEN {
        return Err(FramingError::BadContentType("parameters too long"));
    }
    let bad = FramingError::BadContentType;
    let mut out: Vec<(String, String)> = Vec::new();
    let mut chars = s.chars().peekable();
    loop {
        while chars
            .next_if(|c| *c == ';' || c.is_ascii_whitespace())
            .is_some()
        {}
        if chars.peek().is_none() {
            return Ok(out);
        }
        let mut name = String::new();
        while let Some(c) = chars.next_if(|c| *c != '=' && *c != ';') {
            name.push(c);
        }
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty() || !name.chars().all(is_token_char) {
            return Err(bad("invalid parameter name"));
        }
        if chars.next() != Some('=') {
            return Err(bad("parameter without value"));
        }
        while chars.next_if(|c| *c == ' ' || *c == '\t').is_some() {}
        let mut value = String::new();
        if chars.next_if_eq(&'"').is_some() {
            loop {
                match chars.next() {
                    None => return Err(bad("unterminated quoted string")),
                    Some('"') => break,
                    Some('\\') => value.push(chars.next().ok_or_else(|| bad("dangling escape"))?),
                    Some(c) => value.push(c),
                }
            }
            while chars.next_if(|c| *c == ' ' || *c == '\t').is_some() {}
            if chars.peek().is_some_and(|c| *c != ';') {
                return Err(bad("garbage after quoted string"));
            }
        } else {
            while let Some(c) = chars.next_if(|c| *c != ';') {
                value.push(c);
            }
            value = value.trim().to_owned();
        }
        if out.iter().any(|(k, _)| *k == name) {
            return Err(bad("duplicate parameter"));
        }
        out.push((name, value));
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::indexing_slicing)]
    use super::*;

    const GOOD: &str = "multipart/encrypted;protocol=\"application/HTTP-SPNEGO-session-encrypted\";boundary=\"Encrypted Boundary\"";

    #[test]
    fn parses_canonical_value() {
        let ct = EncryptedContentType::parse(GOOD).unwrap();
        assert_eq!(ct.protocol, Protocol::Spnego);
        assert_eq!(ct.boundary, BOUNDARY);
        assert!(!ct.multi);
    }

    #[test]
    fn is_case_insensitive_and_tolerates_whitespace() {
        let ct = EncryptedContentType::parse(
            "Multipart/X-Multi-Encrypted ; PROTOCOL = \"APPLICATION/http-kerberos-session-ENCRYPTED\" ; Boundary=\"Encrypted Boundary\"",
        )
        .unwrap();
        assert!(ct.multi);
        assert_eq!(ct.protocol, Protocol::Kerberos);
    }

    #[test]
    fn accepts_unquoted_and_escaped_values() {
        let ct = EncryptedContentType::parse(
            "multipart/encrypted;protocol=application/HTTP-CredSSP-session-encrypted;boundary=Enc",
        )
        .unwrap();
        assert_eq!(ct.protocol, Protocol::CredSsp);
        assert_eq!(ct.boundary, "Enc");
        let ct = EncryptedContentType::parse(
            "multipart/encrypted;protocol=\"application/HTTP-SPNEGO-session-encrypted\";boundary=\"a\\\"b\"",
        );
        assert!(ct.is_err(), "quote is not a bchar");
    }

    #[test]
    fn rejects_bad_values() {
        for v in [
            "text/plain",
            "multipart/encrypted",
            "multipart/encrypted;protocol=\"application/HTTP-SPNEGO-session-encrypted\"",
            "multipart/encrypted;boundary=x",
            "multipart/encrypted;protocol=\"bogus\";boundary=x",
            "multipart/encrypted;protocol=\"application/HTTP-SPNEGO-session-encrypted;boundary=x",
            "multipart/encrypted;protocol=application/HTTP-SPNEGO-session-encrypted;protocol=application/HTTP-SPNEGO-session-encrypted;boundary=x",
            "multipart/encrypted;protocol=application/HTTP-SPNEGO-session-encrypted;boundary=",
            "multipart/encrypted;protocol=\"application/HTTP-SPNEGO-session-encrypted\"x;boundary=b",
            "multipart/encrypted;=x",
        ] {
            assert!(EncryptedContentType::parse(v).is_err(), "{v}");
        }
        let long = format!("{GOOD};x={}", "a".repeat(5000));
        assert!(EncryptedContentType::parse(&long).is_err());
        let long_boundary = format!(
            "multipart/encrypted;protocol=application/HTTP-SPNEGO-session-encrypted;boundary={}",
            "b".repeat(71)
        );
        assert!(EncryptedContentType::parse(&long_boundary).is_err());
    }

    #[test]
    fn media_type_check() {
        assert!(is_encrypted_content_type("MULTIPART/ENCRYPTED; x=y"));
        assert!(!is_encrypted_content_type("multipart/mixed"));
    }

    #[test]
    fn semicolon_inside_quotes_is_kept() {
        let p = parse_params("a=\"x;y\"; b=2").unwrap();
        assert_eq!(p[0].1, "x;y");
        assert_eq!(p[1], ("b".to_owned(), "2".to_owned()));
    }
}
