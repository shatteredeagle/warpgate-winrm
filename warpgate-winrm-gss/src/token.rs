//! `Authorization` header handling and cheap token classification.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::error::GssError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthScheme {
    /// `Authorization: Negotiate <SPNEGO>`
    Negotiate,
    /// `Authorization: Kerberos <raw krb5 GSS token>` (explicit `-Authentication Kerberos`)
    Kerberos,
}

impl AuthScheme {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Negotiate => "Negotiate",
            Self::Kerberos => "Kerberos",
        }
    }
}

/// A parsed `Authorization` header value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationHeader {
    pub scheme: AuthScheme,
    pub token: Vec<u8>,
}

impl AuthorizationHeader {
    /// Parse `Negotiate <b64>` / `Kerberos <b64>` (scheme is case-insensitive).
    pub fn parse(value: &str) -> Result<Self, GssError> {
        let (scheme, rest) = value
            .trim()
            .split_once(' ')
            .unwrap_or_else(|| (value.trim(), ""));
        let scheme = if scheme.eq_ignore_ascii_case("negotiate") {
            AuthScheme::Negotiate
        } else if scheme.eq_ignore_ascii_case("kerberos") {
            AuthScheme::Kerberos
        } else {
            return Err(GssError::UnsupportedScheme);
        };
        let token = STANDARD
            .decode(rest.trim())
            .map_err(|_| GssError::InvalidBase64)?;
        Ok(Self { scheme, token })
    }
}

/// `WWW-Authenticate` header value for a reply token.
pub fn www_authenticate(scheme: AuthScheme, token: &[u8]) -> String {
    if token.is_empty() {
        scheme.as_str().to_owned()
    } else {
        format!("{} {}", scheme.as_str(), STANDARD.encode(token))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    /// Raw NTLMSSP message.
    RawNtlm,
    /// SPNEGO whose mechanism list contains NTLM and no Kerberos mechanism.
    SpnegoNtlmOnly,
    /// Anything else (SPNEGO with Kerberos, raw krb5, or garbage the parser will judge).
    Other,
}

const NTLMSSP: &[u8] = b"NTLMSSP\0";
/// DER of OID 1.3.6.1.4.1.311.2.2.10 (NTLMSSP).
const OID_NTLM: &[u8] = &[
    0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a,
];
/// DER of OID 1.2.840.113554.1.2.2 (KRB5).
const OID_KRB5: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02,
];
/// DER of OID 1.2.840.48018.1.2.2 (MS KRB5).
const OID_MS_KRB5: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02, 0x02,
];

/// DER of OID 1.3.6.1.5.5.2 (SPNEGO), the content bytes only.
const OID_SPNEGO_BODY: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];
const OID_KRB5_BODY: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02];
const OID_MS_KRB5_BODY: &[u8] = &[0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02, 0x02];

/// How a first token is framed, from the mechanism OID of its GSS-API
/// `InitialContextToken` wrapper (RFC 2743 section 3.1: `0x60`, a DER length,
/// then the mechanism OID). The scheme name a client puts on the header is not
/// reliable: pykerberos (pywinrm) and pyspnego with `auth="kerberos"` (pypsrp)
/// send a raw Kerberos token under `Negotiate`. `Negotiate` here means SPNEGO
/// framing, `Kerberos` a raw krb5 (or MS-KRB5) AP-REQ. `None` when the token
/// is neither, so the caller keeps the scheme the client named.
pub fn token_framing(token: &[u8]) -> Option<AuthScheme> {
    let rest = token.strip_prefix(&[0x60])?;
    let (&first, rest) = rest.split_first()?;
    let rest = if first < 0x80 {
        rest
    } else {
        // long form: 0x80 | number of length bytes (a token is far below 4 GiB)
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        rest.get(count..)?
    };
    let rest = rest.strip_prefix(&[0x06])?;
    let (&oid_len, rest) = rest.split_first()?;
    let oid = rest.get(..usize::from(oid_len))?;
    if oid == OID_SPNEGO_BODY {
        Some(AuthScheme::Negotiate)
    } else if oid == OID_KRB5_BODY || oid == OID_MS_KRB5_BODY {
        Some(AuthScheme::Kerberos)
    } else {
        None
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Classify a token by byte patterns only (no parsing, cannot panic).
pub fn classify_token(token: &[u8]) -> TokenKind {
    if token.starts_with(NTLMSSP) {
        return TokenKind::RawNtlm;
    }
    if contains(token, OID_NTLM) && !contains(token, OID_KRB5) && !contains(token, OID_MS_KRB5) {
        return TokenKind::SpnegoNtlmOnly;
    }
    TokenKind::Other
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_headers() {
        let h = AuthorizationHeader::parse("Negotiate AQID").unwrap();
        assert_eq!(h.scheme, AuthScheme::Negotiate);
        assert_eq!(h.token, [1, 2, 3]);
        let h = AuthorizationHeader::parse("kerberos AQID").unwrap();
        assert_eq!(h.scheme, AuthScheme::Kerberos);
        assert!(matches!(
            AuthorizationHeader::parse("Basic AQID"),
            Err(GssError::UnsupportedScheme)
        ));
        assert!(matches!(
            AuthorizationHeader::parse("Negotiate !!!"),
            Err(GssError::InvalidBase64)
        ));
        assert!(
            AuthorizationHeader::parse("Negotiate")
                .unwrap()
                .token
                .is_empty()
        );
    }

    #[test]
    fn builds_header() {
        assert_eq!(
            www_authenticate(AuthScheme::Kerberos, &[1, 2, 3]),
            "Kerberos AQID"
        );
        assert_eq!(www_authenticate(AuthScheme::Negotiate, &[]), "Negotiate");
    }

    #[test]
    fn frames_tokens_by_their_mechanism_oid() {
        let spnego = [0x60, 0x08, 0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];
        assert_eq!(token_framing(&spnego), Some(AuthScheme::Negotiate));
        let krb5 = [
            0x60, 0x82, 0x04, 0x00, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02,
            0x02, 0x01, 0x00,
        ];
        assert_eq!(token_framing(&krb5), Some(AuthScheme::Kerberos));
        let ms = [
            0x60, 0x81, 0x90, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02, 0x02,
        ];
        assert_eq!(token_framing(&ms), Some(AuthScheme::Kerberos));
        for bad in [
            &[][..],
            &[0x60],
            &[0x60, 0x80, 0x06],
            &[
                0x60, 0x85, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x01, 0x01, 0x00,
            ],
            &[0x60, 0x03, 0x06, 0x09, 0x2a],
            &[0x60, 0x0b, 0x06, 0x09, 1, 2, 3, 4, 5, 6, 7, 8, 9],
            &[0xa1, 0x03, 0x30, 0x01, 0x00],
            b"NTLMSSP\0",
        ] {
            assert_eq!(token_framing(bad), None, "{bad:02x?}");
        }
    }

    #[test]
    fn classifies_tokens() {
        assert_eq!(classify_token(b"NTLMSSP\0\x01\0\0\0"), TokenKind::RawNtlm);
        let mut ntlm_only = vec![0x60, 0x20, 0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];
        ntlm_only.extend(OID_NTLM);
        assert_eq!(classify_token(&ntlm_only), TokenKind::SpnegoNtlmOnly);
        let mut both = ntlm_only.clone();
        both.extend(OID_MS_KRB5);
        assert_eq!(classify_token(&both), TokenKind::Other);
        assert_eq!(classify_token(&[]), TokenKind::Other);
    }
}
