use crate::seal::CHUNK_SIZE;

/// The three sealed-message protocols of MS-WSMV 2.2.9.1.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Protocol {
    /// `application/HTTP-SPNEGO-session-encrypted` (also what pywinrm uses for Kerberos).
    Spnego,
    /// `application/HTTP-Kerberos-session-encrypted`.
    Kerberos,
    /// `application/HTTP-CredSSP-session-encrypted`.
    CredSsp,
}

impl Protocol {
    /// The protocol string as it appears on the wire.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Spnego => "application/HTTP-SPNEGO-session-encrypted",
            Self::Kerberos => "application/HTTP-Kerberos-session-encrypted",
            Self::CredSsp => "application/HTTP-CredSSP-session-encrypted",
        }
    }

    /// Parses a protocol string, ignoring ASCII case and surrounding whitespace.
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        [Self::Spnego, Self::Kerberos, Self::CredSsp]
            .into_iter()
            .find(|p| p.as_str().eq_ignore_ascii_case(s))
    }

    /// Chunk size the reference clients (pywinrm, pypsrp) use: only CredSSP
    /// splits messages, at 16 KiB. SPNEGO and Kerberos send one pair.
    pub const fn default_chunk_size(self) -> Option<usize> {
        match self {
            Self::CredSsp => Some(CHUNK_SIZE),
            Self::Spnego | Self::Kerberos => None,
        }
    }
}
