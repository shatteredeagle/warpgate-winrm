use crate::keytab::KeytabError;

#[derive(Debug, thiserror::Error)]
pub enum GssError {
    #[error("keytab: {0}")]
    Keytab(#[from] KeytabError),

    #[error("the keytab holds no usable AES (etype 17/18) service key")]
    NoAesKeys,

    /// Two keys name realms that differ only in letter case. Realms are compared
    /// ignoring case when a ticket is mapped to a user, so the two could not be
    /// told apart.
    #[error(
        "the keytab holds keys for realms that differ only in letter case ({first} and {second}): Warpgate compares realms ignoring case and cannot tell them apart; export the keytab for one realm only"
    )]
    RealmSpellings { first: String, second: String },

    #[error("NTLM authentication is not supported; use Kerberos")]
    NtlmRefused,

    #[error("malformed authentication token")]
    MalformedToken,

    #[error("unsupported Authorization scheme")]
    UnsupportedScheme,

    #[error("Authorization header carries no valid base64 token")]
    InvalidBase64,

    /// The authenticator was already seen (AP-REQ replay).
    #[error("authenticator replay detected")]
    Replay,

    #[error("authentication failed: {0}")]
    Authentication(String),

    /// The parser panicked on a hostile token; this context is unusable.
    #[error("internal error while processing the token")]
    Panicked,

    #[error("the security context is not established")]
    NotEstablished,

    #[error("the security context has already been established")]
    AlreadyEstablished,

    #[error("seal/unseal failed: {0}")]
    Seal(String),

    /// A wrap token whose sequence number was seen before or is older than one already seen.
    #[error("replayed or reordered message (GSS sequence number)")]
    Sequence,

    /// The login is not bound to this TLS connection.
    #[error("channel binding check failed: {0}")]
    ChannelBinding(&'static str),

    #[error("sspi: {0}")]
    Sspi(String),

    /// The ticket could not be opened with the keytab, for a reason that can be told apart.
    #[error("{0}")]
    Ticket(TicketProblem),

    /// The client's clock and this server's differ by more than the allowed skew.
    #[error(
        "clock skew: the client's authenticator is {seconds} s {direction} this server's clock (limit {limit} s); fix the time on the client, the KDC or this server",
        seconds = .seconds.unsigned_abs(),
        direction = if *.seconds >= 0 { "ahead of" } else { "behind" },
    )]
    ClockSkew { seconds: i64, limit: u64 },
}

/// Why a Kerberos ticket for this service could not be opened. Read from the
/// unencrypted part of the ticket (service name, key type and version), so it
/// is known even when the key does not fit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TicketProblem {
    /// The ticket is for a service the keytab has no key for.
    UnknownService {
        service: String,
        keytab: Vec<String>,
    },
    /// The ticket is not encrypted with AES (RC4 and DES are never accepted).
    NotAes { etype: i32 },
    /// The ticket was encrypted with another version of the key than the keytab's.
    KeyVersion {
        service: String,
        ticket: u32,
        keytab: u32,
    },
    /// Same key version, but the key does not open the ticket.
    WrongKey { service: String },
    /// The ticket opened but the authenticator did not.
    Authenticator { service: String },
    /// The ticket's PAC does not carry a valid server signature: it was not
    /// made by a KDC that knows this service's key, or it was altered.
    Pac { service: String, reason: String },
}

impl std::fmt::Display for TicketProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownService { service, keytab } => write!(
                f,
                "unknown service: the ticket is for {service}, which is not in the keytab (it holds {}); the client used a host name whose SPN belongs to another account, or the keytab lacks this SPN",
                keytab.join(", ")
            ),
            Self::NotAes { etype } => write!(
                f,
                "the ticket is encrypted with {} (etype {etype}) and only AES is accepted; the service account must allow AES (msDS-SupportedEncryptionTypes 24 or 16), then export the keytab again and sign in again on the client",
                etype_name(*etype)
            ),
            Self::KeyVersion {
                service,
                ticket,
                keytab,
            } => write!(
                f,
                "the ticket for {service} was encrypted with key version {ticket} but the keytab holds version {keytab}; the account's password changed after the keytab was exported (export it again: the keytab file is re-read within 10 s), or the client holds an old ticket (klist purge)"
            ),
            Self::WrongKey { service } => write!(
                f,
                "the keytab key for {service} does not open the ticket (same key version): the keytab belongs to another password or account"
            ),
            Self::Authenticator { service } => write!(
                f,
                "the ticket for {service} opened but its authenticator did not: the ticket was not issued to this client"
            ),
            Self::Pac { service, reason } => write!(
                f,
                "the ticket for {service} carries a PAC that is refused: {reason}"
            ),
        }
    }
}

fn etype_name(etype: i32) -> String {
    match etype {
        1..=3 => "DES".to_owned(),
        17 => "AES128".to_owned(),
        18 => "AES256".to_owned(),
        23 => "RC4-HMAC".to_owned(),
        24 => "RC4-HMAC-EXP".to_owned(),
        other => format!("key type {other}"),
    }
}

/// The reason of [`GssError::ChannelBinding`] for a login that carries no
/// binding at all (as opposed to a wrong one).
pub(crate) const NO_CHANNEL_BINDING: &str = "the client sent no channel binding";

impl GssError {
    /// Whether this is a login that carried no channel binding, which a client
    /// that authenticated before it had seen the TLS certificate (pywinrm)
    /// can put right by trying again, as opposed to a binding for another
    /// connection.
    pub fn is_missing_channel_binding(&self) -> bool {
        matches!(self, Self::ChannelBinding(reason) if *reason == NO_CHANNEL_BINDING)
    }

    pub(crate) fn from_sspi(error: &sspi::Error) -> Self {
        let text = error.to_string();
        if text.to_ascii_lowercase().contains("replay") {
            Self::Replay
        } else {
            Self::Authentication(text)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_login_without_binding_may_try_again() {
        assert!(GssError::ChannelBinding(NO_CHANNEL_BINDING).is_missing_channel_binding());
        assert!(
            !GssError::ChannelBinding("the client's channel binding is not this connection's")
                .is_missing_channel_binding()
        );
        assert!(!GssError::Replay.is_missing_channel_binding());
    }
}
