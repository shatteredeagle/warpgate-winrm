//! Fixed limits of the WinRM listeners.
//!
//! None of these is a setting: they are sized for what real clients do and
//! are the same on every deployment. In a cluster each applies per node.

/// Largest request body (one WS-Man envelope) Warpgate reads and forwards.
/// Larger requests are answered with 413 and not forwarded, because they
/// could not be audited and recorded in full. Twice Windows' own
/// `MaxEnvelopeSize` default (500 KB) and above every client default seen in
/// practice. At most [`MAX_CONNECTIONS_PER_SESSION`] bodies of this size are
/// held for one session.
pub const MAX_REQUEST_BODY_BYTES: usize = 1024 * 1024;

/// The audit parser's input limit: a request body above it could be forwarded
/// but not audited.
pub const MAX_AUDITABLE_BODY_BYTES: usize = 4 * 1024 * 1024;

const _: () = assert!(MAX_REQUEST_BODY_BYTES <= MAX_AUDITABLE_BODY_BYTES);

/// Most client connections that one user may keep open to one target from one
/// address. A PowerShell client holds one to four connections, so 128 serves
/// 32 parallel clients of one user from one host. Further connections are
/// refused with 429.
pub const MAX_CONNECTIONS_PER_SESSION: usize = 128;

/// Most client connections that one user may keep open to WinRM targets across
/// all source addresses and sessions: above the per-session cap, so one user
/// can work from several hosts. Further connections are refused with 429.
pub const MAX_CONNECTIONS_PER_USER: usize = 512;

/// Unauthenticated connections that one source address (IPv6: /56) may hold
/// on the WinRM listeners at least, whatever the global login protection
/// setting says: a jump host that starts 32 PowerShell clients opens more
/// connections than the global default of 32 at the same moment.
pub const MIN_PRE_AUTH_CONNECTIONS_PER_SOURCE: usize = 256;

/// Password checks (Basic logins) that one source address may have running at
/// the same time. Few enough that one address cannot run hundreds of guesses
/// at once, many enough that a jump host starting 32 PowerShell clients is
/// only slowed down.
pub const MAX_CONCURRENT_AUTH_PER_ADDRESS: usize = 8;

/// Kerberos login tokens that one source address may present per minute (any
/// outcome). Further ones are refused with 429 until the minute ends.
pub const KERBEROS_LOGINS_PER_MINUTE: u32 = 1200;

/// Failed Kerberos logins (bad token, replay, unknown principal) that one
/// source address may cause per minute before it is refused with 429.
pub const KERBEROS_FAILURES_PER_MINUTE: u32 = 30;

/// Failed-login audit rows written per source address and minute; the rest
/// are counted and summed up in one row.
pub const KERBEROS_AUDITED_FAILURES_PER_MINUTE: u32 = 5;

/// What the clocks of the nodes of a cluster may differ by. Times that nodes
/// compare (ages of claims, expiry of rows, the window after a kill) carry this
/// margin.
pub const CLOCK_MARGIN: std::time::Duration = std::time::Duration::from_secs(20);

/// Session ids asked about in one statement.
pub const IDS_PER_QUERY: usize = 500;
