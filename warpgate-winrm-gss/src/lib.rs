//! Kerberos / SPNEGO acceptor for WinRM, built on `sspi`.
//!
//! * [`pac`]: the MS-PAC parser and server-signature check (the user's SID).
//! * [`keytab`]: MIT keytab (format 5.2) parser, AES keys only.
//! * [`KerberosAcceptor`]: shared per-process state (keys, replay cache) that
//!   creates one [`AcceptorContext`] per client connection.
//! * [`AcceptorContext`]: handles `Authorization: Negotiate <spnego>` and
//!   `Authorization: Kerberos <raw krb5>`, then seals/unseals message bodies
//!   through [`SealContext`].
//!
//! NTLM is refused with [`GssError::NtlmRefused`]: an NTLM acceptor needs the
//! user's NT hash, which Warpgate does not have.

mod acceptor;
mod binding;
mod error;
pub mod keytab;
pub mod pac;
mod replay;
mod seq;
#[cfg(any(test, feature = "test-util"))]
pub mod testing;
mod token;

pub use acceptor::{
    AcceptOutcome, AcceptorContext, AcceptorOptions, ClientPrincipal, KerberosAcceptor,
    SealContext, read_keytab_file,
};
pub use binding::{channel_binding_hash, tls_server_end_point_data};
pub use error::{GssError, TicketProblem};
pub use seq::{SequenceGuard, WrapHeader};
pub use token::{
    AuthScheme, AuthorizationHeader, TokenKind, classify_token, token_framing, www_authenticate,
};
