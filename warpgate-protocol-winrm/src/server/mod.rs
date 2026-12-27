//! The WinRM listener: HTTPS or plain HTTP, one hyper HTTP/1 connection per
//! accepted socket with its own state.
//!
//! Per request: route, then the connection's credentials (verified once, see
//! [`auth`] and [`admission`]), then the SOAP body is read (bounded), forwarded
//! over the connection's own upstream link, and the response is streamed back
//! while a bounded copy feeds the audit observer and the recorder.
//!
//! - [`listener`] binds and accepts; [`connection`] holds the state of one
//!   connection and its serving loop; [`runtime`] what the listeners share.
//! - [`request`] handles a request; [`route`] parses its path; [`response`]
//!   builds the answers Warpgate gives itself.
//! - [`negotiate`] and [`login`] are the Kerberos login steps and the admission
//!   of a login; [`kerberos`] the keys, [`auth`] the credentials.
//! - [`credential`] answers the supply route `/<target>/warpgate/credential`, which never
//!   reaches the target as WS-Man and is dispatched before the WS-Man path.
//! - [`answer`] gives the target's answer to the client through [`relay`], the audited,
//!   fail-closed relay; [`record`] writes the recording of a refused request.

mod admission;
mod answer;
pub mod auth;
mod connection;
mod credential;
mod forward;
pub(crate) mod kerberos;
pub(crate) mod limits;
mod listener;
mod listener_tls;
mod login;
mod negotiate;
mod record;
pub(crate) mod relay;
mod request;
mod respond;
mod response;
mod route;
mod runtime;

pub use self::listener::bind_listener;
#[cfg(feature = "fuzzing")]
pub use self::relay::fuzz_support as relay_fuzzing;
pub use self::route::parse_route;
pub use self::runtime::WinRmRuntime;
