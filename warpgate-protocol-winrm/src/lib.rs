// The future of a connection (`serve_connection`) nests deeply enough that
// the compiler's well-formedness check overflows the default limit of 128.
#![recursion_limit = "512"]

use std::fmt::Debug;

use anyhow::Result;
use futures::future::BoxFuture;
use warpgate_common::{ListenEndpoint, Protocol};
use warpgate_core::{ProtocolServer, Services};
use warpgate_tls::TlsCertificateAndPrivateKey;

pub mod audit;
pub mod audit_port;
pub mod cleanup;
pub mod client;
mod cluster_notice;
mod constants;
mod correlator;
pub mod ephemeral;
pub mod lifecycle;
mod pending_receives;
mod policy;
pub mod psrp;
pub mod recording;
pub mod redact;
mod server;
mod session_handle;
mod shell_store;
pub mod shells;
pub mod state;
mod sweeper;

pub use server::{WinRmRuntime, bind_listener};
pub use session_handle::{EndReason, SessionEnd};
pub use shell_store::DbState;
#[cfg(any(test, feature = "test-support"))]
pub use state::LocalState;
pub use state::{
    EndingToken, Ownership, ShellAccess, ShellEffect, ShellOwner, StateFailed, StatePort,
    shell_kind_name,
};

/// Entry points of the request parsers for the fuzz targets in `fuzz/`. Not a public API.
#[doc(hidden)]
pub mod fuzzing {
    pub use crate::server::auth::{Presented, SelectionError, interpret, parse_basic};
    pub use crate::server::parse_route;
    #[cfg(feature = "fuzzing")]
    pub use crate::server::relay_fuzzing::{relay_target, sealed_framing};
}

pub const PROTOCOL_NAME: Protocol = Protocol::WinRm;

#[derive(Clone)]
pub struct WinRmProtocolServer {
    services: Services,
    runtime: WinRmRuntime,
}

impl WinRmProtocolServer {
    /// Shares state (sessions, shells, Kerberos keys) with the other listener.
    pub fn new(services: &Services, runtime: WinRmRuntime) -> Self {
        Self {
            services: services.clone(),
            runtime,
        }
    }
}

/// The plain-HTTP WinRM listener (default port 5985): Negotiate/Kerberos
/// with message-level encryption only.
#[derive(Clone)]
pub struct WinRmHttpProtocolServer {
    services: Services,
    runtime: WinRmRuntime,
}

impl WinRmHttpProtocolServer {
    pub fn new(services: &Services, runtime: WinRmRuntime) -> Self {
        Self {
            services: services.clone(),
            runtime,
        }
    }
}

impl ProtocolServer for WinRmHttpProtocolServer {
    async fn bind(
        self,
        address: ListenEndpoint,
        proxy_protocol: bool,
        _tls: Vec<TlsCertificateAndPrivateKey>,
    ) -> Result<BoxFuture<'static, Result<()>>> {
        bind_listener(self.services, self.runtime, address, proxy_protocol, None).await
    }

    fn name(&self) -> &'static str {
        "WinRM (HTTP)"
    }
}

impl Debug for WinRmHttpProtocolServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WinRmHttpProtocolServer").finish()
    }
}

impl ProtocolServer for WinRmProtocolServer {
    async fn bind(
        self,
        address: ListenEndpoint,
        proxy_protocol: bool,
        tls: Vec<TlsCertificateAndPrivateKey>,
    ) -> Result<BoxFuture<'static, Result<()>>> {
        bind_listener(
            self.services,
            self.runtime,
            address,
            proxy_protocol,
            Some(tls),
        )
        .await
    }

    fn name(&self) -> &'static str {
        "WinRM"
    }
}

impl Debug for WinRmProtocolServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WinRmProtocolServer").finish()
    }
}
