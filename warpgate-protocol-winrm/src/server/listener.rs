//! Binding the listener and accepting connections.

use std::sync::Arc;

use anyhow::{Context, Result};
use futures::future::BoxFuture;
use futures::{FutureExt, StreamExt};
use tracing::{debug, info, warn};
use warpgate_common::helpers::net::accept_loop;
use warpgate_common::{ListenEndpoint, Protocol};
use warpgate_core::Services;
use warpgate_tls::TlsCertificateAndPrivateKey;

use super::connection::serve_connection;
use super::listener_tls;
use super::runtime::WinRmRuntime;
use crate::constants::MIN_PRE_AUTH_CONNECTIONS_PER_SOURCE;

/// The login protection policy for the connections of the WinRM listeners, with
/// at least [`MIN_PRE_AUTH_CONNECTIONS_PER_SOURCE`] unauthenticated connections
/// per source whatever the global limit says: one PowerShell host that starts 32
/// clients opens well over the global 32 at once, and every one of them is
/// answered, so the global limit turned legitimate bursts into resets. The
/// listener's own slot count and the time limit stay the global ones, and the
/// source that holds the most slots is the one that loses them when the
/// listener is full.
struct PreAuthLimitsOverride {
    inner: Arc<warpgate_core::login_protection::LoginProtectionService>,
}

#[async_trait::async_trait]
impl warpgate_common::helpers::net::PreAuthPolicy for PreAuthLimitsOverride {
    async fn limits(
        &self,
    ) -> Result<warpgate_common::helpers::net::PreAuthLimits, warpgate_common::WarpgateError> {
        let mut limits = self.inner.limits().await?;
        limits.slots_per_source = limits
            .slots_per_source
            .max(MIN_PRE_AUTH_CONNECTIONS_PER_SOURCE);
        Ok(limits)
    }

    async fn is_blocked(
        &self,
        ip: std::net::IpAddr,
    ) -> Result<bool, warpgate_common::WarpgateError> {
        self.inner.is_blocked(ip).await
    }
}

/// Binds one listener of the runtime: TLS when certificates are given, plain
/// HTTP (Negotiate/Kerberos with message encryption only) when `None`.
pub async fn bind_listener(
    services: Services,
    runtime: WinRmRuntime,
    address: ListenEndpoint,
    proxy_protocol: bool,
    tls: Option<Vec<TlsCertificateAndPrivateKey>>,
) -> Result<BoxFuture<'static, Result<()>>> {
    // The policy of clients without a post-quantum key exchange. The plain-HTTP
    // listener has no key exchange to look at, so it takes no connection while
    // the policy is on (or cannot be read): a client that cannot do the
    // exchange must not get in by the other port.
    let plain_refused = Arc::new(services.post_quantum_required_for_clients(Protocol::WinRm));
    let plain = tls.is_none();
    let tls_config = match tls {
        Some(tls) => {
            let count = tls.len();
            let listener_tls = listener_tls::ListenerTls::new(
                tls,
                services.post_quantum_required_for_clients(Protocol::WinRm),
            )
            .context("WinRM requires a TLS certificate and key")?;
            debug!(
                certificates = count,
                "WinRM TLS certificates (the first is the default)"
            );
            if listener_tls.channel_binding(None).is_none() {
                warn!(
                    "Could not compute the channel binding of the WinRM certificate: Kerberos logins on the TLS listener cannot be bound to the connection"
                );
            }
            Some(listener_tls)
        }
        None => {
            if matches!(plain_refused().await, Ok(true)) {
                warn!(
                    "Post-quantum-only clients is on for WinRM: the plain-HTTP listener refuses every connection while it is"
                );
            }
            if runtime.shared.kerberos.acceptor().is_none() {
                warn!(
                    "The WinRM plain-HTTP listener has no usable Kerberos keytab yet: every login is refused until winrm.kerberos.keytab_path or keytab_secret loads"
                );
            }
            None
        }
    };

    let listener = address.tcp_accept_stream().await?;
    info!(
        ?address,
        tls = tls_config.is_some(),
        "WinRM protocol listening"
    );
    let stopping = runtime.stopping();
    let shared = runtime.shared;

    Ok(async move {
        // At a stop of the node the socket closes: the balancer's next check
        // or connect fails and the client goes elsewhere, while the
        // connections already accepted are served until they end.
        accept_loop(
            "WinRM connection",
            listener.take_until(Box::pin(stopping.clone().cancelled_owned())),
            proxy_protocol,
            Arc::new(PreAuthLimitsOverride {
                inner: services.login_protection.clone(),
            }),
            move |stream, remote_address, pre_auth| {
                let services = services.clone();
                let tls_config = tls_config.clone();
                let shared = shared.clone();
                let plain_refused = plain_refused.clone();
                async move {
                    if plain && !matches!(plain_refused().await, Ok(false)) {
                        debug!(
                            %remote_address,
                            "A plain-HTTP WinRM connection is refused: post-quantum-only clients is on"
                        );
                        return Ok(());
                    }
                    serve_connection(
                        services,
                        tls_config,
                        shared,
                        stream,
                        remote_address,
                        pre_auth,
                    )
                    .await
                }
            },
        )
        .await;
        // the supervisor would rebind a listener that returns
        if stopping.is_cancelled() {
            std::future::pending::<()>().await;
        }
        Ok(())
    }
    .boxed())
}
