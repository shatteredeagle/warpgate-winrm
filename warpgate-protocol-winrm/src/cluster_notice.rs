//! The one warning a node logs when WinRM runs on several nodes.
//!
//! A cluster has no setting of its own: nodes are the rows of the node list
//! that share a database. WinRM works across nodes only when the balancer in
//! front of them keeps the client address and the connection on one node, so
//! the first time this node sees another live node it says what the
//! deployment has to provide. The requirements are in the operations page of
//! the WinRM documentation.

use std::time::Duration;

use sea_orm::DatabaseConnection;
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;
use tracing::warn;
use warpgate_common::WarpgateError;
use warpgate_core::Services;
use warpgate_core::cluster::alive_nodes;

/// Whether more than one node is alive in the node list (this one counts), which is
/// what ends the single-node features such as credentials supplied at connect time.
/// An error is the database not answering: callers fail closed.
pub async fn another_node_is_alive(db: &DatabaseConnection) -> Result<bool, WarpgateError> {
    Ok(alive_nodes(db).await?.len() > 1)
}

/// How often a node without peers looks for one.
const INTERVAL: Duration = Duration::from_secs(30);

/// Watches the node list until a second live node shows up, warns once, then
/// stops. Ends with `stop`.
pub fn spawn(services: Services, stop: CancellationToken) {
    tokio::spawn(async move {
        loop {
            match alive_nodes(&services.db).await {
                Ok(nodes) if nodes.len() > 1 => {
                    let proxy_protocol = services.config.lock().await.store.winrm.proxy_protocol;
                    warn!(
                        nodes = nodes.len(),
                        proxy_protocol,
                        "{}",
                        message(proxy_protocol)
                    );
                    return;
                }
                Ok(_) => {}
                Err(error) => warn!(%error, "Failed to list cluster nodes"),
            }
            tokio::select! {
                () = stop.cancelled() => return,
                () = sleep(INTERVAL) => {}
            }
        }
    });
}

/// The text of the warning. It names `winrm.proxy_protocol` only when it is
/// off, because that is the setting a deployment most often lacks.
fn message(proxy_protocol: bool) -> String {
    let mut text = String::from(
        "WinRM is enabled on several Warpgate nodes. It needs a balancer that passes TCP \
         through (no TLS termination, no HTTP proxy), keeps every connection on one node for its \
         life, and keeps the client address (PROXY protocol, or Kubernetes \
         externalTrafficPolicy Local); the same keytab, certificate and recording storage on \
         every node; clocks in sync; and an idle timeout above 190 s. A node that stops or \
         restarts ends the sessions it owns and closes their shells.",
    );
    if !proxy_protocol {
        text.push_str(
            " winrm.proxy_protocol is off: unless the client address reaches the node some other \
             way, one client appears with several addresses and gets several sessions.",
        );
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_proxy_protocol_is_named_only_when_it_is_off() {
        assert!(message(false).contains("winrm.proxy_protocol is off"));
        assert!(!message(true).contains("winrm.proxy_protocol"));
    }
}
