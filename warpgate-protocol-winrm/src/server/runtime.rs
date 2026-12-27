//! What the TLS and the plain-HTTP listener share.

use std::sync::Arc;

use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use warpgate_core::Services;

use super::kerberos::KerberosState;
use super::limits;
use crate::cleanup::ShellCleaner;
use crate::correlator::{ClusterLink, CorrelatorLimits, LiveLimits, RequestCorrelator};
use crate::shell_store::DbState;
use crate::sweeper::Sweeper;

/// What every connection of the listener shares.
#[derive(Clone)]
pub(super) struct Shared {
    pub(super) correlator: Arc<Mutex<RequestCorrelator>>,
    /// The shells of every user and target: rows of the database
    pub(super) state: DbState,
    /// Closes the shells of sessions that end
    pub(super) cleaner: ShellCleaner,
    pub(super) kerberos: Arc<KerberosState>,
    pub(super) login_guard: Arc<limits::LoginGuard>,
    pub(super) auth_gate: Arc<limits::AuthGate>,
    pub(super) live_limits: LiveLimits,
    /// Work that must outlive the session that started it: the shell cleanup
    /// and the undoing of a `Create` that was not committed.
    pub(super) background: TaskTracker,
}

/// What the TLS and the plain-HTTP listener share: correlated sessions, the
/// shell table, the Kerberos keys and their replay cache.
#[derive(Clone)]
pub struct WinRmRuntime {
    pub(super) shared: Shared,
    /// Ends the sweeper
    stop: CancellationToken,
    services: Services,
}

impl WinRmRuntime {
    pub async fn new(services: &Services) -> Self {
        let (base, correlator_limits, secure_files) = {
            let config = services.config.lock().await;
            (
                services.global_params.paths_relative_to().clone(),
                CorrelatorLimits::from_config(&config.store.winrm),
                services.global_params.should_secure_files(),
            )
        };
        // only the start value of the correlator: every connection sets the
        // live one before it joins a session (`self.live_limits.set` in the login)
        let kerberos = KerberosState::new(base, secure_files);
        kerberos.start(services.clone()).await;
        let live_limits = LiveLimits::default();
        live_limits.set(correlator_limits);
        let state = DbState::new(services.db.clone());
        let background = TaskTracker::new();
        let cleaner = ShellCleaner::new(services.clone(), state.clone(), background.clone());
        let stop = CancellationToken::new();
        Sweeper::new(cleaner.clone()).spawn(stop.clone());
        crate::cluster_notice::spawn(services.clone(), stop.clone());
        crate::lifecycle::spawn_vacuum(
            services.clone(),
            cleaner.vault,
            cleaner.active_sessions(),
            stop.clone(),
        );
        Self {
            stop,
            services: services.clone(),
            shared: Shared {
                correlator: RequestCorrelator::clustered(
                    live_limits.clone(),
                    ClusterLink::new(services.db.clone(), services.cluster.node_id, state.clone()),
                ),
                cleaner,
                state,
                kerberos,
                login_guard: Arc::default(),
                auth_gate: Arc::default(),
                live_limits,
                background,
            },
        }
    }

    /// Cancelled when the node begins to stop: the listeners take no new
    /// connections from then on.
    pub(super) fn stopping(&self) -> CancellationToken {
        self.stop.clone()
    }

    /// Stops the process's share of WinRM: the sweeper ends, the sessions this
    /// node opened end (their shells are closed on the targets, as after an
    /// administrator's kill), the peers are told that the sessions ended, and the work they and the cleanup have running is
    /// waited for. Waits as long as that work takes; the caller bounds it.
    pub async fn shutdown(&self) {
        // the listeners stop taking connections first; the correlator then
        // refuses new sessions from the moment it takes its inventory
        self.stop.cancel();
        // the peers end their views of the sessions at once, before the
        // connections of the sessions here are closed (a client that comes
        // back through the balancer must not meet a view of a session whose
        // owner is gone), while the shells are closed here; a peer that is not
        // reached finds the end by its poll
        let stopped = RequestCorrelator::stop_telling(&self.shared.correlator, |ended| {
            self.services.close_stopped_sessions_on_peers(ended)
        })
        .await;
        tracing::debug!(
            ended = stopped.ended.len(),
            held = stopped.held.len(),
            "The WinRM sessions of this node ended for the stop"
        );
        futures::future::join_all(stopped.held.iter().map(|session| session.wind_down())).await;
        close_and_wait(&self.shared.background).await;
        // what the cleanups of the sessions above left: they have finished, so the
        // credentials can go
        crate::lifecycle::wipe_for_stop(&self.services, self.shared.cleaner.vault).await;
    }
}

async fn close_and_wait(tasks: &TaskTracker) {
    tasks.close();
    tasks.wait().await;
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn closing_the_tracker_waits_for_its_tasks() {
        let tasks = TaskTracker::new();
        let done = Arc::new(AtomicUsize::new(0));
        for n in 1..=3 {
            let done = done.clone();
            tasks.spawn(async move {
                tokio::time::sleep(Duration::from_millis(20 * n)).await;
                done.fetch_add(1, Ordering::SeqCst);
            });
        }
        assert_eq!(done.load(Ordering::SeqCst), 0);
        close_and_wait(&tasks).await;
        assert_eq!(done.load(Ordering::SeqCst), 3);
        assert!(tasks.is_empty());
        // nothing is left to wait for, and the tracker stays closed
        close_and_wait(&tasks).await;
        assert!(tasks.is_closed());
    }

    #[tokio::test]
    async fn a_finished_task_is_not_kept() {
        let tasks = TaskTracker::new();
        for _ in 0..100 {
            tasks.spawn(async {});
        }
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(tasks.is_empty());
    }
}
