use std::fmt::Write as _;
use std::sync::{Arc, Mutex as StdMutex};

use time::OffsetDateTime;
use tracing::field::{Field, Visit};

use super::*;
use crate::ephemeral::{EphemeralSecret, FakeClock};

pub(crate) const CANARY: &str = "Cn!:\"'%é☃-7Q";
const HOUR: Duration = Duration::from_secs(3600);

pub(crate) fn key(n: u128, m: u128) -> CredentialKey {
    CredentialKey::new(Uuid::from_u128(n), Uuid::from_u128(m))
}

pub(crate) fn vault() -> (EphemeralVault, Arc<FakeClock>) {
    let clock = Arc::new(FakeClock::new(
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
    ));
    (EphemeralVault::with_clock(clock.clone()), clock)
}

pub(crate) fn put(vault: &EphemeralVault, key: CredentialKey) -> Arc<CredentialCell> {
    vault
        .put(
            key,
            "svc-admin".into(),
            EphemeralSecret::from_string(CANARY.to_owned()),
            HOUR,
        )
        .unwrap()
        .cell
}

fn live_round() -> Round {
    Round {
        enabled: true,
        ..Round::default()
    }
}

/// Everything that tracing events carry, as text.
#[derive(Default)]
pub(crate) struct Captured(pub Arc<StdMutex<String>>);

impl tracing::Subscriber for Captured {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        struct Text<'a>(&'a mut String);
        impl Visit for Text<'_> {
            fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
                let _ = write!(self.0, "{}={value:?} ", field.name());
            }
        }
        let mut line = String::new();
        event.record(&mut Text(&mut line));
        let mut all = self.0.lock().unwrap();
        all.push_str(&line);
        all.push('\n');
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

fn subject(user: u128, target: u128) -> WinRmAuditSubject {
    WinRmAuditSubject {
        session_id: Uuid::from_u128(7),
        user_id: UserId(Uuid::from_u128(user)),
        username: "alice".into(),
        target_id: TargetId(Uuid::from_u128(target)),
        target_name: "dc".into(),
    }
}

#[test]
fn sessions_are_counted_until_the_last_one_leaves() {
    let active = ActiveSessions::default();
    let k = key(1, 2);
    assert!(!active.contains(&k));
    let first = active.register(k);
    let second = active.register(k);
    assert!(active.contains(&k));
    assert!(!first.finish(), "another session of the key is left");
    assert!(active.contains(&k));
    assert!(second.finish());
    assert!(!active.contains(&k));
    // a registration that is dropped counts as gone
    let third = active.register(k);
    drop(third);
    assert!(!active.contains(&k));
    // other keys do not count
    let other = active.register(key(1, 3));
    assert!(!active.contains(&k));
    drop(other);
}

#[test]
fn every_wipe_reason_has_an_audit_reason_except_a_replacement() {
    use WipeReason as W;
    for (reason, expected) in [
        (W::SessionEnded, Some("session_end")),
        (W::Idle, Some("session_end")),
        (W::ClientClosed, Some("session_end")),
        (W::UserLocked, Some("session_end")),
        (W::AdminKill, Some("kill")),
        (W::RecordingFailed, Some("kill")),
        (W::AuditFailed, Some("kill")),
        (W::NodeStop, Some("stop")),
        (W::Ttl, Some("ttl")),
        (W::RejectedByTarget, Some("target_refused")),
        (W::Explicit, Some("explicit")),
        (W::Unclaimed, Some("unclaimed")),
        (W::Cluster, Some("cluster")),
        (W::Replaced, None),
    ] {
        assert_eq!(
            audit_reason(reason).map(AuditReason::as_str),
            expected,
            "{reason:?}"
        );
    }
}

#[test]
fn the_last_session_leaving_wipes_the_cell_and_a_newer_cell_is_left() {
    let (vault, _) = vault();
    let k = key(1, 2);
    let cell = put(&vault, k);
    let probe = cell.with_secret(|s| s.len()).unwrap();
    assert_eq!(probe, CANARY.len());
    // a supply made again while the cleanup ran is another cell
    let newer = put(&vault, k);
    assert!(release_if_current(&vault, k, &cell, WipeReason::SessionEnded).is_none());
    assert!(newer.with_secret(|_| ()).is_some(), "the newer cell stays");
    let report = release_if_current(&vault, k, &newer, WipeReason::SessionEnded).unwrap();
    assert_eq!(report.account, "svc-admin");
    assert!(newer.with_secret(|_| ()).is_none());
    assert!(vault.get(&k).is_none());
    // nothing to wipe twice
    assert!(release_if_current(&vault, k, &newer, WipeReason::SessionEnded).is_none());
}

#[test]
fn a_release_waits_for_the_lease_of_the_cleanup() {
    let (vault, _) = vault();
    let k = key(1, 2);
    let cell = put(&vault, k);
    let lease = vault.take_lease(&k).unwrap();
    let report = release_if_current(&vault, k, &cell, WipeReason::AdminKill).unwrap();
    assert_eq!(report.reason, WipeReason::AdminKill);
    // gone for a new request, usable for the cleanup that holds the lease
    assert!(cell.with_secret(|_| ()).is_none());
    assert!(vault.get(&k).is_none());
    assert_eq!(lease.with_secret(|s| s == CANARY), Some(true));
    drop(lease);
    assert!(cell.with_secret(|_| ()).is_none());
    assert_eq!(cell.wipe_reason(), Some(WipeReason::AdminKill));
}

#[test]
fn the_kill_switch_off_wipes_every_cell() {
    let (vault, _) = vault();
    let cells: Vec<_> = (1..=3).map(|n| put(&vault, key(n, 9))).collect();
    let active = ActiveSessions::default();
    let _in_use = active.register(key(1, 9));
    let round = Round {
        enabled: false,
        ..Round::default()
    };
    let reports = round.run(&vault, &active, UNCLAIMED_GRACE);
    assert_eq!(reports.len(), 3);
    assert!(reports.iter().all(|r| r.reason == WipeReason::Disabled));
    assert!(cells.iter().all(|c| c.with_secret(|_| ()).is_none()));
    assert!(vault.is_empty());
}

#[test]
fn the_local_part_of_a_round_wipes_what_is_due_without_the_database() {
    let (vault, clock) = vault();
    let cell = put(&vault, key(1, 2));
    let active = ActiveSessions::default();
    let _in_use = active.register(key(1, 2));
    clock.advance(HOUR + Duration::from_secs(1));
    // a round that knows nothing from the database still expires the cell
    let reports = live_round().run_local(&vault, &active, UNCLAIMED_GRACE);
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].reason, WipeReason::Ttl);
    assert!(cell.with_secret(|_| ()).is_none());
}

#[test]
fn turning_the_switch_off_stops_cells_serving_at_once_and_wipes_them_as_disabled() {
    let (vault, _) = vault();
    let cell = put(&vault, key(1, 2));
    let lease = cell.lease().unwrap();
    let active = ActiveSessions::default();
    let off = Round {
        enabled: false,
        ..Round::default()
    };
    let reports = off.run_local(&vault, &active, UNCLAIMED_GRACE);
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].reason, WipeReason::Disabled);
    assert_eq!(
        audit_reason(WipeReason::Disabled),
        Some(AuditReason::Disabled)
    );
    // a cleanup that held a lease finishes, new work is refused
    assert!(cell.with_secret(|_| ()).is_none());
    assert!(lease.with_secret(|_| ()).is_some());
}

#[test]
fn a_wipe_that_waits_for_a_lease_is_reported_as_pending_until_it_drops() {
    let (vault, _) = vault();
    let k = key(1, 2);
    let cell = put(&vault, k);
    let lease = cell.lease().unwrap();
    let report = release_if_current(&vault, k, &cell, WipeReason::Explicit).unwrap();
    assert!(report.pending, "the cleanup still holds the password");
    drop(lease);
    assert!(!cell.wipe_pending());
    // without a lease the report says it is gone
    let k2 = key(3, 4);
    let plain = put(&vault, k2);
    let report = release_if_current(&vault, k2, &plain, WipeReason::Explicit).unwrap();
    assert!(!report.pending);
}

#[test]
fn a_second_live_node_wipes_every_cell() {
    let (vault, _) = vault();
    let cell = put(&vault, key(1, 2));
    let active = ActiveSessions::default();
    let _in_use = active.register(key(1, 2));
    let round = Round {
        cluster: true,
        ..live_round()
    };
    let reports = round.run(&vault, &active, UNCLAIMED_GRACE);
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].reason, WipeReason::Cluster);
    assert!(cell.with_secret(|_| ()).is_none());
}

#[test]
fn a_deleted_user_loses_the_cell_and_others_keep_theirs() {
    let (vault, _) = vault();
    let gone = put(&vault, key(1, 2));
    let kept = put(&vault, key(3, 2));
    let active = ActiveSessions::default();
    let _in_use = (active.register(key(1, 2)), active.register(key(3, 2)));
    let round = Round {
        missing_users: HashSet::from([Uuid::from_u128(1)]),
        ..live_round()
    };
    let reports = round.run(&vault, &active, UNCLAIMED_GRACE);
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].key, key(1, 2));
    assert!(gone.with_secret(|_| ()).is_none(), "even with a session");
    assert!(kept.with_secret(|_| ()).is_some());
}

#[test]
fn the_ttl_wipes_the_cell_even_while_a_session_uses_it() {
    let (vault, clock) = vault();
    let k = key(1, 2);
    let cell = put(&vault, k);
    let active = ActiveSessions::default();
    let _in_use = active.register(k);
    assert!(
        live_round()
            .run(&vault, &active, UNCLAIMED_GRACE)
            .is_empty()
    );
    clock.advance(HOUR + Duration::from_secs(1));
    let reports = live_round().run(&vault, &active, UNCLAIMED_GRACE);
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].reason, WipeReason::Ttl);
    assert!(cell.with_secret(|_| ()).is_none());
}

#[test]
fn a_cell_nobody_used_goes_after_the_grace_and_one_in_use_stays() {
    let (vault, clock) = vault();
    let idle = put(&vault, key(1, 2));
    let used = put(&vault, key(3, 2));
    let active = ActiveSessions::default();
    let _in_use = active.register(key(3, 2));
    clock.advance(UNCLAIMED_GRACE - Duration::from_secs(1));
    assert!(
        live_round()
            .run(&vault, &active, UNCLAIMED_GRACE)
            .is_empty()
    );
    clock.advance(Duration::from_secs(2));
    let reports = live_round().run(&vault, &active, UNCLAIMED_GRACE);
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].reason, WipeReason::Unclaimed);
    assert!(idle.with_secret(|_| ()).is_none());
    assert!(used.with_secret(|_| ()).is_some());
}

#[test]
fn a_cell_whose_sessions_are_gone_is_wiped_by_the_round() {
    let (vault, _) = vault();
    let k = key(1, 2);
    let cell = put(&vault, k);
    cell.mark_claimed();
    let active = ActiveSessions::default();
    let session = active.register(k);
    assert!(
        live_round()
            .run(&vault, &active, UNCLAIMED_GRACE)
            .is_empty()
    );
    drop(session);
    let reports = live_round().run(&vault, &active, UNCLAIMED_GRACE);
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].reason, WipeReason::SessionEnded);
}

#[test]
fn the_wipe_at_the_stop_waits_for_a_cleanup_that_still_holds_its_lease() {
    let (vault, _) = vault();
    let k = key(1, 2);
    let cell = put(&vault, k);
    let lease = vault.take_lease(&k).unwrap();
    let reports = vault.wipe_all(WipeReason::NodeStop);
    assert_eq!(reports.len(), 1);
    assert_eq!(lease.with_secret(|s| s == CANARY), Some(true));
    drop(lease);
    assert!(cell.with_secret(|_| ()).is_none());
    assert_eq!(cell.wipe_reason(), Some(WipeReason::NodeStop));
}

#[test]
fn the_audit_rows_of_a_wipe_carry_counters_and_never_the_secret() {
    let (vault, _) = vault();
    let k = key(1, 2);
    let cell = put(&vault, k);
    cell.note_use();
    cell.note_use();
    cell.note_upstream_connection();
    cell.note_refusal();
    let report = release_if_current(&vault, k, &cell, WipeReason::Ttl).unwrap();
    let captured = Captured::default();
    let seen = captured.0.clone();
    {
        let _guard = tracing::subscriber::set_default(captured);
        emit_wipe(&subject(1, 2), &report);
        // a replacement writes no wipe row of its own
        let replaced = WipeReport {
            reason: WipeReason::Replaced,
            ..report.clone()
        };
        emit_wipe(&subject(1, 2), &replaced);
    }
    let text = seen.lock().unwrap().clone();
    assert!(text.contains("WinRmCredentialUsed1"), "{text}");
    assert!(text.contains("WinRmCredentialWiped1"), "{text}");
    assert!(text.contains("uses=2"), "{text}");
    assert!(text.contains("upstream_connections=1"), "{text}");
    assert!(text.contains("refusals=1"), "{text}");
    assert!(text.contains("reason=ttl"), "{text}");
    assert_eq!(text.matches("WinRmCredentialWiped1").count(), 1, "{text}");
    assert!(!text.contains("Cn!") && !text.contains('☃'), "{text}");
    let debug = format!("{report:?}{cell:?}");
    assert!(!debug.contains("Cn!") && !debug.contains('☃'), "{debug}");
}
