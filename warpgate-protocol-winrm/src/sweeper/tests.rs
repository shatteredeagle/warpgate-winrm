//! The sweeper against real databases (SQLite always, PostgreSQL and MySQL when
//! configured: see `shell_store::testing`), with two nodes on one database and
//! no session claim.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use sea_orm::sea_query::Expr;
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter, Set};
use warpgate_common::{TargetId, UserId};
use warpgate_db_entities::WinRmShell;

use super::*;
use crate::shell_store::DbState;
use crate::shell_store::testing::engines;
use crate::state::{Ownership, ShellEffect, ShellOwner, StatePort};

const PS: &str = "http://schemas.microsoft.com/powershell/Microsoft.PowerShell";
const OK: CleanupOutcome = CleanupOutcome::Ok {
    already_gone: false,
};

fn owner() -> ShellOwner {
    ShellOwner {
        user: UserId(Uuid::new_v4()),
        target: TargetId(Uuid::new_v4()),
    }
}

fn guid(n: u128) -> String {
    Uuid::from_u128(n).hyphenated().to_string().to_uppercase()
}

fn node() -> NodeId {
    NodeId(Uuid::new_v4())
}

async fn open(state: &DbState, who: ShellOwner, id: &str, session: Uuid) {
    state
        .persist(
            who,
            vec![ShellEffect::Register {
                shell_id: id.into(),
                resource_uri: Some(PS.into()),
                client_session_id: Some("uuid:client".into()),
                session: Some(session),
            }],
        )
        .await
        .unwrap();
}

/// A session row, ended `ended_ago` ago (or still open).
async fn session_row(
    db: &DatabaseConnection,
    who: ShellOwner,
    ended_ago: Option<Duration>,
) -> Uuid {
    let id = Uuid::new_v4();
    UserSession::ActiveModel {
        id: Set(UserSessionId(id)),
        username: Set(Some("alice".into())),
        user_id: Set(Some(who.user)),
        remote_address: Set("127.0.0.1".into()),
        started: Set(OffsetDateTime::now_utc() - time::Duration::hours(1)),
        ended: Set(ended_ago.map(|ago| OffsetDateTime::now_utc() - ago)),
        protocol: Set("WinRM".into()),
        node_id: Set(None),
        auth_state_node_id: Set(None),
    }
    .insert(db)
    .await
    .unwrap();
    id
}

fn policy(on_kill: bool) -> WinRmPolicy {
    WinRmPolicy {
        cleanup_on_kill: on_kill,
        cleanup_on_expiry: true,
        ..WinRmPolicy::default()
    }
}

/// What the sweeps closed and reported
#[derive(Default)]
struct Seen {
    closed: Mutex<Vec<String>>,
    reported: AtomicUsize,
    subjects: Mutex<Vec<WinRmAuditSubject>>,
    triggers: Mutex<Vec<CleanupTrigger>>,
    /// shell, outcome and detail of every report
    outcomes: Mutex<Vec<(String, &'static str, Option<String>)>>,
}

impl Seen {
    fn closed(&self) -> Vec<String> {
        let mut closed = self.closed.lock().unwrap().clone();
        closed.sort();
        closed
    }
}

const NO_GRACE: Ages = Ages {
    ended: Duration::ZERO,
    claim: CLAIM_AGE,
};

/// What the configuration says about the target
#[derive(Clone, Copy)]
enum Target {
    Exists,
    Gone,
    Unreadable,
    /// An ask-at-connect target
    Asks,
}

async fn sweep(
    state: &DbState,
    db: &DatabaseConnection,
    node: NodeId,
    on_kill: bool,
    ages: Ages,
    seen: &Seen,
    target: Target,
) -> usize {
    let policy = policy(on_kill);
    let slots = Semaphore::new(4);
    sweep_ended_sessions(
        state,
        db,
        node,
        &slots,
        &policy,
        ages,
        |template| async move {
            match target {
                Target::Exists => Resolved::Found(template, ()),
                Target::Gone => Resolved::Gone,
                Target::Unreadable => Resolved::Unreadable,
                Target::Asks => Resolved::CredentialGone(template),
            }
        },
        |(), shells, _| async move {
            // lets the other node have its turn between the claim and the close
            tokio::task::yield_now().await;
            seen.closed
                .lock()
                .unwrap()
                .extend(shells.iter().map(|shell| shell.shell_id.clone()));
            vec![OK; shells.len()]
        },
        |subject, shell, trigger, outcome| {
            seen.outcomes.lock().unwrap().push((
                shell.shell_id.clone(),
                outcome.name(),
                outcome.detail(),
            ));
            seen.triggers.lock().unwrap().push(trigger);
            seen.reported.fetch_add(1, Ordering::SeqCst);
            seen.subjects.lock().unwrap().push(subject.clone());
        },
    )
    .await
}

async fn rows_left(db: &DatabaseConnection, who: ShellOwner) -> usize {
    WinRmShell::Entity::find()
        .filter(WinRmShell::Column::UserId.eq(who.user))
        .filter(WinRmShell::Column::TargetId.eq(who.target))
        .count(db)
        .await
        .unwrap() as usize
}

async fn claim_long_ago(db: &DatabaseConnection, by: NodeId, who: ShellOwner) {
    WinRmShell::Entity::update_many()
        .col_expr(WinRmShell::Column::CleanupNodeId, Expr::value(by))
        .col_expr(
            WinRmShell::Column::CleanupClaimedAt,
            Expr::value(OffsetDateTime::now_utc() - time::Duration::minutes(10)),
        )
        .filter(WinRmShell::Column::UserId.eq(who.user))
        .exec(db)
        .await
        .unwrap();
}

#[tokio::test]
async fn shells_are_usable_from_both_nodes_without_a_session_claim() {
    for engine in engines().await {
        let (a, b) = (
            DbState::new(engine.db.clone()),
            DbState::new(engine.db.clone()),
        );
        let who = owner();
        let session = Uuid::new_v4();
        open(&a, who, &guid(1), session).await;
        // the other node knows the shell, and takes it over for its session
        assert_eq!(
            b.prepare(who, Some(&guid(1))).await.unwrap().ownership,
            Ownership::Owner,
            "{}",
            engine.name
        );
        let second = Uuid::new_v4();
        b.persist(
            who,
            vec![ShellEffect::Attach {
                shell_id: guid(1),
                session_id: second,
                client_session_id: None,
            }],
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            a.claim_unclaimed(node(), session).await.unwrap().len(),
            0,
            "{}: the first session no longer holds it",
            engine.name
        );
        assert_eq!(a.claim_unclaimed(node(), second).await.unwrap().len(), 1);
        engine.finish().await;
    }
}

#[tokio::test]
async fn a_killed_sessions_shells_are_closed_by_exactly_one_node() {
    for engine in engines().await {
        let (a, b) = (
            DbState::new(engine.db.clone()),
            DbState::new(engine.db.clone()),
        );
        let who = owner();
        let ended = session_row(&engine.db, who, Some(Duration::from_secs(60))).await;
        let open_session = session_row(&engine.db, who, None).await;
        let fresh = session_row(&engine.db, who, Some(Duration::from_secs(2))).await;
        for n in 1..=12 {
            open(&a, who, &guid(n), ended).await;
        }
        open(&a, who, &guid(20), open_session).await;
        open(&a, who, &guid(21), fresh).await;
        open(&a, who, &guid(22), ended).await;
        a.persist(who, vec![ShellEffect::Detach { shell_id: guid(22) }])
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let seen = Seen::default();
        let ages = Ages::default();
        let (x, y) = tokio::join!(
            sweep(&a, &engine.db, node(), true, ages, &seen, Target::Exists),
            sweep(&b, &engine.db, node(), true, ages, &seen, Target::Exists),
        );
        let expected: Vec<_> = (1..=12).map(guid).collect();
        assert_eq!(seen.closed(), expected, "{}: each shell once", engine.name);
        assert_eq!(x + y, 12);
        assert_eq!(seen.reported.load(Ordering::SeqCst), 12);
        let subject = seen.subjects.lock().unwrap()[0].clone();
        assert_eq!(
            (subject.session_id, subject.username.as_str()),
            (ended, "alice")
        );
        // the open session, the one that ended a moment ago and the detached shell stay
        assert_eq!(rows_left(&engine.db, who).await, 3, "{}", engine.name);
        engine.finish().await;
    }
}

#[tokio::test]
async fn a_session_that_ended_a_moment_ago_is_left_to_its_own_node() {
    let engine = &engines().await[0];
    let state = DbState::new(engine.db.clone());
    let who = owner();
    let session = session_row(&engine.db, who, Some(Duration::from_secs(5))).await;
    open(&state, who, &guid(1), session).await;
    let seen = Seen::default();
    let ages = Ages::default();
    sweep(
        &state,
        &engine.db,
        node(),
        true,
        ages,
        &seen,
        Target::Exists,
    )
    .await;
    assert!(seen.closed().is_empty());
    assert_eq!(rows_left(&engine.db, who).await, 1);
}

#[tokio::test]
async fn nothing_is_closed_when_the_setting_for_kills_is_off() {
    let engine = &engines().await[0];
    let state = DbState::new(engine.db.clone());
    let who = owner();
    let session = session_row(&engine.db, who, Some(Duration::from_secs(60))).await;
    open(&state, who, &guid(1), session).await;
    let seen = Seen::default();
    sweep(
        &state,
        &engine.db,
        node(),
        false,
        NO_GRACE,
        &seen,
        Target::Exists,
    )
    .await;
    assert!(seen.closed().is_empty());
    assert_eq!(rows_left(&engine.db, who).await, 1);
}

#[tokio::test]
async fn the_shells_of_a_lost_node_are_closed_by_exactly_one_node() {
    for engine in engines().await {
        let states: Vec<_> = (0..3).map(|_| DbState::new(engine.db.clone())).collect();
        let who = owner();
        // the dead node left the claims of a session that the reaper ended
        let session = session_row(&engine.db, who, Some(Duration::from_secs(90))).await;
        for n in 1..=8 {
            open(&states[0], who, &guid(n), session).await;
        }
        let dead = node();
        states[0].claim_unclaimed(dead, session).await.unwrap();
        claim_long_ago(&engine.db, dead, who).await;
        let seen = Seen::default();
        // taking over needs no setting: the claim was made because it asked
        let (x, y, z) = tokio::join!(
            sweep(
                &states[0],
                &engine.db,
                node(),
                false,
                NO_GRACE,
                &seen,
                Target::Exists
            ),
            sweep(
                &states[1],
                &engine.db,
                node(),
                true,
                NO_GRACE,
                &seen,
                Target::Exists
            ),
            sweep(
                &states[2],
                &engine.db,
                node(),
                false,
                NO_GRACE,
                &seen,
                Target::Exists
            ),
        );
        let expected: Vec<_> = (1..=8).map(guid).collect();
        assert_eq!(seen.closed(), expected, "{}: each shell once", engine.name);
        assert_eq!(x + y + z, 8);
        assert_eq!(rows_left(&engine.db, who).await, 0);
        engine.finish().await;
    }
}

#[tokio::test]
async fn the_shells_of_an_ended_session_are_reported_as_from_a_lost_node() {
    let engine = &engines().await[0];
    let state = DbState::new(engine.db.clone());
    let who = owner();
    let session = session_row(&engine.db, who, Some(Duration::from_secs(60))).await;
    open(&state, who, &guid(1), session).await;
    let seen = Seen::default();
    sweep(
        &state,
        &engine.db,
        node(),
        true,
        Ages::default(),
        &seen,
        Target::Exists,
    )
    .await;
    assert_eq!(*seen.triggers.lock().unwrap(), [CleanupTrigger::NodeLost]);
    assert_eq!(CleanupTrigger::NodeLost.name(), "node_lost");
}

#[tokio::test]
async fn the_shells_of_a_deleted_user_are_reported_as_such() {
    let engine = &engines().await[0];
    let state = DbState::new(engine.db.clone());
    let who = owner();
    // the user's session is still open: only the deletion brings the shells here
    let session = session_row(&engine.db, who, None).await;
    open(&state, who, &guid(1), session).await;
    open(&state, who, &guid(2), session).await;
    state
        .persist(who, vec![ShellEffect::Detach { shell_id: guid(2) }])
        .await
        .unwrap();
    WinRmShell::owe_close(&engine.db, who.user).await.unwrap();
    let seen = Seen::default();
    // the setting for kills is off: the deletion closes the shells whatever it says
    sweep(
        &state,
        &engine.db,
        node(),
        false,
        Ages::default(),
        &seen,
        Target::Exists,
    )
    .await;
    assert_eq!(seen.closed(), [guid(1), guid(2)]);
    assert_eq!(
        *seen.triggers.lock().unwrap(),
        [CleanupTrigger::UserDeleted; 2]
    );
    assert_eq!(CleanupTrigger::UserDeleted.name(), "user_deleted");
}

#[tokio::test]
async fn the_takeover_of_a_claim_that_was_never_finished_is_reported_as_one() {
    let engine = &engines().await[0];
    let state = DbState::new(engine.db.clone());
    let who = owner();
    let session = session_row(&engine.db, who, Some(Duration::from_secs(90))).await;
    open(&state, who, &guid(1), session).await;
    let dead = node();
    state.claim_unclaimed(dead, session).await.unwrap();
    claim_long_ago(&engine.db, dead, who).await;
    let seen = Seen::default();
    sweep(
        &state,
        &engine.db,
        node(),
        true,
        NO_GRACE,
        &seen,
        Target::Exists,
    )
    .await;
    assert_eq!(*seen.triggers.lock().unwrap(), [CleanupTrigger::Takeover]);
    assert_eq!(CleanupTrigger::Takeover.name(), "takeover");
}

#[tokio::test]
async fn a_claim_that_is_still_young_is_left_alone() {
    let engine = &engines().await[0];
    let state = DbState::new(engine.db.clone());
    let who = owner();
    let session = session_row(&engine.db, who, Some(Duration::from_secs(90))).await;
    open(&state, who, &guid(1), session).await;
    state.claim_unclaimed(node(), session).await.unwrap();
    let seen = Seen::default();
    sweep(
        &state,
        &engine.db,
        node(),
        true,
        NO_GRACE,
        &seen,
        Target::Exists,
    )
    .await;
    assert!(seen.closed().is_empty());
    assert_eq!(rows_left(&engine.db, who).await, 1);
}

#[tokio::test]
async fn a_session_whose_row_is_gone_counts_as_ended() {
    let engine = &engines().await[0];
    let state = DbState::new(engine.db.clone());
    let who = owner();
    open(&state, who, &guid(1), Uuid::new_v4()).await;
    let seen = Seen::default();
    let ages = Ages::default();
    sweep(
        &state,
        &engine.db,
        node(),
        true,
        ages,
        &seen,
        Target::Exists,
    )
    .await;
    assert_eq!(seen.closed(), [guid(1)]);
    assert_eq!(rows_left(&engine.db, who).await, 0);
}

#[tokio::test]
async fn the_rows_of_a_target_that_is_gone_are_deleted_with_an_event() {
    let engine = &engines().await[0];
    let state = DbState::new(engine.db.clone());
    let who = owner();
    let session = session_row(&engine.db, who, Some(Duration::from_secs(60))).await;
    open(&state, who, &guid(1), session).await;
    open(&state, who, &guid(2), session).await;
    let seen = Seen::default();
    let ages = Ages::default();
    sweep(&state, &engine.db, node(), true, ages, &seen, Target::Gone).await;
    assert!(seen.closed().is_empty(), "nothing to close on");
    assert_eq!(seen.reported.load(Ordering::SeqCst), 2);
    assert_eq!(rows_left(&engine.db, who).await, 0);
}

#[tokio::test]
async fn expired_rows_are_deleted_and_live_ones_are_not() {
    for engine in engines().await {
        let state = DbState::new(engine.db.clone());
        let who = owner();
        open(&state, who, &guid(1), Uuid::new_v4()).await;
        open(&state, who, &guid(2), Uuid::new_v4()).await;
        WinRmShell::Entity::update_many()
            .col_expr(
                WinRmShell::Column::ExpiresAt,
                Expr::value(OffsetDateTime::now_utc() - time::Duration::hours(1)),
            )
            .filter(WinRmShell::Column::ShellId.eq(guid(1)))
            .exec(&engine.db)
            .await
            .unwrap();
        let cutoff = OffsetDateTime::now_utc() - time::Duration::seconds(20);
        assert_eq!(state.delete_expired(cutoff).await.unwrap(), 1);
        assert_eq!(rows_left(&engine.db, who).await, 1, "{}", engine.name);
        engine.finish().await;
    }
}

#[tokio::test]
async fn a_target_that_cannot_be_read_keeps_its_claims() {
    let engine = &engines().await[0];
    let state = DbState::new(engine.db.clone());
    let who = owner();
    let session = session_row(&engine.db, who, Some(Duration::from_secs(60))).await;
    open(&state, who, &guid(1), session).await;
    let seen = Seen::default();
    let ages = Ages::default();
    let closed = sweep(
        &state,
        &engine.db,
        node(),
        true,
        ages,
        &seen,
        Target::Unreadable,
    )
    .await;
    assert_eq!(closed, 0);
    assert_eq!(seen.reported.load(Ordering::SeqCst), 0, "no false event");
    // the row is still there, and claimed: a later pass takes it over
    let rows = WinRmShell::Entity::find().all(&engine.db).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].cleanup_claimed_at.is_some());
}

#[tokio::test]
async fn sessions_that_ended_are_listed_whatever_the_live_ones_are() {
    let engine = &engines().await[0];
    let state = DbState::new(engine.db.clone());
    let who = owner();
    // more live sessions with shells than the list may hold
    for n in 0..12 {
        let live = session_row(&engine.db, who, None).await;
        open(&state, who, &guid(100 + n), live).await;
    }
    let mut ended = Vec::new();
    for n in 0..3 {
        let session = session_row(&engine.db, who, Some(Duration::from_secs(60))).await;
        open(&state, who, &guid(n), session).await;
        ended.push(session);
    }
    let cutoff = OffsetDateTime::now_utc() - time::Duration::seconds(10);
    let mut listed = state.ended_sessions_with_shells(cutoff, 5).await.unwrap();
    listed.sort();
    ended.sort();
    assert_eq!(listed, ended);
    // in order, so that a limit takes from the front
    let first = state.ended_sessions_with_shells(cutoff, 2).await.unwrap();
    assert_eq!(first, ended[..2]);
}

#[tokio::test]
async fn the_shells_of_a_deleted_user_are_closed_detached_ones_too() {
    for engine in engines().await {
        let state = DbState::new(engine.db.clone());
        let who = owner();
        let session = session_row(&engine.db, who, Some(Duration::from_secs(60))).await;
        open(&state, who, &guid(1), session).await;
        open(&state, who, &guid(2), session).await;
        open(&state, who, &guid(3), session).await;
        state
            .persist(who, vec![ShellEffect::Detach { shell_id: guid(2) }])
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        // a cleanup that is under way keeps its claim
        let busy = node();
        WinRmShell::Entity::update_many()
            .col_expr(WinRmShell::Column::CleanupNodeId, Expr::value(busy))
            .col_expr(
                WinRmShell::Column::CleanupClaimedAt,
                Expr::value(OffsetDateTime::now_utc()),
            )
            .filter(WinRmShell::Column::ShellId.eq(guid(3)))
            .exec(&engine.db)
            .await
            .unwrap();
        assert_eq!(
            WinRmShell::owe_close(&engine.db, who.user).await.unwrap(),
            2
        );
        // the user's sessions no longer know the shells (a node that has not
        // cached them says so at once, the others within the cache time)
        let elsewhere = DbState::new(engine.db.clone());
        assert_eq!(
            elsewhere
                .prepare(who, Some(&guid(2)))
                .await
                .unwrap()
                .ownership,
            Ownership::Unknown,
            "{}",
            engine.name
        );
        // whatever the setting says, the next pass closes them
        let seen = Seen::default();
        let ages = Ages::default();
        sweep(
            &state,
            &engine.db,
            node(),
            false,
            ages,
            &seen,
            Target::Exists,
        )
        .await;
        assert_eq!(seen.closed(), [guid(1), guid(2)], "{}", engine.name);
        assert_eq!(rows_left(&engine.db, who).await, 1);
        engine.finish().await;
    }
}

#[tokio::test]
async fn an_unfinished_claim_is_taken_over_even_when_its_row_names_no_session() {
    let engine = &engines().await[0];
    let state = DbState::new(engine.db.clone());
    let who = owner();
    let session = session_row(&engine.db, who, None).await;
    open(&state, who, &guid(1), session).await;
    WinRmShell::Entity::update_many()
        .col_expr(
            WinRmShell::Column::LastSessionId,
            Expr::value(Option::<UserSessionId>::None),
        )
        .exec(&engine.db)
        .await
        .unwrap();
    claim_long_ago(&engine.db, node(), who).await;
    let seen = Seen::default();
    sweep(
        &state,
        &engine.db,
        node(),
        true,
        NO_GRACE,
        &seen,
        Target::Exists,
    )
    .await;
    assert_eq!(seen.closed(), [guid(1)]);
    assert_eq!(rows_left(&engine.db, who).await, 0);
}

/// A sweep whose closes end as `outcome`, and what it reported.
async fn sweep_as(
    state: &DbState,
    db: &DatabaseConnection,
    node: NodeId,
    ages: Ages,
    outcome: &CleanupOutcome,
    reported: &Mutex<Vec<&'static str>>,
) {
    let slots = Semaphore::new(4);
    sweep_ended_sessions(
        state,
        db,
        node,
        &slots,
        &policy(false),
        ages,
        |template| async move { Resolved::Found(template, ()) },
        |(), shells, _| async move { vec![outcome.clone(); shells.len()] },
        |_, _, _, outcome| reported.lock().unwrap().push(outcome.name()),
    )
    .await;
}

fn retrying() -> crate::shell_store::Timings {
    crate::shell_store::Timings {
        retry_pause: Duration::ZERO,
        ..crate::shell_store::Timings::default()
    }
}

#[tokio::test]
async fn a_close_that_fails_keeps_the_row_and_is_given_up_after_the_tries() {
    for engine in engines().await {
        let state = DbState::with_timings(engine.db.clone(), retrying());
        let who = owner();
        let session = session_row(&engine.db, who, Some(Duration::from_secs(60))).await;
        open(&state, who, &guid(1), session).await;
        open(&state, who, &guid(2), session).await;
        // the user is deleted while the target does not answer
        assert_eq!(
            WinRmShell::owe_close(&engine.db, who.user).await.unwrap(),
            2
        );
        let down = CleanupOutcome::Failed("the target answered 500".into());
        let reported = Mutex::new(Vec::new());
        let me = node();
        for attempt in 1..crate::cleanup::CLOSE_ATTEMPTS {
            sweep_as(&state, &engine.db, me, Ages::default(), &down, &reported).await;
            assert_eq!(
                rows_left(&engine.db, who).await,
                2,
                "{}: try {attempt} keeps the rows",
                engine.name
            );
            assert!(reported.lock().unwrap().is_empty(), "{}", engine.name);
        }
        // the target is still down: the last try gives the shells up and says so
        sweep_as(&state, &engine.db, me, Ages::default(), &down, &reported).await;
        assert_eq!(rows_left(&engine.db, who).await, 0, "{}", engine.name);
        assert_eq!(*reported.lock().unwrap(), ["abandoned", "abandoned"]);
        engine.finish().await;
    }
}

/// A target that is down, hung or never asked says nothing about the shell: it
/// may still be running there, so its row is never given up for it.
#[tokio::test]
async fn a_target_that_does_not_answer_never_uses_up_the_tries() {
    for engine in engines().await {
        let state = DbState::with_timings(engine.db.clone(), retrying());
        let who = owner();
        let session = session_row(&engine.db, who, Some(Duration::from_secs(60))).await;
        open(&state, who, &guid(1), session).await;
        assert_eq!(
            WinRmShell::owe_close(&engine.db, who.user).await.unwrap(),
            1
        );
        let reported = Mutex::new(Vec::new());
        let me = node();
        let silent = [
            CleanupOutcome::Timeout,
            CleanupOutcome::Unreached,
            CleanupOutcome::NotAsked("connection refused".into()),
        ];
        for pass in 0..3 * crate::cleanup::CLOSE_ATTEMPTS as usize {
            let outcome = &silent[pass % silent.len()];
            sweep_as(&state, &engine.db, me, Ages::default(), outcome, &reported).await;
            assert_eq!(
                rows_left(&engine.db, who).await,
                1,
                "{}: pass {pass} keeps the row",
                engine.name
            );
        }
        assert!(reported.lock().unwrap().is_empty(), "{}", engine.name);
        // the target comes back: the shell is closed and reported
        sweep_as(&state, &engine.db, me, Ages::default(), &OK, &reported).await;
        assert_eq!(rows_left(&engine.db, who).await, 0, "{}", engine.name);
        assert_eq!(*reported.lock().unwrap(), ["ok"]);
        engine.finish().await;
    }
}

/// Of one session's shells the ones that were tried go first, so that a shell that
/// never answers cannot keep the others from being reached.
#[tokio::test]
async fn shells_never_tried_are_closed_before_the_ones_that_failed() {
    let engine = &engines().await[0];
    let state = DbState::with_timings(engine.db.clone(), retrying());
    let who = owner();
    let session = session_row(&engine.db, who, Some(Duration::from_secs(60))).await;
    open(&state, who, &guid(1), session).await;
    open(&state, who, &guid(2), session).await;
    let me = node();
    let slots = Semaphore::new(4);
    let order = Mutex::new(Vec::new());
    // the first pass reaches only the shell it is told to fail
    for pass in 0..2 {
        sweep_ended_sessions(
            &state,
            &engine.db,
            me,
            &slots,
            &policy(true),
            NO_GRACE,
            |template| async move { Resolved::Found(template, ()) },
            |(), shells, _| {
                let order = &order;
                async move {
                    order.lock().unwrap().push(
                        shells
                            .iter()
                            .map(|s| s.shell_id.clone())
                            .collect::<Vec<_>>(),
                    );
                    shells
                        .iter()
                        .enumerate()
                        .map(|(n, _)| {
                            if pass == 0 && n == 0 {
                                CleanupOutcome::Timeout
                            } else if pass == 0 {
                                CleanupOutcome::Unreached
                            } else {
                                OK
                            }
                        })
                        .collect()
                }
            },
            |_, _, _, _| {},
        )
        .await;
        // the claims are old enough for the second pass to take them over
        claim_long_ago(&engine.db, me, who).await;
    }
    let order = order.lock().unwrap();
    assert_eq!(order.len(), 2);
    let tried_first = &order[0][0];
    assert_eq!(
        order[1].last(),
        Some(tried_first),
        "the shell that timed out goes last: {order:?}"
    );
}

#[tokio::test]
async fn a_shell_that_the_target_closes_on_a_later_try_is_reported_closed() {
    for engine in engines().await {
        let state = DbState::with_timings(engine.db.clone(), retrying());
        let who = owner();
        let session = session_row(&engine.db, who, Some(Duration::from_secs(60))).await;
        open(&state, who, &guid(1), session).await;
        assert_eq!(
            WinRmShell::owe_close(&engine.db, who.user).await.unwrap(),
            1
        );
        let reported = Mutex::new(Vec::new());
        let me = node();
        sweep_as(
            &state,
            &engine.db,
            me,
            Ages::default(),
            &CleanupOutcome::Unreached,
            &reported,
        )
        .await;
        assert_eq!(rows_left(&engine.db, who).await, 1, "{}", engine.name);
        // the row is owed again, so the later close is a deletion by the user's deletion
        sweep_as(&state, &engine.db, node(), Ages::default(), &OK, &reported).await;
        assert_eq!(rows_left(&engine.db, who).await, 0, "{}", engine.name);
        assert_eq!(*reported.lock().unwrap(), ["ok"]);
        engine.finish().await;
    }
}

/// What a pass finds is claimed at once: the claim of a session does not wait for the closes
/// of the sessions before it, so that the refusal a client meets after a kill ends as soon as
/// any sweeper has the rows. (The claims are renewed while a group waits for its turn.)
#[tokio::test]
async fn a_pass_claims_every_session_it_lists_before_it_closes_any() {
    let engine = &engines().await[0];
    let state = DbState::new(engine.db.clone());
    let (first, second) = (owner(), owner());
    let a = session_row(&engine.db, first, Some(Duration::from_secs(60))).await;
    let b = session_row(&engine.db, second, Some(Duration::from_secs(60))).await;
    open(&state, first, &guid(1), a).await;
    open(&state, second, &guid(2), b).await;
    let claimed_during = Mutex::new(Vec::new());
    let slots = Semaphore::new(1);
    let db = &engine.db;
    sweep_ended_sessions(
        &state,
        db,
        node(),
        &slots,
        &policy(true),
        NO_GRACE,
        |template| async move { Resolved::Found(template, ()) },
        |(), shells, _| {
            let claimed_during = &claimed_during;
            async move {
                let claimed = WinRmShell::Entity::find()
                    .filter(WinRmShell::Column::CleanupClaimedAt.is_not_null())
                    .count(db)
                    .await
                    .unwrap();
                claimed_during.lock().unwrap().push(claimed);
                vec![OK; shells.len()]
            }
        },
        |_, _, _, _| {},
    )
    .await;
    // the second session was claimed before the first one was closed, with one slot only
    let claimed = claimed_during.lock().unwrap();
    assert_eq!(claimed.len(), 2);
    assert_eq!(claimed[0], 2);
}

/// A target that hangs holds up the sessions of its own shells and nobody else's: the close of
/// the other target is done while the first is still waiting on its target.
#[tokio::test]
async fn a_hung_target_does_not_hold_up_the_sessions_of_other_targets() {
    let engine = &engines().await[0];
    let state = DbState::new(engine.db.clone());
    let (hung, healthy) = (owner(), owner());
    let a = session_row(&engine.db, hung, Some(Duration::from_secs(60))).await;
    let b = session_row(&engine.db, healthy, Some(Duration::from_secs(60))).await;
    // the hung target's session sorts first, so a serial pass would meet it first
    let (a, b) = if a < b { (a, b) } else { (b, a) };
    open(&state, hung, &guid(1), a).await;
    open(&state, healthy, &guid(2), b).await;
    let released = tokio::sync::Notify::new();
    let slots = Semaphore::new(4);
    let hung_target = hung.target;
    let policy = policy(true);
    let swept = sweep_ended_sessions(
        &state,
        &engine.db,
        node(),
        &slots,
        &policy,
        NO_GRACE,
        |template| async move { Resolved::Found(template, ()) },
        |(), shells, _| {
            let released = &released;
            async move {
                if shells[0].target == hung_target {
                    // waits until the healthy target has been closed
                    released.notified().await;
                } else {
                    released.notify_one();
                }
                vec![OK; shells.len()]
            }
        },
        |_, _, _, _| {},
    );
    let swept = tokio::time::timeout(Duration::from_secs(30), swept)
        .await
        .expect("the healthy target was closed while the hung one waited");
    assert_eq!(swept, 2);
    assert_eq!(rows_left(&engine.db, hung).await, 0);
    assert_eq!(rows_left(&engine.db, healthy).await, 0);
}

/// Two sessions of one target are closed one after the other (a target that is slow is not
/// asked twice at once), and a session of another target is not queued behind them.
#[tokio::test]
async fn the_sessions_of_one_target_are_closed_one_at_a_time() {
    let engine = &engines().await[0];
    let state = DbState::new(engine.db.clone());
    let (shared, other) = (owner(), owner());
    let a1 = session_row(&engine.db, shared, Some(Duration::from_secs(60))).await;
    let a2 = session_row(&engine.db, shared, Some(Duration::from_secs(60))).await;
    open(&state, shared, &guid(1), a1).await;
    open(&state, shared, &guid(2), a2).await;
    open(
        &state,
        other,
        &guid(3),
        session_row(&engine.db, other, Some(Duration::from_secs(60))).await,
    )
    .await;
    let closing = AtomicUsize::new(0);
    let most_at_once = AtomicUsize::new(0);
    let slots = Semaphore::new(4);
    sweep_ended_sessions(
        &state,
        &engine.db,
        node(),
        &slots,
        &policy(true),
        NO_GRACE,
        |template| async move { Resolved::Found(template, ()) },
        |(), shells, _| {
            let (closing, most_at_once) = (&closing, &most_at_once);
            async move {
                if shells[0].target == shared.target {
                    let now = closing.fetch_add(1, Ordering::SeqCst) + 1;
                    most_at_once.fetch_max(now, Ordering::SeqCst);
                    // lets the other session of the target try to start
                    for _ in 0..20 {
                        tokio::task::yield_now().await;
                    }
                    closing.fetch_sub(1, Ordering::SeqCst);
                }
                vec![OK; shells.len()]
            }
        },
        |_, _, _, _| {},
    )
    .await;
    assert_eq!(most_at_once.load(Ordering::SeqCst), 1);
    assert_eq!(rows_left(&engine.db, shared).await, 0);
    assert_eq!(rows_left(&engine.db, other).await, 0);
}

#[test]
fn a_target_without_a_row_is_gone_and_one_that_cannot_be_read_is_not() {
    let id = TargetId(Uuid::new_v4());
    assert!(matches!(missing::<()>(id, Ok(false)), Resolved::Gone));
    // the row is there and the configuration skipped it: its shells are kept
    assert!(matches!(missing::<()>(id, Ok(true)), Resolved::Unreadable));
    assert!(matches!(
        missing::<()>(id, Err(sea_orm::DbErr::Custom("down".into()))),
        Resolved::Unreadable
    ));
}

// ---- shells that only a credential in memory could close ----

const IMPOSSIBLE: &str = "cleanup impossible: credential gone";

async fn need_credential(db: &DatabaseConnection, who: ShellOwner) {
    WinRmShell::Entity::update_many()
        .col_expr(WinRmShell::Column::NeedsCredential, Expr::value(true))
        .filter(WinRmShell::Column::UserId.eq(who.user))
        .exec(db)
        .await
        .unwrap();
}

fn impossible(seen: &Seen) -> Vec<String> {
    let mut shells: Vec<_> = seen
        .outcomes
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, outcome, detail)| {
            *outcome == "impossible" && detail.as_deref() == Some(IMPOSSIBLE)
        })
        .map(|(shell, _, _)| shell.clone())
        .collect();
    shells.sort();
    shells
}

#[tokio::test]
async fn shells_that_need_a_credential_are_reported_once_and_dropped_without_a_connection() {
    for engine in engines().await {
        let state = DbState::new(engine.db.clone());
        let who = owner();
        // the session ended long ago, so the node that held the credential had its time
        let session = session_row(&engine.db, who, Some(Duration::from_secs(600))).await;
        for n in 1..=3 {
            open(&state, who, &guid(n), session).await;
        }
        need_credential(&engine.db, who).await;
        let seen = Seen::default();
        // the setting for kills is off: nothing could be closed anyway
        let closed = sweep(
            &state,
            &engine.db,
            node(),
            false,
            Ages::default(),
            &seen,
            Target::Exists,
        )
        .await;
        assert_eq!(closed, 3, "{}", engine.name);
        assert!(seen.closed().is_empty(), "{}: no connection", engine.name);
        assert_eq!(impossible(&seen), [guid(1), guid(2), guid(3)]);
        assert_eq!(seen.outcomes.lock().unwrap().len(), 3, "once per shell");
        assert_eq!(rows_left(&engine.db, who).await, 0, "{}", engine.name);
        // nothing is left for the next pass
        let again = Seen::default();
        sweep(
            &state,
            &engine.db,
            node(),
            true,
            Ages::default(),
            &again,
            Target::Exists,
        )
        .await;
        assert!(again.outcomes.lock().unwrap().is_empty());
        engine.finish().await;
    }
}

#[tokio::test]
async fn the_node_that_holds_the_credential_has_its_time_first() {
    let engine = &engines().await[0];
    let state = DbState::new(engine.db.clone());
    let who = owner();
    // ended after the grace but within the time its cleanup may take
    let recent = session_row(&engine.db, who, Some(Duration::from_secs(30))).await;
    open(&state, who, &guid(1), recent).await;
    need_credential(&engine.db, who).await;
    let seen = Seen::default();
    sweep(
        &state,
        &engine.db,
        node(),
        true,
        Ages::default(),
        &seen,
        Target::Exists,
    )
    .await;
    assert!(seen.outcomes.lock().unwrap().is_empty());
    assert_eq!(rows_left(&engine.db, who).await, 1);
    // a shell that needs nothing of the kind is taken after the grace as before
    let other = owner();
    let ended = session_row(&engine.db, other, Some(Duration::from_secs(30))).await;
    open(&state, other, &guid(2), ended).await;
    sweep(
        &state,
        &engine.db,
        node(),
        true,
        Ages::default(),
        &seen,
        Target::Exists,
    )
    .await;
    assert_eq!(seen.closed(), [guid(2)]);
}

#[tokio::test]
async fn a_target_that_asks_for_the_account_has_no_connection_made_for_its_shells() {
    let engine = &engines().await[0];
    let state = DbState::new(engine.db.clone());
    // rows written before the target was switched to ask at connect carry no mark
    let who = owner();
    let session = session_row(&engine.db, who, Some(Duration::from_secs(600))).await;
    open(&state, who, &guid(1), session).await;
    let seen = Seen::default();
    sweep(
        &state,
        &engine.db,
        node(),
        true,
        Ages::default(),
        &seen,
        Target::Asks,
    )
    .await;
    assert!(seen.closed().is_empty());
    assert_eq!(impossible(&seen), [guid(1)]);
    assert_eq!(rows_left(&engine.db, who).await, 0);
}

#[tokio::test]
async fn the_shells_of_a_deleted_user_of_an_ask_target_are_reported_as_impossible() {
    let engine = &engines().await[0];
    let state = DbState::new(engine.db.clone());
    let who = owner();
    let session = session_row(&engine.db, who, None).await;
    open(&state, who, &guid(1), session).await;
    need_credential(&engine.db, who).await;
    WinRmShell::owe_close(&engine.db, who.user).await.unwrap();
    let seen = Seen::default();
    sweep(
        &state,
        &engine.db,
        node(),
        false,
        Ages::default(),
        &seen,
        Target::Exists,
    )
    .await;
    assert!(seen.closed().is_empty());
    assert_eq!(impossible(&seen), [guid(1)]);
    assert_eq!(
        *seen.triggers.lock().unwrap(),
        [CleanupTrigger::UserDeleted]
    );
    assert_eq!(rows_left(&engine.db, who).await, 0);
}

#[tokio::test]
async fn a_takeover_of_a_claim_on_such_a_shell_reports_it_too() {
    let engine = &engines().await[0];
    let state = DbState::new(engine.db.clone());
    let who = owner();
    let session = session_row(&engine.db, who, Some(Duration::from_secs(600))).await;
    open(&state, who, &guid(1), session).await;
    need_credential(&engine.db, who).await;
    // the node that was cleaning up died with its credential
    let dead = node();
    state.claim_unclaimed(dead, session).await.unwrap();
    claim_long_ago(&engine.db, dead, who).await;
    let seen = Seen::default();
    sweep(
        &state,
        &engine.db,
        node(),
        true,
        NO_GRACE,
        &seen,
        Target::Exists,
    )
    .await;
    assert!(seen.closed().is_empty());
    assert_eq!(impossible(&seen), [guid(1)]);
    assert_eq!(*seen.triggers.lock().unwrap(), [CleanupTrigger::Takeover]);
    assert_eq!(rows_left(&engine.db, who).await, 0);
}

#[tokio::test]
async fn a_mixed_group_closes_what_can_be_closed_and_reports_the_rest() {
    let engine = &engines().await[0];
    let state = DbState::new(engine.db.clone());
    let who = owner();
    let session = session_row(&engine.db, who, Some(Duration::from_secs(600))).await;
    for n in 1..=3 {
        open(&state, who, &guid(n), session).await;
    }
    WinRmShell::Entity::update_many()
        .col_expr(WinRmShell::Column::NeedsCredential, Expr::value(true))
        .filter(WinRmShell::Column::ShellId.eq(guid(2)))
        .exec(&engine.db)
        .await
        .unwrap();
    let seen = Seen::default();
    sweep(
        &state,
        &engine.db,
        node(),
        true,
        Ages::default(),
        &seen,
        Target::Exists,
    )
    .await;
    assert_eq!(seen.closed(), [guid(1), guid(3)]);
    assert_eq!(impossible(&seen), [guid(2)]);
    assert_eq!(rows_left(&engine.db, who).await, 0);
}

#[tokio::test]
async fn an_unreadable_target_keeps_the_claims_of_shells_that_need_a_credential() {
    let engine = &engines().await[0];
    let state = DbState::new(engine.db.clone());
    let who = owner();
    let session = session_row(&engine.db, who, Some(Duration::from_secs(600))).await;
    open(&state, who, &guid(1), session).await;
    need_credential(&engine.db, who).await;
    let seen = Seen::default();
    sweep(
        &state,
        &engine.db,
        node(),
        true,
        Ages::default(),
        &seen,
        Target::Unreadable,
    )
    .await;
    // as for any other row of a target that cannot be read: nothing is decided yet
    assert!(seen.outcomes.lock().unwrap().is_empty());
    assert_eq!(rows_left(&engine.db, who).await, 1);
}
