//! Claims, presence and the end of a session against real databases (SQLite
//! always, PostgreSQL and MySQL when configured: see `shell_store::testing`).

use std::sync::Arc;
use std::time::Duration;

use sea_orm::sea_query::Expr;
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter, Set};
use tokio::sync::Barrier;
use uuid::Uuid;
use warpgate_db_entities::{Parameters, WinRmShell};

use super::*;
use crate::shell_store::testing::{Engine, engines};
use crate::state::{ShellEffect, ShellOwner, StatePort};

const PS: &str = "http://schemas.microsoft.com/powershell/Microsoft.PowerShell";

fn user() -> UserId {
    UserId(Uuid::new_v4())
}

fn key_of(user_id: UserId) -> CorrelationKey {
    CorrelationKey {
        user_id,
        target_id: TargetId(Uuid::new_v4()),
        ip: IpAddr::from([10, 0, 0, 1]),
        credential: TransportCredential::Password,
    }
}

fn node() -> NodeId {
    NodeId(Uuid::new_v4())
}

fn link(engine: &Engine, node: NodeId) -> ClusterLink {
    ClusterLink::new(engine.db.clone(), node, DbState::new(engine.db.clone()))
}

fn ago(age: Duration) -> OffsetDateTime {
    OffsetDateTime::now_utc() - age
}

/// A user session row, ended `ended_ago` ago (or still open).
async fn session_row(
    db: &DatabaseConnection,
    user_id: Option<UserId>,
    ended_ago: Option<Duration>,
) -> UserSessionId {
    let id = UserSessionId(Uuid::new_v4());
    UserSession::ActiveModel {
        id: Set(id),
        username: Set(Some("alice".into())),
        user_id: Set(user_id),
        remote_address: Set("127.0.0.1".into()),
        started: Set(ago(Duration::from_hours(1))),
        ended: Set(ended_ago.map(ago)),
        protocol: Set("WinRM".into()),
        node_id: Set(None),
        auth_state_node_id: Set(None),
    }
    .insert(db)
    .await
    .unwrap();
    id
}

async fn claimant(db: &DatabaseConnection, key: &CorrelationKey) -> Option<UserSessionId> {
    WinRmSession::Entity::find_by_id(claim_key(key))
        .one(db)
        .await
        .unwrap()
        .map(|row| row.user_session_id)
}

async fn presence_of(db: &DatabaseConnection, session: UserSessionId) -> Vec<NodeId> {
    WinRmSessionPresence::Entity::find()
        .filter(WinRmSessionPresence::Column::UserSessionId.eq(session))
        .all(db)
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.node_id)
        .collect()
}

async fn present(db: &DatabaseConnection, session: UserSessionId, node: NodeId, age: Duration) {
    WinRmSessionPresence::touch(db, session, node, ago(age))
        .await
        .unwrap();
}

/// A claim row written directly, as another node would have
async fn claim_row(
    db: &DatabaseConnection,
    key: &CorrelationKey,
    session: UserSessionId,
    age: Duration,
) {
    WinRmSession::ActiveModel {
        key: Set(claim_key(key)),
        user_session_id: Set(session),
        created: Set(ago(age)),
        target_session_id: Set(None),
    }
    .insert(db)
    .await
    .unwrap();
}

async fn set_cleanup_on_expiry(db: &DatabaseConnection, on: bool) {
    Parameters::Entity::update_many()
        .col_expr(
            Parameters::Column::WinrmCleanupShellsOnExpiry,
            Expr::value(on),
        )
        .exec(db)
        .await
        .unwrap();
}

/// An open shell last used by `session`
async fn shell(state: &DbState, who: ShellOwner, id: &str, session: UserSessionId) {
    state
        .persist(
            who,
            vec![ShellEffect::Register {
                shell_id: id.into(),
                resource_uri: Some(PS.into()),
                client_session_id: Some("uuid:client".into()),
                session: Some(session.0),
            }],
        )
        .await
        .unwrap();
}

/// An entry as `correlate` makes one, for the session `session`
fn entry(
    correlator: &mut RequestCorrelator,
    key: &CorrelationKey,
    session: UserSessionId,
    owner: bool,
    age: Duration,
) -> Entry {
    let closed = CancellationToken::new();
    Entry {
        key: key.clone(),
        session,
        owner,
        handle: Arc::new(()),
        created: Instant::now().checked_sub(age).unwrap(),
        slot: Arc::new(Mutex::new(Authorization::Denied)),
        closed: closed.clone(),
        end: SessionEnd::new(closed),
        connections: Arc::default(),
        user_connections: correlator.user_counter(key.user_id),
        last_active: Arc::new(StdMutex::new(Instant::now())),
        ending: Arc::default(),
        settling: false,
        gone: false,
        quiet_since: None,
        watcher_stop: CancellationToken::new().drop_guard(),
        released: CancellationToken::new(),
    }
}

fn idle_for(entry: &Entry, grace: Duration) {
    *entry.last_active.lock().unwrap() = Instant::now().checked_sub(grace).unwrap();
}

#[tokio::test]
async fn sixteen_claimers_have_one_winner() {
    for engine in engines().await {
        let user_id = user();
        let key = key_of(user_id);
        let link = Arc::new(link(&engine, node()));
        let mut sessions = vec![];
        for _ in 0..16 {
            sessions.push(session_row(&engine.db, Some(user_id), None).await);
        }
        let barrier = Arc::new(Barrier::new(16));
        let tasks: Vec<_> = sessions
            .iter()
            .map(|session| {
                let (link, key, barrier, session) =
                    (link.clone(), key.clone(), barrier.clone(), *session);
                tokio::spawn(async move {
                    barrier.wait().await;
                    link.claim(&key, session, Duration::from_hours(12)).await
                })
            })
            .collect();
        let mut winners = vec![];
        for (task, session) in tasks.into_iter().zip(&sessions) {
            match task.await.unwrap() {
                Ok(Claimed::Held) => winners.push(*session),
                Ok(Claimed::Foreign) => {}
                other => panic!("{}: {other:?}", engine.name),
            }
        }
        assert_eq!(winners.len(), 1, "{}", engine.name);
        assert_eq!(claimant(&engine.db, &key).await, Some(winners[0]));
        engine.finish().await;
    }
}

#[tokio::test]
async fn a_claim_that_cannot_be_joined_is_replaced_and_a_kill_is_remembered() {
    for engine in engines().await {
        let name = engine.name;
        let user_id = user();
        let max_age = Duration::from_hours(12);
        let link = link(&engine, node());
        let db = &engine.db;

        // a live claim of another session belongs to its node
        let key = key_of(user_id);
        let other = session_row(db, Some(user_id), None).await;
        claim_row(db, &key, other, Duration::from_mins(5)).await;
        let mine = session_row(db, Some(user_id), None).await;
        assert_eq!(link.claim(&key, mine, max_age).await, Ok(Claimed::Foreign));
        assert_eq!(claimant(db, &key).await, Some(other), "{name}");

        // past the maximum age it is replaced, and only the stale one
        claim_row_aged(db, &key, other, max_age + Duration::from_mins(1)).await;
        assert_eq!(link.claim(&key, mine, max_age).await, Ok(Claimed::Held));
        assert_eq!(claimant(db, &key).await, Some(mine), "{name}");
        // the winner's own claim is not replaced by a second try
        assert_eq!(link.claim(&key, mine, max_age).await, Ok(Claimed::Held));

        // ended from outside a moment ago: the login is refused
        let key = key_of(user_id);
        let killed = session_row(db, Some(user_id), Some(Duration::from_secs(5))).await;
        claim_row(db, &key, killed, Duration::from_mins(5)).await;
        assert_eq!(
            link.claim(&key, mine, max_age).await,
            Err(ClaimFailure::Killed),
            "{name}"
        );
        assert_eq!(claimant(db, &key).await, Some(killed));
        // and after the kill window it is replaced
        let key = key_of(user_id);
        let long_ago = session_row(
            db,
            Some(user_id),
            Some(KILL_WINDOW + Duration::from_secs(5)),
        )
        .await;
        claim_row(db, &key, long_ago, Duration::from_mins(5)).await;
        assert_eq!(link.claim(&key, mine, max_age).await, Ok(Claimed::Held));

        // abandoned (no parent row) and somebody else's session are replaced
        let key = key_of(user_id);
        claim_row(db, &key, UserSessionId(Uuid::new_v4()), Duration::ZERO).await;
        assert_eq!(link.claim(&key, mine, max_age).await, Ok(Claimed::Held));
        let key = key_of(user_id);
        let strangers = session_row(db, Some(user()), None).await;
        claim_row(db, &key, strangers, Duration::ZERO).await;
        assert_eq!(link.claim(&key, mine, max_age).await, Ok(Claimed::Held));
        engine.finish().await;
    }
}

/// `claim_row` for a claim that exists already: aged in place
async fn claim_row_aged(
    db: &DatabaseConnection,
    key: &CorrelationKey,
    session: UserSessionId,
    age: Duration,
) {
    WinRmSession::Entity::update_many()
        .col_expr(WinRmSession::Column::Created, Expr::value(ago(age)))
        .filter(WinRmSession::Column::Key.eq(claim_key(key)))
        .filter(WinRmSession::Column::UserSessionId.eq(session))
        .exec(db)
        .await
        .unwrap();
}

/// An ended session that owes a shell, with the claim of `key`
async fn ended_with_shell(
    engine: &Engine,
    link: &ClusterLink,
    user_id: UserId,
    key: &CorrelationKey,
    ended_ago: Duration,
    shell_id: &str,
) -> UserSessionId {
    let session = session_row(&engine.db, Some(user_id), Some(ended_ago)).await;
    claim_row(&engine.db, key, session, Duration::from_mins(5)).await;
    shell(
        &link.rows,
        ShellOwner {
            user: user_id,
            target: key.target_id,
        },
        shell_id,
        session,
    )
    .await;
    session
}

#[tokio::test]
async fn the_sweep_deletes_the_claims_of_ended_sessions_only() {
    for engine in engines().await {
        let name = engine.name;
        let db = &engine.db;
        let link = link(&engine, node());
        let user_id = user();
        let (open, aged, recent, long, gone, owing, owing_old, claimed) = (
            key_of(user_id),
            key_of(user_id),
            key_of(user_id),
            key_of(user_id),
            key_of(user_id),
            key_of(user_id),
            key_of(user_id),
            key_of(user_id),
        );
        let s_open = session_row(db, Some(user_id), None).await;
        claim_row(db, &open, s_open, Duration::from_mins(5)).await;
        // a session past its maximum age keeps running, and keeps its claim:
        // the refusal of a kill or of a lost node is read from it
        let s_aged = session_row(db, Some(user_id), None).await;
        claim_row(db, &aged, s_aged, Duration::from_hours(13)).await;
        let s_recent = session_row(db, Some(user_id), Some(Duration::from_secs(5))).await;
        claim_row(db, &recent, s_recent, Duration::from_mins(5)).await;
        let s_long = session_row(db, Some(user_id), Some(Duration::from_mins(5))).await;
        claim_row(db, &long, s_long, Duration::from_mins(5)).await;
        claim_row(db, &gone, UserSessionId(Uuid::new_v4()), Duration::ZERO).await;
        // ended after the window with a shell nobody has claimed: held up
        let long_ago = KILL_WINDOW + Duration::from_secs(30);
        ended_with_shell(
            &engine,
            &link,
            user_id,
            &owing,
            long_ago,
            "AAAAAAAA-0000-4000-8000-000000000001",
        )
        .await;
        // the same, past the hold: deleted
        ended_with_shell(
            &engine,
            &link,
            user_id,
            &owing_old,
            KILL_HOLD + Duration::from_secs(30),
            "AAAAAAAA-0000-4000-8000-000000000002",
        )
        .await;
        // its shell was claimed: deleted
        let s_claimed = ended_with_shell(
            &engine,
            &link,
            user_id,
            &claimed,
            long_ago,
            "AAAAAAAA-0000-4000-8000-000000000003",
        )
        .await;
        link.rows
            .claim_unclaimed(node(), s_claimed.0)
            .await
            .unwrap();

        let deleted = WinRmSession::sweep(db, ago(KILL_WINDOW), ago(KILL_HOLD))
            .await
            .unwrap();
        assert_eq!(deleted, 4, "{name}");
        for key in [&open, &aged, &recent, &owing] {
            assert!(claimant(db, key).await.is_some(), "{name}");
        }
        for key in [&long, &gone, &owing_old, &claimed] {
            assert!(claimant(db, key).await.is_none(), "{name}");
        }
        engine.finish().await;
    }
}

#[tokio::test]
async fn a_session_ended_from_outside_is_refused_while_its_shells_are_owed() {
    for engine in engines().await {
        let name = engine.name;
        let db = &engine.db;
        let link = link(&engine, node());
        let max_age = Duration::from_hours(12);
        let user_id = user();
        let mine = session_row(db, Some(user_id), None).await;

        // the window is over, but nobody has claimed the shells yet: a
        // returning client would take them into its new session
        let key = key_of(user_id);
        let killed = ended_with_shell(
            &engine,
            &link,
            user_id,
            &key,
            KILL_WINDOW + Duration::from_secs(30),
            "AAAAAAAA-0000-4000-8000-000000000001",
        )
        .await;
        assert_eq!(
            link.claim(&key, mine, max_age).await,
            Err(ClaimFailure::Killed),
            "{name}"
        );
        // not for ever
        let key_old = key_of(user_id);
        ended_with_shell(
            &engine,
            &link,
            user_id,
            &key_old,
            KILL_HOLD + Duration::from_secs(30),
            "AAAAAAAA-0000-4000-8000-000000000002",
        )
        .await;
        assert_eq!(link.claim(&key_old, mine, max_age).await, Ok(Claimed::Held));
        // and not when the setting asks for no cleanup of kills
        Parameters::Entity::update_many()
            .col_expr(
                Parameters::Column::WinrmCleanupShellsOnKill,
                Expr::value(false),
            )
            .exec(db)
            .await
            .unwrap();
        let key_off = key_of(user_id);
        ended_with_shell(
            &engine,
            &link,
            user_id,
            &key_off,
            KILL_WINDOW + Duration::from_secs(30),
            "AAAAAAAA-0000-4000-8000-000000000003",
        )
        .await;
        assert_eq!(link.claim(&key_off, mine, max_age).await, Ok(Claimed::Held));
        Parameters::Entity::update_many()
            .col_expr(
                Parameters::Column::WinrmCleanupShellsOnKill,
                Expr::value(true),
            )
            .exec(db)
            .await
            .unwrap();
        // once a node has claimed the shells the login is let in
        link.rows.claim_unclaimed(node(), killed.0).await.unwrap();
        assert_eq!(
            link.claim(&key, mine, max_age).await,
            Ok(Claimed::Held),
            "{name}"
        );
        engine.finish().await;
    }
}

/// What the owner's end and a joiner on another node did, run in some order
async fn race(
    engine: &Engine,
    order: Option<bool>,
) -> (WinRmSession::Ending, bool, bool, Vec<NodeId>) {
    let (owner, joiner) = (node(), node());
    let key = key_of(user());
    let session = session_row(&engine.db, None, None).await;
    claim_row(&engine.db, &key, session, Duration::from_mins(5)).await;
    let db = &engine.db;
    let db_key = claim_key(&key);
    let end = || {
        WinRmSession::end(
            db,
            Some(&db_key),
            session,
            owner,
            ago(IDLE_GRACE),
            || true,
            WinRmSession::Shells::Release,
        )
    };
    let join = || WinRmSession::join(db, &db_key, session, joiner, OffsetDateTime::now_utc());
    let (ended, joined) = match order {
        Some(true) => {
            let joined = join().await.unwrap();
            (end().await.unwrap(), joined)
        }
        Some(false) => {
            let ended = end().await.unwrap();
            (ended, join().await.unwrap())
        }
        None => {
            let barrier = Barrier::new(2);
            let (ended, joined) = tokio::join!(
                async {
                    barrier.wait().await;
                    end().await.unwrap()
                },
                async {
                    barrier.wait().await;
                    join().await.unwrap()
                }
            );
            (ended, joined)
        }
    };
    let claimed = claimant(db, &key).await == Some(session);
    (ended, joined, claimed, presence_of(db, session).await)
}

#[tokio::test]
async fn the_owners_end_and_a_joiner_never_both_win() {
    for engine in engines().await {
        let name = engine.name;
        // the joiner first: the owner sees its fresh presence and keeps the session
        let (ended, joined, claimed, presence) = race(&engine, Some(true)).await;
        assert_eq!(ended, WinRmSession::Ending::Kept, "{name}");
        assert!(joined && claimed && presence.len() == 1, "{name}");
        // the owner first: the joiner finds no claim and writes nothing
        let (ended, joined, claimed, presence) = race(&engine, Some(false)).await;
        assert_eq!(ended, WinRmSession::Ending::Ended, "{name}");
        assert!(!joined && !claimed && presence.is_empty(), "{name}");
        // either order, as the lock decides
        for _ in 0..20 {
            let (ended, joined, claimed, presence) = race(&engine, None).await;
            match ended {
                WinRmSession::Ending::Kept => assert!(joined && claimed && presence.len() == 1),
                WinRmSession::Ending::Ended => assert!(!joined && !claimed && presence.is_empty()),
            }
        }
        engine.finish().await;
    }
}

#[tokio::test]
async fn the_end_is_one_transaction_that_takes_the_claim_the_presence_and_the_shells() {
    for engine in engines().await {
        let name = engine.name;
        let db = &engine.db;
        for (expiry_cleanup, claimed_rows) in [(true, 2), (false, 0)] {
            set_cleanup_on_expiry(db, expiry_cleanup).await;
            let (me, other) = (node(), node());
            let link = link(&engine, me);
            let user_id = user();
            let key = key_of(user_id);
            let session = session_row(db, Some(user_id), None).await;
            claim_row(db, &key, session, Duration::from_mins(5)).await;
            present(db, session, other, IDLE_GRACE + Duration::from_secs(5)).await;
            present(db, session, me, Duration::ZERO).await;
            let who = ShellOwner {
                user: user_id,
                target: key.target_id,
            };
            shell(
                &link.rows,
                who,
                "AAAAAAAA-0000-4000-8000-000000000001",
                session,
            )
            .await;
            shell(
                &link.rows,
                who,
                "AAAAAAAA-0000-4000-8000-000000000002",
                session,
            )
            .await;
            let correlator = RequestCorrelator::clustered(LiveLimits::default(), link.clone());
            let idle = {
                let mut correlator = correlator.lock().await;
                let e = entry(&mut correlator, &key, session, true, Duration::ZERO);
                Idle {
                    key: key.clone(),
                    session,
                    slot: e.slot.clone(),
                    connections: e.connections.clone(),
                    last_active: e.last_active.clone(),
                    gone: true,
                }
            };

            assert!(link.end_idle(&idle).await, "{name}");
            assert_eq!(claimant(db, &key).await, None, "{name}");
            assert!(presence_of(db, session).await.is_empty(), "{name}");
            let rows = WinRmShell::Entity::find().all(db).await.unwrap();
            assert_eq!(rows.len(), 2);
            let claimed = rows
                .iter()
                .filter(|row| row.cleanup_node_id == Some(me))
                .count();
            assert_eq!(
                claimed, claimed_rows,
                "{name} expiry cleanup {expiry_cleanup}"
            );
            let released = rows
                .iter()
                .filter(|row| row.last_session_id.is_none())
                .count();
            assert_eq!(released, 2 - claimed_rows, "{name}");
            WinRmShell::Entity::delete_many().exec(db).await.unwrap();
        }
        engine.finish().await;
    }
}

#[tokio::test]
async fn the_end_is_not_made_while_another_node_serves_the_session_or_a_connection_arrived() {
    for engine in engines().await {
        let name = engine.name;
        let db = &engine.db;
        let (me, other) = (node(), node());
        let link = link(&engine, me);
        let user_id = user();
        let key = key_of(user_id);
        let session = session_row(db, Some(user_id), None).await;
        claim_row(db, &key, session, Duration::from_mins(5)).await;
        let who = ShellOwner {
            user: user_id,
            target: key.target_id,
        };
        shell(
            &link.rows,
            who,
            "AAAAAAAA-0000-4000-8000-000000000001",
            session,
        )
        .await;
        let correlator = RequestCorrelator::clustered(LiveLimits::default(), link.clone());
        let mut correlator = correlator.lock().await;
        let e = entry(&mut correlator, &key, session, true, Duration::ZERO);
        let idle = Idle {
            key: key.clone(),
            session,
            slot: e.slot.clone(),
            connections: e.connections.clone(),
            last_active: e.last_active.clone(),
            gone: true,
        };
        // a joined node used the session a moment ago: the owner keeps it
        present(db, session, other, Duration::from_secs(30)).await;
        assert!(!link.end_idle(&idle).await, "{name}");
        // a connection arrived since the decision
        present(db, session, other, IDLE_GRACE + Duration::from_secs(1)).await;
        let lease = ConnectionLease::new(&e);
        assert!(!link.end_idle(&idle).await, "{name}");
        for row in [claimant(db, &key).await] {
            assert_eq!(row, Some(session));
        }
        assert_eq!(
            WinRmShell::Entity::find()
                .filter(WinRmShell::Column::CleanupNodeId.is_not_null())
                .count(db)
                .await
                .unwrap(),
            0,
            "{name}: nothing was claimed"
        );
        drop(lease);
        assert!(link.end_idle(&idle).await, "{name}");
        engine.finish().await;
    }
}

#[tokio::test]
async fn an_idle_session_ends_in_the_vacuum_and_the_next_login_is_not_refused() {
    for engine in engines().await {
        let name = engine.name;
        let db = &engine.db;
        let me = node();
        let link = link(&engine, me);
        let user_id = user();
        let key = key_of(user_id);
        let session = session_row(db, Some(user_id), None).await;
        claim_row(db, &key, session, Duration::from_mins(5)).await;
        let correlator = RequestCorrelator::clustered(LiveLimits::default(), link.clone());
        let (end, closed, ending) = {
            let mut correlator = correlator.lock().await;
            let e = entry(&mut correlator, &key, session, true, Duration::ZERO);
            idle_for(&e, IDLE_GRACE);
            let handles = (e.end.clone(), e.closed.clone(), e.ending.clone());
            correlator.entries.insert(key.clone(), e);
            handles
        };
        // a session that is merely quiet is not touched
        RequestCorrelator::vacuum(&correlator).await;
        assert_eq!(end.reason(), Some(EndReason::Idle), "{name}");
        assert!(
            closed.is_cancelled() && ending.load(Ordering::SeqCst),
            "{name}"
        );
        assert!(correlator.lock().await.entries.is_empty(), "{name}");
        assert_eq!(claimant(db, &key).await, None, "{name}");
        // a login right after an idle end opens a fresh session
        let fresh = session_row(db, Some(user_id), None).await;
        assert_eq!(
            link.claim(&key, fresh, Duration::from_hours(12)).await,
            Ok(Claimed::Held),
            "{name}"
        );
        engine.finish().await;
    }
}

#[tokio::test]
async fn a_live_connection_survives_the_maximum_age_and_a_new_one_gets_a_new_session() {
    for engine in engines().await {
        let name = engine.name;
        let db = &engine.db;
        let (me, other) = (node(), node());
        let link = link(&engine, me);
        let user_id = user();
        let key = key_of(user_id);
        let old = session_row(db, Some(user_id), None).await;
        claim_row(db, &key, old, Duration::from_hours(13)).await;
        let live = LiveLimits::default();
        live.set(CorrelatorLimits {
            session_max_age: Duration::from_hours(12),
            ..CorrelatorLimits::default()
        });
        let correlator = RequestCorrelator::clustered(live, link.clone());
        let (end, closed, lease) = {
            let mut correlator = correlator.lock().await;
            let e = entry(&mut correlator, &key, old, true, Duration::from_hours(13));
            let lease = ConnectionLease::new(&e);
            let handles = (e.end.clone(), e.closed.clone());
            correlator.entries.insert(key.clone(), e);
            (handles.0, handles.1, lease)
        };
        RequestCorrelator::vacuum(&correlator).await;
        {
            let correlator = correlator.lock().await;
            // no new connection joins it, and nothing ended it
            assert!(correlator.live(&key).is_none(), "{name}");
            assert!(!correlator.would_join(&key), "{name}");
            assert_eq!(correlator.draining.len(), 1, "{name}");
            assert!(!end.is_ended() && !closed.is_cancelled(), "{name}");
        }
        // the new connection claims the key from the stale claim
        let new = session_row(db, Some(user_id), None).await;
        assert_eq!(
            link.claim(&key, new, Duration::from_hours(12)).await,
            Ok(Claimed::Held),
            "{name}"
        );
        assert_eq!(claimant(db, &key).await, Some(new));
        {
            let mut correlator = correlator.lock().await;
            let e = entry(&mut correlator, &key, new, true, Duration::ZERO);
            correlator.replace(key.clone(), e);
            assert_eq!(correlator.entries[&key].session, new);
            assert!(correlator.draining.contains_key(&old), "{name}");
        }
        // while a node serves the old session, even idle here, it stays
        present(db, old, other, Duration::from_secs(5)).await;
        drop(lease);
        {
            let correlator = correlator.lock().await;
            idle_for(&correlator.draining[&old], IDLE_GRACE);
        }
        RequestCorrelator::vacuum(&correlator).await;
        assert!(!end.is_ended(), "{name}: the other node still serves it");
        assert!(!correlator.lock().await.draining[&old].settling);
        // when its presence is old, it ends by the same rule, and the new claim stays
        present(db, old, other, IDLE_GRACE + Duration::from_secs(1)).await;
        RequestCorrelator::vacuum(&correlator).await;
        assert_eq!(end.reason(), Some(EndReason::Idle), "{name}");
        assert!(correlator.lock().await.draining.is_empty(), "{name}");
        assert_eq!(claimant(db, &key).await, Some(new), "{name}");
        assert!(presence_of(db, old).await.is_empty());
        engine.finish().await;
    }
}

#[tokio::test]
async fn a_node_that_serves_another_nodes_session_writes_its_presence_and_keeps_it() {
    for engine in engines().await {
        let name = engine.name;
        let db = &engine.db;
        let (owner, me) = (node(), node());
        let link = link(&engine, me);
        let user_id = user();
        let key = key_of(user_id);
        let session = session_row(db, Some(user_id), None).await;
        claim_row(db, &key, session, Duration::from_mins(5)).await;
        let correlator = RequestCorrelator::clustered(LiveLimits::default(), link);
        let lease = {
            let mut correlator = correlator.lock().await;
            let e = entry(&mut correlator, &key, session, false, Duration::ZERO);
            let lease = ConnectionLease::new(&e);
            correlator.entries.insert(key.clone(), e);
            lease
        };
        RequestCorrelator::vacuum(&correlator).await;
        assert_eq!(presence_of(db, session).await, vec![me], "{name}");
        // the row is older when the last connection closes
        present(db, session, me, Duration::from_secs(8)).await;

        // the last connection closes: one more write, the row stays, the entry lingers
        drop(lease);
        RequestCorrelator::vacuum(&correlator).await;
        let second = WinRmSessionPresence::Entity::find()
            .one(db)
            .await
            .unwrap()
            .unwrap();
        assert!(second.last_active > ago(Duration::from_secs(4)), "{name}");
        {
            let correlator = correlator.lock().await;
            assert!(
                correlator.live(&key).is_some(),
                "{name}: a free local hit in the linger"
            );
        }
        RequestCorrelator::vacuum(&correlator).await;
        assert!(correlator.lock().await.entries.contains_key(&key), "{name}");

        // after the linger the entry goes and the row does not
        correlator
            .lock()
            .await
            .entries
            .get_mut(&key)
            .unwrap()
            .quiet_since = Some(Instant::now().checked_sub(LINGER).unwrap());
        RequestCorrelator::vacuum(&correlator).await;
        assert!(correlator.lock().await.entries.is_empty(), "{name}");
        assert_eq!(presence_of(db, session).await, vec![me], "{name}");

        // the owner's end deletes it
        let ended = WinRmSession::end(
            db,
            Some(&claim_key(&key)),
            session,
            owner,
            // a row that is older than the grace is no sign of life
            OffsetDateTime::now_utc() + Duration::from_mins(1),
            || true,
            WinRmSession::Shells::Release,
        )
        .await
        .unwrap();
        assert_eq!(ended, WinRmSession::Ending::Ended, "{name}");
        assert!(presence_of(db, session).await.is_empty(), "{name}");
        engine.finish().await;
    }
}

#[tokio::test]
async fn sessions_that_ended_elsewhere_end_here_too() {
    for engine in engines().await {
        let name = engine.name;
        let db = &engine.db;
        let link = link(&engine, node());
        let user_id = user();
        let correlator = RequestCorrelator::clustered(LiveLimits::default(), link);
        let mut watched = vec![];
        {
            let mut correlator = correlator.lock().await;
            for (owner, row) in [
                (true, Some(None)),
                (false, Some(None)),
                (true, Some(Some(Duration::from_secs(1)))),
                (false, Some(Some(Duration::from_secs(1)))),
                (false, None),
            ] {
                let key = key_of(user_id);
                let session = match row {
                    Some(ended) => session_row(db, Some(user_id), ended).await,
                    None => UserSessionId(Uuid::new_v4()),
                };
                if row != Some(None) {
                    // an end from outside leaves the claim standing
                    claim_row(db, &key, session, Duration::from_mins(5)).await;
                }
                let e = entry(&mut correlator, &key, session, owner, Duration::ZERO);
                watched.push((e.end.clone(), e.closed.clone(), row));
                correlator.entries.insert(key, e);
            }
        }
        RequestCorrelator::vacuum(&correlator).await;
        for (end, closed, row) in watched {
            let ended = row != Some(None);
            assert_eq!(closed.is_cancelled(), ended, "{name}");
            if ended {
                // as after an admin's kill: the cleaner closes the shells
                assert_eq!(end.reason(), Some(EndReason::AdminKill), "{name}");
            }
        }
        engine.finish().await;
    }
}

#[tokio::test]
async fn presence_rows_that_nothing_writes_any_more_are_swept() {
    for engine in engines().await {
        let db = &engine.db;
        let session = session_row(db, None, None).await;
        present(db, session, node(), Duration::from_hours(1)).await;
        let fresh = node();
        present(db, session, fresh, Duration::from_secs(5)).await;
        assert_eq!(
            WinRmSessionPresence::sweep(db, ago(PRESENCE_KEPT))
                .await
                .unwrap(),
            1
        );
        assert_eq!(presence_of(db, session).await, vec![fresh]);
        // a batch writes every session once, and again without duplicates
        let sessions = [session, session_row(db, None, None).await];
        WinRmSessionPresence::touch_many(db, fresh, &sessions, OffsetDateTime::now_utc())
            .await
            .unwrap();
        WinRmSessionPresence::touch_many(db, fresh, &sessions, OffsetDateTime::now_utc())
            .await
            .unwrap();
        assert_eq!(
            WinRmSessionPresence::Entity::find()
                .count(db)
                .await
                .unwrap(),
            2,
            "{}",
            engine.name
        );
        engine.finish().await;
    }
}

mod join;
