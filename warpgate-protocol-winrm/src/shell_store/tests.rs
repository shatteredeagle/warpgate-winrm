//! The shell store against real databases (SQLite always, PostgreSQL and MySQL
//! when configured), and its failures against SQLite, where a trigger or a held
//! connection makes the database misbehave on demand.

use std::sync::Arc;
use std::time::Duration;

use sea_orm::{
    ConnectionTrait, DatabaseConnection, EntityTrait, PaginatorTrait, Set, TransactionTrait,
};
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::{NodeId, TargetId, UserId, UserSessionId};
use warpgate_db_entities::WinRmShell;

use super::testing::{Engine, engines};
use super::*;
use crate::state::ShellEffect;

const PS: &str = "http://schemas.microsoft.com/powershell/Microsoft.PowerShell";
const CMD: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd";

fn owner() -> ShellOwner {
    ShellOwner {
        user: UserId(Uuid::new_v4()),
        target: TargetId(Uuid::new_v4()),
    }
}

fn guid(n: u128) -> String {
    Uuid::from_u128(n).hyphenated().to_string().to_uppercase()
}

fn register(shell_id: &str, uri: &str, session: Option<Uuid>) -> ShellEffect {
    ShellEffect::Register {
        shell_id: shell_id.into(),
        resource_uri: Some(uri.into()),
        client_session_id: Some("uuid:client".into()),
        session,
    }
}

fn attach(shell_id: &str, session: Uuid, client: Option<&str>) -> ShellEffect {
    ShellEffect::Attach {
        shell_id: shell_id.into(),
        session_id: session,
        client_session_id: client.map(str::to_owned),
    }
}

fn detach(shell_id: &str) -> ShellEffect {
    ShellEffect::Detach {
        shell_id: shell_id.into(),
    }
}

fn delete(shell_id: &str) -> ShellEffect {
    ShellEffect::Delete {
        shell_id: shell_id.into(),
    }
}

/// Short waits, so that failures are quick.
fn quick() -> Timings {
    Timings {
        statement: Duration::from_millis(200),
        attempts: 2,
        backoff: Duration::from_millis(5),
        attach_throttle: Duration::ZERO,
        ..Timings::default()
    }
}

/// Waits until the writer has nothing left.
async fn settle(state: &DbState) {
    tokio::time::timeout(Duration::from_secs(20), async {
        while state.queued() > 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the writer did not finish");
}

async fn row(db: &DatabaseConnection, who: ShellOwner, id: &str) -> Option<WinRmShell::Model> {
    WinRmShell::Entity::find_by_id((who.user, who.target, normalise(id)))
        .one(db)
        .await
        .unwrap()
}

async fn rows(db: &DatabaseConnection) -> u64 {
    WinRmShell::Entity::find().count(db).await.unwrap()
}

/// A user session id that is only a number, for the triggers' logs
fn session(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

#[test]
fn only_a_hyphenated_guid_can_be_stored() {
    assert!(guid_shaped(&guid(1)));
    assert!(guid_shaped("e1d9a5a9-6a0c-4b0d-8f3c-0123456789ab"));
    assert!(!guid_shaped("S1"));
    assert!(!guid_shaped(""));
    assert!(!guid_shaped("{E1D9A5A9-6A0C-4B0D-8F3C-0123456789AB}"));
    assert!(!guid_shaped("E1D9A5A96A0C4B0D8F3C0123456789AB"));
}

#[tokio::test]
async fn a_registered_shell_is_owned_by_its_user_and_target_alone() {
    for engine in engines().await {
        let name = engine.name;
        let state = DbState::new(engine.db.clone());
        let (alice, bob) = (owner(), owner());
        let id = guid(1);
        let lowercase = id.to_ascii_lowercase();

        assert_eq!(
            state.prepare(alice, Some(&id)).await.unwrap(),
            ShellAccess::UNKNOWN,
            "{name}"
        );
        state
            .persist(alice, vec![register(&lowercase, PS, Some(session(7)))])
            .await
            .unwrap();
        // the row is stored upper case
        let stored = row(&engine.db, alice, &id).await.unwrap();
        assert_eq!(stored.shell_id, id, "{name}");
        assert_eq!(stored.last_session_id, Some(UserSessionId(session(7))));
        assert_eq!(stored.client_session_id.as_deref(), Some("uuid:client"));
        assert!(!stored.detached);
        assert!(stored.cleanup_claimed_at.is_none());
        assert!(
            stored.expires_at > OffsetDateTime::now_utc() + SHELL_TTL - Duration::from_secs(60)
        );

        let mine = state.prepare(alice, Some(&lowercase)).await.unwrap();
        assert_eq!(mine.ownership, Ownership::Owner, "{name}");
        assert!(mine.kind.as_ref().is_some_and(ShellKind::is_powershell));
        assert!(!mine.ending);
        // another user, and the same user on another target, are told apart
        // from "unknown"
        let theirs = state.prepare(bob, Some(&id)).await.unwrap();
        assert_eq!(theirs.ownership, Ownership::NotOwner, "{name}");
        let elsewhere = ShellOwner {
            target: TargetId(Uuid::new_v4()),
            ..alice
        };
        assert_eq!(
            state.prepare(elsewhere, Some(&id)).await.unwrap().ownership,
            Ownership::NotOwner
        );
        // no id, nothing to look up
        assert_eq!(
            state.prepare(alice, None).await.unwrap(),
            ShellAccess::UNKNOWN
        );
        // a node that never saw the shell reads the same from the database
        let other_node = DbState::new(engine.db.clone());
        assert_eq!(
            other_node
                .prepare(alice, Some(&id))
                .await
                .unwrap()
                .ownership,
            Ownership::Owner
        );
        engine.finish().await;
    }
}

#[tokio::test]
async fn the_kind_comes_from_the_resource_uri_of_the_create() {
    let engine = Engine::sqlite().await;
    let state = DbState::new(engine.db.clone());
    let who = owner();
    state
        .persist(
            who,
            vec![register(&guid(1), PS, None), register(&guid(2), CMD, None)],
        )
        .await
        .unwrap();
    state
        .persist(
            who,
            vec![ShellEffect::Register {
                shell_id: guid(3),
                resource_uri: None,
                client_session_id: None,
                session: None,
            }],
        )
        .await
        .unwrap();
    let kind = |n| {
        let state = state.clone();
        async move { state.prepare(who, Some(&guid(n))).await.unwrap().kind }
    };
    assert!(kind(1).await.is_some_and(|kind| kind.is_powershell()));
    assert_eq!(kind(2).await, Some(ShellKind::WinRsCmd));
    assert_eq!(kind(3).await, None);
    // the same from a node without a cache
    let fresh = DbState::new(engine.db.clone());
    assert_eq!(
        fresh.prepare(who, Some(&guid(2))).await.unwrap().kind,
        Some(ShellKind::WinRsCmd)
    );
    engine.finish().await;
}

#[tokio::test]
async fn an_id_that_is_not_a_guid_is_not_stored_and_not_known() {
    let engine = Engine::sqlite().await;
    let state = DbState::new(engine.db.clone());
    let who = owner();
    assert_eq!(
        state.persist(who, vec![register("S1", PS, None)]).await,
        Err(StateFailed)
    );
    assert_eq!(rows(&engine.db).await, 0);
    assert_eq!(
        state.prepare(who, Some("S1")).await.unwrap(),
        ShellAccess::UNKNOWN
    );
    engine.finish().await;
}

#[tokio::test]
async fn registering_an_id_again_keeps_the_first_row() {
    for engine in engines().await {
        let state = DbState::new(engine.db.clone());
        let who = owner();
        state
            .persist(who, vec![register(&guid(1), PS, Some(session(1)))])
            .await
            .unwrap();
        // the same Create tried again after an unknown outcome
        state
            .persist(who, vec![register(&guid(1), CMD, Some(session(2)))])
            .await
            .unwrap();
        assert_eq!(rows(&engine.db).await, 1, "{}", engine.name);
        let stored = row(&engine.db, who, &guid(1)).await.unwrap();
        assert_eq!(stored.resource_uri.as_deref(), Some(PS));
        assert_eq!(stored.last_session_id, Some(UserSessionId(session(1))));
        engine.finish().await;
    }
}

#[tokio::test]
async fn a_registration_replaces_an_expired_row_and_is_refused_over_a_claimed_one() {
    for engine in engines().await {
        let state = DbState::new(engine.db.clone());
        let who = owner();
        state
            .persist(
                who,
                vec![
                    register(&guid(1), CMD, Some(session(1))),
                    register(&guid(2), CMD, Some(session(1))),
                ],
            )
            .await
            .unwrap();
        let now = OffsetDateTime::now_utc();
        let on = |id: String| {
            WinRmShell::Entity::update_many()
                .filter(sea_orm::ColumnTrait::eq(&WinRmShell::Column::ShellId, id))
        };
        on(guid(1))
            .col_expr(
                WinRmShell::Column::ExpiresAt,
                sea_orm::sea_query::Expr::value(now - Duration::from_secs(5)),
            )
            .exec(&engine.db)
            .await
            .unwrap();
        on(guid(2))
            .col_expr(
                WinRmShell::Column::CleanupClaimedAt,
                sea_orm::sea_query::Expr::value(now),
            )
            .exec(&engine.db)
            .await
            .unwrap();
        // the shell of an expired row is gone: a new one of that id takes its place
        state
            .persist(who, vec![register(&guid(1), PS, Some(session(2)))])
            .await
            .unwrap();
        let stored = row(&engine.db, who, &guid(1)).await.unwrap();
        assert_eq!(stored.resource_uri.as_deref(), Some(PS), "{}", engine.name);
        assert!(stored.expires_at > now);
        assert_eq!(
            state.prepare(who, Some(&guid(1))).await.unwrap().ownership,
            Ownership::Owner
        );
        // the shell of a row that is being closed is about to be gone
        assert!(
            state
                .persist(who, vec![register(&guid(2), PS, Some(session(2)))])
                .await
                .is_err(),
            "{}",
            engine.name
        );
        let kept = row(&engine.db, who, &guid(2)).await.unwrap();
        assert_eq!(kept.resource_uri.as_deref(), Some(CMD));
        engine.finish().await;
    }
}

#[tokio::test]
async fn a_delete_that_was_queued_earlier_does_not_remove_a_later_shell_of_the_id() {
    let engine = &engines().await[0];
    let state = DbState::new(engine.db.clone());
    let who = owner();
    let before = OffsetDateTime::now_utc() - Duration::from_secs(60);
    state
        .persist(who, vec![register(&guid(1), PS, None)])
        .await
        .unwrap();
    state
        .shared
        .delete(who, &guid(1), Some(before))
        .await
        .unwrap();
    assert!(row(&engine.db, who, &guid(1)).await.is_some());
    let after = OffsetDateTime::now_utc() + Duration::from_secs(60);
    state
        .shared
        .delete(who, &guid(1), Some(after))
        .await
        .unwrap();
    assert!(row(&engine.db, who, &guid(1)).await.is_none());
}

#[tokio::test]
async fn a_detach_lets_the_next_attach_through_the_throttle() {
    let engine = &engines().await[0];
    let timings = Timings {
        attach_throttle: Duration::from_secs(600),
        ..Timings::default()
    };
    let state = DbState::with_timings(engine.db.clone(), timings);
    let who = owner();
    let this = session(7);
    state
        .persist(who, vec![register(&guid(1), PS, Some(this))])
        .await
        .unwrap();
    state.enqueue(who, vec![attach(&guid(1), this, None)]);
    state.enqueue(who, vec![detach(&guid(1))]);
    settle(&state).await;
    assert!(row(&engine.db, who, &guid(1)).await.unwrap().detached);
    // Disconnect, then Reconnect at once: the shell is in use again
    state.enqueue(who, vec![attach(&guid(1), this, None)]);
    settle(&state).await;
    assert!(!row(&engine.db, who, &guid(1)).await.unwrap().detached);
}

#[tokio::test]
async fn the_oldest_shells_make_room_when_there_are_too_many() {
    for engine in engines().await {
        let state = DbState::new(engine.db.clone());
        let who = owner();
        let someone_else = owner();
        let base = OffsetDateTime::now_utc().replace_nanosecond(0).unwrap();
        let rows_of = |who: ShellOwner, count: usize| {
            (0..count).map(move |n| WinRmShell::ActiveModel {
                user_id: Set(who.user),
                target_id: Set(who.target),
                shell_id: Set(guid(n as u128 + 1)),
                created: Set(base - Duration::from_secs(10_000 - n as u64)),
                expires_at: Set(base + SHELL_TTL),
                last_session_id: Set(None),
                detached: Set(false),
                resource_uri: Set(None),
                client_session_id: Set(None),
                cleanup_node_id: Set(None),
                cleanup_claimed_at: Set(None),
                needs_credential: Set(false),
            })
        };
        WinRmShell::Entity::insert_many(rows_of(who, MAX_SHELLS_PER_USER_TARGET))
            .exec(&engine.db)
            .await
            .unwrap();
        WinRmShell::Entity::insert_many(rows_of(someone_else, 5))
            .exec(&engine.db)
            .await
            .unwrap();
        let newest = guid(5000);
        state
            .persist(who, vec![register(&newest, PS, None)])
            .await
            .unwrap();
        let name = engine.name;
        assert!(row(&engine.db, who, &newest).await.is_some(), "{name}");
        assert!(row(&engine.db, who, &guid(1)).await.is_none(), "{name}");
        assert!(row(&engine.db, who, &guid(2)).await.is_some(), "{name}");
        // the owner's cap leaves other owners alone
        assert_eq!(
            WinRmShell::Entity::find().count(&engine.db).await.unwrap(),
            MAX_SHELLS_PER_USER_TARGET as u64 + 5,
            "{name}"
        );
        engine.finish().await;
    }
}

#[tokio::test]
async fn a_shell_that_expired_or_is_being_cleaned_up_reads_as_unknown() {
    for engine in engines().await {
        let name = engine.name;
        let timings = Timings {
            cache_ttl: Duration::ZERO,
            ..Timings::default()
        };
        let state = DbState::with_timings(engine.db.clone(), timings);
        let (alice, bob) = (owner(), owner());
        let now = OffsetDateTime::now_utc();
        state
            .persist(
                alice,
                vec![
                    register(&guid(1), PS, None),
                    register(&guid(2), PS, None),
                    register(&guid(3), PS, None),
                ],
            )
            .await
            .unwrap();
        // 1 expires
        WinRmShell::Entity::update_many()
            .col_expr(
                WinRmShell::Column::ExpiresAt,
                sea_orm::sea_query::Expr::value(now - Duration::from_secs(5)),
            )
            .filter(sea_orm::ColumnTrait::eq(
                &WinRmShell::Column::ShellId,
                guid(1),
            ))
            .exec(&engine.db)
            .await
            .unwrap();
        // 2 is claimed by a cleaner
        WinRmShell::Entity::update_many()
            .col_expr(
                WinRmShell::Column::CleanupClaimedAt,
                sea_orm::sea_query::Expr::value(now),
            )
            .filter(sea_orm::ColumnTrait::eq(
                &WinRmShell::Column::ShellId,
                guid(2),
            ))
            .exec(&engine.db)
            .await
            .unwrap();
        // (the owner's view, a stranger's view): a stranger is not told about a
        // row that is gone, but a row that is being cleaned up still belongs to
        // someone
        for (n, owner_sees, stranger_sees) in [
            (1, Ownership::Unknown, Ownership::Unknown),
            (2, Ownership::Unknown, Ownership::NotOwner),
            (3, Ownership::Owner, Ownership::NotOwner),
        ] {
            let access = state.prepare(alice, Some(&guid(n))).await.unwrap();
            assert_eq!(access.ownership, owner_sees, "{name} shell {n}");
            let access = state.prepare(bob, Some(&guid(n))).await.unwrap();
            assert_eq!(access.ownership, stranger_sees, "{name} shell {n}");
        }
        engine.finish().await;
    }
}

#[tokio::test]
async fn a_shell_in_use_gets_its_expiry_renewed_once() {
    for engine in engines().await {
        let name = engine.name;
        let state = DbState::new(engine.db.clone());
        let who = owner();
        state
            .persist(who, vec![register(&guid(1), PS, None)])
            .await
            .unwrap();
        // a shell used just after it was created is not renewed
        let first = row(&engine.db, who, &guid(1)).await.unwrap().expires_at;
        for _ in 0..5 {
            state.prepare(who, Some(&guid(1))).await.unwrap();
        }
        settle(&state).await;
        assert_eq!(
            row(&engine.db, who, &guid(1)).await.unwrap().expires_at,
            first
        );

        // an hour and a bit has passed: the next use renews, the ones after do not
        let aged = OffsetDateTime::now_utc() + SHELL_TTL - Duration::from_secs(2 * 3600);
        WinRmShell::Entity::update_many()
            .col_expr(
                WinRmShell::Column::ExpiresAt,
                sea_orm::sea_query::Expr::value(aged),
            )
            .exec(&engine.db)
            .await
            .unwrap();
        let reader = DbState::new(engine.db.clone());
        for _ in 0..5 {
            reader.prepare(who, Some(&guid(1))).await.unwrap();
        }
        settle(&reader).await;
        let renewed = row(&engine.db, who, &guid(1)).await.unwrap().expires_at;
        assert!(
            renewed > OffsetDateTime::now_utc() + SHELL_TTL - Duration::from_secs(60),
            "{name}: {renewed}"
        );
        engine.finish().await;
    }
}

#[tokio::test]
async fn attach_writes_only_what_changes_and_never_touches_a_claimed_row() {
    for engine in engines().await {
        let name = engine.name;
        let state = DbState::with_timings(engine.db.clone(), quick());
        let who = owner();
        let id = guid(1);
        state
            .persist(who, vec![register(&id, PS, Some(session(1)))])
            .await
            .unwrap();

        // the client's SessionId rides on the Attach
        state.enqueue(who, vec![attach(&id, session(1), Some("uuid:reconnected"))]);
        settle(&state).await;
        let stored = row(&engine.db, who, &id).await.unwrap();
        assert_eq!(stored.last_session_id, Some(UserSessionId(session(1))));
        assert_eq!(
            stored.client_session_id.as_deref(),
            Some("uuid:reconnected")
        );

        // another session took it: the Attach moves it, and without an id leaves the
        // stored one alone
        state.enqueue(who, vec![attach(&id, session(2), None)]);
        settle(&state).await;
        let stored = row(&engine.db, who, &id).await.unwrap();
        assert_eq!(
            stored.last_session_id,
            Some(UserSessionId(session(2))),
            "{name}"
        );
        assert_eq!(
            stored.client_session_id.as_deref(),
            Some("uuid:reconnected")
        );

        // a detached shell is attached again by the next request
        state.enqueue(who, vec![detach(&id)]);
        settle(&state).await;
        assert!(row(&engine.db, who, &id).await.unwrap().detached);
        state.enqueue(who, vec![attach(&id, session(2), None)]);
        settle(&state).await;
        let stored = row(&engine.db, who, &id).await.unwrap();
        assert!(!stored.detached, "{name}");

        // a row that a cleaner claimed stays as it is
        WinRmShell::Entity::update_many()
            .col_expr(
                WinRmShell::Column::CleanupClaimedAt,
                sea_orm::sea_query::Expr::value(OffsetDateTime::now_utc()),
            )
            .exec(&engine.db)
            .await
            .unwrap();
        state.enqueue(
            who,
            vec![attach(&id, session(3), Some("uuid:other")), detach(&id)],
        );
        settle(&state).await;
        let claimed = row(&engine.db, who, &id).await.unwrap();
        assert_eq!(
            claimed.last_session_id,
            Some(UserSessionId(session(2))),
            "{name}"
        );
        assert_eq!(
            claimed.client_session_id.as_deref(),
            Some("uuid:reconnected")
        );
        assert!(!claimed.detached);

        // and nothing is inserted for a shell that is not there
        state.enqueue(who, vec![attach(&guid(9), session(1), Some("x"))]);
        settle(&state).await;
        assert_eq!(rows(&engine.db).await, 1, "{name}");
        engine.finish().await;
    }
}

/// SQLite only: counts the updates a statement really made.
async fn count_updates(db: &DatabaseConnection) {
    db.execute_unprepared("CREATE TABLE writes (n INTEGER PRIMARY KEY AUTOINCREMENT, what TEXT)")
        .await
        .unwrap();
    db.execute_unprepared(
        "CREATE TRIGGER count_updates AFTER UPDATE ON winrm_shells BEGIN \
         INSERT INTO writes (what) VALUES (hex(NEW.last_session_id) || ':' || NEW.detached); END",
    )
    .await
    .unwrap();
}

async fn writes(db: &DatabaseConnection) -> Vec<String> {
    use sea_orm::{FromQueryResult, Statement};
    #[derive(FromQueryResult)]
    struct Write {
        what: String,
    }
    Write::find_by_statement(Statement::from_string(
        sea_orm::DbBackend::Sqlite,
        "SELECT what FROM writes ORDER BY n",
    ))
    .all(db)
    .await
    .unwrap()
    .into_iter()
    .map(|write| write.what)
    .collect()
}

fn tag(n: u128) -> String {
    format!("{:032X}", n)
}

#[tokio::test]
async fn an_attach_that_repeats_what_the_row_says_is_no_write() {
    let engine = Engine::sqlite().await;
    let state = DbState::with_timings(engine.db.clone(), quick());
    let who = owner();
    let id = guid(1);
    state
        .persist(who, vec![register(&id, PS, Some(session(1)))])
        .await
        .unwrap();
    count_updates(&engine.db).await;
    for _ in 0..5 {
        state.enqueue(who, vec![attach(&id, session(1), None)]);
    }
    state.enqueue(who, vec![attach(&id, session(2), None)]);
    for _ in 0..5 {
        state.enqueue(who, vec![attach(&id, session(2), None)]);
    }
    settle(&state).await;
    assert_eq!(writes(&engine.db).await, [format!("{}:0", tag(2))]);
    engine.finish().await;
}

#[tokio::test]
async fn the_throttle_keeps_a_burst_of_equal_attaches_off_the_writer() {
    let engine = Engine::sqlite().await;
    let state = DbState::with_timings(
        engine.db.clone(),
        Timings {
            attach_throttle: Duration::from_secs(60),
            ..quick()
        },
    );
    let who = owner();
    let id = guid(1);
    state
        .persist(who, vec![register(&id, PS, Some(session(1)))])
        .await
        .unwrap();
    for _ in 0..50 {
        state.enqueue(who, vec![attach(&id, session(2), None)]);
    }
    assert_eq!(state.queued(), 1);
    // a new client SessionId is not a repeat, another session is not either
    state.enqueue(who, vec![attach(&id, session(2), Some("uuid:new"))]);
    state.enqueue(who, vec![attach(&id, session(3), None)]);
    assert_eq!(state.queued(), 3);
    settle(&state).await;
    engine.finish().await;
}

#[tokio::test]
async fn request_effects_are_applied_in_the_order_they_were_enqueued() {
    let engine = Engine::sqlite().await;
    let state = DbState::with_timings(engine.db.clone(), quick());
    let who = owner();
    let id = guid(1);
    state
        .persist(who, vec![register(&id, PS, Some(session(1)))])
        .await
        .unwrap();
    count_updates(&engine.db).await;

    // two connections of the same node produce effects in turn; the barrier
    // makes the order the one the test says
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let (a, b) = (state.clone(), state.clone());
    let (ida, idb) = (id.clone(), id.clone());
    let (ba, bb) = (barrier.clone(), barrier);
    let first = tokio::spawn(async move {
        a.enqueue(who, vec![attach(&ida, session(2), None), detach(&ida)]);
        ba.wait().await;
        ba.wait().await;
        a.enqueue(who, vec![detach(&ida)]);
    });
    let second = tokio::spawn(async move {
        bb.wait().await;
        b.enqueue(who, vec![attach(&idb, session(3), None)]);
        bb.wait().await;
    });
    first.await.unwrap();
    second.await.unwrap();
    settle(&state).await;
    assert_eq!(
        writes(&engine.db).await,
        [
            format!("{}:0", tag(2)),
            format!("{}:1", tag(2)),
            format!("{}:0", tag(3)),
            format!("{}:1", tag(3)),
        ]
    );
    // a Delete that comes after is the last word
    state.enqueue(who, vec![attach(&id, session(4), None), delete(&id)]);
    settle(&state).await;
    assert!(row(&engine.db, who, &id).await.is_none());
    engine.finish().await;
}

#[tokio::test]
async fn deleting_waits_for_the_row_to_go_and_forgets_the_cache() {
    for engine in engines().await {
        let name = engine.name;
        let state = DbState::new(engine.db.clone());
        let who = owner();
        state
            .persist(
                who,
                vec![register(&guid(1), PS, None), register(&guid(2), PS, None)],
            )
            .await
            .unwrap();
        assert_eq!(
            state.prepare(who, Some(&guid(1))).await.unwrap().ownership,
            Ownership::Owner
        );
        state.persist(who, vec![delete(&guid(1))]).await.unwrap();
        // acknowledged: the row is gone now, and this node does not serve it from
        // its cache
        assert!(row(&engine.db, who, &guid(1)).await.is_none(), "{name}");
        assert_eq!(
            state.prepare(who, Some(&guid(1))).await.unwrap().ownership,
            Ownership::Unknown
        );
        // the other statement of its own
        state.remove(who, &guid(2)).await.unwrap();
        assert!(row(&engine.db, who, &guid(2)).await.is_none(), "{name}");
        // and a shell that is not there is no error
        state.remove(who, &guid(3)).await.unwrap();
        state.persist(who, vec![delete(&guid(3))]).await.unwrap();
        engine.finish().await;
    }
}

#[tokio::test]
async fn commands_are_not_stored() {
    let engine = Engine::sqlite().await;
    let state = DbState::with_timings(engine.db.clone(), quick());
    let who = owner();
    state
        .persist(who, vec![register(&guid(1), PS, None)])
        .await
        .unwrap();
    count_updates(&engine.db).await;
    let started = ShellEffect::CommandStarted {
        shell_id: guid(1),
        command_id: "C".into(),
    };
    let ended = ShellEffect::CommandEnded {
        shell_id: guid(1),
        command_id: "C".into(),
    };
    state.enqueue(who, vec![started.clone(), ended.clone()]);
    state.persist(who, vec![started, ended]).await.unwrap();
    assert_eq!(state.queued(), 0);
    assert!(writes(&engine.db).await.is_empty());
    assert_eq!(rows(&engine.db).await, 1);
    engine.finish().await;
}

#[tokio::test]
async fn a_restarted_node_still_has_the_shells() {
    let engine = Engine::sqlite().await;
    let who = owner();
    let first = DbState::new(engine.db.clone());
    first
        .persist(
            who,
            vec![
                register(&guid(1), PS, Some(session(1))),
                register(&guid(2), CMD, Some(session(1))),
            ],
        )
        .await
        .unwrap();
    first.enqueue(who, vec![detach(&guid(2))]);
    settle(&first).await;
    drop(first);

    // a new process: nothing in memory, the table is what is left
    let second = DbState::new(engine.db.clone());
    let one = second.prepare(who, Some(&guid(1))).await.unwrap();
    assert_eq!(one.ownership, Ownership::Owner);
    assert!(one.kind.is_some_and(|kind| kind.is_powershell()));
    let two = second.prepare(who, Some(&guid(2))).await.unwrap();
    assert_eq!(two.ownership, Ownership::Owner);
    assert_eq!(two.kind, Some(ShellKind::WinRsCmd));
    assert!(row(&engine.db, who, &guid(2)).await.unwrap().detached);
    engine.finish().await;
}

#[tokio::test]
async fn the_ending_mark_is_node_local_and_released_with_its_token() {
    let engine = Engine::sqlite().await;
    let who = owner();
    let (a, b) = (
        DbState::new(engine.db.clone()),
        DbState::new(engine.db.clone()),
    );
    let token = a.ending(who, &guid(1).to_ascii_lowercase());
    assert!(a.prepare(who, Some(&guid(1))).await.unwrap().ending);
    // the other node knows nothing of it until the row says so
    assert!(!b.prepare(who, Some(&guid(1))).await.unwrap().ending);
    drop(token);
    assert!(!a.prepare(who, Some(&guid(1))).await.unwrap().ending);
    engine.finish().await;
}

/// What two nodes see of each other: ownership never changes hands, and a
/// positive answer is trusted for the cache's time, so a shell that was deleted
/// on one node stays reachable through the cache of the other for that long.
#[tokio::test]
async fn a_node_switch_reads_the_shell_from_the_table_and_trusts_its_cache_for_a_while() {
    let engine = Engine::sqlite().await;
    let timings = Timings {
        cache_ttl: Duration::from_millis(300),
        ..quick()
    };
    let (a, b) = (
        DbState::with_timings(engine.db.clone(), timings),
        DbState::with_timings(engine.db.clone(), timings),
    );
    let (who, stranger) = (owner(), owner());
    let id = guid(1);
    // created through node A in session 1; the client then talks to B in session 2
    a.persist(who, vec![register(&id, PS, Some(session(1)))])
        .await
        .unwrap();
    assert_eq!(
        b.prepare(who, Some(&id)).await.unwrap().ownership,
        Ownership::Owner
    );
    b.enqueue(who, vec![attach(&id, session(2), Some("uuid:b"))]);
    settle(&b).await;
    let stored = row(&engine.db, who, &id).await.unwrap();
    assert_eq!(stored.last_session_id, Some(UserSessionId(session(2))));
    assert_eq!(
        b.prepare(stranger, Some(&id)).await.unwrap().ownership,
        Ownership::NotOwner
    );

    // A deletes it. B has the shell in its cache and answers "owner" until the
    // cache expires; nothing is written for it in the meantime.
    a.persist(who, vec![delete(&id)]).await.unwrap();
    assert_eq!(
        b.prepare(who, Some(&id)).await.unwrap().ownership,
        Ownership::Owner
    );
    tokio::time::sleep(Duration::from_millis(350)).await;
    assert_eq!(
        b.prepare(who, Some(&id)).await.unwrap().ownership,
        Ownership::Unknown
    );
    engine.finish().await;
}

/// The queue for effects that may be lost does not stand in the way of the two
/// statements that must not wait, whatever the database did to it before.
#[tokio::test]
async fn failing_attaches_do_not_hold_up_a_register_or_the_removal() {
    let engine = Engine::sqlite().await;
    let timings = Timings {
        backoff: Duration::from_millis(10),
        attempts: 3,
        ..quick()
    };
    let state = DbState::with_timings(engine.db.clone(), timings);
    let who = owner();
    state
        .persist(who, vec![register(&guid(1), PS, Some(session(1)))])
        .await
        .unwrap();
    // updates fail, inserts and deletes do not
    engine
        .db
        .execute_unprepared(
            "CREATE TRIGGER no_updates BEFORE UPDATE ON winrm_shells \
             BEGIN SELECT RAISE(ABORT, 'database is read only'); END",
        )
        .await
        .unwrap();
    for n in 0..100 {
        state.enqueue(who, vec![attach(&guid(1), session(100 + n), None)]);
    }
    assert_eq!(state.queued(), 100);

    let began = tokio::time::Instant::now();
    state
        .persist(who, vec![register(&guid(2), PS, None)])
        .await
        .unwrap();
    state.remove(who, &guid(2)).await.unwrap();
    // the writer had not got through its backlog: each effect takes three attempts
    assert!(state.queued() > 50, "{}", state.queued());
    assert!(began.elapsed() < Duration::from_secs(2));
    assert!(row(&engine.db, who, &guid(2)).await.is_none());

    // the database is back: the backlog drains, and what failed is lost
    engine
        .db
        .execute_unprepared("DROP TRIGGER no_updates")
        .await
        .unwrap();
    settle(&state).await;
    engine.finish().await;
}

#[tokio::test]
async fn a_full_queue_drops_a_renewal_and_counts_it() {
    let engine = Engine::sqlite().await;
    let state = DbState::with_timings(
        engine.db.clone(),
        Timings {
            queue: 4,
            ..quick()
        },
    );
    let who = owner();
    state
        .persist(who, vec![register(&guid(1), PS, None)])
        .await
        .unwrap();
    // the writer cannot reach the database
    let held = engine.db.begin().await.unwrap();
    for _ in 0..20 {
        state.shared.push(Write::Renew {
            who,
            shell_id: normalise(&guid(1)),
        });
    }
    assert!(state.dropped() >= 10, "{}", state.dropped());
    assert!(state.queued() <= 5);
    held.rollback().await.unwrap();
    settle(&state).await;
    engine.finish().await;
}

#[tokio::test]
async fn a_detach_waits_for_room_in_a_full_queue_and_is_applied() {
    let engine = Engine::sqlite().await;
    let state = DbState::with_timings(
        engine.db.clone(),
        Timings {
            queue: 4,
            ..quick()
        },
    );
    let who = owner();
    let this = session(1);
    state
        .persist(who, vec![register(&guid(1), PS, Some(this))])
        .await
        .unwrap();
    // the writer cannot reach the database
    let held = engine.db.begin().await.unwrap();
    for n in 0..20 {
        state.enqueue(who, vec![attach(&guid(1), session(10 + n), None)]);
    }
    state.enqueue(who, vec![detach(&guid(1))]);
    // nothing was dropped on the way: the detach is waiting
    assert_eq!(state.dropped(), 0);
    held.rollback().await.unwrap();
    settle(&state).await;
    assert!(row(&engine.db, who, &guid(1)).await.unwrap().detached);
    engine.finish().await;
}

#[tokio::test]
async fn a_database_error_is_state_unavailable_and_never_a_stranger() {
    let engine = Engine::sqlite().await;
    let state = DbState::with_timings(engine.db.clone(), quick());
    let who = owner();
    state
        .persist(who, vec![register(&guid(1), PS, None)])
        .await
        .unwrap();
    let fresh = DbState::with_timings(engine.db.clone(), quick());

    let held = engine.db.begin().await.unwrap();
    // nothing cached: the answer is an error, not "unknown" or "not the owner"
    assert_eq!(fresh.prepare(who, Some(&guid(1))).await, Err(StateFailed));
    assert_eq!(
        fresh.prepare(owner(), Some(&guid(1))).await,
        Err(StateFailed)
    );
    assert_eq!(
        fresh.persist(who, vec![register(&guid(2), PS, None)]).await,
        Err(StateFailed)
    );
    assert_eq!(fresh.remove(who, &guid(1)).await, Err(StateFailed));
    held.rollback().await.unwrap();

    // and it works again once the database does
    assert_eq!(
        fresh.prepare(who, Some(&guid(1))).await.unwrap().ownership,
        Ownership::Owner
    );
    assert!(row(&engine.db, who, &guid(2)).await.is_none());
    engine.finish().await;
}

#[tokio::test]
async fn the_statement_timeouts_and_attempts_fit_the_bound_of_the_answer() {
    // the relay gives the state of an answer 15 s: three attempts of 4 s with
    // the pauses between them end before
    let timings = Timings::default();
    let longest = timings.statement * timings.attempts + timings.backoff + timings.backoff * 2;
    assert!(longest < Duration::from_secs(15), "{longest:?}");
}

#[tokio::test]
async fn a_persist_with_several_effects_stops_at_the_register_that_fails() {
    let engine = Engine::sqlite().await;
    let state = DbState::with_timings(engine.db.clone(), quick());
    let who = owner();
    let held = engine.db.begin().await.unwrap();
    let outcome = state
        .persist(
            who,
            vec![
                register(&guid(1), PS, None),
                attach(&guid(1), session(1), None),
            ],
        )
        .await;
    assert_eq!(outcome, Err(StateFailed));
    // the effect behind the failed one was not queued
    assert_eq!(state.queued(), 0);
    held.rollback().await.unwrap();
    engine.finish().await;
}

#[tokio::test]
async fn a_claim_is_never_stored_later_than_it_was_made() {
    use warpgate_db_entities::WinRmSession;

    // MySQL keeps whole seconds and rounds: a claim made 0.75 s into a second
    // would read as made in the next one, and as younger than it is
    let made = OffsetDateTime::from_unix_timestamp(1_700_000_000)
        .unwrap()
        .replace_nanosecond(750_000_000)
        .unwrap();
    for engine in engines().await {
        let name = engine.name;
        let claimant = UserSessionId(Uuid::new_v4());
        let key = format!("k-{}", Uuid::new_v4());
        let claim = WinRmSession::claim(&engine.db, &key, claimant, made, None)
            .await
            .unwrap();
        assert!(matches!(claim, WinRmSession::Claim::Won), "{name}");
        let row = WinRmSession::Entity::find_by_id(key)
            .one(&engine.db)
            .await
            .unwrap()
            .unwrap();
        assert!(row.created <= made, "{name}: {} > {made}", row.created);
        assert!(made - row.created < Duration::from_secs(1), "{name}");
        engine.finish().await;
    }
}

/// A claim whose first attempt was applied but reported as failed is ours, not lost.
#[tokio::test]
async fn a_claim_that_applied_before_it_timed_out_is_not_read_as_lost() {
    use std::sync::atomic::{AtomicU32, Ordering};
    let engine = &engines().await[0];
    let state = DbState::with_timings(engine.db.clone(), quick());
    let calls = AtomicU32::new(0);
    let held = state
        .shared
        .retried_claim(
            || async {
                // the first attempt is lost on the way back, the second changes nothing
                match calls.fetch_add(1, Ordering::SeqCst) {
                    0 => Err(DbErr::Custom("connection reset".into())),
                    _ => Ok(0),
                }
            },
            || async { Ok(true) },
        )
        .await
        .unwrap();
    assert!(held);
    // with no doubt about the first attempt, nothing changed means somebody else has it
    let lost = state
        .shared
        .retried_claim(|| async { Ok(0) }, || async { Ok(true) })
        .await
        .unwrap();
    assert!(!lost);
}

// ---- shells that need a credential ----

async fn insert_target(db: &DatabaseConnection, id: TargetId, options: serde_json::Value) {
    use sea_orm::ActiveModelTrait;
    use warpgate_db_entities::Target;
    Target::ActiveModel {
        id: Set(id),
        name: Set(format!("t-{}", id.0.simple())),
        description: Set(String::new()),
        kind: Set(Target::TargetKind::WinRm),
        options: Set(options),
        ticket_requests_disabled: Set(false),
        ticket_require_approval: Set(false),
        require_approval: Set(false),
        ..Default::default()
    }
    .insert(db)
    .await
    .unwrap();
}

async fn needs_credential(db: &DatabaseConnection, who: ShellOwner, id: &str) -> bool {
    WinRmShell::Entity::find_by_id((who.user, who.target, id.to_owned()))
        .one(db)
        .await
        .unwrap()
        .unwrap()
        .needs_credential
}

#[tokio::test]
async fn a_shell_of_an_ask_at_connect_target_is_marked_when_it_is_stored() {
    use serde_json::json;
    for engine in engines().await {
        let state = DbState::new(engine.db.clone());
        let (asking, stored, unknown) = (owner(), owner(), owner());
        insert_target(
            &engine.db,
            asking.target,
            json!({"winrm": {"host": "h", "auth": {"kind": "ask_at_connect"}}}),
        )
        .await;
        insert_target(
            &engine.db,
            stored.target,
            json!({"winrm": {"host": "h", "auth": {"kind": "basic", "password": ""}}}),
        )
        .await;
        for who in [asking, stored, unknown] {
            state
                .persist(who, vec![register(&guid(1), PS, Some(Uuid::new_v4()))])
                .await
                .unwrap();
        }
        assert!(needs_credential(&engine.db, asking, &guid(1)).await);
        assert!(!needs_credential(&engine.db, stored, &guid(1)).await);
        // a target that cannot be found is not taken for one that asks
        assert!(!needs_credential(&engine.db, unknown, &guid(1)).await);
        assert!(state.target_asks_at_connect(asking.target).await);
        assert!(!state.target_asks_at_connect(stored.target).await);
        // the mark comes back on the shell that a cleanup reads
        let shells = state
            .claim_unclaimed(NodeId(Uuid::new_v4()), {
                let row = WinRmShell::Entity::find_by_id((asking.user, asking.target, guid(1)))
                    .one(&engine.db)
                    .await
                    .unwrap()
                    .unwrap();
                row.last_session_id.unwrap().0
            })
            .await
            .unwrap();
        assert_eq!(shells.len(), 1);
        assert!(shells[0].needs_credential, "{}", engine.name);
        engine.finish().await;
    }
}

#[tokio::test]
async fn ended_sessions_are_listed_apart_for_shells_that_need_a_credential() {
    let engine = &engines().await[0];
    let state = DbState::new(engine.db.clone());
    let (plain, asking) = (owner(), owner());
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    state
        .persist(plain, vec![register(&guid(1), PS, Some(a))])
        .await
        .unwrap();
    state
        .persist(asking, vec![register(&guid(2), PS, Some(b))])
        .await
        .unwrap();
    {
        use sea_orm::sea_query::Expr;
        use sea_orm::{ColumnTrait, QueryFilter};
        WinRmShell::Entity::update_many()
            .col_expr(WinRmShell::Column::NeedsCredential, Expr::value(true))
            .filter(WinRmShell::Column::UserId.eq(asking.user))
            .exec(&engine.db)
            .await
            .unwrap();
    }
    let later = OffsetDateTime::now_utc() + time::Duration::hours(1);
    assert_eq!(
        state.ended_sessions_with_shells(later, 10).await.unwrap(),
        [a]
    );
    assert_eq!(
        state
            .ended_sessions_needing_credential(later, 10)
            .await
            .unwrap(),
        [b]
    );
}
