//! Two nodes on one database, each with its own state and correlator and no
//! sockets: a connection that finds the session of another node joins it
//! (SQLite always, PostgreSQL and MySQL when configured: see
//! `shell_store::testing`).

use std::sync::atomic::AtomicU32;
use std::time::Duration;

use sea_orm::{ActiveModelTrait, Set};
use tokio::sync::Notify;
use uuid::Uuid;
use warpgate_common::auth::AuthStateUserInfo;
use warpgate_common::{
    Target, TargetId, TargetOptions, TargetSessionId, TargetWinRmOptions, UserId, UserSessionId,
};
use warpgate_core::rate_limiting::RateLimiterRegistry;
use warpgate_core::{
    AuthStateStore, CachedParameter, CloseCause, SessionsFilter, State, TargetAuthorization,
    TargetSessionStart, UserSessionStateInit,
};
use warpgate_db_entities::{Node, Parameters, UserSession, WinRmSessionPresence};

use super::*;
use crate::PROTOCOL_NAME;

fn winrm_target() -> Target {
    Target {
        id: TargetId(Uuid::new_v4()),
        name: "windows".into(),
        description: String::new(),
        allow_roles: vec![],
        options: TargetOptions::WinRm(serde_json::from_str(r#"{"host":"win.example"}"#).unwrap()),
        rate_limit_bytes_per_second: None,
        group_id: None,
        ticket_max_duration_seconds: None,
        ticket_requests_disabled: false,
        ticket_require_approval: false,
        require_approval: false,
        ticket_max_uses: None,
        provider: None,
    }
}

/// One node: its state (which holds the user sessions of the node), its
/// correlator and the number of sessions it opened.
struct TestNode {
    state: Arc<Mutex<State>>,
    correlator: Arc<Mutex<RequestCorrelator>>,
    link: ClusterLink,
    opened: Arc<AtomicU32>,
}

fn test_node(engine: &Engine, max_age: Duration) -> TestNode {
    test_node_with(
        engine,
        CorrelatorLimits {
            session_max_age: max_age,
            ..CorrelatorLimits::default()
        },
    )
}

fn test_node_with(engine: &Engine, limits: CorrelatorLimits) -> TestNode {
    let db = &engine.db;
    let node = NodeId(Uuid::new_v4());
    let rate_limiters = Arc::new(Mutex::new(RateLimiterRegistry::new(db.clone())));
    let policy = Arc::new(CachedParameter::new(db.clone(), |db| {
        Box::pin(Parameters::Entity::post_quantum_policy(db))
    }));
    let state = State::new(
        db,
        &rate_limiters,
        node,
        policy,
        &Arc::new(AuthStateStore::without_request_recording()),
    );
    let link = ClusterLink::new(db.clone(), node, DbState::new(db.clone()));
    let live = LiveLimits::default();
    live.set(limits);
    TestNode {
        state,
        correlator: RequestCorrelator::clustered(live, link.clone()),
        link,
        opened: Arc::default(),
    }
}

/// A target the way `correlate` is called with one.
struct Login {
    user: AuthStateUserInfo,
    target: Target,
    key: CorrelationKey,
}

fn login() -> Login {
    let user = AuthStateUserInfo {
        id: UserId(Uuid::new_v4()),
        username: "alice".into(),
    };
    let target = winrm_target();
    let key = CorrelationKey {
        user_id: user.id,
        target_id: target.id,
        ip: IpAddr::from([10, 0, 0, 1]),
        credential: TransportCredential::Password,
    };
    Login { user, target, key }
}

fn authorization(login: &Login) -> TargetAuthorization<TargetWinRmOptions> {
    TargetAuthorization::new(
        login.user.clone(),
        login.target.clone(),
        PROTOCOL_NAME,
        None,
    )
    .narrow()
    .unwrap()
}

fn observer_for(handle: &WarpgateServerHandle, login: &Login) -> ExchangeObserver {
    ExchangeObserver::new(crate::audit::SessionAuditContext {
        session_id: handle.user_session_id().0,
        user_id: login.user.id,
        username: login.user.username.clone(),
        target_id: login.target.id,
        target_name: login.target.name.clone(),
        client_ip: None,
    })
}

/// What a connection that has just been accepted has: a provisional user
/// session of its own.
async fn connection(
    node: &TestNode,
    login: &Login,
) -> (Arc<Mutex<WarpgateServerHandle>>, SessionEnd) {
    let (session_handle, closed) = WinRmSessionHandle::new();
    let handle = State::register_node_local_user_session(
        &node.state,
        PROTOCOL_NAME,
        UserSessionStateInit {
            remote_address: None,
            handle: Box::new(session_handle),
        },
    )
    .await
    .unwrap();
    handle.lock().await.mark_provisional();
    handle
        .lock()
        .await
        .set_user_info(login.user.clone())
        .await
        .unwrap();
    (handle, closed)
}

/// One login on `node`. `approval` holds the opener's admission back until it
/// is notified; the opener counts itself in `node.opened`.
async fn login_on(
    node: &TestNode,
    login: &Login,
    approval: Option<Arc<Notify>>,
) -> Result<Joined, CorrelateError> {
    let (handle, closed) = connection(node, login).await;
    let (opener, opened) = (handle.clone(), node.opened.clone());
    let state = node.state.clone();
    correlate(
        &node.correlator,
        login.key.clone(),
        handle,
        closed,
        async || {
            if let Some(approval) = approval {
                approval.notified().await;
            }
            let admitted = opener
                .lock()
                .await
                .start_target_session(authorization(login))
                .await
                .map_err(|_| Denied)?;
            let TargetSessionStart::Started(admitted) = admitted else {
                return Err(Denied);
            };
            opened.fetch_add(1, Ordering::SeqCst);
            let observer = observer_for(&*opener.lock().await, login);
            Ok(WinRmTargetSession::new(admitted, observer))
        },
        async |request: JoinRequest| {
            let view = State::adopt_user_session(
                &state,
                request.claimant,
                PROTOCOL_NAME,
                UserSessionStateInit {
                    remote_address: None,
                    handle: Box::new(request.handle),
                },
            )
            .await;
            let started = view
                .lock()
                .await
                .start_target_session(authorization(login))
                .await
                .map_err(|_| Denied)?;
            let TargetSessionStart::Started(admitted) = started else {
                return Err(Denied);
            };
            if admitted.id() != request.target_session {
                return Err(Denied);
            }
            let observer = observer_for(&*view.lock().await, login);
            Ok(JoinedView {
                view,
                session: WinRmTargetSession::new(admitted, observer),
            })
        },
    )
    .await
}

async fn presence_age(
    db: &DatabaseConnection,
    session: UserSessionId,
    node: NodeId,
) -> Option<Duration> {
    WinRmSessionPresence::Entity::find_by_id((session, node))
        .one(db)
        .await
        .unwrap()
        .map(|row| (OffsetDateTime::now_utc() - row.last_active).unsigned_abs())
}

fn session_of(joined: &Joined) -> TargetSessionId {
    joined.session.admitted.id()
}

async fn user_session_of(node: &TestNode, login: &Login) -> UserSessionId {
    let correlator = node.correlator.lock().await;
    correlator.entries.get(&login.key).unwrap().session
}

#[tokio::test]
async fn a_second_node_joins_the_session_of_the_first_without_a_second_approval() {
    for engine in engines().await {
        let name = engine.name;
        let (a, b) = (
            test_node(&engine, Duration::from_hours(12)),
            test_node(&engine, Duration::from_hours(12)),
        );
        let login = login();

        assert!(!RequestCorrelator::joins(&b.correlator, &login.key).await);
        let opened = login_on(&a, &login, None).await.unwrap();
        assert!(opened.opened_here, "{name}");
        assert!(RequestCorrelator::joins(&b.correlator, &login.key).await);
        assert!(!RequestCorrelator::joins(&a.correlator, &key_of(user())).await);

        let joined = login_on(&b, &login, None).await.unwrap();
        assert!(!joined.opened_here, "{name}");
        assert_eq!(session_of(&joined), session_of(&opened), "{name}");
        assert_eq!(a.opened.load(Ordering::SeqCst), 1);
        assert_eq!(b.opened.load(Ordering::SeqCst), 0);

        // the second node is in the session, which it does not own
        let owner_session = user_session_of(&a, &login).await;
        assert_eq!(user_session_of(&b, &login).await, owner_session);
        assert!(
            presence_age(&engine.db, owner_session, b.link.node)
                .await
                .is_some(),
            "{name}"
        );
        assert!(!b.correlator.lock().await.entries[&login.key].owner);

        // the next connection of the node is a local hit: the same session
        let again = login_on(&b, &login, None).await.unwrap();
        assert!(!again.opened_here);
        assert!(Arc::ptr_eq(&again.session, &joined.session), "{name}");
        engine.finish().await;
    }
}

#[tokio::test]
async fn a_joiner_waits_for_the_approval_of_the_opener_and_follows_its_outcome() {
    for engine in engines().await {
        let name = engine.name;
        let (a, b) = (
            test_node(&engine, Duration::from_hours(12)),
            test_node(&engine, Duration::from_hours(12)),
        );
        let b = Arc::new(b);

        // admitted
        let login = Arc::new(login());
        let approval = Arc::new(Notify::new());
        let opener = {
            let (approval, login) = (approval.clone(), login.clone());
            let a = Arc::new(a);
            let a2 = a.clone();
            let task = tokio::spawn(async move { login_on(&a2, &login, Some(approval)).await });
            (a, task)
        };
        // the opener holds the claim, still pending
        for _ in 0..100 {
            if RequestCorrelator::joins(&b.correlator, &login.key).await {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let joiner = {
            let (b, login) = (b.clone(), login.clone());
            tokio::spawn(async move { login_on(&b, &login, None).await })
        };
        tokio::time::sleep(Duration::from_millis(300)).await;
        if joiner.is_finished() {
            panic!(
                "{name}: waits for the approval: {:?}",
                joiner.await.unwrap().err()
            );
        }
        approval.notify_one();
        let opened = opener.1.await.unwrap().unwrap();
        let joined = joiner.await.unwrap().unwrap();
        assert!(!joined.opened_here, "{name}");
        assert_eq!(session_of(&joined), session_of(&opened), "{name}");
        assert_eq!(b.opened.load(Ordering::SeqCst), 0);

        // refused: the opener is denied, the joiner is not admitted by it
        let login = Arc::new(self::login());
        let (a, b) = (
            Arc::new(test_node(&engine, Duration::from_hours(12))),
            Arc::new(test_node(&engine, Duration::from_hours(12))),
        );
        let denied = tokio::spawn({
            let (a, login) = (a.clone(), login.clone());
            async move { login_on_denied(&a, &login).await }
        });
        for _ in 0..100 {
            if RequestCorrelator::joins(&b.correlator, &login.key).await {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let joiner = tokio::spawn({
            let (b, login) = (b.clone(), login.clone());
            // a connection that expected to join cannot open a session of its own
            async move { login_on_refused_to_open(&b, &login).await }
        });
        assert_eq!(denied.await.unwrap(), Err(CorrelateError::Denied), "{name}");
        assert_eq!(joiner.await.unwrap(), Err(CorrelateError::Denied), "{name}");
        assert_eq!(
            claimant(&engine.db, &login.key).await,
            None,
            "{name}: the claim is released"
        );
        engine.finish().await;
    }
}

/// An opener whose approval is refused.
async fn login_on_denied(node: &TestNode, login: &Login) -> Result<(), CorrelateError> {
    let (handle, closed) = connection(node, login).await;
    // holds the claim for a moment before refusing
    correlate(
        &node.correlator,
        login.key.clone(),
        handle,
        closed,
        async || {
            tokio::time::sleep(Duration::from_millis(400)).await;
            Err(Denied)
        },
        async |_request: JoinRequest| Err(Denied),
    )
    .await
    .map(|_| ())
}

/// A connection whose auth state says it joins: opening is refused.
async fn login_on_refused_to_open(node: &TestNode, login: &Login) -> Result<(), CorrelateError> {
    let (handle, closed) = connection(node, login).await;
    correlate(
        &node.correlator,
        login.key.clone(),
        handle,
        closed,
        async || Err(Denied),
        async |_request: JoinRequest| Err(Denied),
    )
    .await
    .map(|_| ())
}

#[tokio::test]
async fn a_node_that_lost_its_connections_joins_through_the_database() {
    for engine in engines().await {
        let name = engine.name;
        let (a, b) = (
            test_node(&engine, Duration::from_hours(12)),
            test_node(&engine, Duration::from_hours(12)),
        );
        let login = login();
        let opened = login_on(&a, &login, None).await.unwrap();
        let first = login_on(&b, &login, None).await.unwrap();
        let session = user_session_of(&a, &login).await;
        let target_session = session_of(&opened);
        let old_session = first.session.clone();
        drop(first);

        // within the linger a connection is a free local hit, which starts the
        // linger over and leaves the presence row to the next round
        engine_age_presence(&engine.db, session, b.link.node, Duration::from_secs(50)).await;
        quiet_for(&b, &login, Duration::from_secs(10)).await;
        let hit = login_on(&b, &login, None).await.unwrap();
        assert!(Arc::ptr_eq(&hit.session, &old_session), "{name}");
        assert!(
            presence_age(&engine.db, session, b.link.node)
                .await
                .unwrap()
                >= Duration::from_secs(49),
            "{name}: no write"
        );
        assert!(
            b.correlator.lock().await.entries[&login.key]
                .quiet_since
                .is_none()
        );
        drop(hit);

        // after it, the connection goes through the joiner transaction, which
        // writes the presence row before anything else can end the session
        quiet_for(&b, &login, Duration::from_secs(25)).await;
        let late = login_on(&b, &login, None).await.unwrap();
        assert!(!late.opened_here);
        assert_eq!(session_of(&late), target_session, "{name}");
        assert!(!Arc::ptr_eq(&late.session, &old_session), "{name}");
        assert!(
            presence_age(&engine.db, session, b.link.node)
                .await
                .unwrap()
                < Duration::from_secs(10),
            "{name}"
        );
        assert_eq!(a.opened.load(Ordering::SeqCst), 1);
        assert_eq!(b.opened.load(Ordering::SeqCst), 0);
        engine.finish().await;
    }
}

async fn engine_age_presence(
    db: &DatabaseConnection,
    session: UserSessionId,
    node: NodeId,
    age: Duration,
) {
    WinRmSessionPresence::touch(db, session, node, ago(age))
        .await
        .unwrap();
}

/// Makes the entry of `login` on `node` look as if its last connection closed `age` ago
async fn quiet_for(node: &TestNode, login: &Login, age: Duration) {
    let mut correlator = node.correlator.lock().await;
    let entry = correlator.entries.get_mut(&login.key).unwrap();
    assert_eq!(entry.connections.load(Ordering::SeqCst), 0);
    entry.quiet_since = Some(Instant::now().checked_sub(age).unwrap());
}

#[tokio::test]
async fn the_owner_ending_the_session_and_a_joiner_never_both_win() {
    for engine in engines().await {
        let name = engine.name;
        for round in 0..10 {
            let (a, b) = (
                test_node(&engine, Duration::from_hours(12)),
                test_node(&engine, Duration::from_hours(12)),
            );
            let login = login();
            let opened = login_on(&a, &login, None).await.unwrap();
            let target_session = session_of(&opened);
            let session = user_session_of(&a, &login).await;
            drop(opened);
            // the owner has decided to end the session
            let idle = {
                let mut correlator = a.correlator.lock().await;
                let entry = correlator.entries.get_mut(&login.key).unwrap();
                entry.gone = true;
                Idle {
                    key: login.key.clone(),
                    session,
                    slot: entry.slot.clone(),
                    connections: entry.connections.clone(),
                    last_active: entry.last_active.clone(),
                    gone: true,
                }
            };
            let barrier = Arc::new(Barrier::new(2));
            let join = tokio::spawn({
                let barrier = barrier.clone();
                let login_key = login.key.clone();
                let b_correlator = b.correlator.clone();
                let state = b.state.clone();
                let (user, target) = (login.user.clone(), login.target.clone());
                async move {
                    let node = TestNode {
                        state,
                        correlator: b_correlator,
                        link: b.link,
                        opened: b.opened,
                    };
                    let login = Login {
                        user,
                        target,
                        key: login_key,
                    };
                    barrier.wait().await;
                    login_on(&node, &login, None).await
                }
            });
            barrier.wait().await;
            let ended = a.link.end_idle(&idle).await;
            let result = join.await.unwrap();
            match result {
                // joined: the session stands, so the owner must have kept it
                Ok(joined) if !joined.opened_here => {
                    assert!(!ended, "{name} {round}: joined a session that ended");
                    assert_eq!(session_of(&joined), target_session);
                }
                // a session of its own: the owner's end came first
                Ok(_) => assert!(ended, "{name} {round}"),
                Err(error) => panic!("{name} {round}: {error:?}"),
            }
        }
        engine.finish().await;
    }
}

/// Ends the user session in the database, as closing its handle does.
async fn end_in_database(db: &DatabaseConnection, session: UserSessionId) {
    UserSession::Entity::update_many()
        .col_expr(
            UserSession::Column::Ended,
            sea_orm::sea_query::Expr::value(OffsetDateTime::now_utc()),
        )
        .filter(UserSession::Column::Id.eq(session))
        .exec(db)
        .await
        .unwrap();
}

/// A node in the node list.
async fn listed(db: &DatabaseConnection, node: NodeId) {
    Node::ActiveModel {
        id: Set(node),
        address: Set("127.0.0.1:8888".into()),
        hostname: Set("node".into()),
        last_seen: Set(OffsetDateTime::now_utc()),
        tls_spki_sha256: Set(None),
        encryption_key_fingerprint: Set(None),
    }
    .insert(db)
    .await
    .unwrap();
}

#[tokio::test]
async fn a_graceful_stop_of_the_owner_ends_its_sessions_without_refusing_the_next_login() {
    for engine in engines().await {
        let name = engine.name;
        let (a, b) = (
            test_node(&engine, Duration::from_hours(12)),
            test_node(&engine, Duration::from_hours(12)),
        );
        let login = login();
        let opened = login_on(&a, &login, None).await.unwrap();
        let joined = login_on(&b, &login, None).await.unwrap();
        let session = user_session_of(&a, &login).await;
        let who = ShellOwner {
            user: login.user.id,
            target: login.target.id,
        };
        DbState::new(engine.db.clone())
            .persist(
                who,
                vec![ShellEffect::Register {
                    shell_id: "11111111-1111-1111-1111-111111111111".into(),
                    resource_uri: None,
                    client_session_id: None,
                    session: Some(session.0),
                }],
            )
            .await
            .unwrap();

        let stopped = RequestCorrelator::stop(&a.correlator).await;
        assert_eq!(stopped.held.len(), 1, "{name}");
        assert_eq!(stopped.ended, vec![session], "{name}");
        assert_eq!(opened.end.reason(), Some(EndReason::Shutdown), "{name}");
        assert!(opened.ending.load(Ordering::SeqCst), "{name}");
        // the claim went with the session, and its shells are claimed by the stopping node
        assert_eq!(claimant(&engine.db, &login.key).await, None, "{name}");
        let rows = WinRmShell::Entity::find().all(&engine.db).await.unwrap();
        assert_eq!(rows.len(), 1, "{name}");
        assert_eq!(rows[0].cleanup_node_id, Some(a.link.node), "{name}");

        // the owner's handle closes the user session; the peer notices
        end_in_database(&engine.db, session).await;
        let plan = b.correlator.lock().await.plan();
        b.link.poll_ended(&plan.watch).await;
        assert!(joined.closed.is_cancelled(), "{name}");
        assert!(joined.ending.load(Ordering::SeqCst), "{name}");
        // no kill is remembered: the client is served at once, by a session of its own
        let again = login_on(&b, &login, None).await.unwrap();
        assert!(again.opened_here, "{name}");
        engine.finish().await;
    }
}

#[tokio::test]
async fn a_stop_leaves_the_shells_alone_when_the_setting_for_kills_is_off() {
    for engine in engines().await {
        let name = engine.name;
        Parameters::Entity::update_many()
            .col_expr(
                Parameters::Column::WinrmCleanupShellsOnKill,
                sea_orm::sea_query::Expr::value(false),
            )
            .exec(&engine.db)
            .await
            .unwrap();
        let a = test_node(&engine, Duration::from_hours(12));
        let login = login();
        let opened = login_on(&a, &login, None).await.unwrap();
        let session = user_session_of(&a, &login).await;
        let who = ShellOwner {
            user: login.user.id,
            target: login.target.id,
        };
        DbState::new(engine.db.clone())
            .persist(
                who,
                vec![ShellEffect::Register {
                    shell_id: "22222222-2222-2222-2222-222222222222".into(),
                    resource_uri: None,
                    client_session_id: None,
                    session: Some(session.0),
                }],
            )
            .await
            .unwrap();
        RequestCorrelator::stop(&a.correlator).await;
        assert_eq!(opened.end.reason(), Some(EndReason::Shutdown), "{name}");
        let rows = WinRmShell::Entity::find().all(&engine.db).await.unwrap();
        assert_eq!(rows.len(), 1, "{name}");
        assert_eq!(rows[0].cleanup_node_id, None, "{name}: nothing is claimed");
        engine.finish().await;
    }
}

#[tokio::test]
async fn an_end_by_a_lost_node_reaches_the_peer_as_a_loss_and_still_refuses_logins() {
    for engine in engines().await {
        let name = engine.name;
        let (a, b) = (
            test_node(&engine, Duration::from_hours(12)),
            test_node(&engine, Duration::from_hours(12)),
        );
        let login = login();
        let _opened = login_on(&a, &login, None).await.unwrap();
        let joined = login_on(&b, &login, None).await.unwrap();
        let session = user_session_of(&a, &login).await;

        // the node is not in the node list (the reaper removed it) and its sessions were ended
        end_in_database(&engine.db, session).await;
        let plan = b.correlator.lock().await.plan();
        b.link.poll_ended(&plan.watch).await;
        assert_eq!(joined.end.reason(), Some(EndReason::NodeLost), "{name}");
        assert_eq!(
            login_on(&b, &login, None).await.err(),
            Some(CorrelateError::Killed),
            "{name}"
        );
        engine.finish().await;
    }
}

/// What the reaper does on a node that holds a connection of the session: it
/// ends the session in the database, then closes the live handles of this node.
async fn reaper_closes(node: &TestNode, session: UserSessionId, cause: CloseCause) {
    State::close_local_sessions(
        &node.state,
        &SessionsFilter::Sessions { ids: vec![session] },
        cause,
    )
    .await;
}

#[tokio::test]
async fn the_close_by_the_reaper_names_the_loss_before_the_poll_looks() {
    for engine in engines().await {
        let name = engine.name;
        let (a, b) = (
            test_node(&engine, Duration::from_hours(12)),
            test_node(&engine, Duration::from_hours(12)),
        );
        let login = login();
        let _opened = login_on(&a, &login, None).await.unwrap();
        let joined = login_on(&b, &login, None).await.unwrap();
        let session = user_session_of(&a, &login).await;

        end_in_database(&engine.db, session).await;
        reaper_closes(&b, session, CloseCause::NodeLost).await;
        assert!(joined.closed.is_cancelled(), "{name}");
        assert_eq!(joined.end.reason(), Some(EndReason::NodeLost), "{name}");

        // the poll that comes after does not change it, and the refusal window stays
        let plan = b.correlator.lock().await.plan();
        b.link.poll_ended(&plan.watch).await;
        assert_eq!(joined.end.reason(), Some(EndReason::NodeLost), "{name}");
        assert_eq!(
            login_on(&b, &login, None).await.err(),
            Some(CorrelateError::Killed),
            "{name}"
        );
        engine.finish().await;
    }
}

#[tokio::test]
async fn an_administrator_close_on_the_node_that_joined_reads_as_a_kill() {
    for engine in engines().await {
        let name = engine.name;
        let (a, b) = (
            test_node(&engine, Duration::from_hours(12)),
            test_node(&engine, Duration::from_hours(12)),
        );
        let login = login();
        let _opened = login_on(&a, &login, None).await.unwrap();
        let joined = login_on(&b, &login, None).await.unwrap();
        let session = user_session_of(&a, &login).await;

        end_in_database(&engine.db, session).await;
        reaper_closes(&b, session, CloseCause::Requested).await;
        assert_eq!(joined.end.reason(), Some(EndReason::AdminKill), "{name}");
        engine.finish().await;
    }
}

#[tokio::test]
async fn an_end_from_outside_reaches_the_node_that_joined_and_refuses_its_logins() {
    for engine in engines().await {
        let name = engine.name;
        let (a, b) = (
            test_node(&engine, Duration::from_hours(12)),
            test_node(&engine, Duration::from_hours(12)),
        );
        let login = login();
        let _opened = login_on(&a, &login, None).await.unwrap();
        let joined = login_on(&b, &login, None).await.unwrap();
        let session = user_session_of(&a, &login).await;
        listed(&engine.db, a.link.node).await;

        // an administrator ends the session from the other node
        UserSession::Entity::update_many()
            .col_expr(
                UserSession::Column::Ended,
                sea_orm::sea_query::Expr::value(OffsetDateTime::now_utc()),
            )
            .filter(UserSession::Column::Id.eq(session))
            .exec(&engine.db)
            .await
            .unwrap();
        for node in [&a, &b] {
            let plan = node.correlator.lock().await.plan();
            node.link.poll_ended(&plan.watch).await;
        }
        assert!(joined.end.is_ended(), "{name}");
        assert_eq!(joined.end.reason(), Some(EndReason::AdminKill), "{name}");
        assert!(joined.closed.is_cancelled(), "{name}");

        // a login within the kill window is refused on both nodes
        for node in [&a, &b] {
            assert_eq!(
                login_on(node, &login, None).await.err(),
                Some(CorrelateError::Killed),
                "{name}"
            );
        }
        engine.finish().await;
    }
}

#[tokio::test]
async fn a_claim_past_the_maximum_age_is_not_joined() {
    for engine in engines().await {
        let name = engine.name;
        // the claim is older than the session may be
        let (a, b) = (
            test_node(&engine, Duration::from_hours(12)),
            test_node(&engine, Duration::from_secs(1)),
        );
        let login = login();
        let opened = login_on(&a, &login, None).await.unwrap();
        tokio::time::sleep(Duration::from_millis(2500)).await;
        let own = login_on(&b, &login, None).await.unwrap();
        assert!(own.opened_here, "{name}");
        assert_ne!(session_of(&own), session_of(&opened), "{name}");
        engine.finish().await;
    }
}

/// What the stopping node does after `stop`: it tells a peer, which then closes
/// the local handles of the ended sessions for `Shutdown`.
async fn stop_tells(peer: &TestNode, stopped: &Stopped) {
    State::close_local_sessions(
        &peer.state,
        &SessionsFilter::Sessions {
            ids: stopped.ended.clone(),
        },
        CloseCause::Shutdown,
    )
    .await;
}

#[tokio::test]
async fn a_peer_told_of_a_stop_ends_its_view_at_once_and_remembers_no_kill() {
    for engine in engines().await {
        let name = engine.name;
        let (a, b) = (
            test_node(&engine, Duration::from_hours(12)),
            test_node(&engine, Duration::from_hours(12)),
        );
        let login = login();
        let _opened = login_on(&a, &login, None).await.unwrap();
        let joined = login_on(&b, &login, None).await.unwrap();
        let session = user_session_of(&a, &login).await;
        DbState::new(engine.db.clone())
            .persist(
                ShellOwner {
                    user: login.user.id,
                    target: login.target.id,
                },
                vec![ShellEffect::Register {
                    shell_id: "33333333-3333-3333-3333-333333333333".into(),
                    resource_uri: None,
                    client_session_id: None,
                    session: Some(session.0),
                }],
            )
            .await
            .unwrap();

        let stopped = RequestCorrelator::stop(&a.correlator).await;
        assert_eq!(stopped.ended, vec![session], "{name}");
        // no poll has run: the peer is told
        assert!(!joined.closed.is_cancelled(), "{name}");
        stop_tells(&b, &stopped).await;
        assert!(joined.closed.is_cancelled(), "{name}");
        assert_eq!(joined.end.reason(), Some(EndReason::Shutdown), "{name}");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(b.correlator.lock().await.killed.is_empty(), "{name}");

        // a client that reconnects at once is served by a session of its own
        let again = login_on(&b, &login, None).await.unwrap();
        assert!(again.opened_here, "{name}");
        // the shells stay claimed by the stopping node, which closes them
        let rows = WinRmShell::Entity::find().all(&engine.db).await.unwrap();
        assert_eq!(rows.len(), 1, "{name}");
        assert_eq!(rows[0].cleanup_node_id, Some(a.link.node), "{name}");
        engine.finish().await;
    }
}

#[tokio::test]
async fn a_peer_that_is_not_told_of_a_stop_ends_its_view_by_the_poll() {
    for engine in engines().await {
        let name = engine.name;
        let (a, b) = (
            test_node(&engine, Duration::from_hours(12)),
            test_node(&engine, Duration::from_hours(12)),
        );
        let login = login();
        let _opened = login_on(&a, &login, None).await.unwrap();
        let joined = login_on(&b, &login, None).await.unwrap();
        let session = user_session_of(&a, &login).await;

        let stopped = RequestCorrelator::stop(&a.correlator).await;
        assert_eq!(stopped.ended, vec![session], "{name}");
        // the notification never arrived
        assert!(!joined.closed.is_cancelled(), "{name}");
        end_in_database(&engine.db, session).await;
        let plan = b.correlator.lock().await.plan();
        b.link.poll_ended(&plan.watch).await;
        assert!(joined.closed.is_cancelled(), "{name}");
        assert!(joined.ending.load(Ordering::SeqCst), "{name}");
        assert!(b.correlator.lock().await.killed.is_empty(), "{name}");
        let again = login_on(&b, &login, None).await.unwrap();
        assert!(again.opened_here, "{name}");
        engine.finish().await;
    }
}

// What a node that survives the loss of the owner of a session does with the
// shells it holds, in every order the events can come in: a shell is closed by
// the survivor's cleanup, or it is left to the sweeper, which takes it as a loss.
mod survivor {
    use std::sync::Mutex as StdMutex;

    use tokio::sync::Semaphore;
    use warpgate_db_entities::Parameters::WinRmPolicy;

    use super::*;
    use crate::cleanup::{
        CleanupOutcome, CleanupTrigger, clean_session_rows, ended_while_held, trigger_of_end,
    };
    use crate::sweeper::{Ages, Resolved, sweep_ended_sessions};

    const OK: CleanupOutcome = CleanupOutcome::Ok {
        already_gone: false,
    };

    fn guid(n: u128) -> String {
        Uuid::from_u128(n).hyphenated().to_string().to_uppercase()
    }

    /// The owner (`a`), the survivor (`b`) with a view of the session, and the
    /// rows the survivor shares with the owner.
    struct World<'a> {
        engine: &'a Engine,
        a: TestNode,
        b: TestNode,
        login: Login,
        joined: Joined,
        session: UserSessionId,
        who: ShellOwner,
        rows: DbState,
        /// Shells that were closed, with what closed them
        closed: StdMutex<Vec<(String, CleanupTrigger)>>,
    }

    async fn world(engine: &Engine) -> World<'_> {
        let (a, b) = (
            test_node(&engine, Duration::from_hours(12)),
            test_node(&engine, Duration::from_hours(12)),
        );
        let login = login();
        let _opened = login_on(&a, &login, None).await.unwrap();
        let joined = login_on(&b, &login, None).await.unwrap();
        let session = user_session_of(&a, &login).await;
        let who = ShellOwner {
            user: login.user.id,
            target: login.target.id,
        };
        let rows = DbState::new(engine.db.clone());
        World {
            engine,
            a,
            b,
            login,
            joined,
            session,
            who,
            rows,
            closed: StdMutex::default(),
        }
    }

    impl World<'_> {
        /// A `Create` that lands: the row of a new shell of the session
        async fn register(&self, n: u128) {
            self.rows
                .persist(
                    self.who,
                    vec![ShellEffect::Register {
                        shell_id: guid(n),
                        resource_uri: Some(PS.into()),
                        client_session_id: Some("uuid:client".into()),
                        session: Some(self.session.0),
                    }],
                )
                .await
                .unwrap();
        }

        /// The reaper ends the session in the database and closes the views
        async fn reap(&self) {
            end_in_database(&self.engine.db, self.session).await;
            reaper_closes(&self.b, self.session, CloseCause::NodeLost).await;
        }

        /// The view's entry is dropped by the vacuum: the node lets go of it
        async fn drop_view(&self) {
            let entry = self
                .b
                .correlator
                .lock()
                .await
                .entries
                .remove(&self.login.key);
            drop(entry);
        }

        /// What the survivor's watcher does: when the session ended while it
        /// was held, the cleanup of the session runs
        async fn watcher(&self) -> bool {
            let released = self.joined.released.clone().unwrap();
            if !ended_while_held(&self.joined.closed, &released).await {
                return false;
            }
            let ending = self.joined.ending.load(Ordering::SeqCst);
            self.clean(trigger_of_end(&self.joined.end, ending)).await;
            true
        }

        async fn clean(&self, trigger: CleanupTrigger) {
            let slots = Semaphore::new(4);
            let policy = WinRmPolicy {
                cleanup_on_kill: true,
                cleanup_on_expiry: true,
                ..WinRmPolicy::default()
            };
            clean_session_rows(
                &self.rows,
                self.b.link.node,
                &slots,
                self.session.0,
                trigger,
                &policy,
                |shells, _| async move { vec![OK; shells.len()] },
                |shell, _| {
                    self.closed
                        .lock()
                        .unwrap()
                        .push((shell.shell_id.clone(), trigger));
                },
            )
            .await;
        }

        /// One pass of the sweeper of the survivor, with no grace. The end of
        /// the session is dated back first: MySQL rounds a time to the second,
        /// which can put it in the future.
        async fn sweep(&self) {
            UserSession::Entity::update_many()
                .col_expr(
                    UserSession::Column::Ended,
                    sea_orm::sea_query::Expr::value(
                        OffsetDateTime::now_utc() - Duration::from_mins(1),
                    ),
                )
                .filter(UserSession::Column::Id.eq(self.session))
                .exec(&self.engine.db)
                .await
                .unwrap();
            let slots = Semaphore::new(4);
            let policy = WinRmPolicy {
                cleanup_on_kill: true,
                cleanup_on_expiry: true,
                ..WinRmPolicy::default()
            };
            sweep_ended_sessions(
                &self.rows,
                &self.engine.db,
                self.b.link.node,
                &slots,
                &policy,
                Ages {
                    ended: Duration::ZERO,
                    ..Ages::default()
                },
                |template| async move { Resolved::Found(template, ()) },
                |(), shells, _| async move { vec![OK; shells.len()] },
                |_, shell, trigger, _| {
                    self.closed
                        .lock()
                        .unwrap()
                        .push((shell.shell_id.clone(), trigger));
                },
            )
            .await;
        }

        async fn rows_left(&self) -> u64 {
            WinRmShell::Entity::find()
                .filter(WinRmShell::Column::UserId.eq(self.who.user))
                .count(&self.engine.db)
                .await
                .unwrap()
        }

        fn closed(&self) -> Vec<(String, CleanupTrigger)> {
            let mut closed = self.closed.lock().unwrap().clone();
            closed.sort_by(|x, y| x.0.cmp(&y.0));
            closed
        }
    }

    #[tokio::test]
    async fn a_shell_of_the_session_is_closed_by_the_survivor_when_the_view_is_dropped_with_the_end()
     {
        for engine in engines().await {
            let name = engine.name;
            let w = world(&engine).await;
            w.register(1).await;
            // the end and the release are both there before the watcher looks
            w.reap().await;
            w.drop_view().await;
            w.watcher().await;
            assert_eq!(w.closed(), [(guid(1), CleanupTrigger::NodeLost)], "{name}");
            assert_eq!(w.rows_left().await, 0, "{name}");
            drop(w);
            engine.finish().await;
        }
    }

    #[tokio::test]
    async fn a_shell_that_lands_after_the_cleanup_is_taken_by_the_sweeper_as_a_loss() {
        for engine in engines().await {
            let name = engine.name;
            let w = world(&engine).await;
            w.register(1).await;
            w.reap().await;
            w.watcher().await;
            // a Create that was in flight lands after the cleanup claimed
            w.register(2).await;
            assert_eq!(w.closed(), [(guid(1), CleanupTrigger::NodeLost)], "{name}");
            assert_eq!(w.rows_left().await, 1, "{name}");
            w.sweep().await;
            assert_eq!(
                w.closed(),
                [
                    (guid(1), CleanupTrigger::NodeLost),
                    (guid(2), CleanupTrigger::NodeLost)
                ],
                "{name}"
            );
            assert_eq!(w.rows_left().await, 0, "{name}");
            drop(w);
            engine.finish().await;
        }
    }

    #[tokio::test]
    async fn a_shell_of_a_view_that_was_let_go_before_the_loss_is_taken_by_the_sweeper() {
        for engine in engines().await {
            let name = engine.name;
            let w = world(&engine).await;
            w.register(1).await;
            // the node lets go of the view first (no connection for the linger),
            // and the owner is lost afterwards: nobody watches the session here
            w.drop_view().await;
            w.watcher().await;
            assert!(w.closed().is_empty(), "{name}: not ended, nothing owed yet");
            w.reap().await;
            w.sweep().await;
            assert_eq!(w.closed(), [(guid(1), CleanupTrigger::NodeLost)], "{name}");
            assert_eq!(w.rows_left().await, 0, "{name}");
            drop(w);
            engine.finish().await;
        }
    }

    #[tokio::test]
    async fn a_session_whose_claim_is_gone_still_has_its_shells_swept() {
        for engine in engines().await {
            let name = engine.name;
            let w = world(&engine).await;
            w.register(1).await;
            end_in_database(&w.engine.db, w.session).await;
            // the claim of the session is released before the survivor polls: the
            // end reads as the owner's own idle end, whose shells the owner dealt with
            WinRmSession::Entity::delete_many()
                .filter(WinRmSession::Column::UserSessionId.eq(w.session))
                .exec(&w.engine.db)
                .await
                .unwrap();
            let plan = w.b.correlator.lock().await.plan();
            w.b.link.poll_ended(&plan.watch).await;
            assert_eq!(w.joined.end.reason(), Some(EndReason::Idle), "{name}");
            w.watcher().await;
            assert_eq!(
                w.rows_left().await,
                1,
                "{name}: the cleanup claimed nothing"
            );
            w.sweep().await;
            assert_eq!(w.closed(), [(guid(1), CleanupTrigger::NodeLost)], "{name}");
            assert_eq!(w.rows_left().await, 0, "{name}");
            drop(w);
            engine.finish().await;
        }
    }

    /// A small deterministic generator, so that a failing round can be rerun.
    struct Seeded(u64);

    impl Seeded {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: usize) -> usize {
            usize::try_from(self.next() % n as u64).unwrap()
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Event {
        Reap,
        Release,
        Create,
        Watch,
    }

    /// Every order of the events of a node loss, picked by seed: shells that
    /// were there before, the reap, the release of the view, a `Create`
    /// landing, and the watcher of the session, which is polled some time
    /// after the first of the end and the release. Whatever the order, a
    /// sweep leaves no row behind, every shell is closed once and as a loss,
    /// and whenever the watcher finds the session ended (alone or together
    /// with the release) the survivor's own cleanup closes what it holds.
    #[tokio::test]
    async fn no_order_of_a_node_loss_leaves_a_shell_behind() {
        let rounds: u64 = std::env::var("WINRM_STRESS_ROUNDS")
            .ok()
            .and_then(|rounds| rounds.parse().ok())
            .unwrap_or(300);
        for engine in engines().await {
            let name = engine.name;
            // the servers are slower than memory
            let rounds = if name == "sqlite" {
                rounds
            } else {
                rounds / 10
            };
            let (mut ties, mut late_creates) = (0, 0);
            for round in 0..rounds {
                let mut rng =
                    Seeded(0x9E37_79B9_7F4A_7C15 ^ (round + 1).wrapping_mul(0x2545_F491_4F6C_DD1D));
                let w = world(&engine).await;
                let before = rng.below(3) as u128;
                for n in 0..before {
                    w.register(1 + n).await;
                }
                let mut events = vec![Event::Reap, Event::Release];
                if rng.below(2) == 1 {
                    events.push(Event::Create);
                }
                for i in (1..events.len()).rev() {
                    events.swap(i, rng.below(i + 1));
                }
                let first = events
                    .iter()
                    .position(|event| matches!(event, Event::Reap | Event::Release))
                    .unwrap();
                events.insert(first + 1 + rng.below(events.len() - first), Event::Watch);
                let created = events.contains(&Event::Create);
                let order = format!("{name} round {round} {events:?}");

                let mut watched = false;
                for event in &events {
                    match event {
                        Event::Reap => w.reap().await,
                        Event::Release => w.drop_view().await,
                        Event::Create => {
                            w.register(10).await;
                            late_creates += 1;
                        }
                        Event::Watch => {
                            let ended = w.joined.closed.is_cancelled();
                            let held = w.rows_left().await;
                            let closed_before = w.closed().len() as u64;
                            let cleaned = w.watcher().await;
                            assert_eq!(cleaned, ended, "{order}: an end is seen as one");
                            if ended {
                                ties +=
                                    u64::from(w.joined.released.as_ref().unwrap().is_cancelled());
                                assert_eq!(
                                    w.closed().len() as u64 - closed_before,
                                    held,
                                    "{order}: the survivor closes what it holds"
                                );
                            }
                            watched = true;
                        }
                    }
                }
                assert!(watched);
                w.sweep().await;
                assert_eq!(w.rows_left().await, 0, "{order}");
                let closed = w.closed();
                let mut ids: Vec<_> = closed.iter().map(|(id, _)| id.clone()).collect();
                ids.dedup();
                assert_eq!(ids.len(), closed.len(), "{order}: once each");
                assert_eq!(
                    closed.len() as u64,
                    before as u64 + u64::from(created),
                    "{order}"
                );
                assert!(
                    closed
                        .iter()
                        .all(|(_, trigger)| *trigger == CleanupTrigger::NodeLost),
                    "{order}: every close is a loss"
                );
            }
            assert!(
                ties > 0 && late_creates > 0,
                "{name}: the orders were varied"
            );
            engine.finish().await;
        }
    }
}

mod limits;
mod stop_views;
mod stop_window;
