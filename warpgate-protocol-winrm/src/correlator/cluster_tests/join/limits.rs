//! The caps on connections: a login over a cap is refused at each of the three
//! places that count (a connection that joins a session of this node, one that
//! opens a session, one that joins the session of another node).

use super::*;

/// A second target for the user of `login`
fn other_target(login: &Login) -> Login {
    let target = winrm_target();
    let key = CorrelationKey {
        target_id: target.id,
        ..login.key.clone()
    };
    Login {
        user: login.user.clone(),
        target,
        key,
    }
}

#[tokio::test]
async fn a_connection_over_the_cap_of_its_session_is_refused() {
    for engine in engines().await {
        let name = engine.name;
        let node = test_node_with(
            &engine,
            CorrelatorLimits {
                max_connections_per_session: 2,
                ..CorrelatorLimits::default()
            },
        );
        let login = login();
        let first = login_on(&node, &login, None).await.unwrap();
        let second = login_on(&node, &login, None).await.unwrap();
        assert_eq!(
            login_on(&node, &login, None).await.err(),
            Some(CorrelateError::TooManyConnections),
            "{name}"
        );
        // a connection that left makes room
        drop(second);
        let again = login_on(&node, &login, None).await.unwrap();
        drop((first, again));
        engine.finish().await;
    }
}

#[tokio::test]
async fn a_user_over_their_cap_cannot_open_another_session() {
    for engine in engines().await {
        let name = engine.name;
        let node = test_node_with(
            &engine,
            CorrelatorLimits {
                max_connections_per_user: 2,
                ..CorrelatorLimits::default()
            },
        );
        let one = login();
        let two = other_target(&one);
        let a = login_on(&node, &one, None).await.unwrap();
        let b = login_on(&node, &one, None).await.unwrap();
        // the connections count across every session of the user
        assert_eq!(
            login_on(&node, &two, None).await.err(),
            Some(CorrelateError::TooManyConnections),
            "{name}"
        );
        assert_eq!(claimant(&engine.db, &two.key).await, None, "{name}");
        drop(a);
        let c = login_on(&node, &two, None).await.unwrap();
        drop((b, c));
        engine.finish().await;
    }
}

#[tokio::test]
async fn a_user_over_their_cap_cannot_join_a_session_of_another_node() {
    for engine in engines().await {
        let name = engine.name;
        let a = test_node(&engine, Duration::from_hours(12));
        let b = test_node_with(
            &engine,
            CorrelatorLimits {
                max_connections_per_user: 1,
                ..CorrelatorLimits::default()
            },
        );
        let one = login();
        let two = other_target(&one);
        // the user holds a connection on b, and a session of a on another target
        let _held = login_on(&b, &one, None).await.unwrap();
        let _owned = login_on(&a, &two, None).await.unwrap();
        assert_eq!(
            login_on(&b, &two, None).await.err(),
            Some(CorrelateError::TooManyConnections),
            "{name}"
        );
        assert!(b.correlator.lock().await.entries.get(&two.key).is_none());
        engine.finish().await;
    }
}
