//! The window of a graceful stop: from its first moment on, the node opens and
//! joins no session and claims nothing, so that a client that reconnects at
//! once is served by a peer and finds no claim of an ended session.

use super::*;

async fn nothing_remembered(engine: &Engine, node: &TestNode, login: &Login, what: &str) {
    let name = engine.name;
    assert_eq!(
        claimant(&engine.db, &login.key).await,
        None,
        "{name} {what}"
    );
    let correlator = node.correlator.lock().await;
    assert!(correlator.killed.is_empty(), "{name} {what}: kill memory");
    assert!(correlator.entries.is_empty(), "{name} {what}: entry");
}

#[tokio::test]
async fn a_login_after_the_stop_began_is_refused_without_a_claim_or_a_kill_memory() {
    for engine in engines().await {
        let name = engine.name;
        let (a, b) = (
            test_node(&engine, Duration::from_hours(12)),
            test_node(&engine, Duration::from_hours(12)),
        );
        let login = login();
        let stopped = RequestCorrelator::stop(&a.correlator).await;
        assert!(
            stopped.ended.is_empty() && stopped.held.is_empty(),
            "{name}"
        );

        let refused = login_on(&a, &login, None).await.err();
        assert_eq!(refused, Some(CorrelateError::Stopping), "{name}");
        assert_eq!(a.opened.load(Ordering::SeqCst), 0, "{name}: nothing opened");
        nothing_remembered(&engine, &a, &login, "opening").await;

        // the next try is refused the same way, as often as the client tries
        let again = login_on(&a, &login, None).await.err();
        assert_eq!(again, Some(CorrelateError::Stopping), "{name}");
        nothing_remembered(&engine, &a, &login, "again").await;

        // the peer serves it at once: no refusal of an ended session
        let served = login_on(&b, &login, None).await.unwrap();
        assert!(served.opened_here, "{name}");
        assert!(claimant(&engine.db, &login.key).await.is_some(), "{name}");
        engine.finish().await;
    }
}

#[tokio::test]
async fn a_stopping_node_does_not_join_the_session_of_a_peer() {
    for engine in engines().await {
        let name = engine.name;
        let (a, b) = (
            test_node(&engine, Duration::from_hours(12)),
            test_node(&engine, Duration::from_hours(12)),
        );
        let login = login();
        let _held = login_on(&b, &login, None).await.unwrap();
        let session = user_session_of(&b, &login).await;
        let before = presence_of(&engine.db, session).await;

        RequestCorrelator::stop(&a.correlator).await;
        let refused = login_on(&a, &login, None).await.err();
        assert_eq!(refused, Some(CorrelateError::Stopping), "{name}");
        assert!(a.correlator.lock().await.entries.is_empty(), "{name}");
        assert_eq!(presence_of(&engine.db, session).await, before, "{name}");
        assert_eq!(
            claimant(&engine.db, &login.key).await,
            Some(session),
            "{name}"
        );
        engine.finish().await;
    }
}

#[tokio::test]
async fn a_login_right_after_the_stop_of_the_owner_is_served_by_the_peer_at_once() {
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
        stop_tells(&b, &stopped).await;
        assert!(joined.closed.is_cancelled(), "{name}");
        // the client's retry reaches the stopping node first, then the peer
        let refused = login_on(&a, &login, None).await.err();
        assert_eq!(refused, Some(CorrelateError::Stopping), "{name}");
        assert_eq!(claimant(&engine.db, &login.key).await, None, "{name}");
        let again = login_on(&b, &login, None).await.unwrap();
        assert!(again.opened_here, "{name}");
        assert_ne!(user_session_of(&b, &login).await, session, "{name}");
        assert!(b.correlator.lock().await.killed.is_empty(), "{name}");
        engine.finish().await;
    }
}

#[tokio::test]
async fn a_stop_while_an_approval_is_pending_leaves_no_claim() {
    for engine in engines().await {
        let name = engine.name;
        let a = test_node(&engine, Duration::from_hours(12));
        let login = login();
        let approval = Arc::new(Notify::new());
        let login_done = std::sync::atomic::AtomicBool::new(false);
        let stopper = async {
            // the opener has its entry and its claim and waits for the approval; a login that
            // is over without that stage ever showing must not leave this waiting for good
            while claimant(&engine.db, &login.key).await.is_none() {
                if login_done.load(std::sync::atomic::Ordering::Relaxed) {
                    break;
                }
                tokio::task::yield_now().await;
            }
            RequestCorrelator::stop(&a.correlator).await
        };
        let opener = async {
            let result = login_on(&a, &login, Some(approval)).await;
            login_done.store(true, std::sync::atomic::Ordering::Relaxed);
            result
        };
        let (result, stopped) = tokio::time::timeout(Duration::from_secs(120), async {
            tokio::join!(opener, stopper)
        })
        .await
        .unwrap_or_else(|_| panic!("{name}: the login and the stop did not finish"));
        assert!(result.is_err(), "{name}");
        assert!(stopped.held.is_empty(), "{name}: nothing was admitted");
        assert_eq!(claimant(&engine.db, &login.key).await, None, "{name}");
        assert!(a.correlator.lock().await.killed.is_empty(), "{name}");
        engine.finish().await;
    }
}

/// Where a login and the stop of its node meet: the stop begins at a stage of
/// the login that the round picks (before it, with the entry made, with the
/// claim written, after it), after a few yields more. The login is refused, or
/// it got in before the stop and the stop ended it; either way nothing stays
/// claimed and nothing is remembered as a kill.
#[tokio::test]
async fn a_login_racing_with_the_stop_never_leaves_a_claim_behind() {
    let rounds: u64 = std::env::var("WINRM_STRESS_ROUNDS")
        .ok()
        .and_then(|rounds| rounds.parse().ok())
        .unwrap_or(300);
    for engine in engines().await {
        let name = engine.name;
        let rounds = if name == "sqlite" {
            rounds
        } else {
            rounds / 10
        };
        let (mut refused, mut got_in) = (0, 0);
        for round in 0..rounds {
            let mut rng =
                0x9E37_79B9_7F4A_7C15_u64 ^ (round + 1).wrapping_mul(0x2545_F491_4F6C_DD1D);
            let mut below = |n: u64| {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                rng % n
            };
            let (stage, jitter) = (below(4), below(6));
            let a = test_node(&engine, Duration::from_hours(12));
            let login = login();
            let login_done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let stopper =
                {
                    let login_done = login_done.clone();
                    let (correlator, db, key) =
                        (a.correlator.clone(), engine.db.clone(), login.key.clone());
                    async move {
                        loop {
                            let reached =
                                match stage {
                                    0 => true,
                                    1 => !correlator.lock().await.entries.is_empty(),
                                    2 => claimant(&db, &key).await.is_some(),
                                    // the login is over: it left its lease and the session is admitted
                                    _ => correlator.lock().await.entries.get(&key).is_some_and(
                                        |entry| {
                                            entry.slot.try_lock().is_ok_and(|slot| {
                                                matches!(*slot, Authorization::Authorized(_))
                                            })
                                        },
                                    ),
                                };
                            // a login that is over before the stage showed has nothing left to meet
                            if reached || login_done.load(std::sync::atomic::Ordering::Relaxed) {
                                break;
                            }
                            tokio::task::yield_now().await;
                        }
                        for _ in 0..jitter {
                            tokio::task::yield_now().await;
                        }
                        RequestCorrelator::stop(&correlator).await
                    }
                };
            let order = format!("{name} round {round} stage {stage} jitter {jitter}");
            let opener = async {
                let result = login_on(&a, &login, None).await;
                login_done.store(true, std::sync::atomic::Ordering::Relaxed);
                result
            };
            let (result, stopped) = tokio::time::timeout(Duration::from_secs(120), async {
                tokio::join!(opener, stopper)
            })
            .await
            .unwrap_or_else(|_| panic!("{order}: the login and the stop did not finish"));
            match result {
                Err(error) => {
                    // a claim that meets the end of the stop in the database may fail with it
                    assert!(
                        matches!(
                            error,
                            CorrelateError::Stopping | CorrelateError::Unavailable
                        ),
                        "{order}: {error:?}"
                    );
                    refused += 1;
                }
                Ok(joined) => {
                    // in the inventory of the stop, which ended it
                    assert!(joined.closed.is_cancelled(), "{order}");
                    // (a session whose admission lands after the stop took its inventory is not
                    // in `held`; its end is the same)
                    assert!(stopped.held.len() <= 1, "{order}: held");
                    got_in += 1;
                }
            }
            assert_eq!(
                claimant(&engine.db, &login.key).await,
                None,
                "{order}: claim"
            );
            assert!(a.correlator.lock().await.killed.is_empty(), "{order}: kill");
        }
        assert!(
            refused > 0 && got_in > 0,
            "{name}: both outcomes occur ({refused}/{got_in})"
        );
        engine.finish().await;
    }
}
