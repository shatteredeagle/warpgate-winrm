//! What a stopping node does with the sessions it holds: the views of
//! sessions of peers go quietly, the sessions it owns end after the peers are
//! told, one that already ended from outside keeps its refusal, and a join
//! that was waiting when the stop began makes no view.

use super::*;
use crate::cleanup::ended_while_held;

#[tokio::test]
async fn a_stop_lets_go_of_the_views_of_other_nodes_sessions() {
    for engine in engines().await {
        let name = engine.name;
        let (a, b) = (
            test_node(&engine, Duration::from_hours(12)),
            test_node(&engine, Duration::from_hours(12)),
        );
        let login = login();
        let _opened = login_on(&a, &login, None).await.unwrap();
        let joined = login_on(&b, &login, None).await.unwrap();
        let released = joined.released.clone().expect("a view has a release token");
        assert!(!released.is_cancelled(), "{name}");

        let stopped = RequestCorrelator::stop(&b.correlator).await;
        // what watches the view for its end stops at once, so the stop does not wait for it
        assert!(released.is_cancelled(), "{name}");
        assert!(!ended_while_held(&joined.closed, &released).await, "{name}");
        assert!(stopped.ended.is_empty(), "{name}: a view ends nothing");
        assert!(
            !joined.closed.is_cancelled(),
            "{name}: the client is not cut"
        );
        engine.finish().await;
    }
}

#[tokio::test]
async fn the_peers_are_told_before_the_owner_closes_its_connections() {
    for engine in engines().await {
        let name = engine.name;
        let a = test_node(&engine, Duration::from_hours(12));
        let login = login();
        let opened = login_on(&a, &login, None).await.unwrap();
        let session = user_session_of(&a, &login).await;

        let closed = opened.closed.clone();
        let stopped = RequestCorrelator::stop_telling(&a.correlator, |ended| async move {
            assert_eq!(ended, vec![session]);
            assert!(!closed.is_cancelled(), "{name}: told first");
        })
        .await;
        assert_eq!(stopped.ended, vec![session], "{name}");
        assert!(opened.closed.is_cancelled(), "{name}");
        assert_eq!(opened.end.reason(), Some(EndReason::Shutdown), "{name}");
        engine.finish().await;
    }
}

#[tokio::test]
async fn a_stop_does_not_end_a_session_that_was_just_killed_and_ends_a_draining_one_by_its_key() {
    for engine in engines().await {
        let name = engine.name;
        let a = test_node(&engine, Duration::from_hours(12));

        // killed a moment ago, still in the entries with its claim: the claim is the
        // refusal, and the stop leaves it alone
        let killed = login();
        let victim = login_on(&a, &killed, None).await.unwrap();
        victim.end.end(EndReason::AdminKill);
        let killed_session = user_session_of(&a, &killed).await;
        let stopped = RequestCorrelator::stop(&a.correlator).await;
        assert!(!stopped.ended.contains(&killed_session), "{name}");
        assert_eq!(
            claimant(&engine.db, &killed.key).await,
            Some(killed_session),
            "{name}: the kill memory stays"
        );
        engine.finish().await;
    }
    for engine in engines().await {
        let name = engine.name;
        let a = test_node(&engine, Duration::from_hours(12));
        // past its age: draining, its claim not swept yet. The stop releases it,
        // or the peers would refuse the client's reconnect for a kill that
        // never happened
        let aged = login();
        let _opened = login_on(&a, &aged, None).await.unwrap();
        let session = user_session_of(&a, &aged).await;
        {
            let mut correlator = a.correlator.lock().await;
            let entry = correlator.entries.remove(&aged.key).unwrap();
            correlator.draining.insert(entry.session, entry);
        }
        let stopped = RequestCorrelator::stop(&a.correlator).await;
        assert_eq!(stopped.ended, vec![session], "{name}");
        assert_eq!(claimant(&engine.db, &aged.key).await, None, "{name}");
        engine.finish().await;
    }
}

#[tokio::test]
async fn a_join_waiting_for_an_approval_when_the_stop_begins_makes_no_view() {
    for engine in engines().await {
        let name = engine.name;
        let (a, b) = (
            Arc::new(test_node(&engine, Duration::from_hours(12))),
            Arc::new(test_node(&engine, Duration::from_hours(12))),
        );
        let login = Arc::new(login());
        let approval = Arc::new(Notify::new());
        let opener = tokio::spawn({
            let (a, login, approval) = (a.clone(), login.clone(), approval.clone());
            async move { login_on(&a, &login, Some(approval)).await }
        });
        while !RequestCorrelator::joins(&b.correlator, &login.key).await {
            tokio::task::yield_now().await;
        }
        let joiner = tokio::spawn({
            let (b, login) = (b.clone(), login.clone());
            async move { login_on(&b, &login, None).await }
        });
        // the joiner has its entry and waits for the approval
        while b.correlator.lock().await.entries.is_empty() {
            tokio::task::yield_now().await;
        }
        RequestCorrelator::stop(&b.correlator).await;
        approval.notify_one();
        let opened = opener.await.unwrap().unwrap();
        assert_eq!(
            joiner.await.unwrap().err(),
            Some(CorrelateError::Stopping),
            "{name}"
        );
        let session = user_session_of(&a, &login).await;
        assert!(
            presence_of(&engine.db, session).await.is_empty(),
            "{name}: the stopping node is not in the session"
        );
        assert!(b.correlator.lock().await.entries.is_empty(), "{name}");
        drop(opened);
        engine.finish().await;
    }
}

#[tokio::test]
async fn a_session_that_ended_for_its_recording_is_no_kill() {
    for engine in engines().await {
        let name = engine.name;
        let a = test_node(&engine, Duration::from_hours(12));
        let login = login();
        let opened = login_on(&a, &login, None).await.unwrap();
        assert!(claimant(&engine.db, &login.key).await.is_some());
        opened.end.end(EndReason::RecordingFailed);
        // the owner lets go of the claim; nobody is refused for a kill
        while claimant(&engine.db, &login.key).await.is_some() {
            tokio::task::yield_now().await;
        }
        assert!(a.correlator.lock().await.killed.is_empty(), "{name}");

        // an administrator's end still is
        let other = self::login();
        let victim = login_on(&a, &other, None).await.unwrap();
        victim.end.end(EndReason::AdminKill);
        while a.correlator.lock().await.killed.is_empty() {
            tokio::task::yield_now().await;
        }
        assert!(claimant(&engine.db, &other.key).await.is_some(), "{name}");
        engine.finish().await;
    }
}
