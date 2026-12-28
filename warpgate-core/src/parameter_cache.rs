use std::time::Duration;

use futures::future::BoxFuture;
use sea_orm::{DatabaseConnection, DbErr};
use tokio::sync::Mutex;
use tokio::time::Instant;
use tracing::warn;
use warpgate_common::WarpgateError;

const REFRESH_INTERVAL: Duration = Duration::from_secs(5);

type Load<T> =
    Box<dyn for<'a> Fn(&'a DatabaseConnection) -> BoxFuture<'a, Result<T, DbErr>> + Send + Sync>;

pub struct CachedParameter<T> {
    db: DatabaseConnection,
    load: Load<T>,
    interval: Duration,
    // only ever held briefly, never across a query
    last: std::sync::Mutex<Option<(Instant, Result<T, DbErr>)>>,
    // held during the query, so that one caller reads while the others use the old value
    refreshing: Mutex<()>,
}

impl<T: Clone> CachedParameter<T> {
    pub fn new(
        db: DatabaseConnection,
        load: impl for<'a> Fn(&'a DatabaseConnection) -> BoxFuture<'a, Result<T, DbErr>>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        Self::every(REFRESH_INTERVAL, db, load)
    }

    pub(crate) fn every(
        interval: Duration,
        db: DatabaseConnection,
        load: impl for<'a> Fn(&'a DatabaseConnection) -> BoxFuture<'a, Result<T, DbErr>>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        Self {
            db,
            load: Box::new(load),
            interval,
            last: std::sync::Mutex::new(None),
            refreshing: Mutex::new(()),
        }
    }

    /// The value read at most `interval` ago. A value that is due is read again by one caller at a
    /// time; the others, and everyone while the database does not answer, get the last value that
    /// was read successfully, so that a stalled database does not turn every new connection away.
    /// A failure is returned only when no read has ever worked, and is kept for the interval.
    pub async fn get(&self) -> Result<T, WarpgateError> {
        if let Some(value) = self.fresh() {
            return Ok(value?);
        }
        let Ok(turn) = self.refreshing.try_lock() else {
            // someone else is reading it: use what there is, or wait for that read
            if let Some(value) = self.stale() {
                return Ok(value);
            }
            let _wait = self.refreshing.lock().await;
            return match self.fresh().or_else(|| self.stale().map(Ok)) {
                Some(value) => Ok(value?),
                None => Err(DbErr::Custom("the parameters could not be read".into()).into()),
            };
        };
        let value = (self.load)(&self.db).await;
        if let Err(error) = &value {
            warn!(%error, "Failed to read the parameters");
        }
        let kept = match (&value, self.stale()) {
            (Err(_), Some(good)) => Ok(good),
            _ => value.clone(),
        };
        // the last good value stays the one served; the failure only moves the next read back
        *self.last() = Some((Instant::now(), kept.clone()));
        drop(turn);
        Ok(kept?)
    }

    #[allow(clippy::unwrap_used, reason = "panic on poison")]
    fn last(&self) -> std::sync::MutexGuard<'_, Option<(Instant, Result<T, DbErr>)>> {
        self.last.lock().unwrap()
    }

    fn fresh(&self) -> Option<Result<T, DbErr>> {
        let last = self.last();
        match &*last {
            Some((read_at, value)) if read_at.elapsed() < self.interval => Some(value.clone()),
            _ => None,
        }
    }

    /// The last value, however old, if it was a successful read
    fn stale(&self) -> Option<T> {
        match &*self.last() {
            Some((_, Ok(value))) => Some(value.clone()),
            _ => None,
        }
    }

    /// Makes the next [`Self::get`] read the DB. A read in progress finishes first
    pub async fn invalidate(&self) {
        let _turn = self.refreshing.lock().await;
        *self.last() = None;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::*;

    #[tokio::test]
    async fn reads_at_most_once_per_interval_and_keeps_a_failure_for_it() {
        let loads = Arc::new(AtomicUsize::new(0));
        let failing = Arc::new(AtomicBool::new(true));
        let interval = Duration::from_millis(200);
        let cached = CachedParameter::every(interval, DatabaseConnection::default(), {
            let (loads, failing) = (loads.clone(), failing.clone());
            move |_| {
                loads.fetch_add(1, Ordering::Relaxed);
                let failing = failing.load(Ordering::Relaxed);
                Box::pin(async move {
                    if failing {
                        Err(DbErr::Custom("unreachable".into()))
                    } else {
                        Ok(1)
                    }
                })
            }
        });

        assert!(cached.get().await.is_err());
        failing.store(false, Ordering::Relaxed);
        assert!(cached.get().await.is_err());
        assert_eq!(loads.load(Ordering::Relaxed), 1);

        tokio::time::sleep(interval).await;
        assert_eq!(cached.get().await.unwrap(), 1);
        assert_eq!(cached.get().await.unwrap(), 1);
        assert_eq!(loads.load(Ordering::Relaxed), 2);

        // the database stops answering: the value read before is still served
        failing.store(true, Ordering::Relaxed);
        tokio::time::sleep(interval).await;
        assert_eq!(cached.get().await.unwrap(), 1);
        assert_eq!(loads.load(Ordering::Relaxed), 3);
        assert_eq!(cached.get().await.unwrap(), 1);
        assert_eq!(
            loads.load(Ordering::Relaxed),
            3,
            "the failed read is not repeated within the interval"
        );

        failing.store(false, Ordering::Relaxed);
        tokio::time::sleep(interval).await;
        assert_eq!(cached.get().await.unwrap(), 1);
        assert_eq!(loads.load(Ordering::Relaxed), 4);
    }

    #[tokio::test]
    async fn a_slow_read_does_not_hold_up_the_callers_that_have_an_old_value() {
        let interval = Duration::from_millis(50);
        let slow = Arc::new(AtomicBool::new(false));
        let cached = Arc::new(CachedParameter::every(
            interval,
            DatabaseConnection::default(),
            {
                let slow = slow.clone();
                move |_| {
                    let slow = slow.load(Ordering::Relaxed);
                    Box::pin(async move {
                        if slow {
                            tokio::time::sleep(Duration::from_secs(30)).await;
                        }
                        Ok(7)
                    })
                }
            },
        ));
        assert_eq!(cached.get().await.unwrap(), 7);
        slow.store(true, Ordering::Relaxed);
        tokio::time::sleep(interval).await;
        let reader = tokio::spawn({
            let cached = cached.clone();
            async move { cached.get().await }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        let answered = tokio::time::timeout(Duration::from_secs(1), cached.get()).await;
        assert_eq!(answered.expect("not held up").unwrap(), 7);
        reader.abort();
    }

    #[tokio::test]
    async fn an_invalidated_value_is_read_again_within_the_interval() {
        let value = Arc::new(AtomicUsize::new(1));
        let cached = CachedParameter::new(DatabaseConnection::default(), {
            let value = value.clone();
            move |_| {
                let value = value.load(Ordering::Relaxed);
                Box::pin(async move { Ok(value) })
            }
        });

        assert_eq!(cached.get().await.unwrap(), 1);
        value.store(2, Ordering::Relaxed);
        assert_eq!(cached.get().await.unwrap(), 1);
        cached.invalidate().await;
        assert_eq!(cached.get().await.unwrap(), 2);
    }
}
