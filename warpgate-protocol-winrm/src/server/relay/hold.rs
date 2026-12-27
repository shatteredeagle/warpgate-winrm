//! The hold buffer: the answer of the target as it arrives, kept until it has
//! been audited, and the permits that bound how many large answers a session
//! holds at once.

use std::sync::Arc;

use bytes::Bytes;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// The permits a session has for answers above the permit threshold. A permit is
/// taken when a hold grows past the threshold and returned when the hold is
/// dropped, however that happens.
#[derive(Clone, Debug)]
pub struct HoldPermits {
    semaphore: Arc<Semaphore>,
    total: usize,
}

impl HoldPermits {
    pub fn new(permits: usize) -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(permits)),
            total: permits,
        }
    }

    /// Waits for a permit. Cancel safe; waiters are served in order.
    pub async fn acquire(&self) -> OwnedSemaphorePermit {
        // the semaphore is never closed
        match self.semaphore.clone().acquire_owned().await {
            Ok(permit) => permit,
            Err(_) => std::future::pending().await,
        }
    }

    /// Takes a permit if one is free.
    pub fn try_acquire(&self) -> Option<OwnedSemaphorePermit> {
        self.semaphore.clone().try_acquire_owned().ok()
    }

    pub fn available(&self) -> usize {
        self.semaphore.available_permits()
    }

    pub const fn total(&self) -> usize {
        self.total
    }
}

/// An answer being held: its chunks as they arrived (no copy), their length and
/// the permit the hold needs once it is large.
#[derive(Debug, Default)]
pub struct HeldBody {
    chunks: Vec<Bytes>,
    len: usize,
    permit: Option<OwnedSemaphorePermit>,
}

impl HeldBody {
    pub fn new() -> Self {
        Self::default()
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn chunks(&self) -> &[Bytes] {
        &self.chunks
    }

    pub const fn has_permit(&self) -> bool {
        self.permit.is_some()
    }

    pub fn set_permit(&mut self, permit: OwnedSemaphorePermit) {
        self.permit = Some(permit);
    }

    /// Appends `chunk` unless that would make the hold longer than `max`.
    /// Returns whether it was kept.
    pub fn push(&mut self, chunk: Bytes, max: usize) -> bool {
        if self.len.saturating_add(chunk.len()) > max {
            return false;
        }
        self.len += chunk.len();
        if !chunk.is_empty() {
            self.chunks.push(chunk);
        }
        true
    }

    /// Replaces what is held by `rest`, a part of it that is left once leading
    /// documents were taken off. The permit stays.
    pub fn replace(&mut self, rest: Vec<Bytes>) {
        self.len = rest.iter().map(Bytes::len).sum();
        self.chunks = rest;
    }

    /// The held bytes as one buffer, copied only when there is more than one
    /// chunk.
    pub fn contiguous(&self) -> Bytes {
        match self.chunks.as_slice() {
            [] => Bytes::new(),
            [one] => one.clone(),
            many => {
                let mut joined = Vec::with_capacity(self.len);
                for chunk in many {
                    joined.extend_from_slice(chunk);
                }
                Bytes::from(joined)
            }
        }
    }

    /// The chunks and the permit, which has to stay until the last byte is out.
    pub fn into_parts(self) -> (Vec<Bytes>, Option<OwnedSemaphorePermit>) {
        (self.chunks, self.permit)
    }

    /// The chunks without the permit (a recording of what was held keeps no
    /// memory budget).
    pub fn clone_chunks(&self) -> Vec<Bytes> {
        self.chunks.clone()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn the_cap_is_enforced_on_the_whole_hold() {
        let mut held = HeldBody::new();
        assert!(held.push(Bytes::from_static(b"abcd"), 6));
        assert!(!held.push(Bytes::from_static(b"efg"), 6), "7 > 6");
        assert_eq!(held.len(), 4);
        assert!(held.push(Bytes::from_static(b"ef"), 6));
        assert_eq!(held.len(), 6);
        assert_eq!(held.contiguous().as_ref(), b"abcdef");
    }

    #[test]
    fn a_single_chunk_is_not_copied() {
        let mut held = HeldBody::new();
        let chunk = Bytes::from(vec![7u8; 100]);
        held.push(chunk.clone(), 1000);
        assert_eq!(held.contiguous().as_ptr(), chunk.as_ptr());
    }

    #[test]
    fn the_permit_goes_back_when_the_hold_is_dropped() {
        let permits = HoldPermits::new(2);
        let mut held = HeldBody::new();
        held.set_permit(permits.try_acquire().unwrap());
        assert_eq!(permits.available(), 1);
        drop(held);
        assert_eq!(permits.available(), 2);
    }

    #[test]
    fn the_permit_travels_with_the_chunks_to_the_release() {
        let permits = HoldPermits::new(1);
        let mut held = HeldBody::new();
        held.push(Bytes::from_static(b"x"), 10);
        held.set_permit(permits.try_acquire().unwrap());
        let (chunks, permit) = held.into_parts();
        assert_eq!(chunks.len(), 1);
        assert_eq!(permits.available(), 0);
        drop(permit);
        assert_eq!(permits.available(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_waiter_gets_the_permit_a_holder_frees_and_a_cancelled_wait_costs_none() {
        let permits = HoldPermits::new(1);
        let first = permits.acquire().await;
        // a wait that gives up leaves nothing behind
        let gave_up = tokio::time::timeout(Duration::from_secs(5), permits.acquire()).await;
        assert!(gave_up.is_err());
        let waiter = tokio::spawn({
            let permits = permits.clone();
            async move { permits.acquire().await }
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!waiter.is_finished());
        drop(first);
        let second = waiter.await.unwrap();
        assert_eq!(permits.available(), 0);
        drop(second);
        assert_eq!(permits.available(), permits.total());
    }

    #[test]
    fn replace_keeps_the_permit_and_updates_the_length() {
        let permits = HoldPermits::new(1);
        let mut held = HeldBody::new();
        held.push(Bytes::from_static(b"keepalive"), 100);
        held.push(Bytes::from_static(b"answer"), 100);
        held.set_permit(permits.try_acquire().unwrap());
        held.replace(vec![Bytes::from_static(b"answer")]);
        assert_eq!(held.len(), 6);
        assert!(held.has_permit());
    }
}
