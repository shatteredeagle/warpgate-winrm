//! A replay cache keyed on the authenticator's ciphertext.
//!
//! sspi keys its own cache on the client name, the ticket's *service name*,
//! and the authenticator's time. The service name is the one cleartext field of
//! a ticket, so a captured AP-REQ whose ticket names `HOST/h` instead of
//! `HTTP/h` (both open with the same key) looks new to it. The ciphertext of
//! the authenticator is covered by its integrity check, so a hash of it
//! cannot be changed without breaking the login (MIT Kerberos does the same).

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use time::OffsetDateTime;

use crate::error::GssError;

/// Records kept at most.
const CAPACITY: usize = 200_000;
/// Live records one client principal may hold: about 33 logins a second for the whole skew window,
/// which no real client comes near. Past it, the principal's own oldest record is dropped.
const PER_PRINCIPAL: usize = 10_000;
/// Live records one source (address, or IPv6 /64) may hold. More than a principal's share because
/// a NAT hides many principals; still a tenth of the cache.
const PER_SOURCE: usize = 20_000;

type Key = (OffsetDateTime, [u8; 32]);

/// Whom a record belongs to.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Owner<'a> {
    pub principal: &'a str,
    pub source: Option<&'a str>,
}

#[derive(Debug)]
struct Record {
    expires: OffsetDateTime,
    principal: Arc<str>,
    source: Option<Arc<str>>,
}

/// The records of each owner, oldest expiry first.
#[derive(Debug, Default)]
struct Groups(HashMap<Arc<str>, BTreeSet<Key>>);

impl Groups {
    fn len_of(&self, owner: &str) -> usize {
        self.0.get(owner).map_or(0, BTreeSet::len)
    }

    fn oldest(&self, owner: &str) -> Option<Key> {
        self.0.get(owner).and_then(|set| set.first().copied())
    }

    fn add(&mut self, owner: &Arc<str>, key: Key) {
        self.0.entry(Arc::clone(owner)).or_default().insert(key);
    }

    fn remove(&mut self, owner: &str, key: &Key) {
        if let Some(set) = self.0.get_mut(owner) {
            set.remove(key);
            if set.is_empty() {
                self.0.remove(owner);
            }
        }
    }
}

/// Expired records are dropped in order of their expiry, so each insert pays for what it removes.
#[derive(Debug)]
pub(crate) struct ReplayCache {
    seen: HashMap<[u8; 32], Record>,
    by_expiry: BTreeSet<Key>,
    principals: Groups,
    sources: Groups,
    /// Principals ordered by how many records they hold, to find the one to take from when the
    /// cache is full
    by_size: BTreeSet<(usize, Arc<str>)>,
    capacity: usize,
    per_principal: usize,
    per_source: usize,
}

impl Default for ReplayCache {
    fn default() -> Self {
        Self::with_limits(CAPACITY, PER_PRINCIPAL, PER_SOURCE)
    }
}

impl ReplayCache {
    #[cfg(test)]
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self::with_limits(capacity, capacity, capacity)
    }

    pub(crate) fn with_limits(capacity: usize, per_principal: usize, per_source: usize) -> Self {
        Self {
            seen: HashMap::new(),
            by_expiry: BTreeSet::new(),
            principals: Groups::default(),
            sources: Groups::default(),
            by_size: BTreeSet::new(),
            capacity,
            per_principal,
            per_source,
        }
    }

    /// Remembers an authenticator until `expires` (the end of the clock-skew window in which
    /// it would still be accepted). Refuses one seen before. It never refuses because the cache
    /// is full: the owner that holds the most records gives up its oldest one, and an owner past
    /// its own limit gives up its own oldest, so one client cannot lock others out. The price is
    /// that a client that logs in faster than its limit allows loses the replay guard for its
    /// oldest authenticators.
    pub(crate) fn insert(
        &mut self,
        hash: [u8; 32],
        expires: OffsetDateTime,
        now: OffsetDateTime,
        owner: Owner<'_>,
    ) -> Result<(), GssError> {
        self.drop_expired(now);
        if self.seen.contains_key(&hash) {
            return Err(GssError::Replay);
        }
        if self.principals.len_of(owner.principal) >= self.per_principal {
            if let Some(key) = self.principals.oldest(owner.principal) {
                self.remove(&key.1);
            }
        }
        if let Some(source) = owner.source
            && self.sources.len_of(source) >= self.per_source
            && let Some(key) = self.sources.oldest(source)
        {
            self.remove(&key.1);
        }
        if self.seen.len() >= self.capacity {
            let largest = self
                .by_size
                .last()
                .map(|(_, principal)| Arc::clone(principal));
            let victim = largest.and_then(|principal| self.principals.oldest(&principal));
            match victim {
                Some(key) => self.remove(&key.1),
                None => {
                    return Err(GssError::Authentication(
                        "the replay cache has no room".to_owned(),
                    ));
                }
            }
        }
        let principal: Arc<str> = Arc::from(owner.principal);
        let source: Option<Arc<str>> = owner.source.map(Arc::from);
        let key = (expires, hash);
        self.by_expiry.insert(key);
        self.bump(&principal, key);
        if let Some(source) = &source {
            self.sources.add(source, key);
        }
        self.seen.insert(
            hash,
            Record {
                expires,
                principal,
                source,
            },
        );
        Ok(())
    }

    fn drop_expired(&mut self, now: OffsetDateTime) {
        while let Some(&(expires, hash)) = self.by_expiry.first() {
            if expires > now {
                break;
            }
            self.remove(&hash);
        }
    }

    /// Adds a record to its principal's group, keeping `by_size` in step.
    fn bump(&mut self, principal: &Arc<str>, key: Key) {
        let before = self.principals.len_of(principal);
        if before > 0 {
            self.by_size.remove(&(before, Arc::clone(principal)));
        }
        self.principals.add(principal, key);
        self.by_size
            .insert((self.principals.len_of(principal), Arc::clone(principal)));
    }

    fn remove(&mut self, hash: &[u8; 32]) {
        let Some(record) = self.seen.remove(hash) else {
            return;
        };
        let key = (record.expires, *hash);
        self.by_expiry.remove(&key);
        let before = self.principals.len_of(&record.principal);
        self.by_size
            .remove(&(before, Arc::clone(&record.principal)));
        self.principals.remove(&record.principal, &key);
        let after = self.principals.len_of(&record.principal);
        if after > 0 {
            self.by_size.insert((after, record.principal));
        }
        if let Some(source) = &record.source {
            self.sources.remove(source, &key);
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.seen.len()
    }
}

#[cfg(test)]
mod tests {
    use time::Duration;

    use super::*;

    fn at(seconds: i64) -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH + Duration::seconds(seconds)
    }

    fn owner(principal: &str) -> Owner<'_> {
        Owner {
            principal,
            source: None,
        }
    }

    fn hash(n: u32) -> [u8; 32] {
        let mut h = [0u8; 32];
        h[..4].copy_from_slice(&n.to_be_bytes());
        h
    }

    #[test]
    fn a_second_use_is_refused_until_the_record_expires() {
        let mut cache = ReplayCache::default();
        cache.insert([1; 32], at(100), at(0), owner("a")).unwrap();
        assert!(matches!(
            cache.insert([1; 32], at(100), at(50), owner("a")),
            Err(GssError::Replay)
        ));
        cache.insert([1; 32], at(300), at(101), owner("a")).unwrap();
    }

    #[test]
    fn a_full_cache_makes_room_instead_of_refusing() {
        let mut cache = ReplayCache::with_capacity(2);
        cache.insert([1; 32], at(100), at(0), owner("a")).unwrap();
        cache.insert([2; 32], at(200), at(0), owner("b")).unwrap();
        cache.insert([3; 32], at(300), at(50), owner("c")).unwrap();
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn expired_records_go_in_order_and_the_indexes_follow() {
        let mut cache = ReplayCache::default();
        for n in 0..10 {
            cache
                .insert(hash(n), at(100 + i64::from(n)), at(0), owner("a"))
                .unwrap();
        }
        cache
            .insert(hash(99), at(500), at(105), owner("b"))
            .unwrap();
        assert_eq!(cache.len(), 5);
        assert_eq!(cache.by_expiry.len(), 5);
        assert_eq!(cache.principals.len_of("a"), 4);
        assert_eq!(cache.by_size.len(), 2);
        cache
            .insert(hash(98), at(500), at(1000), owner("b"))
            .unwrap();
        assert_eq!(
            (cache.len(), cache.by_expiry.len(), cache.by_size.len()),
            (1, 1, 1)
        );
        assert!(cache.principals.0.get("a").is_none());
    }

    /// One principal minting authenticators without end cannot push out another principal's
    /// records, and cannot make another principal's login fail.
    #[test]
    fn one_principal_cannot_fill_the_cache_for_the_others() {
        let mut cache = ReplayCache::with_limits(100, 10, 100);
        cache
            .insert(hash(1_000_000), at(400), at(0), owner("alice"))
            .unwrap();
        for n in 0..10_000 {
            cache
                .insert(hash(n), at(300), at(0), owner("mallory"))
                .unwrap();
        }
        assert!(cache.len() <= 11);
        assert_eq!(cache.principals.len_of("mallory"), 10);
        // alice logs in and her earlier record is intact
        cache
            .insert(hash(1_000_001), at(400), at(1), owner("alice"))
            .unwrap();
        assert!(matches!(
            cache.insert(hash(1_000_000), at(400), at(2), owner("alice")),
            Err(GssError::Replay)
        ));
    }

    /// Many principals that together fill the cache: the one holding the most pays, a small one
    /// is never refused and keeps its own records.
    #[test]
    fn a_full_cache_takes_from_the_largest_principal() {
        let mut cache = ReplayCache::with_limits(20, 10, 100);
        for n in 0..10 {
            cache.insert(hash(n), at(300), at(0), owner("m1")).unwrap();
            cache
                .insert(hash(100 + n), at(300), at(0), owner("m2"))
                .unwrap();
        }
        assert_eq!(cache.len(), 20);
        cache
            .insert(hash(500), at(300), at(1), owner("alice"))
            .unwrap();
        assert_eq!(cache.len(), 20);
        assert_eq!(cache.principals.len_of("alice"), 1);
        cache
            .insert(hash(501), at(300), at(1), owner("bob"))
            .unwrap();
        assert_eq!(cache.principals.len_of("alice"), 1);
        assert!(matches!(
            cache.insert(hash(500), at(300), at(2), owner("alice")),
            Err(GssError::Replay)
        ));
    }

    #[test]
    fn many_principals_from_one_source_are_bounded_by_the_source() {
        let mut cache = ReplayCache::with_limits(1000, 1000, 10);
        let net = Owner {
            principal: "",
            source: Some("2001:db8::"),
        };
        for n in 0..500u32 {
            let name = format!("user{n}");
            cache
                .insert(
                    hash(n),
                    at(300),
                    at(0),
                    Owner {
                        principal: &name,
                        ..net
                    },
                )
                .unwrap();
        }
        assert_eq!(cache.len(), 10);
        cache
            .insert(
                hash(9_999),
                at(300),
                at(0),
                Owner {
                    principal: "alice",
                    source: Some("192.0.2.1"),
                },
            )
            .unwrap();
        assert_eq!(cache.len(), 11);
    }
}
