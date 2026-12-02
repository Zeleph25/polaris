//! A table of verification results, for a driver that runs many nodes in
//! one process: in the simulator every node checks the same signatures on
//! the same bytes, and the answer is the same each time.
//!
//! Off by default, so a network node measures its own signature work. The
//! simulator turns it on and keeps it for the run, since a message is
//! checked again in later rounds by the nodes it reaches by forwarding and
//! commit evidence travels on in proposals; `trim` empties it once it holds
//! more than a given number of results, which bounds its memory. A key is
//! the blake3 digest of everything a check depends on (the public keys, the
//! domain tag, the run id, the body and the signature), so a hit is exactly
//! the result the check would compute. The callers count a hit as a check,
//! so the metrics are the same with the table on or off; only the time they
//! measure for it changes.

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, RwLock};

use crate::hash::Digest;

const SHARDS: usize = 32;

/// Keys are digests already, so their first bytes are the hash.
#[derive(Default)]
pub struct DigestHasher(u64);

impl Hasher for DigestHasher {
    fn write(&mut self, bytes: &[u8]) {
        let mut word = [0u8; 8];
        let n = bytes.len().min(8);
        word[..n].copy_from_slice(&bytes[..n]);
        self.0 ^= u64::from_le_bytes(word);
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

type Table<V> = [RwLock<HashMap<Digest, V, BuildHasherDefault<DigestHasher>>>; SHARDS];

fn table<V>() -> Table<V> {
    std::array::from_fn(|_| RwLock::new(HashMap::default()))
}

static ENABLED: AtomicBool = AtomicBool::new(false);
static RESULTS: LazyLock<Table<bool>> = LazyLock::new(table);
static VALUES: LazyLock<Table<Vec<u8>>> = LazyLock::new(table);

/// Turns the table on or off for the whole process; off is the default.
pub fn enable(on: bool) {
    ENABLED.store(on, Ordering::Relaxed);
    if !on {
        clear();
    }
}

pub fn is_enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

/// Forgets every result once more than `limit` are kept; returns whether
/// it did.
pub fn trim(limit: usize) -> bool {
    let results: usize = RESULTS
        .iter()
        .map(|shard| shard.read().expect("memo lock").len())
        .sum();
    let values: usize = VALUES
        .iter()
        .map(|shard| shard.read().expect("memo lock").len())
        .sum();
    let kept = results + values;
    if kept > limit {
        clear();
        return true;
    }
    false
}

/// Forgets every result.
pub fn clear() {
    for shard in RESULTS.iter() {
        shard.write().expect("memo lock").clear();
    }
    for shard in VALUES.iter() {
        shard.write().expect("memo lock").clear();
    }
}

/// Builds a key from the parts a check depends on; each part is length
/// prefixed so that two keys never read the same.
pub struct Key(blake3::Hasher);

impl Key {
    pub fn new(operation: &str) -> Self {
        let mut h = blake3::Hasher::new();
        h.update(operation.as_bytes());
        Self(h)
    }

    pub fn part(mut self, bytes: &[u8]) -> Self {
        self.0.update(&(bytes.len() as u64).to_le_bytes());
        self.0.update(bytes);
        self
    }

    pub fn finish(self) -> Digest {
        *self.0.finalize().as_bytes()
    }
}

/// A shard by a byte the hasher does not use, so that a shard's keys
/// spread over its table.
fn shard(key: &Digest) -> usize {
    usize::from(key[31]) % SHARDS
}

/// `check()` if the result is not known yet; the result is kept.
pub fn or_check(key: Digest, check: impl FnOnce() -> bool) -> bool {
    if let Some(&known) = RESULTS[shard(&key)].read().expect("memo lock").get(&key) {
        return known;
    }
    let result = check();
    RESULTS[shard(&key)]
        .write()
        .expect("memo lock")
        .insert(key, result);
    result
}

/// The known result, if any.
pub fn lookup(key: &Digest) -> Option<bool> {
    RESULTS[shard(key)]
        .read()
        .expect("memo lock")
        .get(key)
        .copied()
}

pub fn record(key: Digest, result: bool) {
    RESULTS[shard(&key)]
        .write()
        .expect("memo lock")
        .insert(key, result);
}

/// A kept value of a successful computation, as bytes, if any.
pub fn lookup_value(key: &Digest) -> Option<Vec<u8>> {
    VALUES[shard(key)]
        .read()
        .expect("memo lock")
        .get(key)
        .cloned()
}

pub fn record_value(key: Digest, value: Vec<u8>) {
    VALUES[shard(&key)]
        .write()
        .expect("memo lock")
        .insert(key, value);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_tell_parts_apart() {
        let a = Key::new("x").part(b"ab").part(b"c").finish();
        let b = Key::new("x").part(b"a").part(b"bc").finish();
        let c = Key::new("y").part(b"ab").part(b"c").finish();
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_eq!(a, Key::new("x").part(b"ab").part(b"c").finish());
    }

    #[test]
    fn results_are_kept_until_cleared() {
        let key = Key::new("test").part(b"results_are_kept").finish();
        let mut calls = 0;
        assert!(or_check(key, || {
            calls += 1;
            true
        }));
        assert!(or_check(key, || {
            calls += 1;
            false
        }));
        assert_eq!(calls, 1);
        assert_eq!(lookup(&key), Some(true));
        clear();
        assert_eq!(lookup(&key), None);
        record_value(key, vec![1, 2]);
        assert_eq!(lookup_value(&key), Some(vec![1, 2]));
        clear();
        assert_eq!(lookup_value(&key), None);
    }

    #[test]
    fn trim_empties_the_table_past_its_limit() {
        clear();
        for i in 0..10u8 {
            record(Key::new("trim").part(&[i]).finish(), true);
        }
        assert!(!trim(10));
        assert_eq!(lookup(&Key::new("trim").part(&[3]).finish()), Some(true));
        assert!(trim(9));
        assert_eq!(lookup(&Key::new("trim").part(&[3]).finish()), None);
    }
}
