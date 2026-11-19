use std::collections::HashMap;
use std::sync::RwLock;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use crate::dns::name::Name;
use crate::dns::record::Record;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]

pub struct Key {
    pub name: Name,
    pub qtype: u16,
    pub qclass: u16,
}

struct Entry {
    records: Vec<Record>,
    expires: Instant,
}

pub struct Cache {
    entries: RwLock<HashMap<Key, Entry>>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl Cache {
    pub fn new() -> Self {
        Cache {
            entries: RwLock::new(HashMap::new()),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    pub fn insert(&self, key: Key, records: Vec<Record>) {
        if records.is_empty() {
            return;
        }

        let ttl = records.iter().map(Record::ttl).min().unwrap_or(0);
        let expires = Instant::now() + Duration::from_secs(ttl as u64);

        let mut map = self.entries.write().unwrap();
        map.insert(key, Entry { records, expires });
    }

    pub fn get(&self, key: &Key) -> Option<Vec<Record>> {
        let map = self.entries.read().unwrap();
        let entry = map.get(key)?;

        let now = Instant::now();
        if now >= entry.expires {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }

        let remaining = entry.expires.saturating_duration_since(now).as_secs() as u32;
        let records = entry
            .records
            .iter()
            .map(|r| {
                let mut r = r.clone();
                Record::set_ttl(&mut r, remaining);
                r
            })
            .collect();

        self.hits.fetch_add(1, Ordering::Relaxed);
        Some(records)
    }
    pub fn stats(&self) -> (u64, u64) {
        (
            self.hits.load(Ordering::Relaxed),
            self.misses.load(Ordering::Relaxed),
        )
    }

    pub fn len(&self) -> usize {
        self.entries.read().unwrap().len()
    }

    pub fn purge(&self) -> usize {
        let now = Instant::now();
        let mut map = self.entries.write().unwrap();
        let before = map.len();
        map.retain(|_, e| e.expires > now);
        before - map.len()
    }
}
