// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: the hosts sharing this host's bucket, which its fetchers ask for the parts they own
//! before the bucket (TASK-406.2, [`bucket_cell::peer`]), so that a part many of them read comes
//! from the bucket about once for them all.
//!
//! Each part of an object has one owner among them, by rendezvous hashing of its key and number
//! with each host's address ([`owner_of`]): every host given the same list finds the same owner,
//! and a host added or removed moves only the parts it gains or had. A host asks the owner, unless
//! it is the owner itself, and the owner gives it from its memory or its cache, or fetches it from
//! the bucket once, however many ask. A peer that fails, as any request of it may, unanswered past
//! its deadline, refused, or a part it gives failing its CRC, is asked nothing for [`DOWN`]: its
//! parts come from the bucket meanwhile, not from another peer, so that no part has two owners.
//!
//! The list is this host's address and the others', each as `HOST:PORT`, spelled as every host
//! spells it: by the environment at the daemon's start, and replaced at any time by the control
//! API, as hosts come and go. How a peer is reached is a [`Link`]'s: gRPC over TCP, in the daemon
//! (`cladefsd::peers`).

use bucket_cell::peer::{self, Peer};
use futures::FutureExt as _;
use futures::future::BoxFuture;
use std::collections::HashMap;
use std::hash::Hasher as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

/// How long a peer that failed is asked nothing.
pub const DOWN: Duration = Duration::from_secs(30);

/// A part a host asks a peer for: the object's key and the part's number, which name it for good,
/// as the bucket's keys are written once (TASK-407), plus whether the request is speculative
/// `Priority::Ahead` work so the serving peer can preserve foreground `Demand` QoS and avoid
/// polluting its `PartMemory` LRU (review 372 finding 2215).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asked {
    /// The object's key.
    pub key: String,
    /// The part's number.
    pub part: u64,
    /// Whether this fetch is background read-ahead / hydration rather than foreground demand.
    pub ahead: bool,
}

/// How a peer is reached.
pub trait Link: Send + Sync {
    /// The stored bytes of the part `asked` names, from the peer: none if it has no such part; a
    /// refusal if it failed to say, or refused.
    fn get(&self, asked: Asked) -> BoxFuture<'static, Result<Option<Vec<u8>>, Refusal>>;
}

/// cladefs: why a peer gave no part ([`Link::get`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// It failed, or refused for a while: asked nothing for [`DOWN`].
    Failed(String),
    /// It is of another cloud region, or another system of buckets ([`admits`], TASK-633.4): asked
    /// nothing again, and owning no part.
    Foreign(String),
}

/// cladefs: a host's region, as peers say it to each other (TASK-633.4, backlog doc-23): its home
/// bucket's number, and the root bucket's identity's ID, which names the system of buckets. Peers
/// never serve across regions: the user's rule, 2026-11-18.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    /// Its home bucket's number.
    pub home: u16,
    /// Its root bucket's identity's ID.
    pub root: u64,
}

/// cladefs: the region of the host whose bucket is `bucket` ([`Region`]): none until it has a number
/// and a registry naming the root bucket.
pub async fn region(
    bucket: &impl bucket_cell::Bucket,
) -> Result<Option<Region>, bucket_cell::Error> {
    use bucket_cell::identity::{self, ROOT};
    let Some(identity) = identity::get(bucket).await? else { return Ok(None) };
    let registry = identity::registry(bucket).await?;
    let root = registry.and_then(|registry| registry.bucket(ROOT).map(|entry| entry.id));
    Ok(root.map(|root| Region { home: identity.number, root }))
}

/// cladefs: whether a host of region `ours`, whose bucket is at `our_url`, serves a peer asking from
/// region `theirs` with its bucket at `their_url` (TASK-633.4): both of a region, the same one
/// alone; otherwise, as for hosts whose buckets have no number yet, the same bucket's URL alone.
pub fn admits(
    (ours, our_url): (Option<Region>, &str),
    (theirs, their_url): (Option<Region>, &str),
) -> Result<(), String> {
    admits_site((ours, our_url, ""), (theirs, their_url, ""))
}

/// cladefs: whether a host of region `ours`, bucket `our_url`, and peer site `our_site` serves a
/// peer asking from `(theirs, their_url, their_site)`: same region/bucket ([`admits`]) AND same
/// peer site (`[peers].site`). Peers never serve across cloud regions or across peer sites.
pub fn admits_site(
    (ours, our_url, our_site): (Option<Region>, &str, &str),
    (theirs, their_url, their_site): (Option<Region>, &str, &str),
) -> Result<(), String> {
    match (ours, theirs) {
        (Some(ours), Some(theirs)) if ours == theirs => {}
        // This host's region and bucket never said: no peer's to learn (board 8437).
        (Some(_), Some(theirs)) => {
            return Err(format!(
                "asked from bucket {} of root {:x}, another region than this host's: peers never \
                 serve across regions",
                theirs.home, theirs.root
            ));
        }
        _ if their_url == our_url => {}
        _ => return Err("asked of a bucket not this host's".to_owned()),
    }
    if our_site != their_site {
        // Never echo unbounded or non-ASCII peer input in refusals (review 517 finding 3321), and
        // never reveal this host's own site (board 8437).
        let valid = their_site.len() <= 64
            && their_site
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
        if !valid {
            return Err(
                "asked from an invalid peer site label: peers never serve across sites".to_owned()
            );
        }
        return Err(format!(
            "asked from site {their_site:?}, another site than this host's: peers never serve \
             across sites"
        ));
    }
    Ok(())
}

/// What a host's asking of its peers did, since its start.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Parts asked of their owners.
    pub asked: u64,
    /// Parts their owners gave, checked: each a GET of the bucket's saved.
    pub given: u64,
    /// cladefs: the stored bytes of the parts their owners gave, checked: bytes not fetched from
    /// the bucket.
    pub given_bytes: u64,
    /// Parts their owners didn't have.
    pub missing: u64,
    /// Peers' failures, each putting it down for [`DOWN`].
    pub failed: u64,
}

#[derive(Default)]
struct Counters {
    asked: AtomicU64,
    given: AtomicU64,
    given_bytes: AtomicU64,
    missing: AtomicU64,
    failed: AtomicU64,
}

/// What reaches the host at an address.
type Connect = Box<dyn Fn(&str) -> Arc<dyn Link> + Send + Sync>;

/// The hosts sharing this host's bucket: this one, by its address, and the others it asks.
pub struct Peers {
    me: String,
    connect: Connect,
    others: RwLock<PeerRing>,
    counters: Arc<Counters>,
}

/// The current peer membership snapshot and its monotonic generation, incremented on every
/// [`Peers::set`] call so stale async RPC failures cannot mark a replacement member foreign
/// (review 517 finding 3318).
#[derive(Default)]
struct PeerRing {
    members: Vec<Arc<Member>>,
    generation: u64,
}

/// Another host: how it is reached, and how it fares.
struct Member {
    link: Arc<dyn Link>,
    health: Arc<Health>,
    /// Optional failure-domain / availability-zone label (`[peers].zone` / `PeerEndpoint.zone`).
    zone: String,
}

/// How a host fares: when it may be asked again, if it failed; and what asking it did, counted
/// with the others'. Its requests in flight hold it, as the list may drop the host meanwhile.
struct Health {
    address: String,
    down_until: Mutex<Option<Instant>>,
    /// cladefs: whether it said it is of another region ([`Refusal::Foreign`]): asked nothing again.
    foreign: std::sync::atomic::AtomicBool,
    counters: Arc<Counters>,
}

impl Peers {
    /// The peers of the host at `me`, none yet, each reached by the link `connect` gives for its
    /// address.
    pub fn new(
        me: impl Into<String>,
        connect: impl Fn(&str) -> Arc<dyn Link> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            me: me.into(),
            connect: Box::new(connect),
            others: RwLock::default(),
            counters: Arc::default(),
        })
    }

    /// This host's address.
    pub fn me(&self) -> &str {
        &self.me
    }

    /// Has `addresses` be the hosts sharing the bucket, this one's among them or not: those it had
    /// already kept as they were, down or not, their links too; the others reached anew. Returns
    /// the new monotonic ring generation.
    pub fn set(&self, addresses: impl IntoIterator<Item = impl AsRef<str>>) -> u64 {
        self.set_with_zones(addresses.into_iter().map(|a| (a.as_ref().to_owned(), String::new())))
    }

    /// As [`Self::set`], associating each peer address with an optional failure-domain /
    /// availability-zone label used by Peer WAL placement to prefer cross-AZ backups.
    pub fn set_with_zones(&self, endpoints: impl IntoIterator<Item = (String, String)>) -> u64 {
        let mut ring = self.others.write().unwrap();
        ring.generation = ring.generation.saturating_add(1);
        let mut had: HashMap<String, Arc<Member>> =
            ring.members.drain(..).map(|member| (member.health.address.clone(), member)).collect();
        let mut dedup: std::collections::BTreeMap<String, String> =
            std::collections::BTreeMap::new();
        for (address, zone) in endpoints {
            if address != self.me {
                dedup.entry(address).or_insert(zone);
            }
        }
        for (address, zone) in dedup {
            let member = match had.remove(&address) {
                Some(existing) if existing.zone == zone => existing,
                Some(existing) => Arc::new(Member {
                    link: existing.link.clone(),
                    health: existing.health.clone(),
                    zone,
                }),
                None => {
                    let link = (self.connect)(&address);
                    let down_until = Mutex::new(None);
                    let foreign = Default::default();
                    let counters = self.counters.clone();
                    let health = Health { address, down_until, foreign, counters };
                    Arc::new(Member { link, health: Arc::new(health), zone })
                }
            };
            ring.members.push(member);
        }
        ring.generation
    }

    /// Picks a healthy, non-foreign backup peer for `key` (typically cell ID), excluding any
    /// addresses in `exclude` and preferring a peer in a distinct failure-domain `my_zone` when
    /// available (falling back to any healthy peer in single-zone clusters).
    pub fn pick_wal_peer(&self, key: &str, my_zone: &str, exclude: &[String]) -> Option<String> {
        let now = Instant::now();
        let ring = self.others.read().unwrap();
        let eligible: Vec<&Arc<Member>> = ring
            .members
            .iter()
            .filter(|m| {
                !m.health.is_foreign()
                    && m.health.up_at(now)
                    && !exclude.iter().any(|ex| ex == &m.health.address)
            })
            .collect();
        if eligible.is_empty() {
            return None;
        }
        if !my_zone.is_empty() {
            let cross_zone: Vec<&str> = eligible
                .iter()
                .filter(|m| !m.zone.is_empty() && m.zone != my_zone)
                .map(|m| m.health.address.as_str())
                .collect();
            if let Some(best) = owner_of(cross_zone, key, 0) {
                return Some(best.to_owned());
            }
        }
        let all = eligible.iter().map(|m| m.health.address.as_str());
        owner_of(all, key, 0).map(str::to_owned)
    }

    /// The hosts sharing the bucket, this one's address first.
    pub fn addresses(&self) -> Vec<String> {
        let ring = self.others.read().unwrap();
        std::iter::once(self.me.clone())
            .chain(ring.members.iter().map(|member| member.health.address.clone()))
            .collect()
    }

    /// What its asking did, since its start.
    pub fn counts(&self) -> Counts {
        let count = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        let counters = &self.counters;
        Counts {
            asked: count(&counters.asked),
            given: count(&counters.given),
            given_bytes: count(&counters.given_bytes),
            missing: count(&counters.missing),
            failed: count(&counters.failed),
        }
    }
}

impl peer::Peers for Peers {
    fn owner(&self, key: &str, part: u64) -> Option<Arc<dyn Peer>> {
        if !peer::served(key) {
            return None;
        }
        let ring = self.others.read().unwrap();
        // A peer of another region owns nothing: its parts' owners are this region's alone.
        let ours = ring.members.iter().filter(|member| !member.health.is_foreign());
        let addresses = std::iter::once(self.me.as_str())
            .chain(ours.map(|member| member.health.address.as_str()));
        let owner = owner_of(addresses, key, part)?;
        let member = ring.members.iter().find(|member| member.health.address == owner)?;
        member.health.up_at(Instant::now()).then(|| member.clone() as Arc<dyn Peer>)
    }
}

impl Health {
    /// Whether it may be asked at `now`.
    fn up_at(&self, now: Instant) -> bool {
        self.down_until.lock().unwrap().is_none_or(|until| now >= until)
    }

    /// cladefs: whether it said it is of another region.
    fn is_foreign(&self) -> bool {
        self.foreign.load(Ordering::Relaxed)
    }

    /// cladefs: it said it is of another region, as `why` says: asked nothing again.
    fn foreign(&self, why: &str) {
        if !self.foreign.swap(true, Ordering::Relaxed) {
            log::warn!("cladefsd: peer {}: {why}: asked nothing again", self.address);
        }
        self.counters.failed.fetch_add(1, Ordering::Relaxed);
    }

    /// It failed, as `why` says: asked nothing for [`DOWN`].
    fn down(&self, why: &str) {
        log::warn!("cladefsd: peer {}: {why}: asked nothing for {DOWN:?}", self.address);
        self.counters.failed.fetch_add(1, Ordering::Relaxed);
        *self.down_until.lock().unwrap() = Some(Instant::now() + DOWN);
    }
}

impl Peer for Member {
    fn part(&self, key: &str, part: u64) -> BoxFuture<'static, Option<Vec<u8>>> {
        self.part_with_priority(key, part, false)
    }

    fn part_with_priority(
        &self,
        key: &str,
        part: u64,
        ahead: bool,
    ) -> BoxFuture<'static, Option<Vec<u8>>> {
        let health = self.health.clone();
        health.counters.asked.fetch_add(1, Ordering::Relaxed);
        let getting = self.link.get(Asked { key: key.to_owned(), part, ahead });
        async move {
            match getting.await {
                // Counted given once checked ([`Peer::gave`]).
                Ok(Some(bytes)) => Some(bytes),
                Ok(None) => {
                    health.counters.missing.fetch_add(1, Ordering::Relaxed);
                    None
                }
                Err(Refusal::Failed(err)) => {
                    health.down(&err);
                    None
                }
                Err(Refusal::Foreign(err)) => {
                    health.foreign(&err);
                    None
                }
            }
        }
        .boxed()
    }

    fn gave(&self, bytes: u64) {
        self.health.counters.given.fetch_add(1, Ordering::Relaxed);
        self.health.counters.given_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    fn failed(&self) {
        self.health.down("a part it gave failed its CRC");
    }
}

/// The owner of part `part` of the object at `key` among the hosts at `addresses`: the one whose
/// address, hashed with the key and the part's number, scores highest, ties going to the address
/// sorted last. None if there are none.
pub fn owner_of<'a>(
    addresses: impl IntoIterator<Item = &'a str>,
    key: &str,
    part: u64,
) -> Option<&'a str> {
    addresses.into_iter().max_by_key(|address| (score(address, key, part), *address))
}

/// cladefs: the hosts at `addresses` ranked for `part` of `key` as [`owner_of`] ranks them, the
/// owner first: what a replicated cell's members are picked by, `key` the cell and `part` its
/// configuration's number (doc-21, TASK-537.3.3), so that hosts given the same list pick alike.
pub fn ranked<'a>(
    addresses: impl IntoIterator<Item = &'a str>,
    key: &str,
    part: u64,
) -> Vec<&'a str> {
    let mut ranked: Vec<&str> = addresses.into_iter().collect();
    ranked.sort_by_key(|address| std::cmp::Reverse((score(address, key, part), *address)));
    ranked
}

/// The score of the host at `address` for part `part` of the object at `key`: SipHash-1-3, of fixed
/// keys, which hosts of any build compute alike, of the three, each length-prefixed.
fn score(address: &str, key: &str, part: u64) -> u64 {
    let mut hasher = siphasher::sip::SipHasher13::new_with_keys(0, 0);
    for bytes in [address.as_bytes(), key.as_bytes()] {
        hasher.write_u64(bytes.len() as u64);
        hasher.write(bytes);
    }
    hasher.write_u64(part);
    hasher.finish()
}
