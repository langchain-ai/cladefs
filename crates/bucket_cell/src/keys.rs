// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: the keys a cell is kept under in the bucket (doc-16, Keys; TASK-411.3). A
//! tenant's KEK, in a KMS, wraps each of its cells' KEKs, which the cell's object keeps
//! ([`Kek`], [`crate::cell::Object::keks`]); a cell's KEK wraps each of its cells' DEKs, which
//! the cell's record keeps ([`Dek`], [`crate::record::Record::deks`]). Every cell's object keeps
//! a KEK, but a shredded cell's, and every cell that writes has a DEK: nothing is in the clear
//! (TASK-411.28), and every host has a KMS ([`Host::kms`]).
//!
//! **Taking a cell** unwraps its KEK with one call of the KMS, which a host's [`CachingKms`] keeps
//! for that taking, whatever number of the cell's volumes it opens: its cells' DEKs are unwrapped
//! with it locally ([`CellKeys`]). A cell made by a host gets a KEK the host wrapped before, which
//! it keeps in a pool for the cells it makes: none is unwrapped then. Every cell is made encrypted
//! ([`new_cell_kek`]): any refusal of the KMS fails the making, naming the tenant, a KMS saying it
//! has no KEK for the tenant among them, as destroyed (a real KMS forgets a deleted key, answering
//! as for one never made: AWS KMS, OpenBao, TASK-411.19). (Before TASK-411.28, a tenant with no KEK
//! had its cells made in the clear, that answer believed for a minute, TASK-411.10, and an
//! encrypted marker in the bucket told a forgotten KEK from none, TASK-411.19: both went with the
//! clear cells.)
//!
//! **Opening a cell** gives every writer and reader of it a [`Ring`]: its cell's DEKs, every
//! generation of them, and its ancestors', unwrapped under the cell's KEK ([`ring`]); and which of
//! those cells are encrypted, whose objects authenticated under keys it lacks its readers refuse
//! ([`Ring::of`], `extent_frame::Keys::encrypted`). A host's fetchers, which share what they keep
//! for all its cells, open parts with the union of its cells' rings ([`HostRing`]).
//!
//! **Forks into other cells** (doc-16, Forks and shared versions; TASK-411.4). A cell's record
//! keeps, beside its own DEKs, the DEKs of every ancestor of another cell whose objects it reads,
//! each generation, rewrapped under its own cell's KEK ([`InheritedDek`],
//! [`crate::record::Record::inherited`]), given with its first DEK, in one conditional update: a
//! record with DEKs holds all it inherits from other cells, so that its readers need no other
//! cell's KEK, nor another tenant's KMS, and shredding a parent leaves it what it inherited. A
//! fork's host gives them as it makes the fork, from the keys its parent's cell holds, its child's
//! cell made with a KEK of its pool ([`inheriting`], [`give_inherited`]): no KMS call on the fork's
//! path. A record without them yet (a fork's child before its keys, a version) is read by crossing
//! into its ancestors' cells, their KEKs unwrapped by the KMS, which its first writer then rewraps
//! ([`with_dek`]).
//!
//! **Pools.** A host wraps new cell KEKs ahead, a pool a tenant, refilled in batches on its
//! runtime as a take leaves one low, off the fork's path ([`Pooling`]). A tenant whose KEK the KMS
//! says is revoked or destroyed, or the control API does ([`CachingKms::revoked`]), has its pool
//! dropped, and no fork inherits its keys, until the KMS answers for it again.
//!
//! **Generations.** A record's DEKs are a list of generations, each wrapped by a generation of its
//! cell's KEK, which it names. New objects are encrypted under the newest ([`Ring::encrypting`]);
//! the others stay readable. A generation is added by a conditional update of the record
//! ([`add_generation`]); rotating a cell's KEK adds a generation of it to the cell's object, then
//! rewraps every record's DEKs under it, each by a conditional update ([`rotate`]). Older
//! generations of the cell's KEK stay in its object: a writer that read the cell before a rotation
//! may wrap a new cell's DEK under the generation it read, after the rotation listed its
//! records; dropping them needs that fenced first.
//!
//! **Shredding** (doc-16, Shredding; TASK-411.7). A tenant is shredded by destroying its KEK in the
//! KMS, a cell by taking its wrapped KEKs out of its object ([`crate::cell::shred`]): a cell
//! shredded is encrypted and refuses its KEKs, naming itself. A host told either forgets what it
//! holds of it ([`Host::forget`], a [`Scope`]): its KMS's unwrapped cell KEKs and pool, and its
//! fetchers' keys of the scope's cells; DEKs other tenants' cells hold, which they inherited,
//! stay theirs.
//!
//! A DEK is wrapped with AES-KW under a key HKDF derives from the cell's KEK and the DEK's place:
//! its tenant, cell and generation. So a wrapped DEK copied to another cell's record, or
//! relabelled another generation, fails AES-KW's check.

use crate::Error;
use crate::bucket::Bucket;
use crate::head;
use crate::layout::{self, CellId, Head, Kind as Key};
use crate::lifecycle::{self, Start, Step};
use extent_frame::{KeyId, Keys};
use extent_keys::{SALT_LEN, Salt, Secret, Wrapped, kms};
use fprint::TypeFingerprint;
use futures::future::{BoxFuture, FutureExt as _, Shared};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, RwLock, Weak};

/// A generation of a cell's KEK, wrapped by its tenant's KEK in the KMS: what the cell's object
/// keeps of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct Kek {
    pub generation: u32,
    pub wrapped: Wrapped,
}

/// A generation of a cell's DEK, wrapped by its cell's KEK of generation `kek`: what its record
/// keeps of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct Dek {
    pub generation: u32,
    pub kek: u32,
    pub wrapped: Wrapped,
}

/// The first generation of a key.
pub const FIRST: u32 = 1;

/// What HKDF derives the key a DEK is wrapped under with, before its place.
const DEK_INFO: &[u8] = b"cladefs dek wrap";

/// The key `kek`, a generation of `cell`'s cell's KEK, wraps `cell`'s DEK of `generation`
/// under: bound to its place.
fn wrapping_key(kek: &Secret, cell: CellId, generation: u32) -> Secret {
    let place = [
        &cell.tenant.to_le_bytes()[..],
        &cell.id.to_le_bytes(),
        &cell.id.to_le_bytes(),
        &generation.to_le_bytes(),
    ]
    .concat();
    kek.derive(&Salt([0; SALT_LEN]), &[DEK_INFO, &place])
}

/// `dek`, `cell`'s of `generation`, wrapped under `kek`, generation `kek_generation` of its
/// cell's KEK.
pub fn wrap_dek(
    (kek, kek_generation): (&Secret, u32),
    cell: CellId,
    generation: u32,
    dek: &Secret,
) -> Dek {
    let wrapped = wrapping_key(kek, cell, generation).wrap(dek);
    Dek { generation, kek: kek_generation, wrapped }
}

/// The DEK `dek` of `cell` holds, unwrapped under `kek`, the generation of its cell's KEK it
/// names.
pub fn unwrap_dek(kek: &Secret, cell: CellId, dek: &Dek) -> Result<Secret, Error> {
    (wrapping_key(kek, cell, dek.generation).unwrap(&dek.wrapped)).map_err(|err| {
        Error::Corrupt(format!("cell {cell}'s DEK of generation {}: {err}", dek.generation))
    })
}

/// A generation of the DEK of `cell`, an ancestor of another cell, as the record of a cell
/// that inherits from it keeps it: wrapped by that record's own cell's KEK of generation
/// `dek.kek` (TASK-411.4).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
pub struct InheritedDek {
    pub cell: CellId,
    pub dek: Dek,
}

/// What HKDF derives the key an inherited DEK is wrapped under with, before its places.
const INHERITED_INFO: &[u8] = b"cladefs inherited dek wrap";

/// The key `kek`, a generation of `holder`'s cell's KEK, wraps the DEK of `of`, of `generation`,
/// that `holder`'s record keeps under: bound to both places, so that it is copied to no other
/// record, nor relabelled.
fn inherited_key(kek: &Secret, holder: CellId, of: CellId, generation: u32) -> Secret {
    let place = |cell: CellId| {
        [cell.tenant.to_le_bytes(), cell.id.to_le_bytes(), cell.id.to_le_bytes()].concat()
    };
    let places = [place(holder), place(of), generation.to_le_bytes().to_vec()].concat();
    kek.derive(&Salt([0; SALT_LEN]), &[INHERITED_INFO, &places])
}

/// `dek`, `of`'s of `generation`, as `holder`'s record keeps it, wrapped under `kek`, generation
/// `kek_generation` of `holder`'s cell's KEK.
pub fn wrap_inherited(
    (kek, kek_generation): (&Secret, u32),
    holder: CellId,
    of: CellId,
    generation: u32,
    dek: &Secret,
) -> InheritedDek {
    let wrapped = inherited_key(kek, holder, of, generation).wrap(dek);
    InheritedDek { cell: of, dek: Dek { generation, kek: kek_generation, wrapped } }
}

/// The DEK `inherited`, of `holder`'s record, unwrapped under `kek`, the generation of `holder`'s
/// cell's KEK it names.
pub fn unwrap_inherited(
    kek: &Secret,
    holder: CellId,
    inherited: &InheritedDek,
) -> Result<Secret, Error> {
    let InheritedDek { cell, dek } = inherited;
    let key = inherited_key(kek, holder, *cell, dek.generation);
    key.unwrap(&dek.wrapped).map_err(|err| {
        Error::Corrupt(format!(
            "cell {holder}'s DEK of cell {cell}, generation {}: {err}",
            dek.generation
        ))
    })
}

/// Revocation state of a [`Ring`] (TASK-637, board 15096, review 272 #1522).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Revocation {
    #[default]
    Active,
    /// Revoked in place because a KMS call reported the tenant's KEK revoked/missing
    /// (`revoked_at`): all DEKs/KEKs are zeroized immediately, while a kept-version caller with
    /// bucket access may reacquire fresh keys from the head once the KMS answers again.
    Kms,
    /// Permanently revoked by an explicit control-API `forget` (tenant revoke or cell shred).
    Permanent,
}

/// Mutable key state inside a [`Ring`], cleared in place by [`Ring::revoke`] so forgotten DEKs
/// are dropped and zeroized immediately even while an open cell handle still exists (TASK-637,
/// board 2704).
#[derive(Debug, Default)]
struct RingState {
    deks: HashMap<KeyId, Arc<Secret>>,
    /// The cell, tenant and all, of each ID its DEKs are of: what rewrapping them for a cell of
    /// another cell binds them to ([`inherit`]).
    places: HashMap<u64, CellId>,
    encrypted: BTreeSet<u64>,
    encrypting: Option<KeyId>,
    /// cladefs: a cell at a version's, the DEK it encrypts what nothing writes under
    /// ([`Ring::for_version`]): none of its DEKs, which nothing inherits nor any host's fetchers
    /// hold.
    unwritten: Option<Arc<Secret>>,
    /// Unwrapped KEKs kept alive for the lifetime of this ring so repeated opens in the same
    /// taking (e.g. opening a version of an open cell) hit [`CachingKms`]'s weak cache, and
    /// dropping or revoking the ring zeroizes them immediately (TASK-571, TASK-637).
    keks: Vec<Arc<Secret>>,
    /// Whether this ring was revoked in place, and whether via KMS refusal or permanent `forget`.
    revocation: Revocation,
}

/// What a reader of a cell's objects holds: the DEKs of its cell and its ancestors, by which
/// they are; and the key its writer encrypts new objects under, its cell's newest, if it writes.
/// Holding any key, it refuses every object authenticated under a key it lacks ([`View`]). Empty
/// ([`Ring::keyless`]): a reader of metadata alone, as the collector's marking is ([`compacting`]
/// for its compaction's), checking CRCs.
#[derive(Debug, Default)]
pub struct Ring {
    state: RwLock<Arc<RingState>>,
    /// The cell it was opened for ([`ring`]): what a host forgetting a tenant's or a
    /// cell's keys goes by ([`HostRing::forget`], [`CachingKms::forget`], TASK-411.7, TASK-637).
    /// None for others'.
    owner: Option<CellId>,
    /// The [`CachingKms`] that produced this ring, so derived rings ([`Ring::for_version`]) stay
    /// reachable by `forget` (TASK-637, board 2704).
    kms: Option<Weak<CachingKms>>,
}

/// The empty ring ([`Ring::keyless`]).
// Immutable once made: the same for every simulated host of the process.
static KEYLESS: LazyLock<Arc<Ring>> = LazyLock::new(Arc::default);

impl Ring {
    /// The empty ring: of no key, encrypting nothing, refusing nothing: a reader of metadata alone,
    /// checking CRCs, as the collector's marking and a recovery before keys are known are. It reads
    /// no data, all encrypted (TASK-411.28), and no writer holds it.
    pub fn keyless() -> Arc<Self> {
        KEYLESS.clone()
    }

    /// Revokes this ring in place, dropping and zeroizing all DEKs immediately while keeping
    /// `encrypted` set so subsequent reads fail authentication instead of reading plaintext
    /// (TASK-637, board 2704).
    pub fn revoke(&self) {
        self.revoke_with(Revocation::Permanent);
    }

    fn revoke_with(&self, kind: Revocation) {
        let mut state = self.state.write().unwrap();
        let revocation = match (state.revocation, kind) {
            (Revocation::Permanent, _) | (_, Revocation::Permanent) => Revocation::Permanent,
            (_, Revocation::Kms) => Revocation::Kms,
            (existing, Revocation::Active) => existing,
        };
        let encrypted = state.encrypted.clone();
        let places = state.places.clone();
        *state = Arc::new(RingState { encrypted, places, revocation, ..RingState::default() });
    }

    /// Whether this ring has been revoked in place (by `forget` or a KMS refusal).
    pub fn is_revoked(&self) -> bool {
        self.state.read().unwrap().revocation != Revocation::Active
    }

    /// Whether this ring was revoked specifically by a transient KMS refusal (`revoked_at`) rather
    /// than a permanent control-API `forget` or cell shred (review 272 #1522).
    pub fn is_kms_revoked(&self) -> bool {
        self.state.read().unwrap().revocation == Revocation::Kms
    }

    /// Its keys as a reader of the objects of `cell` holds them: that cell's DEKs alone, so
    /// that an object at a key of one cell encrypted under another's DEK is not opened.
    pub fn of(&self, cell: u64) -> RingView {
        RingView { state: self.state.read().unwrap().clone(), cell }
    }

    /// The DEK a writer encrypts new objects under, and which it is: its cell's newest. Fails
    /// cleanly if this ring was revoked by `forget` (TASK-637, board 2704).
    pub fn try_encrypting(&self) -> Result<(Arc<Secret>, KeyId), Error> {
        let state = self.state.read().unwrap();
        if state.revocation != Revocation::Active {
            return Err(Error::Kms("key ring revoked".to_owned()));
        }
        let id = state
            .encrypting
            .ok_or_else(|| Error::Kms("a reader's ring encrypts nothing".to_owned()))?;
        if let Some(unwritten) = &state.unwritten {
            return Ok((unwritten.clone(), id));
        }
        let dek = state
            .deks
            .get(&id)
            .cloned()
            .ok_or_else(|| Error::Kms("key ring revoked".to_owned()))?;
        Ok((dek, id))
    }

    /// The DEK a writer encrypts new objects under, and which it is: its cell's newest. Every
    /// writer's ring has it ([`ring`] of a writer); a reader's has none, and writes nothing.
    pub fn encrypting(&self) -> (Arc<Secret>, KeyId) {
        let state = self.state.read().unwrap();
        let id = state.encrypting.expect("a writer's ring, which encrypts");
        if let Some(unwritten) = &state.unwritten {
            return (unwritten.clone(), id);
        }
        (state.deks.get(&id).expect("a ring holds the key it encrypts under").clone(), id)
    }

    /// cladefs: the DEK of `cell`'s it holds of the newest generation, and which it is, if it holds
    /// any: what a fork's host encrypts what it writes under a version of an ancestor's cell
    /// under, which every fork of the version holds (`crate::evidence`, TASK-702.2).
    pub fn encrypting_as(&self, cell: u64) -> Option<(Arc<Secret>, KeyId)> {
        let state = self.state.read().unwrap();
        if state.revocation != Revocation::Active {
            return None;
        }
        let generation =
            state.deks.keys().filter(|id| id.cell == cell).map(|id| id.generation).max()?;
        let id = KeyId { cell, generation };
        Some((state.deks.get(&id)?.clone(), id))
    }

    /// Whether it is a writer's, which encrypts ([`Ring::encrypting`]).
    pub fn encrypts(&self) -> bool {
        self.state.read().unwrap().encrypting.is_some()
    }

    /// Whether it holds no key.
    pub fn is_empty(&self) -> bool {
        let state = self.state.read().unwrap();
        state.deks.is_empty() && state.encrypted.is_empty()
    }

    /// The generations of `cell`'s DEK it holds, in order.
    pub fn generations(&self, cell: u64) -> Vec<u32> {
        let state = self.state.read().unwrap();
        let mut generations: Vec<u32> =
            state.deks.keys().filter(|id| id.cell == cell).map(|id| id.generation).collect();
        generations.sort_unstable();
        generations
    }

    /// The cells whose keys it holds.
    pub fn cells(&self) -> BTreeSet<u64> {
        let state = self.state.read().unwrap();
        state.deks.keys().map(|id| id.cell).chain(state.encrypted.iter().copied()).collect()
    }

    /// Builds a [`Ring`] from explicitly unwrapped DEKs `(cell, generation, secret)`,
    /// `encrypted` cell IDs, and optional `encrypting` key ID (used by `cladefs_wasm` when
    /// unwrapping cell KEKs via a remote gateway KMS proxy; board 15939).
    pub fn from_deks(
        deks: Vec<(CellId, u32, Secret)>,
        mut encrypted: BTreeSet<u64>,
        encrypting: Option<KeyId>,
    ) -> Arc<Self> {
        let mut state = RingState { encrypting, ..RingState::default() };
        for (cell, generation, secret) in deks {
            encrypted.insert(cell.id);
            state.insert(cell, generation, secret);
        }
        state.encrypted = encrypted;
        Arc::new(Self { state: RwLock::new(Arc::new(state)), owner: None, kms: None })
    }

    /// Clones every unwrapped DEK held in this ring alongside its [`CellId`] and generation,
    /// returning an empty list if the ring has been revoked (board 15939).
    pub fn clone_deks(&self) -> Vec<(CellId, u32, Secret)> {
        let state = self.state.read().unwrap();
        if state.revocation != Revocation::Active {
            return Vec::new();
        }
        state
            .deks
            .iter()
            .filter_map(|(id, secret)| {
                let cell = *state.places.get(&id.cell)?;
                Some((cell, id.generation, Secret::from_bytes(secret.expose())))
            })
            .collect()
    }

    /// A writer's ring of `cell`, encrypting under `dek` as its DEK of the first generation, given
    /// by its maker rather than read from a record (TASK-411.28): a cell's kept in no bucket, whose
    /// maker keeps its DEK (`local_cell`'s unkept cells: tests', benches', simulations').
    pub fn writing_under(cell: CellId, dek: Secret) -> Arc<Self> {
        let id = KeyId { cell: cell.id, generation: FIRST };
        let mut state = RingState { encrypting: Some(id), ..RingState::default() };
        state.insert(cell, FIRST, dek);
        Arc::new(Self { state: RwLock::new(Arc::new(state)), owner: Some(cell), kms: None })
    }

    /// cladefs: this ring, a cell's at a version of `cell`, given a key to encrypt what nothing
    /// writes under (TASK-411.28): its open segment, which no write reaches, is encrypted as every
    /// cell's is, under a DEK drawn for it alone, of generation 0, which no record keeps, never
    /// written out.
    pub fn for_version(&self, cell: CellId) -> Arc<Self> {
        // When backed by a `CachingKms`, copy `self.state` and register the derived ring under
        // `kms.rings` lock so a concurrent `revoke_rings` cannot finish between copy and
        // registration and leave the derived ring unrevoked (review 272 #1521).
        if let Some(kms) = self.kms.as_ref().and_then(Weak::upgrade) {
            return kms.derive_version_ring(self, cell);
        }
        Self::derived_state(self, cell)
    }

    fn derived_state(&self, cell: CellId) -> Arc<Self> {
        let id = KeyId { cell: cell.id, generation: 0 };
        let derived = {
            let state = self.state.read().unwrap();
            let unwritten =
                (state.revocation == Revocation::Active).then(|| Arc::new(Secret::random()));
            RingState {
                deks: state.deks.clone(),
                places: state.places.clone(),
                encrypted: state.encrypted.clone(),
                encrypting: Some(id),
                unwritten,
                keks: state.keks.clone(),
                revocation: state.revocation,
            }
        };
        Arc::new(Self {
            state: RwLock::new(Arc::new(derived)),
            owner: self.owner,
            kms: self.kms.clone(),
        })
    }

    /// A writer's ring for tests that hold no KMS: of `cell`'s DEK of `generation`, `dek`, which
    /// it encrypts under, and of the others `deks` give, by which they are.
    #[cfg(any(test, feature = "testing"))]
    pub fn encrypting_for_tests(
        cell: u64,
        generation: u32,
        dek: Secret,
        deks: impl IntoIterator<Item = (KeyId, Secret)>,
    ) -> Arc<Self> {
        let id = KeyId { cell, generation };
        let mut state = RingState { encrypting: Some(id), ..RingState::default() };
        state.insert(CellId { tenant: (layout::TEST_CELL).tenant, id: cell }, generation, dek);
        for (id, dek) in deks {
            state.insert(
                CellId { tenant: (layout::TEST_CELL).tenant, id: id.cell },
                id.generation,
                dek,
            );
        }
        Arc::new(Self { state: RwLock::new(Arc::new(state)), owner: None, kms: None })
    }
}

impl RingState {
    /// Holds `dek`, `cell`'s of `generation`: the cell is encrypted.
    fn insert(&mut self, cell: CellId, generation: u32, dek: Secret) {
        self.deks.insert(KeyId { cell: cell.id, generation }, Arc::new(dek));
        self.places.insert(cell.id, cell);
        self.encrypted.insert(cell.id);
    }

    /// Whether it holds `cell`'s DEKs.
    fn holds(&self, cell: CellId) -> bool {
        self.encrypted.contains(&cell.id)
    }

    /// Adds the keys `record`, `cell`'s, keeps, unwrapped under `keys`, its cell's: its own DEKs,
    /// the cell encrypted if it has any, and those it keeps of ancestors of other cells
    /// ([`InheritedDek`]).
    async fn take(&mut self, keys: &CellKeys, cell: CellId, head: &Head) -> Result<(), Error> {
        let generations = head.deks.iter().chain(head.inherited.iter().map(|had| &had.dek));
        let keks = keys.keks(generations.map(|dek| dek.kek)).await?;
        let kek = |dek: &Dek| {
            keks.get(&dek.kek).ok_or_else(|| {
                Error::Corrupt(format!(
                    "cell {cell}'s head keeps a DEK wrapped by its KEK of generation {}, which \
                     it has not",
                    dek.kek
                ))
            })
        };
        for dek in &head.deks {
            self.insert(cell, dek.generation, unwrap_dek(kek(dek)?, cell, dek)?);
        }
        for inherited in &head.inherited {
            let dek = unwrap_inherited(kek(&inherited.dek)?, cell, inherited)?;
            self.insert(inherited.cell, inherited.dek.generation, dek);
        }
        Ok(())
    }
}

/// Every DEK `source` holds of a cell of another cell than `child`'s, rewrapped under `kek`, a
/// generation of `child`'s cell's KEK, as `child`'s record keeps them ([`InheritedDek`]), in the
/// order of their cells and generations (TASK-411.4).
pub fn inherit(source: &Ring, child: CellId, kek: (&Secret, u32)) -> Vec<InheritedDek> {
    inherit_of(&source.state.read().unwrap(), child, kek)
}

/// [`inherit`]'s keys, of a ring's state as read.
fn inherit_of(state: &RingState, child: CellId, kek: (&Secret, u32)) -> Vec<InheritedDek> {
    let mut inherited: Vec<InheritedDek> = (state.deks.iter())
        .filter_map(|(id, dek)| {
            let of = *state.places.get(&id.cell).expect("a ring knows its DEKs' cells");
            (of != child).then(|| wrap_inherited(kek, child, of, id.generation, dek))
        })
        .collect();
    inherited.sort_by_key(|had| (had.cell, had.dek.generation));
    inherited
}

/// A ring's keys as a reader of one cell's objects holds them ([`Ring::of`]).
#[derive(Debug)]
pub struct RingView {
    state: Arc<RingState>,
    cell: u64,
}

impl Keys for RingView {
    fn dek(&self, id: KeyId) -> Option<&Secret> {
        (self.state.revocation == Revocation::Active && id.cell == self.cell)
            .then(|| self.state.deks.get(&id).map(|dek| &**dek))
            .flatten()
    }

    /// Every cell is encrypted (TASK-411.28), so a ring holding any key refuses an object
    /// authenticated under a key it lacks, whatever the object's cell's record says: a record,
    /// which nothing authenticates, rewritten without its DEKs must not have its cell's objects
    /// read as stored, a bucket's writer's own bytes passing for them. The keyless ring alone
    /// reads them so, checking CRCs.
    fn encrypted(&self) -> bool {
        !self.state.deks.is_empty() || !self.state.encrypted.is_empty()
    }
}

/// The cell the object at `key` is of, by its key. None for one of no cell's.
pub fn cell_of(key: &str) -> Option<u64> {
    match layout::kind(key) {
        Key::Segment { cell, .. } | Key::Extent { cell, .. } | Key::Checkpoint { cell, .. } => {
            Some(cell.id)
        }
        _ => None,
    }
}

/// The keys of the reader of the object at `key`, holding `ring`: those of the object's cell,
/// as its key says ([`Ring::of`]); none for an object of no cell's.
pub fn of_key(ring: &Ring, key: &str) -> RingView {
    // A cell no ID names, whose keys no ring holds.
    ring.of(cell_of(key).unwrap_or(u64::MAX))
}

/// The keys a host's fetchers open parts with, which they share for all the host's cells, as they
/// share what they keep (TASK-92.21): the union of the rings of the cells the host serves, each
/// held for as long as its cell is open ([`HostRing::hold`]).
#[derive(Default)]
pub struct HostRing {
    held: Mutex<Held>,
}

#[derive(Default)]
struct Held {
    rings: BTreeMap<u64, Arc<Ring>>,
    next: u64,
    union: Arc<Ring>,
}

impl Held {
    fn unite(&mut self) {
        let mut union = RingState::default();
        for ring in self.rings.values() {
            let state = ring.state.read().unwrap();
            if state.revocation != Revocation::Active {
                continue;
            }
            union.deks.extend(state.deks.iter().map(|(id, dek)| (*id, dek.clone())));
            union.places.extend(state.places.iter().map(|(id, cell)| (*id, *cell)));
            union.encrypted.extend(state.encrypted.iter().copied());
        }
        self.union = Arc::new(Ring { state: RwLock::new(Arc::new(union)), owner: None, kms: None });
    }
}

impl HostRing {
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    /// The keys it holds now, of every cell open.
    pub fn ring(&self) -> Arc<Ring> {
        self.held.lock().unwrap().union.clone()
    }

    /// The owning [`CellId`]s of every non-revoked ring currently held in this host's ring
    /// (board 11665).
    pub fn cells(&self) -> Vec<CellId> {
        let held = self.held.lock().unwrap();
        held.rings
            .values()
            .filter(|ring| !ring.is_revoked())
            .filter_map(|ring| ring.owner)
            .collect()
    }

    /// Forgets the rings of `scope`'s cells ([`Ring`]'s owner), revoking them in place so any
    /// holder still keeping an `Arc<Ring>` drops its DEKs immediately, and removing them from the
    /// fetchers' union (TASK-411.7, TASK-637, board 2704): the keys other cells hold stay, those
    /// of cells of the scope among them, as a fork of another tenant's keeps what it inherited.
    /// Returns how many it forgot.
    pub fn forget(&self, scope: Scope) -> usize {
        self.forget_where(|owner| scope.covers(owner))
    }

    /// Forgets the rings of every cell matching `matches`, revoking them in place and removing
    /// them from the fetchers' union (board 11667: scoped multi-bucket per-KMS revocation).
    /// Returns how many it forgot.
    pub fn forget_where(&self, matches: impl Fn(CellId) -> bool) -> usize {
        let mut held = self.held.lock().unwrap();
        let before = held.rings.len();
        held.rings.retain(|_, ring| {
            if ring.owner.is_some_and(&matches) {
                ring.revoke();
                false
            } else {
                true
            }
        });
        let forgotten = before - held.rings.len();
        if forgotten > 0 {
            held.unite();
        }
        forgotten
    }

    /// Holds `ring`'s keys among its own until what it returns is dropped. One holding none
    /// changes nothing.
    pub fn hold(self: &Arc<Self>, ring: Arc<Ring>) -> RingHold {
        if ring.is_empty() {
            return RingHold { host: None, id: 0 };
        }
        let mut held = self.held.lock().unwrap();
        let id = held.next;
        held.next += 1;
        held.rings.insert(id, ring);
        held.unite();
        RingHold { host: Some(self.clone()), id }
    }
}

/// A cell's ring held by its host's ([`HostRing::hold`]): let go of when dropped.
pub struct RingHold {
    host: Option<Arc<HostRing>>,
    id: u64,
}

impl Drop for RingHold {
    fn drop(&mut self) {
        if let Some(host) = self.host.take() {
            let mut held = host.held.lock().unwrap();
            held.rings.remove(&self.id);
            held.unite();
        }
    }
}

/// What an unwrap of a cell's KEK by the KMS found: the KEK, or the error, and whether it said the
/// tenant's KEK is revoked or destroyed.
type Unwrapped = Result<Arc<Secret>, (Error, bool)>;

/// An unwrap of a cell's KEK by the KMS, or what it found, which a taking's openings share.
type Unwrap = Shared<BoxFuture<'static, Unwrapped>>;

/// Maximum unconsumed `made()` KEKs kept for cells created on this host that have not yet been
/// taken once: bounds memory even if cells are made and never opened (TASK-571, board 2538).
const MAX_PENDING_MADE: usize = 1024;

/// What [`Takings`] keeps for one `(cell, generation)`:
/// - `Pending`: made by this host, waiting for its first taking;
/// - `InFlight`: KMS unwrap currently running for `taking`;
/// - `Done`: unwrapped for `taking`, held only weakly so the KEK is zeroized as soon as all
///   [`CellKeys`] for that taking drop (TASK-571, board 2538, board 2704).
enum TakingEntry {
    Pending {
        secret: Arc<Secret>,
        seq: u64,
    },
    InFlight {
        taking: (u64, u64),
        flight: u64,
        unwrap: Unwrap,
        asked: Option<Epoch>,
        asked_seq: u64,
        waiters: usize,
        revocation_applied: Arc<std::sync::atomic::AtomicBool>,
    },
    Done {
        taking: (u64, u64),
        secret: Weak<Secret>,
        asked: Option<Epoch>,
    },
}

impl TakingEntry {
    fn is_live(&self) -> bool {
        match self {
            Self::Pending { .. } | Self::InFlight { .. } => true,
            Self::Done { secret, .. } => secret.strong_count() > 0,
        }
    }
}

/// A cell's KEKs unwrapped, by the cell and generation (TASK-571, board 2538).
#[derive(Default)]
struct Takings {
    entries: HashMap<(CellId, u32), TakingEntry>,
    pending_seq: u64,
    next_flight: u64,
}

impl Takings {
    fn prune_dead(&mut self) {
        self.entries.retain(|_, entry| entry.is_live());
    }

    fn insert_pending(&mut self, key: (CellId, u32), secret: Arc<Secret>) {
        self.prune_dead();
        self.pending_seq += 1;
        let seq = self.pending_seq;
        self.entries.insert(key, TakingEntry::Pending { secret, seq });
        let pending_count =
            self.entries.values().filter(|e| matches!(e, TakingEntry::Pending { .. })).count();
        if pending_count > MAX_PENDING_MADE
            && let Some(oldest) = self
                .entries
                .iter()
                .filter_map(|(k, e)| match e {
                    TakingEntry::Pending { seq, .. } => Some((*seq, *k)),
                    _ => None,
                })
                .min_by_key(|(seq, _)| *seq)
                .map(|(_, k)| k)
        {
            self.entries.remove(&oldest);
        }
    }
}

/// cladefs: when a call of a KMS for a tenant was asked (TASK-633.6's review): how many times the
/// control API had revoked the tenant, and the KMS itself had. An answer counts only if it comes
/// back in the epoch it was asked in: one asked before a revocation, answering after it, lifts
/// nothing; a KMS's own refusal discards no other KMS's answers.
type Epoch = (u64, u64);

/// How a host keeps its pools of new cell KEKs (doc-16, Forks and shared versions; TASK-411.4): a
/// tenant's refilled in batches, on `handle`, off the paths that take from it, once a take leaves
/// fewer than `low`, or an encrypted cell of the tenant opens.
#[derive(Clone, Debug)]
pub struct Pooling {
    pub low: usize,
    /// How many KEKs a refill wraps, all at once.
    pub batch: usize,
    pub handle: tokio::runtime::Handle,
}

impl Pooling {
    /// The pools of a host on `handle`: 8 KEKs a tenant at least, 16 more a refill, so that a
    /// zygote's restores, forking at once into new cells, find theirs.
    pub fn on(handle: tokio::runtime::Handle) -> Self {
        Self { low: 8, batch: 16, handle }
    }
}

/// A refill of a tenant's pool, going, which whoever waits for it shares ([`CachingKms::filled`]).
type Refill = Shared<BoxFuture<'static, ()>>;

/// A tenant's new cell KEKs, each wrapped by its KEK in the revocation epoch it carries
/// ([`Epoch`]), and the refill of them going, if one is.
#[derive(Default)]
struct Pool {
    keks: Vec<(Arc<Secret>, Wrapped, Epoch)>,
    filling: Option<Refill>,
}

/// cladefs: a tenant of a KMS (TASK-633.6): what a host keeps of a KMS's answers is kept by both.
type Tenancy = (KmsKey, u64);

/// The host's pools, by their KMSes' tenants, and how many times each one's was dropped, its era,
/// so that a refill going as its pool is dropped adds nothing to the next.
#[derive(Default)]
struct Pools {
    pools: HashMap<Tenancy, Pool>,
    eras: HashMap<Tenancy, u64>,
}

/// cladefs: a KMS a host asks, by its name (TASK-633.6): the URL a KMS is named by, or the bucket
/// a bucket KMS keeps its tenants' KEKs in. What a host keeps of a KMS's answers, its refusals and
/// its pools of new cell KEKs, is kept by it, so that a KMS refusing a tenant refuses it for the
/// cells whose KEKs that KMS wraps alone.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KmsKey(pub Arc<str>);

impl std::fmt::Display for KmsKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// cladefs: the KMSes a host asks (TASK-633.6; backlog doc-23): the one wrapping the KEKs of the
/// cells of each bucket, by the bucket's number ([`crate::objectid::bucket_of`]), and its name; or
/// why it has none to be had ([`Unfound`]): a refusal of each call for the bucket's cells, or its
/// failure as a bucket out of reach fails it, never a revocation.
pub trait Kmses: Send + Sync + 'static {
    fn of(&self, bucket: u16) -> BoxFuture<'_, Result<(KmsKey, kms::Shared), Unfound>>;
}

/// cladefs: why a bucket's KMS was not found ([`Kmses::of`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unfound {
    /// What names it, the registry of buckets, was out of reach as it was asked, which it is once
    /// (board 5528), and which says nothing of the KMS: the call it was for fails as a bucket out
    /// of reach fails it, to be made again, never as a refusal (board 14562: one read of the
    /// registry failing once answered a fork `EACCES`).
    Unreached(String),
    /// The host has none it may use for the bucket, as this says: the call is refused.
    Refused(String),
}

impl std::fmt::Display for Unfound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (Self::Unreached(why) | Self::Refused(why)) = self;
        f.write_str(why)
    }
}

impl From<String> for Unfound {
    /// A refusal, as what finds a KMS says why it found none.
    fn from(why: String) -> Self {
        Self::Refused(why)
    }
}

/// cladefs: one KMS for the cells of every bucket: a host's of one bucket, and tests'.
pub struct OneKms(pub kms::Shared);

impl Kmses for OneKms {
    fn of(&self, _: u16) -> BoxFuture<'_, Result<(KmsKey, kms::Shared), Unfound>> {
        futures::future::ready(Ok((KmsKey("one".into()), self.0.clone()))).boxed()
    }
}

/// Callback invoked when a KMS reports a tenant's KEK as revoked, destroyed, or missing
/// ([`CachingKms::revoked_at`]): receives `(tenant, affected_buckets, why)`.
pub type OnRevoked = Arc<dyn Fn(u64, &BTreeSet<u16>, &str) + Send + Sync>;

/// A host's KMSes, and what it keeps of what it asked them: each cell's KEKs, by the taking of the
/// cell its object names, unwrapped once for all of it ([`CellKeys`]); a pool of new cell KEKs a
/// tenant of each KMS, wrapped by their tenants' KEKs ahead of the cells made with them; and the
/// tenants whose KEKs it last heard are revoked or destroyed, or none, by each KMS.
pub struct CachingKms {
    kmses: Arc<dyn Kmses>,
    /// Each bucket's KMS, as `kmses` named it: asked once a bucket (TASK-633.6).
    resolved: Mutex<HashMap<u16, (KmsKey, kms::Shared)>>,
    /// Each cell's KEKs unwrapped, by generation, and the taking they were unwrapped for: a
    /// taking since unwraps anew, so that a tenant whose KEK was revoked takes none of its cells
    /// again. Locked before the [`Ledger`], never after.
    takings: Mutex<Takings>,
    /// Its pools, refusals and the KEKs it gave out ([`Ledger`]).
    ledger: Mutex<Ledger>,
    /// How the pools are refilled: none, a KEK wrapped when one is wanted and its pool empty.
    pooling: Option<Pooling>,
    /// The cells it was told are shredded, whose KEKs it unwraps no more ([`Kms::forget`]).
    shredded: Mutex<BTreeSet<CellId>>,
    /// Optional host callback invoked whenever a KMS reports a tenant revoked/destroyed.
    on_revoked: Mutex<Option<OnRevoked>>,
    /// cladefs: every [`Ring`] produced through this KMS, held weakly so `forget` / `revoked`
    /// revokes and zeroizes their DEKs in place even if a caller never registered them in
    /// [`HostRing`] (TASK-637, board 2704).
    rings: Mutex<Vec<Weak<Ring>>>,
}

/// cladefs: what a host keeps of its KMSes' answers, under one lock (TASK-633.6's review): so that
/// a revocation, which refuses a tenant, moves its epoch and drops its pools at once, and what
/// checks the refusal or the epoch and then adds to a pool, or gives out a KEK, are each one step,
/// none of them landing between a revocation's.
#[derive(Default)]
struct Ledger {
    /// New cell KEKs by their KMSes' tenants, wrapped, for the cells made.
    pools: Pools,
    /// The tenants whose KEKs are revoked or destroyed, or none, as last heard, and how it was
    /// said ([`Refused`]).
    refused: Refused,
}

impl Ledger {
    /// Whether a KEK wrapped for `tenancy` in revocation epoch `epoch` is still current (no
    /// revocation came since, and the tenant is not refused there).
    fn is_current(&self, (key, tenant): &Tenancy, epoch: Epoch) -> bool {
        epoch == self.refused.epoch(key, *tenant) && self.refused.of(Some(key), *tenant).is_none()
    }

    /// Drops every pool of `tenant`'s, of the KMSes named `keys` and any other, a refill of one
    /// going adding nothing to the next.
    fn drop_pools(&mut self, tenant: u64, keys: impl IntoIterator<Item = KmsKey>) {
        let mut tenancies: BTreeSet<Tenancy> = keys.into_iter().map(|key| (key, tenant)).collect();
        tenancies.extend(self.pools.pools.keys().filter(|(_, of)| *of == tenant).cloned());
        for tenancy in tenancies {
            self.pools.pools.remove(&tenancy);
            *self.pools.eras.entry(tenancy).or_default() += 1;
        }
    }
}

/// cladefs: the tenants whose KEKs are refused (TASK-633.6): by a KMS, as it said, until it answers
/// a call for one again; and by every KMS, as the control API said ([`CachingKms::revoked`]), until
/// each answers a call for one again: so that a KMS the host has not asked since, whose cells'
/// keys a fork would inherit, still refuses it.
#[derive(Default)]
struct Refused {
    by: HashMap<Tenancy, String>,
    /// The control API's: why, and the KMSes that answered since.
    told: HashMap<u64, (String, BTreeSet<KmsKey>)>,
    /// How many times the control API revoked each tenant, and each KMS did ([`Epoch`]).
    told_epochs: HashMap<u64, u64>,
    by_epochs: HashMap<Tenancy, u64>,
    /// Monotonic count of successful KMS answers per `(kms, tenant)` so a displaced/late revoking
    /// flight still records revocation when no newer answer arrived, without clobbering a later
    /// recovery (review 267 #1467).
    answered_seq: HashMap<Tenancy, u64>,
}

impl Refused {
    /// The revocation epoch of `tenant` in the KMS named `key` now.
    fn epoch(&self, key: &KmsKey, tenant: u64) -> Epoch {
        let told = self.told_epochs.get(&tenant).copied().unwrap_or(0);
        (told, self.by_epochs.get(&(key.clone(), tenant)).copied().unwrap_or(0))
    }

    fn answered_at(&self, key: &KmsKey, tenant: u64) -> u64 {
        self.answered_seq.get(&(key.clone(), tenant)).copied().unwrap_or(0)
    }

    /// Whether `tenant` is refused by any KMS, or as the control API said.
    fn anywhere(&self, tenant: u64) -> bool {
        self.told.contains_key(&tenant) || self.by.keys().any(|(_, of)| *of == tenant)
    }

    /// Why `tenant`'s keys are refused by the KMS named `key`, or by one not asked for (none).
    fn of(&self, key: Option<&KmsKey>, tenant: u64) -> Option<String> {
        let by = key.and_then(|key| self.by.get(&(key.clone(), tenant)));
        let told = self
            .told
            .get(&tenant)
            .filter(|(_, answered)| key.is_none_or(|key| !answered.contains(key)));
        by.or(told.map(|(why, _)| why)).cloned()
    }
}

/// The error of a KMS's refusal, naming its tenant.
fn refused(error: kms::Error) -> Error {
    Error::Kms(error.to_string())
}

/// Whether `error` says its tenant's KEK is revoked or destroyed; or that the KMS has none of it,
/// as destroyed (TASK-411.28): a real KMS forgets a deleted key, answering as for one never made,
/// and no cell is made in the clear for want of one. A version of the KEK destroyed or disabled
/// ([`kms::Error::VersionGone`], [`kms::Error::VersionDisabled`]) is the cells' it wrapped, never
/// the tenant's (board 8479); nor is a failure of the KMS, the host's own configuration among them
/// (board 8481).
fn revokes(error: &kms::Error) -> bool {
    matches!(
        error,
        kms::Error::Revoked { .. } | kms::Error::Destroyed { .. } | kms::Error::NoSuchTenant { .. }
    )
}

impl CachingKms {
    /// The host's over `kms`, for every bucket's cells, its pools refilled a KEK at a time, as one
    /// is wanted: tests', which count the calls a path makes.
    pub fn new(kms: kms::Shared) -> Arc<Self> {
        Self::over(Arc::new(OneKms(kms)), None)
    }

    /// The host's over `kms`, for every bucket's cells, its pools refilled as `pooling` says.
    pub fn pooled(kms: kms::Shared, pooling: Pooling) -> Arc<Self> {
        Self::over(Arc::new(OneKms(kms)), Some(pooling))
    }

    /// cladefs: the host's over `kmses`, a KMS a bucket (TASK-633.6), its pools refilled as
    /// `pooling` says, if given; a KEK at a time, as one is wanted, if not.
    pub fn over(kmses: Arc<dyn Kmses>, pooling: Option<Pooling>) -> Arc<Self> {
        Arc::new(Self {
            kmses,
            resolved: Mutex::default(),
            takings: Mutex::default(),
            ledger: Mutex::default(),
            pooling,
            shredded: Mutex::default(),
            on_revoked: Mutex::default(),
            rings: Mutex::default(),
        })
    }

    /// Installs a callback invoked whenever a KMS answers that a tenant's KEK is revoked,
    /// destroyed, or missing, so the host can halt open cells and evict cached plaintext
    /// immediately without waiting for external fan-out.
    pub fn set_on_revoked(&self, callback: OnRevoked) {
        *self.on_revoked.lock().unwrap() = Some(callback);
    }

    /// Atomically derives a version ring from `source` and registers it under `self.rings` lock
    /// so `revoke_rings_with` cannot race between copying keys and registration (review 272
    /// #1521).
    fn derive_version_ring(&self, source: &Ring, cell: CellId) -> Arc<Ring> {
        let mut rings = self.rings.lock().unwrap();
        rings.retain(|weak| weak.strong_count() > 0);
        let ring = source.derived_state(cell);
        rings.push(Arc::downgrade(&ring));
        ring
    }

    /// Registers `ring` under `self.rings` lock so `forget` / `revoked_at` revoke and zeroize its
    /// DEKs in place (TASK-637, board 2704).
    fn register_ring(&self, ring: &Arc<Ring>) {
        let mut rings = self.rings.lock().unwrap();
        rings.retain(|weak| weak.strong_count() > 0);
        rings.push(Arc::downgrade(ring));
    }

    /// Revokes in place every live [`Ring`] registered with this KMS whose owner satisfies
    /// `scope`, holding `self.rings` across revocation so derived rings cannot observe a
    /// pre-revocation key copy and register after the sweep finishes (review 272 #1521).
    /// Lock order: `kms.rings` -> `ring.state` (strict DAG; `ring.revoke_with` never locks `kms`).
    fn revoke_rings_with(&self, kind: Revocation, scope: impl Fn(CellId) -> bool) {
        let mut rings = self.rings.lock().unwrap();
        rings.retain(|weak| {
            let Some(ring) = weak.upgrade() else {
                return false;
            };
            if ring.owner.is_some_and(&scope) {
                ring.revoke_with(kind);
            }
            true
        });
    }

    /// How many cell KEKs are currently live in this host's taking cache (TASK-571, board 2538).
    pub fn cached(&self) -> usize {
        let mut takings = self.takings.lock().unwrap();
        takings.prune_dead();
        takings.entries.len()
    }

    /// cladefs: the KEKs it keeps of cells, by cell and generation: those it made, waiting for
    /// their cells' first takings here, and those unwrapped and held still (board 15001). What a
    /// test compares with each cell's head's own, unwrapped afresh on a host started on the same
    /// durable state: a KEK kept is its head's, or none.
    #[cfg(madsim)]
    pub fn keks(&self) -> Vec<(CellId, u32, Arc<Secret>)> {
        let takings = self.takings.lock().unwrap();
        (takings.entries.iter())
            .filter_map(|(&(cell, generation), entry)| match entry {
                TakingEntry::Pending { secret, .. } => Some((cell, generation, secret.clone())),
                TakingEntry::Done { secret, .. } => Some((cell, generation, secret.upgrade()?)),
                TakingEntry::InFlight { .. } => None,
            })
            .collect()
    }

    /// Whether `cell` is known shredded on this host (TASK-545, board 2486).
    pub fn is_shredded(&self, cell: CellId) -> bool {
        self.shredded.lock().unwrap().contains(&cell)
    }

    /// Snapshots both the control-API revocation epoch (`told_epochs`) and every per-KMS
    /// revocation epoch (`by_epochs`) for `tenant`: what an open (`keys::ring`), which takes its
    /// keys over awaits, compares as it ends so neither a control-API `forget` (board 14810) nor a
    /// KMS-reported `revoked_at` (board 15096) can be raced past by an in-flight unwrap.
    fn revocation_snapshot(&self, tenant: u64) -> (u64, BTreeMap<KmsKey, u64>) {
        let ledger = self.ledger.lock().unwrap();
        let told = ledger.refused.told_epochs.get(&tenant).copied().unwrap_or(0);
        let by = ledger
            .refused
            .by_epochs
            .iter()
            .filter(|((_, of), _)| *of == tenant)
            .map(|((key, _), &epoch)| (key.clone(), epoch))
            .collect();
        (told, by)
    }

    /// Whether `cell`'s tenant was revoked (by control API or by `cell`'s KMS) since `since` was
    /// taken, or is currently refused.
    fn revoked_since(&self, cell: CellId, (told, by): &(u64, BTreeMap<KmsKey, u64>)) -> bool {
        let key = self.key_of(cell);
        let ledger = self.ledger.lock().unwrap();
        if ledger.refused.told_epochs.get(&cell.tenant).copied().unwrap_or(0) != *told {
            return true;
        }
        if let Some(key) = key {
            let now =
                ledger.refused.by_epochs.get(&(key.clone(), cell.tenant)).copied().unwrap_or(0);
            let before = by.get(&key).copied().unwrap_or(0);
            if now != before || ledger.refused.of(Some(&key), cell.tenant).is_some() {
                return true;
            }
        } else if ledger.refused.of(None, cell.tenant).is_some() {
            return true;
        }
        false
    }

    /// cladefs: probes the KMS of `cell`'s bucket with a throwaway wrap to see whether a previous
    /// refusal has lifted (TASK-606, board 2608, board 2704).
    async fn probe(&self, cell: CellId) -> Result<(), Error> {
        let (key, kms) = self.kms_of(cell).await?;
        let asked = self.epoch(&key, cell.tenant);
        let answer = kms.wrap_dyn(cell.tenant, &Secret::random()).await;
        self.heard((&key, &kms), (cell.tenant, asked), answer).map_err(refused)?;
        Ok(())
    }

    /// The KMSes it asks.
    pub fn kmses(&self) -> &Arc<dyn Kmses> {
        &self.kmses
    }

    /// The KMS of `cell`'s bucket, and its name: asked of [`Kmses`] once a bucket. None to be had
    /// refuses the call, naming the tenant and the bucket.
    async fn kms_of(&self, cell: CellId) -> Result<(KmsKey, kms::Shared), Error> {
        let bucket = crate::objectid::bucket_of(cell.id);
        if let Some(found) = self.resolved.lock().unwrap().get(&bucket) {
            return Ok(found.clone());
        }
        let found = self.kmses.of(bucket).await.map_err(|unfound| {
            let why = format!("tenant {}: the KMS of bucket {bucket}: {unfound}", cell.tenant);
            match unfound {
                Unfound::Unreached(_) => Error::Read(why),
                Unfound::Refused(_) => Error::Kms(why),
            }
        })?;
        Ok(self.resolved.lock().unwrap().entry(bucket).or_insert(found).clone())
    }

    /// The name of the KMS of `cell`'s bucket, if asked for.
    fn key_of(&self, cell: CellId) -> Option<KmsKey> {
        let resolved = self.resolved.lock().unwrap();
        resolved.get(&crate::objectid::bucket_of(cell.id)).map(|(key, _)| key.clone())
    }

    /// Every KMS asked for so far, once each.
    fn known(&self) -> BTreeMap<KmsKey, kms::Shared> {
        self.resolved.lock().unwrap().values().cloned().collect()
    }

    /// Why `tenant`'s keys are refused by the KMS named `key`, or by one not asked for (none), if
    /// they are, as last heard.
    fn refusal(&self, key: Option<&KmsKey>, tenant: u64) -> Option<String> {
        self.ledger.lock().unwrap().refused.of(key, tenant)
    }

    /// What `kms`, named `key`, answered a call for `tenant`: noted, a refusal saying its KEK is
    /// revoked or destroyed, or none, dropping what it keeps of the tenant there
    /// ([`Kms::revoked`]), an answer forgetting that it was.
    fn heard<T>(
        &self,
        (key, kms): (&KmsKey, &kms::Shared),
        (tenant, asked): (u64, Epoch),
        answer: Result<T, kms::Error>,
    ) -> Result<T, kms::Error> {
        match &answer {
            Ok(_) => self.answered(key, tenant, asked),
            Err(error) if revokes(error) => self.revoked_at((key, kms), tenant, error.to_string()),
            // Failing otherwise, the KMS revoked nothing: the answer is the caller's.
            Err(_) => {}
        }
        answer
    }

    /// The revocation epoch of `tenant` in the KMS named `key` now: what a call of it asked now is
    /// answered in.
    fn epoch(&self, key: &KmsKey, tenant: u64) -> Epoch {
        self.ledger.lock().unwrap().refused.epoch(key, tenant)
    }

    /// The KMS named `key` answered a call for `tenant`, asked in its revocation epoch `asked`:
    /// its KEK is not refused there, whatever was heard before; unless it was revoked since the
    /// call was asked, the answer then of before. Refused by every KMS, as the control API said,
    /// it stays so by every other, those not asked for since among them.
    fn answered(&self, key: &KmsKey, tenant: u64, asked: Epoch) {
        let mut ledger = self.ledger.lock().unwrap();
        let refused = &mut ledger.refused;
        if refused.epoch(key, tenant) != asked {
            return;
        }
        *refused.answered_seq.entry((key.clone(), tenant)).or_default() += 1;
        refused.by.remove(&(key.clone(), tenant));
        if let Some((_, answered)) = refused.told.get_mut(&tenant) {
            answered.insert(key.clone());
        }
    }

    /// `tenant`'s KEK is revoked or destroyed, or none, in `kms`, named `key`, as `why` says: the
    /// KMS said so (doc-16, Forks and shared versions). Its pool of that KMS is dropped, a refill
    /// of it going adding nothing, so that it makes no cell more there; the KEKs unwrapped of its
    /// cells whose KEKs that KMS wraps are forgotten, so that no taking of them goes on unasked,
    /// and what the KMS keeps of its KEK (`kms::Kms::forget`); and no fork inherits keys of those
    /// cells ([`inheriting`]), until the KMS answers a call for it again. What other KMSes
    /// answered for the tenant, for other buckets, stands (TASK-633.6).
    fn revoked_at(&self, (key, kms): (&KmsKey, &kms::Shared), tenant: u64, why: String) {
        self.revoked_at_if_unanswered((key, kms), tenant, why, None);
    }

    /// Like [`CachingKms::revoked_at`], skipping the refusal if `asked_seq` is given and a newer
    /// KMS answer for `(key, tenant)` was already recorded since that flight started (review 267
    /// #1467).
    fn revoked_at_if_unanswered(
        &self,
        (key, kms): (&KmsKey, &kms::Shared),
        tenant: u64,
        why: String,
        asked_seq: Option<u64>,
    ) {
        // Refused, its epoch moved and its pool dropped in one step ([`Ledger`]); then its takings
        // dropped, what a made cell's keeping checks under their lock first (TASK-633.6's review).
        {
            let mut ledger = self.ledger.lock().unwrap();
            if let Some(asked_seq) = asked_seq
                && ledger.refused.answered_at(key, tenant) != asked_seq
            {
                return;
            }
            ledger.refused.by.insert((key.clone(), tenant), why.clone());
            *ledger.refused.by_epochs.entry((key.clone(), tenant)).or_default() += 1;
            let tenancy = (key.clone(), tenant);
            ledger.pools.pools.remove(&tenancy);
            *ledger.pools.eras.entry(tenancy).or_default() += 1;
        }
        // What the KMS itself keeps of the tenant's KEK: the bucket KMS's (TASK-411.27).
        kms.forget_dyn(tenant);
        // Match ONLY buckets resolved to this refusing `KmsKey` (never treating `identity::NAMED`
        // as a wildcard across buckets that resolve to independent healthy KMSes, review 272
        // #1524). If `buckets` is empty (no resolved bucket mapped to `key` yet), exclude buckets
        // explicitly resolved to other KMSes.
        let (buckets, other_buckets): (BTreeSet<u16>, BTreeSet<u16>) = {
            let resolved = self.resolved.lock().unwrap();
            let mut matched = BTreeSet::new();
            let mut other = BTreeSet::new();
            for (&bucket, (of, _)) in resolved.iter() {
                if of == key {
                    matched.insert(bucket);
                } else {
                    other.insert(bucket);
                }
            }
            (matched, other)
        };
        let bucket_affected = |bucket: u16| -> bool {
            if buckets.is_empty() {
                !other_buckets.contains(&bucket)
            } else {
                buckets.contains(&bucket)
            }
        };
        self.takings.lock().unwrap().entries.retain(|(cell, _), _| {
            cell.tenant != tenant || !bucket_affected(crate::objectid::bucket_of(cell.id))
        });
        // Revoke and zeroize every registered live Ring for this tenant in the affected buckets
        // (board 15096), using `Revocation::Kms` so kept-version callers with bucket access can
        // reacquire fresh keys from the head once the KMS recovers (review 272 #1522).
        self.revoke_rings_with(Revocation::Kms, |cell| {
            cell.tenant == tenant && bucket_affected(crate::objectid::bucket_of(cell.id))
        });
        let callback = self.on_revoked.lock().unwrap().clone();
        if let Some(callback) = callback {
            callback(tenant, &buckets, &why);
        }
    }

    /// `tenant`'s KEK is revoked or destroyed, or none, as `why` says, in every KMS: the control
    /// API says so (doc-16, Forks and shared versions). As [`CachingKms::revoked_at`], of every
    /// KMS, until one answers a call for it again.
    pub fn revoked(&self, tenant: u64, why: impl Into<String>) {
        let known = self.known();
        // In one step, then the takings, as by [`CachingKms::revoked_at`].
        {
            let mut ledger = self.ledger.lock().unwrap();
            ledger.refused.told.insert(tenant, (why.into(), BTreeSet::new()));
            *ledger.refused.told_epochs.entry(tenant).or_default() += 1;
            ledger.drop_pools(tenant, known.keys().cloned());
        }
        for kms in known.values() {
            kms.forget_dyn(tenant);
        }
        self.takings.lock().unwrap().entries.retain(|(cell, _), _| cell.tenant != tenant);
    }

    /// cladefs: `tenant`'s KEK is named anew in a KMS, its overrides reloaded (board 8487): its pools
    /// of new cell KEKs, wrapped under the old name, are dropped, of every KMS, a refill going adding
    /// nothing, so that its next cell's KEK is wrapped under the new name. Its cells' KEKs unwrapped
    /// stay: the same keys whatever their tenant's KEK is named.
    pub fn renamed(&self, tenant: u64) {
        let known = self.known();
        let mut ledger = self.ledger.lock().unwrap();
        ledger.drop_pools(tenant, known.keys().cloned());
    }

    /// Forgets what it holds of `scope`, as a host told so does (TASK-411.7): a tenant's, its KEK
    /// revoked or destroyed, as `why` says ([`CachingKms::revoked`]); a cell's, shredded, its KEKs
    /// unwrapped dropped and refused from then on, whatever object of the cell its asker read
    /// before ([`shredded`]). Every registered [`Ring`] in `scope` is revoked and zeroized in
    /// place (TASK-637, board 2704).
    pub fn forget(&self, scope: Scope, why: impl Into<String>) {
        match scope {
            Scope::Tenant(tenant) => {
                self.revoked(tenant, why);
                self.revoke_rings_with(Revocation::Permanent, |cell| cell.tenant == tenant);
            }
            Scope::Cell(cell) => {
                self.shredded.lock().unwrap().insert(cell);
                self.takings.lock().unwrap().entries.retain(|(of, _), _| *of != cell);
                self.revoke_rings_with(Revocation::Permanent, |of| of == cell);
            }
        }
    }

    /// Whether `cell`'s refusal came only from a KMS call (`revoked_at`, recorded in `refused.by`)
    /// rather than an explicit control-API revocation (`revoked`, recorded in `refused.told`).
    fn refused_by_kms_only(&self, cell: CellId) -> bool {
        let Some(key) = self.key_of(cell) else { return false };
        let ledger = self.ledger.lock().unwrap();
        let by_kms = ledger.refused.by.contains_key(&(key.clone(), cell.tenant));
        let told_still = ledger
            .refused
            .told
            .get(&cell.tenant)
            .is_some_and(|(_, answered)| !answered.contains(&key));
        by_kms && !told_still
    }

    /// Why the keys of `cell`'s tenant are refused, if its KEK is revoked or destroyed in the KMS
    /// of `cell`'s bucket, as last heard; or in every KMS, as the control API said.
    pub fn refuses(&self, cell: CellId) -> Option<Error> {
        self.refusal(self.key_of(cell).as_ref(), cell.tenant).map(Error::Kms)
    }

    /// cladefs: as [`CachingKms::refuses`], the KMS of `cell`'s bucket looked up first, if it is
    /// refused at all (TASK-633.6's review): so that what that KMS answered since a revocation the
    /// control API told counts for the cells of a bucket this host takes no KEK of, whose keys
    /// forks inherit, as it does for the buckets it does. Nothing is asked of the KMS: a revocation
    /// stops the fork it exists to stop until the KMS answers another call. Refused by none,
    /// nothing is looked up, as forks go; a KMS not to be looked up leaves the refusal as it
    /// stands.
    async fn refuses_resolving(&self, cell: CellId) -> Option<Error> {
        if self.key_of(cell).is_some() {
            return self.refuses(cell);
        }
        // Not looked up: refused by a KMS that may be its bucket's, or as the control API said.
        if !self.ledger.lock().unwrap().refused.anywhere(cell.tenant) {
            return None;
        }
        match self.kms_of(cell).await {
            Ok((key, _)) => self.refusal(Some(&key), cell.tenant).map(Error::Kms),
            // Its KMS not to be looked up: refused as the control API said, if it did.
            Err(_) => self.refusal(None, cell.tenant).map(Error::Kms),
        }
    }

    /// A new KEK for `cell`, and it wrapped by its tenant's KEK in the KMS of its bucket, from the
    /// pool, or wrapped by the KMS now. Any refusal fails it, naming the tenant: a tenant whose
    /// KEK is revoked or destroyed, or that the KMS has none of, makes no cell (TASK-411.28: none
    /// is made in the clear). A take leaving the pool low refills it, off this path ([`Pooling`]).
    /// Takes asking at once, before the KMS has said, ask it each: a KEK wrapped is the one cell's
    /// it makes, which no other take may share. Unused KEKs are dropped rather than returned to
    /// the pool (board 11715, TASK-577 / board 2550).
    pub async fn new_kek(self: &Arc<Self>, cell: CellId) -> Result<(Arc<Secret>, Wrapped), Error> {
        let (secret, wrapped, _, _) = self.take_kek(cell).await?;
        Ok((secret, wrapped))
    }

    /// As [`Self::new_kek`], also returning the `(tenancy, epoch)` under which it was wrapped so
    /// [`Self::made`] can fence `takings` against concurrent revocations (TASK-633.6, board 11715).
    async fn take_kek(
        self: &Arc<Self>,
        cell: CellId,
    ) -> Result<(Arc<Secret>, Wrapped, Tenancy, Epoch), Error> {
        let (key, kms) = self.kms_of(cell).await?;
        let tenancy = (key.clone(), cell.tenant);
        let prewrap = kms.prewrap_dyn();
        // From the pool, in one step with checking refusals: none of a tenant refused there, whose
        // new KEK the KMS is asked for (TASK-633.6's review).
        let pooled = if prewrap {
            let mut ledger = self.ledger.lock().unwrap();
            match ledger.refused.of(Some(&key), cell.tenant) {
                Some(_) => None,
                None => ledger.pools.pools.get_mut(&tenancy).and_then(|pool| pool.keks.pop()),
            }
        } else {
            None
        };
        if let Some((secret, wrapped, epoch)) = pooled {
            self.refill_at((&key, &kms), cell.tenant);
            return Ok((secret, wrapped, tenancy, epoch));
        }
        let kek = Secret::random();
        let asked = self.epoch(&key, cell.tenant);
        let answer = kms.wrap_dyn(cell.tenant, &kek).await;
        let wrapped = self.heard((&key, &kms), (cell.tenant, asked), answer).map_err(refused)?;
        self.refill_at((&key, &kms), cell.tenant);
        Ok((Arc::new(kek), wrapped, tenancy, asked))
    }

    /// How many new cell KEKs of `tenant`'s its pools hold, of every KMS.
    pub fn in_pool(&self, tenant: u64) -> usize {
        let ledger = self.ledger.lock().unwrap();
        (ledger.pools.pools.iter())
            .filter(|((_, of), _)| *of == tenant)
            .map(|(_, pool)| pool.keks.len())
            .sum()
    }

    /// Refills the pool of `cell`'s tenant of the KMS of its bucket, if it holds fewer than
    /// [`Pooling::low`] and no refill goes: a batch of new KEKs wrapped at once on the pooling's
    /// runtime, which this returns before; the KMS asked for there first, if it was not.
    /// Without pooling, nothing; nor for a tenant whose KEK was last heard revoked or destroyed
    /// there, until the KMS answers a call for it again.
    pub fn refill(self: &Arc<Self>, cell: CellId) {
        let Some(pooling) = &self.pooling else { return };
        let resolved =
            self.resolved.lock().unwrap().get(&crate::objectid::bucket_of(cell.id)).cloned();
        match resolved {
            Some((key, kms)) => self.refill_at((&key, &kms), cell.tenant),
            None => {
                let this = self.clone();
                pooling.handle.spawn(async move {
                    match this.kms_of(cell).await {
                        Ok(_) => this.refill(cell),
                        Err(error) => log::warn!("cladefs: refilling a pool of KEKs: {error}"),
                    }
                });
            }
        }
    }

    /// Refills `tenant`'s pool of `kms`, named `key` ([`CachingKms::refill`]).
    fn refill_at(self: &Arc<Self>, (key, kms): (&KmsKey, &kms::Shared), tenant: u64) {
        let Some(pooling) = &self.pooling else { return };
        if !kms.prewrap_dyn() {
            return;
        }
        let tenancy = (key.clone(), tenant);
        let refill = {
            // Checked in one step with the refill's start ([`Ledger`]).
            let mut ledger = self.ledger.lock().unwrap();
            if ledger.refused.of(Some(key), tenant).is_some() {
                return;
            }
            let asked = ledger.refused.epoch(key, tenant);
            let pools = &mut ledger.pools;
            let era = pools.eras.get(&tenancy).copied().unwrap_or(0);
            let pool = pools.pools.entry(tenancy.clone()).or_default();
            if pool.keks.len() >= pooling.low || pool.filling.is_some() {
                return;
            }
            let fill =
                self.clone().fill((key.clone(), kms.clone()), (tenant, asked), era, pooling.batch);
            let refill: Refill = fill.boxed().shared();
            pool.filling = Some(refill.clone());
            refill
        };
        pooling.handle.spawn(refill);
    }

    /// Returns once the refills of `tenant`'s pools going, of every KMS, are done.
    pub fn filled(&self, tenant: u64) -> impl std::future::Future<Output = ()> + use<> {
        let ledger = self.ledger.lock().unwrap();
        let filling: Vec<Refill> = (ledger.pools.pools.iter())
            .filter(|((_, of), _)| *of == tenant)
            .filter_map(|(_, pool)| pool.filling.clone())
            .collect();
        futures::future::join_all(filling).map(drop)
    }

    /// Wraps `batch` new KEKs of `tenant`'s at once by `kms`, named `key`, into its pool there of
    /// era `era`: dropped since, they go with it. A refusal saying the tenant's KEK is revoked or
    /// destroyed, or none, drops its pool ([`Kms::revoked`]); any other refusal is logged, the
    /// next take refilling it again.
    async fn fill(
        self: Arc<Self>,
        (key, kms): (KmsKey, kms::Shared),
        (tenant, asked): (u64, Epoch),
        era: u64,
        batch: usize,
    ) {
        let wraps = (0..batch).map(|_| {
            let kms = kms.clone();
            async move {
                let kek = Secret::random();
                let wrapped = kms.wrap_dyn(tenant, &kek).await;
                wrapped.map(|wrapped| (Arc::new(kek), wrapped))
            }
        });
        let mut wrapped = Vec::new();
        let mut failed: Option<kms::Error> = None;
        for answer in futures::future::join_all(wraps).await {
            match answer {
                Ok(kek) => wrapped.push(kek),
                // Preserve any revoking error (`Revoked`/`Destroyed`/`NoSuchTenant`) over
                // transient failures elsewhere in the batch so a pool refill never drops a
                // revocation (board 14811).
                Err(error) if !failed.as_ref().is_some_and(revokes) => failed = Some(error),
                // A revocation held already, which the refill fails with.
                Err(_) => {}
            }
        }
        match failed {
            Some(error) if revokes(&error) => {
                self.revoked_at((&key, &kms), tenant, error.to_string())
            }
            Some(error) => log::warn!("cladefs: refilling tenant {tenant}'s pool of KEKs: {error}"),
            None => self.answered(&key, tenant, asked),
        }
        let mut ledger = self.ledger.lock().unwrap();
        // Revoked since it was asked, though lifted since: none of them pooled.
        let current = ledger.refused.epoch(&key, tenant) == asked;
        let tenancy = (key, tenant);
        if ledger.pools.eras.get(&tenancy).copied().unwrap_or(0) != era {
            return;
        }
        let pool = ledger.pools.pools.entry(tenancy).or_default();
        pool.filling = None;
        if current {
            pool.keks.extend(wrapped.into_iter().map(|(secret, kek)| (secret, kek, asked)));
        }
    }

    /// `secret` wrapped by the KEK of `cell`'s tenant in the KMS of its bucket: a new generation
    /// of the cell's KEK ([`rotate`]). Refused as the KMS refuses it.
    ///
    /// cladefs: returns `(wrapped, tenancy, asked)` so [`Self::made`] keeps it for the cell's
    /// first taking only if no revocation came since (TASK-633.6's review, board 11715).
    async fn wrap(
        &self,
        cell: CellId,
        secret: &Secret,
    ) -> Result<(Wrapped, Tenancy, Epoch), Error> {
        let (key, kms) = self.kms_of(cell).await?;
        let asked = self.epoch(&key, cell.tenant);
        // Heard as every call of the KMS is: a revocation it says is noted.
        let answer = kms.wrap_dyn(cell.tenant, secret).await;
        let wrapped = self.heard((&key, &kms), (cell.tenant, asked), answer).map_err(refused)?;
        Ok((wrapped, (key, cell.tenant), asked))
    }

    /// KEK generation `kek` of `cell`, made by this host with that KEK, `secret`, wrapped under
    /// `issued = (tenancy, epoch)`: kept for the taking `taking`, its epoch and holder, unwrapped
    /// by none; or, none given, for the first taking of it here.
    ///
    /// cladefs: none kept of a tenant refused now or revoked since `epoch` (TASK-633.6's review):
    /// a revocation landing while the cell was made, from a KEK of the pool, unwraps it again at
    /// its first taking, asking the KMS, rather than taking it on a KEK no KMS was asked for since.
    fn made(
        &self,
        cell: CellId,
        taking: Option<(u64, u64)>,
        kek: &Kek,
        secret: Arc<Secret>,
        (tenancy, epoch): (Tenancy, Epoch),
    ) {
        // Under the takings' lock, then the ledger's: a revocation moves the epoch, then drops its
        // takings, so this either sees it, or keeps what it drops after.
        let mut takings = self.takings.lock().unwrap();
        if !self.ledger.lock().unwrap().is_current(&tenancy, epoch) {
            return;
        }
        match taking {
            None => takings.insert_pending((cell, kek.generation), secret),
            Some(taking) => {
                takings.prune_dead();
                takings.entries.insert(
                    (cell, kek.generation),
                    TakingEntry::Done { taking, secret: Arc::downgrade(&secret), asked: None },
                );
            }
        }
    }

    /// KEK generation `generation` of `cell`, of `keks`, its object's: unwrapped by the KMS of its
    /// bucket once for the taking `taking`, however many ask; or none, this host having made it,
    /// and this its first taking here.
    async fn kek(
        &self,
        cell: CellId,
        (keks, taking): (&[Kek], (u64, u64)),
        generation: u32,
    ) -> Result<Arc<Secret>, Error> {
        if self.shredded.lock().unwrap().contains(&cell) {
            return Err(shredded(cell));
        }
        let (key, kms) = self.kms_of(cell).await?;
        let pending = {
            let mut takings = self.takings.lock().unwrap();
            // Under the takings' lock, then the ledger's, as by [`CachingKms::made`]: a revocation
            // moves the epoch, then drops its takings, so the entry made here either carries the
            // epoch after it or goes with them.
            let (now, now_seq) = {
                let ledger = self.ledger.lock().unwrap();
                (
                    ledger.refused.epoch(&key, cell.tenant),
                    ledger.refused.answered_at(&key, cell.tenant),
                )
            };
            let existing = match takings.entries.get_mut(&(cell, generation)) {
                Some(TakingEntry::Done { taking: at, secret, asked }) if *at == taking => {
                    secret.upgrade().map(|secret| (Ok(secret), *asked))
                }
                Some(TakingEntry::Pending { secret, .. }) => Some((Ok(secret.clone()), None)),
                Some(TakingEntry::InFlight {
                    taking: at,
                    flight,
                    unwrap,
                    asked,
                    asked_seq,
                    waiters,
                    revocation_applied,
                }) if *at == taking => {
                    *waiters += 1;
                    Some((
                        Err((*flight, unwrap.clone(), *asked_seq, Arc::clone(revocation_applied))),
                        *asked,
                    ))
                }
                _ => None,
            };
            match existing {
                Some((Ok(secret), asked)) => {
                    // Transition Pending -> Done(Weak) so the KEK is released when CellKeys drops.
                    // Also prune dead Done(Weak) entries here (not only on the unwrap miss path)
                    // so closed parent/base KEK `ArcInner<Secret>`s (24 B each) do not linger
                    // across first-open rounds (board 7078).
                    if matches!(
                        takings.entries.get(&(cell, generation)),
                        Some(TakingEntry::Pending { .. })
                    ) {
                        takings.prune_dead();
                        takings.entries.insert(
                            (cell, generation),
                            TakingEntry::Done {
                                taking,
                                secret: Arc::downgrade(&secret),
                                asked: None,
                            },
                        );
                    }
                    Ok((secret, asked))
                }
                Some((Err((flight, unwrap, asked_seq, revocation_applied)), asked)) => {
                    Err((flight, unwrap, asked, asked_seq, revocation_applied))
                }
                None => {
                    takings.prune_dead();
                    let wrapped = (keks.iter())
                        .find(|kek| kek.generation == generation)
                        .ok_or_else(|| {
                            Error::Corrupt(format!(
                                "cell {cell} has no KEK of generation {generation}"
                            ))
                        })?
                        .wrapped
                        .clone();
                    let kms = kms.clone();
                    let asked = now;
                    let asked_seq = now_seq;
                    let unwrap: Unwrap = async move {
                        match kms.unwrap_dyn(cell.tenant, &wrapped).await {
                            Ok(kek) => Ok(Arc::new(kek)),
                            Err(error) => {
                                let revoked = revokes(&error);
                                Err((refused(error), revoked))
                            }
                        }
                    }
                    .boxed()
                    .shared();
                    takings.next_flight += 1;
                    let flight = takings.next_flight;
                    let revocation_applied = Arc::new(std::sync::atomic::AtomicBool::new(false));
                    takings.entries.insert(
                        (cell, generation),
                        TakingEntry::InFlight {
                            taking,
                            flight,
                            unwrap: unwrap.clone(),
                            asked: Some(asked),
                            asked_seq,
                            waiters: 1,
                            revocation_applied: Arc::clone(&revocation_applied),
                        },
                    );
                    Err((flight, unwrap, Some(asked), asked_seq, revocation_applied))
                }
            }
        };
        let (flight, unwrap, asked, asked_seq, revocation_applied) = match pending {
            Ok((secret, asked)) => {
                if let Some(asked) = asked {
                    self.answered(&key, cell.tenant, asked);
                }
                return Ok(secret);
            }
            Err(quint) => quint,
        };
        // Remove the InFlight entry if every waiter awaiting this exact flight is cancelled
        // before it finishes, so cancelled opens cannot retain parked futures on the host or
        // evict a replacement flight for the same taking (review 261 #1432, review 264 #1445).
        struct InFlightGuard<'a> {
            takings: &'a Mutex<Takings>,
            key: (CellId, u32),
            flight: u64,
            completed: bool,
        }
        impl Drop for InFlightGuard<'_> {
            fn drop(&mut self) {
                if self.completed {
                    return;
                }
                let mut takings =
                    self.takings.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(TakingEntry::InFlight { flight: at, waiters, .. }) =
                    takings.entries.get_mut(&self.key)
                    && *at == self.flight
                {
                    *waiters = waiters.saturating_sub(1);
                    if *waiters == 0 {
                        takings.entries.remove(&self.key);
                    }
                }
            }
        }
        let mut inflight_guard = InFlightGuard {
            takings: &self.takings,
            key: (cell, generation),
            flight,
            completed: false,
        };
        let result = unwrap.await;
        inflight_guard.completed = true;
        match result {
            Ok(kek) => {
                {
                    let mut takings = self.takings.lock().unwrap();
                    if matches!(
                        takings.entries.get(&(cell, generation)),
                        Some(TakingEntry::InFlight { flight: at, .. }) if *at == flight
                    ) {
                        takings.entries.insert(
                            (cell, generation),
                            TakingEntry::Done { taking, secret: Arc::downgrade(&kek), asked },
                        );
                    }
                    takings.prune_dead();
                }
                // A KEK this host made is no answer of the KMS's.
                if let Some(asked) = asked {
                    self.answered(&key, cell.tenant, asked);
                }
                Ok(kek)
            }
            Err((error, revokes)) => {
                // Asked anew the next time: a tenant's KEK revoked may be given back. Apply any
                // revoking side effects at most once per shared flight (independent of whether a
                // different taking displaced this slot in `takings`), guarded against a newer KMS
                // success via `asked_seq`, and BEFORE clearing this flight from `takings` (review
                // 266 #1452, review 267 #1467).
                if revokes
                    && revocation_applied
                        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                {
                    self.revoked_at_if_unanswered(
                        (&key, &kms),
                        cell.tenant,
                        error.to_string(),
                        Some(asked_seq),
                    );
                }
                let mut takings = self.takings.lock().unwrap();
                if matches!(
                    takings.entries.get(&(cell, generation)),
                    Some(TakingEntry::InFlight { flight: at, .. }) if *at == flight
                ) {
                    takings.entries.remove(&(cell, generation));
                }
                Err(error)
            }
        }
    }
}

/// Monotonic taking IDs for ephemeral opens so each open unwraps afresh through the KMS
/// (board 5410, board 2704).
// Process-wide counter of fresh taking IDs: no host state leaks across simulated nodes.
static FRESH_TAKING: AtomicU64 = AtomicU64::new(1);

/// The keys of a cell as a host took it, or read it: its head's KEKs, unwrapped as they are
/// asked for ([`CellKeys::kek`]), once a taking, by the host's KMS.
pub struct CellKeys {
    cell: CellId,
    keks: Vec<Kek>,
    /// The taking they are unwrapped for: its epoch and holder.
    taking: (u64, u64),
    kms: Arc<CachingKms>,
    /// Whether its head says it is shredded ([`shred`], TASK-411.7).
    shredded: bool,
    /// Unwrapped KEKs kept alive for the lifetime of this [`CellKeys`] so repeated unwraps in the
    /// same taking hit the weak cache, and dropping [`CellKeys`] zeroizes them (TASK-571).
    held: Mutex<Vec<Arc<Secret>>>,
}

impl CellKeys {
    /// The keys of `cell`, whose head, as taken, or read, is `head`, unwrapped by `kms`, the
    /// host's, for the head's taking.
    pub fn of(cell: CellId, head: &Head, kms: Arc<CachingKms>) -> Self {
        Self::taken(cell, head, (head.epoch, head.holder), kms)
    }

    /// cladefs: the keys of `cell` for an open with no bucket head epoch bump (e.g. reopening an
    /// ephemeral cell), using a fresh taking ID so the KEK is unwrapped through the KMS rather
    /// than reusing a stale `(0, 0)` cache entry (board 5410, board 2704).
    pub fn fresh(cell: CellId, head: &Head, kms: Arc<CachingKms>) -> Self {
        let holder = FRESH_TAKING.fetch_add(1, Ordering::Relaxed);
        Self::taken(cell, head, (u64::MAX, holder), kms)
    }

    /// The keys of `cell`, whose head, as read, is `head`, unwrapped by `kms` for the taking
    /// `holder` makes of it next ([`crate::head::take`]). Read before the cell is taken, as a
    /// writer's recovery is, they are those it is taken with then, unwrapped once.
    pub fn to_take(cell: CellId, head: &Head, kms: Arc<CachingKms>, holder: u64) -> Self {
        Self::taken(cell, head, (head.epoch + 1, holder), kms)
    }

    fn taken(cell: CellId, head: &Head, taking: (u64, u64), kms: Arc<CachingKms>) -> Self {
        Self {
            cell,
            keks: head.keks.clone(),
            taking,
            kms,
            shredded: head.shredded,
            held: Mutex::default(),
        }
    }

    fn hold(&self, secret: Arc<Secret>) {
        self.held.lock().unwrap().push(secret);
    }

    /// The cell's.
    pub fn cell(&self) -> CellId {
        self.cell
    }

    /// Whether the cell is encrypted: its head keeps a KEK, or it was shredded, its KEKs refused
    /// then ([`CellKeys::kek`]). Every cell's head is so once taken; one with none was never
    /// taken, nothing writing it.
    pub fn encrypted(&self) -> bool {
        !self.keks.is_empty() || self.shredded
    }

    /// The newest generation of its KEK, if it has one.
    pub fn newest(&self) -> Option<u32> {
        self.keks.iter().map(|kek| kek.generation).max()
    }

    /// Its KEK of generation `generation`, unwrapped: refused as the KMS refuses it, naming the
    /// cell's tenant; and if the cell is shredded, naming it.
    pub async fn kek(&self, generation: u32) -> Result<Arc<Secret>, Error> {
        if self.shredded {
            return Err(shredded(self.cell));
        }
        let secret = self.kms.kek(self.cell, (&self.keks, self.taking), generation).await?;
        self.hold(secret.clone());
        Ok(secret)
    }

    /// Its KEKs of `generations`, unwrapped.
    async fn keks(
        &self,
        generations: impl IntoIterator<Item = u32>,
    ) -> Result<BTreeMap<u32, Arc<Secret>>, Error> {
        let mut keks = BTreeMap::new();
        for generation in generations.into_iter().collect::<BTreeSet<_>>() {
            keks.insert(generation, self.kek(generation).await?);
        }
        Ok(keks)
    }

    /// Its newest KEK, unwrapped, and its generation: refused for a shredded cell's, and for one
    /// with none, never taken, which nothing writes under.
    async fn newest_kek(&self) -> Result<(Arc<Secret>, u32), Error> {
        if self.shredded {
            return Err(shredded(self.cell));
        }
        let newest = self.newest().ok_or_else(|| {
            Error::Corrupt(format!(
                "cell {} keeps no KEK, which a taken cell's head does",
                self.cell
            ))
        })?;
        Ok((self.kek(newest).await?, newest))
    }

    /// A new DEK of generation `generation` for its cell, wrapped under its newest KEK.
    async fn new_dek(&self, generation: u32) -> Result<Dek, Error> {
        let (kek, newest) = self.newest_kek().await?;
        Ok(wrap_dek((&kek, newest), self.cell, generation, &Secret::random()))
    }
}

/// The refusal of a shredded cell, `cell`: as a KMS's refusal, naming its tenant, its cells
/// opening no more (`EACCES`).
pub fn shredded(cell: CellId) -> Error {
    Error::Kms(format!("tenant {}: cell {cell} is shredded, its KEK gone", cell.tenant))
}

/// cladefs: shreds `cell` (doc-16, Shredding; TASK-411.7): takes every generation of its KEK out of
/// its head and marks it shredded, by one conditional update, whoever holds it: its DEKs, wrapped
/// by those KEKs, unwrap no more, and no one takes it again ([`crate::head::take`]); its writer, if
/// any, fails at its next swap. A host that unwrapped its KEK before keeps it until told
/// ([`CachingKms::forget`]). Shredded already, nothing changes. Returns how many generations of
/// its KEK it took out: [`Error::NoCell`] if it has no head.
///
/// Only as strong as the bucket keeps no older version of the cell's head: with versioning on, a
/// lifecycle rule must expire non-current versions, or theirs unwrap while the tenant's KEK lives.
pub async fn shred(bucket: &impl Bucket, cell: CellId) -> Result<usize, Error> {
    lifecycle::change(bucket, cell, Start::Read, |found| match found {
        None => Err(Error::NoCell),
        Some(found) if found.shredded => Ok(Step::Stop(0)),
        Some(found) => {
            let removed = found.keks.len();
            Ok(Step::Write(Head { keks: Vec::new(), shredded: true, wal: None, ..found }, removed))
        }
    })
    .await
}

/// The KEK a cell made by a host gets: one the host wrapped ahead, by its KMS
/// ([`CachingKms::new_kek`]), refused as the KMS refuses it, naming the tenant: a tenant the KMS
/// says has no KEK among them, as destroyed (TASK-411.28: no cell is made in the clear). What every
/// maker of a cell asks before making it: a cell's opening, a fork into a new cell
/// ([`inheriting`]), the control API's attaching.
pub async fn new_cell_kek(
    kms: &Arc<CachingKms>,
    cell: CellId,
) -> Result<(Arc<Secret>, Kek), Error> {
    let (secret, kek, _, _) = take_cell_kek(kms, cell).await?;
    Ok((secret, kek))
}

async fn take_cell_kek(
    kms: &Arc<CachingKms>,
    cell: CellId,
) -> Result<(Arc<Secret>, Kek, Tenancy, Epoch), Error> {
    let (secret, wrapped, tenancy, epoch) = kms.take_kek(cell).await?;
    Ok((secret, Kek { generation: FIRST, wrapped }, tenancy, epoch))
}

/// cladefs: makes `cell`, a root of `owner`'s, never taken, its KEK from `kms`'s pool, the host's
/// ([`new_cell_kek`]): what a host making a new cell does before its cell first opens, so that a
/// tenant the KMS refuses gets no cell, nothing made (TASK-411.28), and the cell's first taking
/// here unwraps nothing. Returns whether it made it: a head there already, whoever's, is left as it
/// is, the unused KEK dropped.
pub async fn make(
    bucket: &impl Bucket,
    kms: &Arc<CachingKms>,
    cell: CellId,
    owner: u64,
) -> Result<bool, Error> {
    let (secret, kek, tenancy, epoch) = take_cell_kek(kms, cell).await?;
    let head = Head { keks: vec![kek.clone()], ..Head::of(crate::record::Made::Root, owner) };
    let made = lifecycle::change(bucket, cell, Start::Create, |found| match found {
        None => Ok(Step::Write(head.clone(), true)),
        Some(_) => Ok(Step::Stop(false)),
    })
    .await;
    if let Ok(true) = made {
        kms.made(cell, None, &kek, secret, (tenancy, epoch));
    }
    made
}

/// cladefs: `taken`, the head of `cell`, a new root, in its final form, already taken by its first
/// writer (its epoch, holder, token, kind and fast WAL set by the caller), given its keys on the
/// host alone (board 16305, doc-33 "Cells made off the bucket path"): its KEK from `kms`'s pool,
/// the host's, with no KMS request while the pool holds one ([`new_cell_kek`]), and its first DEK,
/// drawn here and wrapped under it. Writes nothing: [`lifecycle::create_taken`] creates it, once,
/// a create of a new key, which no bucket spaces. Returns the head and its keys for that taking,
/// whose KEK the KMS holds from now on, as a taking's that wrote it would.
pub async fn root_taken(
    kms: &Arc<CachingKms>,
    cell: CellId,
    taken: Head,
) -> Result<(Head, CellKeys), Error> {
    if !taken.keks.is_empty() || !taken.deks.is_empty() || !taken.inherited.is_empty() {
        return Err(Error::Corrupt(format!(
            "cell {cell}: a new root's head is given its keys here"
        )));
    }
    let (secret, kek, tenancy, epoch) = take_cell_kek(kms, cell).await?;
    let dek = wrap_dek((&secret, kek.generation), cell, FIRST, &Secret::random());
    let head = Head { keks: vec![kek.clone()], deks: vec![dek], ..taken };
    let keys = CellKeys::of(cell, &head, kms.clone());
    keys.hold(secret.clone());
    kms.made(cell, Some((head.epoch, head.holder)), &kek, secret, (tenancy, epoch));
    Ok((head, keys))
}

/// Takes `cell` as `taking` says ([`head::take`]), from `read`, what a read of its head found,
/// giving it what keys it lacks in the same write ([`head::Given`]): a KEK from `kms`'s pool if it
/// has none, a new cell's, never taken; its first DEK, and those it inherits from ancestors of
/// other cells rewrapped under its KEK, if it has none ([`Inherited`]): read by crossing into their
/// cells, their KEKs unwrapped by the KMS ([`ring`]). A fork's host gives them as it makes the fork
/// ([`inheriting`]), so that its child's first taking gives none. Its keys changed meanwhile by
/// another's taking, made anew and taken again. Returns the head as taken, and its keys.
pub async fn taking(
    bucket: &impl Bucket,
    kms: &Arc<CachingKms>,
    cell: CellId,
    read: head::Read,
    taking: head::Taking,
) -> Result<(head::Held, CellKeys), Error> {
    Ok(taking_cancellable(bucket, kms, cell, read, taking, None)
        .await?
        .expect("uncancellable taking never cancels"))
}

/// Like [`taking`], allowing cancellation during pre-write KMS/key preparation (`take_cell_kek`,
/// `giving`) and `Error::Raced` head reads while never cancelling once `head::take`'s conditional
/// head PUT starts (board 5599, board 14867, hotbed review 261 #1430, review 267 #1469). Returns
/// `Ok(None)` if `cancel` resolves before `head::take` begins.
pub async fn taking_cancellable(
    bucket: &impl Bucket,
    kms: &Arc<CachingKms>,
    cell: CellId,
    mut read: head::Read,
    taking: head::Taking,
    mut cancel: Option<BoxFuture<'static, ()>>,
) -> Result<Option<(head::Held, CellKeys)>, Error> {
    async fn race<T>(
        cancel: &mut Option<BoxFuture<'static, ()>>,
        fut: impl std::future::Future<Output = T>,
    ) -> Option<T> {
        let Some(signal) = cancel.as_mut() else {
            return Some(fut.await);
        };
        let mut fut = std::pin::pin!(fut);
        match futures::future::select(signal.as_mut(), fut.as_mut()).await {
            futures::future::Either::Left(((), _)) => None,
            futures::future::Either::Right((value, _)) => Some(value),
        }
    }

    loop {
        let basis = read.head()?.ok_or(Error::NoCell)?;
        let kek = match basis.keks.is_empty() {
            true => match race(&mut cancel, take_cell_kek(kms, cell)).await {
                Some(res) => Some(res?),
                None => return Ok(None),
            },
            false => None,
        };
        let kek_pair = kek.as_ref().map(|(secret, kek, _, _)| (secret.clone(), kek.clone()));
        let (given, held_kek) =
            match race(&mut cancel, giving(bucket, kms, cell, &basis, &taking, kek_pair)).await {
                Some(res) => res?,
                None => return Ok(None),
            };
        if let Some(signal) = cancel.as_mut()
            && signal.as_mut().now_or_never().is_some()
        {
            return Ok(None);
        }
        let taking = head::Taking { keys: given, ..taking.clone() };
        match head::take(bucket, cell, read, &taking).await {
            Ok(held) => {
                let keys = kept(kms, cell, &held.head, kek);
                if let Some(secret) = held_kek {
                    keys.hold(secret);
                }
                return Ok(Some((held.clone(), keys)));
            }
            Err(Error::Raced) => {
                read = match race(&mut cancel, head::read(bucket, cell)).await {
                    Some(res) => res?,
                    None => return Ok(None),
                };
            }
            Err(err) => return Err(err),
        }
    }
}

/// The keys a taking of `cell`, by `taking`, gives its head `head`, as found ([`head::Given`]):
/// `kek` if it has none, its first DEK under its newest KEK, and those it inherits, if it has
/// none. None if it lacks nothing. Also returns the unwrapped KEK secret (if any) so the caller
/// keeps it alive in the final [`CellKeys`] across `head::take` (TASK-571).
async fn giving(
    bucket: &impl Bucket,
    kms: &Arc<CachingKms>,
    cell: CellId,
    head: &Head,
    taking: &head::Taking,
    kek: Option<(Arc<Secret>, Kek)>,
) -> Result<(Option<head::Given>, Option<Arc<Secret>>), Error> {
    if kek.is_none() && !head.deks.is_empty() {
        return Ok((None, None));
    }
    let mut held_kek = None;
    let deks = match head.deks.is_empty() {
        false => None,
        true => {
            let keys = CellKeys::to_take(cell, head, kms.clone(), taking.holder);
            let (secret, newest) = match &kek {
                Some((secret, kek)) => (secret.clone(), kek.generation),
                None => {
                    let pair = keys.newest_kek().await?;
                    held_kek = Some(pair.0.clone());
                    pair
                }
            };
            let source = ring(bucket, &keys, cell, head, false).await?;
            let inherited = inherit(&source, cell, (&secret, newest));
            Some((vec![wrap_dek((&secret, newest), cell, FIRST, &Secret::random())], inherited))
        }
    };
    Ok((Some(head::Given { kek: kek.map(|(_, kek)| kek), deks }), held_kek))
}

/// What a taking that may have given its cell `kek`, the KEK it would have given it, did with it:
/// kept for the taking if the cell's head took it, and dropped otherwise. Returns the cell's keys,
/// for that taking.
fn kept(
    kms: &Arc<CachingKms>,
    cell: CellId,
    head: &Head,
    kek: Option<(Arc<Secret>, Kek, Tenancy, Epoch)>,
) -> CellKeys {
    let keys = CellKeys::of(cell, head, kms.clone());
    if let Some((secret, kek, tenancy, epoch)) = kek
        && head.keks == [kek.clone()]
    {
        // cladefs: keep the newly minted KEK alive for this `CellKeys` while `CachingKms`
        // tracks it weakly (board 2538 / TASK-571).
        keys.hold(secret.clone());
        kms.made(cell, Some((head.epoch, head.holder)), &kek, secret, (tenancy, epoch));
    }
    keys
}

/// Adds a generation of `cell`'s DEK, the next, by a conditional update of its head, `keys` its
/// KEKs: new objects are encrypted under it from the next taking on, the others staying readable
/// under theirs; its writer, if any, fails at its next swap. Returns the generation.
pub async fn add_generation(
    bucket: &impl Bucket,
    keys: &CellKeys,
    cell: CellId,
) -> Result<u32, Error> {
    let found = head::get(bucket, cell).await?.ok_or(Error::NoCell)?;
    let mut generation = next_generation(cell, &found.deks)?;
    let mut dek = keys.new_dek(generation).await?;
    loop {
        let added = lifecycle::change(bucket, cell, Start::Read, |found| match found {
            None => Err(Error::NoCell),
            Some(found) => {
                let expected = next_generation(cell, &found.deks)?;
                if expected != generation {
                    Ok(Step::Stop(Some(expected)))
                } else {
                    let mut found = found;
                    found.deks.push(dek.clone());
                    Ok(Step::Write(found, None))
                }
            }
        })
        .await?;
        let Some(next) = added else { return Ok(generation) };
        // Another added one meanwhile: the next after it.
        generation = next;
        dek = keys.new_dek(generation).await?;
    }
}

/// The generation after the newest of `deks`, or a generation-exhausted error if `u32::MAX` has
/// already been reached (board 16260, review 652 #4082).
fn next_generation(cell: CellId, deks: &[Dek]) -> Result<u32, Error> {
    match deks.iter().map(|dek| dek.generation).max() {
        None => Ok(FIRST),
        Some(max) => max.checked_add(1).ok_or_else(|| {
            Error::Corrupt(format!("cell {cell}'s DEK generations exhausted at {max}"))
        }),
    }
}

/// Rotates `cell`'s KEK: a new generation of it, wrapped by its tenant's KEK, added to its head,
/// and its DEKs, its own and those it inherits, rewrapped under it, in one conditional update; its
/// writer, if any, fails at its next swap. Older generations stay in its head. Returns the new
/// generation and whether its DEKs were rewrapped.
pub async fn rotate(
    bucket: &impl Bucket,
    kms: &Arc<CachingKms>,
    cell: CellId,
) -> Result<(u32, bool), Error> {
    let found = head::get(bucket, cell).await?.ok_or(Error::NoCell)?;
    let old = CellKeys::of(cell, &found, kms.clone());
    let Some(newest) = old.newest() else {
        return Err(Error::Corrupt(format!("cell {cell} keeps no KEK, which a taken cell does")));
    };
    let generation = newest.checked_add(1).ok_or_else(|| {
        Error::Corrupt(format!("cell {cell}'s KEK generations exhausted at {newest}"))
    })?;
    let secret = Secret::random();
    // Every generation of the cell's KEK its DEKs may be under, unwrapped first: the update's
    // step, which may run again on what it finds, unwraps nothing.
    let inherited = found.inherited.iter().map(|had| &had.dek);
    let keks = old.keks(found.deks.iter().chain(inherited).map(|dek| dek.kek)).await?;
    let (wrapped, tenancy, asked) = kms.wrap(cell, &secret).await?;
    let kek = Kek { generation, wrapped };
    let kek_of = |dek: &Dek| {
        keks.get(&dek.kek)
            .ok_or_else(|| Error::Corrupt(format!("cell {cell}'s DEK under a KEK not read")))
    };
    let rewrapped = lifecycle::change(bucket, cell, Start::Read, |found| {
        let mut found = found.ok_or(Error::NoCell)?;
        if found.shredded {
            return Err(shredded(cell));
        }
        if found.keks.iter().any(|had| had.generation >= generation) {
            return Err(Error::Corrupt(format!(
                "cell {cell} has a KEK of generation {generation} or later"
            )));
        }
        let rewrap = |dek: &Dek| {
            let was = unwrap_dek(kek_of(dek)?, cell, dek)?;
            Ok::<_, Error>(wrap_dek((&secret, generation), cell, dek.generation, &was))
        };
        let rewrap_inherited = |had: &InheritedDek| {
            let was = unwrap_inherited(kek_of(&had.dek)?, cell, had)?;
            let of = had.cell;
            Ok::<_, Error>(wrap_inherited(
                (&secret, generation),
                cell,
                of,
                had.dek.generation,
                &was,
            ))
        };
        let rewraps = !(found.deks.is_empty() && found.inherited.is_empty());
        found.deks = found.deks.iter().map(rewrap).collect::<Result<_, _>>()?;
        found.inherited = found.inherited.iter().map(rewrap_inherited).collect::<Result<_, _>>()?;
        found.keks.push(kek.clone());
        Ok(Step::Write(found, rewraps))
    })
    .await?;
    kms.made(cell, None, &kek, Arc::new(secret), (tenancy, asked));
    Ok((generation, rewrapped))
}

/// The ring of an open cell of `cell`, whose head is `head`, of the cell `keys` are of: its DEKs,
/// every generation, and the newest to encrypt new objects under if `writes`, a writer's head
/// having its first ([`taking`]: refused otherwise); those its head keeps of ancestors of other
/// cells ([`Inherited`]); and its ancestors', along its origins, each head read.
///
/// An ancestor of another cell (TASK-411.4): a head with its keys holds those of every one it
/// reads, as they were given it with them ([`taking`]), so that it needs no other cell's KEK, and
/// reads no ancestor's head (TASK-633.5): its parent's keys not among them, it is refused
/// ([`Error::Inherited`]), as a fork is that would give it its own without them ([`inheriting`]),
/// which gives every ancestor's at once. So a child is taken with its parent's bucket, in
/// another cloud region perhaps, out of reach (backlog doc-23). A head without them yet, a
/// fork's child's before they are given, is read by crossing into each ancestor's cell, its head
/// read, its KEK unwrapped by the KMS, its keys and those it inherits taken from there on.
pub async fn ring(
    bucket: &impl Bucket,
    keys: &CellKeys,
    cell: CellId,
    head: &Head,
    writes: bool,
) -> Result<Arc<Ring>, Error> {
    // Before any KEK is asked for: a forget or KMS-reported revocation of its tenant from here on
    // is one it answers to (board 14810, board 15096).
    let before_revocation = keys.kms.revocation_snapshot(cell.tenant);
    let mut state = RingState::default();
    state.take(keys, cell, head).await?;
    if writes {
        let newest = head.deks.iter().map(|dek| dek.generation).max().ok_or_else(|| {
            Error::Corrupt(format!(
                "cell {cell}'s head keeps no DEK, which its writer encrypts under"
            ))
        })?;
        state.encrypting = Some(KeyId { cell: cell.id, generation: newest });
    }
    let finish = |mut state: RingState| -> Result<Arc<Ring>, Error> {
        state.keks = keys.held.lock().unwrap().clone();
        let ring = Arc::new(Ring {
            state: RwLock::new(Arc::new(state)),
            owner: Some(cell),
            kms: Some(Arc::downgrade(&keys.kms)),
        });
        // Every ring produced through a KMS is registered so `forget` and `revoked_at` revoke and
        // zeroize it in place (TASK-637, board 2704, board 15096).
        keys.kms.register_ring(&ring);
        if keys.kms.is_shredded(cell) {
            ring.revoke();
        }
        // Its tenant forgotten or KMS-revoked since this open began, a KEK the KMS answered before
        // then in it: that revocation revoked the rings registered as it ran, not this one,
        // registered after. Refused as the host refuses the tenant now (board 14810, board 15096).
        // A revocation after this look revokes it, registered before it.
        if keys.kms.revoked_since(cell, &before_revocation) {
            ring.revoke();
            let forgotten = || Error::Kms(format!("tenant {} forgotten", cell.tenant));
            return Err(keys.kms.refuses(cell).unwrap_or_else(forgotten));
        }
        Ok(ring)
    };
    // Whether its head has its keys, and with them all it inherits from other cells: its parent's
    // checked, no ancestor's head read.
    if !head.deks.is_empty() {
        return match head.origin() {
            Some(at) if !state.holds(at.parent) => Err(Error::Inherited { cell, from: at.parent }),
            _ => finish(state),
        };
    }
    let mut origin = head.origin();
    let mut seen = BTreeSet::from([cell]);
    while let Some(at) = origin {
        let parent = at.parent;
        if !seen.insert(parent) {
            return Err(Error::Corrupt(format!("cell {cell}'s origins go round at {parent}")));
        }
        let found = head::get(bucket, parent).await?;
        let found = found.ok_or_else(|| Error::Lost(layout::head(parent)))?;
        origin = found.origin();
        if found.deks.is_empty() || state.holds(parent) {
            continue;
        }
        state.take(&CellKeys::of(parent, &found, keys.kms.clone()), parent, &found).await?;
    }
    finish(state)
}

/// The ring `cell`'s writer would hold, its head `head`, to encrypt what it writes of the cell's
/// under, its KEK unwrapped by `kms`, the host's: what another than its writer encrypts the
/// cell's objects under, a fork's checkpoint at its origin (TASK-411.4). Refused for a head with no
/// DEK, never taken, which no fork is of.
pub async fn writing(
    bucket: &impl Bucket,
    kms: &Arc<CachingKms>,
    cell: CellId,
    head: &Head,
) -> Result<Arc<Ring>, Error> {
    ring(bucket, &CellKeys::of(cell, head, kms.clone()), cell, head, true).await
}

/// The keys of a fork's parent that whoever makes the fork authenticates the parent's checkpoint at
/// the origin under, if the child is of another cell (TASK-411.4): those its writer holds; or, for
/// a resumed fork, the host's KMS, with the parent's head if read, asked only once a checkpoint is
/// to be written ([`writing`]).
#[derive(Clone, Copy)]
pub enum Parents<'a> {
    Held(&'a Arc<Ring>),
    Kms(&'a Arc<CachingKms>, Option<&'a Head>),
}

impl Parents<'_> {
    /// The ring of `parent`, the parent, to authenticate its checkpoint under: its head read if
    /// not given.
    pub async fn ring(self, bucket: &impl Bucket, parent: CellId) -> Result<Arc<Ring>, Error> {
        match self {
            Self::Held(ring) => Ok(ring.clone()),
            Self::Kms(kms, Some(head)) => writing(bucket, kms, parent, head).await,
            Self::Kms(kms, None) => {
                let head = head::get(bucket, parent).await?;
                let head = head.ok_or_else(|| Error::Lost(layout::head(parent)))?;
                writing(bucket, kms, parent, &head).await
            }
        }
    }
}

/// What a fork into another cell gives its child (doc-16, Forks and shared versions; TASK-411.4),
/// made before anything of the fork is ([`inheriting`]): the keys its parent's cell holds, which
/// its child inherits, and a KEK for its child's cell from the host's pool. Dropping it without
/// completing the fork simply drops the unused KEK (never returning it to the pool, eliminating
/// TASK-577 / board 2550 by construction; board 11715).
pub struct Inheriting {
    kms: Arc<CachingKms>,
    child: CellId,
    source: Arc<Ring>,
    kek: (Arc<Secret>, Kek),
    issued: (Tenancy, Epoch),
    /// Whether the child's head, as the fork left it, holds its KEK ([`Inheriting::left`]): what
    /// [`Inheriting::made`] keeps the KEK for, and only then.
    taken: bool,
}

impl Inheriting {
    /// Builds what the child's head is made with ([`crate::lifecycle::fork_version_keyed`]): the
    /// KEK from the pool, its first DEK wrapped under it, and the keys it inherits rewrapped under
    /// it. Refused (`Error::Kms`) once its source's ring is revoked, its tenant's keys forgotten
    /// since [`inheriting`] checked: it would inherit nothing (board 14744).
    pub fn spend(&self) -> Result<head::Given, Error> {
        let (secret, kek) = &self.kek;
        // Its revocation and its keys read under one read of the ring: a revocation between would
        // leave it inheriting nothing (Codex's review, hotbed review 212).
        let state = self.source.state.read().unwrap();
        if state.revocation != Revocation::Active {
            return Err(Error::Kms("key ring revoked".to_owned()));
        }
        let inherited = inherit_of(&state, self.child, (secret, kek.generation));
        drop(state);
        let deks = vec![wrap_dek((secret, kek.generation), self.child, FIRST, &Secret::random())];
        Ok(head::Given { kek: Some(kek.clone()), deks: Some((deks, inherited)) })
    }

    /// The fork left the child's head holding `keks`: whether that took this one's KEK, its own
    /// write's, or not, a fork resumed finding an earlier attempt's head, made under another KEK
    /// (board 14773).
    pub fn left(&mut self, keks: &[Kek]) {
        self.taken = matches!(keks, [only] if *only == self.kek.1);
    }

    /// The child's head made: the host keeps its KEK for the child's first taking here, which
    /// unwraps nothing then, if the head took it ([`Inheriting::left`]); else the taking unwraps
    /// the KEK the head holds, as any does, this one dropped (board 14773).
    pub fn made(self) {
        if !self.taken {
            return;
        }
        let (secret, kek) = self.kek;
        self.kms.made(self.child, None, &kek, secret, self.issued);
    }

    /// cladefs: `planned`, the head of the child, a local fork's, in the form its making creates it
    /// in, already claimed by the child's first writer (its epoch, holder, token and kind set by
    /// the caller), given the keys this gives on the host alone ([`Inheriting::spend`]: no request),
    /// as [`root_taken`] gives a new root's (board 16305, doc-33 "Cells made off the bucket path").
    /// Writes nothing. Returns the head and its keys for that taking, whose KEK the KMS holds from
    /// now on, as a taking's that wrote it would.
    pub fn taken(self, planned: Head) -> Result<(Head, CellKeys), Error> {
        let child = self.child;
        if !planned.keks.is_empty() || !planned.deks.is_empty() || !planned.inherited.is_empty() {
            return Err(Error::Corrupt(format!(
                "cell {child}: a local fork's head is given its keys here"
            )));
        }
        let given = self.spend()?;
        let mut head = planned;
        head.keks.extend(given.kek);
        (head.deks, head.inherited) = given.deks.unwrap_or_default();
        let (secret, kek) = self.kek;
        let keys = CellKeys::of(child, &head, self.kms.clone());
        keys.hold(secret.clone());
        self.kms.made(child, Some((head.epoch, head.holder)), &kek, secret, self.issued);
        Ok((head, keys))
    }
}

/// What a fork of `parent`, whose cell holds `source`, to `child` gives its child ([`Inheriting`]).
/// Asked for before anything of the fork is made, so that a fork refused makes nothing: refused if
/// `kms`, the host's, last heard that a tenant of the cells its keys are of has its KEK revoked or
/// destroyed ([`Kms::revoked`]), by the KMS of that cell's bucket
/// ([`CachingKms::refuses_resolving`]); or as the KMS refuses a KEK for the child's cell, which
/// comes from the host's pool, no call made then ([`new_cell_kek`]).
pub async fn inheriting(
    kms: &Arc<CachingKms>,
    source: &Arc<Ring>,
    child: layout::Child,
) -> Result<Inheriting, Error> {
    let layout::Child { cell: child, .. } = child;
    let (outside, revoked): (BTreeSet<CellId>, bool) = {
        let state = source.state.read().unwrap();
        let outside = state.places.values().filter(|&&of| of != child).copied().collect();
        (outside, state.revocation != Revocation::Active)
    };
    for &cell in &outside {
        if let Some(refused) = kms.refuses_resolving(cell).await {
            if kms.refused_by_kms_only(cell) {
                // cladefs: probe the KMS when the refusal came from a KMS call (transient outage
                // or policy edit) so kept-version forks recover as soon as the KMS answers again,
                // while explicit control-API revocations stay refused without calling the KMS
                // (TASK-606 / board 2608, TASK-633.6).
                kms.probe(cell).await?;
            } else {
                return Err(refused);
            }
        }
    }
    // cladefs: a forgotten/shredded source or inherited cell is never forked (TASK-545, board
    // 2486, TASK-637, board 2704).
    if revoked {
        return Err(shredded(source.owner.unwrap_or(child)));
    }
    if let Some(owner) = source.owner
        && kms.is_shredded(owner)
    {
        return Err(shredded(owner));
    }
    for cell in &outside {
        if kms.is_shredded(*cell) {
            return Err(shredded(*cell));
        }
    }
    let (secret, kek, tenancy, epoch) = take_cell_kek(kms, child).await?;
    Ok(Inheriting {
        kms: kms.clone(),
        child,
        source: source.clone(),
        kek: (secret, kek),
        issued: (tenancy, epoch),
        taken: false,
    })
}

/// Like [`inheriting`], for a kept-version caller holding a [`Bucket`] handle: if `source` was
/// revoked and zeroized by a transient KMS refusal (`revoked_at`, board 15096) rather than an
/// explicit control-API `forget` or cell shred, reacquires fresh keys from the owner's `Head` in
/// `bucket` (checking `head.shredded` and calling the KMS to verify reauthorization) so a same-
/// tenant kept version can fork again once its KMS recovers without bypassing immediate zeroization
/// while revoked (TASK-606 / board 2608, review 272 #1522). Returns the [`Inheriting`] handle and
/// the active source [`Ring`] (reacquired if refreshed).
pub async fn inheriting_from_bucket(
    bucket: &impl Bucket,
    kms: &Arc<CachingKms>,
    source: &Arc<Ring>,
    child: layout::Child,
) -> Result<(Inheriting, Arc<Ring>), Error> {
    if !source.is_revoked() {
        return Ok((inheriting(kms, source, child).await?, source.clone()));
    }
    if source.is_kms_revoked()
        && let Some(owner) = source.owner
    {
        if kms.is_shredded(owner) {
            return Err(shredded(owner));
        }
        if let Some(refused) = kms.refuses_resolving(owner).await
            && !kms.refused_by_kms_only(owner)
        {
            return Err(refused);
        }
        let head = head::get(bucket, owner).await?.ok_or_else(|| shredded(owner))?;
        if head.shredded {
            return Err(shredded(owner));
        }
        let cell_keys = CellKeys::of(owner, &head, kms.clone());
        let fresh = ring(bucket, &cell_keys, owner, &head, true).await?;
        let inherited = inheriting(kms, &fresh, child).await?;
        return Ok((inherited, fresh));
    }
    Err(shredded(source.owner.unwrap_or(child.cell)))
}

/// What a host gives its cells to encrypt and read under (TASK-411.3): its KMS, which every host
/// has (TASK-411.28: every cell is encrypted), and the keys its fetchers share, of the cells it
/// serves ([`HostRing`], the host's fetchers' `fetch::Memory::keys`).
#[derive(Clone)]
pub struct Host {
    pub kms: Arc<CachingKms>,
    pub ring: Arc<HostRing>,
}

impl Host {
    /// A host over `kms`, its fetchers' keys `ring`.
    pub fn new(kms: Arc<CachingKms>, ring: Arc<HostRing>) -> Self {
        Self { kms, ring }
    }

    /// Forgets what the host holds of `scope`'s keys, as it is told a tenant's KEK is revoked or
    /// destroyed, or a cell shredded, `why` saying which (TASK-411.7): its KMS's
    /// ([`CachingKms::forget`]) and its fetchers' ([`HostRing::forget`]). Returns how many cells'
    /// rings its fetchers forgot.
    pub fn forget(&self, scope: Scope, why: impl Into<String>) -> usize {
        self.kms.forget(scope, why);
        self.ring.forget(scope)
    }
}

/// cladefs: what tests need of keys (TASK-411.28: every test encrypted): a KMS of their own, making
/// every tenant's KEK on its first use ([`extent_keys::testing::MemoryKms`]), shared by the hosts
/// of a process, as hosts of one deployment share a KMS.
#[cfg(any(test, feature = "testing"))]
pub mod testing {
    use super::*;

    /// The tests' KMS, the process's: every tenant's KEK made on its first wrap.
    pub fn kms() -> kms::Shared {
        static KMS: LazyLock<kms::Shared> =
            LazyLock::new(|| Arc::new(extent_keys::testing::MemoryKms::new()));
        KMS.clone()
    }

    /// A host's KMS over the tests' ([`kms`]): a host's own, keeping what it unwrapped apart.
    pub fn host_kms() -> Arc<CachingKms> {
        CachingKms::new(kms())
    }

    /// A host of the tests: its KMS over the tests' ([`kms`]), its fetchers' keys its own.
    pub fn host() -> Host {
        Host::new(host_kms(), HostRing::new())
    }
}

/// What a host is told to forget the keys of (doc-16, Shredding; TASK-411.7): a tenant's, whose KEK
/// is revoked or destroyed in the KMS, or a cell's, shredded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    Tenant(u64),
    Cell(CellId),
}

impl Scope {
    /// Whether `cell` is of it.
    pub fn covers(self, cell: CellId) -> bool {
        match self {
            Self::Tenant(tenant) => cell.tenant == tenant,
            Self::Cell(of) => cell == of,
        }
    }
}

impl std::fmt::Display for Scope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tenant(tenant) => write!(f, "tenant {tenant}"),
            Self::Cell(cell) => write!(f, "tenant {}'s cell {cell}", cell.tenant),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cell;
    #[allow(unused_imports)]
    use crate::layout::Keys as _;
    use crate::layout::{Origin, TEST_CELL, test_cell};
    use crate::record::Made;
    use crate::testing::{Direct, SimBucket};
    use extent_keys::kms::LocalKms;
    use extent_keys::testing::{Counted, Forgetting};
    use futures::executor::block_on;

    /// A KMS holding tenant 1's KEK, counting its calls, and the host's over it.
    fn kms() -> (tempfile::TempDir, Arc<Counted<LocalKms>>, Arc<CachingKms>) {
        let dir = tempfile::tempdir().unwrap();
        let local = LocalKms::open(dir.path().join("kms")).unwrap();
        local.create(TEST_CELL.tenant).unwrap();
        let counted = Arc::new(Counted::new(local));
        let shared: kms::Shared = counted.clone();
        (dir, counted, CachingKms::new(shared))
    }

    /// A DEK wrapped under a cell's KEK unwraps for its place alone: another cell's, of the
    /// same cell, or another generation, fails AES-KW's check, a wrapped DEK copied there.
    #[test]
    fn deks_unwrap_at_their_place_alone() {
        let (kek, dek) = (Secret::random(), Secret::random());
        let wrapped = wrap_dek((&kek, 1), test_cell(7), 2, &dek);
        assert_eq!((wrapped.generation, wrapped.kek), (2, 1));
        assert_eq!(unwrap_dek(&kek, test_cell(7), &wrapped).unwrap().expose(), dek.expose());
        let refused = |cell: CellId, wrapped: &Dek| {
            unwrap_dek(&kek, cell, wrapped).map(|_| ()).unwrap_err().to_string()
        };
        assert_eq!(
            refused(test_cell(8), &wrapped),
            "corrupt: cell 1/8's DEK of generation 2: not authentic: a wrapped key, by its \
             integrity check"
        );
        let relabelled = Dek { generation: 3, ..wrapped.clone() };
        assert_eq!(
            refused(test_cell(7), &relabelled),
            "corrupt: cell 1/7's DEK of generation 3: not authentic: a wrapped key, by its \
             integrity check"
        );
        let other_cell = CellId { tenant: 2, id: 7 };
        assert!(unwrap_dek(&kek, other_cell, &wrapped).is_err());
    }

    /// A ring's keys, as a reader of one cell holds them: that cell's DEKs alone, its objects
    /// encrypted if it has any; a cell of none it reads keyless. A host's ring is the union of its
    /// cells', each held while its cell is open.
    #[test]
    fn rings_hold_each_cells_keys_for_its_objects_alone() {
        let one = KeyId { cell: 7, generation: 1 };
        let other = KeyId { cell: 8, generation: 1 };
        let ring = Ring::encrypting_for_tests(7, 1, Secret::random(), [(other, Secret::random())]);
        assert!(ring.of(7).dek(one).is_some() && ring.of(8).dek(other).is_some());
        assert!(ring.of(7).dek(other).is_none() && ring.of(8).dek(one).is_none());
        // Every cell's objects encrypted, a cell it holds no key of too (TASK-411.28).
        assert!(ring.of(7).encrypted() && ring.of(8).encrypted() && ring.of(9).encrypted());
        assert!(!Ring::keyless().of(7).encrypted());
        assert_eq!(ring.encrypting().1, one);
        assert!(ring.encrypts() && !Ring::keyless().encrypts());
        assert!(of_key(&ring, &crate::testing::paths().segment(test_cell(8), 3, 1)).encrypted());
        assert!(of_key(&ring, &layout::head(TEST_CELL)).encrypted());

        let host = HostRing::new();
        assert!(host.ring().is_empty());
        let held = host.hold(ring.clone());
        let another = Ring::encrypting_for_tests(9, 2, Secret::random(), []);
        let also = host.hold(another);
        assert_eq!(host.ring().cells(), BTreeSet::from([7, 8, 9]));
        assert_eq!(host.ring().generations(9), [2]);
        drop(held);
        assert_eq!(host.ring().cells(), BTreeSet::from([9]));
        drop(also);
        assert!(host.ring().is_empty());
        drop(host.hold(Ring::keyless()));
    }

    /// TASK-411.28: an object authenticated under a key a reader holding keys lacks is refused,
    /// whatever its cell: a bucket's writer that strips an ancestor's record of its DEKs, so
    /// that no ring holds that cell's, and puts a checkpoint of its own authenticated under a
    /// key it made up at the ancestor's key, has it refused, not read as stored. The keyless
    /// ring, the collector's marking's, reads it, checking CRCs.
    #[test]
    fn objects_authenticated_under_keys_unheld_are_refused_by_every_ring_holding_keys() {
        let made_up = KeyId { cell: 8, generation: 99 };
        let state = crate::State::new(test_cell(8));
        let forged = crate::checkpoint::encode(&state, (&Secret::random(), made_up));
        let ring = Ring::encrypting_for_tests(7, 1, Secret::random(), []);
        let read = crate::checkpoint::decode_under(&forged, &ring.of(8), crate::testing::paths());
        assert!(matches!(read, Err(crate::Error::NoKey(key)) if key == made_up), "{read:?}");
        let marked = crate::checkpoint::decode_under(
            &forged,
            &Ring::keyless().of(8),
            crate::testing::paths(),
        )
        .unwrap();
        assert_eq!(marked.cell, test_cell(8));
    }

    /// A cell taken first gets a KEK from the host's pool, kept wrapped, and its DEK, in its
    /// taking's one write; a taking of it by another host unwraps its KEK once, however many rings
    /// of the cell it makes at once, and a taking after that once more. A head never taken keeps
    /// no KEK, and a writer's ring of it is refused (TASK-411.28: nothing in the clear).
    #[test]
    fn cell_keys_unwrap_once_a_taking_and_rings_follow_origins() {
        let (_dir, counted, kms) = kms();
        let bucket = Direct(SimBucket::new());
        block_on(lifecycle::create(&bucket, TEST_CELL, 1)).unwrap();
        let (held, _) = taken(&bucket, &kms, TEST_CELL, 5, Some(cell::Kind::RemovedFxfs));
        let [kek] = &held.head.keks[..] else { panic!("{:?}", held.head.keks) };
        assert_eq!((kek.generation, held.head.deks.len()), (FIRST, 1));
        assert_eq!(held.head.kind, Some(cell::Kind::RemovedFxfs));
        assert_eq!((counted.wraps(), counted.unwraps()), (1, 0));
        let head = || block_on(head::get(&bucket, TEST_CELL)).unwrap().unwrap();
        assert_eq!(head(), held.head);

        // Another host takes the cell: one unwrap for its rings, a writer's and one that writes
        // nothing; nothing given, the head having its keys.
        counted.reset();
        let (_, other) = kms_over(&counted);
        let (held, keys) = taken(&bucket, &other, TEST_CELL, 6, None);
        assert_eq!((held.head.keks.len(), held.head.deks.len()), (1, 1));
        let rings: Vec<_> = [true, false]
            .into_iter()
            .map(|writes| block_on(ring(&bucket, &keys, TEST_CELL, &head(), writes)))
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!((counted.wraps(), counted.unwraps()), (0, 1));
        assert_eq!(rings[0].cells(), BTreeSet::from([TEST_CELL.id]));
        assert_eq!(rings[1].cells(), BTreeSet::from([TEST_CELL.id]));
        assert!(!rings[1].encrypts());
        // Read before it is taken by holder 7 next, as a writer's recovery reads: one unwrap more.
        let next = CellKeys::to_take(TEST_CELL, &head(), other.clone(), 7);
        block_on(ring(&bucket, &next, TEST_CELL, &head(), true)).unwrap();
        assert_eq!(counted.unwraps(), 2);

        // A fork of the cell into another cell of the tenant's, never taken: no KEK, and a
        // writer's ring of it refused, keeping no DEK.
        let elsewhere = CellId { tenant: 1, id: 10 };
        let forked = Head::of(Made::Clone(Origin { parent: TEST_CELL, at: 1, epoch: 1 }), 4);
        let keys = CellKeys::of(elsewhere, &forked, other);
        let refused = block_on(ring(&bucket, &keys, elsewhere, &forked, true));
        let no_dek = "cell 1/a's head keeps no DEK, which its writer encrypts under";
        assert_eq!(refused.map(|_| ()), Err(Error::Corrupt(no_dek.into())));
        let no_kek = "cell 1/a keeps no KEK, which a taken cell's head does";
        assert_eq!(block_on(keys.newest_kek()).map(|_| ()), Err(Error::Corrupt(no_kek.into())));
    }

    /// TASK-411.4: an inherited DEK, kept in a record of another cell, unwraps for its places
    /// alone: kept by another cell's record, or of another cell, or relabelled another
    /// generation, it fails AES-KW's check.
    #[test]
    fn inherited_deks_unwrap_at_their_places_alone() {
        let (kek, dek) = (Secret::random(), Secret::random());
        let holder = CellId { tenant: 2, id: 8 };
        let wrapped = wrap_inherited((&kek, 3), holder, test_cell(7), 2, &dek);
        assert_eq!((wrapped.cell, wrapped.dek.generation, wrapped.dek.kek), (test_cell(7), 2, 3));
        assert_eq!(unwrap_inherited(&kek, holder, &wrapped).unwrap().expose(), dek.expose());
        let refused = |holder: CellId, wrapped: &InheritedDek| {
            unwrap_inherited(&kek, holder, wrapped).map(|_| ()).unwrap_err().to_string()
        };
        assert_eq!(
            refused(CellId { id: 9, ..holder }, &wrapped),
            "corrupt: cell 2/9's DEK of cell 1/7, generation 2: not authentic: a wrapped \
             key, by its integrity check"
        );
        let other = InheritedDek { cell: test_cell(6), ..wrapped.clone() };
        assert!(unwrap_inherited(&kek, holder, &other).is_err());
        let relabelled =
            InheritedDek { dek: Dek { generation: 3, ..wrapped.dek.clone() }, ..wrapped };
        assert!(unwrap_inherited(&kek, holder, &relabelled).is_err());
        // Nor is it a DEK of the cell's own.
        assert!(unwrap_dek(&kek, test_cell(7), &relabelled.dek).is_err());
    }

    /// TASK-411.4: a fork's child in a cell of another tenant's, before its keys are given, is read
    /// by crossing into its parent's cell, unwrapping its KEK; its first taking gives it its KEK,
    /// its DEK and the parent's, rewrapped under its own KEK, in the taking's one write; from then
    /// on its ring needs its own KEK alone, the parent's tenant's KEK destroyed, and refuses an
    /// encrypted ancestor its head holds not. Rotating its KEK rewraps what it inherits too.
    #[test]
    fn rings_cross_cells_until_heads_hold_what_they_inherit() {
        let (_dir, counted, kms) = kms();
        counted.inner().create(2).unwrap();
        let bucket = Direct(SimBucket::new());
        // The parent, the test cell, encrypted; a fork's child, 10, in a cell of tenant 2's.
        let parent = TEST_CELL;
        block_on(lifecycle::create(&bucket, parent, 1)).unwrap();
        let (held, parents) = taken(&bucket, &kms, parent, 5, None);
        let parents_ring = block_on(ring(&bucket, &parents, parent, &held.head, true)).unwrap();
        let dek = Secret::from_bytes(parents_ring.encrypting().0.expose());
        let child = CellId { tenant: 2, id: 10 };
        let origin = Origin { parent, at: 3, epoch: 1 };
        // Its head as a fork that gave it no keys makes it.
        let forked = Head::of(Made::Clone(origin), 4);
        block_on(crate::testing::make_head(&bucket, child, forked)).unwrap();
        let head = |cell| block_on(head::get(&bucket, cell)).unwrap().unwrap();

        // Read before its keys are given: across, the parent's cell's KEK unwrapped here.
        counted.reset();
        let (_, other) = kms_over(&counted);
        let keys = CellKeys::of(child, &head(child), other);
        let across = block_on(ring(&bucket, &keys, child, &head(child), false)).unwrap();
        assert_eq!(across.cells(), BTreeSet::from([TEST_CELL.id]));
        assert_eq!(counted.unwraps(), 1);
        // Given by its first taking: its KEK, its DEK and the parent's.
        let (given, _) = taken(&bucket, &kms, child, 6, None);
        assert_eq!((given.head.keks.len(), given.head.deks.len()), (1, 1));
        let inherited: Vec<_> = given.head.inherited.iter().map(|had| had.cell).collect();
        assert_eq!(inherited, [parent]);

        // The parent's tenant shredded, and its head out of reach (TASK-633.5): the child's ring,
        // on a host unwrapping anew, needs its own KEK alone, and reads no ancestor's head.
        counted.inner().destroy(TEST_CELL.tenant).unwrap();
        block_on(crate::bucket::delete(&bucket, &layout::head(parent))).unwrap();
        counted.reset();
        let (_, fresh) = kms_over(&counted);
        let keys = CellKeys::of(child, &head(child), fresh.clone());
        let rung = block_on(ring(&bucket, &keys, child, &head(child), true)).unwrap();
        assert_eq!(rung.cells(), BTreeSet::from([TEST_CELL.id, 10]));
        let id = KeyId { cell: TEST_CELL.id, generation: 1 };
        assert_eq!(rung.of(TEST_CELL.id).dek(id).unwrap().expose(), dek.expose());
        assert_eq!((counted.wraps(), counted.unwraps()), (0, 1));
        // A head given its keys without its parent's: refused, not read across.
        let stripped = Head { inherited: Vec::new(), ..head(child) };
        let refused = block_on(ring(&bucket, &keys, child, &stripped, true)).map(|_| ());
        assert_eq!(refused, Err(Error::Inherited { cell: child, from: parent }));

        // Its KEK rotated: what it inherits rewrapped under the new generation, the same.
        counted.inner().create(TEST_CELL.tenant).ok();
        assert_eq!(block_on(rotate(&bucket, &fresh, child)), Ok((2, true)));
        let rotated = head(child);
        assert_eq!(rotated.inherited.iter().map(|had| had.dek.kek).collect::<Vec<_>>(), [2]);
        assert_ne!(rotated.inherited[0].dek.wrapped, given.head.inherited[0].dek.wrapped);
        let keys = CellKeys::of(child, &rotated, fresh);
        let rung = block_on(ring(&bucket, &keys, child, &rotated, true)).unwrap();
        assert_eq!(rung.of(TEST_CELL.id).dek(id).unwrap().expose(), dek.expose());
    }

    #[test]
    fn a_bucket_kms_wraps_on_demand_even_with_pooling_enabled() {
        use crate::bucket_kms::BucketKms;
        use extent_keys::kms::master::MasterKeys;

        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let bucket = Arc::new(Direct(SimBucket::new()));
        let keys = MasterKeys::new(vec![Secret::random()]).unwrap();
        let bucket_kms = Arc::new(BucketKms::new(bucket, keys));
        let cache = CachingKms::pooled(bucket_kms.clone(), Pooling::on(runtime.handle().clone()));
        let tenant = TEST_CELL.tenant;
        runtime.block_on(async {
            let _given = cache.new_kek(TEST_CELL).await.unwrap();
            cache.refill(TEST_CELL);
            cache.filled(tenant).await;
            assert_eq!(cache.in_pool(tenant), 0);

            bucket_kms.destroy(tenant).await.unwrap();
            assert_eq!(
                cache.new_kek(TEST_CELL).await.map(drop),
                Err(Error::Kms(format!("tenant {tenant}: its KEK is destroyed")))
            );
        });
    }

    /// TASK-411.4: a host's pools. A take from a pooled host refills a pool left low, a batch of
    /// wraps on its runtime; the tenant heard revoked, its pool goes, a refill going adding
    /// nothing to the next, refills stop, and forks inheriting its keys are refused, until the KMS
    /// answers for it again. A cell made by the host keeps its KEK for its first taking here.
    #[test]
    fn pools_refill_in_batches_and_go_with_their_tenants_keks() {
        let (_dir, counted, _) = kms();
        let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let shared: kms::Shared = counted.clone();
        let pooling = Pooling { low: 2, batch: 3, handle: runtime.handle().clone() };
        let kms = CachingKms::pooled(shared, pooling);
        let tenant = TEST_CELL.tenant;
        runtime.block_on(kms.new_kek(TEST_CELL)).unwrap();
        runtime.block_on(kms.filled(tenant));
        assert_eq!((counted.wraps(), kms.in_pool(tenant)), (1 + 3, 3));
        for _ in 0..2 {
            runtime.block_on(kms.new_kek(TEST_CELL)).unwrap();
        }
        runtime.block_on(kms.filled(tenant));
        assert_eq!((counted.wraps(), kms.in_pool(tenant)), (1 + 3 + 3, 4));

        kms.revoked(tenant, "tenant 1: its KEK is revoked");
        assert_eq!(kms.in_pool(tenant), 0);
        assert_eq!(kms.refuses(TEST_CELL), Some(Error::Kms("tenant 1: its KEK is revoked".into())));
        kms.refill(TEST_CELL);
        runtime.block_on(kms.filled(tenant));
        assert_eq!((counted.wraps(), kms.in_pool(tenant)), (7, 0));
        let source = Ring::encrypting_for_tests(7, 1, Secret::random(), []);
        let child = crate::layout::Child { cell: CellId { tenant: 2, id: 8 }, owner: 1 };
        let refused = runtime.block_on(inheriting(&kms, &source, child));
        assert_eq!(refused.map(|_| ()), Err(Error::Kms("tenant 1: its KEK is revoked".into())));
        // The KMS answering for it: refused no more, its pool refilled.
        runtime.block_on(kms.new_kek(TEST_CELL)).unwrap();
        assert_eq!(kms.refuses(TEST_CELL), None);
        runtime.block_on(kms.filled(tenant));
        assert_eq!(kms.in_pool(tenant), 3);
        // Taken, then dropped unused: never returned to the pool (board 11715).
        let taken = runtime.block_on(inheriting(&kms, &source, child));
        assert_eq!(kms.in_pool(2), 0);
        drop(taken);
        assert_eq!(kms.in_pool(2), 0);
    }

    /// board 8487: a tenant's KEK renamed by a reload of the overrides, its pool goes, wrapped under
    /// the old name: its next cell's KEK is wrapped by the KMS now, under the new name; other
    /// tenants' pools stay.
    #[test]
    fn pools_go_with_their_tenants_renamed_keks() {
        let (_dir, counted, _) = kms();
        let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let shared: kms::Shared = counted.clone();
        let pooling = Pooling { low: 2, batch: 3, handle: runtime.handle().clone() };
        let kms = CachingKms::pooled(shared, pooling);
        let (tenant, other) = (TEST_CELL.tenant, CellId { tenant: 2, id: 8 });
        counted.inner().create(other.tenant).unwrap();
        for cell in [TEST_CELL, other] {
            runtime.block_on(kms.new_kek(cell)).unwrap();
            runtime.block_on(kms.filled(cell.tenant));
        }
        let _given = runtime.block_on(kms.new_kek(TEST_CELL)).unwrap();
        assert_eq!((kms.in_pool(tenant), kms.in_pool(other.tenant)), (2, 3));
        counted.reset();

        kms.renamed(tenant);
        assert_eq!((kms.in_pool(tenant), kms.in_pool(other.tenant)), (0, 3));
        // Wrapped now, then its pool refilled: 1 + 3 wraps.
        runtime.block_on(kms.new_kek(TEST_CELL)).unwrap();
        runtime.block_on(kms.filled(tenant));
        assert_eq!((counted.wraps(), kms.in_pool(tenant)), (1 + 3, 3));
    }

    /// TASK-633.6: a host's KMSes, a bucket's each: bucket 2's cells under the second, every other
    /// bucket's under the first.
    struct TwoKmses(kms::Shared, kms::Shared);

    impl Kmses for TwoKmses {
        fn of(&self, bucket: u16) -> BoxFuture<'_, Result<(KmsKey, kms::Shared), Unfound>> {
            let chosen = match bucket {
                2 => (KmsKey("second".into()), self.1.clone()),
                _ => (KmsKey("first".into()), self.0.clone()),
            };
            futures::future::ready(Ok(chosen)).boxed()
        }
    }

    /// TASK-633.6 (review): a tenant the control API says is revoked stays refused by every KMS
    /// until each answers for it again: the first answering for a cell of bucket 1 lifts it there
    /// alone. A fork inheriting keys of a cell of bucket 2, whose KMS the host has not asked since,
    /// is refused, nothing asked of that KMS; once it answers a call for a cell of bucket 2, forks
    /// go on.
    #[test]
    fn revocations_told_hold_for_every_kms_until_each_answers() {
        let (_dir, second, _) = kms();
        let first: kms::Shared = Arc::new(extent_keys::testing::MemoryKms::new());
        let kms = CachingKms::over(Arc::new(TwoKmses(first, second.clone())), None);
        let tenant = TEST_CELL.tenant;
        let (ours, theirs) =
            (CellId { tenant, id: 1 << 48 | 1 }, CellId { tenant, id: 2 << 48 | 1 });
        let told = Error::Kms("tenant 1: revoked".into());
        kms.revoked(tenant, "tenant 1: revoked");
        assert_eq!(
            (kms.refuses(ours), kms.refuses(theirs)),
            (Some(told.clone()), Some(told.clone()))
        );
        block_on(kms.new_kek(ours)).unwrap();
        assert_eq!((kms.refuses(ours), kms.refuses(theirs)), (None, Some(told.clone())));
        let source = Ring::encrypting_for_tests(theirs.id, 1, Secret::random(), []);
        let child = crate::layout::Child { cell: CellId { tenant: 2, id: 1 << 48 | 8 }, owner: 1 };
        let forking = block_on(inheriting(&kms, &source, child)).map(|_| ());
        assert_eq!((forking, second.wraps()), (Err(told), 0));
        block_on(kms.new_kek(theirs)).unwrap();
        assert!(block_on(inheriting(&kms, &source, child)).is_ok());
    }

    /// TASK-633.6 (review): what a KMS answered since a revocation the control API told counts for
    /// the cells of every bucket under it: a fork inheriting keys of a cell of a bucket this host
    /// never looked up, under the KMS that answered, goes on, nothing asked of it.
    #[test]
    fn revocations_told_lift_for_every_bucket_of_a_kms_that_answered() {
        let (_dir, counted, kms) = kms();
        let tenant = TEST_CELL.tenant;
        let (ours, theirs) =
            (CellId { tenant, id: 1 << 48 | 1 }, CellId { tenant, id: 2 << 48 | 1 });
        kms.revoked(tenant, "tenant 1: revoked");
        block_on(kms.new_kek(ours)).unwrap();
        let wraps = counted.wraps();
        let source = Ring::encrypting_for_tests(theirs.id, 1, Secret::random(), []);
        let child = crate::layout::Child { cell: CellId { tenant: 2, id: 1 << 48 | 8 }, owner: 1 };
        // Tenant 2's new KEK: the one wrap the fork makes.
        counted.inner().create(2).unwrap();
        assert!(block_on(inheriting(&kms, &source, child)).is_ok());
        assert_eq!((counted.wraps(), kms.refuses(theirs)), (wraps + 1, None));
    }

    /// TASK-633.6 (review): a KMS refusing a tenant refuses forks inheriting keys of the cells of
    /// every bucket under it, those of a bucket this host never looked up among them.
    #[test]
    fn a_kms_refusing_refuses_forks_from_every_bucket_under_it() {
        let (_dir, counted, kms) = kms();
        let tenant = TEST_CELL.tenant;
        let (ours, theirs) =
            (CellId { tenant, id: 1 << 48 | 1 }, CellId { tenant, id: 2 << 48 | 1 });
        counted.inner().revoke(tenant).unwrap();
        let revoked = Error::Kms("tenant 1: its KEK is revoked".into());
        assert_eq!(block_on(kms.new_kek(ours)).map(drop), Err(revoked.clone()));
        let source = Ring::encrypting_for_tests(theirs.id, 1, Secret::random(), []);
        let child = crate::layout::Child { cell: CellId { tenant: 2, id: 1 << 48 | 8 }, owner: 1 };
        assert_eq!(block_on(inheriting(&kms, &source, child)).map(drop), Err(revoked));
    }

    /// TASK-633.6 (review): a new cell KEK given out before a revocation is not kept for its
    /// cell's first taking, though the revocation lifted since.
    #[test]
    fn keks_given_out_before_a_revocation_come_back_to_nothing() {
        let (_dir, counted, kms) = kms();
        let tenant = TEST_CELL.tenant;
        let other = CellId { tenant, id: 9 };
        let (made, made_wrapped, tenancy, epoch) = block_on(kms.take_kek(other)).unwrap();
        kms.revoked(tenant, "tenant 1: revoked");
        // Lifted by an answer of the KMS asked since.
        block_on(kms.new_kek(CellId { tenant, id: 10 })).unwrap();
        assert_eq!(kms.refuses(TEST_CELL), None);
        assert_eq!(kms.in_pool(tenant), 0);
        let kek = Kek { generation: FIRST, wrapped: made_wrapped };
        kms.made(other, None, &kek, made.clone(), (tenancy, epoch));
        let head = Head { keks: vec![kek], ..Head::of(Made::Root, 4) };
        let unwraps = counted.unwraps();
        let keys = CellKeys::to_take(other, &head, kms.clone(), 4);
        let unwrapped = block_on(keys.kek(FIRST)).unwrap();
        assert_eq!((unwrapped.expose(), counted.unwraps()), (made.expose(), unwraps + 1));
    }

    /// TASK-633.6 (review): bucket 2's KMS not to be had (a master key this host has not).
    struct SecondUnreachable(kms::Shared);

    impl Kmses for SecondUnreachable {
        fn of(&self, bucket: u16) -> BoxFuture<'_, Result<(KmsKey, kms::Shared), Unfound>> {
            let chosen = match bucket {
                2 => Err(Unfound::Refused(
                    "its tenants' KEKs are kept under a master key this host has not".into(),
                )),
                _ => Ok((KmsKey("first".into()), self.0.clone())),
            };
            futures::future::ready(chosen).boxed()
        }
    }

    /// TASK-633.6 (review): a fork inheriting keys of a cell of a bucket whose KMS can't be looked
    /// up is refused as the control API said alone: not for another KMS's refusal, nor for the
    /// lookup's failure.
    #[test]
    fn forks_from_buckets_of_kmses_not_to_be_had_are_refused_as_told_alone() {
        let (_dir, counted, _) = kms();
        let kms = CachingKms::over(Arc::new(SecondUnreachable(counted.clone())), None);
        let tenant = TEST_CELL.tenant;
        let (ours, theirs) =
            (CellId { tenant, id: 1 << 48 | 1 }, CellId { tenant, id: 2 << 48 | 1 });
        counted.inner().revoke(tenant).unwrap();
        assert!(block_on(kms.new_kek(ours)).is_err());
        counted.inner().unrevoke(tenant).unwrap();
        counted.inner().create(2).unwrap();
        let source = Ring::encrypting_for_tests(theirs.id, 1, Secret::random(), []);
        let child = crate::layout::Child { cell: CellId { tenant: 2, id: 1 << 48 | 8 }, owner: 1 };
        assert!(block_on(inheriting(&kms, &source, child)).is_ok());
        kms.revoked(tenant, "tenant 1: revoked");
        let refused = block_on(inheriting(&kms, &source, child)).map(drop);
        assert_eq!(refused, Err(Error::Kms("tenant 1: revoked".into())));
    }

    /// TASK-633.6 (review): a rotation's new KEK generation, wrapped before a revocation that
    /// lifted since, is not kept for the next taking either.
    #[test]
    fn rotated_keks_wrapped_before_a_revocation_are_not_kept() {
        let (_dir, counted, kms) = kms();
        let tenant = TEST_CELL.tenant;
        let secret = Secret::random();
        let (wrapped, tenancy, epoch) = block_on(kms.wrap(TEST_CELL, &secret)).unwrap();
        kms.revoked(tenant, "tenant 1: revoked");
        block_on(kms.new_kek(CellId { tenant, id: 10 })).unwrap();
        let kek = Kek { generation: FIRST, wrapped };
        kms.made(
            TEST_CELL,
            None,
            &kek,
            Arc::new(Secret::from_bytes(secret.expose())),
            (tenancy, epoch),
        );
        let head = Head { keks: vec![kek], ..Head::of(Made::Root, 4) };
        let unwraps = counted.unwraps();
        let keys = CellKeys::to_take(TEST_CELL, &head, kms.clone(), 4);
        block_on(keys.kek(FIRST)).unwrap();
        assert_eq!(counted.unwraps(), unwraps + 1);
    }

    /// TASK-633.6 (review): a rotation's wrap the KMS refuses as revoked is heard as every call
    /// is: the tenant refused under that KMS.
    #[test]
    fn rotations_refused_as_revoked_refuse_the_tenant() {
        let (_dir, counted, kms) = kms();
        counted.inner().revoke(TEST_CELL.tenant).unwrap();
        let revoked = Error::Kms("tenant 1: its KEK is revoked".into());
        assert_eq!(block_on(kms.wrap(TEST_CELL, &Secret::random())), Err(revoked.clone()));
        assert_eq!(kms.refuses(TEST_CELL), Some(revoked));
    }

    /// TASK-633.6 (review): a KMS refusing a tenant discards no answer of another KMS asked before.
    #[test]
    fn a_kms_refusing_discards_no_other_kms_answers() {
        let shared = || -> kms::Shared { Arc::new(extent_keys::testing::MemoryKms::new()) };
        let (first, second) = (shared(), shared());
        let kms = CachingKms::over(Arc::new(TwoKmses(first.clone(), second.clone())), None);
        let tenant = TEST_CELL.tenant;
        let (ours, theirs) =
            (CellId { tenant, id: 1 << 48 | 1 }, CellId { tenant, id: 2 << 48 | 1 });
        let (one, _) = block_on(kms.kms_of(ours)).unwrap();
        let (two, _) = block_on(kms.kms_of(theirs)).unwrap();
        kms.revoked(tenant, "tenant 1: revoked");
        let asked = kms.epoch(&one, tenant);
        kms.revoked_at((&two, &second), tenant, "tenant 1: its KEK is revoked".into());
        kms.answered(&one, tenant, asked);
        assert_eq!(kms.refuses(ours), None);
        assert_eq!(kms.refuses(theirs), Some(Error::Kms("tenant 1: its KEK is revoked".into())));
    }

    /// TASK-633.6 (review): a KEK of the pool a cell was made with, the tenant revoked while it was
    /// made, is not kept for its first taking, which asks the KMS: no taking goes on unasked, and
    /// only the KMS's answer lifts the revocation.
    #[test]
    fn keks_made_as_their_tenant_is_revoked_are_unwrapped_again() {
        let (_dir, counted, kms) = kms();
        let (secret, kek, tenancy, epoch) = block_on(take_cell_kek(&kms, TEST_CELL)).unwrap();
        kms.revoked(TEST_CELL.tenant, "tenant 1: revoked");
        kms.made(TEST_CELL, None, &kek, secret.clone(), (tenancy, epoch));
        let head = Head { keks: vec![kek], ..Head::of(Made::Root, 4) };
        let keys = CellKeys::to_take(TEST_CELL, &head, kms.clone(), 4);
        assert_eq!(counted.unwraps(), 0);
        let unwrapped = block_on(keys.kek(FIRST)).unwrap();
        assert_eq!((unwrapped.expose(), counted.unwraps()), (secret.expose(), 1));
        assert_eq!(kms.refuses(TEST_CELL), None);
    }

    /// TASK-633.6 (review): an answer of the KMS asked before a revocation, coming back after it,
    /// lifts nothing; one asked after it does.
    #[test]
    fn answers_asked_before_a_revocation_lift_nothing() {
        let kms = CachingKms::new(Arc::new(extent_keys::testing::MemoryKms::new()));
        let (key, _) = block_on(kms.kms_of(TEST_CELL)).unwrap();
        let tenant = TEST_CELL.tenant;
        let before = kms.epoch(&key, tenant);
        kms.revoked(tenant, "tenant 1: revoked");
        kms.answered(&key, tenant, before);
        assert_eq!(kms.refuses(TEST_CELL), Some(Error::Kms("tenant 1: revoked".into())));
        kms.answered(&key, tenant, kms.epoch(&key, tenant));
        assert_eq!(kms.refuses(TEST_CELL), None);
    }

    /// A KMS holding tenant 1's KEK, forgetting it once destroyed as a real KMS forgets a deleted
    /// key, counting its calls (TASK-411.19).
    fn forgetting_kms() -> (tempfile::TempDir, Arc<Counted<Forgetting<LocalKms>>>) {
        let dir = tempfile::tempdir().unwrap();
        let local = LocalKms::open(dir.path().join("kms")).unwrap();
        local.create(TEST_CELL.tenant).unwrap();
        (dir, Arc::new(Counted::new(Forgetting::new(local))))
    }

    /// TASK-411.28, AC #3: a KMS answering that it has no KEK for a tenant, one never given one
    /// or one whose KEK it forgot (a real KMS's deleted key, `Forgetting`), refuses the tenant's
    /// new cells as destroyed, naming it, asked again each time (no answer is cached as the clear
    /// cells' was, TASK-411.10); its pool goes as soon as a refill hears it, and forks into its new
    /// cells are refused. Nothing is made in the clear: the cell's making fails.
    #[test]
    fn kms_having_no_kek_refuses_new_cells_as_destroyed() {
        let (_dir, counted) = forgetting_kms();
        let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let shared: kms::Shared = counted.clone();
        let pooling = Pooling { low: 2, batch: 3, handle: runtime.handle().clone() };
        let kms = CachingKms::pooled(shared, pooling);
        let new = |cell| runtime.block_on(new_cell_kek(&kms, cell)).map(|(_, kek)| kek);
        // Tenant 2, never given a KEK.
        let two = CellId { tenant: 2, id: 1 };
        let none = Error::Kms("tenant 2: no KEK in the KMS".into());
        for wraps in 1..=3 {
            assert_eq!(new(two), Err(none.clone()));
            assert_eq!(counted.wraps(), wraps);
        }
        assert_eq!(kms.refuses(two), Some(none));
        // Tenant 1, encrypted, its pool filled; its KEK forgotten: a refill hearing it drops the
        // pool.
        let tenant = TEST_CELL.tenant;
        assert_eq!(new(TEST_CELL).map(|kek| kek.generation), Ok(FIRST));
        runtime.block_on(kms.filled(tenant));
        assert_eq!(kms.in_pool(tenant), 3);
        counted.inner().inner().destroy(tenant).unwrap();
        // Takes from the pool: the KMS, which forgot the KEK, would refuse a wrap now. The first
        // leaves the pool at its low mark, refilling nothing; the second leaves it under, and its
        // refill, on the pool's runtime, may have heard the KMS and dropped the pool by the time
        // this looks (board 2360): its count is looked at once the refill is done.
        new(TEST_CELL).unwrap();
        assert_eq!(kms.in_pool(tenant), 2);
        new(TEST_CELL).unwrap();
        runtime.block_on(kms.filled(tenant));
        assert_eq!(kms.in_pool(tenant), 0);
        let forgotten = Error::Kms("tenant 1: no KEK in the KMS".into());
        assert_eq!(new(TEST_CELL), Err(forgotten.clone()));
        assert_eq!(kms.refuses(TEST_CELL), Some(forgotten.clone()));
        // A fork of an encrypted cell into a new cell of the tenant's: refused before anything is
        // made.
        let source = Ring::encrypting_for_tests(7, 1, Secret::random(), []);
        let child = crate::layout::Child { cell: CellId { tenant, id: 8 }, owner: 1 };
        let forking = runtime.block_on(inheriting(&kms, &source, child));
        assert_eq!(forking.map(|_| ()), Err(forgotten));
    }

    /// TASK-411.7: a cell shredded keeps no KEK, by one conditional update whoever holds it, and
    /// is taken by no one again, its rings refused naming it. A host that took it before, told
    /// nothing, still reads under what it unwrapped; told, it forgets the cell's KEK, refusing it
    /// under the head it read before, and its fetchers forget the ring of the cell, the
    /// tenant's other cell's staying. Told the tenant's KEK is revoked, it forgets the rest.
    #[test]
    fn shredded_cells_refuse_their_keys_and_hosts_told_forget_them() {
        let (_dir, counted, kms) = kms();
        let bucket = Direct(SimBucket::new());
        let (ours, theirs) = (TEST_CELL, CellId { tenant: TEST_CELL.tenant, id: 2 });
        for cell in [ours, theirs] {
            block_on(lifecycle::create(&bucket, cell, 1)).unwrap();
            taken(&bucket, &kms, cell, 5, None);
        }
        let head = |cell| block_on(head::get(&bucket, cell)).unwrap().unwrap();

        // Another host takes both cells, and opens a cell of each.
        counted.reset();
        let (_, other) = kms_over(&counted);
        let host = Host::new(other.clone(), HostRing::new());
        let (our_keys, their_keys) =
            (taken(&bucket, &other, ours, 6, None).1, taken(&bucket, &other, theirs, 6, None).1);
        let opened = |keys: &CellKeys, cell| {
            block_on(ring(&bucket, keys, cell, &head(cell), true)).map(|ring| ring.cells())
        };
        let our_ring = block_on(ring(&bucket, &our_keys, ours, &head(ours), true)).unwrap();
        let their_ring = block_on(ring(&bucket, &their_keys, theirs, &head(theirs), true)).unwrap();
        let _held = [host.ring.hold(our_ring), host.ring.hold(their_ring)];
        assert_eq!(host.ring.ring().cells(), BTreeSet::from([1, 2]));
        assert_eq!((counted.wraps(), counted.unwraps()), (0, 2));

        let before = head(ours);
        assert_eq!(block_on(shred(&bucket, ours)), Ok(1));
        let swaps = before.swaps + 1;
        let expected = Head { keks: Vec::new(), shredded: true, swaps, ..before.clone() };
        assert_eq!(head(ours), expected);
        assert_eq!(block_on(shred(&bucket, ours)), Ok(0));
        assert_eq!(head(ours), expected);
        let refused = Error::Kms("tenant 1: cell 1/1 is shredded, its KEK gone".into());
        let taking = head::Taking { holder: 7, token: 7, ..head::Taking::default() };
        let took = block_on(async {
            head::take(&bucket, ours, head::read(&bucket, ours).await.unwrap(), &taking).await
        });
        assert_eq!(took.map(|held| held.head), Err(refused.clone()));
        assert_eq!(
            block_on(rotate(&bucket, &other, ours)),
            Err(Error::Corrupt("cell 1/1 keeps no KEK, which a taken cell does".into()))
        );

        // Read anew, the cell's keys are refused, encrypted though.
        let fresh = CellKeys::of(ours, &head(ours), other.clone());
        assert!(fresh.encrypted());
        assert_eq!(opened(&fresh, ours), Err(refused.clone()));

        // Told nothing, the host reads under what it unwrapped for its taking.
        assert_eq!(opened(&our_keys, ours), Ok(BTreeSet::from([1])));
        assert_eq!(host.forget(Scope::Cell(ours), "shredded"), 1);
        assert_eq!(opened(&our_keys, ours), Err(refused.clone()));
        assert_eq!(host.ring.ring().cells(), BTreeSet::from([2]));
        assert_eq!(opened(&their_keys, theirs), Ok(BTreeSet::from([2])));
        assert_eq!((counted.wraps(), counted.unwraps()), (0, 2));

        assert_eq!(host.forget(Scope::Tenant(TEST_CELL.tenant), "tenant 1: revoked"), 1);
        assert_eq!(host.ring.ring().cells(), BTreeSet::new());
        assert_eq!(other.refuses(TEST_CELL), Some(Error::Kms("tenant 1: revoked".into())));
        assert_eq!(opened(&their_keys, theirs).map(drop), Ok(()));
        assert_eq!((counted.wraps(), counted.unwraps()), (0, 3));
    }

    /// board 8479: a cell whose KEK the tenant's KEK wrapped under a version destroyed since, as a
    /// tenant destroys an old version of its key after rotating it, is refused naming the version,
    /// and that cell alone: the tenant is refused by none of the host's KMSes, its pool stays, and
    /// a cell wrapped under the version that lives opens, forks inheriting its keys going on. Read
    /// as the tenant's KEK destroyed, as it was, it refused those forks and dropped the pool.
    #[test]
    fn a_destroyed_version_of_a_tenants_kek_refuses_its_cells_alone() {
        let (_dir, counted, kms) = kms();
        counted.inner().create(2).unwrap();
        let bucket = Direct(SimBucket::new());
        let tenant = TEST_CELL.tenant;
        let (old, new) = (TEST_CELL, CellId { tenant, id: 2 });
        block_on(lifecycle::create(&bucket, old, 1)).unwrap();
        taken(&bucket, &kms, old, 5, None);
        assert_eq!(counted.inner().rotate(tenant).unwrap(), 2);
        block_on(lifecycle::create(&bucket, new, 1)).unwrap();
        taken(&bucket, &kms, new, 5, None);
        counted.inner().destroy_version(tenant, 1).unwrap();
        let head = |cell| block_on(head::get(&bucket, cell)).unwrap().unwrap();

        // Another host, its pool of the tenant's KEKs filled.
        let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let shared: kms::Shared = counted.clone();
        let pooling = Pooling { low: 2, batch: 3, handle: runtime.handle().clone() };
        let other = CachingKms::pooled(shared, pooling);
        runtime.block_on(other.new_kek(CellId { tenant, id: 3 })).unwrap();
        runtime.block_on(other.filled(tenant));
        assert_eq!(other.in_pool(tenant), 3);

        let keys = CellKeys::of(old, &head(old), other.clone());
        let refused = runtime.block_on(ring(&bucket, &keys, old, &head(old), true)).map(drop);
        let gone = "tenant 1: version 1 of its KEK, which wrapped this key, is destroyed";
        assert_eq!(refused, Err(Error::Kms(gone.into())));
        assert_eq!((other.refuses(old), other.refuses(new)), (None, None));
        assert_eq!(other.in_pool(tenant), 3);
        let keys = CellKeys::of(new, &head(new), other.clone());
        let source = runtime.block_on(ring(&bucket, &keys, new, &head(new), true)).unwrap();
        let child = crate::layout::Child { cell: CellId { tenant: 2, id: 8 }, owner: 1 };
        let forking = runtime.block_on(inheriting(&other, &source, child));
        assert_eq!(forking.map(drop), Ok(()));
    }

    /// cladefs: a stored head naming peer replication (doc-21, removed) still decodes, and taking
    /// it is refused with a clear error rather than opening it as a Standard cell (whose
    /// acknowledged commits may sit on peers alone).
    #[test]
    fn takings_refuse_heads_naming_replication() {
        use crate::layout::{Configuration, Fsync, Member, Replication, Wish};
        let (_dir, _counted, kms) = kms();
        // A head of 38 or older: no record of 39 names replication.
        let storage = crate::layout::STORAGE_SHARED_FAST_WAL;
        let bucket = Direct(SimBucket::new().with_ratchet(crate::testing::ratchet_at(storage)));
        block_on(lifecycle::create(&bucket, TEST_CELL, 1)).unwrap();
        let taking = head::Taking { holder: 5, ..head::Taking::default() };
        let (held, _) = block_on(taking_(&bucket, &kms, TEST_CELL, taking)).unwrap();
        let wish = Wish::new(1, Fsync::Replicated).unwrap();
        let configuration = Configuration {
            number: 1,
            epoch: held.head.epoch,
            f: 1,
            members: (0..3)
                .map(|i| Member { address: format!("h{i}:1"), incarnation: i })
                .collect(),
        };
        let mut next = held.head.clone();
        next.replication = Some(Replication { wish, configuration: Some(configuration) });
        block_on(head::swap(&bucket, TEST_CELL, &held, next)).unwrap();

        // Still decodes cleanly.
        let decoded = block_on(head::get(&bucket, TEST_CELL)).unwrap().unwrap();
        assert!(decoded.replication.is_some());

        // Refused on take/open.
        let err = block_on(taking_(
            &bucket,
            &kms,
            TEST_CELL,
            head::Taking { holder: 6, ..head::Taking::default() },
        ))
        .err()
        .expect("taking replicated head should fail");
        assert!(
            matches!(err, Error::Corrupt(ref msg) if msg.contains("peer replication")),
            "expected Corrupt refusal naming peer replication, got {err:?}"
        );
    }

    /// Takes `cell` as `holder`, of token 0, by `kms`, the host's, giving it `kind`: its head as
    /// taken, and its keys ([`taking`]).
    fn taken(
        bucket: &impl Bucket,
        kms: &Arc<CachingKms>,
        cell: CellId,
        holder: u64,
        kind: Option<cell::Kind>,
    ) -> (head::Held, CellKeys) {
        let taking = head::Taking { holder, kind, ..head::Taking::default() };
        block_on(async { taking_(bucket, kms, cell, taking).await }).unwrap()
    }

    async fn taking_(
        bucket: &impl Bucket,
        kms: &Arc<CachingKms>,
        cell: CellId,
        taking: head::Taking,
    ) -> Result<(head::Held, CellKeys), Error> {
        super::taking(bucket, kms, cell, head::read(bucket, cell).await.unwrap(), taking).await
    }

    /// A tenant's keys forgotten (`ForgetTenantKeys`, a `TenantShredded` event, a revocation heard)
    /// between a fork's `inheriting` and its `fork_version_keyed`: `CachingKms::forget` revokes the
    /// source ring in place (`Ring::revoke`: its DEKs and `encrypting` cleared), and the fork goes
    /// on with it. `Inheriting::spend` checks no revocation (the child's head made inheriting
    /// nothing), and `checkpoint_at` seals the version's checkpoint with `keys.encrypting()`, which
    /// panics on a revoked ring ("a writer's ring, which encrypts"), the daemon's task with it, the
    /// child left a `Forking` head; where the checkpoint was there already, the fork answers `Ok`,
    /// and the child never opens (`Error::Inherited`). Refused, `Error::Kms`.
    #[test]
    fn forks_whose_tenant_is_forgotten_midway_are_refused() {
        let bucket = Arc::new(Direct(SimBucket::new()));
        let extent = storage_device::ExtentId::new(TEST_CELL.id, 1);
        let (_writer, origin) =
            block_on(crate::testing::versioned(&bucket, TEST_CELL, vec![(extent, vec![7; 4096])]));
        // The source ring under the host's KMS, which the forget below revokes in place.
        let kms = testing::host_kms();
        let head = block_on(head::get(&*bucket, TEST_CELL)).unwrap().unwrap();
        let keys = CellKeys::of(TEST_CELL, &head, kms.clone());
        let source = block_on(ring(&*bucket, &keys, TEST_CELL, &head, true)).unwrap();
        let child = CellId { tenant: TEST_CELL.tenant, id: 90 };
        let mut inheriting =
            block_on(inheriting(&kms, &source, crate::layout::Child { cell: child, owner: 0 }))
                .unwrap();
        kms.forget(Scope::Tenant(TEST_CELL.tenant), "revoked");
        let forked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            block_on(lifecycle::fork_version_keyed(
                &*bucket,
                child,
                crate::testing::VERSION,
                origin,
                (0, Some(&mut inheriting)),
                Parents::Held(&source),
            ))
        }));
        let forked = forked.map_err(|panic| {
            panic
                .downcast_ref::<String>()
                .cloned()
                .or(panic.downcast_ref::<&str>().map(|s| s.to_string()))
        });
        assert!(matches!(forked, Ok(Err(Error::Kms(_)))), "{forked:?}");
    }

    /// A fork resumed after its host stopped before `Inheriting::made` (the same child, an
    /// `Inheriting` made anew, its KEK another from the pool) finds the child's head its first
    /// attempt wrote and stops (`fork_version_keyed`'s `Step::Stop`), and `made` is called anyway:
    /// the host's KMS keeps the second KEK as the child's first taking's, which the head never took.
    /// The child, opened here first, must unwrap its DEKs under the KEK its head holds.
    #[test]
    fn resumed_forks_keep_the_kek_their_childs_head_took() {
        let bucket = Arc::new(Direct(SimBucket::new()));
        let extent = storage_device::ExtentId::new(TEST_CELL.id, 1);
        let (_writer, origin) =
            block_on(crate::testing::versioned(&bucket, TEST_CELL, vec![(extent, vec![7; 4096])]));
        let kms = testing::host_kms();
        let head = block_on(head::get(&*bucket, TEST_CELL)).unwrap().unwrap();
        let keys = CellKeys::of(TEST_CELL, &head, kms.clone());
        let source = block_on(ring(&*bucket, &keys, TEST_CELL, &head, true)).unwrap();
        let child = CellId { tenant: TEST_CELL.tenant, id: 91 };
        let fork = |inheriting: &mut Inheriting| {
            block_on(lifecycle::fork_version_keyed(
                &*bucket,
                child,
                crate::testing::VERSION,
                origin,
                (0, Some(inheriting)),
                Parents::Held(&source),
            ))
        };
        let of = crate::layout::Child { cell: child, owner: 0 };
        // The first attempt makes the child's head; its host stops before `made`.
        let mut first = block_on(inheriting(&kms, &source, of)).unwrap();
        fork(&mut first).unwrap();
        drop(first);
        // Resumed.
        let mut second = block_on(inheriting(&kms, &source, of)).unwrap();
        fork(&mut second).unwrap();
        second.made();

        let (held, keys) = taken(&*bucket, &kms, child, 5, None);
        let opened = block_on(ring(&*bucket, &keys, child, &held.head, true)).map(drop);
        assert_eq!(opened, Ok(()), "the child's first open here");
    }

    /// A host's KMS over `counted`, unwrapping anew.
    fn kms_over(counted: &Arc<Counted<LocalKms>>) -> ((), Arc<CachingKms>) {
        let shared: kms::Shared = counted.clone();
        ((), CachingKms::new(shared))
    }

    /// TASK-571 (board 2538): `CachingKms` keeps taking KEKs weakly while open cells hold them,
    /// so making and taking 1,000 cells and dropping them leaves `kms.cached() == 0` rather than
    /// leaking plaintext KEKs for the daemon's lifetime.
    #[test]
    fn takings_cache_evicts_dropped_cells_and_stays_bounded() {
        let (_dir, _counted, kms) = kms();
        let bucket = Direct(SimBucket::new());
        let mut live = Vec::new();
        for id in 1..=1000u64 {
            let cell = CellId { tenant: TEST_CELL.tenant, id };
            assert!(block_on(make(&bucket, &kms, cell, 1)).unwrap());
            let (held, keys) = taken(&bucket, &kms, cell, 5, None);
            let r = block_on(ring(&bucket, &keys, cell, &held.head, true)).unwrap();
            live.push((keys, r));
        }
        assert_eq!(kms.cached(), 1000);
        drop(live);
        assert_eq!(kms.cached(), 0);
    }

    /// TASK-637 (board 2704): `CachingKms::forget` revokes every registered `Ring` (including
    /// version rings derived via `Ring::for_version`) in place, even when no `HostRing` holds
    /// them.
    #[test]
    fn forget_revokes_registered_rings_in_place_without_host_ring() {
        let (_dir, _counted, kms) = kms();
        let bucket = Direct(SimBucket::new());
        block_on(lifecycle::create(&bucket, TEST_CELL, 1)).unwrap();
        let (held, keys) = taken(&bucket, &kms, TEST_CELL, 5, None);
        let r = block_on(ring(&bucket, &keys, TEST_CELL, &held.head, true)).unwrap();
        let version = r.for_version(TEST_CELL);
        let key_id = r.try_encrypting().unwrap().1;
        assert!(r.of(TEST_CELL.id).dek(key_id).is_some());
        assert!(version.of(TEST_CELL.id).dek(key_id).is_some());

        kms.forget(Scope::Cell(TEST_CELL), "shredded");
        assert!(r.is_revoked());
        assert!(version.is_revoked());
        assert!(matches!(r.try_encrypting(), Err(Error::Kms(_))));
        assert!(r.of(TEST_CELL.id).dek(key_id).is_none());
        assert!(version.of(TEST_CELL.id).dek(key_id).is_none());
    }

    /// TASK-606 (board 2608), TASK-545 (board 2486) & board 15096: `revoked_at` immediately
    /// revokes the revoked tenant's own live rings, while `inheriting` from an unrevoked
    /// cross-tenant ring referencing a transiently refused ancestor probes the KMS so forks
    /// recover once the KMS answers again; and shredded cells are refused both locally (`forget`)
    /// and remotely (`head.shredded` in `finish_fork`).
    #[test]
    fn inheriting_recovers_via_kms_probe_and_refuses_shredded_cells() {
        let (_dir, counted, kms) = kms();
        let bucket = Direct(SimBucket::new());
        let tenant2 = TEST_CELL.tenant + 1;
        counted.inner().create(tenant2).unwrap();
        block_on(lifecycle::create(&bucket, TEST_CELL, 1)).unwrap();
        let (held, keys) = taken(&bucket, &kms, TEST_CELL, 5, None);
        let source = block_on(ring(&bucket, &keys, TEST_CELL, &held.head, true)).unwrap();

        // Cross-tenant cell in tenant 2 that inherits TEST_CELL's keys (e.g. from a shared
        // version): not owned by tenant 1, so a transient revocation of tenant 1 leaves tenant 2's
        // ring live while setting `kms.refuses(TEST_CELL)`.
        let cross_cell = CellId { tenant: tenant2, id: 89 };
        let cross_child = crate::layout::Child { cell: cross_cell, owner: 2 };
        let mut cross_inherited = block_on(inheriting(&kms, &source, cross_child)).unwrap();
        let given = cross_inherited.spend().unwrap();
        let mut cross_head = Head::of(
            crate::record::Made::Clone(crate::layout::Origin {
                parent: TEST_CELL,
                at: 0,
                epoch: 1,
            }),
            2,
        );
        cross_head.keks.extend(given.kek);
        let (deks, inherited) = given.deks.unwrap();
        cross_head.deks = deks;
        cross_head.inherited = inherited;
        cross_inherited.left(&cross_head.keks);
        cross_inherited.made();
        let cross_keys = CellKeys::of(cross_cell, &cross_head, kms.clone());
        let cross_source =
            block_on(ring(&bucket, &cross_keys, cross_cell, &cross_head, true)).unwrap();

        // Simulate a transient KMS refusal for tenant 1 (key temporarily revoked, heard by a KMS
        // call via `revoked_at`, then restored): tenant 1's own ring is revoked and zeroized
        // immediately (board 15096), while after unrevoke BOTH a same-tenant kept-version caller
        // (`inheriting_from_bucket`, review 272 #1522) AND a cross-tenant ring (`inheriting`,
        // TASK-606 / board 2608) recover cleanly.
        counted.inner().revoke(TEST_CELL.tenant).unwrap();
        assert!(block_on(kms.new_kek(TEST_CELL)).is_err());
        assert!(kms.refuses(TEST_CELL).is_some());
        assert!(source.is_revoked(), "revoked_at must revoke tenant 1's own ring (board 15096)");
        assert!(source.is_kms_revoked(), "transient KMS refusal must mark Revocation::Kms");
        assert!(!cross_source.is_revoked(), "tenant 2's ring is not owned by tenant 1");
        // While still revoked, reacquiring from the bucket must also fail.
        let same_child =
            crate::layout::Child { cell: CellId { tenant: TEST_CELL.tenant, id: 88 }, owner: 1 };
        assert!(
            block_on(inheriting_from_bucket(&bucket, &kms, &source, same_child)).is_err(),
            "kept-version fork must stay refused while KMS is revoked"
        );
        counted.inner().unrevoke(TEST_CELL.tenant).unwrap();
        // Same-tenant kept-version recovery reacquires fresh keys from `TEST_CELL`'s head.
        let (_, source) = block_on(inheriting_from_bucket(&bucket, &kms, &source, same_child))
            .expect("same-tenant kept-version fork must recover after KMS is restored");
        assert!(!source.is_revoked());
        assert_eq!(kms.refuses(TEST_CELL), None);
        // Cross-tenant fork also succeeds after recovery.
        let child = crate::layout::Child { cell: CellId { tenant: tenant2, id: 90 }, owner: 2 };
        let forked = block_on(inheriting(&kms, &cross_source, child)).map(drop);
        assert!(forked.is_ok(), "cross-tenant fork must succeed after recovery: {forked:?}");

        // Shred the cell in the bucket: a remote host whose ring was not forgotten yet still gets
        // refused by `lifecycle::fork_version_keyed` checking `head.shredded` (TASK-545 / board
        // 2486).
        let version_origin = crate::layout::Origin { parent: TEST_CELL, at: 0, epoch: 1 };
        let stale_source = source.clone();
        assert_eq!(block_on(shred(&bucket, TEST_CELL)).unwrap(), 1);
        let remote_child = CellId { tenant: TEST_CELL.tenant, id: 91 };
        let parents = Parents::Held(&stale_source);
        let remote_refused = block_on(lifecycle::fork_version_keyed(
            &bucket,
            remote_child,
            0,
            version_origin,
            (1, None),
            parents,
        ));
        assert!(
            matches!(&remote_refused, Err(Error::Kms(msg)) if msg.contains("shredded")),
            "expected shredded refusal on remote fork, got {remote_refused:?}"
        );

        // And once forgotten locally, `inheriting` refuses immediately without making a child KEK.
        kms.forget(Scope::Cell(TEST_CELL), "shredded");
        let local_child =
            crate::layout::Child { cell: CellId { tenant: TEST_CELL.tenant, id: 92 }, owner: 1 };
        let local_refused = block_on(inheriting(&kms, &source, local_child)).map(drop);
        assert!(matches!(local_refused, Err(Error::Kms(_))), "{local_refused:?}");

        // Destroy the tenant KEK: probing fails and `inheriting` refuses.
        counted.inner().destroy(TEST_CELL.tenant).unwrap();
        let other_cell = CellId { tenant: TEST_CELL.tenant, id: 93 };
        block_on(lifecycle::create(&bucket, other_cell, 1)).unwrap();
        kms.revoked(TEST_CELL.tenant, "destroyed");
        let destroyed_refused = block_on(inheriting(&kms, &source, local_child)).map(drop);
        assert!(matches!(destroyed_refused, Err(Error::Kms(_))), "{destroyed_refused:?}");
    }

    /// board 5396, board 2484 (TASK-544), board 2550 (TASK-577), & board 11715: a failed or
    /// abandoned fork never returns its KEK to the tenant's pool (neither before nor after writing
    /// a `Made::Forking` head), a cross-tenant fork of an unshared version writes no child head,
    /// and abandoning a `Made::Forking` head clears its DEKs and inherited DEKs.
    #[test]
    fn spent_fork_kek_is_never_returned_to_the_pool_and_abandoned_fork_clears_deks() {
        let (_dir, counted, kms) = kms();
        let bucket = Direct(SimBucket::new());
        block_on(lifecycle::create(&bucket, TEST_CELL, 1)).unwrap();
        let (held, keys) = taken(&bucket, &kms, TEST_CELL, 5, None);
        let source = block_on(ring(&bucket, &keys, TEST_CELL, &held.head, true)).unwrap();
        let origin = crate::layout::Origin { parent: TEST_CELL, at: 0, epoch: 1 };

        // 1. Cross-tenant fork of an unshared version: pre-check refuses before creating a head,
        // and dropping `Inheriting` simply drops the unused KEK without returning it to the pool.
        let unshared_child = CellId { tenant: TEST_CELL.tenant + 1, id: 101 };
        counted.inner().create(unshared_child.tenant).unwrap();
        let mut cross = block_on(inheriting(
            &kms,
            &source,
            crate::layout::Child { cell: unshared_child, owner: 1 },
        ))
        .unwrap();
        let cross_kek_wrapped = cross.kek.1.wrapped.clone();
        let err = block_on(lifecycle::fork_version_keyed(
            &bucket,
            unshared_child,
            42,
            origin,
            (1, Some(&mut cross)),
            Parents::Held(&source),
        ));
        assert_eq!(err, Err(Error::Deleted));
        assert_eq!(
            block_on(head::get(&bucket, unshared_child)).unwrap(),
            None,
            "refused cross-tenant fork must write no child head"
        );
        drop(cross);
        assert_eq!(kms.in_pool(unshared_child.tenant), 0);
        let next_wrapped =
            block_on(kms.new_kek(CellId { tenant: unshared_child.tenant, id: 102 })).unwrap().1;
        assert_ne!(next_wrapped, cross_kek_wrapped);

        // 2. Same-tenant fork whose version is missing: `Start::Create` writes a `Made::Forking`
        // head holding the child's KEK, then `finish_fork` returns `Err(Error::Deleted)`. Dropping
        // `Inheriting` must NOT return that spent KEK to tenant 1's pool.
        let child_a = CellId { tenant: TEST_CELL.tenant, id: 103 };
        let mut forking =
            block_on(inheriting(&kms, &source, crate::layout::Child { cell: child_a, owner: 1 }))
                .unwrap();
        let spent_wrapped = forking.kek.1.wrapped.clone();
        let err = block_on(lifecycle::fork_version_keyed(
            &bucket,
            child_a,
            99,
            origin,
            (1, Some(&mut forking)),
            Parents::Held(&source),
        ));
        assert_eq!(err, Err(Error::Deleted));
        let written_head = block_on(head::get(&bucket, child_a)).unwrap().unwrap();
        assert_eq!(written_head.keks[0].wrapped, spent_wrapped);
        drop(forking);
        // Next KEK allocated for the same tenant must NOT be `spent_wrapped`!
        for next_id in 104..110 {
            let next_wrapped =
                block_on(kms.new_kek(CellId { tenant: TEST_CELL.tenant, id: next_id })).unwrap().1;
            assert_ne!(
                next_wrapped, spent_wrapped,
                "spent KEK from a written Forking head must never be handed out to another cell"
            );
        }

        // 3. Ending/abandoning that `Made::Forking` head clears its `deks` and `inherited` fields
        // so no parent DEKs persist in a dead `Forking` head (TASK-544, board 2484).
        assert!(!written_head.deks.is_empty());
        let abandoned = block_on(lifecycle::abandon(&bucket, child_a)).unwrap();
        assert!(abandoned.deleted());
        assert!(abandoned.deks.is_empty(), "abandoned Forking head must keep no DEKs");
        assert!(
            abandoned.inherited.is_empty(),
            "abandoned Forking head must keep no inherited DEKs"
        );
    }

    /// A KMS answering as `inner` does, its first unwrap's answer, once had, held back until
    /// `release` fires, `entered` firing as it is held: an unwrap in flight while the test acts.
    struct Gated {
        inner: kms::Shared,
        entered: Mutex<Option<futures::channel::oneshot::Sender<()>>>,
        release: Mutex<Option<futures::channel::oneshot::Receiver<()>>>,
    }

    impl kms::Kms for Gated {
        async fn wrap(&self, tenant: u64, key: &Secret) -> Result<Wrapped, kms::Error> {
            self.inner.wrap_dyn(tenant, key).await
        }

        async fn unwrap(&self, tenant: u64, wrapped: &Wrapped) -> Result<Secret, kms::Error> {
            let answer = self.inner.unwrap_dyn(tenant, wrapped).await;
            let entered = self.entered.lock().unwrap().take();
            if let Some(entered) = entered {
                entered.send(()).unwrap();
                let release = self.release.lock().unwrap().take().unwrap();
                release.await.unwrap();
            }
            answer
        }
    }

    /// A host told to forget a tenant's keys (`ForgetTenantKeys`, a tenant shredded) while one of
    /// its cells opens, the unwrap of its KEK in flight: `CachingKms::forget` drops the takings and
    /// revokes the rings registered then, and the open goes on with the KEK the KMS answered before,
    /// its ring made and registered after the forget, unrevoked, every DEK of the cell held, as
    /// `HostRing::hold` would give the host's fetchers. A forget scoped to the cell is caught there
    /// (`ring`'s `is_shredded`), a tenant's not. Refused as the host refuses the tenant now.
    #[test]
    fn opens_in_flight_as_their_tenant_is_forgotten_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let local = LocalKms::open(dir.path().join("kms")).unwrap();
        local.create(TEST_CELL.tenant).unwrap();
        let local: kms::Shared = Arc::new(local);
        let bucket = Direct(SimBucket::new());
        block_on(lifecycle::create(&bucket, TEST_CELL, 1)).unwrap();
        taken(&bucket, &CachingKms::new(local.clone()), TEST_CELL, 5, None);
        let head = block_on(head::get(&bucket, TEST_CELL)).unwrap().unwrap();
        let (entered, held) = futures::channel::oneshot::channel();
        let (release, released) = futures::channel::oneshot::channel();
        let gated = Gated {
            inner: local,
            entered: Mutex::new(Some(entered)),
            release: Mutex::new(Some(released)),
        };
        let host = Host::new(CachingKms::new(Arc::new(gated)), HostRing::new());
        let keys = CellKeys::of(TEST_CELL, &head, host.kms.clone());
        let opening = ring(&bucket, &keys, TEST_CELL, &head, true);
        let forgetting = async {
            held.await.unwrap();
            host.forget(Scope::Tenant(TEST_CELL.tenant), "tenant 1: revoked");
            release.send(()).unwrap();
        };
        let (opened, ()) = block_on(futures::future::join(opening, forgetting));
        let refused = Error::Kms("tenant 1: revoked".into());
        assert_eq!(host.kms.refuses(TEST_CELL), Some(refused.clone()));
        assert_eq!(opened.map(|ring| ring.cells()), Err(refused));
    }

    /// A KMS answering as `inner` does, but for its wraps once `failing` is set: the first refused
    /// as the tenant's KEK revoked, each after failing as a KMS out of reach does.
    struct RevokedThenOut {
        inner: LocalKms,
        failing: std::sync::atomic::AtomicBool,
        failed: AtomicU64,
    }

    impl kms::Kms for RevokedThenOut {
        async fn wrap(&self, tenant: u64, key: &Secret) -> Result<Wrapped, kms::Error> {
            if !self.failing.load(Ordering::SeqCst) {
                return kms::Kms::wrap(&self.inner, tenant, key).await;
            }
            match self.failed.fetch_add(1, Ordering::SeqCst) {
                0 => Err(kms::Error::Revoked { tenant }),
                _ => Err(kms::Error::Io { tenant, source: std::io::Error::other("out of reach") }),
            }
        }

        async fn unwrap(&self, tenant: u64, wrapped: &Wrapped) -> Result<Secret, kms::Error> {
            kms::Kms::unwrap(&self.inner, tenant, wrapped).await
        }
    }

    /// A refill of a tenant's pool hearing the KMS say its KEK is revoked drops the pool and refuses
    /// the tenant (`CachingKms::fill`'s contract), whatever its batch's other wraps answered. `fill`
    /// keeps only the last wrap's error: a batch whose revocation is followed by a failure of the
    /// KMS (a throttle, a timeout) logs the failure and drops the revocation, the pool kept, cells
    /// made from it and forks inheriting the tenant's keys as before.
    #[test]
    fn refills_hearing_a_revocation_amid_failures_drop_the_pool() {
        let dir = tempfile::tempdir().unwrap();
        let inner = LocalKms::open(dir.path().join("kms")).unwrap();
        inner.create(TEST_CELL.tenant).unwrap();
        let scripted = Arc::new(RevokedThenOut {
            inner,
            failing: std::sync::atomic::AtomicBool::new(false),
            failed: AtomicU64::new(0),
        });
        let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let pooling = Pooling { low: 2, batch: 2, handle: runtime.handle().clone() };
        let shared: kms::Shared = scripted.clone();
        let kms = CachingKms::pooled(shared, pooling);
        let tenant = TEST_CELL.tenant;
        runtime.block_on(kms.new_kek(TEST_CELL)).unwrap();
        runtime.block_on(kms.filled(tenant));
        assert_eq!(kms.in_pool(tenant), 2);
        scripted.failing.store(true, Ordering::SeqCst);
        // From the pool, which it leaves under its low mark: the refill hears the revocation, then
        // a failure.
        runtime.block_on(kms.new_kek(CellId { tenant, id: 2 })).unwrap();
        runtime.block_on(kms.filled(tenant));
        assert_eq!(scripted.failed.load(Ordering::SeqCst), 2);
        let revoked = Error::Kms("tenant 1: its KEK is revoked".into());
        assert_eq!((kms.refuses(TEST_CELL), kms.in_pool(tenant)), (Some(revoked), 0));
    }

    /// KMS-reported tenant revocation (`CachingKms::revoked_at`) neither revokes registered `Ring`s
    /// in place nor fails concurrent in-flight `keys::ring()` opens (which only check `told_epoch`,
    /// ignoring `by_epochs`), leaving active DEKs live even when an `on_revoked` callback is wired.
    #[test]
    fn kms_reported_revocation_revokes_registered_rings_and_refuses_in_flight_opens() {
        let dir = tempfile::tempdir().unwrap();
        let local = Arc::new(LocalKms::open(dir.path().join("kms")).unwrap());
        let tenant = TEST_CELL.tenant;
        local.create(tenant).unwrap();
        let local_shared: kms::Shared = local.clone();
        let bucket = Direct(SimBucket::new());

        let cell1 = TEST_CELL;
        let cell2 = CellId { tenant, id: 2 };
        let cell3 = CellId { tenant, id: 3 };
        for cell in [cell1, cell2] {
            block_on(lifecycle::create(&bucket, cell, 1)).unwrap();
        }
        // Take cell2 on another host so opening cell2 on `host` must call `unwrap` (hitting `Gated`).
        taken(&bucket, &CachingKms::new(local_shared.clone()), cell2, 5, None);
        let head2 = block_on(head::get(&bucket, cell2)).unwrap().unwrap();

        let (entered, held) = futures::channel::oneshot::channel();
        let (release, released) = futures::channel::oneshot::channel();
        let gated = Gated {
            inner: local_shared,
            entered: Mutex::new(Some(entered)),
            release: Mutex::new(Some(released)),
        };
        let host = Host::new(CachingKms::new(Arc::new(gated)), HostRing::new());
        // Mirror cladefsd's `on_kms_revoked_on`: forget the tenant's rings in `HostRing`.
        let host_ring = host.ring.clone();
        host.kms.set_on_revoked(Arc::new(move |revoked_tenant, _buckets, _why| {
            host_ring.forget_where(|cell| cell.tenant == revoked_tenant);
        }));

        // Take cell1 on `host` (uses wrap, caches taking KEK) and open an already-live ring.
        let (held1, keys1) = taken(&bucket, &host.kms, cell1, 6, None);
        let existing_ring = block_on(ring(&bucket, &keys1, cell1, &held1.head, true)).unwrap();
        let existing_key_id = existing_ring.try_encrypting().unwrap().1;
        assert!(existing_ring.of(cell1.id).dek(existing_key_id).is_some());

        // Start opening cell2 in flight; while its unwrap is paused in `Gated`, revoke the tenant
        // in the KMS and trigger `revoked_at` via a `new_kek` call for cell3.
        let keys2 = CellKeys::of(cell2, &head2, host.kms.clone());
        let opening = ring(&bucket, &keys2, cell2, &head2, true);
        let revoking = async {
            held.await.unwrap();
            local.revoke(tenant).unwrap();
            let err = host.kms.new_kek(cell3).await.unwrap_err();
            assert!(matches!(err, Error::Kms(_)), "expected KMS revocation, got {err:?}");
            release.send(()).unwrap();
        };
        let (opened, ()) = block_on(futures::future::join(opening, revoking));
        let existing_revoked = existing_ring.is_revoked();
        let existing_dek_cleared = existing_ring.of(cell1.id).dek(existing_key_id).is_none();
        let opened_summary = opened.as_ref().map(|r| (r.cells(), r.is_revoked()));

        assert!(
            existing_revoked && existing_dek_cleared && matches!(opened, Err(Error::Kms(_))),
            "expected existing ring revoked with DEKs cleared and in-flight open refused; \
             observed existing_revoked={existing_revoked}, \
             existing_dek_cleared={existing_dek_cleared}, opened={opened_summary:?}"
        );
    }

    /// Review 261 finding 1432: dropping the last future awaiting an in-flight KMS unwrap removes
    /// its `TakingEntry::InFlight` from `CachingKms.takings` instead of retaining it on the host.
    #[test]
    fn cancelled_kms_unwrap_removes_inflight_taking_entry() {
        use futures::future::FutureExt as _;

        struct PendingKms {
            inner: kms::Shared,
            entered: Mutex<Option<futures::channel::oneshot::Sender<()>>>,
        }

        impl kms::Kms for PendingKms {
            async fn wrap(&self, tenant: u64, key: &Secret) -> Result<Wrapped, kms::Error> {
                self.inner.wrap_dyn(tenant, key).await
            }

            async fn unwrap(&self, _tenant: u64, _wrapped: &Wrapped) -> Result<Secret, kms::Error> {
                if let Some(tx) = self.entered.lock().unwrap().take() {
                    tx.send(()).unwrap();
                }
                std::future::pending().await
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let local = LocalKms::open(dir.path().join("kms")).unwrap();
        local.create(TEST_CELL.tenant).unwrap();
        let local_shared: kms::Shared = Arc::new(local);
        let bucket = Direct(SimBucket::new());
        block_on(lifecycle::create(&bucket, TEST_CELL, 1)).unwrap();
        taken(&bucket, &CachingKms::new(local_shared.clone()), TEST_CELL, 5, None);
        let head = block_on(head::get(&bucket, TEST_CELL)).unwrap().unwrap();

        let (entered_tx, entered_rx) = futures::channel::oneshot::channel();
        let kms = CachingKms::new(Arc::new(PendingKms {
            inner: local_shared,
            entered: Mutex::new(Some(entered_tx)),
        }));
        let keys = CellKeys::of(TEST_CELL, &head, kms.clone());
        let mut fut = ring(&bucket, &keys, TEST_CELL, &head, true).boxed();
        let entered = block_on(async {
            let poll = futures::future::select(&mut fut, entered_rx).await;
            matches!(poll, futures::future::Either::Right((Ok(()), _)))
        });
        assert!(entered, "unwrap must have entered InFlight");
        assert_eq!(kms.takings.lock().unwrap().entries.len(), 1);
        drop(fut);
        assert!(
            kms.takings.lock().unwrap().entries.is_empty(),
            "dropping the last waiter must remove TakingEntry::InFlight"
        );
    }

    /// Review 264 finding 1445: when two waiters share a flight that fails transiently, one
    /// observes the error and removes it, and a replacement flight starts for the exact same
    /// taking before the second waiter drops, dropping the second waiter must not evict or
    /// decrement the replacement flight.
    #[test]
    fn cancelled_kms_waiter_does_not_evict_replacement_flight() {
        use futures::future::FutureExt as _;
        use std::sync::atomic::AtomicUsize;

        struct FailThenParkKms {
            inner: kms::Shared,
            calls: AtomicUsize,
            release_first: Mutex<Option<futures::channel::oneshot::Receiver<()>>>,
            second_entered: Mutex<Option<futures::channel::oneshot::Sender<()>>>,
        }

        impl kms::Kms for FailThenParkKms {
            async fn wrap(&self, tenant: u64, key: &Secret) -> Result<Wrapped, kms::Error> {
                self.inner.wrap_dyn(tenant, key).await
            }

            async fn unwrap(&self, tenant: u64, _wrapped: &Wrapped) -> Result<Secret, kms::Error> {
                if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    let rx = self.release_first.lock().unwrap().take().unwrap();
                    rx.await.unwrap();
                    return Err(kms::Error::Io {
                        tenant,
                        source: std::io::Error::other("transient kms failure"),
                    });
                }
                if let Some(tx) = self.second_entered.lock().unwrap().take() {
                    tx.send(()).unwrap();
                }
                std::future::pending().await
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let local = LocalKms::open(dir.path().join("kms")).unwrap();
        local.create(TEST_CELL.tenant).unwrap();
        let local_shared: kms::Shared = Arc::new(local);
        let bucket = Direct(SimBucket::new());
        block_on(lifecycle::create(&bucket, TEST_CELL, 1)).unwrap();
        taken(&bucket, &CachingKms::new(local_shared.clone()), TEST_CELL, 5, None);
        let head = block_on(head::get(&bucket, TEST_CELL)).unwrap().unwrap();

        let (release_tx, release_rx) = futures::channel::oneshot::channel();
        let (second_tx, second_rx) = futures::channel::oneshot::channel();
        let kms = CachingKms::new(Arc::new(FailThenParkKms {
            inner: local_shared,
            calls: AtomicUsize::new(0),
            release_first: Mutex::new(Some(release_rx)),
            second_entered: Mutex::new(Some(second_tx)),
        }));

        let keys1 = CellKeys::of(TEST_CELL, &head, kms.clone());
        let keys2 = CellKeys::of(TEST_CELL, &head, kms.clone());
        let keys3 = CellKeys::of(TEST_CELL, &head, kms.clone());

        let mut waiter1 = ring(&bucket, &keys1, TEST_CELL, &head, true).boxed();
        let mut waiter2 = ring(&bucket, &keys2, TEST_CELL, &head, true).boxed();
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);

        // Poll both waiters so both join flight #1 (`waiters == 2`).
        assert!(waiter1.as_mut().poll(&mut cx).is_pending());
        assert!(waiter2.as_mut().poll(&mut cx).is_pending());
        {
            let takings = kms.takings.lock().unwrap();
            assert!(matches!(
                takings.entries.values().next(),
                Some(TakingEntry::InFlight { flight: 1, waiters: 2, .. })
            ));
        }

        // Release flight #1 so waiter1 observes the transient failure and removes flight #1.
        release_tx.send(()).unwrap();
        assert!(block_on(waiter1).is_err());
        assert!(kms.takings.lock().unwrap().entries.is_empty());

        // Start a replacement flight #2 for the exact same taking.
        let mut retry = ring(&bucket, &keys3, TEST_CELL, &head, true).boxed();
        let entered_second = block_on(async {
            let poll = futures::future::select(&mut retry, second_rx).await;
            matches!(poll, futures::future::Either::Right((Ok(()), _)))
        });
        assert!(entered_second, "replacement flight #2 must be in flight");

        // Drop waiter2 (still holding flight #1's InFlightGuard): must NOT touch flight #2!
        drop(waiter2);
        {
            let takings = kms.takings.lock().unwrap();
            assert!(
                matches!(
                    takings.entries.values().next(),
                    Some(TakingEntry::InFlight { flight: 2, waiters: 1, .. })
                ),
                "dropping old flight #1 waiter must leave replacement flight #2 intact"
            );
        }
        drop(retry);
        assert!(kms.takings.lock().unwrap().entries.is_empty());
    }

    /// Review 266 finding 1452: when two waiters share a revoking KMS failure, the first applies
    /// the refusal and then KMS recovers and a replacement unwrap succeeds; polling the second old
    /// waiter afterward must NOT replay `revoked_at`, invoke `on_revoked` again, or evict the
    /// replacement `Done` entry.
    #[test]
    fn late_kms_waiter_does_not_replay_revocation_after_recovery() {
        use futures::future::FutureExt as _;
        use std::sync::atomic::AtomicUsize;

        struct RevokeThenRecoverKms {
            inner: kms::Shared,
            calls: AtomicUsize,
            release_first: Mutex<Option<futures::channel::oneshot::Receiver<()>>>,
        }

        impl kms::Kms for RevokeThenRecoverKms {
            async fn wrap(&self, tenant: u64, key: &Secret) -> Result<Wrapped, kms::Error> {
                self.inner.wrap_dyn(tenant, key).await
            }

            async fn unwrap(&self, tenant: u64, wrapped: &Wrapped) -> Result<Secret, kms::Error> {
                if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    let rx = self.release_first.lock().unwrap().take().unwrap();
                    rx.await.unwrap();
                    return Err(kms::Error::Revoked { tenant });
                }
                self.inner.unwrap_dyn(tenant, wrapped).await
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let local = LocalKms::open(dir.path().join("kms")).unwrap();
        local.create(TEST_CELL.tenant).unwrap();
        let local_shared: kms::Shared = Arc::new(local);
        let bucket = Direct(SimBucket::new());
        block_on(lifecycle::create(&bucket, TEST_CELL, 1)).unwrap();
        taken(&bucket, &CachingKms::new(local_shared.clone()), TEST_CELL, 5, None);
        let head = block_on(head::get(&bucket, TEST_CELL)).unwrap().unwrap();

        let (release_tx, release_rx) = futures::channel::oneshot::channel();
        let kms = CachingKms::new(Arc::new(RevokeThenRecoverKms {
            inner: local_shared,
            calls: AtomicUsize::new(0),
            release_first: Mutex::new(Some(release_rx)),
        }));
        let revocations = Arc::new(AtomicUsize::new(0));
        let revocations_cb = Arc::clone(&revocations);
        kms.set_on_revoked(Arc::new(move |_, _, _| {
            revocations_cb.fetch_add(1, Ordering::SeqCst);
        }));

        let keys1 = CellKeys::of(TEST_CELL, &head, kms.clone());
        let keys2 = CellKeys::of(TEST_CELL, &head, kms.clone());
        let keys3 = CellKeys::of(TEST_CELL, &head, kms.clone());

        let mut waiter1 = ring(&bucket, &keys1, TEST_CELL, &head, true).boxed();
        let mut waiter2 = ring(&bucket, &keys2, TEST_CELL, &head, true).boxed();
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);

        assert!(waiter1.as_mut().poll(&mut cx).is_pending());
        assert!(waiter2.as_mut().poll(&mut cx).is_pending());

        // Release flight #1 so waiter1 handles the revocation once.
        release_tx.send(()).unwrap();
        assert!(block_on(waiter1).is_err());
        assert_eq!(revocations.load(Ordering::SeqCst), 1);
        assert!(kms.refuses(TEST_CELL).is_some());

        // KMS recovers and a replacement unwrap succeeds, clearing the refusal and caching Done.
        let recovered = block_on(ring(&bucket, &keys3, TEST_CELL, &head, true)).unwrap();
        assert!(kms.refuses(TEST_CELL).is_none());
        assert!(matches!(
            kms.takings.lock().unwrap().entries.values().next(),
            Some(TakingEntry::Done { .. })
        ));

        // Now poll the late waiter2 to completion: it receives its error, must NOT replay
        // revocation, must NOT bump revocations past 1, and must leave Done intact.
        assert!(block_on(waiter2).is_err());
        assert_eq!(revocations.load(Ordering::SeqCst), 1, "late waiter must not replay revocation");
        assert!(
            kms.refuses(TEST_CELL).is_none(),
            "late waiter must not re-refuse recovered tenant"
        );
        assert!(
            matches!(
                kms.takings.lock().unwrap().entries.values().next(),
                Some(TakingEntry::Done { .. })
            ),
            "late waiter must not evict replacement Done entry"
        );
        drop(recovered);
    }

    /// Review 267 finding 1467: when two different takings request the same KEK generation and
    /// taking #2 displaces taking #1's slot in `takings` (remaining pending or cancelled), taking
    /// #1 returning `Revoked` must still record the tenant refusal and invoke `on_revoked`.
    #[test]
    fn displaced_kms_unwrap_still_records_revocation() {
        use futures::future::FutureExt as _;
        use std::sync::atomic::AtomicUsize;

        struct RevokeFirstParkSecond {
            inner: kms::Shared,
            calls: AtomicUsize,
            release_first: Mutex<Option<futures::channel::oneshot::Receiver<()>>>,
        }

        impl kms::Kms for RevokeFirstParkSecond {
            async fn wrap(&self, tenant: u64, key: &Secret) -> Result<Wrapped, kms::Error> {
                self.inner.wrap_dyn(tenant, key).await
            }

            async fn unwrap(&self, tenant: u64, _wrapped: &Wrapped) -> Result<Secret, kms::Error> {
                if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    let rx = self.release_first.lock().unwrap().take().unwrap();
                    rx.await.unwrap();
                    return Err(kms::Error::Revoked { tenant });
                }
                std::future::pending().await
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let local = LocalKms::open(dir.path().join("kms")).unwrap();
        local.create(TEST_CELL.tenant).unwrap();
        let local_shared: kms::Shared = Arc::new(local);
        let bucket = Direct(SimBucket::new());
        block_on(lifecycle::create(&bucket, TEST_CELL, 1)).unwrap();
        taken(&bucket, &CachingKms::new(local_shared.clone()), TEST_CELL, 5, None);
        let head1 = block_on(head::get(&bucket, TEST_CELL)).unwrap().unwrap();
        let mut head2 = head1.clone();
        head2.epoch += 1;
        head2.holder += 1;

        let (release_tx, release_rx) = futures::channel::oneshot::channel();
        let kms = CachingKms::new(Arc::new(RevokeFirstParkSecond {
            inner: local_shared,
            calls: AtomicUsize::new(0),
            release_first: Mutex::new(Some(release_rx)),
        }));
        let revocations = Arc::new(AtomicUsize::new(0));
        let revocations_cb = Arc::clone(&revocations);
        kms.set_on_revoked(Arc::new(move |_, _, _| {
            revocations_cb.fetch_add(1, Ordering::SeqCst);
        }));

        let keys1 = CellKeys::of(TEST_CELL, &head1, kms.clone());
        let keys2 = CellKeys::of(TEST_CELL, &head2, kms.clone());
        let mut taking1 = ring(&bucket, &keys1, TEST_CELL, &head1, true).boxed();
        let mut taking2 = ring(&bucket, &keys2, TEST_CELL, &head2, true).boxed();
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);

        // Start taking #1, then displace its slot with taking #2 (different taking).
        assert!(taking1.as_mut().poll(&mut cx).is_pending());
        assert!(taking2.as_mut().poll(&mut cx).is_pending());
        drop(taking2);

        // Now taking #1 fails with Revoked: must still record refusal and invoke on_revoked!
        release_tx.send(()).unwrap();
        assert!(block_on(taking1).is_err());
        assert_eq!(revocations.load(Ordering::SeqCst), 1, "displaced revocation must run callback");
        assert!(
            kms.refuses(TEST_CELL).is_some(),
            "displaced revocation must record tenant refusal on host"
        );
    }

    /// Board 7078: transitioning a `Pending` cell KEK to `Done(Weak)` in `CachingKms::kek` must
    /// prune dead `Done(Weak)` entries from previously closed cells so stale 24-byte
    /// `ArcInner<Secret>` allocations do not linger across open/close rounds.
    #[test]
    fn pending_kek_transition_prunes_dead_done_entries() {
        let dir = tempfile::tempdir().unwrap();
        let local = LocalKms::open(dir.path().join("kms")).unwrap();
        local.create(TEST_CELL.tenant).unwrap();
        let kms = CachingKms::new(Arc::new(local));
        let bucket = Direct(SimBucket::new());

        let base = TEST_CELL;
        let child = CellId { tenant: TEST_CELL.tenant, id: TEST_CELL.id + 1 };
        block_on(lifecycle::create(&bucket, base, 1)).unwrap();

        // Take `base` so its taking entry is `Done(Weak)`, register a `Pending` KEK for `child`
        // (as `CachingKms::made` does on fork), then drop `base` so `base` becomes a dead
        // `Done(Weak)`.
        let (base_held, base_keys) = taken(&bucket, &kms, base, 5, None);
        let base_ring = block_on(ring(&bucket, &base_keys, base, &base_held.head, true)).unwrap();
        kms.takings.lock().unwrap().insert_pending((child, 1), Arc::new(Secret::random()));
        drop((base_ring, base_keys, base_held));
        {
            let takings = kms.takings.lock().unwrap();
            assert!(matches!(takings.entries.get(&(base, 1)), Some(TakingEntry::Done { .. })));
            assert!(matches!(takings.entries.get(&(child, 1)), Some(TakingEntry::Pending { .. })));
        }

        // Open `child`: transitioning `child` from `Pending -> Done` must prune `base`'s dead
        // `Done(Weak)` entry immediately.
        let child_secret = block_on(kms.kek(child, (&[], (1, 6)), 1)).unwrap();
        {
            let takings = kms.takings.lock().unwrap();
            assert!(
                !takings.entries.contains_key(&(base, 1)),
                "dead Done(Weak) for closed base must be pruned on Pending -> Done transition"
            );
            assert!(matches!(takings.entries.get(&(child, 1)), Some(TakingEntry::Done { .. })));
        }
        drop(child_secret);
    }

    /// Board 16260 (review 652 #4082): `add_generation` and `rotate` must return a defined
    /// generation-exhausted error instead of overflowing when the cell head already holds
    /// generation `u32::MAX`.
    #[test]
    fn dek_and_kek_rotation_return_exhausted_error_at_u32_max() {
        let dir = tempfile::tempdir().unwrap();
        let local = LocalKms::open(dir.path().join("kms")).unwrap();
        local.create(TEST_CELL.tenant).unwrap();
        let kms = CachingKms::new(Arc::new(local));
        let bucket = Direct(SimBucket::new());

        block_on(lifecycle::create(&bucket, TEST_CELL, 1)).unwrap();
        let (held, keys) = taken(&bucket, &kms, TEST_CELL, 5, None);
        let max_dek = block_on(keys.new_dek(u32::MAX)).unwrap();
        block_on(lifecycle::change(&bucket, TEST_CELL, Start::Read, |found| {
            let mut found = found.ok_or(Error::NoCell)?;
            found.deks.push(max_dek.clone());
            Ok(Step::Write(found, ()))
        }))
        .unwrap();

        let dek_err = block_on(add_generation(&bucket, &keys, TEST_CELL)).unwrap_err();
        assert!(
            matches!(dek_err, Error::Corrupt(ref msg) if msg.contains("DEK generations exhausted")),
            "expected DEK exhaustion error, got {dek_err:?}"
        );

        let max_kek = Kek { generation: u32::MAX, wrapped: held.head.keks[0].wrapped.clone() };
        block_on(lifecycle::change(&bucket, TEST_CELL, Start::Read, |found| {
            let mut found = found.ok_or(Error::NoCell)?;
            found.keks.push(max_kek.clone());
            Ok(Step::Write(found, ()))
        }))
        .unwrap();

        let kek_err = block_on(rotate(&bucket, &kms, TEST_CELL)).unwrap_err();
        assert!(
            matches!(kek_err, Error::Corrupt(ref msg) if msg.contains("KEK generations exhausted")),
            "expected KEK exhaustion error, got {kek_err:?}"
        );
    }
}
