// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs's own: cells kept in object storage (backlog doc-7, TASK-28).
//!
//! A cell is a VM's filesystem: extents its guest wrote, in segments whose footers say what
//! each commit did, with checkpoints of its index. A writer holds the cell's head; its segments,
//! created only where none is, are numbered without gaps, and each names the one it follows, so a
//! writer taken over can add nothing to the cell once the next one's first segment, its fence,
//! is in it. Forks
//! record where they were made, and inherit the parent's extents without copying them. The
//! collector, alone, deletes: what no live cell can reach. It compacts nothing and holds no key:
//! writers relocate what their cells keep (doc-27).
//!
//! The object store is anything with conditional writes ([`Bucket`]): S3 and GCS through the
//! `object_store` crate ([`object_bucket::ObjectBucket`]) over cladefs's HTTP client ([`client`]),
//! a directory of the host's ([`local`]), and in tests a simulation that delays, reorders and fails
//! requests.

// Every unsafe block says why it is sound, other threads included (TASK-444.4).
#![deny(clippy::undocumented_unsafe_blocks)]

/// cladefs: a step of the protocol, which the failpoint of its name fails (the `fail` crate's,
/// TASK-44.10): the function it is in returns an error there, or whatever a test set the failpoint
/// to do happens. Nothing without the crate's `failpoints` feature, which `cladefs/failpoints`
/// turns on.
macro_rules! failpoint {
    ($name:literal) => {{
        fail::fail_point!($name, |_| Err($crate::Error::Read(format!("failpoint {}", $name))));
        #[cfg(all(
            feature = "full",
            rewind_cov,
            target_os = "linux",
            not(any(test, feature = "testing"))
        ))]
        if $crate::buggify::fires_named($name, 0.10) {
            return Err($crate::Error::Read(format!("buggify failpoint {}", $name)));
        }
    }};
}

// cladefs: tests' features, which a measurement must not have: the fail crate's failpoints, whoever
// turned them on (`cladefs/failpoints`, or a dev-dependency's), each `fail_point!` of this crate's,
// local_cell's and cladefs's then looking its name up in the fail crate's registry, under its lock;
// and this crate's `testing`, whose protocol rules are a thread's, looked up at each step. A build
// without debug assertions is the release profile's, which measurements are made with; tests'
// are not (the dev and sim profiles have them). Here, as this is the lowest of the crates with
// failpoints, which every other with them depends on. A package's examples build with its
// dev-dependencies, and cladefs's own turn its failpoints on: cladefs's examples were measured with
// them, until they were cladefs-examples' (TASK-320; local_cell's audit is TASK-303).
const _: () = assert!(
    cfg!(debug_assertions) || !fail::has_failpoints(),
    "the fail crate's failpoints in a release build, which measures with them: build cladefs's \
     examples as cladefs-examples' (`-p cladefs-examples`), a package alone (`-p PACKAGE`), not across \
     the workspace, and a daemon with failpoints in the sim profile (`--profile sim`) (TASK-320)"
);
#[cfg(all(feature = "testing", not(debug_assertions)))]
compile_error!(
    "bucket_cell's `testing` in a release build, which measures with it: build the package alone \
     (`-p PACKAGE`), not across the workspace, whose dev-dependencies turn it on (TASK-320)"
);

#[cfg(feature = "full")]
pub mod any_bucket;
#[cfg(feature = "full")]
pub mod batch;
pub mod bucket;
#[cfg(feature = "full")]
pub mod bucket_kms;
#[cfg(feature = "full")]
pub mod buggify;
#[cfg(feature = "full")]
pub mod cache;
pub mod cell;
pub mod checkpoint;
#[cfg(feature = "full")]
pub mod client;
#[cfg(feature = "full")]
pub mod clock;
#[cfg(all(feature = "full", madsim))]
pub mod clouds;
pub mod collector;
#[cfg(feature = "full")]
pub mod direct;
pub mod epochs;
pub mod events;
pub mod evidence;
#[cfg(all(feature = "full", any(test, feature = "testing")))]
#[cfg(not(madsim))]
pub mod fault_proxy;
#[cfg(feature = "full")]
pub mod faults;
#[cfg(feature = "full")]
pub mod fetch;
pub mod gates;
pub mod gc_metrics;
#[cfg(feature = "full")]
pub(crate) mod gcs;
#[cfg(all(feature = "full", any(test, feature = "testing")))]
pub mod gcs_server;
#[cfg(all(test, feature = "full"))]
mod golden;
pub mod head;
#[cfg(all(test, feature = "full"))]
mod heap;
#[cfg(feature = "full")]
pub mod host;
#[cfg(feature = "full")]
pub mod host_disk;
pub mod states;
#[cfg(target_arch = "wasm32")]
use getrandom as _;
#[cfg(feature = "full")]
pub use host::Host;

pub mod identity;
#[cfg(feature = "full")]
pub mod keys;
#[cfg(all(feature = "wasm-client", not(feature = "full")))]
pub mod keys {
    //! Pure-Rust key wrapping and [`Ring`] implementation for `wasm-client` builds without OS
    //! KMS/tokio dependencies (board 15939). Wire format and key derivation match `crate::keys`
    //! identically.
    use crate::Error;
    use crate::layout::CellId;
    use extent_frame::{KeyId, Keys, Secret};
    use extent_keys::{SALT_LEN, Salt, Wrapped};
    use fprint::TypeFingerprint;
    use serde::{Deserialize, Serialize};
    use std::collections::{BTreeSet, HashMap};
    use std::sync::{Arc, RwLock};

    pub const FIRST: u32 = 1;
    const DEK_INFO: &[u8] = b"cladefs dek wrap";
    const INHERITED_INFO: &[u8] = b"cladefs inherited dek wrap";

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
    pub struct Kek {
        pub generation: u32,
        pub wrapped: Wrapped,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
    pub struct Dek {
        pub generation: u32,
        pub kek: u32,
        pub wrapped: Wrapped,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
    pub struct InheritedDek {
        pub cell: CellId,
        pub dek: Dek,
    }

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

    pub fn wrap_dek(
        (kek, kek_generation): (&Secret, u32),
        cell: CellId,
        generation: u32,
        dek: &Secret,
    ) -> Dek {
        let wrapped = wrapping_key(kek, cell, generation).wrap(dek);
        Dek { generation, kek: kek_generation, wrapped }
    }

    pub fn unwrap_dek(kek: &Secret, cell: CellId, dek: &Dek) -> Result<Secret, Error> {
        wrapping_key(kek, cell, dek.generation).unwrap(&dek.wrapped).map_err(|err| {
            Error::Corrupt(format!("cell {cell}'s DEK of generation {}: {err}", dek.generation))
        })
    }

    fn inherited_key(kek: &Secret, holder: CellId, of: CellId, generation: u32) -> Secret {
        let place = |cell: CellId| {
            [cell.tenant.to_le_bytes(), cell.id.to_le_bytes(), cell.id.to_le_bytes()].concat()
        };
        let places = [place(holder), place(of), generation.to_le_bytes().to_vec()].concat();
        kek.derive(&Salt([0; SALT_LEN]), &[INHERITED_INFO, &places])
    }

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

    pub fn unwrap_inherited(
        kek: &Secret,
        holder: CellId,
        inherited: &InheritedDek,
    ) -> Result<Secret, Error> {
        let InheritedDek { cell, dek } = inherited;
        inherited_key(kek, holder, *cell, dek.generation).unwrap(&dek.wrapped).map_err(|err| {
            Error::Corrupt(format!(
                "cell {holder}'s DEK of cell {cell}, generation {}: {err}",
                dek.generation
            ))
        })
    }

    #[derive(Debug, Default)]
    struct RingState {
        deks: HashMap<KeyId, Arc<Secret>>,
        places: HashMap<u64, CellId>,
        encrypted: BTreeSet<u64>,
        encrypting: Option<KeyId>,
        revoked: bool,
    }

    #[derive(Debug, Default)]
    pub struct Ring {
        state: RwLock<Arc<RingState>>,
    }

    pub struct RingView {
        state: Arc<RingState>,
        cell: u64,
    }

    impl Keys for RingView {
        fn dek(&self, id: KeyId) -> Option<&Secret> {
            if self.state.revoked || id.cell != self.cell {
                return None;
            }
            self.state.deks.get(&id).map(Arc::as_ref)
        }

        fn encrypted(&self) -> bool {
            // Fail closed like native `keys::RingView::encrypted`: any keyed ring refuses
            // unauthenticated frames even when an ancestor cell ID is missing from `encrypted`
            // (review 514 #3274).
            !self.state.deks.is_empty() || !self.state.encrypted.is_empty()
        }
    }

    impl Ring {
        pub fn keyless() -> Arc<Self> {
            Arc::new(Self::default())
        }

        pub fn from_deks(
            deks: Vec<(CellId, u32, Secret)>,
            mut encrypted: BTreeSet<u64>,
            encrypting: Option<KeyId>,
        ) -> Arc<Self> {
            let mut state = RingState { encrypting, ..RingState::default() };
            for (cell, generation, secret) in deks {
                encrypted.insert(cell.id);
                state.places.insert(cell.id, cell);
                state.deks.insert(KeyId { cell: cell.id, generation }, Arc::new(secret));
            }
            state.encrypted = encrypted;
            Arc::new(Self { state: RwLock::new(Arc::new(state)) })
        }

        pub fn clone_deks(&self) -> Vec<(CellId, u32, Secret)> {
            let state = self.state.read().unwrap();
            if state.revoked {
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

        pub fn is_empty(&self) -> bool {
            let state = self.state.read().unwrap();
            state.deks.is_empty() && state.encrypted.is_empty()
        }

        pub fn is_revoked(&self) -> bool {
            self.state.read().unwrap().revoked
        }

        pub fn revoke(&self) {
            let mut state = self.state.write().unwrap();
            let encrypted = state.encrypted.clone();
            let places = state.places.clone();
            *state =
                Arc::new(RingState { encrypted, places, revoked: true, ..RingState::default() });
        }

        pub fn of(&self, cell: u64) -> RingView {
            RingView { state: self.state.read().unwrap().clone(), cell }
        }

        pub fn try_encrypting(&self) -> Result<(Arc<Secret>, KeyId), Error> {
            let state = self.state.read().unwrap();
            if state.revoked {
                return Err(Error::Kms("key ring revoked".to_owned()));
            }
            let id = state
                .encrypting
                .ok_or_else(|| Error::Kms("a reader's ring encrypts nothing".to_owned()))?;
            let dek = state
                .deks
                .get(&id)
                .cloned()
                .ok_or_else(|| Error::Kms("key ring revoked".to_owned()))?;
            Ok((dek, id))
        }

        pub fn encrypting(&self) -> (Arc<Secret>, KeyId) {
            self.try_encrypting().expect("a writer's ring holds the key it encrypts under")
        }

        pub fn encrypting_as(&self, cell: u64) -> Option<(Arc<Secret>, KeyId)> {
            let state = self.state.read().unwrap();
            if state.revoked {
                return None;
            }
            let generation =
                state.deks.keys().filter(|id| id.cell == cell).map(|id| id.generation).max()?;
            let id = KeyId { cell, generation };
            Some((state.deks.get(&id)?.clone(), id))
        }

        pub fn encrypts(&self) -> bool {
            self.state.read().unwrap().encrypting.is_some()
        }
    }

    pub fn shredded(cell: CellId) -> Error {
        Error::Kms(format!("cell {cell} was shredded"))
    }
}
#[cfg(not(any(feature = "full", feature = "wasm-client")))]
pub mod keys {
    //! Minimal keyless types used by `Head`, `head`, and `recovery` in pure-Rust `keyless-gc`
    //! builds without `aws-lc` or KMS backends.
    use crate::Error;
    use crate::layout::CellId;
    use extent_frame::{KeyId, Keys, Secret};
    use extent_keys::Wrapped;
    use fprint::TypeFingerprint;
    use serde::{Deserialize, Serialize};
    use std::sync::Arc;

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
    pub struct Kek {
        pub generation: u32,
        pub wrapped: Wrapped,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
    pub struct Dek {
        pub generation: u32,
        pub kek: u32,
        pub wrapped: Wrapped,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TypeFingerprint)]
    pub struct InheritedDek {
        pub cell: CellId,
        pub dek: Dek,
    }

    #[derive(Debug, Default)]
    pub struct Ring;

    pub struct RingView;

    impl Keys for RingView {
        fn dek(&self, _id: KeyId) -> Option<&Secret> {
            None
        }
    }

    impl Ring {
        pub fn keyless() -> Arc<Self> {
            Arc::new(Self)
        }

        pub fn is_empty(&self) -> bool {
            true
        }

        pub fn is_revoked(&self) -> bool {
            false
        }

        pub fn of(&self, _cell: u64) -> RingView {
            RingView
        }
    }

    pub fn shredded(cell: CellId) -> Error {
        Error::Kms(format!("cell {cell} was shredded"))
    }
}
pub mod layout;
pub mod lifecycle;
#[cfg(feature = "full")]
pub mod local;
#[cfg(feature = "full")]
pub mod lru;
#[cfg(feature = "full")]
pub mod mirror;
#[cfg(not(feature = "full"))]
pub mod mirror {
    //! Minimal mirror trait for `Bucket::mirrors` in keyless single-bucket GC builds.
    use crate::Error;
    use crate::bucket::{BucketFuture, BucketSend, BucketSync, Refused};
    use crate::layout::CellId;

    pub trait Here: BucketSend + BucketSync {
        fn marked(&self, parent: CellId, at: u64) -> BucketFuture<'_, Result<bool, Error>>;
        fn create<'a>(
            &'a self,
            key: &'a str,
            bytes: Vec<u8>,
        ) -> BucketFuture<'a, Result<(), Refused>>;
        fn retire<'a>(&'a self, keys: &'a [&'a str]) -> BucketFuture<'a, Result<usize, Refused>>;
    }
}
pub mod object;
#[cfg(feature = "full")]
pub mod object_bucket;
pub mod objectid;
pub mod passed;
#[cfg(feature = "full")]
pub mod peer;
pub mod record;
pub mod recovery;
#[cfg(feature = "full")]
pub mod routed;
#[cfg(all(feature = "full", any(test, feature = "testing")))]
#[cfg(not(madsim))]
pub mod s3_server;
#[cfg(feature = "full")]
pub mod sweep;
#[cfg(feature = "full")]
pub mod trace;
#[cfg(feature = "full")]
pub mod waits;
#[cfg(feature = "full")]
pub mod wal;
#[cfg(feature = "full")]
pub mod writer;

#[cfg(all(feature = "full", any(test, feature = "testing")))]
pub mod testing;

#[cfg(feature = "full")]
pub use batch::{Commit, SegmentBuilder};
pub use bucket::Bucket;
/// The bytes a [`Bucket`] writes: shared, so that a write tried again holds them once.
pub use bytes::Bytes;
#[cfg(feature = "full")]
pub use fetch::read;
pub use layout::Location;
pub use recovery::{Recovered, State, recover};
#[cfg(feature = "full")]
pub use wal::{Rebased, TakenCell, Wal};
#[cfg(feature = "full")]
pub use writer::{Body, Objects, Writer};

/// Extent IDs' sequence numbers carry the epoch of the writer that minted them above this bit,
/// so that a writer never mints an ID one before it minted, even one whose upload landed after it
/// took over.
pub const EPOCH_SHIFT: u32 = 40;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Another writer took the cell over.
    #[error("another writer took the cell")]
    Fenced,
    #[error("the cell was deleted")]
    Deleted,
    /// A later placement, whose fencing token is higher, holds the cell's head: this one, cut off
    /// from it, takes it back no more (TASK-39.7).
    #[error("a later placement holds the cell")]
    Stale,
    #[error("no such cell")]
    NoCell,
    /// A fork's child has a record naming another origin: another cell has the ID the fork's
    /// guest gave it, which that cell took while the fork was made (TASK-79.82). The fork failed;
    /// its parent's cell is as sound as before.
    #[error("cell {0} has another origin")]
    IdTaken(layout::CellId),
    /// Something a cell needs is gone.
    #[error("lost: {0}")]
    Lost(String),
    #[error("corrupt: {0}")]
    Corrupt(String),
    /// cladefs: an object's data, encrypted under a DEK its reader doesn't hold (TASK-411.2): its
    /// key unwrapped by none, or revoked (TASK-411.6).
    #[error("{}", extent_frame::Error::NoKey(*.0))]
    NoKey(extent_frame::KeyId),
    /// cladefs: what a KMS refused, naming the tenant whose KEK was asked for (TASK-411.3): its KEK
    /// revoked or destroyed, none there, or the KMS failed.
    #[error("{0}")]
    Kms(String),
    /// cladefs: `cell` inherits from `from`, of another cell, whose objects are encrypted, and its
    /// record holds not `from`'s keys (TASK-411.4): it was given its own without them. A fork so
    /// is refused before anything of it is made (`keys::inheriting`).
    #[error(
        "cell {cell} inherits from cell {from}, of another cell, whose objects are \
         encrypted, and its record holds not their keys"
    )]
    Inherited { cell: layout::CellId, from: layout::CellId },
    /// The cell's record says its objects are of a format version this build doesn't read
    /// (doc-28, board 10038).
    #[error("cell {cell}: {}", formats::Refused { format: layout::FORMAT, found: *.format })]
    Format { cell: layout::CellId, format: u32 },
    /// What a writer was to upload, it could not read where it is kept: a cell's file.
    #[error("reading {0}")]
    Read(String),
    /// Another writer's commits moved the cell on from the host's write-ahead log's: the cell's
    /// last commit is neither one of the log's nor the one the log started from. Its commits were
    /// never acknowledged, and no writer puts them after another's: the cell opens only once
    /// `cladefsctl take` drops the log (doc-14, Opening a cell).
    #[error("another writer's commits moved the cell on from the write-ahead log's")]
    Diverged,
    /// cladefs: the cell is of another kind, this one: a cell has one (doc-20).
    #[error("the cell is of kind {0}")]
    OtherKind(&'static str),
    /// cladefs: another's taking raced this: it found the head's keys changed from those it made
    /// what it gives for ([`head::Given`]), another's taking giving them first, and its keys are
    /// made anew; a trusted read found its cell's take mid-way still ([`states::trusted_waiting`]);
    /// or a read of the head found takes landing between its reads of the record and its states,
    /// time after time ([`head::read`], board 16361).
    #[error("another's taking of the cell raced this")]
    Raced,
    /// cladefs: a fork of a version to a cell of another tenant's than the version's cell's, which
    /// its head doesn't say is shared ([`layout::Version::shared`], TASK-395.7), nor is the default
    /// tenant's ([`layout::DEFAULT_TENANT`]).
    #[error("cell {0}'s version is another tenant's, not shared")]
    NotShared(layout::CellId),
    /// cladefs: a reference of an ephemeral cell of a host whose incarnation, this one, was
    /// decommissioned (board 8519, [`layout::decommissioned`]): taken back, refused. The host's
    /// ephemeral cells' references are retired; it must stop forking them, and its operator
    /// start it again of a new incarnation.
    #[error("incarnation {} was decommissioned", base32_id::Short(*.0))]
    Decommissioned(u64),
    /// cladefs: a version's read evidence of a format version this build doesn't read
    /// ([`layout::FORMAT`], TASK-702.2, doc-28): its reader skips it.
    #[error("read evidence: {}", formats::Refused { format: layout::FORMAT, found: *.0 })]
    EvidenceFormat(u32),
    /// cladefs: a pass of the collector over a cell left it to another pass, as the cell's lease
    /// said ([`passed::CollectorLease`], TASK-395.5): nothing failed.
    #[error("the cell is left to another pass of the collector, which {0}")]
    Left(Left),
    /// cladefs: a request the bucket refuses for good, retried no more (board 5861): its
    /// credentials not let in, or the request itself refused.
    #[error("the bucket refuses {0}")]
    Refused(bucket::Refused),
    /// cladefs: an object in the bucket says a format version this build doesn't read
    /// ([`layout::FORMAT`], TASK-633.9, doc-28).
    #[error("the bucket: {}", formats::Refused { format: layout::FORMAT, found: *.0 })]
    BucketFormat(u32),
    /// cladefs: a requested feature requires a newer storage format version than this bucket's
    /// active ratchet gate allows (doc-28): ratchet the bucket to enable it.
    #[error(
        "bucket {family} format gate is {gated}, but this operation requires version {needed}; \
         run `cladefsctl ratchet URL` once all nodes are upgraded"
    )]
    FormatGated { family: &'static str, needed: u32, gated: u32 },
    /// cladefs: the bucket's `formats` ratchet object is corrupt, incompatible with this build, or
    /// rejected a requested ratchet update (doc-28).
    #[error(transparent)]
    Gates(#[from] formats::GateError),
    /// cladefs: a bucket to add is a bucket already, of this number ([`identity::add`],
    /// TASK-633.9).
    #[error("the bucket is bucket {0} already")]
    Formatted(u16),
    /// cladefs: buckets are added to the root bucket alone, not to this one, of this number
    /// ([`identity::add`]).
    #[error("bucket {0} is not the root bucket, which adds buckets")]
    NotRoot(u16),
    /// cladefs: every bucket number is given ([`identity::add`]).
    #[error("every bucket number is given")]
    NoNumbers,
    /// cladefs: a bucket to add whose format gates are ahead of the root's ([`identity::add`],
    /// board 16149): a daemon of a newer build booted on it before its addition, writing its own.
    #[error(
        "the bucket's format gates (storage {}, fxfs {}) are ahead of the root bucket's (storage \
         {}, fxfs {}): a daemon of a newer build used it before its addition; raise the root's \
         with `cladefsctl ratchet ROOT_URL` once every host runs that build, or add a bucket no \
         daemon used",
        ours.storage, ours.removed_fxfs, root.storage, root.removed_fxfs
    )]
    AheadOfRoot { ours: formats::Gates, root: formats::Gates },
    /// cladefs: no registry of buckets this host reads records the bucket of this number
    /// (TASK-633.3).
    #[error("no bucket {0} is recorded")]
    NoBucket(u16),
    /// cladefs: the bucket the registry records as this number's is another: of the number found
    /// in its identity, or none (TASK-633.3).
    #[error("the bucket recorded as bucket {number} is {}", match found {
        Some(found) => format!("bucket {found}, or another bucket {number}"),
        None => "no bucket".to_owned(),
    })]
    Mismatched { number: u16, found: Option<u16> },
}

/// cladefs: why a pass of the collector left its cell to another ([`Error::Left`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Left {
    /// Another pass holds the cell's lease, unexpired.
    #[error("holds it")]
    Held,
    /// Another pass over the cell ended since the pass's sweep began.
    #[error("went over it since this sweep began")]
    Swept,
    /// cladefs: the cell's record changed between the pass's reads of it, before and after its
    /// states (doc-33, rule `collector_reread`): a take, a deletion or a shred landed meanwhile,
    /// and what the pass read of its states may be a late state of a writer taken over.
    #[error("reads it once its record holds still")]
    Reread,
}

impl From<extent_frame::Corrupt> for Error {
    fn from(corrupt: extent_frame::Corrupt) -> Self {
        Self::Corrupt(corrupt.0)
    }
}

impl From<extent_frame::Error> for Error {
    fn from(error: extent_frame::Error) -> Self {
        match error {
            extent_frame::Error::Corrupt(corrupt) => corrupt.into(),
            extent_frame::Error::Format(refused) => Self::BucketFormat(refused.found),
            extent_frame::Error::NoKey(key) => Self::NoKey(key),
        }
    }
}

/// The rules doc-7's protocol relies on, each of which the simulation shows to be needed by
/// turning it off, and specs/bucket's TLA+ by its mutation removing it (doc-7, Testing).
#[derive(Clone, Copy, Debug)]
pub struct Rules {
    /// A writer acknowledges what it uploaded only by swapping the cell's head to name it, with
    /// the condition that the head is its own taking still ([`head::swap`]): written whatever is
    /// there, a writer taken over writes the head over its successor's, whose acknowledged commits
    /// it then names not (TASK-407).
    /// TLA+: `specs/bucket/mutations/NoHeadSwap.cfg`.
    pub head_swap: bool,
    /// A segment's and a checkpoint's key names its writer's epoch ([`layout::segment`],
    /// [`layout::checkpoint`]): without it, two writers' segments of one number land at one key,
    /// the later over the earlier, which a head may name (TASK-407).
    /// TLA+: `specs/bucket/mutations/NoEpochKeys.cfg`.
    pub epoch_keys: bool,
    /// The collector keeps, of a live cell's objects its head does not name, those of the head's
    /// epoch it may yet name: segments and extents of their own at or past its end, checkpoints
    /// newer than its own; it deletes the rest, of epochs no swap of whose can succeed (TASK-407).
    /// TLA+: `specs/bucket/mutations/NoCollectorEpochs.cfg`.
    pub collector_epochs: bool,
    /// A writer mints extents from its epoch's range of sequence numbers, having checked, after
    /// recovering the cell, that the head is still its taking.
    /// TLA+: `specs/bucket/mutations/NoEpochSequences.cfg`.
    pub epoch_sequences: bool,
    /// A fork's child gets its record once the segment holding the fork is acknowledged.
    /// TLA+: `specs/bucket/mutations/NoRecordsAfterAck.cfg`.
    #[cfg_attr(not(test), allow(dead_code))]
    /// The collector lists objects before it reads what cells need.
    /// TLA+: `specs/bucket/mutations/NoCandidatesFirst.cfg`.
    pub candidates_first: bool,
    /// A writer takes a cell's head only with a fencing token as high as the head's.
    /// TLA+: `specs/bucket/mutations/NoTokens.cfg`.
    pub tokens: bool,
    /// A cell is deleted only with a fencing token as high as its head's (TASK-45.1).
    /// TLA+: `specs/bucket/mutations/NoDeleteTokens.cfg`.
    pub delete_tokens: bool,
    /// A fork of a version reads its cell's head after it creates its own record: a version
    /// dropped before that fails it, its pass of the collector not having seen the child.
    /// TLA+: `specs/bucket/mutations/NoForksCheckVersions.cfg`.
    pub forks_check_versions: bool,
    /// A fork of a version's record says it is being made until that read found the version named,
    /// so that what never was made holds up no pass of the collector, whatever it names.
    /// TLA+: `specs/bucket/mutations/NoForksPending.cfg`.
    pub forks_pending: bool,
    /// The collector gives up on the forks being made of versions dropped.
    /// TLA+: `specs/bucket/mutations/NoCollectorAbandons.cfg`.
    pub collector_abandons: bool,
    /// A host's write-ahead log is put after the cell's end only if the cell's last commit is
    /// one of the log's or the one it started from: otherwise another writer's commits came after
    /// what the log holds, and it diverged (doc-14, Opening a cell).
    /// TLA+: `specs/bucket/mutations/NoWalFollows.cfg`.
    pub wal_follows: bool,
    /// cladefs: a fork of a cell to a child in another cell, a writable fork or a version's clone,
    /// has a reference under the parent's cell ([`layout::reference`]), for which that cell's
    /// passes keep the parent's state at the origin: a pass lists nothing of the child's cell, and,
    /// the parent deleted, would delete what the child inherits (TASK-395.3). TLA+:
    /// `specs/bucket/mutations/NoReferences.cfg`.
    pub references: bool,
    /// A version's clone writes its reference before it reads its cell's head (and after its own
    /// record, [`Rules::clones_record_first`]), whatever its cell, its origin's own too
    /// ([`lifecycle::fork_version`]): one that read the version named then wrote it before the
    /// version's drop, which a pass reading the version dropped read after.
    /// TLA+: `specs/bucket/mutations/NoForksReferFirst.cfg`.
    pub clones_refer_first: bool,
    /// A reference is retired, by a pass over its child's cell, only once that cell holds no live
    /// cell and no reference of its own: the child's forks inherit what it inherited, kept by its
    /// reference (TASK-395.4).
    /// TLA+: `specs/bucket/mutations/NoReferencesHeld.cfg`.
    pub references_held: bool,
    /// A pass lists its cell's references after it read the states, as it lists the records
    /// again, not with its candidates: listed then, it misses a clone's of a version a checkpoint
    /// of the version's cell dropped since (TASK-395.4).
    /// TLA+: `specs/bucket/mutations/NoReferencesRelisted.cfg`.
    pub references_relisted: bool,
    /// A pass keeps, of the parent's state at a referenced origin, what recovering it reads,
    /// not only the objects holding its extents: a child with no checkpoint of its own recovers
    /// through it (TASK-395.4).
    /// TLA+: `specs/bucket/mutations/NoForkPointsKept.cfg`.
    pub origins_kept: bool,
    /// A version's clone creates its record, saying it is being made, before its reference
    /// ([`lifecycle::fork_version`]): a reference then always has a record naming its origin, by
    /// which its child's cell's pass retires it, the clone's host dying or not; and a clone refused
    /// by a record there writes none. The other way round, a host dying between the two leaves a
    /// reference no record names, which no pass retires (TASK-395.10). TLA+:
    /// `specs/bucket/mutations/NoForksRecordFirst.cfg`.
    pub clones_record_first: bool,
    /// A reference retired, or taken back, is marked first ([`layout::retired`]), the mark kept for
    /// good under the parent's cell, and a pass over that cell deletes the references it lists
    /// marked: a writer whose read of the child's record came before, finding none, writes it
    /// after, which no record names and no recorder looks at again (TASK-395.13), or which the
    /// child's cell's passes, skipping that cell, dead and unchanged, never retire again
    /// (TASK-395.14). Its write changes the parent's cell's listing, whose next pass finds it.
    /// TLA+: `specs/bucket/mutations/NoRetirementsMarked.cfg`.
    pub retirements_marked: bool,
    /// cladefs: a pass keeps, for each version a live cell's head names, the cell's whole state
    /// at it and what recovering it reads, as for an origin (doc-18, TASK-476). Without it, as a
    /// test shows it needed, a checkpoint since covers the version's segments, which the pass
    /// deletes, and the version recovers not.
    /// TLA+: `specs/bucket/mutations/NoVersionsKept.cfg`.
    pub versions_kept: bool,
    /// cladefs: a takeover's swap of a cell's head names the versions it named
    /// ([`head::take_from`]), as it names its segments. Without it, as a test shows it needed, they
    /// are gone though no writer dropped them.
    /// TLA+: `specs/bucket/mutations/NoVersionsCarried.cfg`.
    pub versions_carried: bool,
    /// cladefs: a writer's head names a version only with the segment cutting it, as its
    /// acknowledgement names that segment ([`writer::Writer::acknowledge`]). Without it, as a test
    /// shows it needed, an acknowledgement names every version taken, those of segments it doesn't
    /// name among them, at a segment the head does not hold.
    /// TLA+: `specs/bucket/mutations/NoVersionsAcked.cfg`.
    pub versions_acked: bool,
    /// cladefs: the collector keeps large own-extents of a live cell's active fast WAL epoch
    /// (`head.fast_wal.active.epoch`) at or past `head.end`, even after a takeover bumped
    /// `head.epoch` past it, until the taker flushes the fast WAL and switches `active` (doc-29).
    /// TLA+: `specs/fast-wal/mutations/GcDeletesWalExtents.cfg`.
    pub protect_wal_epoch: bool,
    /// cladefs: a take of a cell with an active fast WAL fences each of the old epoch's segments
    /// it ends its walk at, an open one with a `Fence` record and a missing one with an empty
    /// fence tombstone, before it recovers them (`local_cell::fast_wal::fence_and_recover`,
    /// doc-29, board 14433): without it, the writer taken over appends on, its commits told
    /// durable, past what the take recovered.
    /// TLA+: `specs/fast-wal/mutations/NoFence.cfg`.
    pub wal_fences: bool,
    /// cladefs: a fast WAL writer appends only at the offset where it last left its segment,
    /// halting on a mismatch (`Bucket::append`): without it, a writer that finds its segment
    /// longer re-reads its length and appends there, past a taker's fence or tombstone.
    /// TLA+: `specs/fast-wal/mutations/NoOffsetCheck.cfg`.
    pub wal_offset_checked: bool,
    /// cladefs: a fast WAL writer begins its next segment only once its `Rolled` record on the
    /// segment before landed: without it, a taker fences the segment open, ends its walk there,
    /// and loses what the writer appends to the next.
    /// TLA+: `specs/fast-wal/mutations/NoRollBeforeNext.cfg`.
    pub wal_rolls_before_next: bool,
    /// cladefs: a take walks on past a rolled segment, a `Rolled` record's or a rolled tombstone's,
    /// to the next: without it, it ends its walk at a rolled segment and loses the next's commits.
    /// TLA+: `specs/fast-wal/mutations/NoFenceFollowsRoll.cfg`.
    pub wal_fence_follows_roll: bool,
    /// cladefs: a fast WAL writer rolls its segment before the store's limit of appends to an
    /// object, keeping room for its `Rolled` record and a taker's `Fence`: without it, a take
    /// finds a segment full, open, that it can fence never.
    /// TLA+: `specs/fast-wal/mutations/NoRollBeforeLimit.cfg`.
    pub wal_rolls_before_limit: bool,
    /// cladefs: a take's swap of a cell's head keeps `head.fast_wal.active` as it was, naming the
    /// old epoch's fast WAL, until the taker's activation replaces it ([`head::take_from`]):
    /// without it, the head forgets the fast WAL holding commits told durable, which nobody then
    /// fences or recovers.
    /// TLA+: `specs/fast-wal/mutations/ClearWalOnTake.cfg`.
    pub wal_kept_on_take: bool,
    /// cladefs: a take names its own fast WAL in the head only in the swap acknowledging what it
    /// recovered of the old one: without it, a take that stops between the two leaves a head
    /// naming the new fast WAL, the old one's commits unrecovered and forgotten.
    /// TLA+: `specs/fast-wal/mutations/ActivateBeforeFlush.cfg`.
    pub wal_activates_after_flush: bool,
    /// cladefs: a fast WAL writer appends a batch referring to large extents only once their
    /// uploads to the cold bucket landed: without it, a take recovers a commit whose extents are
    /// in no bucket.
    /// TLA+: `specs/fast-wal/mutations/WalBeforeLarge.cfg`.
    pub wal_after_large: bool,
    /// cladefs: a fast WAL writer reclaims a rolled segment only once the cold bucket's head
    /// acknowledged every commit in it: without it, a take finds commits told durable in neither.
    /// TLA+: `specs/fast-wal/mutations/DeleteWalBeforeAck.cfg`.
    pub wal_reclaims_after_ack: bool,
    /// cladefs: a sweep of superseded fast WAL segments overwrites each with a tombstone, never
    /// deleting it while its cell lives: without it, a writer taken over recreates a deleted
    /// segment by a create landing late, its commits told durable after the take.
    /// TLA+: `specs/fast-wal/mutations/SweepDeletesFence.cfg`.
    pub wal_sweep_tombstones: bool,
    /// cladefs: a fast WAL writer reclaims a rolled segment by overwriting it with a rolled
    /// tombstone, never deleting it: without it, a take finds the segment missing, fences it
    /// empty, and ends its walk before the segments after it.
    /// TLA+: `specs/fast-wal/mutations/DeleteClearsRolled.cfg`.
    pub wal_rolled_tombstones: bool,
    /// cladefs: a fast WAL writer whose fast bucket fails gives up on a batch only once the cold
    /// bucket's head acknowledged all of it: without it, a batch dropped leaves a gap, which the
    /// next batch's durability covers.
    /// TLA+: `specs/fast-wal/mutations/WalSkipsUnacked.cfg`.
    pub wal_contiguous: bool,
    /// cladefs: a host-shared fast WAL driver reclaims a rolled segment only once EVERY cell that
    /// appended to it has cold-acknowledged (or moved off the stream): without it, reclaiming after
    /// one cell acks wipes another cell's unacknowledged commits (board 16171).
    /// TLA+: `specs/shared-fast-wal/mutations/ReclaimOnSingleCellAck.cfg`.
    pub wal_shared_reclaim_all_cells: bool,
    /// cladefs: after a host-shared fast WAL stream is fenced, surviving cells on that host degrade
    /// to cold upload until their cold heads cover their old-stream commits and re-activate on the
    /// new stream: without it, a surviving cell appends to the new stream while its cold head still
    /// names the old stream, losing commits on takeover (board 16171).
    /// TLA+: `specs/shared-fast-wal/mutations/NoDegradeOnFence.cfg`.
    pub wal_shared_degrade_on_fence: bool,
    /// cladefs: the segments an acknowledgement names are fixed before its GET of the record is
    /// sent ([`writer::Writer::acknowledge`], doc-33): without it, a segment landing between the
    /// GET and its answer, after a take froze the cell, is told uploaded, and lost.
    /// TLA+: `specs/bucket/mutations/NoPrefixBeforeGet.cfg`.
    pub prefix_before_get: bool,
    /// cladefs: a reader acting on a cell's states (a fork authorising a child, a pass deleting)
    /// does so only with no take mid-way, the record's epoch the newest state's
    /// ([`layout::Head::trusted`], [`states::trusted`], doc-33): without it, a late state of the
    /// epoch taken over (a share never counted) is acted on, newer than what its taker carries.
    /// TLA+: `specs/bucket/mutations/NoStatesTrusted.cfg`.
    pub states_trusted: bool,
    /// cladefs: a trusted read reads the record again after the states, and starts again if it
    /// changed ([`states::trusted`], doc-33): without it, a take landing between the record and the
    /// states, then a late state of the epoch taken over, is read as the cell's.
    /// TLA+: `specs/bucket/mutations/NoCollectorReread.cfg`.
    pub collector_reread: bool,
    /// cladefs: a trusted read's second read of the record is sent once the listing that placed
    /// the newest state returned, beside that state's read ([`states::trusted`], doc-33, board
    /// 16633): without it, the record read again before the listing, a take landing between the
    /// two, then a late state of the epoch taken over, is read as the cell's.
    /// TLA+: `specs/bucket/mutations/NoRereadAfterListing.cfg`.
    pub reread_after_listing: bool,
    /// cladefs: a take's walk of the epoch it goes on from stops at its first segment missing
    /// ([`states::freeze`], doc-33): a segment past a gap was never acknowledged, its GET needing
    /// the gap's segment returned first. Without it, the take counts what lies past the gap.
    /// TLA+: `specs/bucket/mutations/NoContiguousPrefix.cfg`.
    pub contiguous_prefix: bool,
    /// cladefs: a state names the versions dropped whose cutting segments its `end` does not cover
    /// ([`layout::EpochState::dropped`], doc-33): without it, a taker counting those segments past
    /// `end` brings a version dropped, and told so, back from their footers.
    /// TLA+: `specs/bucket/mutations/NoDroppedNamed.cfg`.
    pub dropped_named: bool,
    /// cladefs: a trusted reader takes a live cell's progress to its newest state's end, never
    /// through segments landed past it ([`states::trusted`], doc-33): one landed there, not
    /// acknowledged, relocating an extent, would otherwise make a pass delete what the writer's
    /// state still reads.
    /// TLA+: `specs/bucket/mutations/NoCollectorToStateEnd.cfg`.
    pub collector_to_state_end: bool,
    /// cladefs: a cell made off the bucket path uploads nothing before its record is made
    /// (doc-33, Cells made off the bucket path; board 16305): without it, a host lost before the
    /// record leaves objects no record names, which a pass deletes from under a later maker.
    /// Nothing makes a cell off the bucket path yet: board 16305's local makes read it.
    /// TLA+: `specs/bucket/mutations/NoRecordBeforeUpload.cfg`.
    pub record_before_upload: bool,
    /// cladefs: nothing of a cell's is cleaned up while a take of it is mid-way, the record's epoch
    /// past the newest state's (doc-33, `statesTrusted` for the zonal sweep and the cold GC): a
    /// superseded taker's state, landed, may be the newest then, naming its own WAL and extents it
    /// copied, which the live take never adopts (`local_cell::fast_wal::sweep_superseded`). The
    /// collector's pass, which `states_trusted` stops whole mid-take, keeps the cell's extents of
    /// their own by this rule alone where that one is off (FastWal.tla's `GcCold`).
    /// TLA+: `specs/fast-wal/mutations/NoTrustedCleanup.cfg`.
    pub trusted_cleanup: bool,
    /// cladefs: a writer that opened lazily acknowledges nothing before its first state counts:
    /// its first acknowledgement's GET is sent only once that state's PUT returned, and counts it
    /// with the prefix ([`writer::Open::Lazy`], doc-33 Take step 5): without it, a lazy writer
    /// acknowledges with no state of its epoch, and a taker after it goes on from the epoch before,
    /// past the end this one froze and built on.
    /// TLA+: `specs/bucket/mutations/NoStateBeforeAck.cfg`.
    pub state_before_ack: bool,
    /// cladefs: only a taker whose host's WAL holds nothing of the cell opens lazily; one holding
    /// some (it wrote the cell before) opens eagerly, as its open acknowledges and trims that WAL's
    /// prefix the cell holds (doc-33 Take step 5): without it, a late state of the epoch before is
    /// the newest, and a taker going on from it lacks those commits, told uploaded.
    /// TLA+: `specs/bucket/mutations/NoWalAcksAfterState.cfg`.
    pub wal_acks_after_state: bool,
}

impl Rules {
    pub const ALL: Self = Self {
        head_swap: true,
        epoch_keys: true,
        collector_epochs: true,
        epoch_sequences: true,
        candidates_first: true,
        tokens: true,
        delete_tokens: true,
        forks_check_versions: true,
        forks_pending: true,
        collector_abandons: true,
        wal_follows: true,
        references: true,
        clones_refer_first: true,
        references_held: true,
        references_relisted: true,
        origins_kept: true,
        clones_record_first: true,
        retirements_marked: true,
        versions_kept: true,
        versions_carried: true,
        versions_acked: true,
        protect_wal_epoch: true,
        wal_fences: true,
        wal_offset_checked: true,
        wal_rolls_before_next: true,
        wal_fence_follows_roll: true,
        wal_rolls_before_limit: true,
        wal_kept_on_take: true,
        wal_activates_after_flush: true,
        wal_after_large: true,
        wal_reclaims_after_ack: true,
        wal_sweep_tombstones: true,
        wal_rolled_tombstones: true,
        wal_contiguous: true,
        wal_shared_reclaim_all_cells: true,
        wal_shared_degrade_on_fence: true,
        prefix_before_get: true,
        states_trusted: true,
        collector_reread: true,
        reread_after_listing: true,
        contiguous_prefix: true,
        dropped_named: true,
        collector_to_state_end: true,
        record_before_upload: true,
        trusted_cleanup: true,
        state_before_ack: true,
        wal_acks_after_state: true,
    };

    /// cladefs: turns off the rule named `name`, as its field is named: whether there is one. What a
    /// simulation's search or debugging run turns off, named in its environment (board 14493).
    #[cfg(any(test, feature = "testing"))]
    pub fn turn_off(&mut self, name: &str) -> bool {
        let rules = self;
        match name {
            "head_swap" => rules.head_swap = false,
            "epoch_keys" => rules.epoch_keys = false,
            "collector_epochs" => rules.collector_epochs = false,
            "epoch_sequences" => rules.epoch_sequences = false,
            "candidates_first" => rules.candidates_first = false,
            "tokens" => rules.tokens = false,
            "delete_tokens" => rules.delete_tokens = false,
            "forks_check_versions" => rules.forks_check_versions = false,
            "forks_pending" => rules.forks_pending = false,
            "collector_abandons" => rules.collector_abandons = false,
            "wal_follows" => rules.wal_follows = false,
            "references" => rules.references = false,
            "clones_refer_first" => rules.clones_refer_first = false,
            "references_held" => rules.references_held = false,
            "references_relisted" => rules.references_relisted = false,
            "origins_kept" => rules.origins_kept = false,
            "clones_record_first" => rules.clones_record_first = false,
            "retirements_marked" => rules.retirements_marked = false,
            "versions_kept" => rules.versions_kept = false,
            "versions_carried" => rules.versions_carried = false,
            "versions_acked" => rules.versions_acked = false,
            "protect_wal_epoch" => rules.protect_wal_epoch = false,
            "wal_fences" => rules.wal_fences = false,
            "wal_offset_checked" => rules.wal_offset_checked = false,
            "wal_rolls_before_next" => rules.wal_rolls_before_next = false,
            "wal_fence_follows_roll" => rules.wal_fence_follows_roll = false,
            "wal_rolls_before_limit" => rules.wal_rolls_before_limit = false,
            "wal_kept_on_take" => rules.wal_kept_on_take = false,
            "wal_activates_after_flush" => rules.wal_activates_after_flush = false,
            "wal_after_large" => rules.wal_after_large = false,
            "wal_reclaims_after_ack" => rules.wal_reclaims_after_ack = false,
            "wal_sweep_tombstones" => rules.wal_sweep_tombstones = false,
            "wal_rolled_tombstones" => rules.wal_rolled_tombstones = false,
            "wal_contiguous" => rules.wal_contiguous = false,
            "wal_shared_reclaim_all_cells" => rules.wal_shared_reclaim_all_cells = false,
            "wal_shared_degrade_on_fence" => rules.wal_shared_degrade_on_fence = false,
            "prefix_before_get" => rules.prefix_before_get = false,
            "states_trusted" => rules.states_trusted = false,
            "collector_reread" => rules.collector_reread = false,
            "reread_after_listing" => rules.reread_after_listing = false,
            "contiguous_prefix" => rules.contiguous_prefix = false,
            "dropped_named" => rules.dropped_named = false,
            "collector_to_state_end" => rules.collector_to_state_end = false,
            "record_before_upload" => rules.record_before_upload = false,
            "trusted_cleanup" => rules.trusted_cleanup = false,
            "state_before_ack" => rules.state_before_ack = false,
            "wal_acks_after_state" => rules.wal_acks_after_state = false,
            _ => return false,
        }
        true
    }
}

/// The rules the protocol keeps: all of them (cladefs: public, as `local_cell` keeps one too).
#[cfg(not(any(test, feature = "testing")))]
pub fn rules() -> Rules {
    Rules::ALL
}

#[cfg(any(test, feature = "testing"))]
thread_local! {
    static RULES: std::cell::Cell<Rules> = const { std::cell::Cell::new(Rules::ALL) };
}

/// The rules this thread's protocol keeps: all of them, but in tests that turn some off
/// ([`set_rules`]).
#[cfg(any(test, feature = "testing"))]
pub fn rules() -> Rules {
    RULES.with(|rules| rules.get())
}

/// Has this thread's protocol keep `rules` alone, as tests that see a rule needed do: bucket_cell's
/// own, and local_cell's simulation of the protocol (the `testing` feature).
#[cfg(any(test, feature = "testing"))]
pub fn set_rules(rules: Rules) {
    RULES.with(|cell| cell.set(rules));
}
