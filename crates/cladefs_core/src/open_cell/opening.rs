// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Opening, creating, taking, placing, and deleting [`OpenCell`]s through [`Opening`].

use super::{Arenas, CellHolding, ExtentInfo, OpenCell, VersionInfo, Whose};
use crate::cell_dir;
use crate::error::{Errno, Error, Result};
use crate::halt::{CellRwLock, Halt};
use crate::host_cell::{self, CellOf};
use crate::pages::Arena;
use crate::window_slot::WindowSlot;
use bucket_cell::cell::Kind;
use bucket_cell::layout::CellId;
use bucket_cell::trace;
use local_cell::{HostDir, LocalCell};
use std::path::Path;
use std::sync::Arc;

/// Where an opening may place data. Only default-tenant and published
/// cells may use the default arena for their own pages.
#[derive(Clone)]
pub enum ArenaChoice {
    Tenant(Arc<Arena>),
    PublicOnly,
    /// Host work without mappings or extent-cache reads.
    BypassCache,
}

impl ArenaChoice {
    /// A newly created directory cannot already be published. Reject a
    /// mismatch before allocating a cell ID or acquiring a writer's placement.
    fn check_creation(&self, of: CellOf) -> Result<(), Error> {
        let tenant = match of {
            CellOf::New(tenant) => tenant,
            CellOf::Named(cell) | CellOf::Minted(cell) | CellOf::Taken(cell) => cell.tenant,
        };
        if matches!(self, Self::PublicOnly) && tenant != host_cell::DEFAULT_TENANT {
            return Err(Errno::EACCES.into());
        }
        Ok(())
    }
}

/// cladefs: how an open cell is opened, created, or taken ([`Opening::open`], [`Opening::create`],
/// [`Opening::take`], TASK-165.9).
pub struct Opening {
    /// The host context this open cell runs on (board 10962).
    pub host: Arc<crate::Host>,
    arena: ArenaChoice,
    /// Whether a guest boots from it: of a fork of a version, what its version's read evidence
    /// predicts its guest reads is fetched ahead, and what it reads measured and recorded
    /// (`crate::evidence`, TASK-702.3).
    pub guest: bool,
    /// Whether what reads it goes around the extent cache: a device this process mounts a
    /// filesystem on, whose kernel caches what it reads (`OpenCell::read_uncached`, board 8260), so
    /// that what its version's evidence predicts is fetched into the host's part cache alone, which
    /// those reads read, never read into memory none of them reads (`crate::evidence::Ahead`, board
    /// 16958).
    pub around_cache: bool,
    /// How its uploader keeps its cell in its bucket, taking its head.
    pub keeping: local_cell::upload::Options,
}

/// Metadata-only snapshot returned by [`Opening::inspect`] for a closed cell (board 16190,
/// review 724 #4459): carries cell metadata and durability counters without exposing an
/// [`OpenCell`] or readable extent coordinates.
#[derive(Clone, Debug)]
pub struct InspectedCell {
    pub cell: CellId,
    pub kind: Option<Kind>,
    pub info: ExtentInfo,
    pub holding: CellHolding,
    pub root: Vec<u8>,
    pub versions: Vec<VersionInfo>,
    pub public: bool,
    pub committed: u64,
    pub durable: Option<local_cell::upload::InspectedDurability>,
    pub ephemeral: bool,
    pub disk_bytes: u64,
    pub disk_charged: u64,
    pub granted: u64,
}

impl Opening {
    /// As `host` opens open cells where no host's daemon serves them.
    pub fn here_on(host: Arc<crate::Host>, arena: ArenaChoice) -> Result<Self, Error> {
        let keeping = host_cell::keeping_on(&host)?;
        Ok(Self::keeping_on(host, keeping, arena))
    }

    #[cfg(not(madsim))]
    pub fn here(arena: ArenaChoice) -> Result<Self, Error> {
        Self::here_on(crate::Host::process().clone(), arena)
    }

    pub fn keeping_on(
        host: Arc<crate::Host>,
        keeping: local_cell::upload::Options,
        arena: ArenaChoice,
    ) -> Self {
        let around_cache = matches!(arena, ArenaChoice::BypassCache);
        Self { host, arena, guest: true, around_cache, keeping }
    }

    #[cfg(not(madsim))]
    pub fn keeping(keeping: local_cell::upload::Options, arena: ArenaChoice) -> Self {
        Self::keeping_on(crate::Host::process().clone(), keeping, arena)
    }

    /// Sets whether a guest boots from the open cell ([`Opening::guest`]).
    pub fn guest(mut self, guest: bool) -> Self {
        self.guest = guest;
        self
    }

    /// Opens for host work that boots no guest: nothing is fetched ahead for it, nor its reads
    /// taken for its version's evidence ([`Opening::guest`], TASK-79.17).
    pub fn for_host(self) -> Self {
        self.guest(false)
    }

    /// Opens for reads that go around the extent cache, a device's this process mounts a
    /// filesystem on ([`Opening::around_cache`]).
    pub fn reading_around_cache(mut self) -> Self {
        self.around_cache = true;
        self
    }

    /// Sets how the open cell's uploader keeps its cell in its bucket ([`Opening::keeping`]).
    pub fn with_keeping(mut self, keeping: local_cell::upload::Options) -> Self {
        self.keeping = keeping;
        self
    }

    /// Inspects metadata of the closed cell at `path` strictly read-only without taking its bucket
    /// head, mutating local disk, fencing an active writer/Fast WAL, or returning an [`OpenCell`]
    /// (board 16190, review 724 #4453–#4461).
    pub async fn inspect(self, path: impl AsRef<Path>) -> Result<InspectedCell, Error> {
        self.inspect_for_read(path).await?.ok_or_else(|| Errno::ESTALE.into())
    }

    /// As [`Self::inspect`], returning None for a take that needs recovery.
    pub async fn inspect_for_read(
        self,
        path: impl AsRef<Path>,
    ) -> Result<Option<InspectedCell>, Error> {
        let path = path.as_ref();
        let span = trace::Span::start("store.inspect");
        span.set_with(trace::STORE, || path.display().to_string());
        let inspected = async {
            let (ephemeral, busy) = host_fs::blocking_async(|| -> Result<_, Error> {
                let ephemeral = host_cell::is_ephemeral(path)?;
                let busy = host_fs::exists(path.join("migrating")).map_err(Error::new)?
                    || host_fs::exists(path.join(local_cell::PROMOTING_MARKER))
                        .map_err(Error::new)?;
                Ok((ephemeral, busy))
            })
            .await?;
            if busy {
                return Err(Errno::EBUSY.into());
            }
            if ephemeral {
                return self.inspect_opened(path, &span).await.map(Some);
            }
            let keeping = self.keeping.clone();
            let Some((meta, _)) =
                host_cell::inspect_with_bucket_on(&self.host, path, keeping).await?
            else {
                return Ok(None);
            };
            if crate::bucket::is_forgotten_on(&self.host, meta.cell) {
                return Err(Errno::EACCES.into());
            }
            let public = host_fs::blocking_async(|| -> Result<_, Error> {
                Ok(cell_dir::public_cells(path)?.contains(&meta.cell.id))
            })
            .await?;
            let cell = InspectedCell {
                cell: meta.cell,
                kind: meta.kind,
                info: ExtentInfo {
                    capacity: meta.info.capacity,
                    used: meta.info.used,
                    available: meta.info.available,
                    next_sequence: meta.info.next_sequence,
                    sequence_floor: 0,
                },
                holding: CellHolding {
                    bytes: Whose { own: meta.info.own, inherited: meta.info.inherited },
                    extents: Whose {
                        own: meta.info.own_extents,
                        inherited: meta.info.inherited_extents,
                    },
                },
                root: meta.root,
                versions: VersionInfo::list(meta.versions),
                public,
                committed: meta.committed,
                durable: meta.durability,
                ephemeral: false,
                disk_bytes: meta.disk_bytes,
                disk_charged: meta.disk_charged,
                granted: meta.granted,
            };
            span.set_cell(cell.cell);
            Ok(Some(cell))
        };
        span.run_async(inspected).await
    }

    /// The closed cell at `path` inspected by opening it, as [`Opening::inspect`] does a cell no
    /// bucket keeps, an ephemeral one, or one its bucket has no head of yet, made here: what it
    /// is, read of the open cell, which closes after.
    async fn inspect_opened(self, path: &Path, span: &trace::Span) -> Result<InspectedCell, Error> {
        let open_cell = self.open(path).await?;
        let res = (|| -> Result<InspectedCell, Error> {
            Ok(InspectedCell {
                cell: open_cell.cell(),
                kind: open_cell.kind(),
                info: open_cell.info()?,
                holding: open_cell.holding()?,
                root: open_cell.root()?,
                versions: open_cell.versions(),
                public: open_cell.is_public(),
                committed: open_cell.committed()?,
                // An unborn cell's commits in its log, uploaded once its head is made: what its
                // uploader has left (review 737 #4486).
                durable: open_cell.upload_status()?.map(|upload| {
                    local_cell::upload::InspectedDurability {
                        published: upload.taking.is_some(),
                        uploaded: upload.uploaded,
                        pending_bytes: upload.pending_bytes,
                        fsync: upload.fsync,
                        wal: upload.wal,
                    }
                }),
                ephemeral: open_cell.is_ephemeral(),
                disk_bytes: open_cell.disk_bytes(),
                disk_charged: open_cell.disk_charged(),
                granted: open_cell.granted()?.unwrap_or(0),
            })
        })();
        open_cell.close().await;
        let cell = res?;
        span.set_cell(cell.cell);
        Ok(cell)
    }

    /// Opens the cell directory at `path`, as of its last commit, as this [`Opening`] configures:
    /// its uploader takes its cell's head, with the token its placement names or `keeping`'s, and
    /// recovers it, the open cell's write-ahead log put after its end (TASK-165.9); a log another
    /// writer's commits moved past refuses (`ESTALE`) until `cladefsctl take` drops it. A tenant's
    /// (TASK-43): the pages of its own extents, and of those it inherited from other cells but
    /// public ones ([`OpenCell::make_public`]), are of `arena`, which it holds, and what reads
    /// into the extent cache for it, until they are gone (TASK-79.36); or of the default arena,
    /// without one. Those of public cells' extents, which every tenant's forks of them share, are
    /// of the default arena.
    ///
    /// cladefs: in a span of its own, `store.open` (`bucket_cell::trace`, TASK-258).
    pub async fn open(self, path: impl AsRef<Path>) -> Result<OpenCell, Error> {
        let path = path.as_ref();
        let span = trace::Span::start("store.open");
        span.set_with(trace::STORE, || path.display().to_string());
        let opened = async {
            // cladefs: an ephemeral cell's, with no uploader (doc-25, TASK-698.3); and any cell
            // given up to a live migration or mid-promotion opens here no more (TASK-698.4, board
            // 11369, board 14975). A `stat` of its marker that fails refuses the opening: a cell
            // given up opened again here, beside its target's, is two owners (board 14722).
            let (ephemeral, busy) = host_fs::blocking_async(|| -> Result<_, Error> {
                let ephemeral = host_cell::is_ephemeral(path)?;
                let busy = host_fs::exists(path.join("migrating")).map_err(Error::new)?
                    || host_fs::exists(path.join(local_cell::PROMOTING_MARKER))
                        .map_err(Error::new)?;
                Ok((ephemeral, busy))
            })
            .await?;
            if busy {
                return Err(Errno::EBUSY.into());
            }
            let cell = match ephemeral {
                true => {
                    let (local, bucket, keys, forked) =
                        host_cell::open_ephemeral_on(&self.host, path, &self.keeping).await?;
                    let assembling = OpenCell::assemble(path, (local, bucket, None), forked, self);
                    let mut opened = assembling.await?;
                    opened.keys = Some(keys);
                    opened
                }
                false => {
                    let opened = host_cell::open_on(&self.host, path, self.keeping.clone()).await?;
                    OpenCell::new(path, opened, self).await?
                }
            };
            span.set_cell(cell.cell());
            Ok(cell)
        };
        // Boxed (board 16379): an opening is a large future, which every caller's wrapper would
        // hold inline, copied frame by frame onto the stack of what polls it.
        Box::pin(span.run_async(opened)).await
    }

    /// Creates a new disk cell directory at `path`, of `capacity` bytes and the cell `of` says,
    /// opened as this [`Opening`] configures (TASK-364, doc-20).
    pub async fn create(
        self,
        path: impl AsRef<Path>,
        capacity: u64,
        of: CellOf,
    ) -> Result<OpenCell, Error> {
        self.create_kind(path, capacity, of, Kind::Disk).await
    }

    /// Creates a new cell directory at `path`, of `capacity` bytes, the cell `of` says, and `kind`
    /// (TASK-364), opened as this [`Opening`] configures, in a span of its own (`store.create`,
    /// `bucket_cell::trace`, TASK-258).
    pub async fn create_kind(
        self,
        path: impl AsRef<Path>,
        capacity: u64,
        of: CellOf,
        kind: Kind,
    ) -> Result<OpenCell, Error> {
        self.arena.check_creation(of)?;
        let path = path.as_ref();
        let creating = OpenCell::creating(path, async |span| {
            let keeping = self.keeping.clone();
            let opened =
                host_cell::create_on(&self.host, path, capacity, of, kind, keeping).await?;
            span.set_cell(opened.local.description().cell);
            OpenCell::new(path, opened, self).await
        });
        // Boxed, as an opening is (board 16379).
        Box::pin(creating).await
    }

    /// Creates a new standalone (parentless) host-local ephemeral cell directory at `path`, of
    /// `capacity` bytes, `tenant`, and `kind`, opened as this [`Opening`] configures: never
    /// uploaded, no bucket reference, no versions.
    pub async fn create_ephemeral_kind(
        self,
        path: impl AsRef<Path>,
        capacity: u64,
        tenant: u64,
        kind: Kind,
    ) -> Result<OpenCell, Error> {
        self.arena.check_creation(CellOf::New(tenant))?;
        let path = path.as_ref();
        let creating = OpenCell::creating(path, async |span| {
            let (local, bucket, keys) = host_cell::create_ephemeral_on(
                &self.host,
                path,
                capacity,
                tenant,
                kind,
                &self.keeping,
            )
            .await?;
            span.set_cell(local.description().cell);
            let mut opened = OpenCell::assemble(path, (local, bucket, None), None, self).await?;
            opened.keys = Some(keys);
            Ok(opened)
        });
        // Boxed, as an opening is (board 16379).
        Box::pin(creating).await
    }

    /// Takes `cell` into the cell directory at `path`, of `capacity` bytes until a commit of the
    /// cell's sets one, placed at `token`'s placement if given (doc-14, Opening an open cell): a
    /// new one if nothing is at `path`, which recovers the cell as the bucket holds it; or the one
    /// there, opened, its write-ahead log dropped if another writer's commits moved the cell past
    /// it (`ESTALE` opening it otherwise), the commits it held, never acknowledged, lost (doc-7,
    /// Recovery on the same host; TASK-165.9).
    pub async fn take(
        self,
        path: impl AsRef<Path>,
        capacity: u64,
        cell: CellId,
        token: Option<u64>,
    ) -> Result<OpenCell, Error> {
        self.take_with_head(path, capacity, cell, token, None).await
    }

    /// Like [`Opening::take`], forwarding an already-fetched [`bucket_cell::head::Read`] when
    /// opening an existing cell directory (board 15702).
    pub async fn take_with_head(
        self,
        path: impl AsRef<Path>,
        capacity: u64,
        cell: CellId,
        token: Option<u64>,
        initial_head: Option<bucket_cell::head::Read>,
    ) -> Result<OpenCell, Error> {
        self.arena.check_creation(CellOf::Taken(cell))?;
        let path = path.as_ref();
        // cladefs: an open cell made here is opened once, as made, not made, closed and opened
        // again (TASK-449).
        let existing = host_fs::blocking_async(|| -> Result<Option<CellId>, Error> {
            if !host_fs::exists(path).map_err(Error::new)? {
                return Ok(None);
            }
            // cladefs: given up to a live migration or mid-promotion, it opens or takes here no
            // more (board 11530, board 14975).
            if host_fs::exists(path.join("migrating")).map_err(Error::new)?
                || host_fs::exists(path.join(local_cell::PROMOTING_MARKER)).map_err(Error::new)?
            {
                return Err(Errno::EBUSY.into());
            }
            Ok(Some(local_cell::host_cell(path).map_err(Error::new)?))
        })
        .await?;
        let opened = if existing.is_none() {
            let kept = self.keeping.clone();
            let of = CellOf::Taken(cell);
            OpenCell::made_placed_on(&self.host, path, (capacity, of, token), None, kept).await?
        } else if existing != Some(cell) {
            let refused = format!("{} holds another cell than {cell}", path.display());
            return Err(Error::new(anyhow::Error::new(Errno::EEXIST).context(refused)));
        } else {
            if let Some(token) = token {
                host_fs::blocking_async(|| OpenCell::place_on(&self.host, path, token)).await?;
            }
            host_cell::take_with_head_on(&self.host, path, self.keeping.clone(), initial_head)
                .await?
        };
        OpenCell::new(path, opened, self).await
    }

    /// cladefs: a new cell directory at `path`, of `capacity` bytes and `of`, kept in the bucket
    /// at `url`, opened as this [`Opening`] configures: in tests, a memory bucket, which this
    /// process's open cells naming it share.
    #[cfg(any(test, feature = "testing"))]
    pub async fn create_kept(
        self,
        path: impl AsRef<Path>,
        capacity: u64,
        of: CellOf,
        url: &str,
    ) -> Result<OpenCell, Error> {
        self.arena.check_creation(of)?;
        let path = path.as_ref();
        let kept = (Kind::Disk, Some(url), self.keeping.clone());
        let opened =
            host_cell::create_unmade_on(&self.host, path, capacity, of, kept.0, kept.1, kept.2)
                .await?;
        host_fs::blocking_async(|| opened.made()).await.map_err(Error::new)?;
        OpenCell::new(path, opened, self).await
    }
}

impl OpenCell {
    /// cladefs: a new cell directory at `path`, of `capacity` bytes and `(of, kind)` (TASK-364),
    /// opened as `opening` says ([`Opening::create_kind`]).
    pub async fn create_kind_with(
        path: impl AsRef<Path>,
        capacity: u64,
        (of, kind): (CellOf, Kind),
        opening: Opening,
    ) -> Result<Self, Error> {
        opening.create_kind(path, capacity, of, kind).await
    }

    /// cladefs: a new standalone (parentless) host-local ephemeral disk cell directory at `path`,
    /// of `capacity` bytes and `tenant`, opened as `opening` says.
    pub async fn create_ephemeral_with(
        path: impl AsRef<Path>,
        capacity: u64,
        tenant: u64,
        opening: Opening,
    ) -> Result<Self, Error> {
        opening.create_ephemeral_kind(path, capacity, tenant, Kind::Disk).await
    }

    /// cladefs: a new standalone (parentless) host-local ephemeral cell directory at `path`, of
    /// `capacity` bytes, `tenant`, and `kind`, opened as `opening` says.
    pub async fn create_ephemeral_kind_with(
        path: impl AsRef<Path>,
        capacity: u64,
        (tenant, kind): (u64, Kind),
        opening: Opening,
    ) -> Result<Self, Error> {
        opening.create_ephemeral_kind(path, capacity, tenant, kind).await
    }

    /// cladefs: creates a standalone (parentless) host-local ephemeral cell at `path` on `host`,
    /// closes it cleanly, and returns its cell ID.
    pub async fn create_ephemeral_closed_on(
        host: &crate::Host,
        path: impl AsRef<Path>,
        capacity: u64,
        tenant: u64,
        kind: Kind,
        keeping: &local_cell::upload::Options,
    ) -> Result<CellId, Error> {
        let path = path.as_ref();
        let (local, bucket, keys) =
            host_cell::create_ephemeral_on(host, path, capacity, tenant, kind, keeping).await?;
        let cell = local.description().cell;
        local.close().await.map_err(Error::new)?;
        drop((local, bucket, keys));
        Ok(cell)
    }

    /// cladefs: assembles an unmade standalone ephemeral cell opened by
    /// `host_cell::create_ephemeral_unmade_on` into an [`OpenCell`].
    pub async fn from_ephemeral_parts(
        path: &Path,
        local: Arc<LocalCell<HostDir>>,
        bucket: Arc<bucket_cell::object_bucket::RoutedBucket>,
        keys: bucket_cell::keys::RingHold,
        opening: Opening,
    ) -> Result<Self, Error> {
        let mut opened = Self::assemble(path, (local, bucket, None), None, opening).await?;
        opened.keys = Some(keys);
        Ok(opened)
    }

    /// cladefs: `make`'s making of a new cell directory at `path`, in a span of its own,
    /// `store.create` (`bucket_cell::trace`, TASK-258), which it names the cell in once it knows
    /// it: an open cell made, opened, or made closed ([`OpenCell::create_placed_on`]).
    async fn creating<T>(
        path: &Path,
        make: impl AsyncFnOnce(&trace::Span) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let span = trace::Span::start("store.create");
        span.set_with(trace::STORE, || path.display().to_string());
        span.run_async(make(&span)).await
    }

    /// The cell directory at `path`, as of its last commit. cladefs: opened as this process opens
    /// open cells ([`Opening::here`]).
    #[cfg(not(madsim))]
    pub async fn open(path: impl AsRef<Path>) -> Result<Self, Error> {
        Opening::here(crate::ArenaChoice::PublicOnly)?.open(path).await
    }

    /// cladefs: the cell directory at `path`, as of its last commit, opened as `opening` says
    /// ([`Opening::open`]).
    pub async fn open_with(path: impl AsRef<Path>, opening: Opening) -> Result<Self, Error> {
        opening.open(path).await
    }

    /// The open cell `opened` at `path`, opened as `opening` says, of whose cell and those it was
    /// forked from the cells `public` are public ([`cell_dir::public_cells`]).
    pub async fn new(
        path: &Path,
        opened: host_cell::Opened,
        opening: Opening,
    ) -> Result<Self, Error> {
        let host_cell::Opened { local, bucket, uploader, .. } = opened;
        let forked = uploader.forked_from();
        Self::assemble(path, (local, bucket, Some(uploader)), forked, opening).await
    }

    /// cladefs: the cell `local` at `path`, its cell's extents read in `bucket`, with its uploader
    /// if it has one (an ephemeral cell's has none, doc-25), a fork of the version `forked` says,
    /// if any, opened as `opening` says: as [`OpenCell::new`] has it.
    async fn assemble(
        path: &Path,
        (local, bucket, uploader): (
            Arc<LocalCell<HostDir>>,
            Arc<bucket_cell::object_bucket::RoutedBucket>,
            Option<local_cell::upload::Uploader<HostDir>>,
        ),
        forked: Option<local_cell::upload::Forked>,
        opening: Opening,
    ) -> Result<Self, Error> {
        let origin = forked.as_ref().filter(|_| opening.guest).map(|f| f.origin);
        let forked_origin = forked
            .as_ref()
            .map(|f| f.origin)
            .or_else(|| uploader.as_ref().and_then(|u| u.at_version_origin()));
        // cladefs: what may fail of it first, its open cell closed if it does (TASK-685.3).
        let made = host_fs::blocking_async(|| -> Result<_, Error> {
            // An opening failing once its uploader started, a fork's making perhaps begun (hotbed
            // review 701 #4352).
            fail::fail_point!("open_cell::assembling", |_| Err(Errno::EMFILE.into()));
            opening.host.cache().relieve_pressure();
            let public = cell_dir::public_cells(path)?;
            let cell = local.description().cell;
            if matches!(opening.arena, ArenaChoice::PublicOnly)
                && cell.tenant != host_cell::DEFAULT_TENANT
                && !public.contains(&cell.id)
            {
                return Err(Errno::EACCES.into());
            }
            let forked_from = Arc::new(cell_dir::ancestry(path)?);
            let cache = opening.keeping.cache.clone();
            let fetcher = crate::bucket::HostFetcher::new_for_origin_on(
                &opening.host,
                bucket.clone(),
                cache,
                origin,
                Some(local.description().cell.id),
            )?;
            Ok((public, forked_from, fetcher))
        })
        .await;
        let (public, forked_from, fetcher) = match made {
            Ok(made) => made,
            Err(err) => {
                // Close uploader before closing `local` so `LocalCell` is never dropped unclosed
                // on an async worker thread (doc-24, TASK-685.3, MADSIM_TEST_SEED=636).
                local.closing();
                if let Some(uploader) = uploader {
                    // Boxed (board 16379): a close is a large future, held inline in every
                    // opening's otherwise.
                    Box::pin(uploader.close()).await;
                }
                if let Err(close_err) = local.close().await {
                    log::error!(
                        "cladefs: closing an extent store after assemble failure: {close_err:#}"
                    );
                }
                drop(bucket);
                return Err(err);
            }
        };
        let Opening { host, arena, guest, around_cache, keeping: _ } = opening;
        let arenas = Arenas { host: host.clone(), own: arena, public: Arc::new(public) };
        let cell = local.description().cell;
        // cladefs: host-wide adaptive base hydrator membership for guest forks (board 15562).
        let hydration = origin
            .filter(|_| fetcher.keeps_parts())
            .map(|origin| host.hydrator().open_fork(origin, &local, &fetcher));
        // cladefs: a guest's boot of a fork of a version, whose reads its version's evidence
        // predicts, fetched ahead, and records (TASK-702.2, TASK-702.3).
        let evidence = (forked.filter(|_| guest)).map(|forked| {
            let (local, bucket, fetcher) = (local.clone(), bucket.clone(), fetcher.clone());
            let reading = crate::evidence::Reading { local, arenas: arenas.clone(), fetcher };
            let how = match around_cache {
                true => crate::evidence::Ahead::Fetched,
                false => crate::evidence::Ahead::PagedIn,
            };
            crate::evidence::Evidence::opened_on(&host, forked, cell, bucket, reading, how)
        });
        let halt = if uploader.is_none() {
            Halt::new_ephemeral_on(&host, path, cell)
        } else {
            Halt::new_on(&host, path, cell)
        };
        // Close the TOCTOU window between `host_cell::open_on` / `open_ephemeral_on` and
        // registering `halt` in `host.halts` (board 15153, review 288 finding 1648): paired with
        // `bucket::forget_on` / `on_kms_revoked_on`, which publish refusal + revoke rings and run
        // a `SeqCst` fence BEFORE scanning `host.halts`.
        std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
        if local.keys().is_revoked() || crate::bucket::is_forgotten_on(&host, cell) {
            local.closing();
            drop(hydration);
            if let Some(evidence) = evidence {
                evidence.close().await;
            }
            if let Some(uploader) = uploader {
                Box::pin(uploader.close()).await;
            }
            if let Err(close_err) = local.close().await {
                log::error!("cladefs: closing a revoked/forgotten extent store: {close_err:#}");
            }
            drop(bucket);
            return Err(Errno::EACCES.into());
        }
        Ok(Self {
            host,
            evidence,
            hydration,
            forked_origin,
            arenas,
            forked_from,
            local,
            bucket,
            path: path.to_owned(),
            window: WindowSlot::open(),
            uploader,
            keys: None,
            opening: CellRwLock::new("opening", ()),
            versions_ops: CellRwLock::new("versions_ops", ()),
            flush_turns: Default::default(),
            window_freed: Default::default(),
            halt,
            fetcher,
            closed: false,
            incarnation: node_local::Incarnation::now(),
            #[cfg(test)]
            before_made_version: std::sync::Mutex::new(None),
            #[cfg(test)]
            drop_reached_uploader: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            before_drop_uploader: std::sync::Mutex::new(None),
            on_close: Default::default(),
        })
    }

    /// cladefs: takes `cell` into the cell directory at `path`, of `capacity` bytes, placed at
    /// `token`'s placement if given, and returns it, opened as `opening` says ([`Opening::take`]).
    pub async fn take_with(
        path: impl AsRef<Path>,
        (capacity, cell, token): (u64, CellId, Option<u64>),
        opening: Opening,
    ) -> Result<Self, Error> {
        opening.take(path, capacity, cell, token).await
    }

    /// Like [`OpenCell::take_with`], forwarding an already-fetched [`bucket_cell::head::Read`]
    /// (board 15702).
    pub async fn take_with_head(
        path: impl AsRef<Path>,
        (capacity, cell, token): (u64, CellId, Option<u64>),
        opening: Opening,
        initial_head: Option<bucket_cell::head::Read>,
    ) -> Result<Self, Error> {
        opening.take_with_head(path, capacity, cell, token, initial_head).await
    }

    /// cladefs: makes a new cell directory at `path` on `host`, placed at `token` if given, closes
    /// it, and returns its cell.
    pub async fn create_placed_on(
        host: &crate::Host,
        path: impl AsRef<Path>,
        (capacity, of, token): (u64, CellOf, Option<u64>),
        kind: Kind,
        keeping: local_cell::upload::Options,
    ) -> Result<CellId, Error> {
        let opened = Self::made_placed_with_mode_on(
            host,
            path.as_ref(),
            (capacity, of, token),
            Some(kind),
            keeping,
            true,
        )
        .await?;
        let cell = opened.local.description().cell;
        opened.close().await;
        Ok(cell)
    }

    /// cladefs: makes a new cell directory at `path` on `host` as [`OpenCell::create_placed_on`]
    /// does, and returns its cell and its close, the cell marked closing already, so that its next
    /// opening waits for it: a cell made here closes once its head is created and what it holds is
    /// uploaded (board 16305), which its maker need not wait for.
    pub async fn create_placed_closing_on(
        host: &crate::Host,
        path: impl AsRef<Path>,
        (capacity, of, token): (u64, CellOf, Option<u64>),
        kind: Kind,
        keeping: local_cell::upload::Options,
    ) -> Result<(CellId, futures::future::BoxFuture<'static, ()>), Error> {
        let opened = Self::made_placed_with_mode_on(
            host,
            path.as_ref(),
            (capacity, of, token),
            Some(kind),
            keeping,
            true,
        )
        .await?;
        let cell = opened.local.description().cell;
        Ok((cell, opened.closing()))
    }

    /// Like [`OpenCell::create_placed_on`], keeping `UNMADE` (carrying `owned-holder:<hex>`) on
    /// disk when a newly minted bucket cell is staged prior to atomic publication rename so a
    /// crash or failed rename before publication retains its retirement identity for cleanup and
    /// startup reaping; the caller invokes `local_cell::made_host_on` once published (review 446
    /// #2820).
    pub async fn create_placed_staged_on(
        host: &crate::Host,
        path: impl AsRef<Path>,
        (capacity, of, token): (u64, CellOf, Option<u64>),
        kind: Kind,
        keeping: local_cell::upload::Options,
    ) -> Result<CellId, Error> {
        let opened = Self::made_placed_with_mode_on(
            host,
            path.as_ref(),
            (capacity, of, token),
            Some(kind),
            keeping,
            false,
        )
        .await?;
        let cell = opened.local.description().cell;
        opened.close().await;
        Ok(cell)
    }

    /// cladefs: makes a new cell directory at `path` on `host` as [`OpenCell::create_placed_on`]
    /// does, and returns it opened, as made: what [`Opening::take`] opens. When `expected_kind` is
    /// `None` and `of` is [`CellOf::Taken`], recovers the cell's stored kind from its bucket head.
    async fn made_placed_on(
        host: &crate::Host,
        path: &Path,
        (capacity, of, token): (u64, CellOf, Option<u64>),
        expected_kind: Option<Kind>,
        keeping: local_cell::upload::Options,
    ) -> Result<host_cell::Opened, Error> {
        Self::made_placed_with_mode_on(
            host,
            path,
            (capacity, of, token),
            expected_kind,
            keeping,
            true,
        )
        .await
    }

    /// cladefs: stages creation of a taken/placed cell at `staging`, atomically publishes its
    /// `UNMADE`-marked directory to `final_path` before opening `LocalCell`, completes head take
    /// and placement at `final_path`, and returns the live [`OpenCell`] bound to `final_path`
    /// without closing and reopening from the bucket (board 16873).
    pub async fn create_placed_open_staged_on(
        staging: impl AsRef<Path>,
        final_path: impl AsRef<Path>,
        (capacity, of, token): (u64, CellOf, Option<u64>),
        kind: Kind,
        opening: Opening,
    ) -> Result<Self, Error> {
        opening.arena.check_creation(of)?;
        let staging = staging.as_ref();
        let final_path = final_path.as_ref();
        let opened = Self::made_placed_with_mode_staged_on(
            &opening.host,
            staging,
            Some(final_path),
            (capacity, of, token),
            Some(kind),
            opening.keeping.clone(),
            true,
        )
        .await?;
        Self::new(final_path, opened, opening).await
    }

    async fn made_placed_with_mode_on(
        host: &crate::Host,
        path: &Path,
        (capacity, of, token): (u64, CellOf, Option<u64>),
        expected_kind: Option<Kind>,
        keeping: local_cell::upload::Options,
        mark_made: bool,
    ) -> Result<host_cell::Opened, Error> {
        Self::made_placed_with_mode_staged_on(
            host,
            path,
            None,
            (capacity, of, token),
            expected_kind,
            keeping,
            mark_made,
        )
        .await
    }

    async fn made_placed_with_mode_staged_on(
        host: &crate::Host,
        path: &Path,
        publish_to: Option<&Path>,
        (capacity, of, token): (u64, CellOf, Option<u64>),
        expected_kind: Option<Kind>,
        keeping: local_cell::upload::Options,
        mark_made: bool,
    ) -> Result<host_cell::Opened, Error> {
        let keeping =
            local_cell::upload::Options { token: token.unwrap_or(keeping.token), ..keeping };
        let final_path = publish_to.unwrap_or(path);
        let opened = Self::creating(final_path, async |span| {
            let opened = host_cell::create_unmade_with_kind_staged_on(
                host,
                path,
                publish_to,
                capacity,
                of,
                expected_kind,
                None,
                keeping,
            )
            .await?;
            span.set_cell(opened.local.description().cell);
            Ok(opened)
        })
        .await?;
        // cladefs: placed, then made whole, and removed if either fails: made first, a placement
        // failing left a store no placement had placed, which every making after refused
        // (`EEXIST`, board 5668); and the making's last step failing may leave the store looking
        // made.
        let expected_cell = opened.local.description().cell;
        let expected_inode = opened.created_dir_inode;
        let bucket = Arc::clone(&opened.bucket);
        let owned_head = opened
            .owned_bucket_child
            .then_some(bucket_cell::lifecycle::UnmadeHead::OwnedBy { holder: opened.holder });
        let retire_token = token.unwrap_or(opened.token);
        let placed = host_fs::blocking_async(|| {
            if let Some(token) = token {
                opened.place(host, token).map_err(Error::new)?;
            }
            if mark_made || !opened.owned_bucket_child {
                opened.made().map_err(Error::new)?;
            }
            Ok(())
        })
        .await;
        if let Err(err) = placed {
            opened.close().await;
            host_cell::retire_and_discard_created_on(
                host,
                final_path,
                Some(&bucket),
                Some(expected_cell),
                retire_token,
                expected_inode,
                owned_head,
            )
            .await;
            return Err(err);
        }
        Ok(opened)
    }

    /// cladefs: places the cell directory at `path` on `host` at the placement whose fencing token
    /// is `token`.
    pub fn place_on(host: &crate::Host, path: impl AsRef<Path>, token: u64) -> Result<(), Error> {
        local_cell::place_host_on(host.local(), path.as_ref(), token, false).map_err(Error::new)
    }

    /// cladefs: places the cell directory at `path` on `host` at `token` and synchronously ensures
    /// the bucket head carries at least `token` before returning (doc-33, boards 16432, 16433,
    /// review 859 findings 5027, 5028).
    pub async fn place_bucket_on(
        host: &crate::Host,
        path: impl AsRef<Path>,
        token: u64,
        bucket: &Arc<bucket_cell::object_bucket::RoutedBucket>,
    ) -> Result<(), Error> {
        let path = path.as_ref();
        let meta = host_fs::blocking_async(|| {
            local_cell::place_host_local_on(host.local(), path, token, false)
        })
        .await
        .map_err(Error::new)?;
        if meta.version.is_none() {
            local_cell::upload::place_cell_on(
                host.local(),
                bucket,
                meta.cell,
                meta.bucket.as_deref(),
                token,
            )
            .await
            .map_err(|failure| match crate::bucket::errno(&failure) {
                Some(errno) => Error::new(anyhow::Error::from(failure).context(errno)),
                None => Error::from(failure),
            })?;
        }
        Ok(())
    }

    /// cladefs: places the cell directory at `path` at the placement
    /// whose fencing token, its boot ID, is `token` (TASK-39.7).
    #[cfg(not(madsim))]
    pub fn place(path: impl AsRef<Path>, token: u64) -> Result<(), Error> {
        Self::place_on(crate::Host::process(), path, token)
    }

    /// cladefs: deletes the cell directory at `path` on `host`.
    pub async fn delete_on(
        host: &crate::Host,
        path: impl AsRef<Path>,
        bucket: Option<&bucket_cell::object_bucket::RoutedBucket>,
    ) -> Result<(), Error> {
        host_cell::delete_on(host, path.as_ref(), bucket, || crate::bucket::host_token_on(host))
            .await
    }

    /// cladefs: deletes the cell directory at `path` on `host`, returning [`host_cell::DeleteOutcome`]
    /// so callers can distinguish local removal of an unmarked directory from a bucket-side
    /// `ENOENT` that left the local directory intact (hotbed review 405 #2474).
    pub async fn delete_on_outcome(
        host: &crate::Host,
        path: impl AsRef<Path>,
        bucket: Option<&bucket_cell::object_bucket::RoutedBucket>,
    ) -> Result<host_cell::DeleteOutcome, Error> {
        let target = match bucket {
            Some(bucket) => host_cell::DeleteTarget::Bucket(Some(bucket)),
            None => host_cell::DeleteTarget::LocalOnly,
        };
        host_cell::delete_on_target(host, path.as_ref(), target, || {
            crate::bucket::host_token_on(host)
        })
        .await
    }

    /// cladefs: deletes the cell directory at `path`, which nothing has open.
    #[cfg(not(madsim))]
    pub async fn delete(
        path: impl AsRef<Path>,
        bucket: Option<&bucket_cell::object_bucket::RoutedBucket>,
    ) -> Result<(), Error> {
        Self::delete_on(crate::Host::process(), path, bucket).await
    }

    /// cladefs: the bucket the description of the cell directory at `path` names on `host`.
    #[cfg(not(madsim))]
    pub fn bucket_at_on(
        host: &crate::Host,
        path: impl AsRef<Path>,
    ) -> Result<Option<Arc<bucket_cell::object_bucket::RoutedBucket>>, Error> {
        host_cell::bucket_at_on(host, path.as_ref()).map_err(Error::new)
    }
}
