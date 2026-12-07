// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! High-level browser-ready `CladefsCell` (`Kind::Disk` and `Kind::Memory`) and `unkernel`
//! `KernelSnapshot` support (board 15939).

use crate::cache::PartCache;
use crate::device::{BLOCK_SIZE, BucketExtentDevice, MadeVersion, PrefetchPlan, PrefetchStats};
use crate::gateway::HeadSummary;
use crate::kms::{
    KmsBridge, prepare_fork_keys, prepare_taking_keys, resolve_ring, resolve_ring_bounded,
};
use anyhow::{Context as _, Error as AnyError, anyhow, bail, ensure};
use base32_id::Short;
use block_device::{BlockDevice, Options};
use bucket_cell::bucket::{self, Bucket, Created};
use bucket_cell::cell::Kind;
use bucket_cell::checkpoint;
use bucket_cell::evidence::Unit;
use bucket_cell::head::{self, Given, Taking};
use bucket_cell::keys::{self, FIRST, Kek, wrap_dek};
use bucket_cell::layout::{self, CellId, Head, Keys as _, Origin};
use bucket_cell::record::Made;
use bucket_cell::{Error, lifecycle, recovery};
use extent_keys::Secret;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use storage_device::{Device as _, DeviceHolder};

/// Default `max_extent_blocks` matching `cladefs_fs::import::disk::DISK_MAX_EXTENT_BLOCKS`
/// (512 * 4 KiB = 2 MiB, staying under the 4 MiB own-extent threshold so extents pack cleanly
/// into segments).
pub const BROWSER_MAX_EXTENT_BLOCKS: u32 = 512;

/// Stage dirty `BlockDevice` pages into uncommitted extents every 16 MiB during large
/// `KernelSnapshot` saves so linear memory stays bounded without publishing a partial root
/// (review 514 #3288).
pub const SNAPSHOT_STAGE_BYTES: usize = 16 << 20;

/// Magic header for `unkernel` `KernelSnapshot` images stored inside `Kind::Memory` cells.
pub const KERNEL_SNAPSHOT_MAGIC: &[u8; 8] = b"UKERNEL1";
/// Current format version of the `KernelSnapshot` envelope inside `Kind::Memory`.
pub const KERNEL_SNAPSHOT_VERSION: u32 = 1;
/// Hard bound on `KernelSnapshot` JSON metadata length (16 MiB).
pub const MAX_KERNEL_SNAPSHOT_META_BYTES: u32 = 16 << 20;

/// Public version metadata returned to JS/TS callers.
pub type VersionInfo = MadeVersion;

/// Status snapshot of an opened [`CladefsCell`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CellInfo {
    pub cell: String,
    pub kind: &'static str,
    pub read_only: bool,
    pub size: u64,
    pub block_size: u64,
    pub fenced: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epoch: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin_parent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub swaps: Option<u64>,
}

/// Decoded header of an `unkernel` `KernelSnapshot` stored inside a `Kind::Memory` cell.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KernelSnapshotInfo {
    pub format_version: u32,
    pub metadata_bytes: u32,
    pub metadata_crc32c: u32,
    pub ram_offset: u64,
    pub ram_len: u64,
    /// Committed + in-handle mutation generation at load/save time so chunked RAM restores never
    /// mix metadata and RAM across concurrent commits (review 533 #3419).
    #[serde(default)]
    pub commit_gen: u64,
}

/// Loaded `KernelSnapshot` header + validated JSON metadata (guest RAM can then be read eagerly
/// via [`CladefsCell::read_snapshot_ram`] or lazily page-by-page via [`CladefsCell::read`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KernelSnapshotLoad {
    pub info: KernelSnapshotInfo,
    pub metadata_json: String,
}

/// Decodes and validates page 0 of a `Kind::Memory` `KernelSnapshot` envelope.
#[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
pub fn decode_kernel_snapshot_header(page0: &[u8]) -> Result<KernelSnapshotInfo, AnyError> {
    if page0.len() < 32 {
        bail!("kernel snapshot header truncated ({} bytes)", page0.len());
    }
    let magic = page0.get(0..8).context("header magic")?;
    if magic != KERNEL_SNAPSHOT_MAGIC {
        bail!("invalid kernel snapshot magic");
    }
    let version = u32::from_le_bytes(page0.get(8..12).context("version")?.try_into()?);
    if version != KERNEL_SNAPSHOT_VERSION {
        bail!("unsupported kernel snapshot version {version}");
    }
    let metadata_bytes = u32::from_le_bytes(page0.get(12..16).context("meta len")?.try_into()?);
    if metadata_bytes > MAX_KERNEL_SNAPSHOT_META_BYTES {
        bail!(
            "kernel snapshot metadata {metadata_bytes} bytes exceeds limit {MAX_KERNEL_SNAPSHOT_META_BYTES}"
        );
    }
    let ram_len = u64::from_le_bytes(page0.get(16..24).context("ram len")?.try_into()?);
    let metadata_crc32c = u32::from_le_bytes(page0.get(24..28).context("meta crc")?.try_into()?);
    let block = u64::from(BLOCK_SIZE);
    let meta_pages = u64::from(metadata_bytes).div_ceil(block);
    let ram_offset = block
        .checked_mul(1u64.checked_add(meta_pages).context("meta page overflow")?)
        .context("ram offset overflow")?;
    Ok(KernelSnapshotInfo {
        format_version: version,
        metadata_bytes,
        metadata_crc32c,
        ram_offset,
        ram_len,
        commit_gen: 0,
    })
}

/// Encodes page 0 of a `KernelSnapshot` envelope.
fn encode_kernel_snapshot_header(meta: &[u8], ram_len: u64) -> [u8; BLOCK_SIZE as usize] {
    let mut page = [0u8; BLOCK_SIZE as usize];
    page[0..8].copy_from_slice(KERNEL_SNAPSHOT_MAGIC);
    page[8..12].copy_from_slice(&KERNEL_SNAPSHOT_VERSION.to_le_bytes());
    page[12..16].copy_from_slice(&(meta.len() as u32).to_le_bytes());
    page[16..24].copy_from_slice(&ram_len.to_le_bytes());
    page[24..28].copy_from_slice(&extent_frame::crc(meta).to_le_bytes());
    page
}

struct StagedSnapshot {
    info: KernelSnapshotInfo,
    /// Next required contiguous guest RAM byte offset; must reach `info.ram_len` before commit
    /// (review 522 #3346).
    next_offset: u64,
    dirty_since_stage: usize,
}

/// Real `cladefs` cell client speaking `Kind::Disk` and `Kind::Memory` (`BlockDevice` over
/// `BucketExtentDevice`).
pub struct CladefsCell<B: Bucket + 'static, C: PartCache + 'static> {
    device: Arc<BucketExtentDevice<B, C>>,
    blocks: Arc<BlockDevice>,
    kind: Kind,
    /// Serializes all mutations, snapshot operations, and `close` so ordinary I/O cannot
    /// interleave with a snapshot save or land after `close`'s final flush (review 522 #3347,
    /// #3354).
    op_lock: futures::lock::Mutex<()>,
    staged_snapshot: Mutex<Option<StagedSnapshot>>,
    /// Monotonic mutation counter for this handle so `read_snapshot_ram` rejects any intervening
    /// commit or write between `load_kernel_snapshot` and chunked RAM reads (review 533 #3419).
    mutation_gen: AtomicU64,
    closed: AtomicBool,
}

/// cladefs: refuses, by name, to make or take `cell` where its bucket's storage gate is 6 or more,
/// or its head, if it has one, is a taking record of format 39 (doc-33): a cell made there is of
/// 39, and a take there writes a record of 39, converting a cell of 38. Its writer opens a claim
/// with a state and acknowledges its commits by GETs of the record; this client writes no state and
/// acknowledges by swaps of the head, which a record refuses (board 16378, until board 16391 writes
/// layout 39 here). Checked before anything is made or taken, so that nothing is left half made.
fn writes_layout(cell: CellId, storage: u32, head: Option<&Head>) -> Result<(), AnyError> {
    if let Some(head) = head {
        reads_layout(cell, head)?;
    }
    if storage >= layout::STORAGE_EPOCH_STATES {
        return Err(layout_39(cell, format_args!("its bucket's storage gate {storage}")));
    }
    Ok(())
}

/// cladefs: refuses, by name, a cell whose head is a taking record of format 39 (doc-33), which
/// this client neither writes nor reads trusted, as a fork of one of its versions must (doc-33,
/// Readers; board 16391).
fn reads_layout(cell: CellId, head: &Head) -> Result<(), AnyError> {
    if head.of_states() {
        return Err(layout_39(cell, "its head a taking record"));
    }
    Ok(())
}

fn layout_39(cell: CellId, why: impl std::fmt::Display) -> AnyError {
    anyhow!(
        "cell {cell} is of bucket layout 39 ({why}), which this browser client neither writes \
         nor forks yet (doc-33, board 16391); open it on a host"
    )
}

impl<B: Bucket + 'static, C: PartCache + 'static> CladefsCell<B, C> {
    fn block_options() -> Options {
        Options { max_extent_blocks: BROWSER_MAX_EXTENT_BLOCKS }
    }

    /// Creates a brand new `Kind::Disk` or `Kind::Memory` cell in `bucket`, takes it under
    /// `(holder, token)`, initializes its `BlockDevice` to `size` bytes, and commits its initial
    /// root.
    ///
    /// Validates alignment, bucket storage-ratchet compatibility, and KMS wrapping BEFORE creating
    /// the head so failures do not leave an occupied partial cell, and allows retrying an
    /// interrupted create with the same `(holder, token, kind)` while `end == 0` (review 514
    /// #3291).
    #[allow(clippy::too_many_arguments)]
    pub async fn create_and_open(
        bucket: Arc<B>,
        kms: &impl KmsBridge,
        cache: Arc<C>,
        cell: CellId,
        kind: Kind,
        size: u64,
        holder: u64,
        token: u64,
    ) -> Result<Self, AnyError> {
        ensure!(
            size.is_multiple_of(u64::from(BLOCK_SIZE)),
            "cell size {size} must be a multiple of block size {BLOCK_SIZE}"
        );
        let storage_version = bucket.storage_for(cell).await.map_err(|e| anyhow!("{e}"))?;
        let mut probe = Head::of(Made::Root, holder);
        probe.kind = Some(kind);
        probe.encode_for_storage(storage_version).map_err(|e| anyhow!("{e}"))?;

        writes_layout(cell, storage_version, None)?;
        let existing = head::get(&*bucket, cell).await.map_err(|e| anyhow!("{e}"))?;
        let prewrapped_keys = match existing {
            Some(ref head_val) => {
                // Allow resuming a partial create owned by `holder` (`end == 0`, no versions)
                // even when a retry minted a newer fencing token (`token >= head_val.token`;
                // review 522 #3353, review 533 #3421).
                let resumable = head_val.end == 0
                    && head_val.versions.is_empty()
                    && !head_val.deleted()
                    && !head_val.shredded
                    && head_val.made == Made::Root
                    && head_val.owner == holder
                    && head_val.kind.is_none_or(|k| k == kind)
                    && (head_val.holder == 0
                        || (head_val.holder == holder && token >= head_val.token));
                ensure!(resumable, "cell {cell} already exists");
                None
            }
            None => {
                // Pre-wrap KEK + first DEK before creating `head` so a KMS outage or authorization
                // refusal never leaves an empty head behind in R2 (review 514 #3291).
                let kek_secret = Secret::random();
                let wrapped_kek =
                    kms.wrap_kek(cell, &kek_secret).await.map_err(|e| anyhow!("{e}"))?;
                let own_dek = Secret::random();
                let dek = wrap_dek((&kek_secret, FIRST), cell, FIRST, &own_dek);
                let given = Given {
                    kek: Some(Kek { generation: FIRST, wrapped: wrapped_kek }),
                    deks: Some((vec![dek], Vec::new())),
                };
                let created =
                    lifecycle::create(&*bucket, cell, holder).await.map_err(|e| anyhow!("{e}"))?;
                if !created {
                    let Some(raced) =
                        head::get(&*bucket, cell).await.map_err(|e| anyhow!("{e}"))?
                    else {
                        bail!("cell {cell} disappeared during creation");
                    };
                    let resumable = raced.end == 0
                        && raced.versions.is_empty()
                        && !raced.deleted()
                        && !raced.shredded
                        && raced.made == Made::Root
                        && raced.owner == holder
                        && raced.kind.is_none_or(|k| k == kind)
                        && (raced.holder == 0 || (raced.holder == holder && token >= raced.token));
                    ensure!(resumable, "cell {cell} already exists");
                    None
                } else {
                    Some(given)
                }
            }
        };

        let opened = Self::open_writable_inner(
            bucket,
            kms,
            cache,
            cell,
            kind,
            holder,
            token,
            prewrapped_keys,
        )
        .await?;
        if size > 0 {
            opened.blocks.resize_async(size).await?;
            opened.blocks.flush_async().await?;
        }
        Ok(opened)
    }

    /// Opens an existing `Kind::Disk` or `Kind::Memory` cell for read/write access by taking its
    /// `Head` (`head::take`) with `(holder, token)` and recovering its latest committed state.
    pub async fn open_writable(
        bucket: Arc<B>,
        kms: &impl KmsBridge,
        cache: Arc<C>,
        cell: CellId,
        kind: Kind,
        holder: u64,
        token: u64,
    ) -> Result<Self, AnyError> {
        Self::open_writable_inner(bucket, kms, cache, cell, kind, holder, token, None).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn open_writable_inner(
        bucket: Arc<B>,
        kms: &impl KmsBridge,
        cache: Arc<C>,
        cell: CellId,
        kind: Kind,
        holder: u64,
        token: u64,
        mut prewrapped_keys: Option<Given>,
    ) -> Result<Self, AnyError> {
        let storage_version = bucket.storage_for(cell).await.map_err(|e| anyhow!("{e}"))?;
        // Before the head's read, which of a record reads its states, refused to the browser.
        writes_layout(cell, storage_version, None)?;
        let held = loop {
            let found = head::read(&*bucket, cell).await.map_err(|e| anyhow!("{e}"))?;
            let Some(head_val) = found.head().map_err(|e| anyhow!("{e}"))? else {
                return Err(anyhow!(Error::NoCell));
            };
            head::check_takeable(cell, &head_val, token, Some(kind), false)
                .map_err(|e| anyhow!("{e}"))?;
            writes_layout(cell, storage_version, Some(&head_val))?;
            // Reject heads with an active Linux fast WAL before unwrapping keys or taking
            // ownership — AND enforce the same check on every CAS retry inside `head::take` via
            // `taking.fast_wal_allowed` (review 514 #3253).
            if let Some(fw) = &head_val.fast_wal
                && let Some(active_wal) = &fw.active
            {
                bail!(
                    "cell {cell} has an active Linux fast WAL (epoch {}, bucket {}); \
                     replay it on a Linux host before browser takeover",
                    active_wal.epoch,
                    active_wal.bucket
                );
            }
            let keys = if head_val.keks.is_empty() && head_val.deks.is_empty() {
                if let Some(given) = prewrapped_keys.take() {
                    Some(given)
                } else {
                    prepare_taking_keys(&*bucket, kms, cell, &head_val)
                        .await
                        .map_err(|e| anyhow!("{e}"))?
                }
            } else {
                prepare_taking_keys(&*bucket, kms, cell, &head_val)
                    .await
                    .map_err(|e| anyhow!("{e}"))?
            };
            let taking = Taking {
                holder,
                token,
                kind: Some(kind),
                keys,
                // A claim of a record of 39 refused on every attempt, its retries included.
                without_states: true,
                ..Taking::default()
            };
            match head::take(&*bucket, cell, found, &taking).await {
                Ok(held) => break held,
                Err(Error::Raced) => continue,
                Err(Error::Format { format, .. }) if format == layout::FORMAT.current => {
                    return Err(layout_39(cell, "a claim of a record"));
                }
                Err(err) => return Err(anyhow!("{err}")),
            }
        };

        let resolved_kind = held.head.kind.unwrap_or(kind);
        let ring = resolve_ring(&*bucket, kms, cell, &held.head, true)
            .await
            .map_err(|e| anyhow!("{e}"))?;
        let origin = held.head.origin();
        let recovered =
            recovery::recover_from(&*bucket, cell, origin, Some(held.head.clone()), &ring)
                .await
                .map_err(|e| anyhow!("{e}"))?;

        let device = Arc::new(BucketExtentDevice::new_writable(
            bucket,
            cache,
            cell,
            held,
            recovered.state,
            ring,
            storage_version,
        ));
        let holder_dev = DeviceHolder::new(DeviceRef(Arc::clone(&device)));
        let blocks = BlockDevice::open_async(holder_dev, Self::block_options()).await?;
        Ok(Self {
            device,
            blocks,
            kind: resolved_kind,
            op_lock: futures::lock::Mutex::new(()),
            staged_snapshot: Mutex::new(None),
            mutation_gen: AtomicU64::new(0),
            closed: AtomicBool::new(false),
        })
    }

    /// Opens an existing cell (or a specific named `version_id` of it) strictly read-only without
    /// taking its `Head` or writing anything to the bucket — ideal for booting shared OCI base
    /// images or inspecting `Kind::Memory` snapshots.
    pub async fn open_read_only(
        bucket: Arc<B>,
        kms: &impl KmsBridge,
        cache: Arc<C>,
        cell: CellId,
        version_id: Option<u64>,
        evidence_tenant: Option<u64>,
    ) -> Result<Self, AnyError> {
        let storage_version = bucket.storage_for(cell).await.map_err(|e| anyhow!("{e}"))?;
        let Some(head_val) = head::get(&*bucket, cell).await.map_err(|e| anyhow!("{e}"))? else {
            return Err(anyhow!(Error::NoCell));
        };
        let paths = head_val.paths;
        // Enforce native cell lifecycle visibility checks BEFORE unwrapping keys (review 514
        // #3287).
        if head_val.deleted() {
            return Err(anyhow!(Error::Deleted));
        }
        if head_val.shredded {
            return Err(anyhow!(keys::shredded(cell)));
        }
        if head_val.forking().is_some() {
            return Err(anyhow!(Error::NoCell));
        }
        if head_val.promoting.is_some() {
            bail!("cell {cell} is mid-promotion and cannot be opened yet");
        }
        // Refuse latest read-only open when an active Linux fast WAL may hold unuploaded durable
        // commits (pinned committed versions remain readable; review 522 #3365).
        if version_id.is_none()
            && let Some(fw) = &head_val.fast_wal
            && let Some(active_wal) = &fw.active
        {
            bail!(
                "cell {cell} has an active Linux fast WAL (epoch {}, bucket {}); \
                 open a pinned committed version or replay on Linux before reading latest",
                active_wal.epoch,
                active_wal.bucket
            );
        }
        let resolved_kind = head_val.kind.unwrap_or(Kind::Disk);

        let (ring, state, evidence_origin) = match version_id {
            Some(vid) => {
                let Some(ver) = head_val.version(vid).copied() else {
                    return Err(anyhow!(Error::Lost(format!("version {} not found", Short(vid)))));
                };
                // Peek the version checkpoint's signing DEK generation before unwrapping KEKs so
                // foreign shared-version readers never request newer post-share KEKs after a
                // parent KEK rotation (review 522 #3336).
                let ckpt_key = head_val.paths.checkpoint(cell, ver.at, ver.epoch);
                let existing_ckpt =
                    bucket::get(&*bucket, &ckpt_key).await.map_err(|e| anyhow!("{e}"))?;
                let max_dek_gen = existing_ckpt.as_ref().and_then(|obj| {
                    extent_frame::Frame::of(&obj.bytes)
                        .ok()
                        .map(|f| f.encryption.keyed().0.generation)
                });
                let ring = resolve_ring_bounded(&*bucket, kms, cell, &head_val, false, max_dek_gen)
                    .await
                    .map_err(|e| anyhow!("{e}"))?;
                let state = if let Some(obj) = existing_ckpt {
                    let decoded =
                        checkpoint::decode_under(&obj.bytes, &ring.of(cell.id), head_val.paths)
                            .map_err(|e| anyhow!("{e}"))?;
                    ensure!(
                        decoded.through == Some(ver.at),
                        "version checkpoint {ckpt_key} has mismatched through {:?} (expected {})",
                        decoded.through,
                        ver.at
                    );
                    decoded
                } else {
                    recovery::recover_version(&*bucket, cell, ver.at, &ring)
                        .await
                        .map_err(|e| anyhow!("{e}"))?
                        .state
                };
                let origin = Origin { parent: cell, at: ver.at, epoch: ver.epoch };
                (ring, state, Some((origin, evidence_tenant.unwrap_or(cell.tenant))))
            }
            None => {
                let ring = resolve_ring(&*bucket, kms, cell, &head_val, false)
                    .await
                    .map_err(|e| anyhow!("{e}"))?;
                let origin = head_val.origin();
                // Use `recover_under_from` so layout-39 cells walk segments acknowledged by GET
                // past the newest epoch state's `end` instead of returning a stale disk image
                // (board 16406).
                let recovered =
                    recovery::recover_under_from(&*bucket, cell, origin, Some(head_val), &ring)
                        .await
                        .map_err(|e| anyhow!("{e}"))?;
                // Latest read-only open requires a live head: if recovery restarted through
                // `states::view` after the cell's record disappeared, fail with `NoCell` instead
                // of opening an empty or stale-origin device (review 859 finding 5030).
                let Some(ref walked) = recovered.head else {
                    return Err(anyhow!(Error::NoCell));
                };
                if walked.deleted() {
                    return Err(anyhow!(Error::Deleted));
                }
                if walked.shredded {
                    return Err(anyhow!(keys::shredded(cell)));
                }
                if walked.forking().is_some() {
                    return Err(anyhow!(Error::NoCell));
                }
                if walked.promoting.is_some() {
                    bail!("cell {cell} is mid-promotion and cannot be opened yet");
                }
                if let Some(fw) = &walked.fast_wal
                    && let Some(active_wal) = &fw.active
                {
                    bail!(
                        "cell {cell} has an active Linux fast WAL (epoch {}, bucket {}); \
                         open a pinned committed version or replay on Linux before reading \
                         latest",
                        active_wal.epoch,
                        active_wal.bucket
                    );
                }
                let ev = origin.map(|o| (o, evidence_tenant.unwrap_or(cell.tenant)));
                (ring, recovered.state, ev)
            }
        };

        let device = Arc::new(BucketExtentDevice::new_read_only(
            bucket,
            cache,
            cell,
            state,
            ring,
            (storage_version, paths),
            evidence_origin,
        ));
        let holder_dev = DeviceHolder::new(DeviceRef(Arc::clone(&device)));
        let blocks = BlockDevice::open_read_only_async(holder_dev, Self::block_options()).await?;
        Ok(Self {
            device,
            blocks,
            kind: resolved_kind,
            op_lock: futures::lock::Mutex::new(()),
            staged_snapshot: Mutex::new(None),
            mutation_gen: AtomicU64::new(0),
            closed: AtomicBool::new(false),
        })
    }

    /// Creates an O(1) writable fork `child` from `parent`'s named version `version_id` (ensuring
    /// `parent`'s version checkpoint exists, writing the child's `Made::Forking` head and clone
    /// `Reference`, re-verifying the parent version/share state, and transitioning to
    /// `Made::Clone`, matching native `bucket_cell::lifecycle`; review 514 #3254, #3273, #3277).
    pub async fn fork_version(
        bucket: &Arc<B>,
        kms: &impl KmsBridge,
        parent: CellId,
        version_id: u64,
        child: CellId,
    ) -> Result<HeadSummary, AnyError> {
        ensure!(
            parent.id != child.id,
            "fork child {child} must have a distinct numeric cell ID from parent {parent}"
        );
        // A child made of 39, its bucket's gate 6, refused before anything is read or written:
        // a parent of 39, whose states the browser reads none of, is of a bucket gated so too.
        let child_storage = bucket.storage_for(child).await.map_err(|e| anyhow!("{e}"))?;
        writes_layout(child, child_storage, None)?;
        let Some(parent_head) = head::get(&**bucket, parent).await.map_err(|e| anyhow!("{e}"))?
        else {
            return Err(anyhow!(Error::NoCell));
        };
        if parent_head.deleted() {
            return Err(anyhow!(Error::Deleted));
        }
        if parent_head.shredded {
            return Err(anyhow!(keys::shredded(parent)));
        }
        if parent_head.forking().is_some() {
            return Err(anyhow!(Error::NoCell));
        }
        if parent_head.promoting.is_some() {
            bail!("parent cell {parent} is mid-promotion");
        }
        // Nor a parent of format 39, whose versions a fork reads trusted (doc-33, Readers).
        reads_layout(parent, &parent_head)?;
        let Some(ver) = parent_head.version(version_id).copied() else {
            return Err(anyhow!(Error::Lost(format!("version {} not found", Short(version_id)))));
        };
        // Match native Linux default-tenant rule via `layout::crosses` (review 514 #3273).
        if layout::crosses(parent, child.tenant) && !ver.shared {
            bail!("version {} of cell {parent} is not shared", Short(version_id));
        }
        let kind =
            parent_head.kind.ok_or_else(|| anyhow!("parent cell {parent} has no kind yet"))?;
        // Read any existing checkpoint first so we can cap KEK unwraps to the version's signing
        // DEK generation (review 522 #3336) AND authenticate `through == Some(ver.at)` instead of
        // trusting HEAD presence alone (review 522 #3355).
        let ckpt_key = parent_head.paths.checkpoint(parent, ver.at, ver.epoch);
        let existing_ckpt = bucket::get(&**bucket, &ckpt_key).await.map_err(|e| anyhow!("{e}"))?;
        let max_dek_gen = existing_ckpt.as_ref().and_then(|obj| {
            extent_frame::Frame::of(&obj.bytes).ok().map(|f| f.encryption.keyed().0.generation)
        });
        let parent_ring =
            resolve_ring_bounded(&**bucket, kms, parent, &parent_head, false, max_dek_gen)
                .await
                .map_err(|e| anyhow!("{e}"))?;

        if let Some(existing) = existing_ckpt {
            let decoded = checkpoint::decode_under(
                &existing.bytes,
                &parent_ring.of(parent.id),
                parent_head.paths,
            )
            .map_err(|e| anyhow!("{e}"))?;
            ensure!(
                decoded.through == Some(ver.at),
                "existing parent checkpoint {ckpt_key} has mismatched through {:?} (expected {})",
                decoded.through,
                ver.at
            );
        } else {
            let recovered = recovery::recover_version(&**bucket, parent, ver.at, &parent_ring)
                .await
                .map_err(|e| anyhow!("{e}"))?;
            let Some(encrypting) = parent_ring.encrypting_as(parent.id) else {
                return Err(anyhow!(Error::Kms(format!(
                    "missing DEK for parent {parent} to materialize fork checkpoint"
                ))));
            };
            let storage = bucket.storage_for(parent).await.map_err(|e| anyhow!("{e}"))?;
            let format = layout::format_for_storage(storage);
            let (ckpt_bytes, _) = checkpoint::encode_kept_as(&recovered.state, &encrypting, format);
            match bucket::create(&**bucket, &ckpt_key, ckpt_bytes)
                .await
                .map_err(|e| anyhow!("{e}"))?
            {
                Created::Created(_) => {}
                Created::Exists(existing) => {
                    let decoded = checkpoint::decode_under(
                        &existing.bytes,
                        &parent_ring.of(parent.id),
                        parent_head.paths,
                    )
                    .map_err(|e| anyhow!("{e}"))?;
                    ensure!(
                        decoded.through == Some(ver.at),
                        "existing parent checkpoint {ckpt_key} has mismatched through {:?}",
                        decoded.through
                    );
                }
            }
        }

        let (keks, deks, inherited) =
            prepare_fork_keys(kms, child, &parent_ring).await.map_err(|e| anyhow!("{e}"))?;
        let origin = Origin { parent, at: ver.at, epoch: ver.epoch };
        // Deterministic operation owner derived from (parent, at, version_id, child) so retrying
        // an interrupted fork resumes `Made::Forking` cleanly instead of hitting `Error::IdTaken`
        // (review 522 #3343).
        let mut owner_mix = parent.tenant ^ parent.id.rotate_left(17) ^ ver.at.rotate_left(31);
        owner_mix ^= version_id.rotate_left(7) ^ child.tenant.rotate_left(23) ^ child.id;
        owner_mix = owner_mix.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let owner = (owner_mix ^ (owner_mix >> 32)).max(1);
        let created_head = lifecycle::create_fork_head(
            &**bucket, origin, version_id, child, owner, kind, keks, deks, inherited,
        )
        .await
        .map_err(|e| anyhow!("{e}"))?;
        Ok(HeadSummary::from_head(child, &created_head))
    }

    pub fn device(&self) -> &Arc<BucketExtentDevice<B, C>> {
        &self.device
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    pub fn block_size(&self) -> u64 {
        self.blocks.block_size()
    }

    pub fn is_read_only(&self) -> bool {
        self.device.is_read_only()
    }

    pub fn is_fenced(&self) -> bool {
        self.device.is_fenced()
    }

    pub async fn size(&self) -> Result<u64, AnyError> {
        self.blocks.size_async().await
    }

    pub async fn info(&self) -> Result<CellInfo, AnyError> {
        let size = self.blocks.size_async().await?;
        let head = self.device.current_head().await;
        let state = self.device.state_snapshot();
        let origin = head.as_ref().and_then(Head::origin);
        // Report authoritative committed segment count for BOTH writable and read-only handles
        // (`head.end` if writer, else `state.through + 1` or 0; review 533 #3418).
        let committed_end = head
            .as_ref()
            .map(|h| h.end)
            .unwrap_or_else(|| state.through.map_or(0, |t| t.saturating_add(1)));
        Ok(CellInfo {
            cell: self.device.cell_id().to_string(),
            kind: self.kind.name(),
            read_only: self.device.is_read_only(),
            size,
            block_size: self.blocks.block_size(),
            fenced: self.device.is_fenced(),
            epoch: head.as_ref().map(|h| h.epoch.to_string()),
            token: head.as_ref().map(|h| h.token.to_string()),
            origin_parent: origin.map(|o| o.parent.to_string()),
            origin_at: origin.map(|o| o.at),
            end: Some(committed_end),
            swaps: head.as_ref().map(|h| h.swaps),
        })
    }

    fn current_snapshot_gen(&self) -> u64 {
        let committed_end = self.device.state_snapshot().through.map_or(0, |t| t.saturating_add(1));
        let local = self.mutation_gen.load(Ordering::Acquire);
        committed_end.wrapping_mul(1_000_003).wrapping_add(local)
    }

    fn ensure_not_closed_or_staging(&self, op: &str) -> Result<(), AnyError> {
        ensure!(!self.closed.load(Ordering::Acquire), "cell is closed");
        ensure!(
            self.staged_snapshot.lock().unwrap_or_else(|e| e.into_inner()).is_none(),
            "cannot {op} while a chunked kernel snapshot save is in progress"
        );
        Ok(())
    }

    /// Reads bytes starting at `offset` into `buf` (zero-filling any bytes past `size`).
    pub async fn read(&self, offset: u64, buf: &mut [u8]) -> Result<usize, AnyError> {
        let _guard = self.op_lock.lock().await;
        self.ensure_not_closed_or_staging("read")?;
        self.blocks.read_async(offset, buf).await
    }

    /// Writes `data` at `offset` (buffered in `BlockDevice` until [`Self::flush`]).
    pub async fn write(&self, offset: u64, data: &[u8]) -> Result<(), AnyError> {
        let _guard = self.op_lock.lock().await;
        self.ensure_not_closed_or_staging("write")?;
        self.mutation_gen.fetch_add(1, Ordering::AcqRel);
        self.blocks.write_async(offset, data).await
    }

    /// Discards `len` bytes at `offset` (whole blocks become sparse holes).
    pub async fn discard(&self, offset: u64, len: u64) -> Result<(), AnyError> {
        let _guard = self.op_lock.lock().await;
        self.ensure_not_closed_or_staging("discard")?;
        self.mutation_gen.fetch_add(1, Ordering::AcqRel);
        self.blocks.discard_async(offset, len).await
    }

    /// Zeroes `len` bytes at `offset`, punching whole blocks as sparse holes and zeroing partial
    /// edge blocks (`unkernel` `writeZeroes` semantics).
    pub async fn write_zeroes(&self, offset: u64, len: u64) -> Result<(), AnyError> {
        let _guard = self.op_lock.lock().await;
        self.ensure_not_closed_or_staging("write_zeroes")?;
        self.mutation_gen.fetch_add(1, Ordering::AcqRel);
        self.blocks.write_zeroes_async(offset, len).await
    }

    /// Resizes the block device to `size` bytes.
    pub async fn resize(&self, size: u64) -> Result<(), AnyError> {
        let _guard = self.op_lock.lock().await;
        self.ensure_not_closed_or_staging("resize")?;
        self.mutation_gen.fetch_add(1, Ordering::AcqRel);
        self.blocks.resize_async(size).await
    }

    /// Commits buffered writes/discards/resizes into a real `cladefs` segment, uploads it to the
    /// bucket, and conditionally swaps `head`.
    pub async fn flush(&self) -> Result<(), AnyError> {
        let _guard = self.op_lock.lock().await;
        self.ensure_not_closed_or_staging("flush")?;
        self.blocks.flush_async().await?;
        self.mutation_gen.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    /// Cuts a named read-only version of this cell (flushing pending writes first) and writes its
    /// checkpoint so forks open in O(1).
    pub async fn make_version(&self, keep_last: Option<u32>) -> Result<VersionInfo, AnyError> {
        let _guard = self.op_lock.lock().await;
        self.ensure_not_closed_or_staging("make_version")?;
        self.blocks.flush_async().await?;
        self.device.make_version(keep_last).await.map_err(|e| anyhow!("{e}"))
    }

    /// Marks version `version_id` as shared or unshared.
    pub async fn share_version(&self, version_id: u64, shared: bool) -> Result<(), AnyError> {
        self.device.share_version(version_id, shared).await.map_err(|e| anyhow!("{e}"))
    }

    /// Plans a boot-order prefetch from `cladefs` read evidence.
    pub async fn plan_boot_prefetch(
        &self,
        origin_override: Option<(Origin, u64)>,
        extra_units: &[Unit],
    ) -> Result<PrefetchPlan, AnyError> {
        self.device
            .plan_boot_prefetch(origin_override, extra_units)
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    /// Ingests a batch-fetched raw stored part into the local `PartCache` after verifying CRC32C,
    /// MAC, AES-GCM/XTS, and decompressing zstd.
    pub async fn ingest_prefetched_part(
        &self,
        key: &str,
        part_index: u64,
        stored_bytes: &[u8],
    ) -> Result<(), AnyError> {
        self.device
            .ingest_prefetched_part(key, part_index, stored_bytes)
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    /// Executes boot-order prefetch directly via `bucket` range reads.
    pub async fn prefetch_boot_order(
        &self,
        origin_override: Option<(Origin, u64)>,
        extra_units: &[Unit],
        concurrency: usize,
    ) -> Result<PrefetchStats, AnyError> {
        self.device
            .prefetch_boot_order(origin_override, extra_units, concurrency)
            .await
            .map_err(|e| anyhow!("{e}"))
    }

    /// Writes recorded boot-window reads as an encrypted `cladefs` read evidence recording.
    pub async fn flush_read_evidence(
        &self,
        origin_override: Option<(Origin, u64)>,
    ) -> Result<Option<String>, AnyError> {
        self.device.flush_read_evidence(origin_override).await.map_err(|e| anyhow!("{e}"))
    }

    /// Stages a slice of guest RAM into `self.blocks`, discarding all-zero whole 4 KiB pages and
    /// periodically staging dirty pages every [`SNAPSHOT_STAGE_BYTES`] without publishing a root
    /// (review 514 #3288).
    async fn write_ram_slice_staged(
        &self,
        ram_offset: u64,
        guest_ram_offset: u64,
        chunk: &[u8],
        dirty_since_stage: &mut usize,
    ) -> Result<(), AnyError> {
        let block = BLOCK_SIZE as usize;
        let mut cursor = 0usize;
        while cursor < chunk.len() {
            let cur_guest = guest_ram_offset
                .checked_add(cursor as u64)
                .context("snapshot RAM guest offset overflow")?;
            let dev_pos =
                ram_offset.checked_add(cur_guest).context("snapshot RAM device offset overflow")?;
            let aligned = cur_guest.is_multiple_of(block as u64);
            let next_step = if aligned {
                (cursor + block).min(chunk.len())
            } else {
                let to_boundary = block - (cur_guest as usize % block);
                (cursor + to_boundary).min(chunk.len())
            };
            let slice = &chunk[cursor..next_step];
            if aligned && slice.len() == block && slice.iter().all(|&b| b == 0) {
                let hole_start = cursor;
                cursor += block;
                while cursor + block <= chunk.len()
                    && chunk[cursor..cursor + block].iter().all(|&b| b == 0)
                {
                    cursor += block;
                }
                self.blocks.discard_async(dev_pos, (cursor - hole_start) as u64).await?;
            } else {
                let run_start = cursor;
                cursor = next_step;
                while cursor < chunk.len() && (cursor - run_start) < SNAPSHOT_STAGE_BYTES {
                    let cur_off = guest_ram_offset + cursor as u64;
                    let step = if cur_off.is_multiple_of(block as u64) {
                        (cursor + block).min(chunk.len())
                    } else {
                        let to_b = block - (cur_off as usize % block);
                        (cursor + to_b).min(chunk.len())
                    };
                    if cur_off.is_multiple_of(block as u64)
                        && step - cursor == block
                        && chunk[cursor..step].iter().all(|&b| b == 0)
                    {
                        break;
                    }
                    cursor = step;
                }
                let run_len = cursor - run_start;
                self.blocks.write_async(dev_pos, &chunk[run_start..cursor]).await?;
                *dirty_since_stage = dirty_since_stage.saturating_add(run_len);
                if *dirty_since_stage >= SNAPSHOT_STAGE_BYTES {
                    // Stage dirty pages into extents AND flush those provisional extents to the
                    // bucket WITHOUT changing `state.root`, releasing RAM immediately so multi-GiB
                    // snapshots stay bounded in O(SNAPSHOT_STAGE_BYTES) memory (review 522 #3345).
                    self.blocks.stage_async().await?;
                    self.device.flush().await?;
                    *dirty_since_stage = 0;
                }
            }
        }
        Ok(())
    }

    async fn stage_snapshot_header_and_meta(
        &self,
        metadata_json: &str,
        ram_len: u64,
    ) -> Result<(KernelSnapshotInfo, usize), AnyError> {
        ensure!(
            self.kind == Kind::Memory,
            "kernel snapshot save requires a Kind::Memory cell (got {})",
            self.kind.name()
        );
        ensure!(!self.is_read_only(), "memory cell is read-only");
        ensure!(!self.is_fenced(), "{}", Error::Fenced);
        let meta = metadata_json.as_bytes();
        ensure!(
            meta.len() <= MAX_KERNEL_SNAPSHOT_META_BYTES as usize,
            "kernel snapshot metadata {} bytes exceeds limit {MAX_KERNEL_SNAPSHOT_META_BYTES}",
            meta.len()
        );

        let block = BLOCK_SIZE as usize;
        let block_u64 = block as u64;
        let meta_pages = (meta.len() as u64).div_ceil(block_u64);
        let ram_offset = block_u64
            .checked_mul(1u64.checked_add(meta_pages).context("meta page overflow")?)
            .context("ram offset overflow")?;
        let total_size = ram_offset.checked_add(ram_len).context("snapshot total size overflow")?;

        let header = encode_kernel_snapshot_header(meta, ram_len);
        let info = decode_kernel_snapshot_header(&header)?;
        self.blocks.resize_async(total_size).await?;
        self.blocks.write_async(0, &header).await?;
        if !meta.is_empty() {
            self.blocks.write_async(block_u64, meta).await?;
            let rem = meta.len() % block;
            if rem != 0 {
                let pad = vec![0u8; block - rem];
                self.blocks.write_async(block_u64 + meta.len() as u64, &pad).await?;
            }
        }
        Ok((info, block + meta.len()))
    }

    /// Begins a chunked `KernelSnapshot` save so large multi-GiB guest RAM images can be streamed
    /// from JS without copying the whole guest RAM buffer into Wasm linear memory at once (review
    /// 514 #3261, #3288). Nothing is published until [`Self::commit_kernel_snapshot`].
    pub async fn begin_kernel_snapshot(
        &self,
        metadata_json: &str,
        ram_len: u64,
    ) -> Result<KernelSnapshotInfo, AnyError> {
        let _guard = self.op_lock.lock().await;
        self.ensure_not_closed_or_staging("begin_kernel_snapshot")?;
        // Flush any earlier acknowledged ordinary writes first so an abort of this snapshot
        // transaction never rolls back prior block writes (review 535 #3434).
        self.blocks.flush_async().await?;
        match self.stage_snapshot_header_and_meta(metadata_json, ram_len).await {
            Ok((info, dirty)) => {
                *self.staged_snapshot.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some(StagedSnapshot {
                        info: info.clone(),
                        next_offset: 0,
                        dirty_since_stage: dirty,
                    });
                Ok(info)
            }
            Err(err) => {
                let _ = self.blocks.abort_staged_async().await;
                Err(err)
            }
        }
    }

    /// Writes one contiguous chunk of guest RAM into an in-progress chunked `KernelSnapshot`
    /// started by [`Self::begin_kernel_snapshot`], enforcing contiguous coverage (`guest_ram_offset
    /// == next_offset`; review 522 #3346) and flushing provisional data extents every 16 MiB
    /// without publishing a root (review 522 #3345).
    pub async fn write_snapshot_chunk(
        &self,
        guest_ram_offset: u64,
        chunk: &[u8],
    ) -> Result<(), AnyError> {
        let _guard = self.op_lock.lock().await;
        ensure!(!self.closed.load(Ordering::Acquire), "cell is closed");
        let (ram_offset, ram_len, expected_offset, mut dirty) = {
            let st = self.staged_snapshot.lock().unwrap_or_else(|e| e.into_inner());
            let Some(active) = st.as_ref() else {
                bail!("no chunked kernel snapshot save is in progress");
            };
            (
                active.info.ram_offset,
                active.info.ram_len,
                active.next_offset,
                active.dirty_since_stage,
            )
        };
        if guest_ram_offset != expected_offset {
            self.staged_snapshot.lock().unwrap_or_else(|e| e.into_inner()).take();
            let _ = self.blocks.abort_staged_async().await;
            bail!(
                "non-contiguous snapshot chunk at {guest_ram_offset} (expected {expected_offset})"
            );
        }
        let end = guest_ram_offset
            .checked_add(chunk.len() as u64)
            .context("snapshot chunk offset overflow")?;
        if end > ram_len {
            self.staged_snapshot.lock().unwrap_or_else(|e| e.into_inner()).take();
            let _ = self.blocks.abort_staged_async().await;
            bail!("snapshot chunk {guest_ram_offset}..{end} exceeds ram_len {ram_len}");
        }
        if let Err(err) =
            self.write_ram_slice_staged(ram_offset, guest_ram_offset, chunk, &mut dirty).await
        {
            self.staged_snapshot.lock().unwrap_or_else(|e| e.into_inner()).take();
            let _ = self.blocks.abort_staged_async().await;
            return Err(err);
        }
        if let Some(active) =
            self.staged_snapshot.lock().unwrap_or_else(|e| e.into_inner()).as_mut()
        {
            active.next_offset = end;
            active.dirty_since_stage = dirty;
        }
        Ok(())
    }

    /// Atomically publishes an in-progress chunked `KernelSnapshot` via a single root flush,
    /// requiring that the entire declared `ram_len` was supplied (review 522 #3346).
    pub async fn commit_kernel_snapshot(&self) -> Result<KernelSnapshotInfo, AnyError> {
        let _guard = self.op_lock.lock().await;
        ensure!(!self.closed.load(Ordering::Acquire), "cell is closed");
        let active = self
            .staged_snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .ok_or_else(|| anyhow!("no chunked kernel snapshot save is in progress"))?;
        if active.next_offset != active.info.ram_len {
            let _ = self.blocks.abort_staged_async().await;
            bail!(
                "incomplete kernel snapshot RAM ({} of {} bytes written)",
                active.next_offset,
                active.info.ram_len
            );
        }
        if let Err(err) = self.blocks.flush_async().await {
            let _ = self.blocks.abort_staged_async().await;
            return Err(err);
        }
        self.mutation_gen.fetch_add(1, Ordering::AcqRel);
        let mut info = active.info;
        info.commit_gen = self.current_snapshot_gen();
        Ok(info)
    }

    /// Aborts an in-progress chunked `KernelSnapshot` save and discards its staged pages/extents.
    /// No-op when no snapshot save is active so duplicate SDK cleanup never discards unrelated
    /// ordinary block writes (review 533 #3420).
    pub async fn abort_kernel_snapshot(&self) -> Result<(), AnyError> {
        let _guard = self.op_lock.lock().await;
        let was_active =
            self.staged_snapshot.lock().unwrap_or_else(|e| e.into_inner()).take().is_some();
        if was_active {
            self.blocks.abort_staged_async().await?;
        }
        Ok(())
    }

    /// Saves an `unkernel` `KernelSnapshot` (JSON metadata + sparse guest RAM image) into a
    /// `Kind::Memory` cell, punching all-zero 4 KiB guest RAM pages as sparse holes, staging
    /// bounded chunks so memory stays bounded, and publishing atomically under `self.op_lock`
    /// (review 514 #3261, #3288).
    pub async fn save_kernel_snapshot(
        &self,
        metadata_json: &str,
        ram: &[u8],
    ) -> Result<KernelSnapshotInfo, AnyError> {
        let _guard = self.op_lock.lock().await;
        self.ensure_not_closed_or_staging("save_kernel_snapshot")?;
        // Flush any earlier acknowledged ordinary writes first so a failed save's rollback never
        // discards prior block writes (review 535 #3434).
        self.blocks.flush_async().await?;
        let result: Result<KernelSnapshotInfo, AnyError> = async {
            let (mut info, mut dirty) =
                self.stage_snapshot_header_and_meta(metadata_json, ram.len() as u64).await?;
            self.write_ram_slice_staged(info.ram_offset, 0, ram, &mut dirty).await?;
            self.blocks.flush_async().await?;
            self.mutation_gen.fetch_add(1, Ordering::AcqRel);
            info.commit_gen = self.current_snapshot_gen();
            Ok(info)
        }
        .await;
        if result.is_err() {
            let _ = self.blocks.abort_staged_async().await;
        }
        result
    }

    /// Loads and validates an `unkernel` `KernelSnapshot`'s header, JSON metadata, and full
    /// committed RAM extent from a `Kind::Memory` cell (verifying magic, version, metadata CRC32C,
    /// and that `ram_offset + ram_len <= committed_size`; review 514 #3262, review 522 #3347).
    pub async fn load_kernel_snapshot(&self) -> Result<KernelSnapshotLoad, AnyError> {
        let _guard = self.op_lock.lock().await;
        self.ensure_not_closed_or_staging("load_kernel_snapshot")?;
        ensure!(
            self.kind == Kind::Memory,
            "load_kernel_snapshot requires a Kind::Memory cell (got {})",
            self.kind.name()
        );
        let committed_size = self.blocks.size_async().await?;
        let mut page0 = [0u8; BLOCK_SIZE as usize];
        let n = self.blocks.read_async(0, &mut page0).await?;
        ensure!(n >= 32, "memory cell too small for kernel snapshot header ({n} bytes)");
        let mut info = decode_kernel_snapshot_header(&page0)?;
        info.commit_gen = self.current_snapshot_gen();
        let ram_end = info
            .ram_offset
            .checked_add(info.ram_len)
            .context("kernel snapshot RAM extent overflow")?;
        ensure!(
            ram_end <= committed_size,
            "kernel snapshot RAM extent ({} + {} = {ram_end}) exceeds committed cell size {committed_size}",
            info.ram_offset,
            info.ram_len
        );
        let mut meta = vec![0u8; info.metadata_bytes as usize];
        if !meta.is_empty() {
            let got = self.blocks.read_async(u64::from(BLOCK_SIZE), &mut meta).await?;
            ensure!(
                got == meta.len(),
                "truncated kernel snapshot metadata ({got} < {})",
                meta.len()
            );
        }
        let actual_crc = extent_frame::crc(&meta);
        ensure!(
            actual_crc == info.metadata_crc32c,
            "kernel snapshot metadata CRC32C mismatch (expected {:#010x}, got {actual_crc:#010x})",
            info.metadata_crc32c
        );
        let metadata_json =
            String::from_utf8(meta).context("kernel snapshot metadata not UTF-8")?;
        Ok(KernelSnapshotLoad { info, metadata_json })
    }

    /// Reads guest RAM slice `[guest_ram_offset .. guest_ram_offset + buf.len()]` from a
    /// `Kind::Memory` cell holding a `KernelSnapshot`, requiring a full read for every in-bounds
    /// request (review 514 #3262).
    pub async fn read_snapshot_ram(
        &self,
        snapshot: &KernelSnapshotInfo,
        guest_ram_offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, AnyError> {
        let _guard = self.op_lock.lock().await;
        self.ensure_not_closed_or_staging("read_snapshot_ram")?;
        let current_gen = self.current_snapshot_gen();
        ensure!(
            snapshot.commit_gen == current_gen,
            "kernel snapshot generation changed during restore (loaded {}, current {current_gen})",
            snapshot.commit_gen
        );
        let end =
            guest_ram_offset.checked_add(buf.len() as u64).context("snapshot RAM read overflow")?;
        ensure!(
            end <= snapshot.ram_len,
            "snapshot RAM read {guest_ram_offset}..{end} exceeds ram_len {}",
            snapshot.ram_len
        );
        let dev_off = snapshot
            .ram_offset
            .checked_add(guest_ram_offset)
            .context("snapshot RAM device offset overflow")?;
        let n = self.blocks.read_async(dev_off, buf).await?;
        ensure!(
            n == buf.len(),
            "truncated kernel snapshot RAM read at {guest_ram_offset} ({n} < {})",
            buf.len()
        );
        Ok(n)
    }

    /// Flushes and closes the cell cleanly, latching `closed = true` once durable close succeeds
    /// (review 522 #3354).
    pub async fn close(&self) -> Result<(), AnyError> {
        let _guard = self.op_lock.lock().await;
        if self.closed.load(Ordering::Acquire) {
            return Ok(());
        }
        if self.staged_snapshot.lock().unwrap_or_else(|e| e.into_inner()).take().is_some() {
            let _ = self.blocks.abort_staged_async().await;
        }
        if !self.is_read_only() && !self.is_fenced() {
            self.blocks.flush_async().await?;
        }
        self.blocks.close_async().await?;
        self.closed.store(true, Ordering::Release);
        Ok(())
    }
}

/// Thin `Arc` adapter implementing `storage_device::Device` so [`CladefsCell`] retains a direct
/// handle to [`BucketExtentDevice`] for versioning, prefetching, and fencing checks alongside
/// [`BlockDevice`].
struct DeviceRef<B: Bucket + 'static, C: PartCache + 'static>(Arc<BucketExtentDevice<B, C>>);

#[cfg_attr(not(target_family = "wasm"), async_trait::async_trait)]
#[cfg_attr(target_family = "wasm", async_trait::async_trait(?Send))]
impl<B: Bucket + 'static, C: PartCache + 'static> storage_device::Device for DeviceRef<B, C> {
    fn allocate_buffer(&self, size: usize) -> storage_device::buffer::BufferFuture<'_> {
        self.0.allocate_buffer(size)
    }

    fn block_size(&self) -> u32 {
        self.0.block_size()
    }

    fn block_count(&self) -> u64 {
        self.0.block_count()
    }

    fn storage_version(&self) -> Option<u32> {
        self.0.storage_version()
    }

    async fn read(
        &self,
        extent: storage_device::ExtentId,
        offset: u64,
        buffer: storage_device::buffer::MutableBufferRef<'_>,
    ) -> Result<(), AnyError> {
        self.0.read(extent, offset, buffer).await
    }

    async fn write_with_opts(
        &self,
        extent: storage_device::ExtentId,
        offset: u64,
        buffer: storage_device::buffer::BufferRef<'_>,
        write_opts: storage_device::WriteOptions<'_>,
    ) -> Result<(), AnyError> {
        self.0.write_with_opts(extent, offset, buffer, write_opts).await
    }

    async fn write_slices_with_opts(
        &self,
        extent: storage_device::ExtentId,
        offset: u64,
        slices: &[&[u8]],
        write_opts: storage_device::WriteOptions<'_>,
    ) -> Result<(), AnyError> {
        self.0.write_slices_with_opts(extent, offset, slices, write_opts).await
    }

    fn cell(&self) -> u64 {
        self.0.cell()
    }

    async fn next_sequence(&self) -> Result<u64, AnyError> {
        self.0.next_sequence().await
    }

    async fn sequence_floor(&self) -> Result<u64, AnyError> {
        self.0.sequence_floor().await
    }

    async fn free(&self, extent: storage_device::ExtentId) -> Result<(), AnyError> {
        self.0.free(extent).await
    }

    async fn root(&self) -> Result<Vec<u8>, AnyError> {
        self.0.root().await
    }

    async fn commit_root(&self, root: &[u8]) -> Result<(), AnyError> {
        self.0.commit_root(root).await
    }

    async fn commit_root_with_capacity(&self, root: &[u8], capacity: u64) -> Result<(), AnyError> {
        self.0.commit_root_with_capacity(root, capacity).await
    }

    async fn close(&self) -> Result<(), AnyError> {
        self.0.close().await
    }

    async fn flush(&self) -> Result<(), AnyError> {
        self.0.flush().await
    }

    fn is_read_only(&self) -> bool {
        self.0.is_read_only()
    }

    fn atomic_commits(&self) -> bool {
        self.0.atomic_commits()
    }
}
