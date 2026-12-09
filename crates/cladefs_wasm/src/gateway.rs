// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Pure-Rust Cloudflare Worker gateway helpers:
//! - [`GatewayBucketKms`]: real `cladefs` BucketKms (`tenants/<T>/kek` wrapped under
//!   `CLADEFS_MASTER_KEY`, 100% wire-compatible with `bucket_cell::bucket_kms::BucketKms`)
//! - [`classify_key`]: authoritative `bucket_cell::layout::kind` classification for HTTP caching
//!   (`Cache-Control: immutable` on sealed write-once objects) and access-control enforcement
//! - [`inspect_head`]: authoritative bincode `Head` inspection for fencing token coordination and
//!   version listing without duplicating format parsing in TypeScript (board 15939).

use crate::kms::{KmsBridge, resolve_ring};
use base32_id::Short;
use bucket_cell::bucket::{self, Bucket, BucketFuture, Created};
use bucket_cell::checkpoint;
use bucket_cell::layout::{self, CellId, Head, Keys as _};
use bucket_cell::object;
use bucket_cell::record::Made;
use bucket_cell::{Error, gates, head, identity, keys, recovery, states};
use extent_frame::KeyId;
use extent_keys::kms::bucket::{self as kms_bucket, KekObject, TenantKek};
use extent_keys::kms::master::MasterKeys;
use extent_keys::{Secret, Wrapped};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Pure-Rust implementation of `cladefs`'s BucketKms (`tenants/<tenant>/kek` sealed under
/// `CLADEFS_MASTER_KEY`), usable inside Cloudflare Workers (wasm32) and native tests.
pub struct GatewayBucketKms<B: Bucket> {
    bucket: Arc<B>,
    master_keys: Arc<MasterKeys>,
}

impl<B: Bucket> GatewayBucketKms<B> {
    pub fn new(bucket: Arc<B>, master_keys: MasterKeys) -> Self {
        Self { bucket, master_keys: Arc::new(master_keys) }
    }

    async fn bucket_identity(&self) -> Result<u64, Error> {
        match identity::get(&*self.bucket).await? {
            Some(id) => Ok(id.id),
            None => Ok(0),
        }
    }

    /// Reads (or creates on first wrap) `tenant`'s KEK object from `tenants/<tenant>/kek`.
    async fn tenant_kek(&self, tenant: u64, create_if_missing: bool) -> Result<TenantKek, Error> {
        let key = layout::kek(tenant);
        if let Some(obj) = bucket::get(&*self.bucket, &key).await? {
            let decoded =
                KekObject::decode(tenant, &obj.bytes).map_err(|err| Error::Kms(err.to_string()))?;
            return decoded.open(&self.master_keys).map_err(|err| Error::Kms(err.to_string()));
        }
        if !create_if_missing {
            return Err(Error::Kms(format!("tenant {tenant}: no KEK object in bucket")));
        }
        let fresh = TenantKek::random();
        let bytes = KekObject::seal(self.master_keys.newest(), tenant, &fresh);
        match bucket::create(&*self.bucket, &key, bytes).await? {
            Created::Created(_) => Ok(fresh),
            Created::Exists(obj) => {
                let decoded = KekObject::decode(tenant, &obj.bytes)
                    .map_err(|err| Error::Kms(err.to_string()))?;
                decoded.open(&self.master_keys).map_err(|err| Error::Kms(err.to_string()))
            }
        }
    }

    /// Wraps `key` under `tenant`'s bucket KEK, returning the exact `fxkb` format Linux `cladefsd`
    /// unwraps.
    pub async fn wrap_for_tenant(&self, tenant: u64, key: &Secret) -> Result<Wrapped, Error> {
        let bucket_id = self.bucket_identity().await?;
        let kek = self.tenant_kek(tenant, true).await?;
        Ok(kms_bucket::wrap(tenant, bucket_id, &kek, key))
    }

    /// Unwraps `wrapped` under `tenant`'s bucket KEK.
    pub async fn unwrap_for_tenant(&self, tenant: u64, wrapped: &Wrapped) -> Result<Secret, Error> {
        let bucket_id = self.bucket_identity().await?;
        let kek = self.tenant_kek(tenant, false).await?;
        kms_bucket::unwrap(tenant, bucket_id, &kek, wrapped)
            .map_err(|err| Error::Kms(format!("tenant {tenant}: {err}")))
    }
}

impl<B: Bucket + 'static> KmsBridge for GatewayBucketKms<B> {
    fn wrap_kek<'a>(
        &'a self,
        cell: CellId,
        key: &'a Secret,
    ) -> BucketFuture<'a, Result<Wrapped, Error>> {
        Box::pin(async move { self.wrap_for_tenant(cell.tenant, key).await })
    }

    fn unwrap_kek<'a>(
        &'a self,
        cell: CellId,
        wrapped: &'a Wrapped,
    ) -> BucketFuture<'a, Result<Secret, Error>> {
        Box::pin(async move { self.unwrap_for_tenant(cell.tenant, wrapped).await })
    }
}

/// Authoritative key classification for the Cloudflare Worker gateway's routing, caching, and
/// authorization decisions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyClassification {
    pub kind: &'static str,
    /// Write-once sealed object safe to cache with `Cache-Control: private, max-age=31536000, immutable`.
    pub immutable: bool,
    /// Whether a browser client may read this key (subject to tenant/cell authorization).
    pub browser_readable: bool,
    /// Whether a browser client may write this key (subject to tenant/cell authorization).
    pub browser_writable: bool,
    /// Whether writes to this key MUST be `If-None-Match: *` create-only (never overwritten).
    pub create_only: bool,
    /// Owning tenant ID (canonical base32 short string) if the key belongs to a tenant/cell.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// Owning cell ID (`TENANT/CELL` canonical base32 string) if the key belongs to a cell.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cell: Option<String>,
    /// True when the owning cell belongs to `layout::DEFAULT_TENANT`.
    pub default_tenant: bool,
    /// Segment index (`segment` or version `at`) for segment/extent/checkpoint/reference/evidence keys.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub segment: Option<u64>,
    /// Writer epoch for segment/extent/checkpoint keys.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epoch: Option<u64>,
    /// Canonical child cell ID (`TENANT/CELL`) for `Reference` keys.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference_child: Option<String>,
    /// Canonical submitting tenant ID (base32 short string) for `Evidence` keys.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_tenant: Option<String>,
}

/// Classifies a bucket object `key` using `bucket_cell::layout::kind` and `layout::owner`.
pub fn classify_key(key: &str) -> KeyClassification {
    if key == layout::FORMATS {
        return KeyClassification {
            kind: "formats",
            immutable: false,
            browser_readable: true,
            browser_writable: false,
            create_only: false,
            tenant: None,
            cell: None,
            default_tenant: false,
            segment: None,
            epoch: None,
            reference_child: None,
            evidence_tenant: None,
        };
    }
    if key == layout::EVENTS {
        return KeyClassification {
            kind: "events",
            immutable: false,
            browser_readable: false,
            browser_writable: false,
            create_only: false,
            tenant: None,
            cell: None,
            default_tenant: false,
            segment: None,
            epoch: None,
            reference_child: None,
            evidence_tenant: None,
        };
    }

    let kind = layout::kind(key);
    let owner = layout::owner(key);
    let cell = owner.map(|c| c.to_string());
    let default_tenant = owner.is_some_and(|c| c.tenant == layout::DEFAULT_TENANT);
    let tenant = match &kind {
        layout::Kind::Kek { tenant } => Some(Short(*tenant).to_string()),
        _ => owner.map(|c| Short(c.tenant).to_string()),
    };
    let (segment, epoch, reference_child, evidence_tenant) = match &kind {
        layout::Kind::Segment { segment, epoch, .. }
        | layout::Kind::Extent { segment, epoch, .. }
        | layout::Kind::Checkpoint { segment, epoch, .. } => {
            (Some(*segment), Some(*epoch), None, None)
        }
        layout::Kind::Reference { at, child, .. } => {
            (Some(*at), None, Some(child.to_string()), None)
        }
        layout::Kind::Evidence { at, tenant, .. } => {
            (Some(*at), None, None, Some(Short(*tenant).to_string()))
        }
        _ => (None, None, None, None),
    };

    let (immutable, browser_readable, browser_writable, create_only) = match kind {
        layout::Kind::Segment { .. }
        | layout::Kind::Extent { .. }
        | layout::Kind::Checkpoint { .. } => (true, true, true, true),
        layout::Kind::Evidence { .. } => (true, true, true, true),
        layout::Kind::Reference { .. } => (true, true, true, true),
        layout::Kind::Head { .. } => (false, true, true, false),
        layout::Kind::Identity | layout::Kind::Buckets => (false, true, false, false),
        // Never expose KEK objects, GC leases, retired marks, ephemeral indexes, or unknown keys
        // directly to untrusted browser clients.
        layout::Kind::Kek { .. }
        | layout::Kind::CollectorLease { .. }
        | layout::Kind::Retired { .. }
        | layout::Kind::Pin { .. }
        | layout::Kind::ReaderPin { .. }
        | layout::Kind::Hold { .. }
        | layout::Kind::Mirror { .. }
        | layout::Kind::Ephemeral { .. }
        | layout::Kind::EphemeralIndex { .. }
        | layout::Kind::Decommissioned { .. }
        | layout::Kind::ObjectIds { .. }
        | layout::Kind::Wal { .. }
        | layout::Kind::SharedWal { .. }
        // cladefs: a writer's per-epoch state (doc-33): not the browser's until the gateway
        // validates each state create against the one before (doc-33, Readers).
        | layout::Kind::State { .. }
        // cladefs: a zonal made record (doc-33): in a zonal bucket, never the browser's.
        | layout::Kind::Made { .. }
        | layout::Kind::Former { .. }
        | layout::Kind::Unknown => (false, false, false, false),
    };

    KeyClassification {
        kind: kind.name(),
        immutable,
        browser_readable,
        browser_writable,
        create_only,
        tenant,
        cell,
        default_tenant,
        segment,
        epoch,
        reference_child,
        evidence_tenant,
    }
}

/// Summary of one named version on a cell's head.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionSummary {
    pub id: String,
    pub at: u64,
    pub epoch: u64,
    pub shared: bool,
}

/// Decoded summary of a cell's `Head` for gateway coordination and browser inspection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HeadSummary {
    pub cell: String,
    pub format: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<&'static str>,
    pub epoch: String,
    pub holder: String,
    pub token: String,
    pub end: u64,
    pub swaps: u64,
    pub deleted: bool,
    pub shredded: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin_parent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin_epoch: Option<u64>,
    pub versions: Vec<VersionSummary>,
    pub default_tenant: bool,
    pub forking: bool,
    pub promoting: bool,
}

/// Decodes raw `head` bytes for `cell` and returns a JSON-safe [`HeadSummary`] (all 64-bit
/// identifiers/tokens encoded as decimal/base32 strings so JS IEEE-754 never truncates them).
pub fn inspect_head(cell: CellId, bytes: &[u8]) -> Result<HeadSummary, Error> {
    let head = match Head::decode(cell, bytes) {
        // cladefs: a format this build reads, refused as a head: a taking record of 39, whose
        // progress is in states the browser reads none of (doc-33; review 709).
        Err(Error::Format { format, .. }) if layout::FORMAT.check(format).is_ok() => {
            return Err(Error::Read(format!(
                "cell {cell} is of bucket layout {format}, which the browser client neither \
                 writes nor forks yet (doc-33, board 16391); open it on a host"
            )));
        }
        head => head?,
    };
    Ok(HeadSummary::from_head(cell, &head))
}

impl HeadSummary {
    pub fn from_head(cell: CellId, head: &Head) -> Self {
        let origin = head.origin();
        Self {
            cell: cell.to_string(),
            format: head.format,
            kind: head.kind.map(|k| k.name()),
            epoch: head.epoch.to_string(),
            holder: head.holder.to_string(),
            token: head.token.to_string(),
            end: head.end,
            swaps: head.swaps,
            deleted: head.deleted(),
            shredded: head.shredded,
            origin_parent: origin.map(|o| o.parent.to_string()),
            origin_at: origin.map(|o| o.at),
            origin_epoch: origin.map(|o| o.epoch),
            versions: head
                .versions
                .iter()
                .map(|v| VersionSummary {
                    id: Short(v.id).to_string(),
                    at: v.at,
                    epoch: v.epoch,
                    shared: v.shared,
                })
                .collect(),
            default_tenant: cell.tenant == layout::DEFAULT_TENANT,
            forking: head.forking().is_some(),
            promoting: head.promoting.is_some(),
        }
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Result of verifying whether a wrapped KEK belongs to `cell`'s authoritative R2 `head` (review
/// 514 #3249, review 522 #3336).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KekHeadCheck {
    pub cell: String,
    pub present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kek_generation: Option<u32>,
    /// True when this KEK generation is actually referenced by at least one DEK within
    /// `max_shared_dek_gen` (or an inherited DEK), preventing foreign shared-version readers from
    /// unwrapping newer post-share KEK generations (review 522 #3336).
    pub allowed_for_shared: bool,
    pub deleted: bool,
    pub shredded: bool,
    pub forking: bool,
    pub promoting: bool,
    pub default_tenant: bool,
    pub has_shared_versions: bool,
}

/// Decodes `head_bytes` for `cell` and checks whether `wrapped` matches a KEK actually stored in
/// `head.keks`, whether the head is live, and (for foreign shared-version unwraps) whether the
/// KEK generation is bounded to `max_shared_dek_gen` (review 514 #3249, review 522 #3336).
pub fn verify_head_kek(
    cell: CellId,
    head_bytes: &[u8],
    wrapped: &[u8],
    max_shared_dek_gen: Option<u32>,
) -> Result<KekHeadCheck, Error> {
    let head = Head::decode(cell, head_bytes)?;
    let kek_generation =
        head.keks.iter().find(|k| k.wrapped.0.as_slice() == wrapped).map(|k| k.generation);
    let present = kek_generation.is_some();
    let has_shared_versions = head.versions.iter().any(|v| v.shared);
    let default_tenant = cell.tenant == layout::DEFAULT_TENANT;
    let allowed_for_shared = match kek_generation {
        Some(kek_gen) => match max_shared_dek_gen {
            Some(max_gen) => {
                head.deks.iter().any(|d| d.kek == kek_gen && d.generation <= max_gen)
                    || head.inherited.iter().any(|i| i.dek.kek == kek_gen)
            }
            None if default_tenant || has_shared_versions => {
                head.deks.iter().any(|d| d.kek == kek_gen)
                    || head.inherited.iter().any(|i| i.dek.kek == kek_gen)
            }
            None => false,
        },
        None => false,
    };
    Ok(KekHeadCheck {
        cell: cell.to_string(),
        present,
        kek_generation,
        allowed_for_shared,
        deleted: head.deleted(),
        shredded: head.shredded,
        forking: head.forking().is_some(),
        promoting: head.promoting.is_some(),
        default_tenant,
        has_shared_versions,
    })
}

/// Exclusive byte range `[start, end)` within a stored R2 object.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ByteSpan {
    pub start: u64,
    pub end: u64,
}

/// Authorized stored-byte scope for one live R2 object referenced by an authenticated checkpoint
/// (review 533 #3408).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveObjectScope {
    pub key: String,
    /// True when the entire object is live (own-extent object or segment whose parts are all live).
    pub full_object: bool,
    /// Authenticated tail byte span `[tail.start, tail.end)` of the object.
    pub tail_start: u64,
    pub tail_end: u64,
    /// Sorted, merged exclusive stored-byte spans of live parts (plus tail) allowed to foreign
    /// readers when `full_object` is false.
    pub allowed_ranges: Vec<ByteSpan>,
}

/// Authenticated live object-key and DEK-generation scope extracted from a MAC-verified checkpoint
/// (review 522 #3334, #3335, #3336; review 533 #3408, #3410, #3411).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckpointScope {
    pub through: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_live_dek_gen: Option<u32>,
    pub live_keys: Vec<String>,
    pub live_objects: Vec<LiveObjectScope>,
}

fn merge_spans(mut spans: Vec<(u64, u64)>) -> Vec<ByteSpan> {
    spans.sort_unstable();
    let mut merged: Vec<ByteSpan> = Vec::with_capacity(spans.len());
    for (start, end) in spans {
        if end <= start {
            continue;
        }
        if let Some(last) = merged.last_mut()
            && start <= last.end
        {
            last.end = last.end.max(end);
        } else {
            merged.push(ByteSpan { start, end });
        }
    }
    merged
}

/// Authenticates `checkpoint_bytes` against `target_cell`'s live R2 `head` and KMS ring via
/// `checkpoint::decode_under`, requires `state.through == Some(expected_at)`, and bounds R2
/// subrequests to O(1) (review 533 #3408, #3410, #3411; review 535 #3435, #3436):
/// - When `only_key` is `Some(k)`: inspects `object::tail` ONLY for `k` (1 R2 subrequest) and
///   validates every live extent's `[offset, offset + len)` against `parts.frame.data_len` with
///   checked arithmetic before expanding part indices.
/// - When `only_key` is `None`: returns `live_keys` from `state.extents` with zero tail fetches,
///   and when `need_dek_cap` is true resolves `max_live_dek_gen` in O(1) (directly from head when
///   `deks.len() == 1`, or by probing up to 8 newest own-cell live objects + checkpoint signer).
pub async fn inspect_authenticated_checkpoint_scope<B: Bucket + 'static>(
    bucket: Arc<B>,
    master_keys: MasterKeys,
    target_cell: CellId,
    expected_at: u64,
    checkpoint_bytes: &[u8],
    only_key: Option<&str>,
    need_dek_cap: bool,
) -> Result<CheckpointScope, Error> {
    let Some(target_head) = head::get(&*bucket, target_cell).await? else {
        return Err(Error::NoCell);
    };
    if target_head.deleted() {
        return Err(Error::Deleted);
    }
    if target_head.shredded {
        return Err(keys::shredded(target_cell));
    }
    if target_head.forking().is_some() {
        return Err(Error::NoCell);
    }
    if target_head.promoting.is_some() {
        return Err(Error::Read(format!("cell {target_cell} is mid-promotion")));
    }
    if target_head.deks.is_empty() && !target_head.keks.is_empty() {
        return Err(Error::Corrupt(format!("cell {target_cell} has KEKs without DEKs")));
    }
    if target_head.deks.is_empty() && target_head.origin().is_some() {
        return Err(Error::Corrupt(format!(
            "cell {target_cell} has no own DEKs on head for authenticated checkpoint inspection"
        )));
    }

    let kms = GatewayBucketKms::new(Arc::clone(&bucket), master_keys);
    let ring = resolve_ring(&*bucket, &kms, target_cell, &target_head, false).await?;
    let state =
        checkpoint::decode_under(checkpoint_bytes, &ring.of(target_cell.id), target_head.paths)?;
    if state.through != Some(expected_at) {
        return Err(Error::Corrupt(format!(
            "checkpoint through {:?} does not match expected cut {expected_at}",
            state.through
        )));
    }

    // Group live plaintext extent intervals `[offset, offset + len)` by storage object key,
    // rejecting arithmetic overflow up front (review 535 #3435).
    let mut by_key: BTreeMap<String, Vec<(u64, u64)>> = BTreeMap::new();
    for loc in state.extents.values() {
        let end = loc.offset.checked_add(loc.len).ok_or_else(|| {
            Error::Corrupt(format!("checkpoint extent range overflow on {}", loc.key))
        })?;
        by_key.entry(loc.key.to_string()).or_default().push((loc.offset, end));
    }

    let mut max_live_dek_gen: Option<u32> = None;
    let mut live_objects = Vec::new();

    // O(1) single-object inspection path for GET/HEAD/batch (review 535 #3436).
    if let Some(req_key) = only_key
        && let Some(intervals) = by_key.get(req_key)
    {
        let owner = layout::owner(req_key)
            .ok_or_else(|| Error::Corrupt(format!("checkpoint live key {req_key} has no owner")))?;
        let Some(tail) = object::tail(&*bucket, req_key).await? else {
            return Err(Error::Lost(req_key.to_string()));
        };
        let parts = tail.open(&ring.of(owner.id))?;
        let tail_span = parts.frame.tail();
        let data_len = parts.frame.data_len;
        let total_parts = parts.frame.parts();

        // Validate every extent interval against authenticated `data_len` BEFORE expanding part
        // indices so malformed checkpoints cannot OOM or spoof `all_parts_live` (review 535 #3435).
        for &(start, end) in intervals {
            if end > data_len {
                return Err(Error::Corrupt(format!(
                    "checkpoint extent {start}..{end} exceeds authenticated data_len {data_len} on {req_key}"
                )));
            }
        }

        if matches!(layout::kind(req_key), layout::Kind::Extent { .. }) {
            live_objects.push(LiveObjectScope {
                key: req_key.to_string(),
                full_object: true,
                tail_start: tail_span.start,
                tail_end: tail_span.end,
                allowed_ranges: vec![ByteSpan { start: 0, end: tail_span.end }],
            });
        } else {
            let mut live_part_indices = BTreeSet::new();
            for &(start, end) in intervals {
                if end <= start {
                    continue;
                }
                for p_idx in parts.frame.parts_of(start..end) {
                    if p_idx >= total_parts {
                        return Err(Error::Corrupt(format!(
                            "checkpoint extent part index {p_idx} >= total parts {total_parts} on {req_key}"
                        )));
                    }
                    live_part_indices.insert(p_idx);
                }
            }
            let all_parts_live = total_parts > 0 && live_part_indices.len() as u64 == total_parts;
            let mut raw_spans = Vec::with_capacity(live_part_indices.len() + 1);
            for p_idx in live_part_indices {
                let part = parts.part(p_idx)?;
                let p_end = part.stored.offset.checked_add(part.stored.len).ok_or_else(|| {
                    Error::Corrupt(format!("stored part range overflow on {req_key}"))
                })?;
                raw_spans.push((part.stored.offset, p_end));
            }
            raw_spans.push((tail_span.start, tail_span.end));
            live_objects.push(LiveObjectScope {
                key: req_key.to_string(),
                full_object: all_parts_live,
                tail_start: tail_span.start,
                tail_end: tail_span.end,
                allowed_ranges: merge_spans(raw_spans),
            });
        }
    }

    // O(1) DEK cap resolution for `/v1/kms/unwrap` (review 535 #3436).
    if need_dek_cap {
        if target_head.deks.len() == 1 {
            max_live_dek_gen = Some(target_head.deks[0].generation);
        } else {
            let mut own_keys: Vec<(u64, &String)> = by_key
                .keys()
                .filter_map(|k| {
                    if layout::owner(k) != Some(target_cell) {
                        return None;
                    }
                    let seg = match layout::kind(k) {
                        layout::Kind::Segment { segment, .. }
                        | layout::Kind::Extent { segment, .. } => segment,
                        _ => 0,
                    };
                    Some((seg, k))
                })
                .collect();
            own_keys.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(a.1)));
            for &(_, key) in own_keys.iter().take(8) {
                if let Some(tail) = object::tail(&*bucket, key).await? {
                    let parts = tail.open(&ring.of(target_cell.id))?;
                    let g = parts.frame.encryption.keyed().0.generation;
                    max_live_dek_gen = Some(max_live_dek_gen.map_or(g, |cur| cur.max(g)));
                }
            }
            if max_live_dek_gen.is_none()
                && let Ok(frame) = extent_frame::Frame::of(checkpoint_bytes)
            {
                max_live_dek_gen = Some(frame.encryption.keyed().0.generation);
            }
        }
    }

    Ok(CheckpointScope {
        through: expected_at,
        max_live_dek_gen,
        live_keys: by_key.into_keys().collect(),
        live_objects,
    })
}

/// Parent-version metadata returned by [`validate_head_transition`] whenever a head birth or CAS
/// touches fork lineage (`Made::Forking` or `Made::Forking -> Made::Clone`), so the gateway can
/// verify parent version/sharing policy and durable clone reference existence server-side (review
/// 522 #3340).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ForkOriginCheck {
    pub parent: String,
    pub at: u64,
    pub epoch: u64,
    pub version_id: String,
    pub reference_key: String,
}

/// Validated `Head` transition metadata returned by [`validate_head_transition`] for gateway-side
/// fencing, storage-ratchet, fork-protocol, and KEK registration enforcement (review 514 #3249,
/// #3251; review 522 #3339, #3340, #3341).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HeadTransition {
    pub cell: String,
    pub is_create: bool,
    pub is_takeover: bool,
    pub is_fork_finalize: bool,
    pub prev_token: String,
    pub next_token: String,
    pub prev_holder: String,
    pub next_holder: String,
    pub prev_epoch: String,
    pub next_epoch: String,
    /// Hex-encoded wrapped KEK bytes newly introduced in `next.keks` (must be registered for this
    /// `cell` via `/v1/kms/wrap` before the gateway accepts the head write).
    pub added_keks: Vec<String>,
    /// Present when birthing `Made::Forking` or finalizing `Made::Forking -> Made::Clone`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fork_check: Option<ForkOriginCheck>,
}

/// Validates a client-submitted `head` creation (`prev_bytes = None`) or conditional CAS update
/// (`prev_bytes = Some(...)`) server-side against the bucket's `formats` storage ratchet, active
/// fast WAL, committed segment runs, fork lineage protocol, and KEK registration (review 514
/// #3249, #3251; review 522 #3339, #3340, #3341).
pub fn validate_head_transition(
    cell: CellId,
    formats_bytes: Option<&[u8]>,
    prev_bytes: Option<&[u8]>,
    next_bytes: &[u8],
) -> Result<HeadTransition, Error> {
    let ratchet = match formats_bytes {
        Some(raw) => {
            let loaded = gates::Gates::decode(raw)?;
            gates::Ratchet::from_gates(loaded).map_err(|e| Error::Corrupt(e.to_string()))?
        }
        None => gates::Ratchet::oldest(),
    };
    let storage = ratchet.storage();
    let expected_format = layout::format_for_storage(storage);

    let next = Head::decode(cell, next_bytes)?;
    // Enforce the bucket's authoritative storage ratchet on the replacement head (review 522 #3339).
    if next.format > expected_format {
        return Err(Error::FormatGated {
            family: "storage",
            needed: storage.saturating_add(1),
            gated: storage,
        });
    }
    let _ = next.encode_for_storage(storage)?;
    // cladefs: from storage 6 on, a cell is made, and a take claims it, as a record of 39 (doc-33),
    // which the browser client writes none of (board 16391): a head of 38 is neither made nor
    // taken there, only swapped by a writer that took it before, or ended (a fork given up, a
    // deletion), as the checks below allow (reviews 706, 709).
    let prev = prev_bytes.map(|prev| Head::decode(cell, prev)).transpose()?;
    if storage >= layout::STORAGE_EPOCH_STATES
        && next.format < layout::FORMAT.current
        && !next.deleted()
        && prev.as_ref().is_none_or(|prev| prev.epoch != next.epoch)
    {
        return Err(Error::Corrupt(format!(
            "{cell}: a head of format {} made or taken at storage gate {storage}, where cells are \
             made and taken as records of {} (doc-33)",
            next.format,
            layout::FORMAT.current
        )));
    }

    match prev {
        None => {
            if next.deleted() || next.shredded {
                return Err(Error::Corrupt(
                    "new head cannot be created deleted or shredded".into(),
                ));
            }
            if next.end != 0 || next.swaps != 0 || next.epoch != 0 {
                return Err(Error::Corrupt(format!(
                    "new head must start at end=0, swaps=0, epoch=0 (got end={}, swaps={}, epoch={})",
                    next.end, next.swaps, next.epoch
                )));
            }
            // Enforce the native pending-fork protocol: a child may only birth as `Made::Root` or
            // `Made::Forking`, NEVER directly as `Made::Clone` (review 522 #3340).
            let fork_check = match &next.made {
                Made::Root | Made::Own => None,
                Made::Forking { origin, version } => Some(ForkOriginCheck {
                    parent: origin.parent.to_string(),
                    at: origin.at,
                    epoch: origin.epoch,
                    version_id: Short(*version).to_string(),
                    reference_key: layout::reference(origin.parent, origin.at, cell),
                }),
                Made::Clone(_) => {
                    return Err(Error::Corrupt(
                        "cannot create a finalized Clone head directly; use Made::Forking protocol"
                            .into(),
                    ));
                }
            };
            // Enforce `FIRST`-based sequential KEK and DEK generations and valid KEK references on
            // head creation so a new head cannot start near `u32::MAX` or skip ahead to exhaust
            // future rotation (board 16167, board 16260, review 652 #4078/#4082/#4083, review 678
            // #4266). Inherited DEKs keep their ancestor generations and only validate KEK refs.
            let mut next_kek_gen: u32 = 0;
            let mut seen_kek_gens = BTreeSet::new();
            for kek in &next.keks {
                let expected = next_kek_gen
                    .checked_add(1)
                    .ok_or_else(|| Error::Corrupt("cell KEK generations exhausted".into()))?;
                if kek.generation != expected {
                    return Err(Error::Corrupt(
                        "initial cell KEK generation must start at 1 and increment sequentially"
                            .into(),
                    ));
                }
                seen_kek_gens.insert(kek.generation);
                next_kek_gen = kek.generation;
            }
            let mut next_dek_gen: u32 = 0;
            for dek in &next.deks {
                let expected = next_dek_gen
                    .checked_add(1)
                    .ok_or_else(|| Error::Corrupt("cell DEK generations exhausted".into()))?;
                if dek.generation != expected {
                    return Err(Error::Corrupt(
                        "initial cell DEK generation must start at 1 and increment sequentially"
                            .into(),
                    ));
                }
                if !seen_kek_gens.contains(&dek.kek) {
                    return Err(Error::Corrupt(
                        "cell DEK references unknown KEK generation".into(),
                    ));
                }
                next_dek_gen = dek.generation;
            }
            for inh in &next.inherited {
                if !seen_kek_gens.contains(&inh.dek.kek) {
                    return Err(Error::Corrupt(
                        "inherited DEK references unknown KEK generation".into(),
                    ));
                }
            }
            let added_keks = next.keks.iter().map(|k| hex_encode(&k.wrapped.0)).collect();
            Ok(HeadTransition {
                cell: cell.to_string(),
                is_create: true,
                is_takeover: false,
                is_fork_finalize: false,
                prev_token: "0".into(),
                next_token: next.token.to_string(),
                prev_holder: "0".into(),
                next_holder: next.holder.to_string(),
                prev_epoch: "0".into(),
                next_epoch: next.epoch.to_string(),
                added_keks,
                fork_check,
            })
        }
        Some(prev) => {
            if prev.deleted() {
                return Err(Error::Deleted);
            }
            if prev.shredded && !next.shredded {
                return Err(Error::Corrupt("cannot un-shred a shredded cell head".into()));
            }
            if next.epoch < prev.epoch {
                return Err(Error::Stale);
            }
            if next.token < prev.token {
                return Err(Error::Stale);
            }
            if next.end < prev.end {
                return Err(Error::Corrupt(format!(
                    "head end regressed ({} < {})",
                    next.end, prev.end
                )));
            }
            // Preserve every previously committed segment-to-epoch run in `0..prev.end`, and
            // require any newly appended run to start at or beyond `prev.end` under `next.epoch`
            // so committed segments cannot be remapped (review 522 #3341; review 533 #3414).
            if !next.runs.starts_with(&prev.runs) {
                return Err(Error::Corrupt(
                    "head update must preserve previously committed segment runs".into(),
                ));
            }
            for &(from, run_epoch) in &next.runs[prev.runs.len()..] {
                if from < prev.end || from >= next.end {
                    return Err(Error::Corrupt(format!(
                        "appended segment run starting at {from} must lie in {}..{}",
                        prev.end, next.end
                    )));
                }
                if run_epoch != next.epoch {
                    return Err(Error::Corrupt(format!(
                        "appended segment run epoch {run_epoch} must match head epoch {}",
                        next.epoch
                    )));
                }
            }
            // When `end` advances, every newly acknowledged segment (`prev.end..next.end`) MUST
            // map to `next.epoch` — preventing a writer from omitting its new run and extending a
            // fenced writer's previous run (review 535 #3433).
            if next.end > prev.end && next.epoch_of(prev.end) != Some(next.epoch) {
                return Err(Error::Corrupt(format!(
                    "head advancing end {}..{} must map new segments to current epoch {} (got {:?})",
                    prev.end,
                    next.end,
                    next.epoch,
                    next.epoch_of(prev.end)
                )));
            }
            if next.swaps < prev.swaps {
                return Err(Error::Corrupt(format!(
                    "head swaps regressed ({} < {})",
                    next.swaps, prev.swaps
                )));
            }
            if (next.end > prev.end || (next.epoch > prev.epoch && !next.deleted()))
                && next.swaps <= prev.swaps
            {
                return Err(Error::Corrupt(
                    "head swap/takeover must strictly increment swaps".into(),
                ));
            }
            let (is_fork_finalize, fork_check) = match (&prev.made, &next.made) {
                (Made::Forking { origin: a, version }, Made::Clone(b)) if a == b => (
                    true,
                    Some(ForkOriginCheck {
                        parent: a.parent.to_string(),
                        at: a.at,
                        epoch: a.epoch,
                        version_id: Short(*version).to_string(),
                        reference_key: layout::reference(a.parent, a.at, cell),
                    }),
                ),
                _ => (false, None),
            };
            let is_fork_abandon = prev.forking().is_some() && next.deleted();
            if next.made != prev.made && !is_fork_finalize && !is_fork_abandon {
                return Err(Error::Corrupt("head lineage (`made`) cannot be mutated".into()));
            }
            if let (Some(pk), Some(nk)) = (prev.kind, next.kind)
                && pk != nk
            {
                return Err(Error::OtherKind(pk.name()));
            }
            let is_takeover = next.epoch > prev.epoch && !next.deleted();
            // Refuse browser takeovers or mutations that discard OR redirect an active Linux fast
            // WAL (preserving exact `epoch` and `bucket`; review 522 #3341; review 533 #3415).
            if let Some(prev_wal) = prev.fast_wal.as_ref().and_then(|fw| fw.active.as_ref()) {
                let next_wal = next.fast_wal.as_ref().and_then(|fw| fw.active.as_ref());
                if is_takeover || (!next.deleted() && next_wal != Some(prev_wal)) {
                    return Err(Error::Read(
                        "cell has an active Linux fast WAL; replay on Linux before browser takeover"
                            .into(),
                    ));
                }
            }
            if !is_takeover
                && !next.deleted()
                && !is_fork_finalize
                && (next.holder != prev.holder || next.token != prev.token)
            {
                return Err(Error::Stale);
            }
            if is_takeover && next.holder == 0 {
                return Err(Error::Corrupt("head takeover must set a non-zero holder".into()));
            }

            if next.owner != prev.owner {
                return Err(Error::Corrupt("head owner cannot be mutated".into()));
            }

            let prev_keks: BTreeSet<&[u8]> =
                prev.keks.iter().map(|k| k.wrapped.0.as_slice()).collect();
            if !next.shredded {
                // Require unique KEK generations and sequential increments for newly added KEKs
                // so a prepended/appended duplicate generation can never shadow an existing
                // mapping and a client cannot jump to `u32::MAX` to exhaust rotation (review 652
                // #4078, board 16260 / #4082).
                let mut seen_kek_gens = BTreeSet::new();
                for nk in &next.keks {
                    if !seen_kek_gens.insert(nk.generation) {
                        return Err(Error::Corrupt("duplicate cell KEK generation in head".into()));
                    }
                }
                for pk in &prev.keks {
                    if !next.keks.iter().any(|nk| nk == pk) {
                        return Err(Error::Corrupt(
                            "cannot drop or rewrite existing cell KEKs in head".into(),
                        ));
                    }
                }
                let mut max_kek_gen = prev.keks.iter().map(|k| k.generation).max().unwrap_or(0);
                for nk in &next.keks {
                    if prev.keks.iter().any(|pk| pk == nk) {
                        continue;
                    }
                    let expected = max_kek_gen
                        .checked_add(1)
                        .ok_or_else(|| Error::Corrupt("cell KEK generations exhausted".into()))?;
                    if nk.generation != expected {
                        return Err(Error::Corrupt(
                            "added cell KEK generation must be the next sequential generation"
                                .into(),
                        ));
                    }
                    max_kek_gen = nk.generation;
                }
            }
            if !next.shredded && !is_fork_abandon {
                if !next.deks.starts_with(&prev.deks) {
                    return Err(Error::Corrupt(
                        "cannot drop or rewrite existing cell DEKs in head".into(),
                    ));
                }
                // Compare against the maximum across ALL previously stored DEKs (not only `.last()`)
                // and require sequential `max + 1` increments so unordered legacy heads cannot
                // accept duplicates and a client cannot jump to `u32::MAX` to exhaust native
                // rotation (review 652 #4083, board 16260 / #4082).
                let mut max_dek_gen = prev.deks.iter().map(|d| d.generation).max().unwrap_or(0);
                for dek in &next.deks[prev.deks.len()..] {
                    let expected = max_dek_gen
                        .checked_add(1)
                        .ok_or_else(|| Error::Corrupt("cell DEK generations exhausted".into()))?;
                    if dek.generation != expected {
                        return Err(Error::Corrupt(
                            "added cell DEK generation must be the next sequential generation"
                                .into(),
                        ));
                    }
                    if !next.keks.iter().any(|k| k.generation == dek.kek) {
                        return Err(Error::Corrupt(
                            "added cell DEK references unknown KEK generation".into(),
                        ));
                    }
                    max_dek_gen = dek.generation;
                }
                let initial_keying =
                    prev.deks.is_empty() && prev.inherited.is_empty() && !next.deks.is_empty();
                if next.inherited != prev.inherited
                    && (!initial_keying
                        || next
                            .inherited
                            .iter()
                            .any(|inh| !next.keks.iter().any(|k| k.generation == inh.dek.kek)))
                {
                    return Err(Error::Corrupt(
                        "cannot drop or rewrite existing inherited DEKs in head".into(),
                    ));
                }
            }
            let added_keks = next
                .keks
                .iter()
                .filter(|k| !prev_keks.contains(k.wrapped.0.as_slice()))
                .map(|k| hex_encode(&k.wrapped.0))
                .collect();

            Ok(HeadTransition {
                cell: cell.to_string(),
                is_create: false,
                is_takeover,
                is_fork_finalize,
                prev_token: prev.token.to_string(),
                next_token: next.token.to_string(),
                prev_holder: prev.holder.to_string(),
                next_holder: next.holder.to_string(),
                prev_epoch: prev.epoch.to_string(),
                next_epoch: next.epoch.to_string(),
                added_keks,
                fork_check,
            })
        }
    }
}

/// Result of materializing a parent version checkpoint server-side on the gateway (review 514
/// #3277).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MaterializedCheckpoint {
    pub key: String,
    pub created: bool,
    pub at: u64,
    pub epoch: u64,
}

/// Server-side gateway helper: ensures the checkpoint for `parent`'s version `version_id` exists
/// in `bucket` AND authenticates cleanly with `through == Some(ver.at)` so cross-tenant scoped
/// browser callers can fork shared Linux versions without parent checkpoint write permissions
/// (review 514 #3277; review 522 #3355, #3366).
pub async fn materialize_shared_checkpoint<B: Bucket + 'static>(
    bucket: Arc<B>,
    master_keys: MasterKeys,
    parent: CellId,
    version_id: u64,
    allow_unshared: bool,
) -> Result<MaterializedCheckpoint, Error> {
    // cladefs: read trusted (doc-33, Readers): of a parent of format 39, a late state of a writer
    // taken over, never counted, would share a version its cell no longer has.
    let Some(parent_head) = states::trusted_waiting(&*bucket, parent).await? else {
        return Err(Error::NoCell);
    };
    if parent_head.deleted() {
        return Err(Error::Deleted);
    }
    if parent_head.shredded {
        return Err(keys::shredded(parent));
    }
    if parent_head.forking().is_some() {
        return Err(Error::NoCell);
    }
    if parent_head.promoting.is_some() {
        return Err(Error::Read(format!("parent cell {parent} is mid-promotion")));
    }
    let Some(ver) = parent_head.version(version_id).copied() else {
        return Err(Error::Lost(format!("version {} not found", Short(version_id))));
    };
    let is_public = ver.shared || parent.tenant == layout::DEFAULT_TENANT;
    if !allow_unshared && !is_public {
        return Err(Error::Read(format!(
            "version {} of {parent} is not shared",
            Short(version_id)
        )));
    }
    // Never walk untrusted unkeyed ancestry under the privileged master key (review 522 #3366):
    // a cell with a committed version must already carry its own DEKs and inherited DEKs on head.
    if parent_head.deks.is_empty() {
        return Err(Error::Corrupt(format!(
            "parent cell {parent} has no own DEKs on head for checkpoint materialization"
        )));
    }

    let kms = GatewayBucketKms::new(Arc::clone(&bucket), master_keys);
    let ring = resolve_ring(&*bucket, &kms, parent, &parent_head, false).await?;

    // Authenticate any already-present checkpoint instead of trusting HEAD existence (review 522
    // #3355).
    let ckpt_key = parent_head.paths.checkpoint(parent, ver.at, ver.epoch);
    if let Some(existing) = bucket::get(&*bucket, &ckpt_key).await? {
        let decoded =
            checkpoint::decode_under(&existing.bytes, &ring.of(parent.id), parent_head.paths)?;
        if decoded.through != Some(ver.at) {
            return Err(Error::Corrupt(format!(
                "existing checkpoint {ckpt_key} has mismatched through {:?} (expected {})",
                decoded.through, ver.at
            )));
        }
        return Ok(MaterializedCheckpoint {
            key: ckpt_key,
            created: false,
            at: ver.at,
            epoch: ver.epoch,
        });
    }

    let recovered = recovery::recover_version(&*bucket, parent, ver.at, &ring).await?;

    // Sign a missing historical checkpoint with the historical DEK generation actually used by
    // `ver`'s live data (or the oldest available DEK generation if empty) rather than a newer
    // post-cut rotated private DEK (review 533 #3411).
    let mut max_live_gen: Option<u32> = None;
    let mut unique_own_keys: BTreeSet<String> = BTreeSet::new();
    for loc in recovered.state.extents.values() {
        if layout::owner(&loc.key) == Some(parent) {
            unique_own_keys.insert(loc.key.to_string());
        }
    }
    for key in &unique_own_keys {
        if let Some(tail) = object::tail(&*bucket, key).await?
            && let Ok(parts) = tail.open(&ring.of(parent.id))
        {
            let g = parts.frame.encryption.keyed().0.generation;
            max_live_gen = Some(max_live_gen.map_or(g, |cur| cur.max(g)));
        }
    }
    let own_deks: Vec<(u32, Secret)> = ring
        .clone_deks()
        .into_iter()
        .filter(|(c, _, _)| *c == parent)
        .map(|(_, g, s)| (g, s))
        .collect();
    let encrypting = match max_live_gen {
        Some(target_gen) => own_deks
            .into_iter()
            .find(|(g, _)| *g == target_gen)
            .map(|(g, s)| (Arc::new(s), KeyId { cell: parent.id, generation: g })),
        None => own_deks
            .into_iter()
            .min_by_key(|(g, _)| *g)
            .map(|(g, s)| (Arc::new(s), KeyId { cell: parent.id, generation: g })),
    }
    .ok_or_else(|| {
        Error::Kms(format!("missing DEK for parent {parent} to materialize checkpoint"))
    })?;
    let storage = bucket.storage_for(parent).await?;
    let format = layout::format_for_storage(storage);
    let (ckpt_bytes, _) = checkpoint::encode_kept_as(&recovered.state, &encrypting, format);
    match bucket::create(&*bucket, &ckpt_key, ckpt_bytes).await? {
        Created::Created(_) => Ok(MaterializedCheckpoint {
            key: ckpt_key,
            created: true,
            at: ver.at,
            epoch: ver.epoch,
        }),
        Created::Exists(existing) => {
            let decoded =
                checkpoint::decode_under(&existing.bytes, &ring.of(parent.id), parent_head.paths)?;
            if decoded.through != Some(ver.at) {
                return Err(Error::Corrupt(format!(
                    "existing checkpoint {ckpt_key} has mismatched through {:?}",
                    decoded.through
                )));
            }
            Ok(MaterializedCheckpoint {
                key: ckpt_key,
                created: false,
                at: ver.at,
                epoch: ver.epoch,
            })
        }
    }
}
