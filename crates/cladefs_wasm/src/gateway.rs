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

use crate::kms::KmsBridge;
use base32_id::Short;
use bucket_cell::bucket::{self, Bucket, BucketFuture, Created};
use bucket_cell::layout::{self, CellId, Head};
use bucket_cell::{Error, identity};
use extent_keys::kms::bucket::{self as kms_bucket, KekObject, TenantKek};
use extent_keys::kms::master::MasterKeys;
use extent_keys::{Secret, Wrapped};
use serde::Serialize;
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
    /// Write-once sealed object safe to cache with `Cache-Control: public, max-age=31536000, immutable`.
    pub immutable: bool,
    /// Whether a browser client may read this key (subject to tenant/cell authorization).
    pub browser_readable: bool,
    /// Whether a browser client may write this key (subject to tenant/cell authorization).
    pub browser_writable: bool,
    /// Whether writes to this key MUST be `If-None-Match: *` create-only (never overwritten).
    pub create_only: bool,
    /// Owning tenant ID (base32 short string) if the key belongs to a tenant/cell.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// Owning cell ID (`TENANT/CELL` base32 string) if the key belongs to a cell.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cell: Option<String>,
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
        };
    }

    let kind = layout::kind(key);
    let owner = layout::owner(key);
    let cell = owner.map(|c| c.to_string());
    let tenant = match &kind {
        layout::Kind::Kek { tenant } => Some(Short(*tenant).to_string()),
        _ => owner.map(|c| Short(c.tenant).to_string()),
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
        | layout::Kind::Hold { .. }
        | layout::Kind::Mirror { .. }
        | layout::Kind::Ephemeral { .. }
        | layout::Kind::EphemeralIndex { .. }
        | layout::Kind::Decommissioned { .. }
        | layout::Kind::ObjectIds { .. }
        | layout::Kind::Wal { .. }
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
}

/// Decodes raw `head` bytes for `cell` and returns a JSON-safe [`HeadSummary`] (all 64-bit
/// identifiers/tokens encoded as decimal/base32 strings so JS IEEE-754 never truncates them).
pub fn inspect_head(cell: CellId, bytes: &[u8]) -> Result<HeadSummary, Error> {
    let head = Head::decode(cell, bytes)?;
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
        }
    }
}
