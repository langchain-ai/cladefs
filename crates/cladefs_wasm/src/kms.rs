// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Browser KMS proxy bridge and cell key-ring resolution over `bucket_cell` heads (board 15939).
//!
//! A browser tab never sees the bucket's master key or tenant KEKs: it calls the gateway's
//! cell-scoped `/v1/kms/unwrap` and `/v1/kms/wrap` endpoints through [`KmsBridge`] to unwrap
//! (or wrap) only the authorized cell's `Cell KEK`, then unwraps/wraps DEKs and inherited DEKs
//! locally using `bucket_cell::keys`.

use bucket_cell::bucket::{Bucket, BucketFuture, BucketSend, BucketSync};
use bucket_cell::head::Given;
use bucket_cell::keys::{
    self, Dek, FIRST, InheritedDek, Kek, Ring, unwrap_dek, unwrap_inherited, wrap_dek,
    wrap_inherited,
};
use bucket_cell::layout::{CellId, Head};
use bucket_cell::{Error, head};
use extent_frame::KeyId;
use extent_keys::{Secret, Wrapped};
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

/// Async KMS interface implemented by the browser's gateway HTTP proxy (or [`crate::GatewayBucketKms`]
/// in native/Worker tests).
pub trait KmsBridge: BucketSend + BucketSync {
    /// Wraps a freshly generated `Cell KEK` under `cell`'s tenant KEK.
    fn wrap_kek<'a>(
        &'a self,
        cell: CellId,
        key: &'a Secret,
    ) -> BucketFuture<'a, Result<Wrapped, Error>>;

    /// Unwraps a `Cell KEK` stored in `cell`'s head under `cell`'s tenant KEK.
    fn unwrap_kek<'a>(
        &'a self,
        cell: CellId,
        wrapped: &'a Wrapped,
    ) -> BucketFuture<'a, Result<Secret, Error>>;
}

/// Unwraps every KEK generation stored on `head` via `kms`.
async fn unwrap_cell_keks(
    kms: &impl KmsBridge,
    cell: CellId,
    head: &Head,
) -> Result<HashMap<u32, Secret>, Error> {
    if head.shredded {
        return Err(keys::shredded(cell));
    }
    let mut keks = HashMap::with_capacity(head.keks.len());
    for kek in &head.keks {
        let secret = kms.unwrap_kek(cell, &kek.wrapped).await?;
        keks.insert(kek.generation, secret);
    }
    Ok(keks)
}

/// Resolves the [`Ring`] for reading (and optionally writing) `cell` from `head`, walking ancestor
/// heads only if `head` has not yet inherited its ancestors' DEKs (same protocol as
/// `bucket_cell::keys::ring`).
pub async fn resolve_ring(
    bucket: &impl Bucket,
    kms: &impl KmsBridge,
    cell: CellId,
    head: &Head,
    writable: bool,
) -> Result<Arc<Ring>, Error> {
    if head.shredded {
        return Err(keys::shredded(cell));
    }
    let mut deks: Vec<(CellId, u32, Secret)> = Vec::new();
    let mut encrypted = BTreeSet::new();
    let mut encrypting = None;

    if !head.keks.is_empty() {
        let cell_keks = unwrap_cell_keks(kms, cell, head).await?;
        encrypted.insert(cell.id);
        let mut newest_gen: Option<u32> = None;
        for dek in &head.deks {
            let kek = cell_keks.get(&dek.kek).ok_or_else(|| {
                Error::Corrupt(format!(
                    "cell {cell}'s DEK generation {} names missing KEK generation {}",
                    dek.generation, dek.kek
                ))
            })?;
            let secret = unwrap_dek(kek, cell, dek)?;
            newest_gen = Some(newest_gen.map_or(dek.generation, |prev| prev.max(dek.generation)));
            deks.push((cell, dek.generation, secret));
        }
        if writable {
            let generation = newest_gen
                .ok_or_else(|| Error::Kms(format!("cell {cell} has no DEK for writing")))?;
            encrypting = Some(KeyId { cell: cell.id, generation });
        }
        for inherited in &head.inherited {
            let kek = cell_keks.get(&inherited.dek.kek).ok_or_else(|| {
                Error::Corrupt(format!(
                    "cell {cell}'s inherited DEK for {} names missing KEK generation {}",
                    inherited.cell, inherited.dek.kek
                ))
            })?;
            let secret = unwrap_inherited(kek, cell, inherited)?;
            encrypted.insert(inherited.cell.id);
            deks.push((inherited.cell, inherited.dek.generation, secret));
        }
    } else if writable {
        return Err(Error::Kms(format!("cell {cell} has no KEK for writing")));
    }

    // A keyed fork must carry its parent's inherited DEK in `head.inherited` (review 514 #3274).
    if !head.deks.is_empty()
        && let Some(origin) = head.origin()
        && !encrypted.contains(&origin.parent.id)
    {
        return Err(Error::Corrupt(format!(
            "cell {cell}: keyed fork is missing inherited DEK for parent {}",
            origin.parent
        )));
    }

    // If the cell was forked without inherited DEKs populated yet, walk ancestors.
    if head.deks.is_empty() {
        let mut next_parent = head.origin().map(|origin| origin.parent);
        let mut visited = BTreeSet::from([cell]);
        while let Some(parent) = next_parent {
            if !visited.insert(parent) {
                return Err(Error::Corrupt(format!("cell {cell}: cycle in ancestor lineage")));
            }
            let Some(parent_head) = head::get(bucket, parent).await? else {
                return Err(Error::Lost(format!("ancestor cell {parent}")));
            };
            let parent_keks = unwrap_cell_keks(kms, parent, &parent_head).await?;
            if !parent_head.keks.is_empty() || !parent_head.deks.is_empty() {
                encrypted.insert(parent.id);
            }
            for dek in &parent_head.deks {
                let kek = parent_keks.get(&dek.kek).ok_or_else(|| {
                    Error::Corrupt(format!("ancestor {parent} missing KEK {}", dek.kek))
                })?;
                deks.push((parent, dek.generation, unwrap_dek(kek, parent, dek)?));
            }
            for inherited in &parent_head.inherited {
                let kek = parent_keks.get(&inherited.dek.kek).ok_or_else(|| {
                    Error::Corrupt(format!(
                        "ancestor {parent} missing KEK {} for inherited {}",
                        inherited.dek.kek, inherited.cell
                    ))
                })?;
                encrypted.insert(inherited.cell.id);
                deks.push((
                    inherited.cell,
                    inherited.dek.generation,
                    unwrap_inherited(kek, parent, inherited)?,
                ));
            }
            if !parent_head.deks.is_empty() {
                if let Some(grand) = parent_head.origin()
                    && !encrypted.contains(&grand.parent.id)
                {
                    return Err(Error::Corrupt(format!(
                        "ancestor {parent}: keyed fork is missing inherited DEK for parent {}",
                        grand.parent
                    )));
                }
                break;
            }
            next_parent = parent_head.origin().map(|o| o.parent);
        }
    }

    Ok(Ring::from_deks(deks, encrypted, encrypting))
}

/// Prepares [`head::Given`] keys for a cell being taken for the first time (generating a fresh
/// `Cell KEK` wrapped via `kms` if `head.keks` is empty, and a fresh first DEK + any inherited
/// ancestor DEKs if `head.deks` is empty).
pub async fn prepare_taking_keys(
    bucket: &impl Bucket,
    kms: &impl KmsBridge,
    cell: CellId,
    head: &Head,
) -> Result<Option<Given>, Error> {
    if !head.keks.is_empty() && !head.deks.is_empty() {
        return Ok(None);
    }
    if head.shredded {
        return Err(keys::shredded(cell));
    }

    let (kek_secret, kek_gen, given_kek) = if let Some(existing) = head.keks.last() {
        let secret = kms.unwrap_kek(cell, &existing.wrapped).await?;
        (secret, existing.generation, None)
    } else {
        let secret = Secret::random();
        let wrapped = kms.wrap_kek(cell, &secret).await?;
        (secret, FIRST, Some(Kek { generation: FIRST, wrapped }))
    };

    let given_deks = if head.deks.is_empty() {
        let own_dek = Secret::random();
        let dek = wrap_dek((&kek_secret, kek_gen), cell, FIRST, &own_dek);
        let mut inherited = Vec::new();
        if let Some(origin) = head.origin() {
            let Some(parent_head) = head::get(bucket, origin.parent).await? else {
                return Err(Error::Lost(format!("parent cell {}", origin.parent)));
            };
            let parent_ring = resolve_ring(bucket, kms, origin.parent, &parent_head, false).await?;
            for (ancestor, generation, secret) in parent_ring.clone_deks() {
                if ancestor != cell {
                    inherited.push(wrap_inherited(
                        (&kek_secret, kek_gen),
                        cell,
                        ancestor,
                        generation,
                        &secret,
                    ));
                }
            }
        }
        Some((vec![dek], inherited))
    } else {
        None
    };

    Ok(Some(Given { kek: given_kek, deks: given_deks }))
}

/// Builds a fresh KEK, first DEK, and inherited DEK list for creating a forked child cell of
/// `parent_ring` in one shot (`lifecycle::create_fork_head`).
pub async fn prepare_fork_keys(
    kms: &impl KmsBridge,
    child: CellId,
    parent_ring: &Ring,
) -> Result<(Vec<Kek>, Vec<Dek>, Vec<InheritedDek>), Error> {
    let kek_secret = Secret::random();
    let wrapped_kek = kms.wrap_kek(child, &kek_secret).await?;
    let kek = Kek { generation: FIRST, wrapped: wrapped_kek };

    let own_dek_secret = Secret::random();
    let dek = wrap_dek((&kek_secret, FIRST), child, FIRST, &own_dek_secret);

    let mut inherited = Vec::new();
    for (ancestor, generation, secret) in parent_ring.clone_deks() {
        if ancestor != child {
            inherited.push(wrap_inherited(
                (&kek_secret, FIRST),
                child,
                ancestor,
                generation,
                &secret,
            ));
        }
    }
    Ok((vec![kek], vec![dek], inherited))
}
