// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Version reader holds ([`VersionHold`]), pinned version recovery ([`AtVersion`]), and shared
//! read-only version sources ([`VersionSource`]).

use super::*;

/// Proof that a bucket keeper (`<C>refs/<at>/...`) holds a version's origin alive while this
/// handle stays live.
///
/// Every [`VersionSource`] and at-version [`Uploader`] requires one rather than an `Option`, so
/// unheld version opens cannot be constructed silently.
#[derive(Clone)]
pub struct VersionHold {
    pub(super) guard: VersionHoldGuard,
}

#[derive(Clone)]
pub(super) enum VersionHoldGuard {
    /// External keeper (used by tests measuring recovery without a `ReaderPin`).
    External(
        #[allow(dead_code, reason = "held for its Drop to release the external keeper")]
        Arc<dyn Send + Sync>,
    ),
    /// Expiring per-open [`bucket_cell::reader_pin::PinKeeper`] refreshed in the background.
    Pin(Arc<bucket_cell::reader_pin::PinKeeper>),
}

impl VersionHold {
    /// Wraps an already-published, post-checked external keeper.
    pub fn external(keeper: Arc<dyn Send + Sync>) -> Self {
        Self { guard: VersionHoldGuard::External(keeper) }
    }

    /// Wraps an already-acquired, post-checked expiring reader pin keeper.
    pub fn pin(keeper: Arc<bucket_cell::reader_pin::PinKeeper>) -> Self {
        Self { guard: VersionHoldGuard::Pin(keeper) }
    }

    /// Shared liveness state of this hold's expiring [`bucket_cell::reader_pin::PinKeeper`], if
    /// backed by a `ReaderPin`.
    pub fn pin_status(&self) -> Option<&Arc<bucket_cell::reader_pin::PinStatus>> {
        match &self.guard {
            VersionHoldGuard::External(_) => None,
            VersionHoldGuard::Pin(keeper) => Some(keeper.status()),
        }
    }

    /// Whether this hold is an expiring reader pin whose lease has expired or been reaped.
    pub fn is_lost(&self) -> bool {
        match &self.guard {
            VersionHoldGuard::External(_) => false,
            VersionHoldGuard::Pin(keeper) => !keeper.status().is_live(),
        }
    }

    /// Bucket key of the held reader pin, if this hold is backed by a `ReaderPin`.
    pub fn pin_key(&self) -> Option<&str> {
        match &self.guard {
            VersionHoldGuard::External(_) => None,
            VersionHoldGuard::Pin(keeper) => Some(keeper.key()),
        }
    }

    /// Releases this hold cleanly, awaiting bucket pin deletion if this was the last handle to an
    /// expiring [`bucket_cell::reader_pin::PinKeeper`].
    pub async fn release(self) {
        if let VersionHoldGuard::Pin(keeper) = self.guard {
            bucket_cell::reader_pin::PinKeeper::release_arc(keeper).await;
        }
    }
}

/// cladefs: a version of its cell a cell is at, and the segment its cell's head names
/// it at (TASK-476): its forks fork the version, which its cell's head must name still.
pub(super) struct AtVersion {
    pub(super) origin: Origin,
    pub(super) version: u64,
    /// cladefs: its cell's state at the version, decoded: what an ephemeral cell forked from it
    /// starts from (doc-25, TASK-698.3).
    pub(super) state: Arc<bucket_cell::State>,
    /// The ring its forks' checkpoints at the version are sealed under, its cell's newest DEK,
    /// which the forks inherit. Stored behind a mutex so a kept version whose ring was zeroized
    /// during a transient KMS refusal can refresh it from the head once the KMS recovers (review
    /// 272 #1522).
    pub(super) sealing: std::sync::Mutex<Arc<Ring>>,
    /// Whether `layout::checkpoint(origin.parent, origin.at, origin.epoch)` is confirmed present
    /// in the bucket (either loaded directly during `version()` recovery or ensured by an earlier
    /// fork; board 15702).
    pub(super) checkpointed: std::sync::atomic::AtomicBool,
    /// Whether its cell's bucket, which takes its forks' references, was found at or above this
    /// build's write floor ([`VersionSource::check_reference_writable`]): asked of the bucket
    /// until it is, then no more, as a ratchet only rises.
    pub(super) refers_writable: std::sync::atomic::AtomicBool,
}

/// Immutable state shared by a named reader and all forks of its cut. The holder
/// protects the origin independently of the name while a fork is provisional.
pub struct VersionSource {
    pub(super) at: Arc<AtVersion>,
    pub(super) bucket: Arc<RoutedBucket>,
    pub(super) keys: keys::Host,
    pub(super) spawn: Spawn,
    pub(super) hold: VersionHold,
}

impl AtVersion {
    pub(super) async fn recover<B: bucket_cell::Bucket>(
        bucket: &Arc<B>,
        cell: CellId,
        head: Head,
        id: u64,
        host: &keys::Host,
        _hold: &VersionHold,
    ) -> Result<(Arc<Self>, Recovered, Arc<Ring>), Failure> {
        let Some(version) = head.version(id).copied() else {
            return Err(Failure::VersionDropped);
        };
        let origin = Origin { parent: cell, at: version.at, epoch: version.epoch };
        let cell_keys = CellKeys::of(cell, &head, host.kms.clone());
        let keys = keys::ring(&**bucket, &cell_keys, cell, &head, true).await?;
        let recovering = bucket_cell::recovery::recover_version_with_head(
            &**bucket,
            cell,
            Some(&head),
            version.at,
            &keys,
        );
        let (recovered, exact_checkpoint) = recovering.await?;
        // cladefs: its cell's open segment, which nothing writes, encrypted as every cell's is
        // (TASK-411.28); its forks' checkpoints sealed under its cell's.
        let sealing = keys.clone();
        let keys = keys.for_version(cell);
        let state = (recovered.layer.clone()).unwrap_or_else(|| Arc::new(recovered.state.clone()));
        let at_version = AtVersion {
            origin,
            version: id,
            sealing: std::sync::Mutex::new(sealing),
            state,
            checkpointed: std::sync::atomic::AtomicBool::new(exact_checkpoint),
            refers_writable: std::sync::atomic::AtomicBool::new(false),
        };

        Ok((Arc::new(at_version), recovered, keys))
    }
}

impl VersionSource {
    pub async fn recover(
        bucket: Arc<RoutedBucket>,
        cell: CellId,
        head: Head,
        id: u64,
        runtime: &Runtime,
        hold: VersionHold,
    ) -> Result<(Self, Arc<Ring>), Failure> {
        let (at, _, ring) =
            AtVersion::recover(&bucket, cell, head, id, &runtime.keys, &hold).await?;
        let handle = runtime.handle.clone();
        let spawn: Spawn = Arc::new(move |future| {
            handle.spawn(future);
        });
        Ok((Self { at, bucket, keys: runtime.keys.clone(), spawn, hold }, ring))
    }

    pub fn state(&self) -> &Arc<bucket_cell::State> {
        &self.at.state
    }
    pub fn origin(&self) -> Origin {
        self.at.origin
    }
    pub fn version(&self) -> u64 {
        self.at.version
    }
    pub fn bucket(&self) -> &Arc<RoutedBucket> {
        &self.bucket
    }
    pub fn pin_key(&self) -> Option<&str> {
        self.hold.pin_key()
    }

    pub async fn forked(
        &self,
        child: Child,
        mut inheriting: keys::Inheriting,
    ) -> Result<(), Failure> {
        failing!("upload::forked");
        let at = &self.at;
        let sealing = at.sealing.lock().unwrap().clone();
        let keys = keys::Parents::Held(&sealing);
        let hint = if at.checkpointed.load(std::sync::atomic::Ordering::Acquire) {
            lifecycle::CheckpointHint::Confirmed
        } else {
            lifecycle::CheckpointHint::State(&at.state)
        };
        let forking = lifecycle::fork_version_keyed_with(
            &*self.bucket,
            child.cell,
            at.version,
            at.origin,
            (child.owner, Some(&mut inheriting)),
            keys,
            hint,
        );
        match forking.await {
            Err(bucket_cell::Error::Deleted) => return Err(Failure::VersionDropped),
            Err(err) => return Err(err.into()),
            Ok(()) => {}
        }
        at.checkpointed.store(true, std::sync::atomic::Ordering::Release);
        inheriting.made();
        mirror_wanted(&self.spawn, &self.bucket, child.cell, at.origin);
        Ok(())
    }

    /// Refuses a fork of the version, before anything of it is made on its host, if the version's
    /// bucket is below this build's write floor: every fork's reference goes there, an ephemeral
    /// one's first ([`lifecycle::fork_ephemeral_with`]), and a bucket refusing it refuses its
    /// retiring too. Its bucket is asked until it is found writable and never after, as a ratchet
    /// only rises: no fork after the first waits on it.
    pub async fn check_reference_writable(&self) -> Result<(), Failure> {
        use std::sync::atomic::Ordering;
        if self.at.refers_writable.load(Ordering::Acquire) {
            return Ok(());
        }
        let storage = self.bucket.storage_for(self.at.origin.parent).await?;
        formats::gates::check_writable_storage(storage).map_err(bucket_cell::Error::from)?;
        self.at.refers_writable.store(true, Ordering::Release);
        Ok(())
    }

    pub async fn forked_ephemeral(
        &self,
        child: Child,
        kind: bucket_cell::cell::Kind,
        mut inheriting: keys::Inheriting,
        incarnation: u64,
    ) -> Result<(crate::LocalCheckpoint, Arc<Ring>), Failure> {
        failing!("upload::forked_ephemeral");
        let at = &self.at;
        let sealing = at.sealing.lock().unwrap().clone();
        let hint = if at.checkpointed.load(std::sync::atomic::Ordering::Acquire) {
            lifecycle::CheckpointHint::Confirmed
        } else {
            lifecycle::CheckpointHint::State(&at.state)
        };
        let forking = lifecycle::fork_ephemeral_with(
            &*self.bucket,
            child.cell,
            at.version,
            at.origin,
            (child.owner, Some(&mut inheriting)),
            kind,
            (incarnation, keys::Parents::Held(&sealing)),
            hint,
        );
        let head = match forking.await {
            Err(bucket_cell::Error::Deleted) => return Err(Failure::VersionDropped),
            Err(err) => return Err(err.into()),
            Ok(head) => head,
        };
        at.checkpointed.store(true, std::sync::atomic::Ordering::Release);
        let keys = EphemeralKeys {
            owner: child.owner,
            kek: head.keks.first().cloned(),
            deks: head.deks.clone(),
            inherited: head.inherited.clone(),
        };
        inheriting.made();
        let cell_keys = CellKeys::fresh(child.cell, &head, self.keys.kms.clone());
        let ring = keys::ring(&*self.bucket, &cell_keys, child.cell, &head, true).await?;
        let parent = crate::Parent {
            cell: at.origin.parent,
            version: at.version,
            at: at.origin.at,
            epoch: at.origin.epoch,
        };
        let dir_format = crate::layout::format_for_storage(self.bucket.ratchet().storage())
            .map_err(bucket_cell::Error::from)?;
        let checkpoint = crate::LocalCheckpoint::fork(
            parent,
            &at.state,
            crate::layout::versioned_as(&keys, dir_format),
        );
        Ok((checkpoint, ring))
    }

    pub async fn inheriting(&self, child: Child) -> Result<keys::Inheriting, Failure> {
        let source = self.at.sealing.lock().unwrap().clone();
        let (inherited, fresh) =
            keys::inheriting_from_bucket(&*self.bucket, &self.keys.kms, &source, child).await?;
        let mut sealing = self.at.sealing.lock().unwrap();
        if Arc::ptr_eq(&source, &sealing) {
            *sealing = fresh;
        }
        Ok(inherited)
    }
}
