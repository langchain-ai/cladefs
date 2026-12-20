// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! POSIX WAL head-attachment (`Record::wal`) CAS controller: attaching `<C>head.wal` before
//! acknowledging WAL durability, synchronous detach after cold catch-up, and background idle
//! detach scheduling.

use super::*;

impl<D: Dir, B: bucket_cell::Bucket> Shared<D, B> {
    /// Makes all local commits up through `through` durable directly in `cell_dir` on the
    /// cell's durable EBS/PVC volume (`1x` write-amp) and guarantees `<C>head.wal == Some(vol_id)`
    /// via CAS before returning (boards 16717, 17272, 17308).
    pub(super) async fn make_wal_durable_inner(&self, through: u64) -> Result<(), Failure> {
        let Some(volume) = self.options.volume.clone() else {
            return Err(Failure::WalUnavailable);
        };
        if let Some(err) = self.failed() {
            return Err(err);
        }
        let local_epoch = self.cell().last_commit().map_err(|err| Failure::Local(Arc::new(err)))?;
        if through > local_epoch {
            return Err(Failure::msg(format!(
                "cannot make uncommitted epoch {through} WAL-durable (local commit is {local_epoch})"
            )));
        }
        // No commit is durable before its cell directory is (board 7420).
        self.cell().settle_deferred().await.map_err(|err| Failure::Local(Arc::new(err)))?;
        if self.progress().head_acknowledged >= through {
            return Ok(());
        }
        let writer = self.writer_or_failed()?.ok_or_else(|| {
            Failure::msg("cannot write durable WAL commit on a read-only version cell")
        })?;
        let volume_head = self
            .volume_head
            .get_or_init(|| {
                let cold = self.progress().head_acknowledged;
                Arc::new(crate::wal_volume::VolumeHeadAttachment::new(writer.wal(), cold, 0))
            })
            .clone();
        let _commit_guard = volume_head.begin_commit().await;
        if let Some(err) = self.failed() {
            return Err(err);
        }
        if self.progress().head_acknowledged >= through {
            return Ok(());
        }
        // Make commits through `through` durable directly in `cell_dir` on EBS/PVC.
        if self.cell().local_durable() < through {
            self.cell().flush().await.map_err(|err| Failure::Local(Arc::new(err)))?;
            if self.cell().local_durable() < through {
                return Err(Failure::msg(format!(
                    "local flush did not reach commit {through} (durable is {})",
                    self.cell().local_durable()
                )));
            }
        }
        // Attach `<C>head.wal = Some(volume.id())` once on first write (0 RTTs thereafter).
        // Persist the `wal-attached` marker strictly inside `ensure_attached`'s exclusive
        // `Attaching` state BEFORE `set_wal(Some)` so it can never race with marker removal in
        // `Detaching` (Critical #2, #5; WalPresenceInvariant).
        if bucket_cell::rules().wal_cas_before_ack {
            let cell = self.cell().clone();
            let attached = volume_head
                .ensure_attached(&writer, volume.id(), through, || async move {
                    host_fs::blocking_async(move || cell.mark_wal_attached()).await
                })
                .await;
            if let Err(err) = attached {
                let failure = match err {
                    Ok(bucket_err) => Failure::from(bucket_err),
                    Err(local_err) => Failure::Local(Arc::new(local_err)),
                };
                if matches!(
                    &failure,
                    Failure::Bucket(
                        bucket_cell::Error::Fenced
                            | bucket_cell::Error::Stale
                            | bucket_cell::Error::Deleted
                            | bucket_cell::Error::NoCell
                            | bucket_cell::Error::Lost(_)
                            | bucket_cell::Error::Corrupt(_)
                    )
                ) {
                    self.fail(&writer, failure.clone());
                    self.wake.notify_one();
                }
                return Err(failure);
            }
        }
        // Wake the uploader loop without setting `wanted = true`: commits are already durable in
        // `cell_dir` on the WAL volume, so we must NOT force-close a tiny 1-commit segment on
        // every fsync. Waking without `wanted` cancels any idle `wal_detach_wait` while letting
        // commits batch and coalesce inside the open segment until `segment_size` or `interval`
        // (boards 17308, 17309).
        if self.progress().head_acknowledged < through {
            self.wake.notify_one();
        }
        Ok(())
    }

    /// Synchronously clears `<C>head.wal = None` after an explicit `Uploader::uploaded` /
    /// `SyncCell` barrier once cold storage has acknowledged all durable local commits, so another
    /// host can immediately take the cell without waiting for `Options::wal_detach_idle` (board
    /// 16921).
    pub(crate) async fn detach_wal_if_caught_up(&self) -> Result<(), Failure> {
        let Some(volume_head) = self.volume_head.get().cloned() else {
            return Ok(());
        };
        let Some(writer) = self.writer() else {
            return Ok(());
        };
        let cold_acked = self.progress().head_acknowledged;
        let cell = self.cell().clone();
        match Self::detach_volume(&volume_head, &writer, cold_acked, cell).await {
            Ok(_) => Ok(()),
            Err(err) => {
                let failure = Failure::from(err);
                if matches!(
                    &failure,
                    Failure::Bucket(
                        bucket_cell::Error::Fenced
                            | bucket_cell::Error::Stale
                            | bucket_cell::Error::Deleted
                            | bucket_cell::Error::NoCell
                            | bucket_cell::Error::Lost(_)
                            | bucket_cell::Error::Corrupt(_)
                    )
                ) {
                    self.fail(&writer, failure.clone());
                    self.wake.notify_one();
                }
                Err(failure)
            }
        }
    }

    pub(super) async fn detach_volume(
        volume_head: &crate::wal_volume::VolumeHeadAttachment,
        writer: &Writer<B>,
        cold_acked: u64,
        cell: Arc<LocalCell<D>>,
    ) -> Result<bool, bucket_cell::Error> {
        volume_head
            .detach_if_caught_up(writer, cold_acked, || async move {
                host_fs::blocking_async(move || cell.clear_wal_attached()).await;
            })
            .await
    }

    /// Drives the uploader loop's background `Record::wal = None` detach timer and work slot.
    pub(super) fn schedule_wal_detach(
        &self,
        writer: &Arc<Writer<B>>,
        slots: &mut Slots,
        stop: bool,
        wal_drain: bool,
    ) {
        let Some(volume_head) = self.volume_head.get().cloned() else {
            return;
        };
        let detach_idle =
            *self.wal_detach_idle.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if detach_idle.is_none() && !stop {
            // Foreground adoption restored "stay attached while writable": cancel any
            // already-scheduled background detach work from the startup drainer (M20).
            slots.wal_detach_work = None;
            slots.wal_detach_wait = None;
            slots.wal_detach_ready = false;
        } else if !volume_head.can_detach() {
            slots.wal_detach_wait = None;
            slots.wal_detach_ready = false;
        } else if slots.wal_detach_work.is_none() && !stop && !wal_drain {
            let immediate =
                slots.wal_detach_ready || detach_idle.is_some_and(|idle| idle.is_zero());
            if immediate {
                slots.wal_detach_wait = None;
                slots.wal_detach_ready = false;
                let writer = writer.clone();
                let cell = self.cell().clone();
                let cold_acked = self.progress().head_acknowledged;
                slots.wal_detach_work =
                    Some(
                        async move {
                            Self::detach_volume(&volume_head, &writer, cold_acked, cell).await
                        }
                        .boxed(),
                    );
            } else if let Some(idle) = detach_idle
                && slots.wal_detach_wait.is_none()
            {
                slots.wal_detach_wait = Some((self.clock)(idle));
            }
        }
    }
}
