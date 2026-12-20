// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Peer WAL durability controller (`docs/design/peer-wal.md`): replicates `Fsync::Wal` commits
//! via [`PeerWalReplicator`] and clears `<C>head.wal_peer = None` on clean close/orphan-drain.

use super::*;

impl<D: Dir, B: bucket_cell::Bucket> Shared<D, B> {
    /// Makes all local commits up through `through` durable via the distributed Peer WAL
    /// (or cold object storage if no backup peer is attached or a single record exceeds the peer
    /// frame size limit).
    pub(super) async fn make_wal_durable_inner(
        self: &Arc<Self>,
        through: u64,
    ) -> Result<(), Failure> {
        let Some(replicator) = self.peer_wal_replicator.get().cloned() else {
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
        if self.progress().head_acknowledged >= through || replicator.durable_through() >= through {
            return Ok(());
        }
        let writer = self.writer_or_failed()?.ok_or_else(|| {
            Failure::msg("cannot write durable WAL commit on a read-only version cell")
        })?;
        let _send_guard = self.peer_wal_send_lock.lock().await;
        if let Some(err) = self.failed() {
            return Err(err);
        }
        if self.progress().head_acknowledged >= through || replicator.durable_through() >= through {
            return Ok(());
        }
        // Flush commits through `through` in Peer WAL mode (writes `Runs::Held` without local
        // `fdatasync` and queues `ReplicaRecord`s into `peer_wal_outbox`).
        if self.cell().local_durable() < through {
            self.cell().flush().await.map_err(|err| Failure::Local(Arc::new(err)))?;
            if self.cell().local_durable() < through {
                return Err(Failure::msg(format!(
                    "local flush did not reach commit {through} (durable is {})",
                    self.cell().local_durable()
                )));
            }
        }
        let records = self.cell().take_peer_wal_records(through);
        let mut fallback_to_cold = false;
        for record in records {
            if record.check_bounds().is_err() {
                fallback_to_cold = true;
                break;
            }
            if let Err(err) = replicator.replicate(record).await {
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
                return Err(failure);
            }
        }
        if fallback_to_cold {
            if !self.ask(through, Awaited::Uploaded)? {
                self.wait(&Waiting::For(Awaited::Uploaded, through)).await?;
            }
            return Ok(());
        }
        if self.progress().head_acknowledged < through && replicator.durable_through() < through {
            // Commits were already drained by a concurrent flush/upload; wait until durable.
            if !self.ask(through, Awaited::Uploaded)? {
                self.wait(&Waiting::For(Awaited::Uploaded, through)).await?;
            }
        }
        // Wake the uploader loop without setting `wanted = true` so commits coalesce inside the
        // open segment until `segment_size` or `interval` (boards 17308, 17309).
        if self.progress().head_acknowledged < through {
            self.wake.notify_one();
        }
        Ok(())
    }

    /// Synchronously clears `<C>head.wal_peer = None` and drops the backup peer once cold storage
    /// has acknowledged all commits (used by clean close and the orphan drainer).
    pub(crate) async fn detach_wal_if_caught_up(&self) -> Result<(), Failure> {
        let Some(replicator) = self.peer_wal_replicator.get().cloned() else {
            return Ok(());
        };
        let Some(writer) = self.writer() else {
            return Ok(());
        };
        let cold_acked = self.progress().head_acknowledged;
        match replicator.detach_and_close(cold_acked).await {
            Ok(()) => Ok(()),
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
}
