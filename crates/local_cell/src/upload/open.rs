// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Cell opening, durability inspection, ephemeral cell creation/opening, and ephemeral promotion
//! helpers.

use super::*;
use formats::TypeFingerprint;

/// Opens the cell `recovering` recovered, keeping its cell in `bucket` (see the module's
/// docs): as `holder` of the cell's head, which must differ from every other taking's, with
/// `cell_options`, its uploader uploading as `options` say, on `runtime`. Returns the cell and
/// its uploader; or why it can't be opened: its log diverged, its cell deleted, a later
/// placement's, or out of reach. cladefs: once its uploader, a task, opened it, holding no thread
/// meanwhile (TASK-685.3); dropped before, the uploader stops, as the opener is gone.
pub async fn open<D: Dir>(
    recovering: Recovering<D>,
    cell_options: crate::Options,
    bucket: Arc<RoutedBucket>,
    (holder, options): (u64, Options),
    runtime: &Runtime,
) -> Result<(Arc<LocalCell<D>>, Uploader<D>), Failure> {
    open_with_head(recovering, cell_options, bucket, (holder, options), runtime, None).await
}

/// Optional caller-cancellation signal threaded into pre-open network steps so an abandoned
/// control call stops retrying unreachable object storage without leaking the uploader task or
/// local directory claim (board 14867).
pub(super) struct Cancel(pub(super) Option<BoxFuture<'static, ()>>);

impl Cancel {
    #[cfg(test)]
    pub(super) fn none() -> Self {
        Self(None)
    }

    pub(super) fn new(cancel: Option<BoxFuture<'static, ()>>) -> Self {
        Self(cancel)
    }

    pub(super) fn check(&mut self) -> Result<(), Failure> {
        let Some(cancel) = self.0.as_mut() else {
            return Ok(());
        };
        if cancel.as_mut().now_or_never().is_some() {
            self.0 = None;
            return Err(Failure::Cancelled);
        }
        Ok(())
    }

    pub(super) fn take(&mut self) -> Option<BoxFuture<'static, ()>> {
        self.0.take()
    }

    pub(super) async fn run<T, E>(
        &mut self,
        future: impl std::future::Future<Output = Result<T, E>>,
    ) -> Result<T, Failure>
    where
        E: Into<Failure>,
    {
        let Some(cancel) = self.0.as_mut() else {
            return future.await.map_err(Into::into);
        };
        let future = std::pin::pin!(future);
        match futures::future::select(future, cancel).await {
            futures::future::Either::Left((result, _)) => result.map_err(Into::into),
            futures::future::Either::Right(((), _)) => {
                self.0 = None;
                Err(Failure::Cancelled)
            }
        }
    }
}

/// Like [`open`], reusing an already-fetched [`head::Read`] from the caller (e.g. a pre-open
/// existence check) so taking a cell costs one head GET instead of two (board 6017).
pub async fn open_with_head<D: Dir>(
    recovering: Recovering<D>,
    cell_options: crate::Options,
    bucket: Arc<RoutedBucket>,
    (holder, options): (u64, Options),
    runtime: &Runtime,
    initial_head: Option<head::Read>,
) -> Result<(Arc<LocalCell<D>>, Uploader<D>), Failure> {
    open_with_head_cancellable(
        recovering,
        cell_options,
        bucket,
        (holder, options),
        runtime,
        initial_head,
        None,
    )
    .await
}

/// Like [`open_with_head`], stopping pre-open object-storage waits with [`Failure::Cancelled`] if
/// `cancel` resolves before the cell opens, and awaiting full uploader teardown (releasing the
/// directory claim and uploader count) before returning (board 14867).
pub async fn open_with_head_cancellable<D: Dir>(
    recovering: Recovering<D>,
    cell_options: crate::Options,
    bucket: Arc<RoutedBucket>,
    (holder, options): (u64, Options),
    runtime: &Runtime,
    initial_head: Option<head::Read>,
    cancel: Option<BoxFuture<'static, ()>>,
) -> Result<(Arc<LocalCell<D>>, Uploader<D>), Failure> {
    let first = First::Read(initial_head);
    open_first_cancellable(
        recovering,
        cell_options,
        bucket,
        (holder, options),
        runtime,
        first,
        cancel,
    )
    .await
}

/// cladefs: how an opening finds its cell's head first.
pub enum First {
    /// Read in the bucket, unless a read made before is given (board 6017).
    Read(Option<head::Read>),
    /// A newly allocated root cell whose head is created already claimed synchronously before
    /// opening (`lifecycle::create_taken`).
    Root { owner: u64 },
}

/// Like [`open_with_head_cancellable`], the cell's head found as `first` says (board 16305).
pub async fn open_first_cancellable<D: Dir>(
    recovering: Recovering<D>,
    cell_options: crate::Options,
    bucket: Arc<RoutedBucket>,
    (holder, options): (u64, Options),
    runtime: &Runtime,
    first: First,
    cancel: Option<BoxFuture<'static, ()>>,
) -> Result<(Arc<LocalCell<D>>, Uploader<D>), Failure> {
    let sleep: Clock = Arc::new(|interval| tokio::time::sleep(interval).boxed());
    let handle = runtime.handle.clone();
    let spawn: Spawn = Arc::new(move |task| drop(handle.spawn(task)));
    let uploads = runtime.uploads.clone();
    let host = recovering.host().cloned().or_else(|| {
        #[cfg(not(madsim))]
        {
            Some(Arc::clone(crate::Host::process()))
        }
        #[cfg(madsim)]
        {
            None
        }
    });
    let shared =
        Shared::new_on(host.clone(), options, uploads, (sleep, spawn), runtime.keys.clone());
    let (started, start) = futures::channel::oneshot::channel();
    let stopped = Arc::new(Stopped::default());
    let stop = stopped.clone();
    let (uploader, uploads) = (shared.clone(), bucket.clone());
    let cell = recovering.cell();
    let running = Arc::new(RunningUploader::new(host, stop));
    assert!(shared.stop_token.set(Arc::downgrade(&running)).is_ok(), "an uploader starts once");
    let task = async move {
        let ran = std::panic::AssertUnwindSafe(async {
            let cancel = Cancel::new(cancel);
            // Its conditional writes checked before any is relied on (doc-7, The head). Passed
            // into `start` so taking an existing cell overlaps probing with its read-only head and
            // checkpoint recovery while still completing before any conditional write.
            let probe_bucket = uploads.clone();
            let probe: BoxFuture<'static, Result<(), Failure>> =
                Box::pin(async move { probe_bucket.probed(holder).await.map_err(Failure::msg) });
            // Boxed (board 16379): the uploader's run is the largest future of a cell's opening;
            // held inline, this task, made on the opener's stack before it is spawned, overflowed
            // the 2 MiB stacks of cladefsd's runtime threads.
            let running = uploader.run_cancellable(
                recovering,
                cell_options,
                uploads,
                holder,
                started,
                first,
                cancel,
                Some(probe),
            );
            Box::pin(running).await
        })
        .catch_unwind()
        .await;
        // cladefs: panicked, it fails, and stops, as it does failing (board 8507): before, what
        // waited for its uploads waited for ever, and its stop, and it counted among the running.
        if let Err(panic) = ran {
            uploader.panicked("its uploader", &*panic);
            uploader.wind_up().await;
        }
        // The cell let go of before the uploader says it stopped: so that dropping this returns
        // with nothing of the uploader's holding the cell open, which the process may open again
        // at once (`Dir::claim` refusing a second opening), as cladefsd does a cell an image it
        // imported made (TASK-165.6).
        drop(uploader);
    };
    // A task, not a thread of its own (TASK-34).
    // Board 16434: guard `shared` from before spawning the uploader task until `Uploader` takes
    // ownership so cancelling `open_cancellable` after `started.send(Ok(...))` succeeds (or an
    // early error from `opened.hold_dir()`) stops the spawned task instead of stranding it and
    // leaking the cell directory claim.
    struct StopOnDrop<D: Dir> {
        shared: Option<Arc<Shared<D, RoutedBucket>>>,
    }
    impl<D: Dir> Drop for StopOnDrop<D> {
        fn drop(&mut self) {
            if let Some(shared) = self.shared.take() {
                shared.stop();
            }
        }
    }
    let mut stop_guard = StopOnDrop { shared: Some(shared.clone()) };
    runtime.handle.spawn(Guarded {
        future: Some(task.boxed()),
        shared: Arc::downgrade(&shared),
        completed: false,
        _running: running,
    });
    let opened = match start.await {
        Ok(Ok(open_cell)) => open_cell,
        Ok(Err(err)) => {
            stop_guard.shared.take();
            stopped.stopped().await;
            return Err(err);
        }
        // Its sender dropped without sending (uploader task panicked or aborted): await full
        // teardown so the directory claim and uploader count are released before returning.
        Err(_) => {
            stop_guard.shared.take();
            stopped.stopped().await;
            return Err(Failure::msg("the uploader stopped"));
        }
    };
    let dir = match opened.hold_dir() {
        Ok(dir) => dir,
        Err(err) => {
            if let Some(shared) = stop_guard.shared.take() {
                shared.stop();
            }
            drop(opened);
            stopped.stopped().await;
            return Err(err.into());
        }
    };
    mirror_for(&bucket, cell, &runtime.handle);
    let incarnation = node_local::Incarnation::now();
    let shared = stop_guard.shared.take().expect("stop_guard still holds shared");
    let uploader = Uploader { shared, bucket, stopped: Some(stopped), incarnation, _dir: dir };
    Ok((opened, uploader))
}

/// cladefs: an ephemeral cell's keys, as its local checkpoint keeps them (doc-25, TASK-698.3): its
/// owner, and what its fork gave it, wrapped, as a fork's head holds them: its cell's KEK under its
/// tenant's, its first DEK and the keys it inherits under its cell's KEK. cladefs: they say the
/// cell directory's version, of their own (doc-28, hotbed review 87).
#[derive(Debug, serde::Serialize, serde::Deserialize, TypeFingerprint)]
pub(super) struct EphemeralKeys {
    pub(super) owner: u64,
    pub(super) kek: Option<keys::Kek>,
    pub(super) deks: Vec<keys::Dek>,
    pub(super) inherited: Vec<keys::InheritedDek>,
}

/// cladefs: the corpus's ephemeral keys (doc-28): a KEK, a DEK and a DEK inherited, wrapped bytes
/// of no key's.
#[cfg(test)]
pub(crate) fn golden_keys() -> Vec<u8> {
    let wrapped = |byte: u8| extent_keys::Wrapped(vec![byte; 40]);
    let dek = keys::Dek { generation: 1, kek: 1, wrapped: wrapped(0xd1) };
    let keys = EphemeralKeys {
        owner: 0xfedc_ba98,
        kek: Some(keys::Kek { generation: 1, wrapped: wrapped(0xc1) }),
        deks: vec![dek.clone()],
        inherited: vec![keys::InheritedDek { cell: CellId { tenant: 0x2f, id: 3 }, dek }],
    };
    crate::layout::versioned(&keys)
}

/// cladefs: an ephemeral cell's keys, `bytes`, as this build reads them, as their `{:#?}`.
#[cfg(test)]
pub(crate) fn keys_said(bytes: &[u8]) -> Result<String, anyhow::Error> {
    crate::layout::read_versioned::<EphemeralKeys>(bytes).map(|keys| format!("{keys:#?}"))
}

/// cladefs: the layout of an ephemeral cell's keys' types.
#[cfg(test)]
pub(crate) fn keys_fingerprint() -> String {
    <EphemeralKeys as TypeFingerprint>::fingerprint()
}

/// cladefs: creates the initial bucket head (`ephemeral_owner: Some(incarnation)`), local
/// checkpoint, encryption ring, and ring hold for a new standalone (parentless) ephemeral cell of
/// `capacity` bytes (storage v11 / bucket layout 43).
pub async fn create_standalone_ephemeral(
    bucket: &RoutedBucket,
    runtime: &Runtime,
    cell: CellId,
    capacity: u64,
    owner: u64,
    kind: bucket_cell::cell::Kind,
    incarnation: u64,
) -> Result<(crate::LocalCheckpoint, Arc<Ring>, RingHold), Failure> {
    let (kek_secret, kek) = keys::new_cell_kek(&runtime.keys.kms, cell).await?;
    let dek =
        keys::wrap_dek((&kek_secret, kek.generation), cell, 1, &extent_frame::Secret::random());
    let given = bucket_cell::head::Given {
        kek: Some(kek.clone()),
        deks: Some((vec![dek.clone()], Vec::new())),
    };
    lifecycle::create_ephemeral(bucket, cell, owner, kind, incarnation, Some(given)).await?;
    let ephemeral_keys = EphemeralKeys {
        owner,
        kek: Some(kek.clone()),
        deks: vec![dek.clone()],
        inherited: Vec::new(),
    };
    let mut head = Head::of(bucket_cell::record::Made::Root, owner);
    head.epoch = 1;
    head.holder = bucket_cell::Bucket::random_u64(bucket);
    head.keks.push(kek);
    head.deks.push(dek);
    let cell_keys = CellKeys::fresh(cell, &head, runtime.keys.kms.clone());
    let ring = match keys::ring(bucket, &cell_keys, cell, &head, true).await {
        Ok(ring) => ring,
        Err(err) => {
            if let Err(why) = lifecycle::delete_ephemeral(bucket, cell, incarnation, owner).await {
                log::warn!("cladefs: ending failed standalone ephemeral cell {cell}: {why:#}");
            }
            return Err(err.into());
        }
    };
    let holding = runtime.keys.ring.hold(ring.clone());
    let dir_format = crate::layout::format_for_storage(bucket.ratchet().storage())
        .map_err(bucket_cell::Error::from)?;
    let checkpoint = crate::LocalCheckpoint::root(
        capacity,
        crate::layout::versioned_as(&ephemeral_keys, dir_format),
    );
    Ok((checkpoint, ring, holding))
}

/// Read-only durability metadata observed on a closed bucket-backed cell without starting a live
/// uploader or taking the bucket head (board 16190, review 719 #4430).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InspectedDurability {
    /// Whether this state has a published head, as opposed to a local creation plan.
    pub published: bool,
    /// Last commit epoch acknowledged in the cold bucket (0 if none).
    pub uploaded: u64,
    /// Pending local WAL bytes not yet acknowledged in the cold bucket.
    pub pending_bytes: u64,
    /// Fsync durability level recorded in the cell's bucket head (`Fsync::Ordered` or `Fsync::Wal`).
    pub fsync: bucket_cell::layout::Fsync,
    /// POSIX WAL UUIDv7 currently recorded in `<C>head.wal`, if any (board 16717).
    pub wal: Option<[u8; 16]>,
}

impl InspectedDurability {
    /// Does the published bucket state include everything committed locally?
    pub fn current_in_bucket(&self, committed: u64) -> bool {
        self.published
            && self.pending_bytes == 0
            && self.wal.is_none()
            && self.uploaded >= committed
    }
}

/// Inspects a closed bucket-backed cell directory strictly read-only without taking its bucket
/// head, mutating local disk, or fencing an active writer (board 16190, review 719 #4428–#4431,
/// review 724 #4453–#4460).
pub async fn inspect_cancellable<D: Dir>(
    claimed: crate::ClaimedReadOnly<D>,
    bucket: Arc<RoutedBucket>,
    options: Options,
    runtime: &Runtime,
    cancel: Option<BoxFuture<'static, ()>>,
) -> Result<crate::InspectedMetadata, Failure> {
    inspect_cancellable_on(claimed, None, bucket, options, runtime, cancel).await
}

/// Like [`inspect_cancellable`].
pub async fn inspect_cancellable_on<D: Dir>(
    claimed: crate::ClaimedReadOnly<D>,
    host: Option<&crate::Host>,
    bucket: Arc<RoutedBucket>,
    options: Options,
    runtime: &Runtime,
    cancel: Option<BoxFuture<'static, ()>>,
) -> Result<crate::InspectedMetadata, Failure> {
    inspect_for_read_on(claimed, host, bucket, options, runtime, cancel)
        .await?
        .ok_or_else(|| bucket_cell::Error::Stale.into())
}

/// As [`inspect_cancellable_on`], distinguishing a take still mid-way after the retries
/// (None) from a stale placement or diverged log. Only the former needs recovery.
pub async fn inspect_for_read_on<D: Dir>(
    claimed: crate::ClaimedReadOnly<D>,
    _host: Option<&crate::Host>,
    bucket: Arc<RoutedBucket>,
    options: Options,
    runtime: &Runtime,
    cancel: Option<BoxFuture<'static, ()>>,
) -> Result<Option<crate::InspectedMetadata>, Failure> {
    const MAX_INSPECT_RETRIES: usize = 8;
    let mut cancel = Cancel::new(cancel);
    let cell = claimed.cell();
    let placement = claimed.token().unwrap_or(options.token);
    let kms = &runtime.keys.kms;

    if let Some(id) = claimed.version() {
        let found = match cancel.run(bucket_cell::states::trusted_waiting(&*bucket, cell)).await? {
            Some(found) if found.deleted() => return Err(Failure::VersionDropped),
            Some(found) if found.forking().is_some() => {
                return Err(bucket_cell::Error::NoCell.into());
            }
            Some(found) if found.shredded => return Err(bucket_cell::keys::shredded(cell).into()),
            Some(found) => found,
            None => return Err(Failure::VersionDropped),
        };
        let Some(version) = found.version(id).copied() else {
            return Err(Failure::VersionDropped);
        };
        let cell_keys = CellKeys::of(cell, &found, kms.clone());
        let ring = cancel.run(keys::ring(&*bucket, &cell_keys, cell, &found, false)).await?;
        let recovered = cancel
            .run(bucket_cell::recovery::recover_version_with_head(
                &*bucket,
                cell,
                Some(&found),
                version.at,
                &ring,
            ))
            .await;
        let (Recovered { state, .. }, _) = match recovered {
            Ok(ok) => ok,
            Err(
                err @ Failure::Bucket(bucket_cell::Error::Lost(_) | bucket_cell::Error::NoCell),
            ) => {
                // Read-only inspection writes no keeper: if the version was dropped and cleaned
                // up between reading the head and recovering its state, recheck the trusted head
                // and report `VersionDropped` rather than a spurious lost-recovery error (review
                // 1478 #6353).
                match cancel.run(bucket_cell::states::trusted_waiting(&*bucket, cell)).await? {
                    Some(after) if after.shredded => {
                        return Err(bucket_cell::keys::shredded(cell).into());
                    }
                    Some(after)
                        if !after.deleted()
                            && after.version(id).is_some_and(|named| {
                                named.at == version.at && named.epoch == version.epoch
                            }) =>
                    {
                        return Err(err);
                    }
                    _ => return Err(Failure::VersionDropped),
                }
            }
            Err(err) => return Err(err),
        };
        cancel.check()?;
        return Ok(Some(host_fs::blocking_async(|| claimed.inspect_remote(state, None)).await?));
    }

    for attempt in 0..MAX_INSPECT_RETRIES {
        let read = cancel.run(head::read(&*bucket, cell)).await?;
        let Some(found) = read.head()? else {
            return Err(bucket_cell::Error::NoCell.into());
        };
        if !found.deleted() && found.forking().is_some() {
            return Err(bucket_cell::Error::NoCell.into());
        }
        head::check_takeable_for(
            cell,
            &found,
            placement,
            claimed.kind(),
            false,
            options.volume.as_ref().map(|v| v.id()),
            true,
        )?;
        // Reject untrusted mid-take heads (`record.epoch > record.opened`): while a take has not
        // yet published its first state, `head::read` can join the new record to a late uncounted
        // state of the previous epoch (e.g. a fused version-cut state naming N+1 after the taker
        // froze at N; board 16784, review 928 #5380). Wait briefly for the first state to land and
        // retry. A cold placement can leave the head here until a writer recovers it.
        if found.mid_take() {
            if attempt + 1 < MAX_INSPECT_RETRIES {
                cancel
                    .run(async {
                        bucket.pause(attempt as u32 + 1).await;
                        Ok::<(), Failure>(())
                    })
                    .await?;
            } else {
                return Ok(None);
            }
            continue;
        }
        let has_deks = !found.deks.is_empty();
        let cell_keys = CellKeys::fresh(cell, &found, kms.clone());
        let ring = cancel.run(keys::ring(&*bucket, &cell_keys, cell, &found, has_deks)).await?;
        let recovered = cancel
            .run(bucket_cell::recovery::recover_under_from(
                &*bucket,
                cell,
                found.origin(),
                Some(found.clone()),
                &ring,
            ))
            .await?;
        // Confirm the head record's object version is unchanged after BOTH the state listing in
        // `head::read` and the segment walk in `recover_under_from` (doc-33 trusted read; board
        // 16784, review 928 #5381). If a take claimed the cell in between, retry.
        let still_same = match read.version() {
            Some(version) => {
                cancel.run(bucket_cell::states::unchanged(&*bucket, cell, version)).await?
            }
            None => false,
        };
        if !still_same {
            continue;
        }
        // If `recover_under_from` restarted from a newer cold head, restart from that head so the
        // cold state shares a consistent head (review 724 #4456). Of a record of 39, the head it
        // recovered is the one read walked past its newest state's end, the same head still while
        // its taking and newest state are (`head::unchanged`): never equal to the read whenever
        // segments past that end are uploaded, which every stat of the closed cell then refused,
        // `ESTALE` (board 16428).
        if !head::unchanged(Some(&found), recovered.head.as_ref()) {
            continue;
        }
        let cold_uploaded = recovered.state.last_commit.map_or(0, extent_frame::segment::epoch_of);
        let chain = Chain::new(cell, found.epoch, recovered.end(), 0);
        let head_state = recovered.head.clone().unwrap_or_default();
        let taken_cell = TakenCell::of(head_state, &recovered.state, chain);
        cancel.check()?;
        let ring = if has_deks { ring } else { ring.for_version(cell) };
        return host_fs::blocking_async(|| {
            claimed
                .inspect_local(recovered.state, &taken_cell, &ring, cold_uploaded, true)
                .map(Some)
        })
        .await;
    }
    Err(bucket_cell::Error::Stale.into())
}

/// cladefs: opens the ephemeral cell `recovering` recovered (doc-25, TASK-698.3), with
/// `cell_options`: its keys, as its local checkpoint keeps them, unwrapped through the host's KMS
/// as its fork's head would give them; for a forked ephemeral cell, its parent's state at its
/// version recovered from `bucket`, its parent's, under them; for a standalone (parentless)
/// ephemeral cell, zero bucket I/O and an empty lower layer. No uploader: nothing of it goes to a
/// bucket. Its parent's extents are read through `cache`, the host's, if it has one. Its keys are
/// held among the host's while what it returns with the cell is, so that the host's fetchers read
/// what it inherits, and forgetting its tenant or cell drops them (TASK-698.7).
/// Stops pre-open KMS/bucket waits with [`Failure::Cancelled`] if
/// `cancel` resolves before opening the local cell (board 14867).
pub async fn open_ephemeral_cancellable<D: Dir>(
    recovering: Recovering<D>,
    cell_options: crate::Options,
    bucket: Arc<RoutedBucket>,
    runtime: &Runtime,
    (cache, held): (Option<Arc<Cache>>, Option<Arc<HeldParts>>),
    cancel: Option<BoxFuture<'static, ()>>,
) -> Result<(Arc<LocalCell<D>>, RingHold, Option<Forked>), Failure> {
    let mut cancel = Cancel::new(cancel);
    let checkpoint = host_fs::blocking_async(|| recovering.local_checkpoint()).await?;
    let (parent, cell) = (checkpoint.parent(), recovering.cell());
    let EphemeralKeys { owner, kek, deks, inherited } =
        crate::layout::read_versioned(checkpoint.keys())
            .map_err(|err| Failure::msg(format!("an ephemeral cell's keys: {err:#}")))?;
    let origin =
        parent.map(|parent| Origin { parent: parent.cell, at: parent.at, epoch: parent.epoch });
    let made = match origin {
        Some(origin) => bucket_cell::record::Made::Clone(origin),
        None => bucket_cell::record::Made::Root,
    };
    let mut head = Head::of(made, owner);
    // cladefs: use a fresh non-zero taking `(epoch, holder)` on every ephemeral reopen so
    // `CachingKms::kek` unwraps afresh instead of reusing a cached `(0, 0)` unwrap from an
    // earlier open (board 5410).
    head.epoch = 1;
    head.holder = bucket_cell::Bucket::random_u64(&*bucket);
    head.keks.extend(kek);
    (head.deks, head.inherited) = (deks, inherited);
    // cladefs: every ephemeral open gets a fresh taking so reopening after a tenant KEK is
    // destroyed unwraps through the KMS instead of reusing a cached `(0, 0)` taking (board 5410,
    // board 2704).
    let cell_keys = CellKeys::fresh(cell, &head, runtime.keys.kms.clone());
    let ring = cancel.run(keys::ring(&*bucket, &cell_keys, cell, &head, true)).await?;
    let (parent_state, forked) = match origin {
        Some(origin) => {
            let recovering_parent =
                bucket_cell::recovery::recover_ephemeral_origin(&*bucket, cell, origin, &ring);
            let state = cancel.run(recovering_parent).await?;
            (Some(state), Some(Forked { origin, ring: ring.clone() }))
        }
        None => (None, None),
    };
    cancel.check()?;
    let storage = bucket_cell::Bucket::storage_for(&*bucket, cell).await?;
    let mut recovering = recovering;
    recovering.with_bucket_storage(storage);
    let holding = runtime.keys.ring.hold(ring.clone());
    let opening = crate::EphemeralOpening { parent: parent_state, keys: ring, cache, held };
    let open_cell =
        host_fs::blocking_async(|| recovering.open_ephemeral(cell_options, opening)).await?;
    Ok((Arc::new(open_cell), holding, forked))
}

/// cladefs: decodes the wrapped encryption keys (`owner`, `kek`, `deks`, `inherited`) stored in an
/// ephemeral cell's [`crate::LocalCheckpoint`] for promotion into its home bucket (board 14975).
pub fn ephemeral_promote_keys(
    checkpoint: &crate::LocalCheckpoint,
) -> Result<lifecycle::PromoteKeys, Failure> {
    let EphemeralKeys { owner, kek, deks, inherited } =
        crate::layout::read_versioned(checkpoint.keys())
            .map_err(|err| Failure::msg(format!("an ephemeral cell's keys: {err:#}")))?;
    Ok(lifecycle::PromoteKeys { owner, kek, deks, inherited })
}

/// Encodes `keys` in the versioned `EphemeralKeys` format stored in [`crate::LocalCheckpoint::keys`]
/// for unit tests constructing authenticated ephemeral checkpoints.
#[cfg(any(test, feature = "testing"))]
pub fn encode_ephemeral_keys_for_test(keys: &lifecycle::PromoteKeys) -> Vec<u8> {
    let ephemeral_keys = EphemeralKeys {
        owner: keys.owner,
        kek: keys.kek.clone(),
        deks: keys.deks.clone(),
        inherited: keys.inherited.clone(),
    };
    crate::layout::versioned_as(&ephemeral_keys, crate::layout::FORMAT.current)
}

/// cladefs: unwraps an ephemeral cell's [`lifecycle::PromoteKeys`] through `runtime.keys.kms` into
/// a [`Ring`] (using a fresh non-zero taking so a shredded tenant fails immediately), without
/// reading the parent version's state from the bucket (board 14975).
pub async fn open_ephemeral_ring(
    bucket: &RoutedBucket,
    runtime: &Runtime,
    cell: CellId,
    origin: Option<Origin>,
    promote_keys: &lifecycle::PromoteKeys,
) -> Result<Arc<Ring>, Failure> {
    let made = match origin {
        Some(origin) => bucket_cell::record::Made::Clone(origin),
        None => bucket_cell::record::Made::Root,
    };
    let mut head = Head::of(made, promote_keys.owner);
    head.epoch = 1;
    head.holder = bucket_cell::Bucket::random_u64(bucket);
    head.keks.extend(promote_keys.kek.clone());
    head.deks = promote_keys.deks.clone();
    head.inherited = promote_keys.inherited.clone();
    let cell_keys = CellKeys::fresh(cell, &head, runtime.keys.kms.clone());
    Ok(keys::ring(bucket, &cell_keys, cell, &head, true).await?)
}

/// cladefs: takes a freshly-prepared promoted cell's `Head` in `bucket` at `token` (creating a
/// [`Writer`] bounded by `runtime.uploads` and holding its ring in `runtime.keys.ring`) so live
/// extents can be uploaded and acknowledged atomically (board 14975).
pub async fn promote_take_writer(
    bucket: Arc<RoutedBucket>,
    runtime: &Runtime,
    cell: CellId,
    kind: bucket_cell::cell::Kind,
) -> Result<(Writer<RoutedBucket>, RingHold), Failure> {
    let holder = bucket_cell::Bucket::random_u64(&*bucket);
    let read = head::read(&*bucket, cell).await?;
    // cladefs: pre-cutover heads are fenced by `Head::promoting: Some(incarnation)` (board 15005,
    // review 236 finding 1220) rather than overloading `token == u64::MAX`, so promotion
    // writers take at `token: 0` until `acknowledge_with_checkpoint` atomically clears `promoting`
    // and publishes the caller's final placement token.
    let taking = head::Taking {
        holder,
        token: 0,
        kind: Some(kind),
        for_promotion: true,
        ..head::Taking::default()
    };
    let (held, cell_keys) = keys::taking(&*bucket, &runtime.keys.kms, cell, read, taking).await?;
    let ring = keys::ring(&*bucket, &cell_keys, cell, &held.head, true).await?;
    let ring_hold = runtime.keys.ring.hold(ring.clone());
    // Promotion writers never run checkpoint cleanup rounds; skip tracking keys up front.
    let writer = Writer::holding_with_cleanup(bucket, cell, held, None, ring, false)
        .await?
        .uploading_within(runtime.uploads.clone());
    Ok((writer, ring_hold))
}

/// cladefs: a cell of a fork of a version, as its read evidence needs it (TASK-702.2): the
/// version, by its origin, and the cell's keys, which hold the version's cell's DEKs, inherited.
#[derive(Clone, Debug)]
pub struct Forked {
    pub origin: Origin,
    pub ring: Arc<Ring>,
}
