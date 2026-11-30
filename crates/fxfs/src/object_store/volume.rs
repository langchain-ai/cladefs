// Copyright 2021 The Fuchsia Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// Fuchsia's `src/storage/fxfs/src/object_store/volume.rs`. cladefs's additions are in child modules,
// impl blocks of their own, so that this file keeps upstream's shape (TASK-160.24). Deleting a
// volume releases its layers by reference count, and locks them.
// There is no `install_volume` (nor `replace_volume`, which it used): an image within a file is a
// block device's, which cladefs's extent store has none of (backlog doc-4). `RootVolume::volume`
// opens a volume left closed (`Options::lazy_volumes`).

use crate::errors::FxfsError;
use crate::filesystem::FxFilesystem;
use crate::object_store::directory::Directory;
use crate::object_store::transaction::{LockKeys, Options, Transaction, lock_keys};
use crate::object_store::{
    INVALID_OBJECT_ID, LockKey, NewChildStoreOptions, ObjectDescriptor, ObjectStore,
    load_store_info,
};
use anyhow::{Context, Error, anyhow, bail, ensure};
use std::sync::Arc;

// Volumes are a grouping of an object store and a root directory within this object store. They
// model a hierarchical tree of objects within a single store.
//
// Typically there will be one root volume which is referenced directly by the superblock. This root
// volume stores references to all other volumes on the system (as volumes/foo, volumes/bar, ...).
// For now, this hierarchy is only one deep.

// cladefs: its additions (TASK-160.24).
#[cfg(test)]
mod lazy;
#[cfg(test)]
mod testing;

pub const VOLUMES_DIRECTORY: &str = "volumes";

/// RootVolume is the top-level volume which stores references to all of the other Volumes.
pub struct RootVolume {
    _root_directory: Directory<ObjectStore>,
    filesystem: Arc<FxFilesystem>,
}

impl RootVolume {
    pub fn volume_directory(&self) -> &Directory<ObjectStore> {
        self.filesystem.object_manager().volume_directory()
    }

    /// Creates a new volume under a transaction lock.
    pub async fn new_volume(
        &self,
        volume_name: &str,
        options: NewChildStoreOptions,
    ) -> Result<Arc<ObjectStore>, Error> {
        let root_store = self.filesystem.root_store();
        let store;
        let mut transaction = root_store
            .new_transaction(
                lock_keys![LockKey::object(
                    root_store.store_object_id(),
                    self.volume_directory().object_id(),
                )],
                Options::default(),
            )
            .await?;

        ensure!(
            matches!(self.volume_directory().lookup(volume_name).await?, None),
            FxfsError::AlreadyExists
        );
        store = root_store
            .new_child_store(
                &mut transaction,
                options,
                Some(Box::new(self.filesystem.new_tree_cache())),
            )
            .await?;

        // We must register the store here because create will add mutations for the store.
        self.filesystem.object_manager().add_store(store.clone());

        // If the transaction fails, we must unregister the store.
        struct CleanUp<'a>(&'a ObjectStore);
        impl Drop for CleanUp<'_> {
            fn drop(&mut self) {
                self.0.filesystem().object_manager().forget_store(self.0.store_object_id());
            }
        }
        let clean_up = CleanUp(&store);

        // Actually create the store in the transaction.
        store.create(&mut transaction).await?;

        self.volume_directory()
            .add_child_volume(&mut transaction, volume_name, store.store_object_id())
            .await?;
        transaction.commit().await?;

        std::mem::forget(clean_up);

        Ok(store)
    }

    /// Returns the volume with the given name.  This is not thread-safe.
    pub async fn volume(&self, volume_name: &str) -> Result<Arc<ObjectStore>, Error> {
        // Lookup the volume object in the volume directory.
        let (store_object_id, descriptor) = self
            .volume_directory()
            .lookup(volume_name)
            .await
            .context("Volume lookup failed")?
            .ok_or(FxfsError::NotFound)
            .context("Volume missing in volume directory")?;
        match descriptor {
            ObjectDescriptor::Volume => (),
            _ => bail!(anyhow!(FxfsError::Inconsistent).context("Expected volume")),
        }
        // Lookup the object store corresponding to the volume. cladefs: which may be closed.
        if self.filesystem.options().lazy_volumes {
            self.filesystem.object_manager().open_volume(store_object_id).await?;
        }
        let store = self
            .filesystem
            .object_manager()
            .store(store_object_id)
            .ok_or(FxfsError::NotFound)
            .context("Missing volume store")?;
        // cladefs: do not kick off background `UpgradeVersion` compactions for older frozen layers
        // (doc-28 rule 3, board 10050): older layers stay readable in place without rewriting.
        Ok(store)
    }

    /// Deletes the given volume.  Consumes `transaction` and runs `callback` during commit. The
    /// caller must have the correct locks for the volumes directory.
    pub async fn delete_volume(
        &self,
        volume_name: &str,
        mut transaction: Transaction<'_>,
        callback: impl FnOnce() + Send,
    ) -> Result<(), Error> {
        let objects_to_delete = self.delete_volume_impl(volume_name, &mut transaction).await?;
        transaction.commit_with_callback(|_| callback()).await.context("commit")?;
        // Tombstone the deleted objects.
        let root_store = self.filesystem.root_store();
        for object_id in &objects_to_delete {
            root_store.tombstone_object(*object_id, Options::default(), None).await?;
        }
        Ok(())
    }

    async fn delete_volume_impl(
        &self,
        volume_name: &str,
        transaction: &mut Transaction<'_>,
    ) -> Result<Vec<u64>, Error> {
        let object_id =
            match self.volume_directory().lookup(volume_name).await?.ok_or(FxfsError::NotFound)? {
                (object_id, ObjectDescriptor::Volume) => object_id,
                _ => bail!(anyhow!(FxfsError::Inconsistent).context("Expected volume")),
            };
        let root_store = self.filesystem.root_store();

        // Delete all the layers stored in root_store for this volume.
        // This includes the StoreInfo itself.
        let mut parent_objects = load_store_info(&root_store, object_id).await?.parent_objects();
        parent_objects.push(object_id);

        let mut objects_to_delete = Vec::new();
        for object_id in parent_objects {
            if root_store.adjust_refs(transaction, object_id, -1).await? {
                objects_to_delete.push(object_id);
            }
        }
        // Mark all volume data as deleted.
        self.filesystem.allocator().mark_for_deletion(transaction, object_id);
        // Remove the volume entry from the VolumeDirectory.
        self.volume_directory().delete_child_volume(transaction, volume_name, object_id)?;
        Ok(objects_to_delete)
    }

    /// Acquires a transaction with appropriate locks to remove volume |name|.
    /// Also returns the object ID of the store which will be deleted.
    pub async fn acquire_transaction_for_remove_volume(
        &self,
        name: &str,
        extra_keys: impl IntoIterator<Item = LockKey>,
        allow_not_found: bool,
    ) -> Result<(u64, Transaction<'_>), Error> {
        // Since we don't know the store object ID until we've looked it up in the volumes
        // directory, we need to loop until we have acquired a lock on a store whose ID is the same
        // as it was in the last iteration.
        let volume_dir = self.volume_directory();
        let store = volume_dir.store();
        let root_store = self.filesystem.root_store();
        let extra_keys = extra_keys.into_iter();
        let mut lock_keys = Vec::with_capacity(extra_keys.size_hint().1.unwrap_or(2) + 2);
        lock_keys.extend(extra_keys);
        lock_keys.push(LockKey::object(store.store_object_id(), volume_dir.object_id()));
        let orig_len = lock_keys.len();
        let mut transaction: Option<(u64, Vec<u64>, Transaction<'_>)> = None;
        loop {
            lock_keys.truncate(orig_len);
            let (object_id, locked_objects) = match volume_dir.lookup(name).await? {
                Some((object_id, ObjectDescriptor::Volume)) => {
                    // We have to ensure that the store isn't flushed while we delete it, because
                    // deleting the store will remove references to it from ObjectManager which are
                    // then updated by flushing.
                    lock_keys.push(LockKey::flush(object_id));
                    // cladefs: lock the volume's StoreInfo object (`object_id`) and every
                    // persistent layer in `root_store`, because `delete_volume_impl` adjusts
                    // their refcounts and snapshots may share those layers (board 15291).
                    let mut objects =
                        load_store_info(&root_store, object_id).await?.parent_objects();
                    objects.push(object_id);
                    objects.sort_unstable();
                    objects.dedup();
                    for &obj in &objects {
                        lock_keys.push(LockKey::object(root_store.store_object_id(), obj));
                    }
                    (object_id, objects)
                }
                None => {
                    if allow_not_found {
                        (INVALID_OBJECT_ID, Vec::new())
                    } else {
                        bail!(FxfsError::NotFound);
                    }
                }
                _ => bail!(anyhow!(FxfsError::Inconsistent).context("Expected volume")),
            };

            // If both the volume ID and every locked layer/StoreInfo object match what the held
            // transaction locked, return the transaction now (holding `LockKey::flush(object_id)`
            // guarantees no concurrent flush can add or replace layers once they match).
            match transaction {
                Some((id, prev_objects, txn))
                    if id == object_id && prev_objects == locked_objects =>
                {
                    return Ok((id, txn));
                }
                _ => {}
            }

            // Drop the previous transaction before acquiring a new lock set to avoid self-deadlock
            // on the locks already held.
            drop(transaction.take());
            transaction = Some((
                object_id,
                locked_objects,
                store
                    .new_transaction(
                        LockKeys::Vec(lock_keys.clone()),
                        Options { borrow_metadata_space: true, ..Default::default() },
                    )
                    .await?,
            ));
        }
    }
}

/// Returns the root volume for the filesystem.
pub async fn root_volume(filesystem: Arc<FxFilesystem>) -> Result<RootVolume, Error> {
    let root_store = filesystem.root_store();
    let root_directory = Directory::open(&root_store, root_store.root_directory_object_id())
        .await
        .context("Unable to open root volume directory")?;
    Ok(RootVolume { _root_directory: root_directory, filesystem })
}

/// Returns the object IDs for all volumes.
pub async fn list_volumes(volume_directory: &Directory<ObjectStore>) -> Result<Vec<u64>, Error> {
    let layer_set = volume_directory.store().tree().layer_set();
    let mut merger = layer_set.merger();
    let mut iter = volume_directory.iter(&mut merger).await?;
    let mut object_ids = vec![];
    while let Some((_, id, _)) = iter.get() {
        object_ids.push(id);
        iter.advance().await?;
    }
    Ok(object_ids)
}

#[cfg(test)]
mod tests {
    use super::root_volume;
    use crate::filesystem::{FxFilesystem, SyncOptions};
    use crate::fsck::{FsckOptions, fsck_volume_with_options, fsck_with_options};
    use crate::object_handle::{ObjectHandle, WriteObjectHandle};
    use crate::object_store::directory::Directory;
    use crate::object_store::transaction::{Options, lock_keys};
    use crate::object_store::{LockKey, NewChildStoreOptions};
    use std::sync::Arc;
    use storage_device::DeviceHolder;
    use storage_device::fake_device::FakeDevice;

    pub(super) async fn do_fsck(fs: &Arc<FxFilesystem>, volume_name: Option<&str>) {
        let fsck_options = FsckOptions {
            fail_on_warning: true,
            on_error: Box::new(|err| eprintln!("fsck error: {:?}", err)),
            ..Default::default()
        };
        fsck_with_options(fs.clone(), &fsck_options).await.expect("fsck filesystem");
        if let Some(volume_name) = volume_name {
            let root = root_volume(fs.clone()).await.unwrap();
            let vol = root.volume(volume_name).await.expect("could not open volume");
            fsck_volume_with_options(&fs, &fsck_options, vol.store_object_id())
                .await
                .expect("fsck volume");
        }
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_lookup_nonexistent_volume() {
        let device = DeviceHolder::new(FakeDevice::new(8192, 512));
        let filesystem = FxFilesystem::new_empty(device).await.expect("new_empty failed");
        let root_volume = root_volume(filesystem.clone()).await.expect("root_volume failed");
        root_volume.volume("vol").await.err().expect("Volume shouldn't exist");
        filesystem.close().await.expect("Close failed");
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_add_volume() {
        let device = DeviceHolder::new(FakeDevice::new(16384, 512));
        let filesystem = FxFilesystem::new_empty(device).await.expect("new_empty failed");
        {
            let root_volume = root_volume(filesystem.clone()).await.expect("root_volume failed");
            let store = root_volume
                .new_volume("vol", NewChildStoreOptions::default())
                .await
                .expect("new_volume failed");
            let mut transaction = filesystem
                .root_store()
                .new_transaction(
                    lock_keys![LockKey::object(
                        store.store_object_id(),
                        store.root_directory_object_id()
                    )],
                    Options::default(),
                )
                .await
                .expect("new transaction failed");
            let root_directory = Directory::open(&store, store.root_directory_object_id())
                .await
                .expect("open failed");
            root_directory
                .create_child_file(&mut transaction, "foo")
                .await
                .expect("create_child_file failed");
            transaction.commit().await.expect("commit failed");
            filesystem.sync(SyncOptions::default()).await.expect("sync failed");
        };
        {
            filesystem.close().await.expect("Close failed");
            let device = filesystem.take_device().await;
            device.reopen(false);
            let filesystem = FxFilesystem::open(device).await.expect("open failed");
            do_fsck(&filesystem, Some("vol")).await;
            let root_volume = root_volume(filesystem.clone()).await.expect("root_volume failed");
            let volume = root_volume.volume("vol").await.expect("volume failed");
            let root_directory = Directory::open(&volume, volume.root_directory_object_id())
                .await
                .expect("open failed");
            root_directory.lookup("foo").await.expect("lookup failed").expect("not found");
            filesystem.close().await.expect("Close failed");
        };
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_delete_volume() {
        let device = DeviceHolder::new(FakeDevice::new(16384, 512));
        let filesystem = FxFilesystem::new_empty(device).await.expect("new_empty failed");
        let store_object_id;
        let parent_objects;
        // Add volume and a file (some data).
        let store_id = {
            let root_volume = root_volume(filesystem.clone()).await.expect("root_volume failed");
            let store = root_volume
                .new_volume("vol", NewChildStoreOptions::default())
                .await
                .expect("new_volume failed");
            store_object_id = store.store_object_id();
            let mut transaction = filesystem
                .root_store()
                .new_transaction(
                    lock_keys![LockKey::object(store_object_id, store.root_directory_object_id())],
                    Options::default(),
                )
                .await
                .expect("new transaction failed");
            let root_directory = Directory::open(&store, store.root_directory_object_id())
                .await
                .expect("open failed");
            let handle = root_directory
                .create_child_file(&mut transaction, "foo")
                .await
                .expect("create_child_file failed");
            transaction.commit().await.expect("commit failed");

            let mut buf = handle.allocate_buffer(8192).await;
            buf.fill(0xaa);
            handle.write_or_append(Some(0), buf.as_ref()).await.expect("write failed");
            store.flush().await.expect("flush failed");
            filesystem.sync(SyncOptions::default()).await.expect("sync failed");
            parent_objects = store.parent_objects();
            // Confirm parent objects exist.
            for object_id in &parent_objects {
                let _ = filesystem
                    .root_store()
                    .get_file_size(*object_id)
                    .await
                    .expect("Layer file missing? Bug in test.");
            }
            store.store_object_id()
        };
        filesystem.close().await.expect("Close failed");
        let device = filesystem.take_device().await;
        device.reopen(false);
        let filesystem = FxFilesystem::open(device).await.expect("open failed");
        do_fsck(&filesystem, Some("vol")).await;
        {
            // Expect 8kiB accounted to the new volume.
            assert_eq!(
                filesystem.allocator().get_owner_allocated_bytes().get(&store_object_id),
                Some(&8192)
            );
            let root = root_volume(filesystem.clone()).await.expect("root_volume failed");
            let transaction = filesystem
                .root_store()
                .new_transaction(
                    lock_keys![
                        LockKey::object(
                            root.volume_directory().store().store_object_id(),
                            root.volume_directory().object_id(),
                        ),
                        LockKey::flush(store_id)
                    ],
                    Options { borrow_metadata_space: true, ..Default::default() },
                )
                .await
                .expect("new_transaction failed");
            root.delete_volume("vol", transaction, || {}).await.expect("delete_volume");
            // Confirm data allocation is gone.
            assert_eq!(
                filesystem
                    .allocator()
                    .get_owner_allocated_bytes()
                    .get(&store_object_id)
                    .unwrap_or(&0),
                &0,
            );
            // Confirm volume entry is gone.
            root.volume("vol").await.err().expect("volume shouldn't exist anymore.");
        }
        filesystem.close().await.expect("Close failed");
        let device = filesystem.take_device().await;
        device.reopen(false);
        // All artifacts of the original volume should be gone.
        let filesystem = FxFilesystem::open(device).await.expect("open failed");
        do_fsck(&filesystem, None).await;
        for object_id in &parent_objects {
            let _ = filesystem
                .root_store()
                .get_file_size(*object_id)
                .await
                .err()
                .expect("File wasn't deleted.");
        }
        filesystem.close().await.expect("Close failed");
    }
    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_create_volume_with_guid() {
        let device = DeviceHolder::new(FakeDevice::new(16384, 512));
        let fs = FxFilesystem::new_empty(device).await.expect("new_empty failed");
        let guid = [1u8; 16];
        {
            let root = root_volume(fs.clone()).await.expect("root_volume failed");
            let store = root
                .new_volume("vol", NewChildStoreOptions { guid: Some(guid), ..Default::default() })
                .await
                .unwrap();
            assert_eq!(store.store_info().guid, guid);
        }
        fs.close().await.expect("Close failed");
        let device = fs.take_device().await;
        device.reopen(false);
        let fs = FxFilesystem::open(device).await.unwrap();
        {
            let root = root_volume(fs.clone()).await.unwrap();
            let vol = root.volume("vol").await.unwrap();
            assert_eq!(vol.guid(), guid);
        }
        fs.close().await.unwrap();
    }

    #[fuchsia_async::run_singlethreaded(test)]
    async fn test_acquire_transaction_for_remove_volume_locks_layers_from_concurrent_flush() {
        use std::pin::pin;

        let device = DeviceHolder::new(FakeDevice::new(16384, 512));
        let fs = FxFilesystem::new_empty(device).await.expect("new_empty failed");
        let root = root_volume(fs.clone()).await.expect("root_volume failed");
        let vol = root
            .new_volume("vol", NewChildStoreOptions::default())
            .await
            .expect("new_volume failed");
        let root_store = fs.root_store();

        // Write a file in `vol` without flushing yet so `parent_objects()` is initially empty.
        {
            let mut txn = root_store
                .new_transaction(
                    lock_keys![LockKey::object(
                        vol.store_object_id(),
                        vol.root_directory_object_id()
                    )],
                    Options::default(),
                )
                .await
                .expect("create txn");
            let root_dir =
                Directory::open(&vol, vol.root_directory_object_id()).await.expect("open dir");
            let handle = root_dir.create_child_file(&mut txn, "f").await.expect("create file");
            txn.commit().await.expect("commit");
            let mut buf = handle.allocate_buffer(4096).await;
            buf.fill(0xAB);
            handle.write_or_append(Some(0), buf.as_ref()).await.expect("write");
        }
        assert!(vol.parent_objects().is_empty(), "volume should have no persistent layers yet");

        // Hold `LockKey::flush(vol)` so `acquire_transaction_for_remove_volume` reads empty
        // `parent_objects()` on iteration 1 and parks deterministically on the flush lock
        // (without deadlocking against `vol.flush()`, which also requires `LockKey::flush`,
        // review 275 #1539).
        let flush_guard =
            fs.lock_manager().write_lock(lock_keys![LockKey::flush(vol.store_object_id())]).await;

        let mut acquire_fut = pin!(root.acquire_transaction_for_remove_volume("vol", [], false));
        assert!(
            futures::poll!(acquire_fut.as_mut()).is_pending(),
            "acquire_transaction_for_remove_volume must park waiting on volume flush lock"
        );

        // While `acquire_transaction_for_remove_volume` is parked, flush `vol` under our held
        // flush guard to create a new persistent layer and share it (refs = 2, as a snapshot
        // does).
        vol.flush_guarded_with_reason(crate::filesystem::FlushReason::Journal(
            crate::filesystem::ForceMajor::False,
        ))
        .await
        .expect("concurrent flush");
        let new_layers = vol.parent_objects();
        assert!(!new_layers.is_empty(), "flush must create at least one persistent layer");
        for &layer in &new_layers {
            let mut ref_txn = root_store
                .new_transaction(
                    lock_keys![LockKey::object(root_store.store_object_id(), layer)],
                    Options::default(),
                )
                .await
                .expect("ref txn");
            root_store.adjust_refs(&mut ref_txn, layer, 1).await.expect("bump layer refs");
            ref_txn.commit().await.expect("commit ref bump");
        }

        // Release `flush_guard`; `acquire_transaction_for_remove_volume` wakes up, detects that
        // `parent_objects()` grew, drops and reacquires the transaction with every new layer
        // locked.
        drop(flush_guard);
        let (_, txn) = acquire_fut.await.expect("acquire_transaction_for_remove_volume");

        // Verify a competing transaction locking each newly flushed layer is blocked while `txn`
        // is held, proving `txn` actually holds `LockKey::object(root_store, layer)`.
        for &layer in &new_layers {
            let mut competing = pin!(root_store.new_transaction(
                lock_keys![LockKey::object(root_store.store_object_id(), layer)],
                Options::default(),
            ));
            assert!(
                futures::poll!(competing.as_mut()).is_pending(),
                "newly flushed layer {layer} must be locked by the remove-volume transaction"
            );
        }

        // `delete_volume` decrements `new_layers` refs (2 -> 1), mutating each layer object in
        // `root_store` under its held lock.
        root.delete_volume("vol", txn, || {}).await.expect("delete_volume");
        fs.close().await.expect("close");
    }
}
