// Copyright 2021 The Fuchsia Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use crate::object_store::allocator::TEST_EXTENT;

use crate::errors::FxfsError;
use crate::filesystem::{FxFilesystem, FxFilesystemBuilder, OpenFxFilesystem, SyncOptions};
use crate::fsck::errors::{self, FsckError, FsckFatal, FsckIssue, FsckWarning};
use crate::fsck::{FsckOptions, fsck_volume_with_options, fsck_with_options};
use crate::lsm_tree::Query;
use crate::lsm_tree::persistent_layer::PersistentLayerWriter;
use crate::lsm_tree::types::{Item, ItemRef, Key, LayerIterator, LayerWriter, Value};
use crate::object_handle::{INVALID_OBJECT_ID, ObjectHandle, ReadObjectHandle, WriteObjectHandle};
use crate::object_store::allocator::{AllocatorKey, AllocatorValue};
use crate::object_store::directory::{self, Directory};
use crate::object_store::transaction::{self, LockKey, Options, lock_keys};
use crate::object_store::volume::root_volume;
use crate::object_store::{
    AttributeId, AttributeKey, ChildValue, DataObjectHandle, ExtentValue, HandleOptions,
    MutableNodeAttributes, Mutation, NewChildStoreOptions, ObjectAttributes, ObjectDescriptor,
    ObjectKey, ObjectKind, ObjectStore, ObjectValue, SpecialFile, StoreInfo, Timestamp,
};
use crate::serialized_types::VersionedLatest;
use crate::testing::writer::Writer;
use anyhow::{Context, Error};
use assert_matches::assert_matches;
use fuchsia_async as fasync;
use fuchsia_sync::Mutex;
use futures::join;
use std::ops::Deref;
use std::sync::Arc;
use storage_device::DeviceHolder;
use storage_device::fake_device::FakeDevice;
use storage_units::BlockSize;
use test_case::test_case;

const TEST_DEVICE_BLOCK_SIZE: BlockSize = BlockSize::SIZE_512B;
const TEST_DEVICE_BLOCK_COUNT: u64 = 8192;

struct FsckTest {
    filesystem: Option<OpenFxFilesystem>,
    errors: Mutex<Vec<FsckIssue>>,
}

#[derive(Default)]
struct TestOptions {
    halt_on_error: bool,
    skip_system_fsck: bool,
    volume_store_id: Option<u64>,
}

impl FsckTest {
    async fn new() -> Self {
        let filesystem = FxFilesystem::new_empty(DeviceHolder::new(FakeDevice::new(
            TEST_DEVICE_BLOCK_COUNT,
            TEST_DEVICE_BLOCK_SIZE.get() as u32,
        )))
        .await
        .expect("new_empty failed");

        Self { filesystem: Some(filesystem), errors: Mutex::new(vec![]) }
    }
    async fn remount(&mut self) -> Result<(), Error> {
        let fs = self.filesystem.take().unwrap();
        fs.close().await.expect("Failed to close FS");
        let device = fs.take_device().await;
        device.reopen(true);
        self.filesystem = Some(
            FxFilesystemBuilder::new()
                .read_only(true)
                .open(device)
                .await
                .context("Failed to open FS")?,
        );
        Ok(())
    }
    async fn remount_rw(&mut self) -> Result<(), Error> {
        let fs = self.filesystem.take().unwrap();
        fs.close().await.expect("Failed to close FS");
        let device = fs.take_device().await;
        device.reopen(false);
        self.filesystem = Some(
            FxFilesystemBuilder::new()
                .read_only(false)
                .open(device)
                .await
                .context("Failed to open FS")?,
        );
        Ok(())
    }
    async fn run(&self, test_options: TestOptions) -> Result<(), Error> {
        let options = FsckOptions {
            fail_on_warning: true,
            halt_on_error: test_options.halt_on_error,
            on_error: Box::new(|err| {
                if err.is_error() {
                    eprintln!("Fsck error: {:?}", &err);
                } else {
                    println!("Fsck warning: {:?}", &err);
                }
                self.errors.lock().push(err.clone());
            }),
            ..Default::default()
        };
        if !test_options.skip_system_fsck {
            fsck_with_options(self.filesystem(), &options).await?;
        }
        if let Some(store_id) = test_options.volume_store_id {
            fsck_volume_with_options(self.filesystem().as_ref(), &options, store_id).await?;
        }
        Ok(())
    }
    fn filesystem(&self) -> Arc<FxFilesystem> {
        self.filesystem.as_ref().unwrap().deref().clone()
    }
    fn errors(&self) -> Vec<FsckIssue> {
        self.errors.lock().clone()
    }
}

// Creates a new layer file containing |items| and writes them in order into |store|, skipping all
// normal validation.  This allows bad records to be inserted into the object store (although they
// will still be subject to merging).
// Doing this in the root store might cause a variety of unrelated failures.
async fn install_items_in_store<K: Key, V: Value>(
    filesystem: &Arc<FxFilesystem>,
    store: &ObjectStore,
    items: impl AsRef<[Item<K, V>]>,
) {
    let device = filesystem.device();
    let parent_store = store.parent_store().unwrap();
    let mut transaction = filesystem
        .root_store()
        .new_transaction(lock_keys![], Options::default())
        .await
        .expect("new_transaction failed");
    let layer_handle =
        ObjectStore::create_object(parent_store, &mut transaction, HandleOptions::default())
            .await
            .expect("create_object failed");
    transaction.commit().await.expect("commit failed");

    {
        let mut writer = PersistentLayerWriter::<_, K, V>::new(
            Writer::new(&layer_handle).await,
            items.as_ref().len(),
            filesystem.block_size(),
        )
        .await
        .expect("writer new");
        for item in items.as_ref() {
            writer.write(item.as_item_ref()).await.expect("write failed");
        }
        writer.complete().await.expect("flush failed");
    }

    // store.store_info() holds the current state of the store including unflushed mods.
    // The on-disk version should represent the state of the store at the time the layer files
    // were written (i.e. excluding any entries pending in the journal) so we read it and modify
    // it's layer files.
    let store_info_handle = ObjectStore::open_object(
        parent_store,
        store.store_info_handle_object_id().unwrap(),
        HandleOptions::default(),
    )
    .await
    .expect("open store info handle failed");

    let mut store_info = if store_info_handle.get_size() == 0 {
        StoreInfo::default()
    } else {
        let mut cursor = std::io::Cursor::new(
            store_info_handle.contents(1000).await.expect("error reading content"),
        );
        StoreInfo::deserialize_with_version(&mut cursor).expect("deserialize_error").0
    };
    store_info.layers.push(layer_handle.object_id());
    let mut store_info_vec = vec![];
    store_info.serialize_with_version(&mut store_info_vec).expect("serialize failed");
    let mut buf = device.allocate_buffer(store_info_vec.len()).await;
    buf.copy_from_slice(&store_info_vec[..]);

    let mut transaction =
        store_info_handle.new_transaction().await.expect("new_transaction failed");
    store_info_handle.txn_write(&mut transaction, 0, buf.as_ref()).await.expect("txn_write failed");
    transaction.commit().await.expect("commit failed");
}

/* TODO(https://fxbug.dev/42173686): Fix this test
#[fuchsia_async::run_singlethreaded(test)]
async fn test_missing_graveyard() {
    let mut test = FsckTest::new().await;

    {
        let fs = test.filesystem();
        let root_store = fs.root_store();
        let mut transaction = fs.root_store().new_transaction(
                lock_keys![],
                transaction::Options {
                    skip_journal_checks: true,
                    borrow_metadata_space: true,
                    ..Default::default()
                },
            )
            .await
            .expect("New transaction failed");
        transaction.add(root_store.store_object_id, Mutation::graveyard_directory(u64::MAX - 1));
        transaction.commit().await.expect("Commit transaction failed");
    }

    test.remount().await.expect("Remount failed");
    test.run(TestOptions::default()).await.expect_err("Fsck should fail");
    assert_matches!(
        test.errors()[..],
        [
            FsckIssue::Error(FsckError::ExtraAllocations(_)),
            FsckIssue::Error(FsckError::AllocatedBytesMismatch(..))
        ]
    );
}
*/

#[fuchsia_async::run_singlethreaded(test)]
async fn test_bad_graveyard_value() {
    let mut test = FsckTest::new().await;

    {
        let fs = test.filesystem();
        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new_transaction failed");
        let root_store = fs.root_store();
        let graveyard_id = root_store.graveyard_directory_object_id();
        transaction.add(
            root_store.store_object_id(),
            Mutation::replace_or_insert_object(
                ObjectKey::graveyard_entry(graveyard_id, 1000),
                ObjectValue::Attribute { size: 500 },
            ),
        );
        transaction.commit().await.expect("commit failed");
    }

    test.remount().await.expect("Remount failed");
    test.run(TestOptions::default()).await.expect_err("Fsck should fail");
    assert_matches!(
        test.errors()[..],
        [FsckIssue::Error(FsckError::BadGraveyardValue(_, object_id))] if object_id == 1000
    );
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_extra_allocation() {
    let mut test = FsckTest::new().await;

    {
        let fs = test.filesystem();
        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new_transaction failed");
        // cladefs: an allocation in an extent of its own.
        fs.allocator()
            .allocate(&mut transaction, 4, fs.block_size().get())
            .await
            .expect("allocate failed");
        transaction.commit().await.expect("commit failed");
    }

    test.remount().await.expect("Remount failed");
    test.run(TestOptions::default()).await.expect_err("Fsck should fail");
    assert_matches!(test.errors()[..], [FsckIssue::Error(FsckError::ExtraAllocations(_)), ..]);
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_misaligned_allocation() {
    let test = FsckTest::new().await;

    {
        let fs = test.filesystem();
        // cladefs: into the allocator's mutable layer, as `test_malformed_allocation` does: replay
        // refuses it of a journal, and layer files can't hold it.
        let item = Item::new(
            AllocatorKey::new(TEST_EXTENT, 1..fs.block_size().get()),
            AllocatorValue::Abs { count: 2, owner_object_id: 9 },
        );
        let lower_bound = item.key.lower_bound_for_merge_into();
        fs.allocator().tree().merge_into(item, &lower_bound);
    }

    test.run(TestOptions { halt_on_error: true, ..Default::default() })
        .await
        .expect_err("Fsck should fail");
    assert_matches!(test.errors()[..], [FsckIssue::Error(FsckError::MisalignedAllocation(..))]);
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_malformed_allocation() {
    let test = FsckTest::new().await;

    {
        let fs = test.filesystem();
        // We need to manually insert the record into the allocator's LSM tree directly, since the
        // allocator code checks range validity. cladefs: into its mutable layer, as layer files can't
        // hold it, whose keys' serialization rejects it.
        let item = Item::new(
            AllocatorKey::new(TEST_EXTENT, fs.block_size().get()..fs.block_size().get()),
            AllocatorValue::Abs { count: 2, owner_object_id: 9 },
        );
        let lower_bound = item.key.lower_bound_for_merge_into();
        fs.allocator().tree().merge_into(item, &lower_bound);
    }

    // We intentionally don't remount here, since the above tree mutation wouldn't persist
    // otherwise.
    test.run(TestOptions { halt_on_error: true, ..Default::default() })
        .await
        .expect_err("Fsck should fail");
    assert_matches!(test.errors()[..], [FsckIssue::Error(FsckError::MalformedAllocation(..))]);
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_allocation_mismatch() {
    let mut test = FsckTest::new().await;

    {
        let fs = test.filesystem();
        let allocator = fs.allocator();
        let range = {
            let layer_set = allocator.tree().layer_set();
            let mut merger = layer_set.merger();
            let iter = allocator
                .filter(merger.query(Query::FullScan).await.expect("seek failed"))
                .await
                .expect("iter failed");
            let ItemRef { key, .. } = iter.get().expect("missing item");
            key.clone()
        };
        // Replace owner_object_id with a different owner and bump count to something impossible.
        allocator.tree().replace_or_insert(Item::new(
            range,
            AllocatorValue::Abs { count: 2, owner_object_id: 10 },
        ));
        allocator.flush().await.expect("flush failed");
    }

    test.remount().await.expect("Remount failed");
    test.run(TestOptions::default()).await.expect_err("Fsck should fail");
    assert_matches!(
        test.errors()[..],
        [
            FsckIssue::Error(FsckError::AllocationForNonexistentOwner(..)),
            FsckIssue::Error(FsckError::MissingAllocation(..)),
            FsckIssue::Error(FsckError::AllocatedBytesMismatch(..)),
        ]
    );
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_volume_allocation_mismatch() {
    let mut test = FsckTest::new().await;
    let store_id = {
        let fs = test.filesystem();
        let store_id = {
            let root_volume = root_volume(fs.clone()).await.unwrap();
            let volume =
                root_volume.new_volume("vol", NewChildStoreOptions::default()).await.unwrap();
            let root_directory = Directory::open(&volume, volume.root_directory_object_id())
                .await
                .expect("open failed");

            let mut transaction = volume
                .new_transaction(
                    lock_keys![LockKey::object(
                        volume.store_object_id(),
                        root_directory.object_id()
                    )],
                    Options::default(),
                )
                .await
                .expect("new_transaction failed");
            let handle = root_directory
                .create_child_file(&mut transaction, "child_file")
                .await
                .expect("create_child_file failed");
            transaction.commit().await.expect("commit failed");
            let mut transaction = volume
                .new_transaction(
                    lock_keys![LockKey::object(volume.store_object_id(), handle.object_id())],
                    Options::default(),
                )
                .await
                .expect("new_transaction failed");
            let buf = handle.allocate_buffer(1).await;
            handle
                .txn_write(&mut transaction, 1_048_576, buf.as_ref())
                .await
                .expect("write failed");
            transaction.commit().await.expect("commit failed");
            volume.flush().await.expect("Flush store failed");
            volume.store_object_id()
        };

        // Find and break first allocation record for the child store.
        let allocator = fs.allocator();
        let range = {
            let layer_set = allocator.tree().layer_set();
            let mut merger = layer_set.merger();
            let mut iter = allocator
                .filter(merger.query(Query::FullScan).await.expect("seek failed"))
                .await
                .expect("iter failed");
            loop {
                if let ItemRef { key, value: AllocatorValue::Abs { owner_object_id, .. }, .. } =
                    iter.get().expect("no allocations found")
                {
                    if *owner_object_id == store_id {
                        break key.clone();
                    }
                }
                iter.advance().await.expect("advance failed");
            }
        };
        allocator.tree().replace_or_insert(Item::new(
            range,
            AllocatorValue::Abs { count: 2, owner_object_id: 42 },
        ));
        allocator.flush().await.expect("flush failed");
        store_id
    };

    test.remount().await.expect("Remount failed");
    test.run(TestOptions {
        skip_system_fsck: true,
        volume_store_id: Some(store_id),
        ..Default::default()
    })
    .await
    .expect_err("Fsck should fail");
    assert_matches!(
        test.errors()[..],
        [
            FsckIssue::Error(FsckError::AllocationForNonexistentOwner(..)),
            FsckIssue::Error(FsckError::MissingAllocation(..)),
            FsckIssue::Error(FsckError::AllocatedBytesMismatch(..)),
        ]
    );
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_missing_allocation() {
    let test = FsckTest::new().await;

    {
        let fs = test.filesystem();
        // cladefs: the allocation of a file's data, which is an extent of its own.
        let root_store = fs.root_store();
        let root_directory = Directory::open(&root_store, root_store.root_directory_object_id())
            .await
            .expect("open failed");
        let mut transaction = root_store
            .new_transaction(
                lock_keys![LockKey::object(
                    root_store.store_object_id(),
                    root_directory.object_id()
                )],
                Options::default(),
            )
            .await
            .expect("new_transaction failed");
        let handle = root_directory
            .create_child_file(&mut transaction, "file")
            .await
            .expect("create_child_file failed");
        transaction.commit().await.expect("commit failed");
        let mut buf = handle.allocate_buffer(fs.block_size().get() as usize).await;
        buf.fill(1);
        handle.write_or_append(Some(0), buf.as_ref()).await.expect("write failed");
        let extents = handle.device_extents().await.expect("device_extents failed");
        let [extent] = &extents[..] else { panic!("{extents:?} isn't one extent") };
        let device_range = extent.device_range();
        let key = AllocatorKey::new(device_range.extent, device_range.range.clone());
        let lower_bound = key.lower_bound_for_merge_into();
        fs.allocator().tree().merge_into(Item::new(key, AllocatorValue::None), &lower_bound);
    }
    // We intentionally don't remount here, since the above tree mutation wouldn't persist
    // otherwise.
    // Structuring this test to actually persist a bad allocation layer file is possible but tricky
    // since flushing or committing transactions might itself perform allocations, and it isn't that
    // important.
    test.run(TestOptions::default()).await.expect_err("Fsck should fail");
    // cladefs: the allocator keeps the extent the allocation was in, which the tree no longer has.
    assert_matches!(
        test.errors()[..],
        [
            FsckIssue::Error(FsckError::MissingAllocation(..)),
            FsckIssue::Error(FsckError::AllocatedBytesMismatch(..)),
            FsckIssue::Error(FsckError::ExtentMismatch(..)),
        ]
    );
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_too_many_object_refs() {
    let mut test = FsckTest::new().await;

    {
        let fs = test.filesystem();

        let root_store = fs.root_store();
        let root_directory = Directory::open(&root_store, root_store.root_directory_object_id())
            .await
            .expect("open failed");

        let mut transaction = fs
            .root_store()
            .new_transaction(
                lock_keys![LockKey::object(
                    root_store.store_object_id(),
                    root_directory.object_id()
                )],
                Options::default(),
            )
            .await
            .expect("new_transaction failed");
        let child_file = root_directory
            .create_child_file(&mut transaction, "child_file")
            .await
            .expect("create_child_file failed");
        let child_dir = root_directory
            .create_child_dir(&mut transaction, "child_dir")
            .await
            .expect("create_child_directory failed");

        // Add an extra reference to the child file.
        child_dir
            .insert_child(&mut transaction, "test", child_file.object_id(), ObjectDescriptor::File)
            .await
            .expect("insert_child failed");
        transaction.commit().await.expect("commit failed");
    }

    test.remount().await.expect("Remount failed");
    test.run(TestOptions::default()).await.expect_err("Fsck should fail");
    assert_matches!(test.errors()[..], [FsckIssue::Error(FsckError::RefCountMismatch(..)),]);
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_too_few_object_refs() {
    let mut test = FsckTest::new().await;

    {
        let fs = test.filesystem();
        let root_store = fs.root_store();

        // Create an object but no directory entry referencing that object, so it will end up with a
        // reference count of one, but zero references.
        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new_transaction failed");
        ObjectStore::create_object(&root_store, &mut transaction, HandleOptions::default())
            .await
            .expect("create_object failed");
        transaction.commit().await.expect("commit failed");
    }

    test.remount().await.expect("Remount failed");
    test.run(TestOptions::default()).await.expect_err("Fsck should fail");
    assert_matches!(test.errors()[..], [FsckIssue::Warning(FsckWarning::OrphanedObject(..))]);
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_missing_object_tree_layer_file() {
    let mut test = FsckTest::new().await;

    {
        let fs = test.filesystem();
        let root_volume = root_volume(fs.clone()).await.unwrap();
        let volume = root_volume
            .new_volume("vol", NewChildStoreOptions { ..NewChildStoreOptions::default() })
            .await
            .unwrap();
        let mut transaction = volume
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new_transaction failed");
        ObjectStore::create_object(&volume, &mut transaction, HandleOptions::default())
            .await
            .expect("create_object failed");
        transaction.commit().await.expect("commit failed");
        volume.flush().await.expect("Flush store failed");
        let id = {
            let layers = volume.tree().immutable_layer_set();
            assert!(!layers.layers.is_empty());
            layers.layers[0].handle().unwrap().object_id()
        };
        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new_transaction failed");
        fs.root_store().add_to_graveyard(&mut transaction, id);
        transaction.commit().await.expect("commit failed");
        fs.root_store()
            .tombstone_object(id, transaction::Options::default(), None)
            .await
            .expect("tombstone failed");
    }

    test.remount().await.expect_err("Remount succeeded");
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_missing_object_store_handle() {
    let mut test = FsckTest::new().await;

    {
        let fs = test.filesystem();
        let root_volume = root_volume(fs.clone()).await.unwrap();
        let store_id = {
            let volume =
                root_volume.new_volume("vol", NewChildStoreOptions::default()).await.unwrap();
            volume.store_object_id()
        };
        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new_transaction failed");
        fs.root_store().add_to_graveyard(&mut transaction, store_id);
        transaction.commit().await.unwrap();

        fs.root_store()
            .tombstone_object(store_id, transaction::Options::default(), None)
            .await
            .expect("tombstone failed");
    }

    test.remount().await.expect_err("Remount succeeded");
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_misordered_layer_file() {
    let mut test = FsckTest::new().await;

    let store_id = {
        let fs = test.filesystem();
        // cladefs: on the filesystem's blocks, as what a layer holds must be to be read.
        let bs = fs.block_size().get();
        let root_volume = root_volume(fs.clone()).await.unwrap();
        let store = root_volume
            .new_volume("vol", NewChildStoreOptions { ..NewChildStoreOptions::default() })
            .await
            .unwrap();
        install_items_in_store(
            &fs,
            store.as_ref(),
            vec![
                Item::new(
                    ObjectKey::extent(5, AttributeId::TEST_ID, bs..2 * bs),
                    ObjectValue::deleted_extent(),
                ),
                Item::new(
                    ObjectKey::extent(5, AttributeId::TEST_ID, 0..bs),
                    ObjectValue::deleted_extent(),
                ),
            ],
        )
        .await;
        store.store_object_id()
    };

    test.remount().await.expect("Remount failed");
    test.run(TestOptions { volume_store_id: Some(store_id), ..Default::default() })
        .await
        .expect_err("Fsck should fail");
    // cladefs: a layer's keys out of order are refused as the layer is read (TASK-153.12).
    assert_matches!(test.errors()[..], [FsckIssue::Fatal(FsckFatal::MalformedLayerFile(..))]);
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_overlapping_keys_in_layer_file() {
    let mut test = FsckTest::new().await;

    let store_id = {
        let fs = test.filesystem();
        // cladefs: on the filesystem's blocks, as what a layer holds must be to be read.
        let bs = fs.block_size().get();
        let root_volume = root_volume(fs.clone()).await.unwrap();
        let store = root_volume
            .new_volume("vol", NewChildStoreOptions { ..NewChildStoreOptions::default() })
            .await
            .unwrap();
        install_items_in_store(
            &fs,
            store.as_ref(),
            vec![
                Item::new(
                    ObjectKey::extent(1, AttributeId::TEST_ID, 0..2 * bs),
                    ObjectValue::deleted_extent(),
                ),
                Item::new(
                    ObjectKey::extent(1, AttributeId::TEST_ID, bs..3 * bs),
                    ObjectValue::deleted_extent(),
                ),
                Item::new(
                    ObjectKey::extent(1, AttributeId::TEST_ID, 2 * bs..4 * bs),
                    ObjectValue::deleted_extent(),
                ),
            ],
        )
        .await;
        store.store_object_id()
    };

    test.remount().await.expect("Remount failed");
    test.run(TestOptions { volume_store_id: Some(store_id), ..Default::default() })
        .await
        .expect_err("Fsck should fail");
    // cladefs: a layer's keys overlapping are refused as the layer is read (TASK-153.12).
    assert_matches!(test.errors()[..], [FsckIssue::Fatal(FsckFatal::MalformedLayerFile(..))]);
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_overlapping_keys_in_root_store_layer_file() {
    let mut test = FsckTest::new().await;

    {
        let fs = test.filesystem();
        // cladefs: on the filesystem's blocks, as what a layer holds must be to be read.
        let bs = fs.block_size().get();
        install_items_in_store(
            &fs,
            &fs.root_store(),
            vec![
                Item::new(
                    ObjectKey::extent(1, AttributeId::TEST_ID, 0..2 * bs),
                    ObjectValue::deleted_extent(),
                ),
                Item::new(
                    ObjectKey::extent(1, AttributeId::TEST_ID, bs..3 * bs),
                    ObjectValue::deleted_extent(),
                ),
                Item::new(
                    ObjectKey::extent(1, AttributeId::TEST_ID, 2 * bs..4 * bs),
                    ObjectValue::deleted_extent(),
                ),
            ],
        )
        .await;
    }

    test.remount().await.expect("Remount failed");
    test.run(TestOptions::default()).await.expect_err("Fsck should fail");
    // cladefs: a layer's keys overlapping are refused as the layer is read (TASK-153.12).
    assert_matches!(test.errors()[..], [FsckIssue::Fatal(FsckFatal::MalformedLayerFile(..))]);
}

impl Value for u32 {
    const DELETED_MARKER: Self = 0;
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_unexpected_record_in_layer_file() {
    let mut test = FsckTest::new().await;
    // This test relies on the value below being something that doesn't deserialize to a valid
    // ObjectValue.
    let store_id = {
        let fs = test.filesystem();
        let root_volume = root_volume(fs.clone()).await.unwrap();
        let store = root_volume
            .new_volume("vol", NewChildStoreOptions { ..NewChildStoreOptions::default() })
            .await
            .unwrap();
        install_items_in_store(
            &fs,
            store.as_ref(),
            vec![Item::new(ObjectKey::object(0), 0xffffffffu32)],
        )
        .await;
        store.store_object_id()
    };

    test.remount().await.expect("Remount failed");
    test.run(TestOptions { volume_store_id: Some(store_id), ..Default::default() })
        .await
        .expect_err("Fsck should fail");
    assert_matches!(test.errors()[..], [FsckIssue::Fatal(FsckFatal::MalformedLayerFile(..))]);
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_mismatched_key_and_value() {
    let mut test = FsckTest::new().await;

    let store_id = {
        let fs = test.filesystem();
        let root_volume = root_volume(fs.clone()).await.unwrap();
        let store = root_volume
            .new_volume("vol", NewChildStoreOptions { ..NewChildStoreOptions::default() })
            .await
            .unwrap();
        install_items_in_store(
            &fs,
            store.as_ref(),
            vec![Item::new(ObjectKey::object(10), ObjectValue::Attribute { size: 100 })],
        )
        .await;
        store.store_object_id()
    };

    test.remount().await.expect("Remount failed");
    test.run(TestOptions { volume_store_id: Some(store_id), ..Default::default() })
        .await
        .expect_err("Fsck should fail");
    assert_matches!(
        test.errors()[..],
        [FsckIssue::Error(FsckError::MalformedObjectRecord(..)), ..]
    );
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_link_to_root_directory() {
    let mut test = FsckTest::new().await;

    {
        let fs = test.filesystem();
        let store = fs.root_store();
        let root_directory =
            Directory::open(&store, store.root_directory_object_id()).await.expect("open failed");

        let mut transaction = store
            .new_transaction(
                lock_keys![LockKey::object(store.store_object_id(), root_directory.object_id())],
                Options::default(),
            )
            .await
            .expect("new_transaction failed");
        root_directory
            .insert_child(
                &mut transaction,
                "a",
                store.root_directory_object_id(),
                ObjectDescriptor::Directory,
            )
            .await
            .expect("insert_child failed");
        transaction.commit().await.expect("commit transaction failed");
    }

    test.remount().await.expect("Remount failed");
    test.run(TestOptions::default()).await.expect_err("Fsck should fail");
    assert_matches!(test.errors()[..], [FsckIssue::Error(FsckError::RootObjectHasParent(..)), ..]);
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_multiple_links_to_directory() {
    let mut test = FsckTest::new().await;

    let store_id = {
        let fs = test.filesystem();
        let root_volume = root_volume(fs.clone()).await.unwrap();
        let store = root_volume
            .new_volume("vol", NewChildStoreOptions { ..NewChildStoreOptions::default() })
            .await
            .unwrap();
        let root_directory =
            Directory::open(&store, store.root_directory_object_id()).await.expect("open failed");

        let mut transaction = store
            .new_transaction(
                lock_keys![LockKey::object(store.store_object_id(), root_directory.object_id())],
                Options::default(),
            )
            .await
            .expect("new_transaction failed");
        let child_dir = root_directory
            .create_child_dir(&mut transaction, "a")
            .await
            .expect("create_child_dir failed");
        root_directory
            .insert_child(&mut transaction, "b", child_dir.object_id(), ObjectDescriptor::Directory)
            .await
            .expect("insert_child failed");
        transaction.commit().await.expect("commit transaction failed");
        store.store_object_id()
    };

    test.remount().await.expect("Remount failed");
    test.run(TestOptions { volume_store_id: Some(store_id), ..Default::default() })
        .await
        .expect_err("Fsck should fail");
    assert_matches!(
        test.errors()[..],
        [FsckIssue::Error(FsckError::MultipleLinksToDirectory(..)), ..]
    );
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_conflicting_link_types() {
    let mut test = FsckTest::new().await;

    {
        let fs = test.filesystem();
        let store = fs.root_store();
        let root_directory =
            Directory::open(&store, store.root_directory_object_id()).await.expect("open failed");

        let mut transaction = store
            .new_transaction(
                lock_keys![LockKey::object(store.store_object_id(), root_directory.object_id())],
                Options::default(),
            )
            .await
            .expect("new_transaction failed");
        let child_dir = root_directory
            .create_child_dir(&mut transaction, "a")
            .await
            .expect("create_child_dir failed");
        root_directory
            .insert_child(&mut transaction, "b", child_dir.object_id(), ObjectDescriptor::File)
            .await
            .expect("insert_child failed");
        transaction.commit().await.expect("commit transaction failed");
    }

    test.remount().await.expect("Remount failed");
    test.run(TestOptions::default()).await.expect_err("Fsck should fail");
    assert_matches!(
        test.errors()[..],
        [FsckIssue::Error(FsckError::ConflictingTypeForLink(..)), ..]
    );
}

// cladefs: a file's entries say what its POSIX mode says it is, a regular file or a special file, as
// readdir takes their word for it (TASK-236): an entry saying otherwise is reported, a FIFO's that
// says it is a regular file, and a regular file's that says it is a FIFO.
#[fuchsia_async::run_singlethreaded(test)]
async fn test_conflicting_special_file_link_types() {
    for (mode, descriptor) in [
        (0o010644, ObjectDescriptor::File),
        (0o100644, ObjectDescriptor::Special(SpecialFile::Fifo)),
    ] {
        let mut test = FsckTest::new().await;
        {
            let fs = test.filesystem();
            let store = fs.root_store();
            let root_directory = Directory::open(&store, store.root_directory_object_id())
                .await
                .expect("open failed");
            let mut transaction = store
                .new_transaction(
                    lock_keys![LockKey::object(
                        store.store_object_id(),
                        root_directory.object_id()
                    )],
                    Options::default(),
                )
                .await
                .expect("new_transaction failed");
            let file = root_directory
                .create_child_node(&mut transaction, "a", descriptor, true)
                .await
                .expect("create_child_node failed");
            let posix = MutableNodeAttributes { mode: Some(mode), ..Default::default() };
            file.update_attributes(&mut transaction, Some(&posix), None)
                .await
                .expect("update_attributes failed");
            transaction.commit().await.expect("commit transaction failed");
        }

        test.remount().await.expect("Remount failed");
        test.run(TestOptions::default()).await.expect_err("Fsck should fail");
        let (wanted, found): (errors::Value, errors::Value) =
            (ObjectDescriptor::of_file(Some(mode)).into(), descriptor.into());
        assert_matches!(
            &test.errors()[..],
            [FsckIssue::Error(FsckError::ConflictingTypeForLink(_, _, w, f)), ..]
                if *w == wanted && *f == found,
            "mode {mode:o}"
        );
    }
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_volume_in_child_store() {
    let mut test = FsckTest::new().await;

    let store_id = {
        let fs = test.filesystem();
        let root_volume = root_volume(fs.clone()).await.unwrap();
        let store = root_volume
            .new_volume("vol", NewChildStoreOptions { ..NewChildStoreOptions::default() })
            .await
            .unwrap();
        let root_directory =
            Directory::open(&store, store.root_directory_object_id()).await.expect("open failed");

        let mut transaction = store
            .new_transaction(
                lock_keys![LockKey::object(store.store_object_id(), root_directory.object_id())],
                Options::default(),
            )
            .await
            .expect("new_transaction failed");
        root_directory
            .insert_child(&mut transaction, "a", 10, ObjectDescriptor::Volume)
            .await
            .expect("Create child failed");
        transaction.commit().await.expect("commit transaction failed");
        store.store_object_id()
    };

    test.remount().await.expect("Remount failed");
    test.run(TestOptions { volume_store_id: Some(store_id), ..Default::default() })
        .await
        .expect_err("Fsck should fail");
    assert_matches!(test.errors()[..], [FsckIssue::Error(FsckError::VolumeInChildStore(..)), ..]);
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_children_on_file() {
    let mut test = FsckTest::new().await;

    let store_id = {
        let fs = test.filesystem();
        let root_volume = root_volume(fs.clone()).await.unwrap();
        let store = root_volume
            .new_volume("vol", NewChildStoreOptions { ..NewChildStoreOptions::default() })
            .await
            .unwrap();
        let root_directory =
            Directory::open(&store, store.root_directory_object_id()).await.expect("open failed");

        let mut transaction = store
            .new_transaction(
                lock_keys![LockKey::object(store.store_object_id(), root_directory.object_id())],
                Options::default(),
            )
            .await
            .expect("new_transaction failed");
        let object_id = root_directory
            .create_child_file(&mut transaction, "a'")
            .await
            .expect("Create child failed")
            .object_id();
        transaction.commit().await.expect("commit transaction failed");

        install_items_in_store(
            &fs,
            store.as_ref(),
            vec![Item::new(
                ObjectKey::child(object_id, "foo"),
                ObjectValue::Child(ChildValue {
                    object_id,
                    object_descriptor: ObjectDescriptor::File,
                }),
            )],
        )
        .await;
        store.store_object_id()
    };

    test.remount().await.expect("Remount failed");
    test.run(TestOptions { volume_store_id: Some(store_id), ..Default::default() })
        .await
        .expect_err("Fsck should fail");
    assert_matches!(test.errors()[..], [FsckIssue::Error(FsckError::ObjectHasChildren(..)), ..]);
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_orphaned_extended_attribute_record() {
    let mut test = FsckTest::new().await;

    let store_id = {
        let fs = test.filesystem();
        let root_volume = root_volume(fs.clone()).await.unwrap();
        let store = root_volume
            .new_volume("vol", NewChildStoreOptions { ..NewChildStoreOptions::default() })
            .await
            .unwrap();

        install_items_in_store(
            &fs,
            store.as_ref(),
            vec![Item::new(
                ObjectKey::extended_attribute(10, b"foo".to_vec()),
                ObjectValue::inline_extended_attribute(b"value".to_vec()),
            )],
        )
        .await;
        store.store_object_id()
    };

    test.remount().await.expect("Remount failed");
    test.run(TestOptions { volume_store_id: Some(store_id), ..Default::default() })
        .await
        .expect_err("Fsck should fail");
    assert_matches!(
        test.errors()[..],
        [FsckIssue::Warning(FsckWarning::OrphanedExtendedAttributeRecord(..)), ..]
    );
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_orphaned_large_extended_attribute_record() {
    let mut test = FsckTest::new().await;

    let store_id = {
        let fs = test.filesystem();
        let root_volume = root_volume(fs.clone()).await.unwrap();
        let store = root_volume
            .new_volume("vol", NewChildStoreOptions { ..NewChildStoreOptions::default() })
            .await
            .unwrap();

        install_items_in_store(
            &fs,
            store.as_ref(),
            vec![Item::new(
                ObjectKey::extended_attribute(10, b"foo".to_vec()),
                ObjectValue::extended_attribute(AttributeId::XATTR_RANGE_START),
            )],
        )
        .await;
        store.store_object_id()
    };

    test.remount().await.expect("Remount failed");
    test.run(TestOptions { volume_store_id: Some(store_id), ..Default::default() })
        .await
        .expect_err("Fsck should fail");
    assert_matches!(
        test.errors()[..],
        [FsckIssue::Warning(FsckWarning::OrphanedExtendedAttributeRecord(..)), ..]
    );
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_large_extended_attribute_nonexistent_attribute() {
    let mut test = FsckTest::new().await;

    let store_id = {
        let fs = test.filesystem();
        let root_volume = root_volume(fs.clone()).await.unwrap();
        let store = root_volume
            .new_volume("vol", NewChildStoreOptions { ..NewChildStoreOptions::default() })
            .await
            .unwrap();

        install_items_in_store(
            &fs,
            store.as_ref(),
            vec![Item::new(
                ObjectKey::extended_attribute(store.root_directory_object_id(), b"foo".to_vec()),
                ObjectValue::extended_attribute(AttributeId::XATTR_RANGE_START),
            )],
        )
        .await;
        store.store_object_id()
    };

    test.remount().await.expect("Remount failed");
    test.run(TestOptions { volume_store_id: Some(store_id), ..Default::default() })
        .await
        .expect_err("Fsck should fail");
    assert_matches!(
        test.errors()[..],
        [.., FsckIssue::Error(FsckError::MissingAttributeForExtendedAttribute(..))]
    );
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_invalid_extended_attribute_id() {
    let mut test = FsckTest::new().await;

    let store_id = {
        let fs = test.filesystem();
        let root_volume = root_volume(fs.clone()).await.unwrap();
        let store = root_volume
            .new_volume("vol", NewChildStoreOptions { ..NewChildStoreOptions::default() })
            .await
            .unwrap();

        let invalid_attr_id = AttributeId(1000);
        install_items_in_store(
            &fs,
            store.as_ref(),
            vec![
                Item::new(
                    ObjectKey::attribute(
                        store.root_directory_object_id(),
                        invalid_attr_id,
                        AttributeKey::Attribute,
                    ),
                    ObjectValue::attribute(0),
                ),
                Item::new(
                    ObjectKey::extended_attribute(
                        store.root_directory_object_id(),
                        b"foo".to_vec(),
                    ),
                    ObjectValue::extended_attribute(invalid_attr_id),
                ),
            ],
        )
        .await;
        store.store_object_id()
    };

    test.remount().await.expect("Remount failed");
    test.run(TestOptions { volume_store_id: Some(store_id), ..Default::default() })
        .await
        .expect_err("Fsck should fail");
    assert_matches!(
        test.errors()[..],
        [.., FsckIssue::Error(FsckError::InvalidExtendedAttributeId(..))]
    );
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_orphaned_extended_attribute() {
    let mut test = FsckTest::new().await;

    let store_id = {
        let fs = test.filesystem();
        let root_volume = root_volume(fs.clone()).await.unwrap();
        let store = root_volume
            .new_volume("vol", NewChildStoreOptions { ..NewChildStoreOptions::default() })
            .await
            .unwrap();

        install_items_in_store(
            &fs,
            store.as_ref(),
            vec![Item::new(
                ObjectKey::attribute(
                    store.root_directory_object_id(),
                    AttributeId::XATTR_RANGE_START,
                    AttributeKey::Attribute,
                ),
                ObjectValue::attribute(100),
            )],
        )
        .await;
        store.store_object_id()
    };

    test.remount().await.expect("Remount failed");
    test.run(TestOptions { volume_store_id: Some(store_id), ..Default::default() })
        .await
        .expect_err("Fsck should fail");
    assert_matches!(
        test.errors()[..],
        [FsckIssue::Warning(FsckWarning::OrphanedExtendedAttribute(..)), ..]
    );
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_orphaned_attribute() {
    let mut test = FsckTest::new().await;

    let store_id = {
        let fs = test.filesystem();
        let root_volume = root_volume(fs.clone()).await.unwrap();
        let store = root_volume
            .new_volume("vol", NewChildStoreOptions { ..NewChildStoreOptions::default() })
            .await
            .unwrap();

        install_items_in_store(
            &fs,
            store.as_ref(),
            vec![Item::new(
                ObjectKey::attribute(10, AttributeId::TEST_ID, AttributeKey::Attribute),
                ObjectValue::attribute(100),
            )],
        )
        .await;
        store.store_object_id()
    };

    test.remount().await.expect("Remount failed");
    test.run(TestOptions { volume_store_id: Some(store_id), ..Default::default() })
        .await
        .expect_err("Fsck should fail");
    assert_matches!(
        test.errors()[..],
        [FsckIssue::Warning(FsckWarning::OrphanedAttribute(..)), ..]
    );
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_records_for_tombstoned_object() {
    let mut test = FsckTest::new().await;

    let store_id = {
        let fs = test.filesystem();
        let root_volume = root_volume(fs.clone()).await.unwrap();
        let store = root_volume
            .new_volume("vol", NewChildStoreOptions { ..NewChildStoreOptions::default() })
            .await
            .unwrap();

        install_items_in_store(
            &fs,
            store.as_ref(),
            vec![
                Item::new(ObjectKey::object(10), ObjectValue::None),
                Item::new(
                    ObjectKey::attribute(10, AttributeId::TEST_ID, AttributeKey::Attribute),
                    ObjectValue::attribute(100),
                ),
            ],
        )
        .await;
        store.store_object_id()
    };

    test.remount().await.expect("Remount failed");
    test.run(TestOptions { volume_store_id: Some(store_id), ..Default::default() })
        .await
        .expect_err("Fsck should fail");
    assert_matches!(
        test.errors()[..],
        [FsckIssue::Error(FsckError::TombstonedObjectHasRecords(..)), ..]
    );
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_invalid_value_graveyard_attribute_entry() {
    let mut test = FsckTest::new().await;

    let store_id = {
        let fs = test.filesystem();
        let root_volume = root_volume(fs.clone()).await.unwrap();
        let store = root_volume
            .new_volume("vol", NewChildStoreOptions { ..NewChildStoreOptions::default() })
            .await
            .unwrap();

        // The graveyard's entry first, as its key sorts.
        assert!(store.graveyard_directory_object_id() < 10);
        install_items_in_store(
            &fs,
            store.as_ref(),
            vec![
                Item::new(
                    ObjectKey::graveyard_attribute_entry(
                        store.graveyard_directory_object_id(),
                        10,
                        AttributeId::TEST_ID,
                    ),
                    ObjectValue::Trim,
                ),
                Item::new(
                    ObjectKey::object(10),
                    ObjectValue::Object {
                        kind: ObjectKind::File { refs: 1 },
                        attributes: ObjectAttributes { ..Default::default() },
                    },
                ),
                Item::new(
                    ObjectKey::attribute(10, AttributeId::TEST_ID, AttributeKey::Attribute),
                    ObjectValue::attribute(100),
                ),
            ],
        )
        .await;
        store.store_object_id()
    };

    test.remount().await.expect("Remount failed");
    test.run(TestOptions { volume_store_id: Some(store_id), ..Default::default() })
        .await
        .expect_err("Fsck should fail");
    assert_matches!(
        test.errors()[..],
        [
            FsckIssue::Error(FsckError::TrimValueForGraveyardAttributeEntry(
                ..,
                10,
                AttributeId::TEST_ID,
            )),
            ..
        ]
    );
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_tombstoned_attribute_does_not_exist() {
    let mut test = FsckTest::new().await;

    let store_id = {
        let fs = test.filesystem();
        let root_volume = root_volume(fs.clone()).await.unwrap();
        let store = root_volume
            .new_volume("vol", NewChildStoreOptions { ..NewChildStoreOptions::default() })
            .await
            .unwrap();

        // The graveyard's entry first, as its key sorts.
        assert!(store.graveyard_directory_object_id() < 10);
        install_items_in_store(
            &fs,
            store.as_ref(),
            vec![
                Item::new(
                    ObjectKey::graveyard_attribute_entry(
                        store.graveyard_directory_object_id(),
                        10,
                        AttributeId::TEST_ID,
                    ),
                    ObjectValue::Some,
                ),
                Item::new(
                    ObjectKey::object(10),
                    ObjectValue::Object {
                        kind: ObjectKind::Directory { sub_dirs: 0 },
                        attributes: ObjectAttributes { ..Default::default() },
                    },
                ),
            ],
        )
        .await;
        store.store_object_id()
    };

    test.remount().await.expect("Remount failed");
    test.run(TestOptions { volume_store_id: Some(store_id), ..Default::default() })
        .await
        .expect_err("Fsck should fail");
    assert_matches!(
        test.errors()[..],
        [
            FsckIssue::Error(FsckError::TombstonedAttributeDoesNotExist(
                ..,
                10,
                AttributeId::TEST_ID
            )),
            ..
        ]
    );
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_invalid_object_in_store() {
    let mut test = FsckTest::new().await;

    let store_id = {
        let fs = test.filesystem();
        let root_volume = root_volume(fs.clone()).await.unwrap();
        let store = root_volume
            .new_volume("vol", NewChildStoreOptions { ..NewChildStoreOptions::default() })
            .await
            .unwrap();

        install_items_in_store(
            &fs,
            store.as_ref(),
            vec![Item::new(ObjectKey::object(INVALID_OBJECT_ID), ObjectValue::Some)],
        )
        .await;
        store.store_object_id()
    };

    test.remount().await.expect("Remount failed");
    test.run(TestOptions { volume_store_id: Some(store_id), ..Default::default() })
        .await
        .expect_err("Fsck should fail");
    assert_matches!(
        test.errors()[..],
        [FsckIssue::Warning(FsckWarning::InvalidObjectIdInStore(..)), ..]
    );
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_invalid_child_in_store() {
    let mut test = FsckTest::new().await;

    {
        let fs = test.filesystem();
        let store = fs.root_store();
        let root_directory =
            Directory::open(&store, store.root_directory_object_id()).await.expect("open failed");

        let mut transaction = store
            .new_transaction(
                lock_keys![LockKey::object(store.store_object_id(), root_directory.object_id())],
                Options::default(),
            )
            .await
            .expect("new_transaction failed");
        root_directory
            .insert_child(&mut transaction, "a", INVALID_OBJECT_ID, ObjectDescriptor::File)
            .await
            .expect("Insert child failed");
        transaction.commit().await.expect("commit transaction failed");
    }

    test.remount().await.expect("Remount failed");
    test.run(TestOptions::default()).await.expect_err("Fsck should fail");
    assert_matches!(
        test.errors()[..],
        [FsckIssue::Warning(FsckWarning::InvalidObjectIdInStore(..)), ..]
    );
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_link_cycle() {
    let mut test = FsckTest::new().await;

    {
        let fs = test.filesystem();
        let store = fs.root_store();
        let root_directory =
            Directory::open(&store, store.root_directory_object_id()).await.expect("open failed");

        let mut transaction = store
            .new_transaction(
                lock_keys![LockKey::object(store.store_object_id(), root_directory.object_id())],
                Options::default(),
            )
            .await
            .expect("new_transaction failed");
        let parent = root_directory
            .create_child_dir(&mut transaction, "a")
            .await
            .expect("Create child failed");
        let child =
            parent.create_child_dir(&mut transaction, "b").await.expect("Create child failed");
        child
            .insert_child(&mut transaction, "c", parent.object_id(), ObjectDescriptor::Directory)
            .await
            .expect("Insert child failed");
        transaction.commit().await.expect("commit transaction failed");
    }

    test.remount().await.expect("Remount failed");
    test.run(TestOptions::default()).await.expect_err("Fsck should fail");
    assert_matches!(
        test.errors()[..],
        [
            FsckIssue::Error(FsckError::MultipleLinksToDirectory(..)),
            FsckIssue::Error(FsckError::LinkCycle(..)),
            ..
        ]
    );
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_orphaned_link_cycle() {
    // This checks we catch a cycle where two directories refer to each other as children.
    let mut test = FsckTest::new().await;

    {
        let fs = test.filesystem();
        let store = fs.root_store();
        let root_directory =
            Directory::open(&store, store.root_directory_object_id()).await.expect("open failed");

        let mut transaction = store
            .new_transaction(
                lock_keys![LockKey::object(store.store_object_id(), root_directory.object_id())],
                Options::default(),
            )
            .await
            .expect("new_transaction failed");

        let dir1 = Directory::create(&mut transaction, &store).await.expect("create failed");
        let dir2 = Directory::create(&mut transaction, &store).await.expect("create failed");

        dir1.insert_child(&mut transaction, "dir2", dir2.object_id(), ObjectDescriptor::Directory)
            .await
            .expect("insert_child failed");
        dir2.insert_child(&mut transaction, "dir1", dir1.object_id(), ObjectDescriptor::Directory)
            .await
            .expect("insert_child failed");

        transaction.commit().await.expect("commit transaction failed");
    }

    test.remount().await.expect("Remount failed");
    test.run(TestOptions::default()).await.expect_err("Fsck should fail");
    assert_matches!(test.errors()[..], [FsckIssue::Error(FsckError::LinkCycle(..)), ..]);
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_file_length_mismatch() {
    let mut test = FsckTest::new().await;

    {
        let fs = test.filesystem();
        let device = fs.device();
        let store = fs.root_store();

        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new_transaction failed");
        let handle = ObjectStore::create_object(&store, &mut transaction, HandleOptions::default())
            .await
            .expect("create object failed");
        transaction.commit().await.expect("commit transaction failed");

        let mut transaction = fs
            .root_store()
            .new_transaction(
                lock_keys![LockKey::object(store.store_object_id(), handle.object_id())],
                Options::default(),
            )
            .await
            .expect("new_transaction failed");
        let buf = device.allocate_buffer(1).await;
        handle.txn_write(&mut transaction, 1_048_576, buf.as_ref()).await.expect("write failed");
        transaction.commit().await.expect("commit transaction failed");

        let mut transaction = fs
            .root_store()
            .new_transaction(
                lock_keys![LockKey::object(store.store_object_id(), handle.object_id())],
                Options::default(),
            )
            .await
            .expect("new_transaction failed");
        transaction.add(
            store.store_object_id(),
            Mutation::replace_or_insert_object(
                ObjectKey::attribute(
                    handle.object_id(),
                    handle.attribute_id(),
                    AttributeKey::Attribute,
                ),
                ObjectValue::attribute(123),
            ),
        );
        transaction.add(
            store.store_object_id(),
            Mutation::replace_or_insert_object(
                ObjectKey::object(handle.object_id()),
                ObjectValue::Object {
                    kind: ObjectKind::File { refs: 1 },
                    attributes: ObjectAttributes {
                        creation_time: Timestamp::now(),
                        modification_time: Timestamp::now(),
                        allocated_size: 123,
                        ..Default::default()
                    },
                },
            ),
        );
        transaction.commit().await.expect("commit transaction failed");
    }

    test.remount().await.expect("Remount failed");
    test.run(TestOptions::default()).await.expect_err("Fsck should fail");
    assert_matches!(
        test.errors()[..],
        [
            FsckIssue::Error(FsckError::ExtentExceedsLength(..)),
            FsckIssue::Error(FsckError::AllocatedSizeMismatch(..)),
            ..
        ]
    );
}

/// cladefs: blocks past a file's end, to a 64 KiB boundary, are those appends through a DAX window
/// reserve (TASK-133).
#[fuchsia_async::run_singlethreaded(test)]
async fn test_blocks_reserved_past_the_end() {
    let mut test = FsckTest::new().await;
    {
        let fs = test.filesystem();
        let device = fs.device();
        let store = fs.root_store();
        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new_transaction failed");
        let handle = ObjectStore::create_object(&store, &mut transaction, HandleOptions::default())
            .await
            .expect("create object failed");
        transaction.commit().await.expect("commit transaction failed");

        let mut transaction = fs
            .root_store()
            .new_transaction(
                lock_keys![LockKey::object(store.store_object_id(), handle.object_id())],
                Options::default(),
            )
            .await
            .expect("new_transaction failed");
        let buf = device.allocate_buffer(1).await;
        // The last block before the boundary.
        handle.txn_write(&mut transaction, 60 << 10, buf.as_ref()).await.expect("write failed");
        transaction.add(
            store.store_object_id(),
            Mutation::replace_or_insert_object(
                ObjectKey::attribute(
                    handle.object_id(),
                    handle.attribute_id(),
                    AttributeKey::Attribute,
                ),
                ObjectValue::attribute(123),
            ),
        );
        transaction.commit().await.expect("commit transaction failed");
    }

    test.remount().await.expect("Remount failed");
    test.run(TestOptions::default()).await.expect_err("Fsck should warn");
    // No name links the object, which alone it says.
    assert_matches!(test.errors()[..], [FsckIssue::Warning(FsckWarning::OrphanedObject(..))]);
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_spurious_extents() {
    let mut test = FsckTest::new().await;
    const SPURIOUS_OFFSET: u64 = 100 << 20;

    let store_id = {
        let fs = test.filesystem();
        let root_volume = root_volume(fs.clone()).await.unwrap();
        let store = root_volume
            .new_volume("vol", NewChildStoreOptions { ..NewChildStoreOptions::default() })
            .await
            .unwrap();

        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new_transaction failed");
        transaction.add(
            store.store_object_id(),
            Mutation::insert_object(
                ObjectKey::extent(555, AttributeId::TEST_ID, 0..4096),
                ObjectValue::Extent(ExtentValue::new_raw(TEST_EXTENT, SPURIOUS_OFFSET)),
            ),
        );
        transaction.add(
            store.store_object_id(),
            Mutation::insert_object(
                ObjectKey::extent(store.root_directory_object_id(), AttributeId::TEST_ID, 0..4096),
                ObjectValue::Extent(ExtentValue::new_raw(TEST_EXTENT, SPURIOUS_OFFSET)),
            ),
        );
        transaction.commit().await.expect("commit failed");
        store.store_object_id()
    };

    test.remount().await.expect("Remount failed");
    test.run(TestOptions { volume_store_id: Some(store_id), ..Default::default() })
        .await
        .expect_err("Fsck should fail");
    let mut found = 0;
    for e in test.errors() {
        match e {
            FsckIssue::Warning(FsckWarning::ExtentForMissingAttribute(..)) => found |= 1,
            FsckIssue::Warning(FsckWarning::ExtentForNonexistentObject(..)) => found |= 2,
            _ => {}
        }
    }
    assert_eq!(found, 3, "Missing expected errors: {:?}", test.errors());
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_zombie_file() {
    let mut test = FsckTest::new().await;

    let (store_id, object_id, root_object_id) = {
        let fs = test.filesystem();
        let root_volume = root_volume(fs.clone()).await.unwrap();
        let store = root_volume
            .new_volume("vol", NewChildStoreOptions { ..NewChildStoreOptions::default() })
            .await
            .unwrap();
        let root_directory =
            Directory::open(&store, store.root_directory_object_id()).await.expect("open failed");
        let handle;
        let mut transaction = store
            .new_transaction(
                lock_keys![LockKey::object(store.store_object_id(), root_directory.object_id())],
                Options::default(),
            )
            .await
            .expect("new_transaction failed");
        handle = root_directory
            .create_child_file(&mut transaction, "child_file")
            .await
            .expect("create_child_file failed");
        transaction.commit().await.expect("commit failed");

        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new_transaction failed");
        store.add_to_graveyard(&mut transaction, handle.object_id());
        transaction.commit().await.expect("commit failed");
        (store.store_object_id(), handle.object_id(), root_directory.object_id())
    };

    test.remount().await.expect("Remount failed");
    test.run(TestOptions { volume_store_id: Some(store_id), ..Default::default() })
        .await
        .expect_err("Fsck should fail");
    assert_matches!(
        &test.errors()[..],
        [
            FsckIssue::Error(FsckError::RefCountMismatch(object_id_1, 2, 1)),
            FsckIssue::Error(FsckError::ZombieFile(_, object_id_2, root_oids)),
        ] if object_id == *object_id_1 && object_id == *object_id_2 && root_oids == &[root_object_id]
    );
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_zombie_dir() {
    let mut test = FsckTest::new().await;

    let (store_id, object_id, root_object_id) = {
        let fs = test.filesystem();
        let root_volume = root_volume(fs.clone()).await.unwrap();
        let store = root_volume
            .new_volume("vol", NewChildStoreOptions { ..NewChildStoreOptions::default() })
            .await
            .unwrap();
        let root_directory =
            Directory::open(&store, store.root_directory_object_id()).await.expect("open failed");
        let handle;
        let mut transaction = store
            .new_transaction(
                lock_keys![LockKey::object(store.store_object_id(), root_directory.object_id())],
                Options::default(),
            )
            .await
            .expect("new_transaction failed");
        handle = root_directory
            .create_child_dir(&mut transaction, "child_dir")
            .await
            .expect("create_child_dir failed");
        transaction.commit().await.expect("commit failed");

        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new_transaction failed");
        store.add_to_graveyard(&mut transaction, handle.object_id());
        transaction.commit().await.expect("commit failed");
        (store.store_object_id(), handle.object_id(), root_directory.object_id())
    };

    test.remount().await.expect("Remount failed");
    test.run(TestOptions { volume_store_id: Some(store_id), ..Default::default() })
        .await
        .expect_err("Fsck should fail");
    assert_matches!(
        test.errors()[..],
        [
            FsckIssue::Error(FsckError::ZombieDir(_, object_id_1, root_oid)),
        ] if object_id == object_id_1 && root_oid == root_object_id
    );
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_zombie_symlink() {
    let mut test = FsckTest::new().await;

    let (store_id, object_id, root_object_id) = {
        let fs = test.filesystem();
        let root_volume = root_volume(fs.clone()).await.unwrap();
        let store = root_volume
            .new_volume("vol", NewChildStoreOptions { ..NewChildStoreOptions::default() })
            .await
            .unwrap();
        let root_directory =
            Directory::open(&store, store.root_directory_object_id()).await.expect("open failed");
        let mut transaction = store
            .new_transaction(
                lock_keys![LockKey::object(store.store_object_id(), root_directory.object_id())],
                Options::default(),
            )
            .await
            .expect("new_transaction failed");
        let symlink_object_id = root_directory
            .create_symlink(&mut transaction, b"target", "child_symlink")
            .await
            .expect("create_symlink failed");
        transaction.commit().await.expect("commit failed");

        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new_transaction failed");
        store.add_to_graveyard(&mut transaction, symlink_object_id);
        transaction.commit().await.expect("commit failed");
        (store.store_object_id(), symlink_object_id, root_directory.object_id())
    };

    test.remount().await.expect("Remount failed");
    test.run(TestOptions { volume_store_id: Some(store_id), ..Default::default() })
        .await
        .expect_err("Fsck should fail");
    assert_matches!(
        &test.errors()[..],
        [
            FsckIssue::Error(FsckError::ZombieSymlink(_, object_id_1, root_oid)),
        ] if object_id == *object_id_1 && root_oid == &[root_object_id]
    );
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_empty_volume() {
    let mut test = FsckTest::new().await;
    let store_id = {
        let fs = test.filesystem();
        let root_volume = root_volume(fs.clone()).await.unwrap();
        let store = root_volume.new_volume("vol", NewChildStoreOptions::default()).await.unwrap();
        let root_directory =
            Directory::open(&store, store.root_directory_object_id()).await.expect("open failed");
        let object_id = {
            let file;
            let mut transaction = fs
                .root_store()
                .new_transaction(
                    lock_keys![LockKey::object(
                        store.store_object_id(),
                        root_directory.object_id()
                    )],
                    Options::default(),
                )
                .await
                .expect("new_transaction failed");
            file = root_directory
                .create_child_file(&mut transaction, "child_file")
                .await
                .expect("create_child_file failed");
            let buffer = file.allocate_buffer(1).await;
            file.txn_write(&mut transaction, 0, buffer.as_ref()).await.expect("write failed");
            transaction.commit().await.expect("commit failed");
            file.object_id()
        };
        let mut transaction = root_directory
            .acquire_context_for_replace(None, "child_file", true)
            .await
            .expect("acquire_context_for_replace failed")
            .transaction;

        directory::replace_child(&mut transaction, None, (&root_directory, "child_file"))
            .await
            .expect("failed to unlink");
        transaction.commit().await.expect("commit failed");
        fs.graveyard().queue_tombstone_object(store.store_object_id(), object_id);
        // Make sure the graveyard processes the message so the bytes are deallocated.
        fs.graveyard().flush().await;
        fs.sync(SyncOptions { flush_device: true, ..Default::default() })
            .await
            .expect("sync failed");
        store.store_object_id()
    };

    test.remount().await.expect("Remount failed");
    test.run(TestOptions { volume_store_id: Some(store_id), ..Default::default() })
        .await
        .expect("Fsck should succeed");
}

/// cladefs: a volume filled until it has no room, each way the guest's check 'enospc' fills it, and
/// emptied again, passes fsck without warnings (TASK-82): a file written a MiB at a time, removed;
/// files of a block; half of them removed, a file of every other block, then directories; the
/// file truncated while full; and all of it removed.
#[fuchsia_async::run_singlethreaded(test)]
async fn test_filled_and_emptied_without_warnings() {
    let device = DeviceHolder::new(FakeDevice::new(8192, 4096));
    let fs = FxFilesystem::new_empty(device).await.expect("new_empty failed");
    let store = root_volume(fs.clone())
        .await
        .unwrap()
        .new_volume("vol", NewChildStoreOptions::default())
        .await
        .unwrap();
    let store_id = store.store_object_id();
    let dir = Directory::open(&store, store.root_directory_object_id()).await.unwrap();
    let no_space = |result: Result<(), Error>, what: &str| {
        let error = result.expect_err(what);
        assert!(FxfsError::NoSpace.matches(&error), "{what}: {error:?}");
    };
    let lock = || lock_keys![LockKey::object(store_id, dir.object_id())];
    let create = async |name: &str| {
        let mut transaction = store.new_transaction(lock(), Options::default()).await?;
        let file = dir.create_child_file(&mut transaction, name).await?;
        transaction.commit().await?;
        anyhow::Ok(file)
    };
    let remove = async |name: &str| {
        let mut transaction =
            dir.acquire_context_for_replace(None, name, true).await.unwrap().transaction;
        let replaced = directory::replace_child(&mut transaction, None, (&dir, name)).await;
        transaction.commit().await.expect("commit failed");
        match replaced.expect("replace_child failed") {
            directory::ReplacedChild::Object(id) | directory::ReplacedChild::Directory(id) => {
                fs.graveyard().queue_tombstone_object(store_id, id)
            }
            replaced => panic!("{name} replaced {replaced:?}"),
        }
    };
    let block = vec![0x5a; 1 << 20];
    let write = async |file: &DataObjectHandle<ObjectStore>, offset: u64, len: usize| {
        let mut buf = file.allocate_buffer(len).await;
        buf.as_mut().copy_from_slice(&block[..len]);
        file.write_or_append(Some(offset), buf.as_ref()).await.map(|_| ())
    };
    let settle = async || {
        fs.graveyard().flush().await;
        fs.sync(SyncOptions { flush_device: true, ..Default::default() }).await.expect("sync");
    };

    let big = create("big").await.unwrap();
    let mut n = 0;
    no_space(
        async {
            loop {
                write(&big, n << 20, 1 << 20).await?;
                n += 1;
            }
        }
        .await,
        "a file's writes",
    );
    remove("big").await;
    settle().await;

    let mut files = 0;
    no_space(
        async {
            loop {
                let file = create(&format!("f{files}")).await?;
                files += 1;
                write(&file, 0, 4096).await?;
            }
        }
        .await,
        "small files",
    );
    assert!(files > 1000, "{files} small files fitted");
    for n in 0..files / 2 {
        remove(&format!("f{n}")).await;
    }
    settle().await;
    let extents = create("extents").await.unwrap();
    let mut n = 0;
    no_space(
        async {
            loop {
                write(&extents, 2 * n * 4096, 4096).await?;
                n += 1;
            }
        }
        .await,
        "a file of many extents",
    );
    let mut dirs = 0;
    no_space(
        async {
            loop {
                let mut transaction = store.new_transaction(lock(), Options::default()).await?;
                dir.create_child_dir(&mut transaction, &format!("d{dirs}")).await?;
                transaction.commit().await?;
                dirs += 1;
            }
        }
        .await,
        "directories",
    );
    // As the guest's setattr shrinks a file: borrowing metadata space, as an unlink does.
    let borrowing =
        Options { borrow_metadata_space: true, ..extents.default_transaction_options() };
    extents.truncate_with_options(borrowing, 0).await.expect("truncate failed");
    settle().await;

    remove("extents").await;
    for n in files / 2..files {
        remove(&format!("f{n}")).await;
    }
    for n in 0..dirs {
        remove(&format!("d{n}")).await;
    }
    settle().await;
    fs.close().await.expect("close failed");
    let device = fs.take_device().await;
    device.reopen(false);
    let fs = FxFilesystem::open(device).await.expect("open failed");
    let issues = Mutex::new(Vec::new());
    let options = FsckOptions {
        fail_on_warning: true,
        on_error: Box::new(|issue: &FsckIssue| issues.lock().push(issue.clone())),
        ..Default::default()
    };
    let checked = async {
        fsck_with_options(fs.clone(), &options).await?;
        fsck_volume_with_options(fs.as_ref(), &options, store_id).await
    };
    let result = checked.await;
    assert!(result.is_ok() && issues.lock().is_empty(), "{result:?}: {:?}", issues.lock());
    fs.close().await.expect("close failed");
}

#[test_case(true; "read_only")]
#[test_case(false; "read_write")]
#[fuchsia_async::run_singlethreaded(test)]
async fn test_full_disk(read_only: bool) {
    let mut test = FsckTest::new().await;

    {
        let fs = test.filesystem();
        let root_store = fs.root_store();
        let device = fs.device();

        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new_transaction failed");
        let layer_handle =
            ObjectStore::create_object(&root_store, &mut transaction, HandleOptions::default())
                .await
                .expect("create_object failed");
        transaction.commit().await.expect("commit failed");

        // Now write out our 'fill the disk' allocation.
        {
            let mut writer = PersistentLayerWriter::<_, AllocatorKey, AllocatorValue>::new(
                Writer::new(&layer_handle).await,
                1,
                fs.block_size(),
            )
            .await
            .expect("writer new");
            let end = fs.block_size().align_down(TEST_DEVICE_BLOCK_SIZE * TEST_DEVICE_BLOCK_COUNT);
            let item = Item::new(
                AllocatorKey::new(TEST_EXTENT, 0..end),
                AllocatorValue::Abs { count: 2, owner_object_id: 9 },
            );
            writer.write(item.as_item_ref()).await.expect("write failed");
            writer.complete().await.expect("flush failed");
        }
        // Discard the mutable layer which contains mutations associated with the write itself.
        fs.allocator()
            .tree()
            .set_mutable_layer(crate::lsm_tree::skip_list_layer::SkipListLayer::new(1024));

        fs.sync(SyncOptions { flush_device: true, ..Default::default() }).await.expect("sync");

        let layer_handle_object_id = layer_handle.object_id();
        let allocator_info = fs.allocator().info();
        let mut allocator_info_vec = vec![];
        allocator_info.serialize_with_version(&mut allocator_info_vec).expect("serialize failed");
        allocator_info_vec.resize(4096, 0);
        let mut buf = device.allocate_buffer(allocator_info_vec.len()).await;
        buf.copy_from_slice(&allocator_info_vec[..]);

        let handle = ObjectStore::open_object(
            &root_store,
            fs.allocator().object_id(),
            HandleOptions::default(),
        )
        .await
        .expect("open allocator handle failed");
        handle.write_or_append(Some(0), buf.as_ref()).await.expect("write failed");

        // Add "layer_handle" to the layer stack for the allocator.
        let mut allocator_info = fs.allocator().info();
        allocator_info.layers.push(layer_handle_object_id);
        let mut allocator_info_vec = vec![];
        allocator_info.serialize_with_version(&mut allocator_info_vec).expect("serialize failed");
        allocator_info_vec.resize(4096 * 4, 0);
        let mut buf = device.allocate_buffer(allocator_info_vec.len()).await;
        buf.copy_from_slice(&allocator_info_vec[..]);

        let handle = ObjectStore::open_object(
            &root_store,
            fs.allocator().object_id(),
            HandleOptions::default(),
        )
        .await
        .expect("open allocator handle failed");
        handle.write_or_append(Some(0), buf.as_ref()).await.expect("write failed");
    }
    if read_only {
        test.remount().await.expect("Remount failed");
    } else {
        test.remount_rw().await.expect_err("Remount succeeded");
    }
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_delete_volume() {
    let mut test = FsckTest::new().await;
    let store_id;
    {
        let fs = test.filesystem();
        let root_volume = root_volume(fs.clone()).await.unwrap();
        let store = root_volume.new_volume("vol", NewChildStoreOptions::default()).await.unwrap();
        store_id = store.store_object_id();
        let root_directory =
            Directory::open(&store, store.root_directory_object_id()).await.expect("open failed");
        let mut transaction = fs
            .root_store()
            .new_transaction(
                lock_keys![LockKey::object(store_id, root_directory.object_id())],
                Options::default(),
            )
            .await
            .expect("new_transaction failed");
        root_directory
            .create_child_file(&mut transaction, "child_file")
            .await
            .expect("create_child_file failed");
        transaction.commit().await.expect("commit failed");
        let fs_clone = fs.clone();
        // Compact in one task while mutating the new store in another task.  This will ensure that
        // we write out a superblock which referencs the newly created volume in
        // journal_file_offsets.
        join!(
            async move {
                fs_clone.journal().force_compact().await.expect("compact failed");
            },
            async move {
                for i in 0..50 {
                    let mut transaction = fs
                        .root_store()
                        .new_transaction(
                            lock_keys![LockKey::object(store_id, root_directory.object_id())],
                            Options::default(),
                        )
                        .await
                        .expect("new_transaction failed");
                    root_directory
                        .create_child_file(&mut transaction, &format!("child_file_{i}"))
                        .await
                        .expect("create_child_file failed");
                    transaction.commit().await.expect("commit failed");
                }
            },
        );
    }
    {
        let fs = test.filesystem();
        let root_volume = root_volume(fs.clone()).await.unwrap();
        let transaction = fs
            .root_store()
            .new_transaction(
                lock_keys![
                    LockKey::object(
                        root_volume.volume_directory().store().store_object_id(),
                        root_volume.volume_directory().object_id(),
                    ),
                    LockKey::flush(store_id)
                ],
                Options { borrow_metadata_space: true, ..Default::default() },
            )
            .await
            .expect("new_transaction failed");
        root_volume.delete_volume("vol", transaction, || {}).await.expect("delete_volume failed");
    }

    test.remount().await.expect("Remount failed");
    test.run(TestOptions::default()).await.expect("Fsck should succeed");
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_invalid_bloom_filter_for_allocator() {
    let mut test = FsckTest::new().await;

    {
        let fs = test.filesystem();
        let root_store = fs.root_store();
        let device = fs.device();

        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new_transaction failed");
        let layer_handle =
            ObjectStore::create_object(&root_store, &mut transaction, HandleOptions::default())
                .await
                .expect("create_object failed");
        transaction.commit().await.expect("commit failed");

        {
            // Fill persistent layers with enough items to start using bloom filter. The following
            // value was chosen from trial and error. The minimum number of items to add is
            // complicated to calculate. It depends on the serialized size of the item,
            // `MINIMUM_DATA_BLOCKS_FOR_BLOOM_FILTER`, and `fs.block_size()`. See the
            // `PersistentLayerWriter`'s implementation of`LayerWriter::write(..)` for details of
            // of how the items are written to the persistent layer.
            let item_count = 3000;
            let mut items: Vec<Item<AllocatorKey, AllocatorValue>> = vec![];
            // cladefs: on the filesystem's blocks, as what a layer holds must be to be read.
            let bs = fs.block_size().get();
            for i in 0..item_count as u64 {
                // The range per item needs to be disjoint to avoid them being merged.
                items.push(Item::new(
                    AllocatorKey::new(TEST_EXTENT, (2 * i * 100 * bs)..(2 * i + 1) * 100 * bs),
                    AllocatorValue::Abs { count: 1, owner_object_id: 1 },
                ));
            }

            let mut writer = PersistentLayerWriter::<_, AllocatorKey, AllocatorValue>::new(
                Writer::new(&layer_handle).await,
                items.len(),
                fs.block_size(),
            )
            .await
            .expect("Writer::new failed");

            // Write the items into the layer - requires a minimum amount of items before the bloom
            // filter is used.
            for item in AsRef::<Vec<Item<AllocatorKey, AllocatorValue>>>::as_ref(&items) {
                writer.write(item.as_item_ref()).await.expect("write failed");
            }

            // Corrupt the bloom filter by clearing it. This will cause the filter to report that
            // no items exist.
            writer.bloom_filter().clear();

            writer.complete().await.expect("flush failed");
        }
        let mut allocator_info = fs.allocator().info();
        allocator_info.layers.push(layer_handle.object_id());
        let mut allocator_info_vec = vec![];
        allocator_info.serialize_with_version(&mut allocator_info_vec).expect("serialize failed");
        let mut buf = device.allocate_buffer(allocator_info_vec.len()).await;
        buf.copy_from_slice(&allocator_info_vec[..]);

        let handle = ObjectStore::open_object(
            &root_store,
            fs.allocator().object_id(),
            HandleOptions::default(),
        )
        .await
        .expect("open allocator handle failed");
        let mut transaction = handle.new_transaction().await.expect("new_transaction failed");
        handle.txn_write(&mut transaction, 0, buf.as_ref()).await.expect("txn_write failed");
        transaction.commit().await.expect("commit failed");
    }

    test.remount().await.expect("remount failed");
    test.run(TestOptions::default()).await.expect_err("Fsck should fail");
    assert_matches!(test.errors()[..], [FsckIssue::Fatal(FsckFatal::InvalidBloomFilter(..))]);
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_invalid_bloom_filter_for_volume() {
    let mut test = FsckTest::new().await;

    // The following is similar to `install_items_in_store` function above, but we need to interact
    // with the persistent layer directly to corrupt the bloom filter.
    let store_id = {
        let fs = test.filesystem();
        let root_volume = root_volume(fs.clone()).await.unwrap();
        let store = root_volume.new_volume("vol", NewChildStoreOptions::default()).await.unwrap();
        let root_store = fs.root_store();
        let device = fs.device();

        let mut transaction = fs
            .root_store()
            .new_transaction(lock_keys![], Options::default())
            .await
            .expect("new_transaction failed");
        let layer_handle =
            ObjectStore::create_object(&root_store, &mut transaction, HandleOptions::default())
                .await
                .expect("create_object failed");
        transaction.commit().await.expect("commit failed");

        {
            // Fill persistent layers with enough items to start using bloom filter. The following
            // value was chosen from trial and error. The minimum number of items to add is
            // complicated to calculate. It depends on the serialized size of the item,
            // `MINIMUM_DATA_BLOCKS_FOR_BLOOM_FILTER`, and `fs.block_size()`. See the
            // `PersistentLayerWriter`'s implementation of`LayerWriter::write(..)` for details of
            // of how the items are written to the persistent layer.
            let item_count = 1000;
            let mut items: Vec<Item<ObjectKey, ObjectValue>> = vec![];
            // cladefs: on the filesystem's blocks, as what a layer holds must be to be read.
            let bs = fs.block_size().get();
            for i in 0..item_count as u64 {
                // The range per item needs to be disjoint to avoid them being merged.
                items.push(Item::new(
                    ObjectKey::extent(100000, AttributeId::TEST_ID, (2 * i * bs)..(2 * i + 1) * bs),
                    ObjectValue::deleted_extent(),
                ));
            }

            let mut writer = PersistentLayerWriter::<_, ObjectKey, ObjectValue>::new(
                Writer::new(&layer_handle).await,
                items.len(),
                fs.block_size(),
            )
            .await
            .expect("Writer::new failed");

            // Write the items into the layer - requires a minimum amount of items before the bloom
            // filter is used.
            for item in AsRef::<Vec<Item<ObjectKey, ObjectValue>>>::as_ref(&items) {
                writer.write(item.as_item_ref()).await.expect("write failed");
            }

            // Corrupt the bloom filter by clearing it. This will cause the filter to report that
            // no items exist.
            writer.bloom_filter().clear();

            writer.complete().await.expect("flush failed");
        }
        let store_info_handle = ObjectStore::open_object(
            &root_store,
            store.store_info_handle_object_id().unwrap(),
            HandleOptions::default(),
        )
        .await
        .expect("open store info handle failed");

        let mut store_info = if store_info_handle.get_size() == 0 {
            StoreInfo::default()
        } else {
            let mut cursor = std::io::Cursor::new(
                store_info_handle.contents(1000).await.expect("error reading content"),
            );
            StoreInfo::deserialize_with_version(&mut cursor).expect("deserialize_error").0
        };
        store_info.layers.push(layer_handle.object_id());
        let mut store_info_vec = vec![];
        store_info.serialize_with_version(&mut store_info_vec).expect("serialize failed");
        let mut buf = device.allocate_buffer(store_info_vec.len()).await;
        buf.copy_from_slice(&store_info_vec[..]);

        let mut transaction =
            store_info_handle.new_transaction().await.expect("new_transaction failed");
        store_info_handle
            .txn_write(&mut transaction, 0, buf.as_ref())
            .await
            .expect("txn_write failed");
        transaction.commit().await.expect("commit failed");
        store.store_object_id()
    };

    test.remount().await.expect("remount failed");
    test.run(TestOptions { volume_store_id: Some(store_id), ..Default::default() })
        .await
        .expect_err("Fsck should fail");
    assert_matches!(test.errors()[..], [FsckIssue::Fatal(FsckFatal::InvalidBloomFilter(..))]);
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_bad_last_object_id() {
    let mut test = FsckTest::new().await;

    let store_id = {
        let fs = test.filesystem();
        let root_volume = root_volume(fs.clone()).await.unwrap();
        let store = root_volume
            .new_volume("vol", NewChildStoreOptions { ..NewChildStoreOptions::default() })
            .await
            .unwrap();
        let root_directory =
            Directory::open(&store, store.root_directory_object_id()).await.expect("open failed");

        let mut transaction = store
            .new_transaction(
                lock_keys![LockKey::object(store.store_object_id(), root_directory.object_id())],
                Options::default(),
            )
            .await
            .expect("new_transaction failed");
        for i in 0..10 {
            root_directory
                .create_child_file(&mut transaction, &format!("child_file {i}"))
                .await
                .expect("create_child_file failed");
        }
        transaction.commit().await.expect("commit failed");

        store.test_set_last_object_id(1);

        // This ensures the last object ID gets written to StoreInfo.
        fs.journal().force_compact().await.unwrap();

        store.store_object_id()
    };

    test.remount().await.expect("Remount failed");
    test.run(TestOptions { volume_store_id: Some(store_id), ..TestOptions::default() })
        .await
        .expect_err("Fsck should fail");
    assert_matches!(
        test.errors()[..],
        [
            FsckIssue::Error(FsckError::NextObjectIdInUse(_, _)),
            FsckIssue::Error(FsckError::BadLastObjectId(_, _)),
        ]
    );
}

#[fuchsia_async::run_singlethreaded(test)]
async fn test_concurrent_fsck_volume_and_flush() {
    let mut test = FsckTest::new().await;

    let store_id = {
        let fs = test.filesystem();
        let root_volume = root_volume(fs.clone()).await.unwrap();
        let store = root_volume
            .new_volume("vol", NewChildStoreOptions { ..NewChildStoreOptions::default() })
            .await
            .unwrap();
        store.store_object_id()
    };

    test.remount_rw().await.expect("Remount failed");

    let fs = test.filesystem();

    // Acquire a write lock on `LockKey::flush(store_id)` to simulate an ongoing flush / journal
    // compaction on the store.
    let flush_lock_keys = lock_keys![LockKey::flush(store_id)];
    let flush_guard = fs.lock_manager().write_lock(flush_lock_keys).await;

    // Spawn `fsck_volume_with_options` in a concurrent task.
    // `fsck_volume_with_options` will block waiting for `LockKey::flush(store_id)` BEFORE
    // acquiring the commit_mutex.
    let fs_clone = fs.clone();
    let fsck_task = fasync::Task::spawn(async move {
        let options = FsckOptions::default();
        fsck_volume_with_options(fs_clone.as_ref(), &options, store_id).await
    });

    // Give fsck_task a short interval to run until it blocks on LockKey::flush(store_id).
    fasync::Timer::new(std::time::Duration::from_millis(50)).await;

    // Now simulate the flush / journal compaction acquiring commit_mutex (`lock_commits()`).
    // Since `fsck_task` does not hold the commit_mutex whilst waiting for `LockKey::flush`, this
    // acquisition should succeed immediately.
    let commit_guard = fs.lock_commits().await;
    drop(commit_guard);
    drop(flush_guard);

    fsck_task.await.expect("fsck_volume_with_options failed");
}

// cladefs: a check with the filesystem's lock finds nothing amiss while it compacts, as its flush
// task may at any time. Without the lock, a compaction's commits overtook a check, which found a
// journal block missing from the allocator and another extra, or a layer file orphaned
// (TASK-176): fsck without the lock is only for one whose commits the caller holds off.
#[fuchsia_async::run_singlethreaded(test)]
async fn test_a_check_while_compacting_finds_nothing() {
    let test = FsckTest::new().await;
    let fs = test.filesystem();
    let root_volume = root_volume(fs.clone()).await.unwrap();
    let volume = root_volume.new_volume("vol", NewChildStoreOptions::default()).await.unwrap();
    let root_directory =
        Directory::open(&volume, volume.root_directory_object_id()).await.expect("open failed");
    for round in 0..40 {
        let mut transaction = volume
            .new_transaction(
                lock_keys![LockKey::object(volume.store_object_id(), root_directory.object_id())],
                Options::default(),
            )
            .await
            .expect("new_transaction failed");
        root_directory
            .create_child_file(&mut transaction, &format!("file {round}"))
            .await
            .expect("create_child_file failed");
        transaction.commit().await.expect("commit failed");
        let options = FsckOptions {
            fail_on_warning: true,
            on_error: Box::new(move |issue| eprintln!("round {round}: {issue:?}")),
            ..Default::default()
        };
        let (compacted, checked) =
            join!(fs.journal().force_compact(), fsck_with_options(fs.clone(), &options));
        compacted.expect("force_compact failed");
        checked.unwrap_or_else(|error| panic!("round {round}: {error:#}"));
    }
}

/// Reproducer: `store_scanner::scan_extents_and_directory_children` (`allocated_bytes += size`)
/// and `ScannedStore::process_extent` (`*allocated_size += len`) sum extent lengths with unchecked
/// `u64` addition. Even when `ExtentTable` stays untouched / below `u64::MAX`, two crafted
/// block-aligned `1 << 63`-byte extent records accepted by `Journal::validate_mutation` and
/// `FxFilesystem::open` cause `fsck` to panic with integer overflow in debug builds (or wrap to 0
/// in release builds, bypassing `ObjectHasAllocatedSizeMismatch`).
#[fuchsia_async::run_singlethreaded(test)]
#[ignore = "board 15304: fsck store_scanner overflows u64 allocated_bytes/observed_allocated_size on large extents"]
async fn test_fsck_does_not_overflow_on_large_extent_sums() {
    use crate::object_store::{AttributeId, ObjectKey, ObjectValue};
    use storage_device::ExtentId;

    const HALF: u64 = 1u64 << 63;

    let device = DeviceHolder::new(FakeDevice::new(4096, 4096));
    let fs = FxFilesystem::new_empty(device).await.expect("new_empty failed");
    let store = fs.root_store();
    let root_dir =
        Directory::open(&store, store.root_directory_object_id()).await.expect("open root");

    let mut txn = store
        .new_transaction(
            lock_keys![LockKey::object(store.store_object_id(), root_dir.object_id())],
            Options::default(),
        )
        .await
        .expect("new_transaction failed");
    let f1 = root_dir.create_child_file(&mut txn, "a").await.expect("create a");
    let f2 = root_dir.create_child_file(&mut txn, "b").await.expect("create b");
    let ext = ExtentId::new(1, 999);
    txn.add(
        store.store_object_id(),
        Mutation::merge_object(
            ObjectKey::extent(f1.object_id(), AttributeId::DATA, 0..HALF),
            ObjectValue::extent(ext, 0),
        ),
    );
    txn.add(
        store.store_object_id(),
        Mutation::merge_object(
            ObjectKey::extent(f2.object_id(), AttributeId::DATA, 0..HALF),
            ObjectValue::extent(ext, 0),
        ),
    );
    txn.commit().await.expect("commit failed");
    fs.close().await.expect("close failed");

    // Reopen to confirm the crafted extent mutations pass journal validation and mount cleanly.
    let device = fs.take_device().await;
    device.reopen(false);
    let reopened = FxFilesystem::open(device).await.expect("reopen failed");
    let checked = fsck_with_options(
        reopened.clone(),
        &FsckOptions { on_error: Box::new(|_| {}), ..Default::default() },
    )
    .await;
    assert!(
        checked.is_err(),
        "fsck must report an FsckError on crafted 2^64-byte logical extents instead of panicking \
         or wrapping allocated_bytes"
    );
    reopened.close().await.expect("close failed");
}
