// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! TASK-43.3: the extent daemon's control API, gRPC over a Unix socket, as the host's VM manager
//! calls it, from a client in Rust: every call, and the errors a cell a VM has open gives.
//!
//! The daemon serves on threads of this process: its control socket, and a VM socket, whose
//! connections, VM processes here, have cells open.

// cladefs: the daemon's, on Linux and macOS (board 13065).
#![cfg(not(madsim))]

mod common;

use cladefs::cladefsd::control::proto::*;
use cladefs::{CellClient, CellId, Errno};
use common::daemon::{CAPACITY, Daemon, NEW, failure, write};
use common::pattern;
use std::time::Duration;
use tonic::Code;

/// The most a control call making or changing a cell may take (board 16305): a VM's boot makes
/// several in a row.
const BUDGET: Duration = Duration::from_millis(100);

/// What `call` returns, failing if it took longer than [`BUDGET`], saying `what` it was.
fn within_budget<T>(what: &str, call: impl FnOnce() -> T) -> T {
    let started = std::time::Instant::now();
    let answer = call();
    let took = started.elapsed();
    eprintln!("{what} took {took:?}");
    assert!(took < BUDGET, "{what} took {took:?}, over its budget of {BUDGET:?}");
    answer
}

/// Board 16305: on a bucket that takes a key's writes a second apart, as GCS takes a head's, cells
/// are made, placed, opened and looked at well within a VM boot's budget, none waiting out a
/// head's last write: a cell is made on its host, its head created behind in its final form,
/// taken, and its next opening here goes on from that taking. Before, making a cell wrote its head
/// twice, and its opening a third time, each a second after the last.
#[test]
fn cells_are_made_within_their_budget_on_a_spaced_bucket() {
    let dir = common::daemon::isolated_test_dir();
    let faults = dir.path().join("faults");
    std::fs::write(&faults, "rewrite-every-ms=1000").unwrap();
    let bucket = dir.path().join("bucket");
    std::fs::create_dir(&bucket).unwrap();
    // SAFETY: nextest runs each test in a process of its own, whose other threads don't read the
    // environment yet.
    unsafe {
        std::env::set_var("CLADEFSD_BUCKET", format!("file://{}", bucket.display()));
        std::env::set_var("CLADEFS_BUCKET_FAULTS", &faults);
        std::env::set_var("CLADEFSD_TOKEN", "1");
    }
    let mut daemon = Daemon::new(&dir.path().join("daemon"));
    // The bucket's first use, its probe and its allocator's block, off the budget.
    let warm = daemon.create(NEW, None).unwrap();
    for _ in 0..3 {
        let cell = within_budget("CreateCell", || daemon.create(NEW, Some(7)).unwrap());
        within_budget("PlaceCell", || daemon.place(cell, 7).unwrap());
        // Closed, stated read-only, or opened if its head's making is not done (review 736).
        let stat = within_budget("StatCell", || daemon.stat(cell).unwrap());
        assert_eq!(stat.placement_token, 7, "{stat:?}");
        let vm = within_budget("a VM's opening", || daemon.open(cell));
        write(&vm, &pattern(2), b"made");
        // Its VM went on from its making's taking, epoch 1, taking nothing again.
        let stat = daemon.stat(cell).unwrap();
        assert_eq!((stat.taken_token, stat.taken_epoch), (7, 1), "{stat:?}");
        drop(vm);
        daemon.wait_closed(cell);
    }
    // The bucket does space a head's writes: a commit uploaded right after its cell was made
    // waits out the second since its head was created.
    let cell = daemon.create(NEW, None).unwrap();
    let started = std::time::Instant::now();
    let vm = daemon.open(cell);
    write(&vm, &pattern(3), b"spaced");
    drop(vm);
    daemon.wait_closed(cell);
    daemon.sync(cell).unwrap();
    assert!(
        started.elapsed() >= Duration::from_millis(900),
        "a head written twice within {:?}: the bucket spaces no writes",
        started.elapsed()
    );
    // A fork of a version, sized and placed as asked in the same call: made on the host, opened on
    // the version's state as the host holds it, its fork's protocol behind (doc-33's local fork).
    // Sized again, placed again, stated, opened by its VM: none waits for the fork to be made,
    // whose making's last write waits out the second since its head's create.
    let version = daemon.version(cell).unwrap();
    let forking = |token, capacity| ForkCellRequest {
        version: version.version,
        tenant: version.tenant,
        cell: version.cell,
        token,
        capacity,
        ..Default::default()
    };
    // The version kept open here, as a base's is by its boots: its first fork reads its head.
    let base = daemon.runtime.block_on(daemon.client.fork_cell(forking(None, None))).unwrap();
    let base = base.into_inner();
    daemon.delete(CellId { tenant: base.tenant, id: base.cell }).unwrap();
    let forked = within_budget("ForkCell", || {
        let request = forking(Some(9), Some(2 * CAPACITY));
        daemon.runtime.block_on(daemon.client.fork_cell(request)).unwrap().into_inner()
    });
    let forked = CellId { tenant: forked.tenant, id: forked.cell };
    let stat = within_budget("StatCell", || daemon.stat(forked).unwrap());
    assert_eq!((stat.placement_token, stat.capacity), (9, 2 * CAPACITY), "{stat:?}");
    within_budget("ResizeCell", || daemon.resize(forked, 4 * CAPACITY).unwrap());
    within_budget("PlaceCell", || daemon.place(forked, 10).unwrap());
    let stat = within_budget("StatCell", || daemon.stat(forked).unwrap());
    assert_eq!((stat.placement_token, stat.capacity), (10, 4 * CAPACITY), "{stat:?}");
    let vm = within_budget("a VM's opening", || daemon.open(forked));
    write(&vm, &pattern(4), b"forked");
    // Its writer's taking carries its last placement's token.
    let stat = daemon.stat(forked).unwrap();
    assert_eq!((stat.taken_token, stat.capacity), (10, 4 * CAPACITY), "{stat:?}");
    drop(vm);
    // Its commits uploaded once its fork is made.
    daemon.wait_closed(forked);
    daemon.sync(forked).unwrap();
    let stat = daemon.stat(forked).unwrap();
    assert_eq!((stat.placement_token, stat.capacity), (10, 4 * CAPACITY), "{stat:?}");
    assert!(stat.uploaded >= 1, "{stat:?}");
    // A fork deleted before it is made: here at once, its head ended behind.
    let doomed = within_budget("ForkCell", || {
        daemon.runtime.block_on(daemon.client.fork_cell(forking(None, None))).unwrap().into_inner()
    });
    let doomed = CellId { tenant: doomed.tenant, id: doomed.cell };
    within_budget("DeleteCell", || daemon.delete(doomed).unwrap());
    let gone = daemon.stat(doomed).unwrap_err();
    assert_eq!(gone.code(), Code::NotFound, "{gone:?}");
    daemon.delete(forked).unwrap();
    daemon.delete(warm).unwrap();
}

/// TASK-43.6: calls waiting hold no thread: shrinks waiting for guests that don't answer, more of
/// them than the threads the calls' I/O runs on, leave another call to complete at once, and end
/// as the guests' time to answer does.
#[test]
fn shrinks_waiting_for_their_guests_hold_no_threads() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    // Raise RLIMIT_NOFILE (e.g. on macOS, whose default 10,240 admits fewer than
    // BLOCKING_THREADS + 16 connections under `cell_open_files()`).
    cladefs::cladefsd::raise_open_files_limit().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut daemon = Daemon::new(dir.path());
    let idle = daemon.create(NEW, None).unwrap();
    let count = cladefs::cladefsd::control::BLOCKING_THREADS + 16;
    let asked = Arc::new(AtomicUsize::new(0));
    let (vms, cells): (Vec<_>, Vec<_>) = (0..count)
        .map(|_| {
            let (cell, client) = daemon.open_new(0, CAPACITY);
            // A guest that never answers.
            let asked = asked.clone();
            client.on_capacity(move |_, ask| {
                if ask {
                    asked.fetch_add(1, Ordering::Relaxed);
                }
            });
            (client, cell)
        })
        .collect();

    let shrinks: Vec<_> = (cells.iter())
        .map(|&cell| {
            let mut client = daemon.client.clone();
            let request =
                ResizeCellRequest { tenant: cell.tenant, cell: cell.id, capacity: CAPACITY / 2 };
            daemon.runtime.spawn(async move { client.resize_cell(request).await })
        })
        .collect();
    daemon.runtime.block_on(async {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while asked.load(Ordering::Relaxed) < count {
            assert!(tokio::time::Instant::now() < deadline, "the guests weren't all asked");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    });
    let start = std::time::Instant::now();
    assert_eq!(daemon.stat(idle).unwrap().capacity, CAPACITY);
    assert!(start.elapsed() < std::time::Duration::from_secs(2), "{:?}", start.elapsed());

    for shrink in shrinks {
        let shrunk = daemon.runtime.block_on(shrink).unwrap();
        assert_eq!(failure(shrunk), (Code::DeadlineExceeded, Errno::ETIMEDOUT));
    }
    drop(vms);
}

/// TASK-411.27: a daemon given a master key (`CLADEFS_MASTER_KEY`) and no `CLADEFS_KMS` encrypts
/// its tenants' cells under the bucket KMS, each tenant's KEK made in its bucket on first use; what
/// VMs wrote is in no file of the cells' directories in the clear. `ShredTenant` replaces the first
/// tenant's KEK object by a tombstone and halts its cell, its VM's reads failing with EACCES, the
/// other tenant's reading on; called again, it finds the tenant shredded and halts nothing more.
/// Closed, the cell opens no more (PERMISSION_DENIED, EACCES).
#[test]
fn tenants_encrypted_under_the_bucket_kms_and_shredded_through_the_control_api() {
    let master: String = (0..32).map(|byte| format!("{byte:02x}")).collect();
    // SAFETY: nextest runs each test in a process of its own, whose other threads don't read the
    // environment yet.
    unsafe {
        std::env::remove_var("CLADEFS_KMS");
        std::env::set_var("CLADEFS_MASTER_KEY", &master);
    }
    let dir = tempfile::tempdir().unwrap();
    let mut daemon = Daemon::new(dir.path());
    let of = |tenant| CellId { tenant, id: 0 };
    let ours = daemon.create(of(1), None).unwrap();
    let theirs = daemon.create(of(2), None).unwrap();
    let vms = [daemon.open(ours), daemon.open(theirs)];
    for (seed, vm) in (1..).zip(&vms) {
        write(vm, &pattern(seed), b"encrypted");
    }
    let read = |vm: &CellClient, seed: u64| {
        let mut data = vec![0; 64 << 10];
        let extent = cladefs::ExtentId { cell: vm.cell(), sequence: 1 };
        let done = vm.read(extent, 0, &mut [cladefs::VolatileSliceMut::from(&mut data[..])]);
        done.map(|()| data == pattern(seed))
    };
    assert_eq!((read(&vms[0], 1), read(&vms[1], 2)), (Ok(true), Ok(true)));
    daemon.sync(ours).unwrap();
    daemon.sync(theirs).unwrap();
    for (seed, id) in (1..).zip([ours, theirs]) {
        let plaintext = pattern(seed);
        let mut paths = vec![daemon.cell_path(id)];
        while let Some(at) = paths.pop() {
            if at.is_dir() {
                paths.extend(std::fs::read_dir(&at).unwrap().map(|entry| entry.unwrap().path()));
                continue;
            }
            let bytes = std::fs::read(&at).unwrap();
            let held = bytes.windows(64).any(|window| window == &plaintext[..64]);
            assert!(!held, "{} holds what its VM wrote", at.display());
        }
    }

    let shred = |daemon: &mut Daemon| {
        let request = ShredTenantRequest { tenant: 1 };
        let shredded = daemon.runtime.block_on(daemon.client.shred_tenant(request)).unwrap();
        let ShredTenantResponse { shredded_now, forgotten } = shredded.into_inner();
        (shredded_now, forgotten.unwrap().stores)
    };
    assert_eq!(shred(&mut daemon), (true, 1));
    assert_eq!((read(&vms[0], 1), read(&vms[1], 2)), (Err(Errno::EACCES), Ok(true)));
    assert_eq!(shred(&mut daemon), (false, 0));

    // Once the daemon lets it go, which it does after its VM process's connection went (board 8282).
    drop(vms);
    assert_eq!(failure(daemon.stat_once_closed(ours)), (Code::PermissionDenied, Errno::EACCES));

    // Default tenant 0 is refused with INVALID_ARGUMENT / EINVAL.
    let zero =
        daemon.runtime.block_on(daemon.client.shred_tenant(ShredTenantRequest { tenant: 0 }));
    assert_eq!(failure(zero.map(drop)), (Code::InvalidArgument, Errno::EINVAL));
}

/// board 8487: a tenant added to the KMS's key overrides file (`keys=FILE`) while the daemon runs
/// wraps under its own key (BYOK) from the next call on, `ReloadKms` reading the file again, no
/// restart: before it, tenant 7's cells are refused, as the template names a key OpenBao lacks.
/// A file with a line that is no override is refused (INVALID_ARGUMENT, EINVAL), naming the line,
/// the overrides in use kept; so is renaming the key of a tenant with cells, or dropping its
/// override (FAILED_PRECONDITION, EBUSY), as its cells would open no more (board 2062).
#[test]
fn key_overrides_reload_without_a_restart_openbao() {
    use extent_keys::testing::openbao::DevServer;
    let Some(bao) = DevServer::start() else { return };
    bao.transit("transit");
    for key in ["cladefs-tenant-1", "byok-7"] {
        bao.bao(&["write", "-f", &format!("transit/keys/{key}")]);
    }
    bao.policy("cladefs", &DevServer::cladefs_policy("transit", "*"));
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("keys");
    std::fs::write(&keys, "# tenants with keys of their own\n").unwrap();
    let url = bao.url("transit", &format!("key=cladefs-tenant-{{tenant}}&keys={}", keys.display()));
    let bucket = dir.path().join("bucket");
    std::fs::create_dir(&bucket).unwrap();
    // SAFETY: as in tenants_encrypted_under_the_bucket_kms_and_shredded_through_the_control_api.
    unsafe {
        std::env::remove_var("CLADEFS_MASTER_KEY");
        std::env::set_var("CLADEFS_KMS", &url);
        std::env::set_var(extent_keys::kms::openbao::TOKEN_ENV, bao.token("cladefs"));
        std::env::set_var("CLADEFSD_BUCKET", format!("file://{}", bucket.display()));
    }
    let mut daemon = Daemon::new(dir.path());
    let of = |tenant| CellId { tenant, id: 0 };
    let reload = |daemon: &mut Daemon| {
        let reloaded = daemon.runtime.block_on(daemon.client.reload_kms(ReloadKmsRequest {}));
        reloaded.map(tonic::Response::into_inner)
    };
    let seven = base32_id::Short(7).to_string();
    daemon.create(of(1), None).unwrap();
    let early = daemon.create(of(7), None);
    assert_eq!(failure(early).0, Code::PermissionDenied);

    std::fs::write(&keys, format!("# tenants with keys of their own\n{seven} byok-7\n")).unwrap();
    let reloaded = reload(&mut daemon).unwrap();
    assert_eq!(reloaded, ReloadKmsResponse { renamed: vec![7], master_keys: vec![] });
    let byok = daemon.create(of(7), None).unwrap();
    let vm = daemon.open(byok);
    write(&vm, &pattern(7), b"byok");
    drop(vm);
    daemon.sync(byok).unwrap();
    assert_eq!(reload(&mut daemon).unwrap(), ReloadKmsResponse::default());

    let refusal = |daemon: &mut Daemon| {
        let refused = reload(daemon).unwrap_err();
        let errno = cladefs::cladefsd::control::errno(&refused).unwrap();
        (refused.code(), errno, refused.message().to_owned())
    };
    std::fs::write(&keys, format!("{seven} byok-7\nnot-base-32! byok-8\n")).unwrap();
    let malformed =
        format!("reloading the KMS: {url}: the key overrides' line 2: no tenant in base 32");
    assert_eq!(refusal(&mut daemon), (Code::InvalidArgument, Errno::EINVAL, malformed));
    for overrides in [format!("{seven} byok-7b\n"), String::new()] {
        std::fs::write(&keys, overrides).unwrap();
        let (code, errno, message) = refusal(&mut daemon);
        assert_eq!((code, errno), (Code::FailedPrecondition, Errno::EBUSY));
        let renamed = format!(
            "reloading the KMS: {url}: tenant 7's KEK would be renamed, and it has cells in the \
             host's bucket ({seven}/"
        );
        assert!(message.starts_with(&renamed), "{message}");
    }
    // Every refusal kept the overrides in use: tenant 7's next cell is under byok-7 still, which
    // OpenBao has, byok-7b not.
    daemon.create(of(7), None).unwrap();
}

/// Board 17336: `ListVersions` on a host with no local copy of a cell reads its head in the
/// bucket, returning all uploaded versions (with their `shared` flags, oldest first) without
/// taking a placement, fencing an active writer, or creating a local directory, so that host can
/// then fork the version (`persistent=false`) and read the writer's data. Missing and deleted
/// cells return `NOT_FOUND` (`ENOENT`), and shredded tenants return `PERMISSION_DENIED` (`EACCES`).
#[test]
fn list_versions_from_bucket_without_local_copy_and_fork_ephemeral() {
    let dir = tempfile::tempdir().unwrap();
    let bucket = dir.path().join("bucket");
    std::fs::create_dir(&bucket).unwrap();
    let master: String = (0..32).map(|byte| format!("{byte:02x}")).collect();
    // SAFETY: isolated test runner runs each test in its own process before daemon threads start.
    unsafe {
        std::env::remove_var("CLADEFS_KMS");
        std::env::set_var("CLADEFS_MASTER_KEY", &master);
        std::env::set_var("CLADEFSD_BUCKET", format!("file://{}", bucket.display()));
        std::env::set_var("CLADEFSD_TOKEN", "1");
    }

    let host_a_dir = dir.path().join("host-a");
    let host_b_dir = dir.path().join("host-b");
    std::fs::create_dir_all(&host_a_dir).unwrap();
    std::fs::create_dir_all(&host_b_dir).unwrap();
    let mut host_a = Daemon::cold(&host_a_dir);
    let mut host_b = Daemon::cold(&host_b_dir);
    let ephemeral_dir = host_b_dir.join("ephemeral");
    std::fs::create_dir(&ephemeral_dir).unwrap();
    host_b
        .runtime
        .block_on(cladefs::ephemeral_host::open_on(host_b.inner.host(), &ephemeral_dir))
        .unwrap();

    // Host A creates a cell under tenant 1, writes data, syncs, makes two versions (the second
    // shared), and syncs so the bucket head names both.
    let cell = host_a.create(CellId { tenant: 1, id: 0 }, Some(10)).unwrap();
    let vm_a = host_a.open(cell);
    let payload_v1 = pattern(41);
    write(&vm_a, &payload_v1, b"v1");
    drop(vm_a);
    host_a.wait_closed(cell);
    host_a.sync(cell).unwrap();
    let v1 = host_a.version(cell).unwrap();
    host_a.sync(cell).unwrap();

    let vm_a2 = host_a.open(cell);
    let payload_v2 = pattern(42);
    let extent2 = cladefs::ExtentId { cell: cell.id, sequence: 2 };
    vm_a2
        .write(extent2, 0, &[cladefs::VolatileSlice::from(&payload_v2[..])])
        .unwrap();
    vm_a2.commit(Some(b"v2")).unwrap();
    drop(vm_a2);
    host_a.wait_closed(cell);
    host_a.sync(cell).unwrap();
    let v2 = host_a.version(cell).unwrap();
    host_a.sync(cell).unwrap();
    host_a.share(cell, v2.version, true).unwrap();

    // Start cold with the closed directory. Raising the token on the original
    // host alone can keep its cached taking, masking a writer open by ListVersions.
    let home = host_a
        .runtime
        .block_on(cladefs_core::host_cell::bucket_at_loaded_on(
            host_a.inner.host(),
            &host_a.cell_path(cell),
        ))
        .unwrap()
        .unwrap();
    let restart = dir.path().join("restart");
    let moved = common::cell_dir(&restart.join("disk0"), cell);
    std::fs::create_dir_all(moved.parent().unwrap()).unwrap();
    std::fs::rename(host_a.cell_path(cell), &moved).unwrap();
    let mut host_a = Daemon::cold(&restart);
    let epoch = |host: &Daemon| {
        host.runtime
            .block_on(bucket_cell::head::read(&*home, cell))
            .unwrap()
            .head()
            .unwrap()
            .unwrap()
            .epoch
    };
    let before = epoch(&host_a);
    let local = host_a.list_versions(cell).unwrap();
    assert_eq!(epoch(&host_a), before, "listing a closed cell took its head");
    let read_disk = |host: &Daemon| {
        let reader = cladefs::DaemonConnection::connect(&host.vms)
            .unwrap()
            .open_disk_read_only(cell)
            .unwrap();
        assert!(reader.is_read_only());
        assert_eq!(reader.root().unwrap(), b"v2");
        assert_eq!(reader.commit_ordered(None), Err(Errno::EROFS));
        reader
    };
    let local_reader = read_disk(&host_a);
    let standalone = host_a
        .runtime
        .block_on(cladefs::Storage::read_disk_on(host_a.inner.host(), &host_a.cell_path(cell)))
        .unwrap();
    assert!(standalone.is_read_only());
    assert_eq!(host_a.runtime.block_on(standalone.root()).unwrap(), b"v2");
    let after = epoch(&host_a);
    assert_eq!(after, before);

    // A higher placement on the cold host fences the old epoch. Listing must
    // still work when it needs to recover that unfinished take.
    host_a.place(cell, 11).unwrap();
    assert_eq!(host_a.list_versions(cell).unwrap(), local);

    // Keep an active writer open on host A while host B lists versions to prove host B takes no
    // placement and fences no writer.
    let vm_a_live = host_a.open(cell);
    let remote_reader = read_disk(&host_b);

    // Host B has never held `cell`, yet `ListVersions` answers both uploaded versions oldest-first
    // with accurate `uploaded` and `shared` flags.
    let listed = host_b.list_versions(cell).unwrap();
    assert_eq!(local, listed);
    assert_eq!(
        listed,
        vec![
            Version { id: v1.version, uploaded: true, shared: false },
            Version { id: v2.version, uploaded: true, shared: true },
        ]
    );
    // Listing left no local copy on host B.
    assert_eq!(failure(host_b.stat(cell)), (Code::NotFound, Errno::ENOENT));
    assert!(!common::cell_dir(&host_b_dir.join("disk0"), cell).exists());

    // Host A's active writer was not fenced and can still commit and sync.
    let extent3 = cladefs::ExtentId { cell: cell.id, sequence: 3 };
    vm_a_live
        .write(extent3, 0, &[cladefs::VolatileSlice::from(&pattern(43)[..])])
        .unwrap();
    vm_a_live.commit(Some(b"after-list")).unwrap();
    drop(vm_a_live);
    host_a.wait_closed(cell);
    host_a.sync(cell).unwrap();

    assert_eq!(host_a.runtime.block_on(standalone.root()).unwrap(), b"v2");
    drop(standalone);
    for reader in [local_reader, remote_reader] {
        assert_eq!(reader.root().unwrap(), b"v2");
        let mut bytes = vec![0; payload_v2.len()];
        reader.read(extent2, 0, &mut [cladefs::VolatileSliceMut::from(&mut bytes[..])]).unwrap();
        assert_eq!(bytes, payload_v2);
    }

    // Host B forks the newest listed version into an ephemeral cell (`persistent=false`) and reads
    // host A's data.
    let newest = listed.last().unwrap().id;
    let forked = host_b
        .runtime
        .block_on(host_b.client.fork_cell(ForkCellRequest {
            version: newest,
            tenant: cell.tenant,
            cell: cell.id,
            persistent: Some(false),
            ..Default::default()
        }))
        .unwrap()
        .into_inner();
    let forked_id = CellId { tenant: forked.tenant, id: forked.cell };
    let usage = |daemon: &mut Daemon| {
        let request = GetCellDiskUsageRequest { tenant: forked_id.tenant, cell: forked_id.id };
        daemon
            .runtime
            .block_on(daemon.client.get_cell_disk_usage(request))
            .map(|response| response.into_inner().charged_bytes)
    };
    let vm_b = host_b.open(forked_id);
    assert_eq!(usage(&mut host_b).unwrap(), host_b.stat(forked_id).unwrap().disk_charged_bytes);
    assert_eq!(vm_b.root().unwrap(), b"v2");
    let mut buf1 = vec![0u8; payload_v1.len()];
    vm_b.read(
        cladefs::ExtentId { cell: cell.id, sequence: 1 },
        0,
        &mut [cladefs::VolatileSliceMut::from(&mut buf1[..])],
    )
    .unwrap();
    assert_eq!(buf1, payload_v1);
    let mut buf2 = vec![0u8; payload_v2.len()];
    vm_b.read(extent2, 0, &mut [cladefs::VolatileSliceMut::from(&mut buf2[..])]).unwrap();
    assert_eq!(buf2, payload_v2);
    drop(vm_b);
    host_b.wait_closed(forked_id);
    // A closed workspace keeps its charge. Even a directory inventory would walk all
    // its segments, and StatCell would also reopen the cell (board 18086).
    fail::cfg("footprint::inventory", "return").unwrap();
    fail::cfg("footprint::attach", "return").unwrap();
    let closed = usage(&mut host_b).unwrap();
    assert!(closed > 0);
    assert_eq!(usage(&mut host_b).unwrap(), closed);
    fail::remove("footprint::inventory");

    // Replace the directory between sampling its inode and looking up the charge. A
    // stale charge must not escape, even when the old inode is still in the ledger.
    let path = host_b.cell_path(forked_id);
    let moved = dir.path().join("moved");
    let replace_at = |point: &'static str| {
        let (source, target) = (path.clone(), moved.clone());
        fail::cfg_callback(point, move || {
            std::fs::rename(&source, &target).unwrap();
            std::fs::create_dir(&source).unwrap();
        })
        .unwrap();
    };
    let restore = || {
        std::fs::remove_dir(&path).unwrap();
        std::fs::rename(&moved, &path).unwrap();
    };
    replace_at("footprint::sampled");
    assert_eq!(usage(&mut host_b).unwrap_err().code(), Code::NotFound);
    restore();

    // Reject a replacement before inventory, and a swap at inventory before publishing
    // any counts. Restoring the original must leave it eligible for a fresh inventory.
    let cold = local_cell::Host::new();
    let cold_usage = || local_cell::footprint::charged_on(&cold, &path, |_| Ok(()));
    fail::cfg("footprint::inventory", "return").unwrap();
    assert_eq!(cold_usage().unwrap_err().kind(), std::io::ErrorKind::NotFound);
    fail::remove("footprint::inventory");
    fail::remove("footprint::sampled");
    restore();
    replace_at("footprint::inventory");
    assert_eq!(cold_usage().unwrap_err().kind(), std::io::ErrorKind::NotFound);
    fail::remove("footprint::inventory");
    restore();
    // Even the first inventory must leave the cell closed.
    let charge = cold_usage().unwrap();
    fail::remove("footprint::attach");
    assert!(charge > 0);
    fail::cfg("footprint::inventory", "return").unwrap();
    assert_eq!(cold_usage().unwrap(), charge);
    fail::remove("footprint::inventory");
    host_b.delete(forked_id).unwrap();
    assert_eq!(usage(&mut host_b).unwrap_err().code(), Code::NotFound);

    // A cell with no branch in the bucket stays NOT_FOUND (ENOENT).
    let missing = CellId { tenant: 1, id: 0xdead_beef };
    assert_eq!(failure(host_b.list_versions(missing)), (Code::NotFound, Errno::ENOENT));

    // A deleted cell also returns NOT_FOUND (ENOENT) on host B.
    host_a.delete(cell).unwrap();
    assert_eq!(failure(host_b.list_versions(cell)), (Code::NotFound, Errno::ENOENT));

    // A shredded cell (`head.shredded = true`) returns PERMISSION_DENIED (EACCES) on host B.
    let shredded_cell = host_a.create(CellId { tenant: 2, id: 0 }, Some(10)).unwrap();
    let vm_s = host_a.open(shredded_cell);
    write(&vm_s, &pattern(44), b"shred");
    drop(vm_s);
    host_a.wait_closed(shredded_cell);
    host_a.sync(shredded_cell).unwrap();
    let _ = host_a.version(shredded_cell).unwrap();
    host_a.sync(shredded_cell).unwrap();
    host_a
        .runtime
        .block_on(host_a.client.shred_cell(ShredCellRequest {
            tenant: shredded_cell.tenant,
            cell: shredded_cell.id,
        }))
        .unwrap();
    assert_eq!(
        failure(host_b.list_versions(shredded_cell)),
        (Code::PermissionDenied, Errno::EACCES)
    );
}

/// Board 17254: host-wide upload dispatch, per-PUT duration/size histograms, segment framing, and
/// commit-seal copied-vs-new metrics populate cleanly during real cell writes and uploads with no
/// per-cell labels and no leaked in-flight PUTs.
#[test]
fn upload_dispatch_and_framing_metrics_exported_per_host() {
    let dir = tempfile::tempdir().unwrap();
    let bucket = dir.path().join("bucket");
    std::fs::create_dir(&bucket).unwrap();
    let master: String = (0..32).map(|byte| format!("{byte:02x}")).collect();
    // SAFETY: isolated test runner runs each test in its own process before daemon threads start.
    unsafe {
        std::env::remove_var("CLADEFS_KMS");
        std::env::set_var("CLADEFS_MASTER_KEY", &master);
        std::env::set_var("CLADEFSD_BUCKET", format!("file://{}", bucket.display()));
        std::env::set_var("CLADEFSD_TOKEN", "1");
    }

    let host_dir = dir.path().join("host");
    std::fs::create_dir_all(&host_dir).unwrap();
    let mut daemon = Daemon::cold(&host_dir);

    let parse_sample = |page: &str, key: &str| -> f64 {
        let prefix = format!("{key} ");
        let line = page
            .lines()
            .find(|line| line.starts_with(&prefix))
            .unwrap_or_else(|| panic!("metric {key} not found in /metrics"));
        line[prefix.len()..].trim().parse::<f64>().unwrap()
    };

    // Before any cell opens, host-wide metrics are present at zero (with the host PUT limit set).
    let idle = daemon.inner.metrics();
    assert_eq!(parse_sample(&idle, "cladefsd_upload_puts_in_flight"), 0.0);
    assert!(parse_sample(&idle, "cladefsd_upload_puts_limit") >= 1.0);
    assert_eq!(parse_sample(&idle, "cladefsd_upload_put_duration_seconds_count"), 0.0);
    assert_eq!(parse_sample(&idle, "cladefsd_upload_put_bytes_count"), 0.0);

    // Open a cell, commit one contiguous extent (sealed in place as `new`) and one fragmented
    // extent interleaved with another write (sealed as `copied`), then sync so segments frame and
    // upload via object-storage PUTs.
    let cell = daemon.create(NEW, Some(1)).unwrap();
    let vm = daemon.open(cell);
    let e1 = cladefs::ExtentId { cell: cell.id, sequence: 1 };
    let e2 = cladefs::ExtentId { cell: cell.id, sequence: 2 };
    let e3 = cladefs::ExtentId { cell: cell.id, sequence: 3 };
    let contiguous = vec![b'a'; 128 << 10];
    vm.write(e1, 0, &[cladefs::VolatileSlice::from(&contiguous[..])]).unwrap();
    // Interleave writes to e2 and e3 before committing so e2 is split across non-contiguous pieces
    // in the open segment and must be copied when sealed.
    let half = pattern(51);
    vm.write(e2, 0, &[cladefs::VolatileSlice::from(&half[..])]).unwrap();
    vm.write(e3, 0, &[cladefs::VolatileSlice::from(&pattern(52)[..])]).unwrap();
    vm.write(e2, half.len() as u64, &[cladefs::VolatileSlice::from(&pattern(53)[..])]).unwrap();
    vm.commit(Some(b"metrics")).unwrap();
    drop(vm);
    daemon.wait_closed(cell);
    daemon.sync(cell).unwrap();

    let after = daemon.inner.metrics();
    assert_eq!(parse_sample(&after, "cladefsd_upload_puts_in_flight"), 0.0);
    let put_count = parse_sample(&after, "cladefsd_upload_put_duration_seconds_count");
    assert!(put_count >= 1.0, "expected >= 1 completed upload PUT, got {put_count}");
    assert_eq!(parse_sample(&after, "cladefsd_upload_put_duration_seconds_bucket{le=\"+Inf\"}"), put_count);
    assert_eq!(parse_sample(&after, "cladefsd_upload_put_bytes_count"), put_count);
    assert_eq!(parse_sample(&after, "cladefsd_upload_put_bytes_bucket{le=\"+Inf\"}"), put_count);
    assert!(parse_sample(&after, "cladefsd_upload_put_bytes_sum") > 0.0);

    let framing_count = parse_sample(&after, "cladefsd_segment_framing_duration_seconds_count");
    assert!(framing_count >= 1.0, "expected >= 1 framed segment, got {framing_count}");
    assert_eq!(
        parse_sample(&after, "cladefsd_segment_framings_total{mode=\"in_place\"}")
            + parse_sample(&after, "cladefsd_segment_framings_total{mode=\"copy\"}"),
        framing_count
    );
    assert!(
        parse_sample(&after, "cladefsd_segment_framing_bytes_total{mode=\"in_place\"}")
            + parse_sample(&after, "cladefsd_segment_framing_bytes_total{mode=\"copy\"}")
            > 0.0
    );

    assert!(
        parse_sample(&after, "cladefsd_commit_sealed_extents_total{kind=\"new\"}") >= 2.0,
        "expected contiguous extents e1 and e3 sealed as new"
    );
    assert!(
        parse_sample(&after, "cladefsd_commit_sealed_bytes_total{kind=\"new\"}")
            >= (contiguous.len() + 64 * 1024) as f64
    );
    assert!(
        parse_sample(&after, "cladefsd_commit_sealed_extents_total{kind=\"copied\"}") >= 1.0,
        "expected fragmented extent e2 sealed as copied"
    );
    assert!(
        parse_sample(&after, "cladefsd_commit_sealed_bytes_total{kind=\"copied\"}")
            >= (2 * half.len()) as f64
    );
    assert!(parse_sample(&after, "cladefsd_upload_lag_wait_seconds_total") >= 0.0);
    assert!(parse_sample(&after, "cladefsd_upload_budget_wait_seconds_total") >= 0.0);
}
