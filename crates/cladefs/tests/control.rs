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
    let dir = tempfile::tempdir().unwrap();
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
        let mut paths = vec![daemon.cell_path(id)];
        while let Some(at) = paths.pop() {
            if at.is_dir() {
                paths.extend(std::fs::read_dir(&at).unwrap().map(|entry| entry.unwrap().path()));
                continue;
            }
            let bytes = std::fs::read(&at).unwrap();
            let held = bytes.windows(64).any(|window| window == &pattern(seed)[..64]);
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
