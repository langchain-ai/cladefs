// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! TASK-43.4: tenants granted VM sockets of their own through the control API. A connection's
//! tenant is the socket it came in on: its VM process opens cells of its own tenant alone. A
//! revoked tenant's socket takes no more connections. A tenant's socket works bind-mounted into a
//! jail, as the host's VM manager mounts it. TASK-154: a tenant reaches of the bucket what its
//! cells hold. TASK-155: the daemon's own socket is its user's alone, mounted or not.

#![cfg(target_os = "linux")]

mod common;

use cladefs::{CellClient, CellId, Errno};
use common::daemon::{CAPACITY, Daemon, failure, write};
use common::pattern;
use std::path::Path;
use tonic::Code;

/// Each tenant's VM processes open cells of their own tenant alone, and are refused another's or
/// raw host paths; granting again returns the socket, named by the tenant's ID; the default tenant
/// is granted nothing.
#[test]
fn tenants_name_cells_in_their_directory_alone() {
    let dir = tempfile::tempdir().unwrap();
    let mut daemon = Daemon::new(dir.path());
    let ours = daemon.grant(1, None).unwrap();
    assert_eq!(ours, dir.path().join("tenants/1.sock"));
    let theirs = daemon.grant(2, None).unwrap();

    let vm = CellClient::connect_new(&ours, 1, CAPACITY).unwrap();
    write(&vm, &pattern(1), b"acme");
    let their_vm = CellClient::connect_new(&theirs, 2, CAPACITY).unwrap();
    let their_cell = CellId { tenant: 2, id: their_vm.cell() };

    // Tenant 1's socket refuses tenant 2's cells, new cells for tenant 2, cells of the default
    // tenant's, and raw paths.
    assert_eq!(
        CellClient::connect_cell(&ours, their_cell).err().and_then(|e| e.errno()),
        Some(Errno::EACCES)
    );
    assert_eq!(
        CellClient::connect_new(&ours, 2, CAPACITY).err().and_then(|e| e.errno()),
        Some(Errno::EACCES)
    );
    let default_cell = daemon.create(CellId { tenant: 0, id: 0 }, None).unwrap();
    assert_eq!(
        CellClient::connect_cell(&ours, default_cell).err().and_then(|e| e.errno()),
        Some(Errno::EACCES)
    );
    assert_eq!(
        CellClient::connect(&ours, dir.path().join("outside"), CAPACITY)
            .err()
            .and_then(|e| e.errno()),
        Some(Errno::EINVAL)
    );

    // A VM snapshot's version to restore from, another tenant's, not shared.
    let version = their_vm.make_version().unwrap();
    let restored = CellClient::connect_forked_cell(&ours, 1, version, CAPACITY);
    assert_eq!(restored.err().and_then(|err| err.errno()), Some(Errno::EACCES));

    // Re-granting tenant 1 is idempotent; tenant 0 is refused.
    assert_eq!(daemon.grant(1, None).unwrap(), ours);
    assert_eq!(failure(daemon.grant(0, None)), (Code::InvalidArgument, Errno::EINVAL));
}

/// Board 13876: on a granted tenant's socket, `0/0` names a new cell of that tenant's, as the
/// integrator guide has it: every way a VM process makes a cell there (a disk's, a snapshot's memory
/// cell, an ephemeral memory cell, a restore's fork) makes one of the granted tenant's.
#[test]
fn tenants_name_new_cells_of_their_own_as_0_0() {
    use cladefs::memory_cell::MemoryCell;
    let dir = tempfile::tempdir().unwrap();
    let mut daemon = Daemon::new(dir.path());
    let ours = daemon.grant(0xa, None).unwrap();
    let new = Path::new("0/0");
    let size = 64 * 4096;

    let disk = CellClient::connect_new(&ours, 0, CAPACITY).unwrap();
    assert_eq!(disk.tenant(), 0xa);
    write(&disk, &pattern(1), b"acme");
    let version = disk.make_version().unwrap();
    assert_eq!(daemon.stat(CellId { tenant: 0xa, id: disk.cell() }).unwrap().tenant, 0xa);

    let memory = MemoryCell::open(&ours, new, size).unwrap();
    assert_eq!((memory.tenant(), memory.is_ephemeral()), (0xa, false));
    memory.write(0, &[7; 4096]).unwrap();
    memory.commit().unwrap();
    let memory_cell = CellId { tenant: 0xa, id: memory.cell() };
    memory.close().unwrap();
    assert_eq!(daemon.stat(memory_cell).unwrap().tenant, 0xa);

    let ephemeral = MemoryCell::open_ephemeral(&ours, new, size).unwrap();
    assert_eq!((ephemeral.tenant(), ephemeral.is_ephemeral()), (0xa, true));
    ephemeral.close().unwrap();

    let restored = CellClient::connect_forked(&ours, new, version, CAPACITY).unwrap();
    assert_eq!(restored.tenant(), 0xa);
    assert_ne!(restored.cell(), disk.cell());
    assert_eq!(restored.root().unwrap(), b"acme");
}
