// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Board 17171. The manager holds the version IDs across a host loss.
//! A refusal during an outage alone is no evidence of isolation.

use crate::{ODDS, connect, hosts, kill_down, manager, world};
use bucket_cell::faults::Odds;
use cladefs::cladefsd::control::{errno, proto::*};
use cladefs::cladefsd::guest::Guest;
use cladefs::{CellId, Commit, Errno, ExtentId};

type Client = cladefsd_client::CladefsdClient<tonic::transport::Channel>;

#[derive(Clone, Copy)]
struct Base {
    tenant: u64,
    cell: u64,
    version: u64,
}

impl Base {
    async fn make(host: &mut Client, tenant: u64) -> Self {
        let cell = host
            .create_cell(CreateCellRequest {
                tenant,
                capacity: 64 << 20,
                kind: CellKind::Disk.into(),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner()
            .cell;
        let version = host
            .make_version(MakeVersionRequest { tenant, cell, keep_last: 0 })
            .await
            .unwrap()
            .into_inner()
            .version;
        host.sync_cell(SyncCellRequest { tenant, cell }).await.unwrap();
        Self { tenant, cell, version }
    }

    fn fork(self, target: u64) -> ForkCellRequest {
        ForkCellRequest {
            tenant: self.tenant,
            cell: self.cell,
            version: self.version,
            target_tenant: Some(target),
            ..Default::default()
        }
    }
}

#[madsim::test]
async fn tenants_keep_private_versions_across_host_loss_and_shredding() {
    let (bucket, faults) = world();
    faults.set(Odds::NONE);
    let (nodes, _roots) = hosts(2, &bucket);
    let manager = manager();
    let (public, private) = manager
        .spawn(async {
            let mut one = connect(1).await;
            let public = Base::make(&mut one, 0).await;
            let private = Base::make(&mut one, 1).await;
            let mut two = connect(2).await;
            two.set_memory_limit(SetMemoryLimitRequest { tenant: Some(1), bytes: Some(2 << 20) })
                .await
                .unwrap();
            for target in 1..=3 {
                let child = two.fork_cell(public.fork(target)).await.unwrap().into_inner();
                assert_eq!(child.tenant, target);
                two.sync_cell(SyncCellRequest { tenant: target, cell: child.cell }).await.unwrap();
            }
            (public, private)
        })
        .await
        .unwrap();

    // The manager can create a cell without a VM. Attach real granted
    // guests before setting a disk limit, so there is an allotment to fill.
    let (writer, cell) = nodes[1]
        .spawn(async move {
            let daemon = crate::current_daemon().unwrap();
            let guest = host_fs::may_block(|| Guest::connect_tenant(&daemon, 1)).unwrap();
            let other = host_fs::may_block(|| Guest::connect_tenant(&daemon, 2)).unwrap();
            let cell = guest.open_new(1, 64 << 20).await.unwrap();
            assert_eq!(other.open_cell(CellId { tenant: 1, id: cell }).await, Err(Errno::EACCES));
            other.close();
            (guest, cell)
        })
        .await
        .unwrap();
    manager
        .spawn(async move {
            let mut two = connect(2).await;
            two.set_disk_limit(SetDiskLimitRequest { tenant: Some(1), bytes: Some(0) })
                .await
                .unwrap();
            let counted = two
                .get_tenant_disk(GetTenantDiskRequest { tenant: Some(1) })
                .await
                .unwrap()
                .into_inner();
            assert_eq!(counted.limit_bytes, Some(0));
            assert_eq!(two.fork_cell(public.fork(2)).await.unwrap().into_inner().tenant, 2);
        })
        .await
        .unwrap();
    let writer = nodes[1]
        .spawn(async move {
            let extent = ExtentId { cell, sequence: 1 };
            assert_eq!(writer.write(extent, 0, &[1; 4096]).await, Err(Errno::ENOSPC));
            writer
        })
        .await
        .unwrap();
    manager
        .spawn(async {
            connect(2)
                .await
                .set_disk_limit(SetDiskLimitRequest { tenant: Some(1), bytes: None })
                .await
                .unwrap();
        })
        .await
        .unwrap();
    nodes[1]
        .spawn(async move {
            // More sealed data than this tenant's 2 MiB arena can hold.
            for sequence in 2..=4 {
                let extent = ExtentId { cell, sequence };
                writer.write(extent, 0, &vec![sequence as u8; 1 << 20]).await.unwrap();
            }
            writer.commit(Commit::Uploaded).await.unwrap();
            for sequence in [2, 3, 4, 2] {
                let extent = ExtentId { cell, sequence };
                assert_eq!(
                    writer.read(extent, 0, 1 << 20).await.unwrap(),
                    vec![sequence as u8; 1 << 20]
                );
            }
            writer.close();
        })
        .await
        .unwrap();

    faults.set(ODDS);
    let probing = manager.spawn(async move {
        let mut two = connect(2).await;
        for target in [2, 3] {
            // Failure may be a bucket error. Success is always wrong.
            assert!(two.fork_cell(private.fork(target)).await.is_err());
        }
    });
    kill_down(nodes[0].id()).await;
    probing.await.unwrap();
    faults.set(Odds::NONE);
    node_local::restart(nodes[0].id()).await;
    manager
        .spawn(async move {
            let mut one = connect(1).await;
            let mut two = connect(2).await;
            for target in [2, 3] {
                let denied = two.fork_cell(private.fork(target)).await.unwrap_err();
                assert_eq!(errno(&denied), Some(Errno::EACCES));
            }
            assert_eq!(two.fork_cell(private.fork(1)).await.unwrap().into_inner().tenant, 1);
            one.shred_tenant(ShredTenantRequest { tenant: 1 }).await.unwrap();
            two.forget_tenant_keys(ForgetTenantKeysRequest {
                tenant: 1,
                why: "tenant shredded".into(),
            })
            .await
            .unwrap();
            let denied = two.fork_cell(private.fork(1)).await.unwrap_err();
            assert_eq!(errno(&denied), Some(Errno::EACCES));
            for target in [2, 3] {
                assert_eq!(
                    two.fork_cell(public.fork(target)).await.unwrap().into_inner().tenant,
                    target
                );
            }
        })
        .await
        .unwrap();
}
