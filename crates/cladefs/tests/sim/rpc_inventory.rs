// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Exhaustive inventory of every gRPC method in `cladefsd.proto` and `peer.proto`.
//!
//! Enforced in CI by `scripts/tests/test_sim_exhaustiveness.py` and audited against regressions
//! by `scripts/test-weakening.py`: every Control API and Peer API RPC must be explicitly
//! classified as either `Simulated { op }` (naming an active `sim::ops::Op` variant) or
//! `OutOfScope { reason }` (for OS/kernel/VMM-only surfaces outside MadSim per doc-24).

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RpcCoverage {
    Simulated { op: &'static str },
    OutOfScope { reason: &'static str },
}

/// Every `rpc` in `crates/cladefs_proto/proto/cladefs/cladefsd/v1/cladefsd.proto`.
pub const CLADEFSD_RPCS: &[(&str, RpcCoverage)] = &[
    ("CreateCell", RpcCoverage::Simulated { op: "CreateCell" }),
    ("ImportImage", RpcCoverage::OutOfScope { reason: "host filesystem/OCI image import tool path (covered by tests/import.rs)" }),
    ("ImportMemory", RpcCoverage::OutOfScope { reason: "host snapshot memory file import (covered by tests/memory_cell.rs)" }),
    ("ForkCell", RpcCoverage::Simulated { op: "ForkCell" }),
    ("WarmVersion", RpcCoverage::Simulated { op: "WarmVersion" }),
    ("ServeMemory", RpcCoverage::OutOfScope { reason: "Linux Firecracker Mappings memfd/userfaultfd VMM path" }),
    ("StartMemoryPostCopy", RpcCoverage::OutOfScope { reason: "Linux paused VM RAM post-copy export (covered by scenarios/post_copy.rs)" }),
    ("ServePostCopyMemory", RpcCoverage::OutOfScope { reason: "Linux paused VM RAM post-copy receiver (covered by scenarios/post_copy.rs)" }),
    ("WaitMemoryPostCopy", RpcCoverage::OutOfScope { reason: "Linux paused VM RAM post-copy wait (covered by scenarios/post_copy.rs)" }),
    ("EndMemoryPostCopy", RpcCoverage::OutOfScope { reason: "Linux paused VM RAM post-copy teardown (covered by scenarios/post_copy.rs)" }),
    ("AllowCellPreCopy", RpcCoverage::Simulated { op: "HandoverCell" }),
    ("CancelCellPreCopy", RpcCoverage::Simulated { op: "HandoverCell" }),
    ("PreCopyCellHandover", RpcCoverage::Simulated { op: "HandoverCell" }),
    ("QuiesceCellHandover", RpcCoverage::Simulated { op: "HandoverCell" }),
    ("StartCellHandover", RpcCoverage::Simulated { op: "HandoverCell" }),
    ("ReceiveCellHandover", RpcCoverage::Simulated { op: "HandoverCell" }),
    ("AbortCellHandover", RpcCoverage::Simulated { op: "HandoverCell" }),
    ("FinishVmMigration", RpcCoverage::OutOfScope { reason: "host-level VM RAM+cell migration ticket finalizer (covered by scenarios/post_copy.rs)" }),
    ("FinishHostMigration", RpcCoverage::OutOfScope { reason: "host-level migration admission close (covered by scenarios/post_copy.rs)" }),
    ("DeleteCell", RpcCoverage::Simulated { op: "DeleteCell" }),
    ("DropCell", RpcCoverage::Simulated { op: "DropCell" }),
    ("ResizeCell", RpcCoverage::Simulated { op: "ResizeCell" }),
    ("PlaceCell", RpcCoverage::Simulated { op: "PlaceCell" }),
    ("MakePublic", RpcCoverage::Simulated { op: "MakePublic" }),
    ("MakeVersion", RpcCoverage::Simulated { op: "MakeVersion" }),
    ("ListVersions", RpcCoverage::Simulated { op: "ListVersions" }),
    ("DropVersions", RpcCoverage::Simulated { op: "DropVersion" }),
    ("ShareVersion", RpcCoverage::Simulated { op: "ShareVersion" }),
    ("SyncCell", RpcCoverage::Simulated { op: "SyncCell" }),
    ("StatCell", RpcCoverage::Simulated { op: "StatCell" }),
    ("GetCellDiskUsage", RpcCoverage::Simulated { op: "StatCell" }),
    ("ListCells", RpcCoverage::Simulated { op: "InspectHost" }),
    ("GetCounters", RpcCoverage::Simulated { op: "InspectHost" }),
    ("GetStats", RpcCoverage::Simulated { op: "InspectHost" }),
    ("Grant", RpcCoverage::Simulated { op: "TenantControl" }),
    ("Revoke", RpcCoverage::Simulated { op: "TenantControl" }),
    ("SetMemoryLimit", RpcCoverage::Simulated { op: "GovernorPressure" }),
    ("SetMemoryWeight", RpcCoverage::Simulated { op: "GovernorPressure" }),
    ("SetTenantInFlight", RpcCoverage::Simulated { op: "GovernorPressure" }),
    ("ShrinkMemory", RpcCoverage::Simulated { op: "GovernorPressure" }),
    ("SetDiskLimit", RpcCoverage::Simulated { op: "GovernorPressure" }),
    ("SetDiskWeight", RpcCoverage::Simulated { op: "GovernorPressure" }),
    ("GetTenantDisk", RpcCoverage::Simulated { op: "InspectHost" }),
    ("SetPeers", RpcCoverage::Simulated { op: "SetPeers" }),
    ("SetScopedPeers", RpcCoverage::Simulated { op: "SetPeers" }),
    ("ShredCell", RpcCoverage::Simulated { op: "ShredCell" }),
    ("ForgetTenantKeys", RpcCoverage::Simulated { op: "ForgetTenantKeys" }),
    ("ShredTenant", RpcCoverage::OutOfScope { reason: "destructive bucket-wide tenant KEK tombstone (covered by tests/control.rs)" }),
    ("ReloadKms", RpcCoverage::OutOfScope { reason: "host filesystem KMS key-file hot reload (covered by tests/control.rs)" }),
    ("DecommissionHost", RpcCoverage::Simulated { op: "DecommissionHost" }),
    ("ListEphemeralHosts", RpcCoverage::Simulated { op: "InspectHost" }),
    ("MigrateEphemeralCell", RpcCoverage::Simulated { op: "MigrateEphemeral" }),
    ("HandOverEphemeralCell", RpcCoverage::Simulated { op: "HandOverEphemeral" }),
    ("AbortEphemeralMigration", RpcCoverage::Simulated { op: "AbortEphemeralMigration" }),
    ("ListDisks", RpcCoverage::Simulated { op: "DiskGovernance" }),
    ("SetDiskGovernance", RpcCoverage::Simulated { op: "DiskGovernance" }),
    ("WaitEphemeralHandOver", RpcCoverage::Simulated { op: "HandOverEphemeral" }),
    ("PrepareEphemeralPromotion", RpcCoverage::Simulated { op: "PrepareEphemeralPromotion" }),
    ("PromoteEphemeralCell", RpcCoverage::Simulated { op: "PromoteEphemeral" }),
    ("AbortEphemeralPromotion", RpcCoverage::Simulated { op: "AbortEphemeralPromotion" }),
    ("Serve9p", RpcCoverage::OutOfScope { reason: "Linux unkernel 9P export helper (covered by tests/serve_9p.rs)" }),
    ("Stop9p", RpcCoverage::OutOfScope { reason: "Linux unkernel 9P export helper (covered by tests/serve_9p.rs)" }),
    ("List9pExports", RpcCoverage::OutOfScope { reason: "Linux unkernel 9P export helper (covered by tests/serve_9p.rs)" }),
    ("ServeNfs", RpcCoverage::OutOfScope { reason: "Linux unkernel knfsd export helper (covered by tests/serve_nfs.rs)" }),
    ("StopNfs", RpcCoverage::OutOfScope { reason: "Linux unkernel knfsd export helper (covered by tests/serve_nfs.rs)" }),
    ("ListNfsExports", RpcCoverage::OutOfScope { reason: "Linux unkernel knfsd export helper (covered by tests/serve_nfs.rs)" }),
    ("ServeVmCells", RpcCoverage::OutOfScope { reason: "Unix domain socket per-VM listener with OS peer PID check (covered by tests/grants.rs)" }),
    ("VerifyDiskDax", RpcCoverage::OutOfScope { reason: "Linux PAGEMAP_SCAN + process_vm_readv DAX verifier (covered by tests/fdisk_shadow_fuzz.rs)" }),
];

/// Every `rpc` in `crates/cladefs_proto/proto/cladefs/peer/v1/peer.proto`.
pub const PEER_RPCS: &[(&str, RpcCoverage)] = &[
    ("ReadCellTail", RpcCoverage::Simulated { op: "HandoverCell" }),
    ("CheckCellHandover", RpcCoverage::Simulated { op: "HandoverCell" }),
    ("ReadGuestRam", RpcCoverage::OutOfScope { reason: "Linux paused VM RAM post-copy transfer (covered by scenarios/post_copy.rs)" }),
    ("GetPart", RpcCoverage::Simulated { op: "GuestReadVerify" }),
    ("MigratePrepare", RpcCoverage::OutOfScope { reason: "legacy pre-v11 migration RPC superseded by storage v11 Transfer CAS" }),
    ("MigrateFile", RpcCoverage::OutOfScope { reason: "legacy pre-v11 migration RPC superseded by storage v11 Transfer CAS" }),
    ("MigrateHandOver", RpcCoverage::OutOfScope { reason: "legacy pre-v11 migration RPC superseded by storage v11 Transfer CAS" }),
    ("MigrateAbort", RpcCoverage::OutOfScope { reason: "legacy pre-v11 migration RPC superseded by storage v11 Transfer CAS" }),
    ("MigrateRenew", RpcCoverage::OutOfScope { reason: "legacy pre-v11 migration RPC superseded by storage v11 Transfer CAS" }),
    ("MigrateRelease", RpcCoverage::OutOfScope { reason: "legacy pre-v11 migration RPC superseded by storage v11 Transfer CAS" }),
    ("PeerIncarnation", RpcCoverage::Simulated { op: "MigrateEphemeral" }),
    ("PreCopyEphemeralHandover", RpcCoverage::Simulated { op: "MigrateEphemeral" }),
    ("CancelEphemeralPreCopy", RpcCoverage::Simulated { op: "AbortEphemeralMigration" }),
    ("ReceiveEphemeralHandover", RpcCoverage::Simulated { op: "HandOverEphemeral" }),
    ("PeerWalStream", RpcCoverage::Simulated { op: "GuestWriteCommit" }),
    ("PeerWalCheck", RpcCoverage::Simulated { op: "TakeCell" }),
    ("PeerWalFenceAndRead", RpcCoverage::Simulated { op: "TakeCell" }),
    ("PeerWalDrop", RpcCoverage::Simulated { op: "DrainHost" }),
];
