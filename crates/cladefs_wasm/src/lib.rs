// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Pure-Rust WebAssembly browser client and Cloudflare Worker gateway library for `cladefs`
//! (board 15939).
//!
//! Enables browser `unkernel` Wasm Linux VMs to read and write real `cladefs` `Kind::Disk` and
//! `Kind::Memory` cells directly (exact same `extent_frame` v3, `bucket layout` v37, `block
//! device` v2/v3, AES-256-GCM/XTS/KW encryption, and read-evidence formats as Linux `cladefsd`),
//! enabling seamless browser <-> Linux Hotbed/KVM handoff.

// Every unsafe block says why it is sound, other threads included (TASK-444.4).
#![deny(clippy::undocumented_unsafe_blocks)]

pub mod cache;
pub mod client;
pub mod device;
pub mod gateway;
pub mod kms;

#[cfg(target_family = "wasm")]
mod wasm_api;

pub use cache::{MemoryPartCache, PartCache};
pub use client::{
    CellInfo, CladefsCell, KernelSnapshotInfo, KernelSnapshotLoad, VersionInfo,
    decode_kernel_snapshot_header,
};
pub use device::{BatchRangeRequest, BucketExtentDevice, PrefetchItem, PrefetchPlan};
pub use gateway::{
    ByteSpan, CheckpointScope, ForkOriginCheck, GatewayBucketKms, HeadSummary, HeadTransition,
    KekHeadCheck, KeyClassification, LiveObjectScope, MaterializedCheckpoint, VersionSummary,
    classify_key, inspect_authenticated_checkpoint_scope, inspect_head,
    materialize_shared_checkpoint, validate_head_transition, verify_head_kek,
};
pub use kms::KmsBridge;
