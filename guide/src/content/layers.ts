// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import type { Layer } from "./types.ts";

export const layers: Layer[] = [
  {
    id: "guest",
    name: "Guest kernel",
    what: "Linux, mounting XFS over the DAX virtio-extent block device",
    role:
      "Each VM's own Linux kernel runs XFS on top of /dev/vext0, a DAX-capable block device " +
      "exposed by virtio_extent (VIRTIO_EXTENT_F_DISK). XFS owns all filesystem metadata while " +
      "reads fault directly from host-shared sealed extents and writes copy-on-write into private " +
      "pages until flushed.",
    dirs: ["guest/linux/drivers/virtio_extent", "crates/block_device"],
    anchors: ["vext_disk_add", "vext_disk_submit_bio", "vext_disk_flush", "vext_disk_mark_dirty", "block_device"],
    docs: ["doc-2", "doc-13"],
    provenance: "cladefs's own: the guest virtio_extent driver and host BlockDevice.",
  },
  {
    id: "driver",
    name: "virtio-extent driver",
    what: "the guest's device: DAX block device backed by extents",
    role:
      "virtio_extent exposes a DAX block device (/dev/vext0) whose window maps the disk's address " +
      "space straight into guest physical memory. Reads fault on host-shared extents; writes dirty " +
      "pages and flush them through COMMIT and DISCARD requests on per-CPU virtqueues.",
    dirs: ["guest/linux/drivers/virtio_extent", "crates/storage_device"],
    anchors: ["virtio_submit", "vext_disk_add", "device_trait", "extent_id"],
    docs: ["doc-4"],
    provenance: "cladefs's own, against Fuchsia's storage_device::Device trait, which cladefs extended with extents.",
  },
  {
    id: "vmm",
    name: "Firecracker",
    what: "one VM process: the device's queues, forwarded",
    role:
      "cladefs's Firecracker fork serves the device's queues by forwarding each request to the " +
      "daemon over a Unix socket. It maps the daemon's physical memory (memfds) into the memory " +
      "KVM follows for the window, and reports the guest's faults there to the daemon through " +
      "userfaultfd.",
    dirs: ["crates/virtio_extent", "vendor/firecracker/src/vmm/src/devices/virtio/extent", "crates/cladefs_core/src/dax/uffd.rs"],
    anchors: ["vmm_handle", "vmm_window", "cell_client", "uffd_serve", "vmm_private_max"],
    docs: ["doc-4"],
    provenance: "Firecracker is upstream's, at v1.18.0; the extent device is cladefs's: crates/virtio_extent, which libmachine shares, and its adapter in the fork semistrict/firecracker.",
  },
  {
    id: "daemon",
    name: "cladefsd",
    what: "one daemon per host: every VM's cell and window",
    role:
      "One process serves the cells of a host's hundreds of VMs, so each sealed extent is " +
      "one copy in memory, shared by every VM that maps it. It keeps each VM's window (its page " +
      "tables, mappings and private pages) and makes commits local behind the guest.",
    dirs: ["crates/cladefsd/src", "crates/cladefs_core/src/open_cell.rs", "crates/cladefs_core/src/dax.rs"],
    anchors: ["server_serve", "open_cell", "es_commit_ordered", "flush_behind", "es_map", "dax_window", "dax_fault", "cow"],
    docs: ["doc-2", "doc-13"],
    provenance: "cladefs's own.",
  },
  {
    id: "memory",
    name: "Physical memory",
    what: "the daemon's pages: arenas of shared memory",
    role:
      "The extent cache's parts are physical memory of the daemon's own: arenas, each a memfd a " +
      "VM process maps pages of, in 1 MiB part slabs the daemon reads and writes by offset. Arenas " +
      "may be capped, ask for relief (evicting cached extents) when starved, and keep a freed slab " +
      "in quarantine until the VM processes it was staged to unmap it.",
    dirs: ["crates/cladefs_core/src/slabs.rs", "crates/cladefs_core/src/cache.rs", "crates/cladefs_core/src/pages.rs"],
    anchors: ["extent_cache", "cache_cached", "cached_extent", "evict", "relieve", "arena"],
    docs: ["doc-13"],
    provenance: "cladefs's own: part slabs (doc-26), in place of the Zircon kernel port's PMM.",
  },
  {
    id: "disk",
    name: "Local extent store",
    what: "the bucket's write-ahead log and cache, on local disk",
    role:
      "Each cell's extents on the host's disk: open extents written raw, sealed ones framed into " +
      "zstd-compressed segments at commits. Since doc-14 it is the bucket's WAL and cache, one " +
      "storage engine: what is local here and not yet uploaded is the only state the bucket lacks.",
    dirs: ["crates/local_cell", "crates/extent_frame"],
    anchors: ["local_cell", "local_commit", "fork_head", "es_write", "es_uploaded"],
    docs: ["doc-14", "doc-7"],
    provenance: "cladefs's own.",
  },
  {
    id: "bucket",
    name: "Object storage",
    what: "cells in S3 or GCS",
    role:
      "A cell in a bucket is segments whose footers say what each commit did, " +
      "with checkpoints of its index. One writer holds a cell's head, which names its segments " +
      "and newest checkpoint, every key written once; forks record where they were made and " +
      "inherit without copying; the collector alone deletes.",
    dirs: ["crates/bucket_cell"],
    anchors: ["upload", "acknowledge", "head_swap", "bucket", "origin", "fetcher", "es_fork"],
    docs: ["doc-7", "doc-14"],
    provenance: "cladefs's own.",
  },
];
