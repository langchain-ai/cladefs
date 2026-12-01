// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import type { Invariant } from "./types.ts";

// The claims that let the reader predict the code. Each is stated as the design docs and the
// code's own docs state it, and cites what enforces it and what shows it needed.

export const invariants: Invariant[] = [
  {
    id: "write-once",
    layer: "disk",
    claim:
      "An extent is written only from its first WRITE until the next COMMIT, which seals it. A " +
      "sealed extent never changes, and is freed whole.",
    why:
      "Everything above leans on this: a sealed extent can be cached once, mapped by any number " +
      "of VMs, uploaded once, and inherited by forks, with no invalidation anywhere.",
    enforcedBy: ["local_cell", "es_write", "es_commit"],
    evidence: [{ kind: "doc", id: "doc-4" }, { kind: "doc", id: "doc-7" }],
    standing: "stated",
  },
  {
    id: "host-sees-extents",
    layer: "driver",
    claim:
      "The host sees extents and block-device pages, never files. The guest's XFS owns all filesystem metadata; the " +
      "storage engine names extents by (cell, sequence).",
    why:
      "The host stays a keeper of immutable pieces: no filesystem semantics to get right twice, and " +
      "a guest's metadata is as private as its data.",
    enforcedBy: ["device_trait", "extent_id", "block_device"],
    evidence: [{ kind: "doc", id: "doc-2" }, { kind: "doc", id: "doc-4" }],
    standing: "stated",
  },
  {
    id: "sealed-only",
    layer: "daemon",
    claim:
      "A DAX window maps sealed extents or zeros, read-only. A MAP of an open extent fails EPERM; " +
      "open extents are written only by WRITE.",
    why:
      "Nothing a window maps can change, so a seal (COMMIT) changes nothing in any window. Writable " +
      "DAX broke exactly here: every fsync changed what mapped pages were.",
    enforcedBy: ["es_map", "es_commit"],
    evidence: [
      { kind: "doc", id: "doc-13", heading: "Invariants" },
      { kind: "deadEnd", file: "writable-dax.md" },
    ],
    standing: "stated",
  },
  {
    id: "three-kinds",
    layer: "daemon",
    claim:
      "A window page is one of three: a sealed extent's page, shared by every window that maps " +
      "it; zeros; or a private page, the VM's own, which no extent names. A write makes a page " +
      "private at the same window address; only the host's rebind or unmap ends it.",
    why:
      "No write moves a page, so no guest PTE changes for a write, and the host can copy on write " +
      "without the guest's page tables knowing.",
    enforcedBy: ["window_make_private", "cow", "second_stage"],
    evidence: [{ kind: "doc", id: "doc-13", heading: "Invariants" }],
    standing: "stated",
  },
  {
    id: "dirty-implies-private",
    layer: "guest",
    claim:
      "Before a written page is marked dirty in the guest disk driver, it is made private in the " +
      "VM process's memory so writes never mutate shared sealed extents.",
    why:
      "Shared sealed extents are mapped into many VMs at once; copy-on-write keeps each VM's " +
      "uncommitted writes isolated until flush.",
    enforcedBy: ["vext_disk_mark_dirty", "server_make_private"],
    evidence: [{ kind: "doc", id: "doc-13", heading: "Invariants" }],
    standing: "stated",
  },
  {
    id: "exclusive-swap-rebind",
    layer: "guest",
    claim:
      "Flushing dirty runs from the guest disk driver serializes draining and committing dirty " +
      "pages so concurrent writes are never lost across a flush boundary.",
    why:
      "A write landing during a flush must either be included in the flush or remain dirty for " +
      "the next flush.",
    enforcedBy: ["vext_disk_flush", "vext_disk_submit_bio"],
    evidence: [{ kind: "doc", id: "doc-13", heading: "Invariants" }],
    standing: "stated",
  },
  {
    id: "private-max",
    layer: "vmm",
    claim:
      "A device holds at most private_max private pages, 1 GiB unless configured, whatever the " +
      "window's size. The host refuses a write past the bound, and that VM alone stops.",
    why: "Memory for writes is bounded per VM, reserved against its tenant, without asking any other VM.",
    enforcedBy: ["vmm_private_max", "vext_disk_mark_dirty"],
    evidence: [{ kind: "doc", id: "doc-13", heading: "Invariants" }],
    standing: "stated",
  },
  {
    id: "bytes-first",
    layer: "guest",
    claim:
      "Writeback commits the block-device root naming a new extent only after the extent's bytes are " +
      "written. A crash shows a page's old data or its new, never what an extent held unwritten.",
    why: "A seal can come at any moment; it must never make garbage durable.",
    enforcedBy: ["vext_disk_flush", "es_write", "es_commit"],
    evidence: [{ kind: "doc", id: "doc-13", heading: "Invariants" }],
    standing: "stated",
  },
  {
    id: "fsync-ordered",
    layer: "daemon",
    claim:
      "An fsync returns once its commit is ordered: in cladefsd, its data in the cell directory's files. It " +
      "is local, on the host's disk, within 50 ms at the median, 1 s at most; sync, syncfs, " +
      "unmount and freeze wait for local, and with a bucket, for uploaded.",
    why:
      "doc-2's rule: a crash may lose a suffix of recent history, never a middle. fsync keeps its " +
      "ordering without a round trip to the disk.",
    enforcedBy: ["vext_disk_flush", "es_commit_ordered", "flush_behind", "es_uploaded"],
    evidence: [{ kind: "doc", id: "doc-12" }, { kind: "doc", id: "doc-2" }],
    standing: "stated",
  },
  {
    id: "one-copy",
    layer: "memory",
    claim:
      "A sealed extent's pages are cached once per host, keyed by its ID, and shared by every " +
      "open cell, window and fork that maps it.",
    why:
      "Hundreds of forks of one base cost one copy of what they share: each VM pays only for what " +
      "it alone reaches, and for its private pages.",
    enforcedBy: ["extent_cache", "cache_cached", "cached_extent"],
    evidence: [{ kind: "doc", id: "doc-2" }, { kind: "doc", id: "doc-13" }],
    standing: "stated",
  },
  {
    id: "fork-inherits",
    layer: "bucket",
    claim:
      "An extent's ID is minted once, by its cell's writer. A fork is a new cell that " +
      "inherits its parent's extents as of an uploaded commit, without copying them.",
    why: "IDs never collide across writers or forks, so nothing inherited ever needs renaming or copying.",
    enforcedBy: ["extent_id", "es_fork", "origin", "fork_head"],
    evidence: [
      { kind: "doc", id: "doc-7" },
      { kind: "mutation", spec: "bucket", name: "NoEpochSequences" },
    ],
    standing: "checked",
  },
  {
    id: "one-writer",
    layer: "bucket",
    claim:
      "A cell has one writer, holding its head. A commit is the cell's once the writer swaps " +
      "the head to name its segment, on the condition that the head is still the one it wrote; " +
      "a new writer swaps the head to the next epoch, after which the old writer's swaps fail, " +
      "and what it writes, at keys naming its own epoch, no head names.",
    why: "A host that lost the cell but still runs can't corrupt it: its writes land at keys no reader goes by, and object storage's conditional write of the head does the fencing.",
    enforcedBy: ["upload", "acknowledge", "head_swap", "bucket"],
    evidence: [
      { kind: "doc", id: "doc-7" },
      { kind: "mutation", spec: "bucket", name: "NoHeadSwap" },
      { kind: "mutation", spec: "bucket", name: "NoEpochKeys" },
      { kind: "mutation", spec: "bucket", name: "NoTokens" },
      { kind: "mutation", spec: "bucket", name: "NoCollectorEpochs" },
    ],
    standing: "checked",
  },
];
