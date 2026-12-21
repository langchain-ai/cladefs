# Guest kernel patch series

Patches applied on top of the pinned Amazon Linux 6.18 kernel release
(`scripts/lib/guest-kernel-release.sh`) when building the cladefs guest kernel.

The apply order is duplicated in two places and checked against this table by
`scripts/tests/test_build_guest_kernel.py`:

- `scripts/build-guest-kernel.sh` (native / hotbed kernel builds)
- `tools/bazel/guest_kernel.bzl` (Bazel kernel target)

## Origins

- **`project`** — cladefs-specific kernel subsystems (`virtio_extent`).
- **`cladefs-generic`** — generic Linux kernel fixes written by cladefs; not yet upstream.
- **`upstream`** — backports of commits already in mainline Linux (and/or 6.18 stable), carried only until the pinned Amazon Linux release includes them.

## Series

| Patch | Origin | Upstream / Tracking | Summary |
|---|---|---|---|
| `0003-virtio-extent.patch` | `project` | doc-4 | Wires in `drivers/virtio_extent` and `include/linux/virtio_extent.h` (cladefs extent-store virtio device). |
| `0011-dax-a-folio-put-for-good-keeps-no-share-count.patch` | `cladefs-generic` | TASK-152; upstream 7.1 `59eb73b98ae0` / `3fc3ebf40b5c` (not in 6.18) | Clears `folio->share = 0` before the order-0 early return in `dax_folio_put` (functionally identical to upstream `dax_folio_reset_order()` without the 7.1 `fsdev` refactor). Drop once base kernel >= 7.1 or backported to 6.18. |
| `0014-fs-rotate-inodes-whose-page-cache-could-not-be-dropped.patch` | `upstream` | mainline `8ee09f597763`, 6.18.64 `c61b2125a21e` (board 13582) | Rotates inodes whose page cache could not be dropped during `inode_lru_isolate` (rebased onto AL 6.18.62). Drop once AL 6.18 >= 6.18.64. |
| `0015-fs-dont-lose-inodes-another-lru-walker-is-isolating.patch` | `upstream` | mainline `8dc4116041e2`, 6.18.64 `dd6dafb38185` (board 13582) | Skips inodes with `I_LRU_ISOLATING` during LRU walks instead of removing them from the LRU. Drop once AL 6.18 >= 6.18.64. |
| `0016-dax-ops-flush-hook.patch` | `cladefs-generic` | F_DISK dirty tracking | Adds optional `dax_operations->flush` hook invoked by `dax_flush()` and `dax_copy_from_iter()`, and flushes copy-around/unshare destinations in `fs/dax.c`. |
| `0017-dax-flush-dirty-entries-before-layout-break-delete.patch` | `cladefs-generic` | board 17386 | Flushes dirty DAX entries before `dax_delete_mapping_range()` in `dax_break_layout()` and `dax_break_layout_final()` so `fallocate`/`ftruncate`/eviction never drop `dax_flush()` dirty tracking for `MAP_SHARED` writes. |
| `0018-dax-downgrade-pmd-entry-on-pte-cow-write-fault.patch` | `cladefs-generic` | v6 1/3, not yet public (from `dc802643f13e` on v7.4-rc5) | Splits a locked real PMD entry in place (`xas_try_split()`) to a locked order-0 `DAX_EMPTY` before a PTE CoW write fault inserts its entry, so siblings and `nrpages` stay right. Drop once upstream and in the base kernel. |
| `0019-dax-revert-cow-entry-on-fault-failure.patch` | `cladefs-generic` | v6 2/3, not yet public (from `9228e2cc5698` on v7.4-rc5) | Reverts a CoW entry to locked `DAX_EMPTY` when the fault fails after `dax_insert_entry()`, advances the PMD iterator only on `!(ret & VM_FAULT_ERROR)`, hardens `dax_insert_pfn_mkwrite()`. 6.18: `iomap_iter_advance()` takes `&length`. |
| `0020-dax-do-not-replace-existing-shared-entry-on-read-faults.patch` | `cladefs-generic` | v6 3/3, not yet public (from `c93c18bb0788` on v7.4-rc5) | Leaves an existing shared entry and other mappings intact on read faults when it covers iomap's PFN (`dax_entry_covers_pfn()`); replaces (downgrading a PMD) a stale one. TASK-152: reads of shared blocks no longer ping-pong. Needs 0018 and 0019. |
| `0021-mm-page-reporting-let-nr-page-orders-pause-reporting.patch` | `cladefs-generic` | board 18689; not yet sent (`Fixes: aebb02ce8b36`) | Lets `page_reporting_order` be `NR_PAGE_ORDERS` again, as kernel-parameters.txt documents, which pauses free page reporting, and starts a pass when the order is lowered, so a guest booted paused reports its free memory only when the host has it lower the order (an idle VM). Drop once upstream and in the base kernel. |
| `0022-dax-wait-for-folio-idle-before-disassociating.patch` | `cladefs-generic` | board 19256; not yet sent (`Fixes: 38607c62b34b`) | Serializes `folio->mapping`/`folio->share` across reflinked mappings with `dax_folio_locks[]` and atomically checks via `dax_try_disassociate_entry()` before `dax_downgrade_pmd_entry()` or `dax_insert_entry()` disassociates a folio; if live references remain (deferred `mmu_gather` put or GUP pin), aborts iomap, drops DAX/XFS/`mmap_lock` locks, waits interruptibly/killably on `&folio->page`, and returns `VM_FAULT_RETRY` (including via `wp_pfn_shared()`). Drop once upstream and in the base kernel. |

### 0018-0020 and `F_DISK` dirty tracking

0018 and 0019 clear an entry's dirty marks without `dax_flush()` when a page of it carries
`PageHWPoison`, when the device is dead, or when copy-around failed with `-EIO` (a short
`copy_mc_to_kernel()`), recording `-EIO` on the mapping instead. With 0016's `->flush` hook
that would drop the range from `F_DISK`'s dirty tracking, healthy pages included, as 0017's
case did. None of them fires in cladefs's guest: `CONFIG_MEMORY_FAILURE` is off on both
architectures, so no page carries `PageHWPoison`, and a short `copy_mc_to_kernel()` needs a
machine check in the guest, which Firecracker never injects; a dead device has no disk left to
track. Turning `MEMORY_FAILURE` on, or a VMM that forwards memory errors, makes them reachable:
then record the range through the hook where the arch writeback is skipped.

`dax-disk-xfs-cow` (`guest/tests/test_cases/src/test_dax_disk_cow.rs`) runs the series' own test
program on `/dev/vext0`: all its cases on the release kernel but for fault injection; on the debug
kernel, fault injection (failslab, fail_page_alloc) and, remounted under XFS_DEBUG's
`always_cow`, the dirty-entry cases (`--dirty-pmd`), every case required to run. A second VM
checks, from the host's copy, every file the cases keep (`--keep`, `--check-kept`): their last
round's, racing and fault-injection cases' included.

## Maintaining this series

When adding, removing, or reordering a patch:

1. Update the `commit` list in `scripts/build-guest-kernel.sh`.
2. Update the patch loop in `tools/bazel/guest_kernel.bzl`.
3. Update the **Series** table above (including the upstream commit and drop condition for `upstream` backports).
4. Run `python3 -m unittest discover -s scripts/tests -p test_build_guest_kernel.py` to verify all lists match.
