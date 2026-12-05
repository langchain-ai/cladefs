# How many XFS-DAX cells a host holds in 16 GiB (board 5581, board 15997), 2026-12-05

`cells-per-host-dax` and `cells-per-host-dax-zygote`
(`guest/tests/test_cases/src/test_cells_per_host.rs`): idle Alpine 3.22 sandboxes of 1 vCPU,
256 MiB RAM, and a 1 GiB XFS `F_DISK` DAX root (`/dev/vext0`, `dax=always`), each probing `tick`,
`/bin/echo cell`, `/bin/cat /etc/os-release`, and a 4 KiB `fsync` of `/var/cells-probe` every
second. Each VM runs in its own jailed Firecracker with a release guest kernel and
`virtio-balloon` free-page reporting, served by one governed `cladefsd` inside a 16 GiB cgroup
v2 (`memory.max = 16 GiB`).

In `cells-per-host-dax-zygote`, one zygote boots on a fork of the imported XFS base, warms its
probes, pauses, and persists both its dirty XFS-DAX disk pages and guest RAM via
`persist_memory`. Every ramp VM restores that snapshot with a forked `Mappings` memory cell and
a forked XFS-DAX root version.

## Summary (16 GiB cgroup, jailed Firecrackers, release guest kernel)

| case | host / run | VMs held | limit | per_vm MiB | vmm_pss MiB | vmm_anon MiB | daemon_anon MiB | boot/restore p99 | fsync p99 (max) |
| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `cells-per-host-dax` (cold) | `vultr-cdg-e019` (`oepcq4iuus`) | **121** | `memory` | 108.7 | 94.9 | 93.2 | 11.8 | 350 ms | 11 ms (29 ms) |
| `cells-per-host-dax` (cold) | `vultr-cdg-e019` (`4vt726mcsy`) | **120** | `memory` | 106.0 | 95.1 | 93.4 | 10.1 | 270 ms | 0 ms (0 ms) |
| `cells-per-host-dax` (cold, zram VM reclaim active) | `ubu1` (`sa4b5pzn4w`, 18 GiB VM + 9 GiB swap) | **175+** (passed in 654 s) | `memory` | 70.2 (at 175) | 59.2 | 57.4 | 8.4 | 720 ms | 28 ms (50 ms) |
| `cells-per-host-dax-zygote` | `vultr-cdg-e019` (`oepcq4iuus`, pre-board-15997) | 769 (hung at 797) | board 15997 deadlock | 12.1 | 5.5 | 3.8 | 4.2 | 96 ms | 0 ms (8 ms) |
| `cells-per-host-dax-zygote` | `vultr-cdg-e019` (`4vt726mcsy`, with board 15997 fix) | **993** (1,003 hit `ENOMEM`) | `full` (`ENOMEM` at `cell-1003`) | **12.4** | **5.8** | **4.1** | **4.1** | **124 ms** | **0 ms (6 ms)** |

Compared against the 2026-11-22 Fxfs baseline on `ubu1`
([ubu1-cells-per-host-dax-2026-11-22.md](ubu1-cells-per-host-dax-2026-11-22.md),
[ubu1-cells-per-host-dax-zygote-2026-11-22.md](ubu1-cells-per-host-dax-zygote-2026-11-22.md)):

- **Zygote density doubled (497 -> 993+ held in 16 GiB, 0 bytes swap)** while **restore p99
  dropped 560x** (`70,000 ms` at 497 VMs on Fxfs -> `124 ms` at 993 VMs on XFS-DAX + `Mappings`),
  **VMM PSS dropped 52%** (`12.1 -> 5.8 MiB/VM`), and **fsync p99 stayed `0 ms` (max `6 ms`)**
  across 993 concurrent VMs fsyncing every second (`tick`/`echo`/`cat` p99 all `0 ms`).
- **Cold-boot density without VM reclaim (`vultr-cdg-e019`, 0 swap) is 120–121 VMs** (vs 184 on
  Fxfs) because `guest_memmap_mib` is `10.0 MiB` (vs `0.2 MiB`), `vmm_anon_mib` is `93.4 MiB`
  (vs `71.4 MiB`), and `daemon_anon_mib` is `10.1 MiB/VM` (vs `2.1 MiB/VM`). On `ubu1` where host
  RAM (18 GiB) matched the 16 GiB cgroup and `cladefsd`'s MGLRU VM cgroup reclaim ran actively
  (`vm_reclaim_mib = 6,809 MiB` reclaimed to zram swap, `daemon_swap_mib = 0.0`), `vmm_anon_mib`
  dropped to `57.4 MiB/VM` and cold-boot density climbed past 175 VMs.

## Per-VM memory breakdown at high N (`vultr-cdg-e019`, `4vt726mcsy`, MiB per VM)

| component | cold (`cells-per-host-dax`, 120 VMs) | zygote (`cells-per-host-dax-zygote`, 993 VMs) |
| --- | ---: | ---: |
| `guest_reserved_mib` | 35.6 | 35.6 |
| `guest_used_mib` (slab / stack / pt / cached / memmap) | 38.3 (10.7 / 1.0 / 0.5 / 0.0 / 10.0) | 38.5 (10.7 / 1.0 / 0.5 / 0.0 / 10.0) |
| `vmm_pss_mib` | 95.1 | **5.8** |
| `vmm_anon_mib` (private guest + VMM RAM) | 93.4 | **4.1** |
| `vmm_shmem_mib` (shared zygote/DAX share) | 0.0 | **0.1** |
| `vmm_pt_mib` / `kvm_pt_mib` | 0.3 / 0.1 | 0.3 / 0.2 |
| `daemon_anon_mib` (`cladefsd` PSS anon / VMs) | 10.1 | **4.1** |
| `daemon_cache_mib` (`cladefsd_memory_bytes` / VMs) | 0.1 | 0.1 |
| **Total `per_vm_mib` (governor room consumed / VMs)** | **106.0** | **12.4** |

## Scaling findings discovered by the ramp

1. **Fixed: `bucket_cell::local::Local::locked_write` blocking-pool deadlock at 797 VMs
   (board 15997).** In run `oepcq4iuus`, `cells-per-host-dax-zygote` climbed cleanly to 769 VMs
   in 6 minutes (`boot_p99 = 96 ms`, `0 ms` probe p99s), then hung permanently on `cell-797`.
   Live `gdb` backtraces of `cladefsd` showed all 64 `cladefs bucket` Tokio blocking threads
   (`max_blocking_threads = FLUSH_TURNS = 64`) holding `.cladefs-lock.*` `flock`s and parked in
   `futures::executor::block_on` inside `Local::locked_write`, waiting for
   `object_store::local::LocalFileSystem`'s nested `tokio::task::spawn_blocking` closures that
   could never be scheduled. Dispatching the inner `LocalFileSystem` I/O onto a plain OS worker
   pool with no Tokio runtime context eliminates the nested `spawn_blocking`; after the fix,
   run `4vt726mcsy` sailed straight past 797 VMs to 993–1,003 VMs.
2. **Post-`ENOMEM` `/metrics` latency at 1,003 VMs.** In run `4vt726mcsy` (`CLADEFS_CELLS_MAX=1500`,
   `vm.max_map_count=1048576`), step 32 held 993 VMs cleanly (`room_mib = 346 MiB`, `0` swap),
   and step 33 added 10 more VMs to 1,003 before `cell-1003` hit `ENOMEM` (`Limit::Full`). Once
   the 16 GiB cgroup was pinned at 100% `memory.max`, the subsequent `GET /metrics` scrape timed
   out at 10 s (`EAGAIN`).
3. **Largest remaining per-VM memory levers:**
   - **Zygote (`12.4 MiB/VM`):** `cladefsd` itself accounts for `4.1 MiB/VM` (`4.1 GiB` at 993
     VMs, 33% of total RAM, with 2 threads and ~90 FDs per VM), and VMM private anon is
     `4.1 MiB/VM`.
   - **Cold boot (`106.0 MiB/VM`):** `guest_memmap_mib` is `10.0 MiB` (1 GiB DAX pmem struct
     pages), plus ~`19.5 MiB` of touched-then-freed guest boot RAM (`vmm_anon 93.4` vs
     `reserved + used 73.9`), plus `daemon_anon 10.1 MiB/VM`.

## Floors (`scripts/cells-per-host.py`)

- `cells-per-host-dax`: **105** (below `120–121` without VM reclaim; ~13% margin).
- `cells-per-host-dax-zygote`: **850** (below `993` held in 16 GiB; ~14% margin).
