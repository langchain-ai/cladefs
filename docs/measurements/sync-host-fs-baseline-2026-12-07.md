# Synchronous `host_fs` Performance & Allocation Baseline (2026-12-07)

Baseline measurements on `ubu1` (`hotbed run --bench`, isolated CPUs `4-7,12-15`, `/dev/vext0` `xfs` mounted at `/` covering both `/tmp` and `/work`; `--config=release` Bazel builds for native benches, `--config=sim-madsim` for MadSim) taken prior to evaluating naive `tokio::fs` / async filesystem replacements for `host_fs`.

## 1. Evaluation of Existing Benchmarks vs Gaps

| Benchmark | Target | Affected by `tokio::fs`? | What it covers |
|---|---|---|---|
| `cell-bench` (`durable`, `burst`, `writes`, `close-now`, `framing`, `segments`) | `//crates/cladefs-examples:cell-bench` | **High** (`segments` uses `MemDir`, affected only if `Dir`/`File` traits box futures) | `LocalCell` flushes, segment writes/reads, framing, concurrent write+close tail latency |
| `cladefsd-mapbench` | `//crates/cladefs-examples:cladefsd-mapbench` | **High** | Real `cladefsd` Unix-socket `WRITE`/`READ`/`COMMIT`/`FREE`, CoW `fsyncs`, evicted page-in `faults` |
| `pagein-bench` | `//crates/cladefs-examples:pagein-bench` | **High** | Cold 1 MiB part page-in wall µs + CPU µs (`getrusage`) from `HostDir` |
| `fork-bench` | `//crates/cladefs-examples:fork-bench` | **High** | 50 encrypted cell forks + 10 first opens (metadata-heavy `create_dir`/`write`/`rename`/`sync_dir`) |
| `sqlite-bench` | `//crates/sqlite_cladefs:sqlite-bench` | **High** | End-to-end SQLite (`commit`, `bulk`, `update`, `batch`, `read`, `scan`) on `extents`, `daemon`, `daemon-mmap` |
| `scripts/bench.sh` / `scripts/perf-gate-host.sh` | KVM guest E2E | **High** (heavy) | Full Firecracker guest `pgbench` + `test_fs_bench` (confirmation gate) |
| `frame-bench`, `versions-pass-bench`, `span-bench`, `fork_profile`, `latency_budget` | various | **No / masked** | Pure in-memory crypto/GC/tracing, or masked by simulated S3/GCS cloud RTT |

### Gaps Filled by New Benchmarks
- **[`fs-bench`](../../crates/cladefs-examples/examples/fs-bench.rs)** (`//crates/cladefs-examples:fs-bench`, native-only):
  - Isolates raw `host_fs` I/O (`raw-io`: 4 KiB/64 KiB/1 MiB single-threaded strided/random buffered `read_at`/`write_at`, 16-task concurrent buffered `read_at`, 4 KiB/64 KiB `O_DIRECT` random `read_at`/`write_at` via `bucket_cell::direct::bypass`, and buffered `write_at` + `sync_data`) and metadata (`raw-meta`: `exists`, `read_dir`, atomic durable replace).
  - Covers the three previously unbenchmarked `host_fs`-heavy production subsystems: `bucket_cell::cache::Cache` (52 sites), `cladefs::ephemeral_host::Host` (33 sites), and in-process `cladefsd` CAS (`cas::store`, 29 sites), plus `LocalCell<HostDir>` with exact heap allocation accounting.
  - Reports aggregate throughput (`ops/s`), per-request wall latency (`mean`/`p50`/`p99` computed from individual operation timings), CPU µs/op (`getrusage`), and process-wide heap allocation deltas (`allocs/op`, `bytes/op`, `peak KiB` of logical live bytes) via `cladefs_core::heap::Bounded`.
- **[`madsim_perf_baseline`](../../crates/cladefs/tests/madsim/bench.rs)** (`//crates/cladefs:madsim_test`, `--ignored --exact bench::madsim_perf_baseline`):
  - Measures deterministic multi-daemon MadSim runs (5 seeds × 4 profiles: `plain`, `peers_cache`, `bases`, `ephemeral`) for wall ms, CPU ms, simulated `host_fs` primitive-call counts (`r/w/sync/meta` via `host_fs::op_counts()`), heap allocations/seed, MiB allocated/seed, and peak live MiB, releasing each seed's simulated disks (`host_fs::clear_thread_state()`) between runs.

---

## 2. Baseline Measurements (`ubu1`, `hotbed run --bench`)

### 2.1 `fs-bench` (`tlvbg2x7qs` for `raw-io`, `okrqwjl7ov` for remaining suites; `CLADEFS_BENCH_DIR=/work/fs-bench-*` on `/dev/vext0` `xfs`)

| case | ops | ops/s | mean µs | p50 µs | p99 µs | cpu µs | allocs/op | bytes/op | peak KiB |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `raw-io/read-4k-rand-buf` | 4000 | 358509 | 2.7 | 2.9 | 4.4 | 2.8 | 0.00 | 0.0 | 0.0 |
| `raw-io/write-4k-rand-buf` | 4000 | 787992 | 1.2 | 1.2 | 1.6 | 1.3 | 0.00 | 0.0 | 0.0 |
| `raw-io/read-64k-rand-buf` | 1000 | 58724 | 17.0 | 21.7 | 27.7 | 17.0 | 0.00 | 0.0 | 0.0 |
| `raw-io/write-64k-rand-buf` | 1000 | 184679 | 5.4 | 5.4 | 10.1 | 5.4 | 0.00 | 0.0 | 0.0 |
| `raw-io/read-1m-rand-buf` | 200 | 29831 | 33.5 | 29.8 | 57.5 | 33.5 | 0.00 | 0.0 | 0.0 |
| `raw-io/write-1m-rand-buf` | 200 | 14480 | 69.0 | 69.1 | 98.3 | 69.1 | 0.00 | 0.0 | 0.0 |
| `raw-io/read-4k-rand-buf-16t` | 4000 | 728060 | 6.6 | 1.4 | 28.0 | 3.9 | 0.07 | 7.5 | 24.9 |
| `raw-io/read-4k-rand-direct` | 1000 | 792262 | 1.2 | 1.2 | 1.7 | 1.3 | 0.00 | 0.0 | 0.0 |
| `raw-io/write-4k-rand-direct` | 500 | 744936 | 1.3 | 1.2 | 1.7 | 1.3 | 0.00 | 0.0 | 0.0 |
| `raw-io/read-64k-rand-direct` | 500 | 215024 | 4.6 | 4.4 | 6.3 | 4.7 | 0.00 | 0.0 | 0.0 |
| `raw-io/write-4k+sync-buf` | 200 | 19399 | 51.5 | 40.3 | 167.8 | 12.4 | 0.00 | 0.0 | 0.0 |
| `raw-meta/exists` | 4000 | 900481 | 1.1 | 1.1 | 1.4 | 1.1 | 0.00 | 0.0 | 0.0 |
| `raw-meta/read-dir-64` | 1000 | 84117 | 11.9 | 11.6 | 17.4 | 11.9 | 130.00 | 1304.0 | 0.1 |
| `raw-meta/atomic-replace` | 150 | 29 | 33908.8 | 209.0 | 316246.7 | 33234.0 | 0.00 | 0.0 | 0.0 |
| `part-cache/keep-64k` | 128 | 8 | 122077.1 | 253.5 | 716918.6 | 103828.5 | 4.34 | 893.7 | 75.5 |
| `part-cache/read-64k-seq` | 1000 | 83275 | 11.9 | 9.3 | 47.2 | 12.0 | 5.33 | 65912.0 | 64.5 |
| `part-cache/read-64k-16t` | 1024 | 272063 | 38.0 | 13.8 | 707.3 | 21.0 | 5.55 | 66951.3 | 1546.9 |
| `part-cache/keep-1m` | 32 | 38 | 26340.7 | 2299.7 | 133185.5 | 25998.2 | 4.47 | 33200.2 | 1024.0 |
| `part-cache/read-1m-seq` | 32 | 7474 | 133.6 | 82.9 | 115.5 | 133.9 | 5.25 | 1048914.0 | 1024.1 |
| `part-cache/tail-read` | 1000 | 161878 | 6.1 | 5.7 | 9.8 | 6.2 | 6.16 | 495.8 | 2.2 |
| `part-cache/evict-64k` | 128 | 36 | 27423.2 | 266.0 | 653425.9 | 21234.9 | 27.73 | 7165.5 | 93.6 |
| `ephemeral-host/lifecycle` | 80 | 335 | 2982.0 | 571.1 | 51471.8 | 1942.4 | 74.01 | 12752.2 | 8.6 |
| `local-cell/write-4k+ordered` | 500 | 79215 | 12.6 | 4.4 | 24.0 | 16.6 | 19.49 | 14148.8 | 5699.7 |
| `local-cell/write-4k+durable` | 100 | 406 | 2461.7 | 140.1 | 3532.7 | 2431.1 | 38.57 | 70543.8 | 3076.2 |
| `local-cell/read-4k` | 2000 | 593883 | 1.7 | 1.5 | 2.2 | 1.7 | 6.00 | 8984.0 | 8.5 |
| `cas-store/put-4kx16` | 50 | 216 | 4626.9 | 656.7 | 78230.2 | 4495.6 | 342.88 | 1000232.5 | 855.7 |
| `cas-store/get-4kx16` | 50 | 8067 | 123.2 | 95.8 | 443.3 | 171.6 | 192.74 | 637498.2 | 201.7 |
| `cas-store/put-64kx8` | 30 | 5 | 220906.8 | 82266.7 | 842892.2 | 219124.2 | 320.07 | 5624813.4 | 2547.9 |
| `cas-store/get-64kx8` | 30 | 2567 | 388.8 | 230.0 | 1555.3 | 526.0 | 231.47 | 3436717.6 | 1056.4 |

### 2.2 `madsim_perf_baseline` (`okrqwjl7ov`, `--config=sim-madsim`, 5 seeds)

`host_fs::op_counts()` counts simulated filesystem primitive calls against `sim::Disk` (for example, `sync_dir` counts 1 `open` meta + 1 `sync_all` sync, `write` counts 1 `create` meta + 1 `write_at` write, `data_ranges`/`try_clone`/`Flock` count in `meta`, and `read_dir` snapshots entries once in `meta`).

| profile | seeds | wall ms | cpu ms | fs ops | r / w / sync / meta | allocs/seed | MiB/seed | peak MiB | alloc/fs |
|---|---:|---:|---:|---:|---|---:|---:|---:|---:|
| `plain` | 5 | 279.6 | 66.0 | 2,575 | 143 / 124 / 234 / 2,074 | 70,801 | 19.42 | 9.78 | 27.5 |
| `peers_cache` | 5 | 49.4 | 46.5 | 3,232 | 244 / 156 / 249 / 2,582 | 91,139 | 20.80 | 8.35 | 28.2 |
| `bases` | 5 | 55.4 | 55.3 | 6,392 | 391 / 228 / 454 / 5,319 | 230,442 | 41.25 | 10.89 | 36.1 |
| `ephemeral` | 5 | 44.6 | 43.0 | 5,649 | 872 / 146 / 305 / 4,325 | 115,894 | 33.85 | 10.23 | 20.5 |

### 2.3 Existing Native Benchmarks (`baseline-qfb7` & `baseline-sqlite-mnd2`, `/tmp` on `/dev/vext0` `xfs`)

- **`cell-bench`**:
  - `durable` (100 flushes, 2 files each): `71,382.6 µs` mean, `369.3 ms` max
  - `burst 64`: writes `10,942.8 µs` mean (`706.7 ms` max); commit ordered `0.4 ms`, durable `950.1 ms`, framed `950.1 ms`
  - `writes 64`: writes `68 MiB/s`, open reads `2,197 MiB/s`, commit `905.3 ms`
  - `close-now 16`: closings `837.7 ms` mean (`1,624.3 ms` max); guest writes `110.2 µs` mean (`1,116.4 ms` max); guest commits `4.7 µs` mean (`82.2 ms` max)
  - `segments 500` (`MemDir`): commits `2.0 µs` each; opening `11.7 ms`
- **`fork-bench 50`**: fork median `2.27 ms` (p90 `58.32 ms`, max `194.22 ms`), first opening median `0.91 ms`
- **`pagein-bench 64 3`**:
  - `compressed`: `8,244 µs`/part wall (`8,259 µs` CPU), median of 3
  - `raw`: `1,931 µs`/part wall (`1,973 µs` CPU), median of 3
- **`cladefsd-mapbench 1000 32 8 all`**:
  - `write`: `106.5 µs` mean; `commit`: `7,655.0 µs` mean (`17.9 µs` store); `map`: `44.0 µs` mean; `unmap`: `38.6 µs` mean
  - `write 4 KiB`: `33.4 µs` mean; `read 4 KiB`: `32.0 µs` mean; `commit ordered`: `32.8 µs` mean (`4.6 µs` store); `free`: `29.2 µs` mean
  - `write 128 KiB`: `4,147.5 µs` mean; `read 128 KiB`: `110.8 µs` mean
  - `fsync: copy 1`: `21.3 µs` mean; `fsync: commit 1`: `44.4 µs` mean (`4.4 µs` store)
  - `faults: loads 32`: `302.4 µs` mean (`276.9 µs`/fault)
- **`sqlite-bench 1`** (cladefs configs):
  - `extents`: commit `12,658 ops/s` (p50 `65 µs`, p99 `273 µs`), bulk `785,726 ops/s`, update `1,166 ops/s` (p50 `59 µs`), read `115,895 ops/s`, scan `8.78M rows/s`
  - `daemon`: commit `1,244 ops/s` (p50 `155 µs`, p99 `584 µs`), bulk `785,910 ops/s`, update `460 ops/s` (p50 `200 µs`), read `106,902 ops/s`, scan `5.56M rows/s`
  - `daemon-mmap`: commit `3,069 ops/s` (p50 `192 µs`, p99 `590 µs`), bulk `1,042,778 ops/s`, update `2,008 ops/s` (p50 `212 µs`), read `114,045 ops/s`, scan `17.06M rows/s`

---

## 3. Key Baseline Observations for the Naive `tokio::fs` Comparison

1. **Zero-allocation baseline on hot syscalls:** Raw `host_fs` `exists` and 4–64 KiB `O_DIRECT` reads/writes run in **1.1–4.6 µs** (4–64 KiB buffered in **1.2–17.0 µs**), all with **0.00 allocs/op**. `local-cell/read-4k` is **1.5 µs p50** (6.00 allocs/op) and `part-cache/read-64k-seq` is **9.3 µs p50** (5.33 allocs/op). Naive `tokio::fs` adds a `spawn_blocking` wakeup + owned `Vec`/`PathBuf` allocation per syscall, which these cases will expose immediately.
2. **Metadata dominates MadSim `host_fs` primitive calls:** Across all 4 MadSim profiles, **77–83% of simulated `host_fs` primitive calls are metadata operations** (`2,074–5,319` meta calls per seed vs `124–228` writes and `234–454` syncs, where compound calls like `sync_dir` count as 1 `open` meta + 1 `sync_all` sync).
3. **Sync-heavy tail spikes on `/dev/vext0` (`xfs`):** On `ubu1`'s workspace VM (`/dev/vext0` `xfs`, shared by `/tmp` and `/work`), `fsync`-heavy ops (`atomic-replace`, `part-cache/keep`, `durable`, `cas-store/put`) show large p99 spikes from host DAX reclaim, so **p50**, **CPU µs**, and **deterministic `allocs/op` + `bytes/op`** are the cleanest A/B signals alongside wall mean.

## 4. Reproducing

Build binaries first (outside `--bench` so nothing compiles during measurement):

```sh
# Release native benchmarks
hotbed run --node ubu1 -- bazel build --config=release \
  //crates/cladefs-examples:fs-bench \
  //crates/cladefs-examples:cell-bench \
  //crates/cladefs-examples:fork-bench \
  //crates/cladefs-examples:pagein-bench \
  //crates/cladefs-examples:cladefsd-mapbench \
  //crates/sqlite_cladefs:sqlite-bench

# Optimized MadSim benchmark binary (built separately; keep release binaries from bazel-out/k8-opt/bin/)
hotbed run --node ubu1 -- bazel build --config=sim-madsim //crates/cladefs:madsim_test
```

Run measurements on `ubu1` inside `hotbed run --bench --no-sync --mem 3G` against `/dev/vext0` (`xfs`):

```sh
# 1. fs-bench (explicit data dir on /work, same xfs mount as /tmp)
BENCH_DIR=$(mktemp -d /work/fs-bench-XXXXXX)
CLADEFS_BENCH_DIR="$BENCH_DIR" bazel-out/k8-opt/bin/crates/cladefs-examples/fs-bench
rm -rf "$BENCH_DIR"

# 2. madsim_perf_baseline (5 seeds)
CLADEFS_MADSIM_BENCH_SEEDS=5 bazel-bin/crates/cladefs/madsim_test \
  --ignored --exact bench::madsim_perf_baseline --nocapture

# 3. Existing native benchmarks (using release bazel-out/k8-opt/bin/ binaries)
bazel-out/k8-opt/bin/crates/cladefs-examples/cell-bench durable
bazel-out/k8-opt/bin/crates/cladefs-examples/cell-bench burst 64
bazel-out/k8-opt/bin/crates/cladefs-examples/cell-bench writes 64
bazel-out/k8-opt/bin/crates/cladefs-examples/cell-bench close-now 16
bazel-out/k8-opt/bin/crates/cladefs-examples/cell-bench segments 500
bazel-out/k8-opt/bin/crates/cladefs-examples/fork-bench 50
bazel-out/k8-opt/bin/crates/cladefs-examples/pagein-bench 64 3
bazel-out/k8-opt/bin/crates/cladefs-examples/cladefsd-mapbench 1000 32 8 all
CLADEFS_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
  bazel-out/k8-opt/bin/crates/sqlite_cladefs/sqlite-bench 1
```
