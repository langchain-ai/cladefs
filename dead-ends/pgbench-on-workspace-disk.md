# Measuring Local lag on a Hotbed workspace disk with reserved CPUs

**Tried:** 2026-12-16, board 18025, compare-nightly-p7lg, Nightly binaries at 79bd26eeff.

**Idea:** Reserve the benchmark CPUs and keep Nightly's RustFS and cell directories on the workspace disk to isolate scheduling effects.

**Result:** With no other command running, CPU steal rose from 0% to 22% in a 30 s sample. Host memory pressure reached 33% with the DAX cache at its 3.5 GiB floor. Stopped before a usable Local lag result (Hotbed board 18106).

**Why it's dead:** CPU reservations leave the workspace's own F_DISK and its host memory pressure in the path being timed. Use the perf nightly's RAM-backed XFS for the comparison.

**Reopen if:** The host can sustain the full pgbench write load on the workspace disk without reaching the DAX cache floor or losing CPU time.
