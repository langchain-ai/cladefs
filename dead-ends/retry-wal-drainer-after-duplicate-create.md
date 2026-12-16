# Retrying an interrupted startup upload to clear an attached WAL

**Tried:** 2026-12-16, board 18396, on the CI merge of a0404090e1 and 8080b8edb7.

**Idea:** A duplicate CreateCell cancelled the startup drainer before failing
with EEXIST. Requeue the interrupted cell and check for an actual writer
before handing off its uploads.

**Result:** In Hotbed expose-the-nxxy, the manager exhausted 80 attempts
and the final SyncCell failed with ESTALE. In verify-interrupt-3apu, even a
fresh drainer after reboot rejected the log as diverged. Seed 13 still
exceeded the 30 s deadline in wal_commits_survive_attrition.

**Why it's dead:** Retrying cannot reconcile a mismatch between the last
commit in the bucket and the local log after a failed acknowledgement.
The ownership check must still refuse a divergent log.

**Reopen if:** A rejected foreground request strands an otherwise recoverable
log and a fresh drainer uploads that same log successfully.
