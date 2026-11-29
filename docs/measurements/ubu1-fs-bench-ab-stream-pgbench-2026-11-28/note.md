# doc-4 over vsock against the queues, with pgbench (board 14663), 2026-11-28

One build, `8bb9bff08` (branch `vsock-doc4-r2`: the submitter sends its own request and the
serving thread writes its own reply), its sides told apart by `CLADEFS_EXTENT_STREAM=1` alone;
`scripts/bench-ab-host.sh`, `CLADEFS_BENCH_GROUPS=io,metadata,build,pgbench`, 3 rounds of 2
iterations, interleaved, `hotbed run --bench` on ubu1. Run abstream4.

| Case | pgbench tps | create-fsync ops/s | fsync-append IOPS |
|---|---|---|---|
| fxfs-guest | 2,039 → 1,720, 1.19× | 2,730 → 2,157, 1.27× | 2,858 → 2,389, 1.20× |
| fxfs-guest-dax | 1,858 → 1,699, 1.09× | 2,656 → 2,281, 1.16× | 2,627 → 2,316, 1.13× |
| fxfs-guest-dax-unsafe | 2,044 → 1,680, 1.22× (real) | 2,838 → 2,339, 1.21× (real) | 3,057 → 2,019, 1.51× |

(queues → stream; >1× the stream slower.) Everything else within drift, pgbench's init too. The
first A/B (ubu1-fs-bench-ab-stream-2026-11-28) had the fsyncs 1.29-1.44× slower: the two wakeups
gone took a third of the gap. What is left is the guest's receiver waking its caller, which sleeps
where the queues' caller polls. The user accepted this (2026-11-28).
