# Free page reporting left on all the time, or slowed down instead of paused

**Tried:** guest tests and machined's `balloon` turn on Firecracker's virtio-balloon
`free_page_reporting` for good (board 5649, the user's call then: on by default); hotbed's
workers set `balloon: true`. Given up 2026-12-17, board 18689.
**Idea:** the guest reports the memory it frees and the VMM discards it, so an idle sandbox gives
back what its last build took, with no host-side policy at all.
**Result:** never measured in cladefs (no run in `profiles/`). LangSmith measured its cost on
Firecracker: about 2 s after a free the guest reports the blocks, and its next touch of each 4 KiB
page faults on the host, about 22 µs against about 2 µs for a fault the guest takes alone. On
16 GiB guests, touching 6 GiB took 38–40 s with reporting on and 4–7 s with it off; a larger
`page_reporting_order` (10) didn't help. They paused it with `page_reporting_order=11` on 6.1 and
turned it on only for idle VMs or hosts short of memory, until 6.18 refused any order above 10
(upstream aebb02ce8b36, v6.2) and they moved to free page hinting, whose rounds they then mostly
removed, as a round can lose a guest's write. Upstream's `page_reporting_delay_ms` (master,
7a39f03bc9da, 2026-08) is no pause: it only spaces passes out, each reporting all that is free
at that moment, and set high it strands the pass already queued (a plain parameter, and the
device stays `REQUESTED`, so lowering it again does nothing for that long).
**Why it's dead:** always on, reporting charges every reuse of freed memory a host fault, and a
builder reuses all the time; what it returns is only worth that cost while the VM is idle, which
the guest can't know and the host can.
**Reopen if:** an A/B on hotbed's workers (board 18689) shows refaults costing cladefs's guests
far less than LangSmith's, or the guest kernel learns to report only memory free for a long time.
Until then, boot paused (guest kernel patch 0021) and have the host unpause an idle VM.
