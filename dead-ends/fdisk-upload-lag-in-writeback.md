# Waiting for upload lag while flushing an admitted guest disk commit

**Tried:** 2026-12-15, board 17452, 448ef78f1e.

**Idea:** Hold queued batches at the upload bound as well as checking guest admission.

**Result:** In Hotbed 17452-soak-retry-qpqn the uploader reported a stall and all
five cells together had 5132 MiB pending. The disk writer's longest commit was
only 78 ms, while the extent writers waited 46–55 s. The guest latency assertion
caught what the uploader counters missed.

**Why it's dead:** The cached device already waits inside the ordered post-barrier.
Waiting there can hold the image lock across an outage, blocking the next guest
page fault before the guest issues its next commit. Parking queued work can also
strand a staged prefix and hold up other disks on the same worker. Apply lag at
guest admission and finish the bounded work already accepted, including WAL sync.

**Reopen if:** Writeback can release all image and worker resources while waiting
and a test shows that the guest still stalls at commit admission.
