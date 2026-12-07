# ForkCell under S3's latency (board 16526), 2026-12-06

What a ForkCell costs when the bucket answers as S3 does, and which bucket requests it waits for one
after another. Before this, every fork timing (fork-of-a-10-gib-base-2026-11-07.md, the fork bench)
ran on a file bucket that answered at once, or with one fixed `CLADEFS_BUCKET_LATENCY_MS` for every
request.

**The model.** `bucket_cell::faults::Model` (`CLADEFS_BUCKET_LATENCY_MODEL`, or a faults file's
`model=`) draws each request's first byte from a log-normal spread of a median and 99th percentile
measured in-region for small objects, per kind of request, and adds the body's bytes at 85 MB/s:

| model | GET, HEAD, DELETE p50 / p99 | PUT (conditional or not), LIST p50 / p99 |
|---|---|---|
| `s3-standard` | 26 / 86 ms | 70 / 137 ms |
| `s3-express` | 5 / 10 ms | 7 / 15 ms |

S3 Standard's figures take the slower of two published measurements (AWS Builder's Lambda
GetObject/PutObject of 64 KiB, 25/40 and 38/53 ms; TopicPartition's 500 KiB, 26/86 and 70/137 ms).
Express's are AWS's "single-digit millisecond", with writes taken as half again. Each multipart
part, each page of 1,000 keys of a listing or a batch of deletes, is a request of its own.

**The measurement.** `crates/cladefs/tests/fork_profile.rs`, an ignored test, run on hotbed:
daemons serving on threads of one process, each a host of its own with a disk of its own, sharing a
file bucket whose files are in `/dev/shm` (so that its requests cost the model's and nothing of the
test host's disk), under the model. A base of 256 extents of 64 KiB, a version of it, uploaded. Ten
times each:

- `version-here`: ForkCell of the version on its own host; the child's StatCell; its first open over
  the VM socket; a read of one of the base's extents through it.
- `live-here`: ForkCell of the base cell itself (`version` 0).
- `fresh-daemon`: a new host's first request of the bucket, CreateCell of an empty cell.
- `version-cold`: then, on that new host, ForkCell of the version, StatCell, open and read.

Each step is timed from the caller's side, and its bucket requests are the daemon's spans
(`bucket_cell::trace`) started within it, so that a step's tree shows which requests it waited for
in turn.

## main before doc-33, a5db23dd09

Hotbed run `fork-profile-l2g2`, vultr-cdg-e019, the bucket in `/dev/shm`. p50 / p90 / max of ten,
and the bucket's requests the median step waited for in turn:

| step | `s3-standard` | serial requests | `s3-express` |
|---|---|---|---|
| ForkCell of a version, its host | 275 / 342 / 373 ms | 4 | 45 / 64 / 98 ms |
| its child's StatCell | 40 / 47 / 62 ms | 1 | 13 / 17 / 18 ms |
| its child's first open | 137 / 164 / 175 ms | 2 (and 1 after) | 28 / 34 / 36 ms |
| a first read of the base through it | 77 / 101 / 113 ms | 1 | 40 / 58 / 88 ms |
| ForkCell of a live cell | 759 / 871 / 907 ms | 12 | 123 / 137 / 143 ms |
| a fresh daemon's first CreateCell | 831 / 869 / 885 ms | 17 | 154 / 179 / 228 ms |
| ForkCell of a version, a cold host | 296 / 327 / 427 ms | 6 | 63 / 92 / 107 ms |
| its child's StatCell | 38 / 39 / 49 ms | 1 | 13 / 15 / 17 ms |
| its child's first open | 99 / 99 / 111 ms | 2 (and 1 after) | 23 / 27 / 51 ms |
| a first read through it, from the bucket | 108 / 109 / 144 ms | 1 (and 1 after) | 52 / 54 / 66 ms |

The reads here are of the bucket on both hosts: these daemons keep no part cache.

**A fork of a version is four bucket round trips in a row,** by doc-18's protocol: the child's head
created (being made), the reference under the parent's version created, the parent's head read (the
version still named), the child's head updated (made). The child's first open is two more, the head
read and swapped (its taking), and its StatCell one more, the head read. A VM's boot on a fork,
fork + StatCell + open + first read, waits for eight round trips on S3 Standard before its guest
reads its first page: 529 ms on its own host at the p50s above, 541 ms on a cold one. A cold
host's fork reads the parent's head and checkpoint first (two round trips, ~70 ms), as it learns
the version.

**A live fork is twelve,** in this order: the scratch version's upload (`commit.upload_wait`: the
segment, then the head); the fork's four; then the version's state recovered from the bucket to
write the child's checkpoint at it (the checkpoint probed, the checkpoints listed, the nearest
read, the segment's footer read), the checkpoint written; the child made; and the scratch version
dropped, a head update.

**A fresh daemon's first request** pays the bucket's setup, made lazily as it is first used: its
identity, its format gates, its registry, a probe object created, updated, read and deleted, an
object ID, 17 requests in a row, among them `formats` read three times and `identity` twice.

## main after doc-33, c3ae1a8b5e

Layout 39 and Fast WAL v3 landed (thread e1f15bc1). Hotbed runs `fork-profile-s3-4xys`
(`s3-standard`) and `board-16526-pgg7` (`s3-express`), vultr-cdg-e019, the bucket in `/dev/shm`:

| step | `s3-standard` | `s3-express` | before doc-33, `s3-standard` |
|---|---|---|---|
| ForkCell of a version, its host | 18 / 48 / 607 ms | 11 / 25 / 88 ms | 275 ms |
| its child's StatCell | 17 / 19 / 34 ms | 8 / 13 / 16 ms | 40 ms |
| its child's first open | 12 / 24 / 24 ms | 4 / 7 / 7 ms | 137 ms |
| a first read of the base through it | 83 / 95 / 99 ms | 43 / 46 / 46 ms | 77 ms |
| ForkCell of a live cell | 1,365 / 1,604 / 13,545 ms | 248 / 271 / 300 ms | 759 ms |
| a fresh daemon's first CreateCell | 681 / 700 / 718 ms | 167 / 177 / 179 ms | 831 ms |
| ForkCell of a version, a cold host | 550 / 597 / 625 ms | 147 / 169 / 188 ms | 296 ms |
| its child's StatCell | 18 / 27 / 38 ms | 20 / 33 / 51 ms | 38 ms |
| its child's first open | 19 / 23 / 31 ms | 15 / 33 / 35 ms | 99 ms |
| a first read through it, from the bucket | 133 / 156 / 189 ms | 70 / 89 / 92 ms | 108 ms |

A fork of a version on its own host now makes its child there and runs the fork's protocol behind
the RPC: no bucket request is on its path, nor on its StatCell's or its open's (the max, 607 ms, is
the daemon's first fork). A boot's fork, StatCell, open and first read is 130 ms on its own host,
against 529 ms before.

Two paths got slower:

- **A fork on a cold host** learns the version twice before it forks: the head read, the epochs
  listed, the states listed, a state read, then all of it again, then the head and a checkpoint
  read: ten round trips, ~510 ms, where two did before (board 16615).
- **A live fork** still runs the fork's protocol inline, recovers the version's state in eleven
  round trips (the epochs listed, the states listed and read, the checkpoints listed twice), and
  waits 300 ms for its upload (the segment, the head read, the state written, the head read). One
  in ten waited 12.5 s for its upload, of which ~12.2 s with no bucket request outstanding
  (board 16616).

## A trusted read in three round trips (board 16633)

A cold fork's trusted read of the version was GET record, then LIST `<C>e/` and LIST
`<C>e/E/state/` at once, then GET state, then GET record again (board 16615): four round trips.
Board 16633 lists `<C>e/` from the start, beside the record's GET, lists E's states as soon as
the record is read, and reads the state and the record again at once: three (doc-33, Trusting a
state). One A/B, 60 forks each, the same hotbed workspace, `CLADEFS_FORK_PROFILE_FORKS=60`:

| version-cold ForkCell | min | p50 | p90 | max |
|---|---|---|---|---|
| before (main 14fe717df7) | 143.2 ms | 212.9 ms | 262.5 ms | 414.9 ms |
| after (t3/doc-33-16633) | 133.8 ms | 189.8 ms | 232.4 ms | 370.6 ms |

Down by about a GET's round trip (the model's GETs average ~30 ms). Both sides with the latency
model seeded per host (board 16652). Before that fix, every host drew the same waits in the same
order, so the 60 cold forks were one draw, and reordering the requests only changed which request
got the long wait. That first A/B read 188.1 ms before and 197.7 ms after, with under 15 ms
between p50 and max.

## What was filed

Each a bucket round trip, or a run of them, that a fork's caller need not wait for:

- board 16540: a live fork recovers from the bucket the version state its writer just committed
  (`Uploader::fork_version` passes `CheckpointHint::Ensure`): ~210 ms before doc-33, ~650 ms after.
- board 16541: a live fork runs the fork's protocol inside ForkCell, as a version fork no longer
  does since doc-33: ~180 ms.
- board 16542: a live fork drops its scratch version before it answers: one head update, ~75 ms.
- board 16543: a live fork's upload wait doubled with doc-33: 155 to ~300 ms.
- board 16544: a fresh daemon's first request pays the bucket's setup, 0.7-0.8 s on S3 Standard,
  reading `formats` three times and `identity` twice.
- board 16615: a fork on a cold host learns the version twice since doc-33: ~510 ms.
- board 16616: one live fork in ten idles ~12 s in its upload wait with no request outstanding.

A version fork's four round trips, its StatCell's and its open's two went with doc-33: none filed.

## Two things the measurement met

- **Multi-second bucket writes** (5-12 s, one in ten or twenty steps) in its first runs, with the
  bucket on the test host's disk: a file bucket syncs each write, and a hotbed workspace's disk is
  a cell of cladefs's on its node, whose commits wait for its uploads. No model draws them; they
  are gone with the bucket in `/dev/shm`. A cloud's own tail beyond its 99th percentile is not
  modelled.
- **Hotbed's workspace VMs** died under three runs: a full disk (227 GB of `target/`, board 16534;
  hotbed build 591 now says so), cladefsd's memory backend letting a VM go under ubu1's memory
  pressure (board 13944), and an out-of-memory kill of a 4 GiB VM building cladefs.
