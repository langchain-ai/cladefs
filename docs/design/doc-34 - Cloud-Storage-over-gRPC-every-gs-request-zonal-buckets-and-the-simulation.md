---
id: doc-34
title: 'Cloud Storage over gRPC: every gs:// request, zonal buckets, and the simulation'
type: specification
created_date: '2026-12-06 00:00'
updated_date: '2026-12-06 00:00'
---
# Cloud Storage over gRPC: every gs:// request, zonal buckets, and the simulation

> **Note (2026-12-06, board 16674):** Appendable object-storage Fast WAL (`Appends::Gcs`, doc-29) was removed. Native GCS-over-gRPC support for regional and zonal cold buckets (`bucket_cell::gcs`, `gcs::Layout`, `.cladefs-staging/` + `MoveObject`, and the madsim GCS simulation) remains intact.

Design, 2026-12-06 (board 16527). The user: GCS must be supported for everything, over gRPC, fully
integrated with the madsim world. The facts it rests on, with their sources and what no source
settles, are in `docs/research/gcs-grpc.md`.

## Why

Until now a `gs://` bucket was `object_store`'s GCS backend: the JSON API over reqwest. A zonal
bucket of Rapid Storage takes writes only through gRPC's `BidiWriteObject`, in appendable mode, so
it could be neither a cold bucket nor a fast WAL bucket (doc-29 refused GCS at boot: `Appends::
Refused`). And no test, simulation or benchmark reached a GCS backend at all: the madsim world's
buckets are `memory://`, its fast WAL buckets model S3 Express (doc-24).

## Decisions

1. **One client, all gRPC** (`bucket_cell::gcs`): every request of a `gs://` bucket is a
   `google.storage.v2.Storage` call, through stubs `madsim-tonic-build` generates from googleapis'
   protos (`gcs_proto`, vendored at a named commit), as `cladefs_proto` is generated. No JSON path
   is kept beside it: one way to reach GCS.
   - *Not Google's `google-cloud-storage` crate* (hotbed question 698): its reads and writes are
     JSON over reqwest, gRPC only for bidi reads and appendable writes, those behind
     `--cfg google_cloud_unstable_storage_bidi`; and its own tokio/hyper/tonic stack can't run on
     madsim's simulated network.
2. **It is an `ObjectStore`** (and a `PaginatedListStore`), so `ObjectBucket` holds it as it held
   `object_store`'s backend: its counts, turns, write spacing (`Rewrites`), probes, fault wrappers
   (`Faulty`, `FaultyPages`) and every helper above them are unchanged. Its offset-checked appends
   are `Appends::Gcs` (doc-29).
3. **What the HTTP client gave, it gives**: a connection within `Client::connect`; a call, or a
   step of a stream, that moves nothing for `Client::stall` fails; the bucket's served clock hears
   a response's `date` if it has one and, always, each write's `update_time` (whether gRPC answers
   carry a date is unknown); credentials found as `object_store` finds them (`GOOGLE_*`, its own
   requests through `client::Connector`); none with `google_skip_signature`. It retries nothing
   itself, so no failure is hidden by a retry of its own (a tracked delete's ambiguity is what its
   caller sees).
4. **Where it calls** is the bucket's base URL, as before (`google_base_url`, a service account's
   `gcs_base_url`, else `https://storage.googleapis.com`): the gRPC API is on the same host, and a
   bucket's `.origin` (board 16098) names the same destination. `http://` is a server of plain text
   (an emulator, the simulation).
5. **A bucket is regional or zonal** (`gcs::Layout`), asked once of Cloud Storage (`GetBucket`:
   `location_type` `zone`, or `storage_class` `RAPID`), or said by `google_zonal = true|false`
   where the credentials may not read the bucket's metadata (that refusal says so).
   - Regional: writes are one-shot `BidiWriteObject`s; reads `ReadObject`; heads `GetObject`.
   - Zonal: every object is appendable, there from its stream's first message and growing as it
     goes, so a write that failed midway leaves part of an object, which a create taken for done
     (a tenant's KEK object, in the madsim world's first seeds) or a reader would find. So a whole
     object is written to a staging object of its own (`.cladefs-staging/NONCE`, at the bucket's
     root), finished, then moved to its key on the write's condition (`MoveObject`, "an atomic
     transaction", with `if_generation_match` on the destination): the key holds the whole object
     or none of it. A staging object a host's death leaves, a lifecycle rule deletes. Reads and
     heads are `BidiReadObject`s, whose first answer says the object's length as of the
     read. `GetObject` and `ListObjects` may say an unfinalized object's size late (Go's client
     has it unpopulated): fast WAL recovery reads a segment to its head's size and checks the head
     again after (`local_cell::fast_wal`), so a late size there would take acknowledged commits
     for none. The simulated server says those sizes late on purpose.
6. **An object's version is its generation, its entity tag too**: the one number each of Cloud
   Storage's preconditions names (`if_generation_match`; 0 for none there). A failed create is
   `FAILED_PRECONDITION`, which a create's caller hears as `AlreadyExists`.
7. **An append is a stream of its own** (`gcs::write::append`): opened on the object's generation
   (remembered from the last append to it, else from a head), no write handle, its first message at
   the offset the caller expects the object to end at, flushed, closed. Without a handle Cloud
   Storage takes it only at the object's exact length, which fences a zombie as S3 Express's
   `x-amz-write-offset-bytes` does; with one it would skip what the object holds, taking a zombie's
   late append for a retry: never sent. A wrong offset, a generation gone or overwritten (a
   tombstone, doc-29), a finalized object, a stream taken over: a failed precondition. Opening a
   stream takes the object over from any stream on it; none is held between appends.
   - An append of several messages (over 2 MiB) may land in part: Cloud Storage persists a
     stream's messages as they come; and a create may leave an object shorter than its first
     message, there from the stream's start (the madsim world's first seeds: a taker refusing a
     segment shorter than its header). S3 Express appends whole. Until board 16546 makes Fast
     WAL bound its appends and recover past a torn one, the daemon refuses a `gs://` fast WAL
     bucket at boot (`cladefsd::storage::fast_wal_from_config`, review 784); the client's appends
     and the madsim world's GCS profiles go on exercising them.
   - A redirected append is made again without a handle: if part of it landed first, the replay
     at its offset is refused and its writer fenced, as an S3 Express append whose answer was lost
     is: safe, as a fence is.
   - A create is a write of its key for the backend's spacing of writes (TASK-690): Cloud Storage
     says nothing of appendable objects there, so the next put of the key waits its second.
8. **Redirects** (`ABORTED` with `BidiWriteObjectRedirectedError`): the write made again with the
   routing token in `x-goog-request-params`, three times at most.
9. **Copies** are `RewriteObject`, which a zonal bucket refuses; cells copy nothing. Multipart
   uploads are refused: cells write each object whole.

## The simulated GCS (`bucket_cell::gcs_server`)

A Storage server over objects in memory, the calls the client makes, with generations,
preconditions, paged listing by delimiter, appendable objects (takeover, finalize, exact offsets,
messages persisted as they come), late sizes of unfinalized objects in `GetObject` and
`ListObjects`, one write a second of an object (`RESOURCE_EXHAUSTED`), and copies of regional
objects. Each call, and each flush or finish of a write, goes through a `faults::Gate`, the one
`faults::Seeded` orders and fails its requests by (split out of it, not copied): in the madsim world
calls land in the order the seed picks, and fail before or after landing. Outside madsim it serves
a port of 127.0.0.1 (`GcsServer::start`); in the madsim world it is a node of its own
(`GcsServer::serve`), which daemons reach over the simulated network with the production client,
partitions and packet loss included (board 16533).

Its departures, where Google is silent, are named in its module docs; a run against a real zonal
bucket settles them (hotbed question 699).

## Tests

- `bucket::conformance` runs against both layouts over gRPC, and a cell's life
  (`object_bucket::tests::gcs_buckets_conform`), its reads checked to go by `ReadObject` on a
  regional bucket and `BidiReadObject` on a zonal one.
- A zonal bucket passes the fast WAL probe; a writer's appends, a taker's at the length a head
  says (exact, though a listing says less), none of the writer's after it; an append of several
  messages read back whole; a regional bucket refused as a fast WAL bucket
  (`gcs_zonal_buckets_append_at_offsets`).
- Bucket names with hyphens, underscores and dots probe and date their clock
  (`gcs_buckets_with_punctuation_pass_probe`, board 16191's, over gRPC now).
- The madsim world's GCS profile (board 16533).

## Formats

None changes: objects are the bytes they were, keys the same, a bucket's `.origin` the same
destination. A Fast WAL head names a `gs://` bucket by its URL as it names an `s3://` one.
