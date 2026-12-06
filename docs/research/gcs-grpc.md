# Cloud Storage's gRPC API, for every request of a `gs://` bucket (doc-34)

Research of 2026-12-06 (board 16527), from primary sources: `google/storage/v2/storage.proto`
(googleapis `b7ee64375aa4341ae9906acad7f5e7b4a848d696`, vendored in `crates/gcs_proto/proto`), Cloud
Storage's documentation (`https://docs.cloud.google.com/storage/docs/...`), google-cloud-go's
storage client (commit `94c9ad5`), google-cloud-rust's `google-cloud-storage` 1.22.0, and
storage-testbench (`34353fb`). What no source settles is marked **unknown**: the simulated server
(`bucket_cell::gcs_server`) takes a choice for each, named there, and only a run against a real
zonal bucket settles it (hotbed question 699).

## Which calls reach which buckets

- **Zonal buckets** (Rapid Storage, `rapid/rapid-bucket`): "When using gRPC, you can only write to
  zonal buckets by using the BidiWriteObject API. Appendable objects are only supported by the
  BidiWriteObject RPC call in appendable mode. Non-bidirectional gRPC write methods, such as
  WriteObject, aren't supported for zonal buckets." "Objects in zonal buckets are always stored in
  Rapid storage and are appendable." Reads: "including non-bidirectional gRPC read methods such as
  ReadObject". Not supported: composite objects, resumable uploads, object rewrites, versioning,
  soft delete, object ACLs, CSEK, holds; objects have no MD5. Whether a non-appendable
  `BidiWriteObject` is accepted: **unknown** (Go's zonal client forces appendable uploads).
- **Regional buckets**: one-shot `BidiWriteObject` (`WriteObjectSpec`, data, `finish_write`) is how
  Go's gRPC writer uploads. `BidiReadObject` "only enabled for some projects and buckets" (Rust's
  `open_object` docs): regional buckets are read with `ReadObject`.
- A bucket says its layout in `Bucket.location_type` (`zone`) and `storage_class` (`RAPID`).

## Preconditions and codes

- `if_generation_match = 0`: "succeed only if there are no live versions of the object". A failed
  create-if-absent is `FAILED_PRECONDITION`, not `ALREADY_EXISTS` (Google's zonal Python sample:
  "throws FailedPrecondition if object already exists"; JSON's 412).
- A failed `if_generation_not_match`: JSON's 304; the testbench answers `ABORTED`; Google's code
  **unknown**.
- Generations and metagenerations "are consistent across APIs, whereas ETags are not": cladefs
  takes an object's generation as its version and entity tag.

## Appendable objects

- Created by `WriteObjectSpec { appendable: true }` in `BidiWriteObject`; the object exists from
  the stream's first message ("appear in the bucket namespace as soon as you start writing").
- Appended by `AppendObjectSpec { bucket, object, generation }` (all required). The first
  message's `write_offset` "must be equal to the `persisted_size`"; the testbench: "The real
  service requires the exact offset for appendable objects, unless the writer resumes with its
  write handle" (with a handle, data below the persisted size is skipped). The code of a wrong
  offset: **unknown** (testbench: `OUT_OF_RANGE`).
- Takeover: "If a new write stream is established for an object that already has an existing
  write stream, an error is returned from Cloud Storage to the original stream". Go's live zonal
  test accepts `FailedPrecondition` or `Aborted` for it; `NotFound` for a generation gone.
- After finalize: "you can no longer append to it, but you can still overwrite the object with a
  new version."
- Persistence: "Ongoing writes are periodically persisted on the server even when `flush` is not
  set" — an append of several messages may land in part. A message's data persisted whole or not
  at all: **assumed** (each carries its own CRC32C).
- Limits: no limit on appends or their sizes up to 5 TiB; 2 MiB a message
  (`MAX_WRITE_CHUNK_BYTES`); a stream idle 60 s may be closed.
- Size of an unfinalized object: "will grow in real-time ... anticipate a minimal delay"; Go's live
  test skips its size check on `GetObject` ("re-enable this check once Size is correctly populated
  server side for unfinalized objects"). `BidiReadObject`'s metadata giving its length as of the
  read: **assumed**.

## Redirects and routing

- `ABORTED` carrying `BidiWriteObjectRedirectedError` / `BidiReadObjectRedirectedError`: retry
  with `routing_token` in `x-goog-request-params` (and the spec), a handle if given.
- `x-goog-request-params: bucket=projects/_/buckets/NAME` on every call; Go adds `appendable=true`
  on appendable writes.

## Rates, clock, endpoints

- "Maximum rate of writes to the same object name: One write per second" (`storage/quotas`);
  whether appends count: **unknown**.
- Whether gRPC answers carry an HTTP `date` header: **unknown**. cladefs hears it if there, and
  hears each write's `update_time` (doc-34).
- `storage.googleapis.com:443`, `authorization: Bearer`; scopes `devstorage.read_write` or
  `cloud-platform`. DirectPath (ALTS, xDS) is out of reach of tonic.
- Emulators: storage-testbench implements appendable writes and bidi reads but fences no prior
  writer and refuses overwriting an unfinalized object; fake-gcs-server serves only storage v1.

## Listing and checksums

- Objects listed "lexicographically by name"; `page_size` at most 1,000; `lexicographic_start`
  inclusive; unfinalized objects "immediately visible", their listed size **unknown**.
- `ChecksummedData.crc32c` optional, refused if wrong; `object_checksums` on the finishing message
  (appendable objects: there alone).
