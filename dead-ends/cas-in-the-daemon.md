# Content-addressed blob store and action cache inside cladefsd

**Tried:** 2026-12-04 to 2026-12-17, board 15894 (added) and board 18788 (removed).
**Idea:** run a content-addressed blob store and action cache (`cladefs.cas.v1`) inside the extent
daemon so build farms could reuse the daemon's home bucket, managed disks, memory and disk
governors, peer membership, and mTLS peer links without operating a separate storage service.
**Result:** grew to ~19,200 lines of daemon code, protos, and generated Go (`crates/cladefsd/src/cas/`,
`cladefs.cas.v1`, five `Peer.Cas*` RPCs, `go/cas`, `[cas]` config) hooked into boot, drain, the
memory and disk governors, the peer service, the control socket, and telemetry. It re-implemented
most of what cells already do (packs beside segments, its own uploader, catalog, index manifests,
and peer fetch), never implemented bucket-side deletion/GC (board 18775), and lost its only
consumer when hotbed deleted its remote-execution subsystem on 2026-12-11 (`hotbed` `84a37878`).
**Why it's dead:** embedding a second storage system inside `cladefsd` couples unrelated blast
radius, disk/memory accounting, peer protocol surface, and shutdown draining to the extent daemon,
with no remaining caller.
**Reopen if:** a real consumer for a cladefs-backed CAS returns, and then build it as a standalone
binary of its own on top of `bucket_cell`, not inside `cladefsd`.
