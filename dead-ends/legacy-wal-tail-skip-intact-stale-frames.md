# Skipping intact stale frames when checking a recycled legacy WAL tail

**Tried:** 2026-12-15, board 17689, commit 6b7f11f687 on `t3/find-langsmith-critical-issue`
(reverted by 79aacfa160).
**Idea:** On upgrade, a recycled segment's tail mixes older generations' frames, and stale payload
can spell the batch magic at a sector boundary (a tenant ID). Walking the tail frame by frame
looked like a way to tell that payload from a current batch. The walk skipped any frame whose
CRCs hold, probed the sectors of broken ones, and refused every other sector spelling the magic
that failed to decode.
**Result:** A full Sashiko review found three faults. A complete current-generation frame nested in
a stale entry's ciphertext leaves the stale frame's CRCs valid, so the walk skipped it. The old
writer leaves orphaned stale entries behind, so legitimate rings were refused. Overlapping
4 MiB candidate frames could be re-read at every sector, up to ~1 TiB of reads for a 1 GiB segment.
**Why it's dead:** A CRC computed without a key proves nothing about which writer laid down the
bytes inside a frame, and distrusting stale payload is stricter than the old release. The bound
that matters is what 885c509's own replay would still recover (its `scan_segments` and
`check_final_segment_no_interior_damage`): a later header of this segment whose CRC holds.
`legacy::verify_tail` probes every sector for exactly that, inside stale frames too.
**Reopen if:** The legacy writer's recovery is changed to replay past a stale frame.
