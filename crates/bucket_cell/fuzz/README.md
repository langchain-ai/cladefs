# Fuzzing a bucket's objects

Targets for what a bucket can hold: its objects are untrusted until a MAC is checked, and the
keyless collector checks none, so each decoder must refuse what it can't read, never panic, hang
or allocate past what its input says.

| Target | Input |
| --- | --- |
| `object_tail` | a segment's tail, as a fetch reads it: its footer and table, checked against their CRCs (`object::Tail::of`) |
| `checkpoint` | a checkpoint, as the keyless collector reads it (`checkpoint::decode`) |
| `small_objects` | the first byte picks a decoder for the rest: a head, a reference, a mirror, a retired mark, a collector lease, the bucket's identity, an event log, a taking record, an epoch state, a registry, segment/own-extent footers, or format gates |

## Bazel-native coverage-guided fuzzing (recommended)

All three targets run natively through Bazel (`crates/bucket_cell/tests/fuzz_bucket_cell.rs`,
seeded from `formats/bucket-layout`, `formats/bucket-events`, and `formats/format-gates`, with
CRC-repairing fixups on `object_tail` and `checkpoint` and `BoundedAlloc` heap limits):

    # Fast seed replay + smoke mutations (runs in ordinary CI):
    bazel test //crates/bucket_cell:bucket_cell_fuzz_test

    # Full LLVM SanCov 8-bit edge + CmpLog coverage-guided fuzzing:
    bazel test --config=fuzz --test_output=all //crates/bucket_cell:bucket_cell_fuzz_test

    # Longer campaign with a custom duration (seconds) and persistent corpus:
    bazel test --config=fuzz --test_output=all \
        --test_env=CLADEFS_FUZZ_SECS=60 \
        //crates/bucket_cell:bucket_cell_fuzz_test

## Legacy cargo-fuzz targets

The original `libfuzzer-sys` targets under `fuzz/fuzz_targets/` are retained for reference.

First runs (2026-11-28, 5 min each, no findings): `object_tail` 32.2M inputs, `checkpoint` 3.7M,
`small_objects` 2.8M.
