# Fuzzing a bucket's objects

Targets for what a bucket can hold: its objects are untrusted until a MAC is checked, and the
keyless collector checks none, so each decoder must refuse what it can't read, never panic, hang
or allocate past what its input says.

| Target | Input |
| --- | --- |
| `object_tail` | a segment's tail, as a fetch reads it: its footer and table, checked against their CRCs (`object::Tail::of`) |
| `checkpoint` | a checkpoint, as the keyless collector reads it (`checkpoint::decode`) |
| `small_objects` | the first byte picks a decoder for the rest: a head, a reference, a mirror, a retired mark, a collector lease, the bucket's identity, an event log |

They need nightly and cargo-fuzz (`MIT OR Apache-2.0`; libfuzzer-sys is `(MIT OR Apache-2.0) AND NCSA`):

    cargo install cargo-fuzz
    cd crates/bucket_cell
    RUSTFLAGS="-Cforce-frame-pointers=yes" cargo +nightly fuzz run object_tail

cargo-fuzz builds in release with RUSTFLAGS of its own, which replace .cargo/config.toml's: a
release build of a crate that checks for frame pointers (cladefs_core's build script) refuses
without them. A panic, a hang or a large allocation stops one and leaves its input under
`fuzz/artifacts`.

First runs (2026-11-28, 5 min each, no findings): `object_tail` 32.2M inputs, `checkpoint` 3.7M,
`small_objects` 2.8M.
