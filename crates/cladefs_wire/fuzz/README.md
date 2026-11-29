# Fuzzing the wire's messages

A target for what a VM process sends a daemon, across the trust boundary: a message's header and
payload, decoded as each kind a daemon or a VM process reads (`Request`, `Made`, `Told`, `Stage`,
`Opened`, `Info`, `Forked`), carrying no descriptors. Each decoder must refuse what it can't read,
never panic, hang or allocate past what its input says.

| Target | Input |
| --- | --- |
| `message` | a `Header`'s bytes, then its payload |

It needs nightly and cargo-fuzz (`MIT OR Apache-2.0`; libfuzzer-sys is `(MIT OR Apache-2.0) AND NCSA`):

    cargo install cargo-fuzz
    cd crates/cladefs_wire
    RUSTFLAGS="-Cforce-frame-pointers=yes" cargo +nightly fuzz run message

cargo-fuzz builds in release with RUSTFLAGS of its own, which replace .cargo/config.toml's:
cladefs_core's build script refuses a release build without frame pointers. A panic, a hang or a
large allocation stops it and leaves its input under `fuzz/artifacts`.

First run (2026-11-28, 5 min, no findings): 3.1M inputs.
