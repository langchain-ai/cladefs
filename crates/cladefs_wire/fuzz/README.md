# Fuzzing the wire's messages

A target for what a VM process sends a daemon, across the trust boundary: a message's header and
payload, decoded as each kind a daemon or a VM process reads (`Request`, `Made`, `Told`, `Stage`,
`Opened`, `Info`, `Forked`), carrying no descriptors. Each decoder must refuse what it can't read,
never panic, hang or allocate past what its input says.

| Target | Input |
| --- | --- |
| `fuzz_codec_messages` | a `Header`'s bytes, then its payload (`Request`, `Made`, `Told`, `Stage`, `Opened`, `Info`, `Forked`, `mappings`) |
| `fuzz_memory_backend_json` | JSON frames for `memory_backend::FromVmm` and `memory_backend::ToVmm` |
| `fuzz_memory_backend_private_runs` | `memory_backend::for_each_private_run` run-table parser |

## Bazel-native coverage-guided fuzzing (recommended)

All targets run natively through Bazel (`crates/cladefs_wire/tests/fuzz_wire.rs`, backed by
`//crates/fuzz_engine` with `BoundedAlloc` heap limits):

    # Fast seed replay + smoke mutations (runs in ordinary CI):
    bazel test //crates/cladefs_wire:cladefs_wire_fuzz_test

    # Full LLVM SanCov 8-bit edge + CmpLog coverage-guided fuzzing:
    bazel test --config=fuzz --test_output=all //crates/cladefs_wire:cladefs_wire_fuzz_test

    # Longer campaign with a custom duration (seconds):
    bazel test --config=fuzz --test_output=all \
        --test_env=CLADEFS_FUZZ_SECS=60 \
        //crates/cladefs_wire:cladefs_wire_fuzz_test

## Legacy cargo-fuzz target

The original `libfuzzer-sys` target (`fuzz/fuzz_targets/message.rs`) is retained for reference.

First run (2026-11-28, 5 min, no findings): 3.1M inputs.
