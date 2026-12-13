// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Reusable adversarial boundary generators and tamper harnesses for frozen formats and untrusted
//! decoders (AGENTS.md, Trust boundaries).
//!
//! [`check_family`] runs automatically inside [`crate::golden::check`] for every frozen format
//! family, ensuring every golden case's production decoder survives truncations, bitflips,
//! trailing garbage, all-zero/all-`0xFF` inputs, and extreme `u32`/`u64` length/counter overwrites
//! without panicking or exhausting memory.
//!
//! Crates can also use [`boundary_u64s`], [`boundary_u32s`], [`boundary_u16s`], [`unsorted_vecs`],
//! [`assert_decoder_survives`], and [`assert_tamper_rejected`] to test semantic domain invariants
//! (counter ceilings, sortedness, reserved IDs, authentication tags) directly.

use std::collections::BTreeSet;
use std::panic::{AssertUnwindSafe, catch_unwind};

use crate::golden::Family;

/// Boundary `u64` values anchored around `0`, `1`, `limit ± 1`, multi-GiB/TiB claimed sizes,
/// `u32::MAX` transitions, and `u64::MAX - 1` / `u64::MAX`.
pub fn boundary_u64s(limit: u64) -> Vec<u64> {
    let candidates = [
        0,
        1,
        2,
        limit.saturating_sub(1),
        limit,
        limit.saturating_add(1),
        1u64 << 30,
        1u64 << 40,
        u64::from(u32::MAX) - 1,
        u64::from(u32::MAX),
        u64::from(u32::MAX) + 1,
        u64::MAX - 1,
        u64::MAX,
    ];
    candidates.into_iter().collect::<BTreeSet<_>>().into_iter().collect()
}

/// Boundary `u32` values anchored around `0`, `1`, `limit ± 1`, `u16::MAX` transitions, 1 GiB,
/// and `u32::MAX - 1` / `u32::MAX`.
pub fn boundary_u32s(limit: u32) -> Vec<u32> {
    let candidates = [
        0,
        1,
        2,
        limit.saturating_sub(1),
        limit,
        limit.saturating_add(1),
        u32::from(u16::MAX),
        u32::from(u16::MAX) + 1,
        1u32 << 30,
        u32::MAX - 1,
        u32::MAX,
    ];
    candidates.into_iter().collect::<BTreeSet<_>>().into_iter().collect()
}

/// Boundary `u16` values covering reserved sentinels (`0`, `u16::MAX`) and their neighbours.
pub const fn boundary_u16s() -> [u16; 6] {
    [0, 1, 2, u16::MAX - 2, u16::MAX - 1, u16::MAX]
}

/// Three canonical non-strictly-sorted vectors built from `low < high`:
/// reversed `[high, low]`, dip `[low, high, low]`, and duplicate `[high, high]`.
pub fn unsorted_vecs<T: Copy>(low: T, high: T) -> [Vec<T>; 3] {
    [vec![high, low], vec![low, high, low], vec![high, high]]
}

/// Deterministic adversarial byte mutations derived from a valid encoded object `valid`.
///
/// Covers empty/tiny buffers, all-zero/all-`0xFF` buffers, prefix/suffix truncations, trailing
/// garbage, single-bit flips, and extreme `u32`/`u64` little-endian overwrites near both the
/// header and trailer of `valid`.
pub fn byte_mutations(valid: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let len = valid.len();

    // 1. Canonical degenerate inputs.
    out.push(("empty".to_owned(), Vec::new()));
    out.push(("single-0x00".to_owned(), vec![0x00]));
    out.push(("single-0xff".to_owned(), vec![0xFF]));
    out.push(("8x0xff".to_owned(), vec![0xFF; 8]));
    out.push(("32x0x00".to_owned(), vec![0x00; 32]));
    out.push(("32x0xff".to_owned(), vec![0xFF; 32]));

    let capped = len.min(4096);
    if capped > 0 {
        out.push((format!("all-zero-{capped}"), vec![0x00; capped]));
        out.push((format!("all-ff-{capped}"), vec![0xFF; capped]));
    }

    // 2. Prefix truncations across small offsets and tail boundaries.
    let mut truncs = BTreeSet::new();
    for k in 1..=len.min(16) {
        if k < len {
            truncs.insert(k);
        }
    }
    for back in [1usize, 2, 4, 8, 16, 32] {
        if let Some(at) = len.checked_sub(back)
            && at > 0
            && at < len
        {
            truncs.insert(at);
        }
    }
    if len > 2 {
        truncs.insert(len / 2);
    }
    for cut in truncs {
        out.push((format!("truncate-{cut}"), valid[..cut].to_vec()));
    }

    // 3. Leading-byte drops.
    for drop_n in [1usize, 4, 8] {
        if drop_n < len {
            out.push((format!("drop-head-{drop_n}"), valid[drop_n..].to_vec()));
        }
    }

    // 4. Trailing garbage appended.
    for (label, extra) in [
        ("trailing-1x00", vec![0x00]),
        ("trailing-8xff", vec![0xFF; 8]),
        ("trailing-64xff", vec![0xFF; 64]),
    ] {
        let mut buf = valid.to_vec();
        buf.extend_from_slice(&extra);
        out.push((label.to_owned(), buf));
    }

    // 5. Single-bit flips near head, middle, and tail.
    let mut flip_offsets = BTreeSet::new();
    for i in 0..len.min(12) {
        flip_offsets.insert(i);
    }
    if len > 0 {
        flip_offsets.insert(len / 2);
    }
    for back in 1..=len.min(12) {
        flip_offsets.insert(len - back);
    }
    for at in flip_offsets {
        let mut buf = valid.to_vec();
        buf[at] ^= 0x80;
        out.push((format!("bitflip-0x80@{at}"), buf));
    }

    // 6. Extreme 4-byte LE overwrites near head and tail (versions, flags, u32 lengths).
    let mut u32_offsets = BTreeSet::new();
    for off in (0..len.min(28)).step_by(4) {
        if off + 4 <= len {
            u32_offsets.insert(off);
        }
    }
    for back in [4usize, 8, 12, 16, 24, 32] {
        if let Some(off) = len.checked_sub(back) {
            u32_offsets.insert(off);
        }
    }
    for off in u32_offsets {
        for (val_name, val) in [
            ("0", 0u32),
            ("2gib", 0x8000_0000u32),
            ("u32max-1", u32::MAX - 1),
            ("u32max", u32::MAX),
        ] {
            let mut buf = valid.to_vec();
            buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
            out.push((format!("u32-{val_name}@{off}"), buf));
        }
    }

    // 7. Extreme 8-byte LE overwrites near head and tail (u64 counters, offsets, trailer sizes).
    let mut u64_offsets = BTreeSet::new();
    for off in (0..len.min(32)).step_by(8) {
        if off + 8 <= len {
            u64_offsets.insert(off);
        }
    }
    for back in [8usize, 16, 24, 32, 40, 48] {
        if let Some(off) = len.checked_sub(back) {
            u64_offsets.insert(off);
        }
    }
    for off in u64_offsets {
        for (val_name, val) in
            [("0", 0u64), ("1tib", 1u64 << 40), ("u64max-1", u64::MAX - 1), ("u64max", u64::MAX)]
        {
            let mut buf = valid.to_vec();
            buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
            out.push((format!("u64-{val_name}@{off}"), buf));
        }
    }

    out
}

fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(msg) = payload.downcast_ref::<&str>() {
        (*msg).to_owned()
    } else if let Some(msg) = payload.downcast_ref::<String>() {
        msg.clone()
    } else {
        "non-string panic payload".to_owned()
    }
}

/// Runs [`byte_mutations`] across every case in `cases` through `F::read`, recording any panic as
/// a corpus failure in `problems`.
pub(crate) fn check_family<F: Family>(cases: &[(&str, Vec<u8>)], problems: &mut Vec<String>) {
    for (name, bytes) in cases {
        for (mutation, mutated) in byte_mutations(bytes) {
            if let Err(payload) = catch_unwind(AssertUnwindSafe(|| F::read(name, &mutated))) {
                problems.push(format!(
                    "{} case {name:?} panicked on adversarial mutation {mutation:?}: {}",
                    F::FORMAT.name,
                    panic_message(payload)
                ));
                break;
            }
        }
    }
}

/// Asserts that `decode` never panics on any mutation generated by [`byte_mutations`].
pub fn assert_decoder_survives<T, E>(
    label: &str,
    valid: &[u8],
    decode: impl Fn(&[u8]) -> Result<T, E>,
) {
    for (mutation, mutated) in byte_mutations(valid) {
        if let Err(payload) = catch_unwind(AssertUnwindSafe(|| decode(&mutated))) {
            panic!(
                "{label}: decoder panicked on adversarial mutation {mutation:?}: {}",
                panic_message(payload)
            );
        }
    }
}

/// Asserts that `decode` accepts `valid` and strictly rejects (`Err`) every sampled single-bit
/// flip, strict truncation, and trailing-garbage extension without panicking.
pub fn assert_tamper_rejected<T, E: std::fmt::Debug>(
    label: &str,
    valid: &[u8],
    decode: impl Fn(&[u8]) -> Result<T, E>,
) {
    assert!(decode(valid).is_ok(), "{label}: valid input was unexpectedly rejected");

    let len = valid.len();
    let mut tamper_cases: Vec<(String, Vec<u8>)> = Vec::new();
    tamper_cases.push(("empty".to_owned(), Vec::new()));
    if len > 1 {
        tamper_cases.push((format!("truncate-{}", len - 1), valid[..len - 1].to_vec()));
        tamper_cases.push((format!("truncate-{}", len / 2), valid[..len / 2].to_vec()));
    }
    let mut trailing = valid.to_vec();
    trailing.push(0xA5);
    tamper_cases.push(("trailing-byte".to_owned(), trailing));

    let mut flip_offsets = BTreeSet::new();
    for i in 0..len.min(8) {
        flip_offsets.insert(i);
    }
    if len > 0 {
        flip_offsets.insert(len / 2);
    }
    for back in 1..=len.min(8) {
        flip_offsets.insert(len - back);
    }
    for at in flip_offsets {
        let mut flipped = valid.to_vec();
        flipped[at] ^= 0x01;
        tamper_cases.push((format!("bitflip-0x01@{at}"), flipped));
    }

    for (name, mutated) in tamper_cases {
        match catch_unwind(AssertUnwindSafe(|| decode(&mutated))) {
            // Rejection is an expected outcome for malformed input.
            Ok(Err(_)) => {}
            Ok(Ok(_)) => panic!("{label}: tampered input {name:?} was unexpectedly accepted"),
            Err(payload) => panic!(
                "{label}: decoder panicked on tampered input {name:?}: {}",
                panic_message(payload)
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boundary_generators_cover_extremes_and_limit_neighbours() {
        let u64s = boundary_u64s(1024);
        for must in [0, 1, 1023, 1024, 1025, 1 << 30, 1 << 40, u64::MAX - 1, u64::MAX] {
            assert!(u64s.contains(&must), "missing {must} in {u64s:?}");
        }
        let u32s = boundary_u32s(64);
        for must in [0, 1, 63, 64, 65, u32::MAX - 1, u32::MAX] {
            assert!(u32s.contains(&must), "missing {must} in {u32s:?}");
        }
        let u16s = boundary_u16s();
        assert!(u16s.contains(&0));
        assert!(u16s.contains(&u16::MAX));
    }

    #[test]
    fn check_family_catches_panicking_decoder() {
        struct Panicky;
        impl Family for Panicky {
            const FORMAT: crate::Format = crate::Format::new("panicky", 1, 1);
            fn write() -> Vec<(&'static str, Vec<u8>)> {
                vec![("item", vec![1, 2, 3, 4])]
            }
            fn written(_: u32, _: &str, _: &[u8]) -> Result<String, String> {
                Ok(String::new())
            }
            fn read(_: &str, bytes: &[u8]) -> Result<(), String> {
                // Deliberate unchecked index that panics on empty input.
                let _ = bytes[0];
                Ok(())
            }
        }
        let mut problems = Vec::new();
        check_family::<Panicky>(&Panicky::write(), &mut problems);
        assert_eq!(problems.len(), 1, "{problems:#?}");
        assert!(problems[0].contains("panicked on adversarial mutation"), "{}", problems[0]);
    }
}
