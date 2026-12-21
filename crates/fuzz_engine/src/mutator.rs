// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Deterministic PRNG, havoc/splice mutator, dictionary, and CmpLog input-to-state (I2S) solver.

use crate::sancov::CmpEntry;

const INTERESTING_8: &[u8] = &[0, 1, 2, 4, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 254, 255];
const INTERESTING_16: &[u16] = &[
    0, 1, 2, 4, 8, 16, 32, 64, 127, 128, 255, 256, 512, 1024, 4095, 4096, 4097, 32767, 32768,
    65534, 65535,
];
const INTERESTING_32: &[u32] = &[
    0,
    1,
    2,
    4,
    8,
    16,
    64,
    255,
    256,
    4095,
    4096,
    4097,
    65535,
    65536,
    0x0001_0000,
    0x0100_0000,
    0x7fff_ffff,
    0x8000_0000,
    u32::MAX - 1,
    u32::MAX,
];
const INTERESTING_64: &[u64] = &[
    0,
    1,
    2,
    4095,
    4096,
    4097,
    65535,
    65536,
    u32::MAX as u64,
    (u32::MAX as u64) + 1,
    i64::MAX as u64,
    (i64::MAX as u64) + 1,
    u64::MAX - 1,
    u64::MAX,
];

/// Fast deterministic `xoshiro256**`-style SplitMix64-seeded PRNG.
#[derive(Clone, Debug)]
pub struct Rng {
    state: u64,
}

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self { state: seed ^ 0x9e37_79b9_7f4a_7c15 }
    }

    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    #[inline]
    pub fn below(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }

    #[inline]
    pub fn byte(&mut self) -> u8 {
        self.next_u64() as u8
    }

    #[inline]
    pub fn bool(&mut self) -> bool {
        self.next_u64() & 1 != 0
    }
}

/// Dynamic token dictionary seeded from user hints and CmpLog constants.
#[derive(Default)]
pub struct Dictionary {
    tokens: Vec<Vec<u8>>,
    max_tokens: usize,
}

impl Dictionary {
    pub fn new(max_tokens: usize) -> Self {
        Self { tokens: Vec::new(), max_tokens }
    }

    pub fn push(&mut self, token: Vec<u8>) {
        if token.is_empty() || token.len() > 64 {
            return;
        }
        if self.tokens.iter().any(|existing| existing == &token) {
            return;
        }
        if self.tokens.len() < self.max_tokens {
            self.tokens.push(token);
        }
    }

    pub fn absorb_cmplog(&mut self, entries: &[CmpEntry]) {
        for &entry in entries {
            let n = usize::from(entry.size);
            if !matches!(n, 2 | 4 | 8) {
                continue;
            }
            for val in [entry.lhs, entry.rhs] {
                if val == 0 || val == u64::MAX {
                    continue;
                }
                let le = &val.to_le_bytes()[..n];
                self.push(le.to_vec());
                let be_full = val.to_be_bytes();
                let be = &be_full[8 - n..];
                if be != le {
                    self.push(be.to_vec());
                }
            }
        }
    }

    pub fn choose<'a>(&'a self, rng: &mut Rng) -> Option<&'a [u8]> {
        if self.tokens.is_empty() {
            return None;
        }
        Some(self.tokens[rng.below(self.tokens.len())].as_slice())
    }

    pub fn has_exact_len(&self, exact_len: usize) -> bool {
        self.tokens.iter().any(|t| t.len() == exact_len)
    }

    /// Picks a dictionary token whose exact byte length equals `exact_len` (so fixed-width
    /// schedule-record templates are never drowned out by 2/4/8-byte CmpLog constants).
    pub fn choose_exact_len<'a>(&'a self, exact_len: usize, rng: &mut Rng) -> Option<&'a [u8]> {
        let count = self.tokens.iter().filter(|t| t.len() == exact_len).count();
        if count == 0 {
            return None;
        }
        let target = rng.below(count);
        self.tokens.iter().filter(|t| t.len() == exact_len).nth(target).map(Vec::as_slice)
    }
}

/// Generates direct input-to-state (I2S) replacement candidates from a CmpLog trace.
///
/// For each recorded `(lhs, rhs, width)`, whenever `lhs` (or `rhs`) appears in `input` in either
/// little-endian or big-endian representation, produces a mutated candidate replacing that slice
/// with the counterpart value. This cracks multi-byte magic headers, version fields, and length
/// checks directly from compiler comparison traces.
pub fn generate_i2s_candidates(
    input: &[u8],
    entries: &[CmpEntry],
    max_candidates: usize,
) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    if input.is_empty() {
        return out;
    }
    for &entry in entries {
        if out.len() >= max_candidates {
            break;
        }
        let n = usize::from(entry.size);
        if n == 0 || n > input.len() {
            continue;
        }
        for (from, to) in [(entry.lhs, entry.rhs), (entry.rhs, entry.lhs)] {
            if from == to {
                continue;
            }
            // Little-endian match.
            let from_le = &from.to_le_bytes()[..n];
            let to_le = &to.to_le_bytes()[..n];
            if let Some(pos) = find_subslice(input, from_le) {
                let mut cand = input.to_vec();
                cand[pos..pos + n].copy_from_slice(to_le);
                out.push(cand);
                if out.len() >= max_candidates {
                    break;
                }
            }
            // Big-endian match (for widths > 1).
            if n > 1 {
                let from_be_full = from.to_be_bytes();
                let to_be_full = to.to_be_bytes();
                let from_be = &from_be_full[8 - n..];
                let to_be = &to_be_full[8 - n..];
                if from_be != from_le
                    && let Some(pos) = find_subslice(input, from_be)
                {
                    let mut cand = input.to_vec();
                    cand[pos..pos + n].copy_from_slice(to_be);
                    out.push(cand);
                    if out.len() >= max_candidates {
                        break;
                    }
                }
            }
        }
    }
    out
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Explicit record-mutation operators tracked with MOpt-style adaptive win-rate weighting
/// (adapted from Falsum's `MutOp` scheduler).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RecordMutOp {
    /// Append or insert a canonical record from the dictionary after the locked prefix.
    AppendDict,
    /// Append or insert a fresh random record after the locked prefix.
    AppendRandom,
    /// Mutate one field byte inside a suffix record (or `buggify_salt` in header bytes `8..10`).
    MutateSuffixField,
    /// Swap two records (preserving locked prefix when locked).
    SwapRecords,
    /// Keep the parent's prefix and splice in the suffix of another corpus entry.
    SpliceSuffix,
    /// Duplicate an existing record into the suffix.
    DuplicateRecord,
    /// Delete a record in the suffix (or anywhere when unlocked).
    DeleteRecord,
    /// Mutate header bytes (topology, fault mode, seed).
    MutateHeader,
    /// Rare unaligned raw byte havoc fallback.
    ByteHavoc,
}

impl RecordMutOp {
    pub const ALL: &'static [Self] = &[
        Self::AppendDict,
        Self::AppendRandom,
        Self::MutateSuffixField,
        Self::SwapRecords,
        Self::SpliceSuffix,
        Self::DuplicateRecord,
        Self::DeleteRecord,
        Self::MutateHeader,
        Self::ByteHavoc,
    ];

    const fn index(self) -> usize {
        match self {
            Self::AppendDict => 0,
            Self::AppendRandom => 1,
            Self::MutateSuffixField => 2,
            Self::SwapRecords => 3,
            Self::SpliceSuffix => 4,
            Self::DuplicateRecord => 5,
            Self::DeleteRecord => 6,
            Self::MutateHeader => 7,
            Self::ByteHavoc => 8,
        }
    }
}

/// MOpt-style sliding-window adaptive weights over [`RecordMutOp`].
#[derive(Clone, Debug)]
pub struct RecordOpStats {
    attempts: [f64; 9],
    wins: [f64; 9],
    total_attempts: u64,
}

impl Default for RecordOpStats {
    fn default() -> Self {
        Self { attempts: [0.0; 9], wins: [0.0; 9], total_attempts: 0 }
    }
}

impl RecordOpStats {
    /// Picks a mutation operator weighted by smoothed recent win rate, keeping a floor on every
    /// enabled operator and boosting prefix-extending ops when `prefix_locked` is true.
    pub fn pick(&self, prefix_locked: bool, has_dict: bool, rng: &mut Rng) -> RecordMutOp {
        let mut weights = [0.0f64; 9];
        let mut total = 0.0f64;
        for &op in RecordMutOp::ALL {
            if op == RecordMutOp::AppendDict && !has_dict {
                continue;
            }
            if prefix_locked && matches!(op, RecordMutOp::MutateHeader | RecordMutOp::ByteHavoc) {
                continue;
            }
            let idx = op.index();
            let rate = (self.wins[idx] + 1.0) / (self.attempts[idx] + 4.0);
            let floor = match op {
                RecordMutOp::AppendDict if prefix_locked => 0.35,
                RecordMutOp::AppendDict => 0.20,
                RecordMutOp::AppendRandom | RecordMutOp::MutateSuffixField => 0.12,
                RecordMutOp::ByteHavoc => 0.03,
                _ => 0.05,
            };
            let w = rate.max(floor);
            weights[idx] = w;
            total += w;
        }
        let mut at = (rng.next_u64() as f64 / u64::MAX as f64) * total;
        let mut chosen = RecordMutOp::AppendRandom;
        for &op in RecordMutOp::ALL {
            let w = weights[op.index()];
            if w <= 0.0 {
                continue;
            }
            chosen = op;
            if at < w {
                break;
            }
            at -= w;
        }
        chosen
    }

    pub fn record(&mut self, op: RecordMutOp, won: bool) {
        let idx = op.index();
        self.attempts[idx] += 1.0;
        if won {
            self.wins[idx] += 1.0;
        }
        self.total_attempts += 1;
        // Periodic exponential decay every 256 trials so weights adapt across search phases.
        if self.total_attempts.is_multiple_of(256) {
            for a in &mut self.attempts {
                *a *= 0.5;
            }
            for w in &mut self.wins {
                *w *= 0.5;
            }
        }
    }
}

fn mutate_byte_in_place(byte: &mut u8, rng: &mut Rng) {
    match rng.below(4) {
        0 => *byte ^= 1u8 << rng.below(8),
        1 => *byte = INTERESTING_8[rng.below(INTERESTING_8.len())],
        2 => *byte = byte.wrapping_add(1 + rng.below(15) as u8),
        _ => *byte = rng.byte(),
    }
}

/// Applies one guided [`RecordMutOp`] to `buf`, preserving `header_bytes + lock_prefix * record_bytes`
/// intact when `lock_prefix > 0` (Antithesis/Falsum prefix-preserving tail branching).
#[allow(clippy::too_many_arguments)]
pub fn mutate_records_guided(
    buf: &mut Vec<u8>,
    other: Option<&[u8]>,
    dict: &Dictionary,
    header_bytes: usize,
    record_bytes: usize,
    max_len: usize,
    lock_prefix: usize,
    op: RecordMutOp,
    rng: &mut Rng,
) {
    if record_bytes == 0 || max_len < header_bytes {
        mutate(buf, other, dict, max_len, rng);
        return;
    }
    if op == RecordMutOp::ByteHavoc {
        mutate(buf, other, dict, max_len, rng);
        return;
    }
    if buf.len() < header_bytes {
        buf.resize(header_bytes, 0);
        for byte in buf.iter_mut() {
            *byte = rng.byte();
        }
    }
    let tail = buf.len() - header_bytes;
    let rem = tail % record_bytes;
    if rem != 0 {
        buf.truncate(buf.len() - rem);
    }
    let max_records = (max_len - header_bytes) / record_bytes;
    let count = (buf.len() - header_bytes) / record_bytes;
    let locked = lock_prefix.min(count);

    // When locked at a prefix, 1..=2 stacked suffix mutations explore deeper multi-step tails
    // without scrambling the prefix that reached the frontier.
    let rounds = if locked > 0 && matches!(op, RecordMutOp::AppendDict | RecordMutOp::AppendRandom)
    {
        1 + rng.below(2)
    } else {
        1
    };

    for _ in 0..rounds {
        let count = (buf.len() - header_bytes) / record_bytes;
        let locked = lock_prefix.min(count);
        let suffix_len = count - locked;
        match op {
            RecordMutOp::AppendDict => {
                let mut rec = Vec::with_capacity(record_bytes);
                if let Some(tok) = dict.choose_exact_len(record_bytes, rng) {
                    rec.extend_from_slice(tok);
                    // Occasionally vary one non-tag argument byte so dictionary templates cover
                    // distinct hosts/cells/salts while preserving the op variant.
                    if record_bytes > 1 && rng.below(4) == 0 {
                        let field = 1 + rng.below(record_bytes - 1);
                        mutate_byte_in_place(&mut rec[field], rng);
                    }
                } else {
                    for _ in 0..record_bytes {
                        rec.push(rng.byte());
                    }
                }
                // Keep schedules concise and fast: insert/append up to 18 records, otherwise
                // overwrite an existing suffix record so execution speed stays high.
                let soft_cap = max_records.min(18);
                if count < soft_cap || suffix_len == 0 && count < max_records {
                    let insert_at = locked + rng.below(suffix_len + 1);
                    let pos = header_bytes + insert_at * record_bytes;
                    buf.splice(pos..pos, rec);
                } else if suffix_len > 0 {
                    let replace_at = locked + rng.below(suffix_len);
                    let pos = header_bytes + replace_at * record_bytes;
                    buf[pos..pos + record_bytes].copy_from_slice(&rec);
                }
            }
            RecordMutOp::AppendRandom => {
                let mut rec = Vec::with_capacity(record_bytes);
                for _ in 0..record_bytes {
                    rec.push(rng.byte());
                }
                let soft_cap = max_records.min(18);
                if count < soft_cap || suffix_len == 0 && count < max_records {
                    let insert_at = locked + rng.below(suffix_len + 1);
                    let pos = header_bytes + insert_at * record_bytes;
                    buf.splice(pos..pos, rec);
                } else if suffix_len > 0 {
                    let replace_at = locked + rng.below(suffix_len);
                    let pos = header_bytes + replace_at * record_bytes;
                    buf[pos..pos + record_bytes].copy_from_slice(&rec);
                }
            }
            RecordMutOp::MutateSuffixField => {
                // 25% of the time when header >= 6, perturb only the buggify_salt bytes (4..6)
                // to explore alternate BUGGIFY interleavings from the exact same prefix!
                if header_bytes >= 6 && rng.below(4) == 0 {
                    let idx = 4 + rng.below(2);
                    mutate_byte_in_place(&mut buf[idx], rng);
                } else if suffix_len > 0 {
                    let rec = locked + rng.below(suffix_len);
                    let field = rng.below(record_bytes);
                    let idx = header_bytes + rec * record_bytes + field;
                    mutate_byte_in_place(&mut buf[idx], rng);
                } else if count < max_records {
                    // Nothing in suffix yet: append one dictionary/random record instead of no-op.
                    let mut rec = Vec::with_capacity(record_bytes);
                    if let Some(tok) = dict.choose_exact_len(record_bytes, rng) {
                        rec.extend_from_slice(tok);
                    } else {
                        for _ in 0..record_bytes {
                            rec.push(rng.byte());
                        }
                    }
                    buf.extend_from_slice(&rec);
                }
            }
            RecordMutOp::SwapRecords => {
                let lo = if suffix_len >= 2 { locked } else { 0 };
                let span = count - lo;
                if span >= 2 {
                    let a = lo + rng.below(span);
                    let mut b = lo + rng.below(span - 1);
                    if b >= a {
                        b += 1;
                    }
                    let start_a = header_bytes + a * record_bytes;
                    let start_b = header_bytes + b * record_bytes;
                    for offset in 0..record_bytes {
                        buf.swap(start_a + offset, start_b + offset);
                    }
                }
            }
            RecordMutOp::SpliceSuffix => {
                if let Some(other) = other
                    && other.len() >= header_bytes + record_bytes
                {
                    let other_count = (other.len() - header_bytes) / record_bytes;
                    let split_a = locked + rng.below(suffix_len + 1);
                    let split_b = rng.below(other_count);
                    buf.truncate(header_bytes + split_a * record_bytes);
                    let take_recs =
                        (other_count - split_b).min(max_records.saturating_sub(split_a));
                    let start_b = header_bytes + split_b * record_bytes;
                    buf.extend_from_slice(&other[start_b..start_b + take_recs * record_bytes]);
                }
            }
            RecordMutOp::DuplicateRecord if count > 0 && count < max_records => {
                let src_idx = rng.below(count);
                let src = header_bytes + src_idx * record_bytes;
                let rec = buf[src..src + record_bytes].to_vec();
                let dst_idx = locked + rng.below(suffix_len + 1);
                let dst = header_bytes + dst_idx * record_bytes;
                buf.splice(dst..dst, rec);
            }
            RecordMutOp::DeleteRecord => {
                if suffix_len > 0 && count > 1 {
                    let rec = locked + rng.below(suffix_len);
                    let start = header_bytes + rec * record_bytes;
                    buf.drain(start..start + record_bytes);
                } else if locked == 0 && count > 1 {
                    let rec = rng.below(count);
                    let start = header_bytes + rec * record_bytes;
                    buf.drain(start..start + record_bytes);
                }
            }
            RecordMutOp::MutateHeader if header_bytes > 0 => {
                let flips = 1 + rng.below(2);
                for _ in 0..flips {
                    let idx = rng.below(header_bytes);
                    mutate_byte_in_place(&mut buf[idx], rng);
                }
            }
            _ => {}
        }
    }
    if buf.len() > max_len {
        buf.truncate(max_len);
    }
}

/// Structure-preserving mutation for byte tapes organized as a fixed-size header followed by
/// fixed-width operation records (`header_bytes + N * record_bytes`).
///
/// Preserves record alignment across insert, delete, swap, duplicate, and cross-over splice
/// mutations so mutating one op in a distributed simulation schedule does not scramble every
/// trailing op, while still allowing occasional unaligned byte havoc (via `mutate`) to test
/// truncation and edge lengths.
pub fn mutate_records(
    buf: &mut Vec<u8>,
    other: Option<&[u8]>,
    dict: &Dictionary,
    header_bytes: usize,
    record_bytes: usize,
    max_len: usize,
    rng: &mut Rng,
) {
    if record_bytes == 0 || max_len < header_bytes {
        mutate(buf, other, dict, max_len, rng);
        return;
    }
    // 20% of the time fall back to raw byte havoc to cover unaligned/truncated edge inputs.
    if rng.below(5) == 0 {
        mutate(buf, other, dict, max_len, rng);
        return;
    }

    if buf.len() < header_bytes {
        buf.resize(header_bytes, 0);
        for byte in buf.iter_mut() {
            *byte = rng.byte();
        }
    }
    // Snap trailing partial bytes to a clean record boundary.
    let tail = buf.len() - header_bytes;
    let rem = tail % record_bytes;
    if rem != 0 {
        buf.truncate(buf.len() - rem);
    }

    let max_records = (max_len - header_bytes) / record_bytes;
    let steps = 1 + rng.below(4);
    for _ in 0..steps {
        let count = (buf.len() - header_bytes) / record_bytes;
        match rng.below(8) {
            // Mutate 1..=2 bytes in the fixed header (topology, flags, seed, fault config).
            0 if header_bytes > 0 => {
                let idx = rng.below(header_bytes);
                match rng.below(4) {
                    0 => buf[idx] ^= 1u8 << rng.below(8),
                    1 => buf[idx] = INTERESTING_8[rng.below(INTERESTING_8.len())],
                    2 => buf[idx] = buf[idx].wrapping_add(1 + rng.below(15) as u8),
                    _ => buf[idx] = rng.byte(),
                }
            }
            // Mutate one field inside an existing op record.
            1 if count > 0 => {
                let rec = rng.below(count);
                let field = rng.below(record_bytes);
                let idx = header_bytes + rec * record_bytes + field;
                match rng.below(4) {
                    0 => buf[idx] ^= 1u8 << rng.below(8),
                    1 => buf[idx] = INTERESTING_8[rng.below(INTERESTING_8.len())],
                    2 => buf[idx] = buf[idx].wrapping_add(1 + rng.below(15) as u8),
                    _ => buf[idx] = rng.byte(),
                }
            }
            // Insert one fresh record (or dictionary record) at a record boundary.
            2 if count < max_records => {
                let pos = header_bytes + rng.below(count + 1) * record_bytes;
                let mut rec = Vec::with_capacity(record_bytes);
                if let Some(tok) = dict.choose(rng)
                    && tok.len() == record_bytes
                    && rng.bool()
                {
                    rec.extend_from_slice(tok);
                } else {
                    for _ in 0..record_bytes {
                        rec.push(rng.byte());
                    }
                }
                buf.splice(pos..pos, rec);
            }
            // Delete one whole op record.
            3 if count > 1 => {
                let rec = rng.below(count);
                let start = header_bytes + rec * record_bytes;
                buf.drain(start..start + record_bytes);
            }
            // Swap two op records (crucial for exploring crash/drain/takeover orderings).
            4 if count >= 2 => {
                let a = rng.below(count);
                let mut b = rng.below(count - 1);
                if b >= a {
                    b += 1;
                }
                let start_a = header_bytes + a * record_bytes;
                let start_b = header_bytes + b * record_bytes;
                for offset in 0..record_bytes {
                    buf.swap(start_a + offset, start_b + offset);
                }
            }
            // Duplicate an existing op record at another record boundary.
            5 if count > 0 && count < max_records => {
                let src = header_bytes + rng.below(count) * record_bytes;
                let rec = buf[src..src + record_bytes].to_vec();
                let dst = header_bytes + rng.below(count + 1) * record_bytes;
                buf.splice(dst..dst, rec);
            }
            // Record-aligned splice with another corpus schedule.
            6 => {
                if let Some(other) = other
                    && other.len() >= header_bytes + record_bytes
                {
                    let other_count = (other.len() - header_bytes) / record_bytes;
                    let split_a = rng.below(count + 1);
                    let split_b = rng.below(other_count);
                    buf.truncate(header_bytes + split_a * record_bytes);
                    let take_recs =
                        (other_count - split_b).min(max_records.saturating_sub(split_a));
                    let start_b = header_bytes + split_b * record_bytes;
                    buf.extend_from_slice(&other[start_b..start_b + take_recs * record_bytes]);
                }
            }
            // Overwrite one entire op record with a dictionary record or fresh op.
            _ if count > 0 => {
                let start = header_bytes + rng.below(count) * record_bytes;
                if let Some(tok) = dict.choose(rng)
                    && tok.len() == record_bytes
                {
                    buf[start..start + record_bytes].copy_from_slice(tok);
                } else {
                    for b in &mut buf[start..start + record_bytes] {
                        *b = rng.byte();
                    }
                }
            }
            _ => {}
        }
    }
    if buf.len() > max_len {
        buf.truncate(max_len);
    }
}

/// Applies 1..=8 stacked havoc mutations to `buf`, optionally splicing with `other` and
/// injecting tokens from `dict`.
pub fn mutate(
    buf: &mut Vec<u8>,
    other: Option<&[u8]>,
    dict: &Dictionary,
    max_len: usize,
    rng: &mut Rng,
) {
    let steps = 1 + rng.below(6);
    for _ in 0..steps {
        if buf.is_empty() {
            let add = 1 + rng.below(16.min(max_len.max(1)));
            for _ in 0..add {
                buf.push(rng.byte());
            }
            continue;
        }

        match rng.below(14) {
            // Flip 1 bit.
            0 => {
                let idx = rng.below(buf.len());
                buf[idx] ^= 1u8 << rng.below(8);
            }
            // Flip 1 byte.
            1 => {
                let idx = rng.below(buf.len());
                buf[idx] ^= 0xff;
            }
            // Replace 1 byte with random byte.
            2 => {
                let idx = rng.below(buf.len());
                buf[idx] = rng.byte();
            }
            // Interesting 8-bit value.
            3 => {
                let idx = rng.below(buf.len());
                buf[idx] = INTERESTING_8[rng.below(INTERESTING_8.len())];
            }
            // Interesting 16-bit value (LE or BE).
            4 if buf.len() >= 2 => {
                let idx = rng.below(buf.len() - 1);
                let v = INTERESTING_16[rng.below(INTERESTING_16.len())];
                let bytes = if rng.bool() { v.to_le_bytes() } else { v.to_be_bytes() };
                buf[idx..idx + 2].copy_from_slice(&bytes);
            }
            // Interesting 32-bit value (LE or BE).
            5 if buf.len() >= 4 => {
                let idx = rng.below(buf.len() - 3);
                let v = INTERESTING_32[rng.below(INTERESTING_32.len())];
                let bytes = if rng.bool() { v.to_le_bytes() } else { v.to_be_bytes() };
                buf[idx..idx + 4].copy_from_slice(&bytes);
            }
            // Interesting 64-bit value (LE or BE).
            6 if buf.len() >= 8 => {
                let idx = rng.below(buf.len() - 7);
                let v = INTERESTING_64[rng.below(INTERESTING_64.len())];
                let bytes = if rng.bool() { v.to_le_bytes() } else { v.to_be_bytes() };
                buf[idx..idx + 8].copy_from_slice(&bytes);
            }
            // Small arithmetic add/sub on 8/16/32-bit word.
            7 => {
                let delta = 1 + rng.below(35) as u32;
                let sub = rng.bool();
                if buf.len() >= 4 && rng.bool() {
                    let idx = rng.below(buf.len() - 3);
                    let le = rng.bool();
                    let cur = if le {
                        u32::from_le_bytes([buf[idx], buf[idx + 1], buf[idx + 2], buf[idx + 3]])
                    } else {
                        u32::from_be_bytes([buf[idx], buf[idx + 1], buf[idx + 2], buf[idx + 3]])
                    };
                    let next = if sub { cur.wrapping_sub(delta) } else { cur.wrapping_add(delta) };
                    let bytes = if le { next.to_le_bytes() } else { next.to_be_bytes() };
                    buf[idx..idx + 4].copy_from_slice(&bytes);
                } else {
                    let idx = rng.below(buf.len());
                    buf[idx] = if sub {
                        buf[idx].wrapping_sub(delta as u8)
                    } else {
                        buf[idx].wrapping_add(delta as u8)
                    };
                }
            }
            // Delete a slice.
            8 if buf.len() > 1 => {
                let start = rng.below(buf.len());
                let max_del = (buf.len() - start).min(64).max(1);
                let del_len = 1 + rng.below(max_del);
                buf.drain(start..start + del_len);
            }
            // Insert random bytes.
            9 if buf.len() < max_len => {
                let pos = rng.below(buf.len() + 1);
                let room = (max_len - buf.len()).min(32);
                let ins_len = 1 + rng.below(room);
                let mut extra = Vec::with_capacity(ins_len);
                if rng.bool() {
                    let fill = rng.byte();
                    extra.resize(ins_len, fill);
                } else {
                    for _ in 0..ins_len {
                        extra.push(rng.byte());
                    }
                }
                buf.splice(pos..pos, extra);
            }
            // Duplicate / copy a chunk within `buf`.
            10 if buf.len() >= 2 => {
                let src = rng.below(buf.len());
                let chunk_len = 1 + rng.below((buf.len() - src).min(32));
                let chunk = buf[src..src + chunk_len].to_vec();
                if rng.bool() && buf.len() + chunk_len <= max_len {
                    let dst = rng.below(buf.len() + 1);
                    buf.splice(dst..dst, chunk);
                } else if buf.len() >= chunk_len {
                    let dst = rng.below(buf.len() - chunk_len + 1);
                    buf[dst..dst + chunk_len].copy_from_slice(&chunk);
                }
            }
            // Overwrite or insert dictionary token (from user hints or CmpLog).
            11 => {
                if let Some(tok) = dict.choose(rng) {
                    if rng.bool() && buf.len() >= tok.len() {
                        let pos = rng.below(buf.len() - tok.len() + 1);
                        buf[pos..pos + tok.len()].copy_from_slice(tok);
                    } else if buf.len() + tok.len() <= max_len {
                        let pos = rng.below(buf.len() + 1);
                        buf.splice(pos..pos, tok.iter().copied());
                    }
                }
            }
            // Cross-over splice with another corpus input.
            12 => {
                if let Some(other) = other
                    && !other.is_empty()
                {
                    let split_a = rng.below(buf.len() + 1);
                    let split_b = rng.below(other.len());
                    buf.truncate(split_a);
                    let take = (other.len() - split_b).min(max_len.saturating_sub(buf.len()));
                    buf.extend_from_slice(&other[split_b..split_b + take]);
                }
            }
            // Truncate to a prefix or grow with zeros.
            _ => {
                if rng.bool() && buf.len() > 1 {
                    let new_len = rng.below(buf.len());
                    buf.truncate(new_len);
                } else if buf.len() < max_len {
                    let add = 1 + rng.below((max_len - buf.len()).min(64));
                    buf.resize(buf.len() + add, 0);
                }
            }
        }
    }
    if buf.len() > max_len {
        buf.truncate(max_len);
    }
}
