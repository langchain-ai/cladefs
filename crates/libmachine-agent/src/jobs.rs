// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! What the agent keeps of its commands apart from their connections, so
//! that a host whose connection was reset can attach again: each output
//! stream's bytes from where the host may still need them, and the IDs of
//! commands it forgot, so that it never runs one of those again. No threads
//! or sockets in here, so every rule is tested alone.

use std::collections::{BTreeSet, HashSet, VecDeque};

use libmachine_agent::{EAGAIN, ENOBUFS, EPROTO, OUTPUT_KEPT, OUTPUT_UNSENT};

/// The most out-of-order out-of-band signal sequence numbers kept above the
/// contiguous prefix per command before evicting the oldest entry above the
/// confirmed prefix into the indeterminate window.
const MAX_PENDING_SIGNALS: usize = 4096;

/// Classification of an incoming out-of-band signal sequence number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignalSeqStatus {
    /// Confirmed never delivered: caller should deliver the signal and then
    /// call [`SignalSeqs::record_delivered`].
    New,
    /// Confirmed already delivered: caller should reply `Done` without
    /// re-delivering.
    Duplicate,
}

/// Tracks out-of-band signal sequence numbers (`seq >= 1`) delivered to one
/// command so retries across vsock resets deliver each signal at most once
/// while concurrent out-of-order signals each deliver once (board 13561).
///
/// Separates the confirmed contiguous prefix (`contiguous`, where every
/// `1..=contiguous` was actually delivered) from the evicted floor
/// (`evicted_below >= contiguous`, which advances past abandoned gaps so a lost
/// request can never permanently block later signals like `SIGKILL`, review 449
/// #2866). Any sequence in `(contiguous + 1)..=evicted_below` is indeterminate
/// and returns `Err(EAGAIN)` rather than falsely acknowledging `Done` without
/// delivery (review 454 #2904).
#[derive(Debug, Default)]
pub(crate) struct SignalSeqs {
    /// Every sequence `1..=contiguous` was confirmed delivered.
    contiguous: u64,
    /// Evicted floor (`>= contiguous`): sequences in
    /// `(contiguous + 1)..=evicted_below` fell behind the bounded dedup window
    /// without being confirmed delivered, so they return `EAGAIN` instead of
    /// `Duplicate`.
    evicted_below: u64,
    /// Confirmed delivered sequences strictly greater than `evicted_below`,
    /// bounded to at most [`MAX_PENDING_SIGNALS`] entries.
    above: BTreeSet<u64>,
}

impl SignalSeqs {
    /// Classifies `seq`:
    /// - `Err(EPROTO)` for `seq == 0`,
    /// - `Ok(Duplicate)` when confirmed delivered (`seq <= contiguous` or in `above`),
    /// - `Err(EAGAIN)` when indeterminate (`contiguous < seq <= evicted_below`),
    /// - `Ok(New)` when fresh (`seq > evicted_below` and not in `above`).
    pub(crate) fn check(&self, seq: u64) -> Result<SignalSeqStatus, i32> {
        if seq == 0 {
            return Err(EPROTO);
        }
        if seq <= self.contiguous || self.above.contains(&seq) {
            return Ok(SignalSeqStatus::Duplicate);
        }
        if seq <= self.evicted_below {
            return Err(EAGAIN);
        }
        Ok(SignalSeqStatus::New)
    }

    /// Records `seq` as confirmed delivered, keeping `above` bounded to
    /// [`MAX_PENDING_SIGNALS`] by evicting only the single oldest entry into
    /// `evicted_below` when full so newer signals remain deduplicable and
    /// unconfirmed gaps never masquerade as delivered (review 449 #2866,
    /// review 454 #2904).
    pub(crate) fn record_delivered(&mut self, seq: u64) {
        if seq == 0 || seq <= self.contiguous || self.above.contains(&seq) {
            return;
        }
        if seq == self.contiguous.saturating_add(1) && self.evicted_below == self.contiguous {
            self.contiguous = seq;
            self.evicted_below = seq;
            self.collapse_contiguous();
            return;
        }
        if seq <= self.evicted_below {
            return;
        }
        if self.above.len() >= MAX_PENDING_SIGNALS
            && let Some(first) = self.above.pop_first()
        {
            self.evicted_below = self.evicted_below.max(first);
            if seq <= self.evicted_below {
                return;
            }
        }
        self.above.insert(seq);
        self.collapse_contiguous();
    }

    fn collapse_contiguous(&mut self) {
        if self.evicted_below != self.contiguous {
            return;
        }
        while let Some(&first) = self.above.first() {
            if first == self.contiguous.saturating_add(1) {
                self.above.pop_first();
                self.contiguous = first;
                self.evicted_below = first;
            } else {
                break;
            }
        }
    }
}

/// One output stream of a command (its stdout or stderr), by offset from
/// the command's start.
#[derive(Debug, Default)]
pub(crate) struct Stream {
    /// The bytes from `base` on.
    buf: VecDeque<u8>,
    /// The offset of `buf[0]`: what came before is no longer kept.
    base: u64,
    /// The furthest any connection has sent.
    sent: u64,
    /// The process's pipe has ended.
    pub(crate) eof: bool,
}

impl Stream {
    /// The offset after the last byte the process wrote.
    pub(crate) fn end(&self) -> u64 {
        self.base + self.buf.len() as u64
    }

    /// How much more the pump may read from the process now: reading stops
    /// [`OUTPUT_UNSENT`] ahead of what was sent, so that while no host takes
    /// the output the process waits instead of the output being lost.
    pub(crate) fn room(&self) -> usize {
        OUTPUT_UNSENT.saturating_sub((self.end() - self.sent) as usize)
    }

    /// What the process wrote.
    pub(crate) fn push(&mut self, data: &[u8]) {
        self.buf.extend(data);
    }

    /// Whether a host may send from `offset`: the errno to refuse it with if
    /// not (`ENOBUFS`: no longer kept; `EPROTO`: past what was written).
    pub(crate) fn check(&self, offset: u64) -> Result<(), i32> {
        if offset < self.base {
            Err(ENOBUFS)
        } else if offset > self.end() {
            Err(EPROTO)
        } else {
            Ok(())
        }
    }

    /// Up to `max` bytes from `offset` (which [`check`](Self::check) passed
    /// and nothing trimmed since: offsets a sender holds never fall behind
    /// what is kept, since it marks what it sends).
    pub(crate) fn chunk(&self, offset: u64, max: usize) -> Vec<u8> {
        let start = offset.saturating_sub(self.base) as usize;
        let n = (self.buf.len().saturating_sub(start)).min(max);
        self.buf.range(start..start + n).copied().collect()
    }

    /// A connection sent up to `offset`: what lies more than
    /// [`OUTPUT_KEPT`] before the furthest sent is dropped.
    pub(crate) fn mark_sent(&mut self, offset: u64) {
        self.sent = self.sent.max(offset.min(self.end()));
        let keep_from = self.sent.saturating_sub(OUTPUT_KEPT as u64);
        if keep_from > self.base {
            let n = (keep_from - self.base) as usize;
            self.buf.drain(..n);
            self.base = keep_from;
        }
    }

    /// Nobody will take the output again (the command was released): keep
    /// nothing, so that a pump reading on to the end holds no memory.
    pub(crate) fn discard(&mut self) {
        self.base = self.end();
        self.sent = self.base;
        self.buf.clear();
    }

    /// The bytes kept.
    pub(crate) fn kept(&self) -> usize {
        self.buf.len()
    }
}

/// The IDs of commands the agent forgot (their results expired, or were
/// evicted to make room) while a host might still ask for them: an `Exec`
/// of one of them must not run it again. Bounded: the oldest go first.
#[derive(Debug)]
pub(crate) struct Forgotten {
    order: VecDeque<u64>,
    set: HashSet<u64>,
    capacity: usize,
}

impl Forgotten {
    pub(crate) fn new(capacity: usize) -> Self {
        Self { order: VecDeque::new(), set: HashSet::new(), capacity }
    }

    pub(crate) fn insert(&mut self, id: u64) {
        if self.capacity == 0 || !self.set.insert(id) {
            return;
        }
        self.order.push_back(id);
        if self.order.len() > self.capacity {
            let old = self.order.pop_front().expect("not empty");
            self.set.remove(&old);
        }
    }

    pub(crate) fn contains(&self, id: u64) -> bool {
        self.set.contains(&id)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.order.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_is_read_ahead_only_so_far_and_kept_behind_what_was_sent() {
        let mut s = Stream::default();
        assert_eq!(s.room(), OUTPUT_UNSENT);
        s.push(&vec![1; OUTPUT_UNSENT]);
        assert_eq!(s.room(), 0, "nothing sent: the process waits");
        assert_eq!(s.chunk(0, 10), vec![1; 10]);
        s.mark_sent(10);
        assert_eq!(s.room(), 10);
        // Sending on keeps OUTPUT_KEPT behind the furthest sent.
        let mut written = OUTPUT_UNSENT as u64;
        while written < 4 * OUTPUT_KEPT as u64 {
            let n = s.room();
            s.push(&vec![2; n]);
            written += n as u64;
            s.mark_sent(written);
        }
        assert_eq!(s.end(), written);
        assert_eq!(s.kept(), OUTPUT_KEPT);
        assert_eq!(s.check(written - OUTPUT_KEPT as u64), Ok(()));
        assert_eq!(s.check(written - OUTPUT_KEPT as u64 - 1), Err(ENOBUFS));
        assert_eq!(s.check(written), Ok(()), "at the end: nothing more yet");
        assert_eq!(s.check(written + 1), Err(EPROTO));
    }

    #[test]
    fn a_host_attaching_again_gets_what_it_missed_in_order() {
        let mut s = Stream::default();
        let data: Vec<u8> = (0..300_000u32).map(|i| i as u8).collect();
        s.push(&data[..200_000]);
        // The first connection sent 150 000 bytes, the host got 100 000.
        s.mark_sent(150_000);
        s.push(&data[200_000..]);
        assert_eq!(s.check(100_000), Ok(()));
        let mut got = data[..100_000].to_vec();
        let mut at = 100_000;
        while at < s.end() {
            let c = s.chunk(at, 7_000);
            at += c.len() as u64;
            got.extend(c);
            s.mark_sent(at);
        }
        assert_eq!(got, data);
        // Marks behind the furthest never move it back, nor past the end.
        s.mark_sent(5);
        s.mark_sent(u64::MAX);
        assert_eq!(s.room(), OUTPUT_UNSENT);
    }

    #[test]
    fn discarded_output_holds_nothing() {
        let mut s = Stream::default();
        s.push(&[0; 1000]);
        s.discard();
        assert_eq!((s.kept(), s.end(), s.room()), (0, 1000, OUTPUT_UNSENT));
    }

    #[test]
    fn forgotten_ids_are_bounded_oldest_first() {
        let mut f = Forgotten::new(3);
        for id in [1, 2, 2, 3, 4] {
            f.insert(id);
        }
        assert_eq!(f.len(), 3);
        assert!(!f.contains(1));
        assert!(f.contains(2) && f.contains(3) && f.contains(4));
        Forgotten::new(0).insert(1);
    }

    #[test]
    fn signal_seqs_deduplicate_retries_and_allow_out_of_order() {
        let mut s = SignalSeqs::default();
        assert_eq!(s.check(0), Err(EPROTO));
        assert_eq!(s.check(1), Ok(SignalSeqStatus::New));
        s.record_delivered(1);
        assert_eq!(s.check(1), Ok(SignalSeqStatus::Duplicate), "retry of 1 is deduplicated");
        // Out-of-order 3 then 2 both deliver once, then advance contiguous prefix past 3.
        assert_eq!(s.check(3), Ok(SignalSeqStatus::New));
        s.record_delivered(3);
        assert_eq!(s.check(3), Ok(SignalSeqStatus::Duplicate));
        assert_eq!(s.check(2), Ok(SignalSeqStatus::New));
        s.record_delivered(2);
        assert_eq!(s.check(2), Ok(SignalSeqStatus::Duplicate));
        assert_eq!(s.check(3), Ok(SignalSeqStatus::Duplicate));
        assert_eq!(s.contiguous, 3);
        assert_eq!(s.evicted_below, 3);
        assert!(s.above.is_empty());

        // Missing seq 4 filled right when `above` is at capacity collapses cleanly.
        for seq in 5..5 + MAX_PENDING_SIGNALS as u64 {
            assert_eq!(s.check(seq), Ok(SignalSeqStatus::New));
            s.record_delivered(seq);
        }
        assert_eq!(s.above.len(), MAX_PENDING_SIGNALS);
        assert_eq!(s.check(4), Ok(SignalSeqStatus::New));
        s.record_delivered(4);
        assert_eq!(s.contiguous, 4 + MAX_PENDING_SIGNALS as u64);
        assert_eq!(s.evicted_below, 4 + MAX_PENDING_SIGNALS as u64);
        assert!(s.above.is_empty());

        // Review 449 #2866 & review 454 #2904: an abandoned or delayed gap (seq 1)
        // must NEVER disable later signals like SIGKILL once `MAX_PENDING_SIGNALS`
        // newer signals arrive, AND if delayed seq 1 eventually arrives after
        // eviction it MUST return `Err(EAGAIN)` rather than falsely returning
        // `Duplicate` (`Done` without delivery). Recent signals in `above` remain
        // deduplicated.
        let mut gapped = SignalSeqs::default();
        for seq in 2..=1 + MAX_PENDING_SIGNALS as u64 {
            assert_eq!(gapped.check(seq), Ok(SignalSeqStatus::New));
            gapped.record_delivered(seq);
        }
        assert_eq!(gapped.above.len(), MAX_PENDING_SIGNALS);
        let kill_seq = 2 + MAX_PENDING_SIGNALS as u64;
        assert_eq!(gapped.check(kill_seq), Ok(SignalSeqStatus::New));
        gapped.record_delivered(kill_seq);
        assert_eq!(gapped.check(kill_seq), Ok(SignalSeqStatus::Duplicate), "SIGKILL retry deduped");
        assert_eq!(
            gapped.check(kill_seq - 1),
            Ok(SignalSeqStatus::Duplicate),
            "recent signal retry still deduped"
        );
        assert_eq!(
            gapped.check(1),
            Err(EAGAIN),
            "delayed unconfirmed seq 1 must return EAGAIN, never Duplicate/Done"
        );
        assert_eq!(gapped.above.len(), MAX_PENDING_SIGNALS);

        // Sparse non-contiguous flood stays bounded at MAX_PENDING_SIGNALS.
        let mut sparse = SignalSeqs::default();
        for i in 1..=(MAX_PENDING_SIGNALS as u64 + 100) {
            let seq = i * 2;
            assert_eq!(sparse.check(seq), Ok(SignalSeqStatus::New));
            sparse.record_delivered(seq);
            assert!(sparse.above.len() <= MAX_PENDING_SIGNALS);
            assert_eq!(sparse.check(seq), Ok(SignalSeqStatus::Duplicate));
        }
    }
}
