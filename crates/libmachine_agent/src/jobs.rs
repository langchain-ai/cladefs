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
