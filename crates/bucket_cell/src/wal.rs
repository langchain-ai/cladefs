// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs's own: a host's write-ahead log of a cell (doc-14): its closed segments not yet
//! acknowledged, each stamped by its writer's chain, the very object it is to be in the bucket. A
//! segment is in the log before its upload starts, so that every segment that may land in the
//! writer's name is the log's; one leaves it once acknowledged.
//!
//! A writer taking the cell over, here after a crash or elsewhere, puts the log after the
//! cell's end ([`Wal::rebase`]), as the head it took names it (doc-7, The head; TASK-407), by
//! commits: the log keeps its start, the cell's last commit before its first segment, and the
//! cell's last commit says how far the log landed. If it is one of the log's, the log's segments
//! to it are the cell's; if it is that one, or the start, the rest are stamped again on the new
//! writer's chain, after the head's end; otherwise another writer's commits moved the cell on,
//! and the log diverged ([`Error::Diverged`]): its commits, never acknowledged, are lost once
//! `cladefsctl take` drops it. By commits, not by the keys the head names: a log stamped again on a
//! writer's chain is kept so in memory alone (TASK-165.9), a crash after finding it stamped as
//! before, at the keys of none of what landed. A head names a writer's segments only between its
//! commits, so that the log keeps a commit whole until the cell has it whole.

use crate::layout::{Chain, Footer, Head};
use crate::{Error, rules};
use std::collections::VecDeque;

/// What a writer taking a cell over found ([`Writer::taken`]): the head as it took it, what it
/// names, the cell's segments; the cell's last commit, and the forks it holds, by their
/// children and owners; and the writer's chain then, where its first segment goes, at the head's
/// end. What a host's log is put after ([`Wal::rebase`]).
///
/// [`Writer::taken`]: crate::Writer::taken
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TakenCell {
    pub head: Head,
    pub last_commit: Option<u64>,
    pub chain: Chain,
}

impl TakenCell {
    /// What a writer whose chain is `chain` found taking a cell whose head is `head`, `state` the
    /// cell's state as it names it.
    pub fn of(head: Head, state: &crate::State, chain: Chain) -> Self {
        Self { head, last_commit: state.last_commit, chain }
    }
}

/// What putting a host's log after the end of a cell took out of it ([`Wal::rebase`]).
#[derive(Debug, PartialEq, Eq)]
pub struct Rebased<T> {
    /// The segments the cell holds, landed and named by its head, by their footers, with what
    /// the host keeps of each.
    pub landed: Vec<(Footer, T)>,
}

/// A host's write-ahead log of a cell: its start, the cell's last commit before its first
/// segment, which the guest's history goes on from; then its segments, in order, by their footers,
/// with what the host keeps of each, `T`: its data, or the files holding it.
#[derive(Clone, Debug)]
pub struct Wal<T> {
    start: Option<u64>,
    segments: VecDeque<(Footer, T)>,
}

impl<T> Wal<T> {
    /// An empty log, whose next segment goes on from `start`.
    pub fn new(start: Option<u64>) -> Self {
        Self { start, segments: VecDeque::new() }
    }

    /// cladefs: the log a host's disk held, after `start`, of `segments`, in order, stamped as they
    /// were, which needn't follow each other: what follows the cell is the log's commits, and
    /// [`Wal::rebase`] stamps it anew (TASK-165.9).
    pub fn of(start: Option<u64>, segments: impl IntoIterator<Item = (Footer, T)>) -> Self {
        Self { start, segments: segments.into_iter().collect() }
    }

    /// The cell's last commit before its first segment.
    pub fn start(&self) -> Option<u64> {
        self.start
    }

    /// Its segments, in order.
    pub fn segments(&self) -> impl ExactSizeIterator<Item = &(Footer, T)> {
        self.segments.iter()
    }

    pub fn is_empty(&self) -> bool {
        self.segments.is_empty()
    }

    /// The guest's last commit: the last its segments make, or its start.
    pub fn head(&self) -> Option<u64> {
        self.heads().last().copied().flatten()
    }

    /// Adds a segment its writer closed, the next of its chain.
    pub fn push(&mut self, footer: Footer, data: T) {
        if let Some((last, _)) = self.segments.back() {
            debug_assert_eq!(
                (footer.segment, footer.epoch),
                (last.segment + 1, last.epoch),
                "a chain's"
            );
        }
        self.segments.push_back((footer, data));
    }

    /// Takes out its segments to number `through`, acknowledged, and returns them: its start is
    /// then the last commit they make.
    pub fn acknowledge(&mut self, through: u64) -> Vec<(Footer, T)> {
        let count =
            self.segments.iter().take_while(|(footer, _)| footer.segment <= through).count();
        self.take(count)
    }

    /// Takes out its first `count` segments, and returns them: its start is then the last commit
    /// they make.
    fn take(&mut self, count: usize) -> Vec<(Footer, T)> {
        self.start = self.heads()[count];
        self.segments.drain(..count).collect()
    }

    /// The guest's last commit as of each of its first `n` segments, `n` from none to all: its
    /// start, then the last commit each makes, or the one before's, for a segment that makes none
    /// (its fork's alone).
    fn heads(&self) -> Vec<Option<u64>> {
        let mut head = self.start;
        let mut heads = vec![head];
        for (footer, _) in &self.segments {
            head = footer.contents.commits.last().copied().or(head);
            heads.push(head);
        }
        heads
    }

    /// Puts the log after the end of the cell a writer took over, as `taken` says it found it,
    /// by commits: takes out and returns the segments the cell holds, those to the one ending
    /// its last commit, if it is one of the log's, and after it those making no commit, a fork's
    /// alone, whose forks the cell holds (a head names a writer's segments between commits, so
    /// that a fork's alone, after them, is the cell's as its fork is); and stamps the rest again
    /// on the writer's chain, after the head's end, their data as it was and their extents of their
    /// own at the writer's keys; the writer then takes them as it takes any segment it closed. The
    /// log's start is then the cell's last commit, which what it stamped again follows.
    ///
    /// Fails with [`Error::Diverged`], the log unchanged, if another writer's commits moved the
    /// cell on (`wal_follows`): its last commit is neither one of the log's nor its start. An
    /// empty log never diverges: taking a cell with one is how a host takes it, wherever it was.
    pub fn rebase(&mut self, taken: &TakenCell) -> Result<Rebased<T>, Error> {
        let last = taken.last_commit;
        let heads = self.heads();
        let landed = match heads.iter().position(|&head| head == last) {
            Some(landed) => landed,
            None if self.segments.is_empty() || !rules().wal_follows => 0,
            None => return Err(Error::Diverged),
        };
        let landed = self.take(landed);
        let mut chain = taken.chain;
        for (footer, _) in &mut self.segments {
            *footer = chain.close(footer.contents.clone());
        }
        self.start = taken.last_commit;
        Ok(Rebased { landed })
    }
}
