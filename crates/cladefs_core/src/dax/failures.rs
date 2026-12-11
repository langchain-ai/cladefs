// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs: a vCPU's accesses that fail, as `KVM_RUN` does with `EFAULT` where a DAX window's
//! memory is inaccessible, and when the VMM gives up on them (TASK-187).
//!
//! The second stage makes memory inaccessible for a moment as it changes it, so that a fault
//! between its system calls fails rather than resolving wrongly (`dax::uffd`): the VMM retries the
//! access, which goes through once the change is done. It makes it so for good where the guest
//! strays, its access to a page the window maps nothing at withheld, or a write past its private
//! pages refused: the access never goes through, and the VMM stops the VM, the guest's doing
//! (Firecracker's exit status 159).
//!
//! An access is given up on once it has failed for [`AccessFailures::PATIENCE`], each failure
//! within [`AccessFailures::IN_A_ROW`] of the last. Other exits of the vCPU between them don't end
//! the run: a vCPU retrying an access takes the guest's interrupts each time it enters it, whose
//! handlers exit to the VMM, a virtio device's reading its interrupt status. Firecracker ended a
//! run at any such exit once, and the vCPU taking the devices' interrupts failed a dozen times,
//! exited, failed again, for as long as the guest ran, never giving up (GCE r621, r622, r641).

use std::time::{Duration, Instant};

/// cladefs: a vCPU's accesses failing (see the module docs): the run of them it is in, if any.
#[derive(Debug, Default)]
pub struct AccessFailures {
    run: Option<FailingRun>,
}

/// cladefs: a run of a vCPU's accesses failing, each within [`AccessFailures::IN_A_ROW`] of the
/// last.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FailingRun {
    /// When the first failed.
    pub first: Instant,
    /// When the last failed.
    pub last: Instant,
    /// How many failed.
    pub failures: u64,
    /// How many of the vCPU's runs among them exited otherwise.
    pub exits: u64,
}

/// cladefs: what a vCPU does with an access that failed ([`AccessFailures::failed`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// Retries it: the window may be changing its memory.
    Retry {
        /// The run of failures before it, if this one is too long after it to be the same
        /// access's, which ended it.
        ended: Option<FailingRun>,
    },
    /// Gives up on it, the guest's access refused: it has failed for [`AccessFailures::PATIENCE`].
    GiveUp(FailingRun),
}

impl AccessFailures {
    /// How long a vCPU retries an access that keeps failing.
    pub const PATIENCE: Duration = Duration::from_secs(1);
    /// How soon after the last a failure is of the same run.
    pub const IN_A_ROW: Duration = Duration::from_millis(10);

    /// The vCPU's access failed at `now`: whether to retry it or give up on it. On Linux, a retry
    /// has the second stages lift what they restricted for workers' writes first
    /// ([`guest_access_failed`](crate::guest_access_failed)), so that a write they kept from
    /// faulting faults as one.
    pub fn failed(&mut self, now: Instant) -> Failure {
        let ended = self.run.take_if(|run| now - run.last >= Self::IN_A_ROW);
        let run =
            self.run.get_or_insert(FailingRun { first: now, last: now, failures: 0, exits: 0 });
        (run.last, run.failures) = (now, run.failures + 1);
        if now - run.first >= Self::PATIENCE {
            return Failure::GiveUp(*run);
        }
        #[cfg(target_os = "linux")]
        crate::guest_access_failed();
        Failure::Retry { ended }
    }

    /// The vCPU ran, exiting otherwise than failing, at `now`, read only if it is in a run: the
    /// exit counted among the run's failures, or the run, if it has ended.
    pub fn ran(&mut self, now: impl FnOnce() -> Instant) -> Option<FailingRun> {
        let run = self.run.as_mut()?;
        if now() - run.last < Self::IN_A_ROW {
            run.exits += 1;
            return None;
        }
        self.run.take()
    }
}
