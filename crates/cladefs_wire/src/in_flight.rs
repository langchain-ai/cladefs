// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! In-flight byte accounting for a tenant's VM connections (TASK-149.35).

use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};

/// Where an [`InFlight`]'s default budget comes from when no per-tenant budget is set.
pub enum DefaultBudget {
    /// Fixed byte ceiling.
    Fixed(u64),
    /// Dynamically updated shared byte ceiling.
    Shared(Arc<AtomicU64>),
}

impl DefaultBudget {
    fn get(&self) -> u64 {
        match self {
            Self::Fixed(bytes) => *bytes,
            Self::Shared(shared) => shared.load(Ordering::Relaxed),
        }
    }
}

/// cladefs: what a tenant's connections have the daemon hold of its VM processes' requests together
/// (TASK-149.35).
pub struct InFlight {
    held: AtomicU64,
    /// Its budget, or 0, its default's.
    budget: AtomicU64,
    /// cladefs: the most the governor allows it, or `u64::MAX`.
    governed: AtomicU64,
    /// The most it held, which the tests measure.
    peak: AtomicU64,
    /// How many takes found no room at once and waited for it, which the tests measure: a
    /// tenant another leaves room never waits (board 17162), however slow its host.
    waited: AtomicU64,
    /// How many takes wait for room now, which the tests measure: a tenant whose requests are each
    /// held or waiting holds all it may (board 17875).
    waiting: AtomicU64,
    /// What says it held less, or its budget grew.
    less: event_listener::Event,
    /// cladefs: its budget unless set.
    default: DefaultBudget,
    /// cladefs: a tenant's, what every tenant's together hold within too.
    within: Option<Arc<InFlight>>,
    /// Per-member share kept available in `within` before other members borrow above their own
    /// share (mirrors `RESERVED_CONNECTIONS`, board 17162).
    reserved: u64,
    /// Live member pools sharing this parent pool, also serializing multi-pool admission checks.
    members: Mutex<Vec<Weak<InFlight>>>,
}

impl InFlight {
    /// Creates a root [`InFlight`] counter with the given default budget. Member pools sharing a
    /// parent must be created via [`InFlight::within`] so they are registered and keep a reserved
    /// share.
    pub fn made(default: DefaultBudget) -> Self {
        Self {
            held: AtomicU64::new(0),
            budget: AtomicU64::new(0),
            governed: AtomicU64::new(u64::MAX),
            peak: AtomicU64::new(0),
            waited: AtomicU64::new(0),
            waiting: AtomicU64::new(0),
            less: event_listener::Event::new(),
            default,
            within: None,
            reserved: 0,
            members: Mutex::new(Vec::new()),
        }
    }

    /// Creates a member [`InFlight`] counter sharing `parent`, reserving `reserved` bytes of
    /// `parent` for this member before other members can borrow past their own reserved shares
    /// (board 17162).
    pub fn within(parent: &Arc<InFlight>, default: DefaultBudget, reserved: u64) -> Arc<Self> {
        let child = Arc::new(Self {
            held: AtomicU64::new(0),
            budget: AtomicU64::new(0),
            governed: AtomicU64::new(u64::MAX),
            peak: AtomicU64::new(0),
            waited: AtomicU64::new(0),
            waiting: AtomicU64::new(0),
            less: event_listener::Event::new(),
            default,
            within: Some(Arc::clone(parent)),
            reserved,
            members: Mutex::new(Vec::new()),
        });
        let mut members = parent.members.lock().unwrap();
        members.retain(|w| w.strong_count() > 0);
        members.push(Arc::downgrade(&child));
        child
    }

    /// cladefs: the governor allows it `bytes` at most, a payload's at least (board 8465).
    pub fn govern(&self, bytes: u64) {
        let bytes = bytes.max(crate::wire::MAX_PAYLOAD);
        if self.governed.swap(bytes, Ordering::Relaxed) < bytes {
            self.changed();
        }
    }

    /// What it holds.
    pub fn held(&self) -> u64 {
        self.held.load(Ordering::Relaxed)
    }

    /// The most it held.
    pub fn peak(&self) -> u64 {
        self.peak.load(Ordering::Relaxed)
    }

    /// How many of its takes waited for room.
    pub fn waited(&self) -> u64 {
        self.waited.load(Ordering::Relaxed)
    }

    /// How many of its takes wait for room now: until they hold it, or are given up on.
    pub fn waiting(&self) -> u64 {
        self.waiting.load(Ordering::Relaxed)
    }

    /// Counts a take that found no room at once, waiting until the guard returned is dropped: when
    /// it holds its bytes, or its future is (a connection ending while it waits).
    fn wait(&self) -> Waiting<'_> {
        self.waited.fetch_add(1, Ordering::Relaxed);
        self.waiting.fetch_add(1, Ordering::Relaxed);
        Waiting(&self.waiting)
    }

    /// Its budget: its own, or its default; no more than the governor allows, and for a member of
    /// a shared total pool, capped at half the shared total (at least one `MAX_PAYLOAD`, board
    /// 17162) so one tenant cannot monopolize a governed total.
    pub fn budget(&self) -> u64 {
        let own = match self.budget.load(Ordering::Relaxed) {
            0 => self.default.get(),
            budget => budget,
        }
        .min(self.governed.load(Ordering::Relaxed));
        match &self.within {
            Some(within) => own.min((within.budget() / 2).max(crate::wire::MAX_PAYLOAD)),
            None => own,
        }
    }

    /// Sets or clears an explicit per-tenant budget override.
    pub fn set_budget(&self, bytes: Option<u64>) {
        self.budget.store(bytes.unwrap_or(0), Ordering::Relaxed);
        self.changed();
    }

    /// Tells those waiting within its budget that there may be enough.
    pub fn changed(&self) {
        self.less.notify(usize::MAX);
    }

    /// Holds `bytes` more, within its budget or not: what the daemon queued for a VM process, which
    /// it holds whatever. cladefs: and every tenant's, a tenant's.
    pub fn add(&self, bytes: u64) {
        let held = self.held.fetch_add(bytes, Ordering::Relaxed) + bytes;
        self.peak.fetch_max(held, Ordering::Relaxed);
        if let Some(within) = &self.within {
            within.add(bytes);
        }
    }

    /// Holds `bytes` fewer. cladefs: and every tenant's, a tenant's.
    pub fn sub(&self, bytes: u64) {
        if bytes > 0 {
            self.held.fetch_sub(bytes, Ordering::Relaxed);
            self.changed();
            if let Some(within) = &self.within {
                within.sub(bytes);
            }
        }
    }

    /// Holds `bytes` more on a standalone/root pool, if they are within its budget, or it holds
    /// nothing.
    fn try_take_root(&self, bytes: u64) -> bool {
        let _guard = self.members.lock().unwrap();
        let held = self.held.load(Ordering::Relaxed);
        let budget = self.budget();
        if held != 0 && held.saturating_add(bytes) > budget {
            return false;
        }
        let now = self.held.fetch_add(bytes, Ordering::Relaxed).saturating_add(bytes);
        self.peak.fetch_max(now, Ordering::Relaxed);
        true
    }

    /// Atomically checks both this member's budget and `within`'s budget (preserving every other
    /// live member's unspent reserved share when this member borrows above its own `reserved`
    /// share) and commits `bytes` to both counters if admitted.
    fn try_take_within(&self, within: &InFlight, bytes: u64) -> bool {
        let mut members = within.members.lock().unwrap();
        let own = self.held.load(Ordering::Relaxed);
        let own_budget = self.budget();
        let own_after = own.saturating_add(bytes);
        if own != 0 && own_after > own_budget {
            return false;
        }
        let total_held = within.held.load(Ordering::Relaxed);
        let total_budget = within.budget();
        let fits = if own_after <= self.reserved {
            total_held == 0 || total_held.saturating_add(bytes) <= total_budget
        } else {
            let mut other_kept: u64 = 0;
            members.retain(|w| {
                let Some(member) = w.upgrade() else {
                    return false;
                };
                if !std::ptr::eq(Arc::as_ptr(&member), self as *const Self) {
                    let member_held = member.held.load(Ordering::Relaxed);
                    let member_reserved = member.reserved.min(member.budget());
                    other_kept =
                        other_kept.saturating_add(member_reserved.saturating_sub(member_held));
                }
                true
            });
            total_held == 0
                || total_held.saturating_add(bytes).saturating_add(other_kept) <= total_budget
        };
        if !fits {
            return false;
        }
        let own_now = self.held.fetch_add(bytes, Ordering::Relaxed).saturating_add(bytes);
        self.peak.fetch_max(own_now, Ordering::Relaxed);
        let total_now = within.held.fetch_add(bytes, Ordering::Relaxed).saturating_add(bytes);
        within.peak.fetch_max(total_now, Ordering::Relaxed);
        true
    }

    /// Holds `bytes` more, once they are within its budget, or it holds nothing: waiting, holding
    /// no thread, until then. cladefs: a tenant's and every tenant's together (boards 8465,
    /// 17162), checked atomically so waiting leaks no reservation and never hides another member's
    /// reserved share.
    pub async fn take(&self, bytes: u64) {
        let Some(within) = &self.within else {
            if self.try_take_root(bytes) {
                return;
            }
            let _waiting = self.wait();
            loop {
                if self.try_take_root(bytes) {
                    return;
                }
                let less = self.less.listen();
                if self.try_take_root(bytes) {
                    return;
                }
                less.await;
            }
        };
        if self.try_take_within(within, bytes) {
            return;
        }
        let _waiting = self.wait();
        loop {
            if self.try_take_within(within, bytes) {
                return;
            }
            let own_less = self.less.listen();
            let total_less = within.less.listen();
            if self.try_take_within(within, bytes) {
                return;
            }
            wait_either(own_less, total_less).await;
        }
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        if let Some(within) = &self.within {
            within.changed();
        }
    }
}

/// A take waiting for room: [`InFlight::waiting`] counts it until it is dropped.
struct Waiting<'a>(&'a AtomicU64);

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn wait_either(a: event_listener::EventListener, b: event_listener::EventListener) {
    let mut a = std::pin::pin!(a);
    let mut b = std::pin::pin!(b);
    std::future::poll_fn(|cx| {
        if a.as_mut().poll(cx).is_ready() || b.as_mut().poll(cx).is_ready() {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
}
