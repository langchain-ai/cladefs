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
        let prev = self.governed.swap(bytes, Ordering::Relaxed);
        if prev < bytes {
            self.changed();
        } else if prev > bytes
            && let Some(within) = &self.within
        {
            // Lowering a member's budget can shrink its effective reserved share
            // (`reserved.min(budget)`), freeing shared pool room for waiting sibling borrowers.
            within.changed();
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

    /// Tells those waiting within its budget that there may be enough. When this pool is a member
    /// of a shared parent pool, also wakes waiters on the parent because reducing a member's
    /// budget can shrink its effective reserved share and admit waiting sibling borrowers.
    pub fn changed(&self) {
        self.less.notify(usize::MAX);
        if let Some(within) = &self.within {
            within.less.notify(usize::MAX);
        }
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

    /// Non-blocking attempt to hold `bytes` more if within budget (or currently empty).
    pub fn try_take(&self, bytes: u64) -> bool {
        if bytes == 0 {
            return true;
        }
        match &self.within {
            Some(within) => self.try_take_within(within, bytes),
            None => self.try_take_root(bytes),
        }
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

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};

    const M: u64 = crate::wire::MAX_PAYLOAD;

    fn edge_bytes() -> impl Strategy<Value = u64> {
        prop_oneof![
            4 => prop_oneof![
                Just(0u64),
                Just(1u64),
                Just(M / 4),
                Just(M / 2),
                Just(M - 1),
                Just(M),
                Just(M + 1),
                Just(2 * M),
                Just(4 * M),
            ],
            4 => 0u64..=(6 * M),
            // Over-budget saturation edge.
            2 => prop_oneof![Just(u64::MAX - 1), Just(u64::MAX)],
        ]
    }

    fn edge_budget() -> impl Strategy<Value = u64> {
        prop_oneof![
            5 => prop_oneof![
                Just(0u64),
                Just(1u64),
                Just(M / 2),
                Just(M - 1),
                Just(M),
                Just(M + 1),
                Just(2 * M),
                Just(4 * M),
                Just(8 * M),
                Just(16 * M),
            ],
            5 => 0u64..=(24 * M),
        ]
    }

    #[derive(Clone, Debug)]
    enum MultiOp {
        TryTake { tenant: usize, bytes: u64 },
        StartAsyncTake { tenant: usize, bytes: u64 },
        PollWaiter { idx: usize },
        DropWaiter { idx: usize },
        ReleasePermit { idx: usize },
        SetTenantBudget { tenant: usize, budget: Option<u64> },
        SetParentBudget { budget: Option<u64> },
        SetParentDefault { bytes: u64 },
        SetTenantDefault { tenant: usize, bytes: u64 },
        GovernParent { bytes: u64 },
        GovernTenant { tenant: usize, bytes: u64 },
        DropTenant { tenant: usize },
        RespawnTenant { tenant: usize, reserved: u64, default_bytes: u64 },
    }

    fn multi_ops(num_tenants: usize) -> impl Strategy<Value = Vec<MultiOp>> {
        let tid = 0..num_tenants;
        let op = prop_oneof![
            6 => (tid.clone(), edge_bytes())
                .prop_map(|(tenant, bytes)| MultiOp::TryTake { tenant, bytes }),
            4 => (tid.clone(), edge_bytes())
                .prop_map(|(tenant, bytes)| MultiOp::StartAsyncTake { tenant, bytes }),
            4 => any::<usize>().prop_map(|idx| MultiOp::PollWaiter { idx }),
            3 => any::<usize>().prop_map(|idx| MultiOp::DropWaiter { idx }),
            5 => any::<usize>().prop_map(|idx| MultiOp::ReleasePermit { idx }),
            2 => (tid.clone(), prop::option::of(edge_budget()))
                .prop_map(|(tenant, budget)| MultiOp::SetTenantBudget { tenant, budget }),
            2 => prop::option::of(edge_budget())
                .prop_map(|budget| MultiOp::SetParentBudget { budget }),
            1 => edge_budget().prop_map(|bytes| MultiOp::SetParentDefault { bytes }),
            1 => (tid.clone(), edge_budget())
                .prop_map(|(tenant, bytes)| MultiOp::SetTenantDefault { tenant, bytes }),
            2 => prop_oneof![edge_budget(), Just(u64::MAX)]
                .prop_map(|bytes| MultiOp::GovernParent { bytes }),
            2 => (tid.clone(), prop_oneof![edge_budget(), Just(u64::MAX)])
                .prop_map(|(tenant, bytes)| MultiOp::GovernTenant { tenant, bytes }),
            1 => tid.clone().prop_map(|tenant| MultiOp::DropTenant { tenant }),
            1 => (tid, edge_budget(), edge_budget()).prop_map(|(tenant, reserved, default_bytes)| {
                MultiOp::RespawnTenant { tenant, reserved, default_bytes }
            }),
        ];
        prop::collection::vec(op, 1..=64)
    }

    struct BudgetModel {
        default_bytes: u64,
        override_budget: Option<u64>,
        governed: u64,
    }

    impl BudgetModel {
        fn new(default_bytes: u64) -> Self {
            Self { default_bytes, override_budget: None, governed: u64::MAX }
        }

        fn set_override(&mut self, bytes: Option<u64>) {
            self.override_budget = bytes.filter(|&b| b != 0);
        }

        fn govern(&mut self, bytes: u64) {
            self.governed = bytes.max(crate::wire::MAX_PAYLOAD);
        }

        fn effective_root(&self) -> u64 {
            self.override_budget.unwrap_or(self.default_bytes).min(self.governed)
        }

        fn effective_member(&self, parent_budget: u64) -> u64 {
            self.effective_root().min((parent_budget / 2).max(crate::wire::MAX_PAYLOAD))
        }
    }

    struct TenantSlot {
        pool: Arc<InFlight>,
        default: Arc<AtomicU64>,
        budget_model: BudgetModel,
        reserved: u64,
        held_model: u64,
        peak_model: u64,
        waiting_model: u64,
    }

    struct Permit {
        tenant_idx: usize,
        pool: Arc<InFlight>,
        bytes: u64,
    }

    struct Waiter {
        tenant_idx: usize,
        bytes: u64,
        fut: Pin<Box<dyn Future<Output = ()>>>,
    }

    /// Pure independent reference predicate matching [`InFlight::try_take_within`], using only
    /// model-tracked budgets and held counts (never reading back `pool.budget()` / `parent.held()`).
    fn model_can_take_within(
        parent_budget: u64,
        parent_held: u64,
        tenants: &[Option<TenantSlot>],
        idx: usize,
        bytes: u64,
    ) -> bool {
        let Some(slot) = &tenants[idx] else {
            return false;
        };
        let own = slot.held_model;
        let own_budget = slot.budget_model.effective_member(parent_budget);
        let own_after = own.saturating_add(bytes);
        if own != 0 && own_after > own_budget {
            return false;
        }
        if own_after <= slot.reserved {
            parent_held == 0 || parent_held.saturating_add(bytes) <= parent_budget
        } else {
            let mut other_kept: u64 = 0;
            for (j, other) in tenants.iter().enumerate() {
                if j == idx {
                    continue;
                }
                if let Some(o) = other {
                    let other_budget = o.budget_model.effective_member(parent_budget);
                    let member_reserved = o.reserved.min(other_budget);
                    other_kept =
                        other_kept.saturating_add(member_reserved.saturating_sub(o.held_model));
                }
            }
            parent_held == 0
                || parent_held.saturating_add(bytes).saturating_add(other_kept) <= parent_budget
        }
    }

    proptest! {
        #[test]
        fn multi_tenant_in_flight_conservation_caps_reservations_and_waiters(
            parent_default in edge_budget(),
            init_tenants in prop::collection::vec((edge_budget(), edge_budget()), 2..=4),
            ops in multi_ops(4),
        ) {
            let num_tenants = init_tenants.len();
            let parent_default_atom = Arc::new(AtomicU64::new(parent_default));
            let parent = Arc::new(InFlight::made(DefaultBudget::Shared(Arc::clone(&parent_default_atom))));
            let mut parent_budget_model = BudgetModel::new(parent_default);
            let mut parent_held_model: u64 = 0;
            let mut parent_peak_model: u64 = 0;

            let mut tenants: Vec<Option<TenantSlot>> = init_tenants
                .into_iter()
                .map(|(default_bytes, reserved)| {
                    let default = Arc::new(AtomicU64::new(default_bytes));
                    let pool = InFlight::within(
                        &parent,
                        DefaultBudget::Shared(Arc::clone(&default)),
                        reserved,
                    );
                    Some(TenantSlot {
                        pool,
                        default,
                        budget_model: BudgetModel::new(default_bytes),
                        reserved,
                        held_model: 0,
                        peak_model: 0,
                        waiting_model: 0,
                    })
                })
                .collect();

            let mut permits: Vec<Permit> = Vec::new();
            let mut waiters: Vec<Waiter> = Vec::new();
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);

            for op in ops {
                match op {
                    MultiOp::TryTake { tenant, bytes } => {
                        let idx = tenant % num_tenants;
                        // Avoid overflowing the model when `held == 0` admits a huge single request
                        // and `parent_held_model` already holds bytes from another tenant.
                        if parent_held_model.checked_add(bytes).is_none() && parent_held_model == 0 {
                            continue;
                        }
                        let Some(slot) = &tenants[idx] else {
                            continue;
                        };
                        let own_before = slot.held_model;
                        let total_before = parent_held_model;
                        let total_budget = parent_budget_model.effective_root();
                        let own_budget = slot.budget_model.effective_member(total_budget);
                        let expected = model_can_take_within(
                            total_budget,
                            parent_held_model,
                            &tenants,
                            idx,
                            bytes,
                        );
                        let other_kept: u64 = tenants
                            .iter()
                            .enumerate()
                            .filter(|&(j, _)| j != idx)
                            .filter_map(|(_, o)| o.as_ref())
                            .fold(0u64, |acc, o| {
                                let mr = o.reserved.min(o.budget_model.effective_member(total_budget));
                                acc.saturating_add(mr.saturating_sub(o.held_model))
                            });

                        let got = slot.pool.try_take_within(&parent, bytes);
                        prop_assert_eq!(
                            got,
                            expected,
                            "admission decision mismatch for tenant {} bytes={}",
                            idx,
                            bytes,
                        );

                        if got {
                            let slot = tenants[idx].as_mut().unwrap();
                            let own_after = own_before + bytes;
                            let total_after = total_before + bytes;
                            if own_before > 0 {
                                prop_assert!(
                                    own_after <= own_budget,
                                    "tenant {idx} exceeded own budget: {own_after} > {own_budget}",
                                );
                            }
                            if total_before > 0 {
                                prop_assert!(
                                    total_after <= total_budget,
                                    "parent exceeded total budget: {total_after} > {total_budget}",
                                );
                                if own_after > slot.reserved {
                                    prop_assert!(
                                        total_after.saturating_add(other_kept) <= total_budget,
                                        "borrowing tenant {idx} encroached on other members' \
                                         reserved shares ({total_after} + {other_kept} > {total_budget})",
                                    );
                                }
                            }
                            slot.held_model = own_after;
                            slot.peak_model = slot.peak_model.max(own_after);
                            parent_held_model = total_after;
                            parent_peak_model = parent_peak_model.max(total_after);
                            permits.push(Permit {
                                tenant_idx: idx,
                                pool: Arc::clone(&slot.pool),
                                bytes,
                            });
                        } else {
                            // Failed over-budget request must leave accounting untouched.
                            prop_assert_eq!(tenants[idx].as_ref().unwrap().pool.held(), own_before);
                            prop_assert_eq!(parent.held(), total_before);
                        }
                    }
                    MultiOp::StartAsyncTake { tenant, bytes } => {
                        let idx = tenant % num_tenants;
                        if parent_held_model.checked_add(bytes).is_none() && parent_held_model == 0 {
                            continue;
                        }
                        let Some(slot) = &tenants[idx] else {
                            continue;
                        };
                        let expected_now = model_can_take_within(
                            parent_budget_model.effective_root(),
                            parent_held_model,
                            &tenants,
                            idx,
                            bytes,
                        );
                        let arc = Arc::clone(&slot.pool);
                        let mut fut: Pin<Box<dyn Future<Output = ()>>> =
                            Box::pin(async move { arc.take(bytes).await });
                        match fut.as_mut().poll(&mut cx) {
                            Poll::Ready(()) => {
                                prop_assert!(expected_now, "take() resolved despite model refusing");
                                let slot = tenants[idx].as_mut().unwrap();
                                slot.held_model += bytes;
                                slot.peak_model = slot.peak_model.max(slot.held_model);
                                parent_held_model += bytes;
                                parent_peak_model = parent_peak_model.max(parent_held_model);
                                permits.push(Permit {
                                    tenant_idx: idx,
                                    pool: Arc::clone(&slot.pool),
                                    bytes,
                                });
                            }
                            Poll::Pending => {
                                prop_assert!(!expected_now, "take() parked despite model admitting");
                                let slot = tenants[idx].as_mut().unwrap();
                                slot.waiting_model += 1;
                                waiters.push(Waiter { tenant_idx: idx, bytes, fut });
                            }
                        }
                    }
                    MultiOp::PollWaiter { idx } => {
                        if waiters.is_empty() {
                            continue;
                        }
                        let widx = idx % waiters.len();
                        let t_idx = waiters[widx].tenant_idx;
                        let bytes = waiters[widx].bytes;
                        if parent_held_model.checked_add(bytes).is_none() && parent_held_model == 0 {
                            continue;
                        }
                        let expected_now = model_can_take_within(
                            parent_budget_model.effective_root(),
                            parent_held_model,
                            &tenants,
                            t_idx,
                            bytes,
                        );
                        if waiters[widx].fut.as_mut().poll(&mut cx).is_ready() {
                            prop_assert!(expected_now, "waiter resolved despite model refusing");
                            waiters.swap_remove(widx);
                            let slot = tenants[t_idx].as_mut().unwrap();
                            slot.waiting_model -= 1;
                            slot.held_model += bytes;
                            slot.peak_model = slot.peak_model.max(slot.held_model);
                            parent_held_model += bytes;
                            parent_peak_model = parent_peak_model.max(parent_held_model);
                            permits.push(Permit {
                                tenant_idx: t_idx,
                                pool: Arc::clone(&slot.pool),
                                bytes,
                            });
                        } else {
                            prop_assert!(!expected_now, "waiter stayed pending despite model admitting");
                        }
                    }
                    MultiOp::DropWaiter { idx } => {
                        if waiters.is_empty() {
                            continue;
                        }
                        let widx = idx % waiters.len();
                        let w = waiters.swap_remove(widx);
                        drop(w.fut);
                        if let Some(slot) = tenants[w.tenant_idx].as_mut() {
                            slot.waiting_model -= 1;
                        }
                    }
                    MultiOp::ReleasePermit { idx } => {
                        if permits.is_empty() {
                            continue;
                        }
                        let pidx = idx % permits.len();
                        let permit = permits.swap_remove(pidx);
                        permit.pool.sub(permit.bytes);
                        if let Some(slot) = tenants[permit.tenant_idx].as_mut() {
                            slot.held_model -= permit.bytes;
                        }
                        parent_held_model -= permit.bytes;
                    }
                    MultiOp::SetTenantBudget { tenant, budget } => {
                        let idx = tenant % num_tenants;
                        if let Some(slot) = tenants[idx].as_mut() {
                            slot.pool.set_budget(budget);
                            slot.budget_model.set_override(budget);
                        }
                    }
                    MultiOp::SetParentBudget { budget } => {
                        parent.set_budget(budget);
                        parent_budget_model.set_override(budget);
                    }
                    MultiOp::SetParentDefault { bytes } => {
                        parent_default_atom.store(bytes, Ordering::Relaxed);
                        parent.changed();
                        parent_budget_model.default_bytes = bytes;
                    }
                    MultiOp::SetTenantDefault { tenant, bytes } => {
                        let idx = tenant % num_tenants;
                        if let Some(slot) = tenants[idx].as_mut() {
                            slot.default.store(bytes, Ordering::Relaxed);
                            slot.pool.changed();
                            slot.budget_model.default_bytes = bytes;
                        }
                    }
                    MultiOp::GovernParent { bytes } => {
                        parent.govern(bytes);
                        parent_budget_model.govern(bytes);
                    }
                    MultiOp::GovernTenant { tenant, bytes } => {
                        let idx = tenant % num_tenants;
                        if let Some(slot) = tenants[idx].as_mut() {
                            slot.pool.govern(bytes);
                            slot.budget_model.govern(bytes);
                        }
                    }
                    MultiOp::DropTenant { tenant } => {
                        let idx = tenant % num_tenants;
                        if tenants[idx].is_none() {
                            continue;
                        }
                        // Cancel pending waiters and release live permits for this tenant before
                        // dropping the last `Arc<InFlight>` so its reserved share is freed in `parent`.
                        let mut i = 0;
                        while i < waiters.len() {
                            if waiters[i].tenant_idx == idx {
                                let w = waiters.swap_remove(i);
                                drop(w.fut);
                            } else {
                                i += 1;
                            }
                        }
                        let mut i = 0;
                        while i < permits.len() {
                            if permits[i].tenant_idx == idx {
                                let p = permits.swap_remove(i);
                                p.pool.sub(p.bytes);
                                parent_held_model -= p.bytes;
                            } else {
                                i += 1;
                            }
                        }
                        let dropped = tenants[idx].take().unwrap();
                        prop_assert_eq!(dropped.pool.held(), 0);
                        prop_assert_eq!(dropped.pool.waiting(), 0);
                        drop(dropped);
                    }
                    MultiOp::RespawnTenant { tenant, reserved, default_bytes } => {
                        let idx = tenant % num_tenants;
                        if tenants[idx].is_some() {
                            continue;
                        }
                        let default = Arc::new(AtomicU64::new(default_bytes));
                        let pool = InFlight::within(
                            &parent,
                            DefaultBudget::Shared(Arc::clone(&default)),
                            reserved,
                        );
                        tenants[idx] = Some(TenantSlot {
                            pool,
                            default,
                            budget_model: BudgetModel::new(default_bytes),
                            reserved,
                            held_model: 0,
                            peak_model: 0,
                            waiting_model: 0,
                        });
                    }
                }

                // Exact conservation and independent budget invariants after every operation.
                let expected_parent_budget = parent_budget_model.effective_root();
                prop_assert_eq!(parent.budget(), expected_parent_budget);
                let sum_permits: u64 = permits.iter().map(|p| p.bytes).sum();
                prop_assert_eq!(parent.held(), parent_held_model);
                prop_assert_eq!(parent.held(), sum_permits);
                prop_assert_eq!(parent.peak(), parent_peak_model);
                let mut sum_live_tenants = 0u64;
                for (i, slot) in tenants.iter().enumerate() {
                    if let Some(slot) = slot {
                        let tenant_permits: u64 = permits
                            .iter()
                            .filter(|p| p.tenant_idx == i)
                            .map(|p| p.bytes)
                            .sum();
                        prop_assert_eq!(
                            slot.pool.budget(),
                            slot.budget_model.effective_member(expected_parent_budget)
                        );
                        prop_assert_eq!(slot.pool.held(), slot.held_model);
                        prop_assert_eq!(slot.pool.held(), tenant_permits);
                        prop_assert_eq!(slot.pool.peak(), slot.peak_model);
                        prop_assert_eq!(slot.pool.waiting(), slot.waiting_model);
                        sum_live_tenants += slot.pool.held();
                    }
                }
                prop_assert_eq!(sum_live_tenants, parent.held());
            }

            // Drop every pending waiter and release every live permit -> exact zero conservation.
            waiters.clear();
            for permit in permits.drain(..) {
                permit.pool.sub(permit.bytes);
            }
            prop_assert_eq!(parent.held(), 0);
            for slot in tenants.iter().flatten() {
                prop_assert_eq!(slot.pool.held(), 0);
                prop_assert_eq!(slot.pool.waiting(), 0);
            }
            // After draining to zero, a valid request must still be admitted cleanly (never poisoned).
            if let Some(slot) = tenants.iter().flatten().next() {
                prop_assert!(slot.pool.try_take_within(&parent, 1));
                prop_assert_eq!(slot.pool.held(), 1);
                prop_assert_eq!(parent.held(), 1);
                slot.pool.sub(1);
                prop_assert_eq!(slot.pool.held(), 0);
                prop_assert_eq!(parent.held(), 0);
            }
        }

        #[test]
        fn standalone_root_in_flight_conservation_and_over_budget_rejection(
            default_bytes in edge_budget(),
            ops in prop::collection::vec(
                prop_oneof![
                    5 => edge_bytes().prop_map(|b| (0u8, b)),
                    4 => any::<u64>().prop_map(|i| (1u8, i)),
                    2 => edge_budget().prop_map(|b| (2u8, b)),
                    2 => prop_oneof![edge_budget(), Just(u64::MAX)].prop_map(|b| (3u8, b)),
                ],
                1..=48,
            ),
        ) {
            let root = InFlight::made(DefaultBudget::Fixed(default_bytes));
            let mut budget_model = BudgetModel::new(default_bytes);
            let mut held_model = 0u64;
            let mut peak_model = 0u64;
            let mut permits: Vec<u64> = Vec::new();

            for (kind, arg) in ops {
                match kind {
                    0 => {
                        let bytes = arg;
                        if held_model == 0 && bytes == u64::MAX {
                            // Keep finite held bytes so subsequent additions check budget cap.
                            continue;
                        }
                        let expected_budget = budget_model.effective_root();
                        let expected =
                            held_model == 0 || held_model.saturating_add(bytes) <= expected_budget;
                        let got = root.try_take_root(bytes);
                        prop_assert_eq!(got, expected);
                        if got {
                            if held_model > 0 {
                                prop_assert!(held_model + bytes <= expected_budget);
                            }
                            held_model += bytes;
                            peak_model = peak_model.max(held_model);
                            permits.push(bytes);
                        } else {
                            prop_assert_eq!(root.held(), held_model);
                        }
                    }
                    1 => {
                        if !permits.is_empty() {
                            let idx = (arg as usize) % permits.len();
                            let bytes = permits.swap_remove(idx);
                            root.sub(bytes);
                            held_model -= bytes;
                        }
                    }
                    2 => {
                        let ov = (arg != 0).then_some(arg);
                        root.set_budget(ov);
                        budget_model.set_override(ov);
                    }
                    _ => {
                        root.govern(arg);
                        budget_model.govern(arg);
                    }
                }
                prop_assert_eq!(root.budget(), budget_model.effective_root());
                prop_assert_eq!(root.held(), held_model);
                prop_assert_eq!(root.peak(), peak_model);
                prop_assert_eq!(permits.iter().copied().sum::<u64>(), held_model);
            }

            for bytes in permits {
                root.sub(bytes);
            }
            prop_assert_eq!(root.held(), 0);
        }
    }

    /// Regression for review #1440 (#6273): reducing a sibling tenant's budget override, shared
    /// default, or governor cap shrinks its effective reserved share and must wake waiting
    /// sibling borrowers parked on the parent pool.
    #[test]
    fn sibling_budget_cut_wakes_waiting_borrower() {
        let m = crate::wire::MAX_PAYLOAD;
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        // 1. Cut via `set_budget(Some(..))`.
        let parent = Arc::new(InFlight::made(DefaultBudget::Fixed(m)));
        let tenant_a = InFlight::within(&parent, DefaultBudget::Fixed(m), 0);
        let b_default = Arc::new(AtomicU64::new(m));
        let tenant_b = InFlight::within(&parent, DefaultBudget::Shared(Arc::clone(&b_default)), m);

        assert!(tenant_a.try_take_within(&parent, 1));
        let mut fut = Box::pin(tenant_a.take(1));
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        tenant_b.set_budget(Some(1));
        assert!(fut.as_mut().poll(&mut cx).is_ready());
        tenant_a.sub(2);

        // 2. Cut via shared default + `changed()`.
        tenant_b.set_budget(None);
        assert!(tenant_a.try_take_within(&parent, 1));
        let mut fut2 = Box::pin(tenant_a.take(1));
        assert!(fut2.as_mut().poll(&mut cx).is_pending());
        b_default.store(1, Ordering::Relaxed);
        tenant_b.changed();
        assert!(fut2.as_mut().poll(&mut cx).is_ready());
        tenant_a.sub(2);

        // 3. Cut via `govern(..)`.
        // Parent = 3m -> half-parent cap is 1.5m; B reserves 1.5m, A holds m, C holds 1 ->
        // A borrowing m/2 needs total m + 1 + m/2 + 1.5m = 3m + 1 > 3m (parks).
        // Governing B down to m drops B's effective reservation from 1.5m to m and wakes A.
        let parent3 = Arc::new(InFlight::made(DefaultBudget::Fixed(3 * m)));
        let a3 = InFlight::within(&parent3, DefaultBudget::Fixed(3 * m), 0);
        let b3 = InFlight::within(&parent3, DefaultBudget::Fixed(3 * m), 3 * m);
        let c3 = InFlight::within(&parent3, DefaultBudget::Fixed(m), 0);
        assert!(a3.try_take_within(&parent3, m));
        assert!(c3.try_take_within(&parent3, 1));
        let mut fut3 = Box::pin(a3.take(m / 2));
        assert!(fut3.as_mut().poll(&mut cx).is_pending());
        b3.govern(m);
        assert!(fut3.as_mut().poll(&mut cx).is_ready());
        a3.sub(m + m / 2);
        c3.sub(1);
    }
}
