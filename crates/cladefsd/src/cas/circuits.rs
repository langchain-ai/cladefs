// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Peer circuit breakers.

use super::*;

/// Initial circuit-open backoff when a same-site peer fails a CAS RPC; doubles on consecutive
/// failures up to [`CIRCUIT_MAX`].
pub(super) const CIRCUIT_BASE: Duration = Duration::from_secs(5);

/// Maximum circuit-open backoff for a failing same-site peer (`cladefs_core::bucket::peers::DOWN`).
pub(super) const CIRCUIT_MAX: Duration = cladefs_core::bucket::peers::DOWN;

/// Cooldown for a same-site peer whose `[cas]` is disabled.
pub(super) const CIRCUIT_DISABLED: Duration = Duration::from_secs(60);

/// Per-peer circuit breaker state (Closed -> Open -> Half-Open single probe -> Closed/Open),
/// versioned by a per-entry `member_id` (unique across remove/re-add) and monotonic `epoch` so
/// stale RPC completions cannot reset a newer Open/Half-Open circuit or poison a replacement peer,
/// while topology refreshes for unchanged members never strand an in-flight probe (review 517
/// #3318, review 526 #3382, #3384, #3391).
#[derive(Clone, Debug, Default)]
pub(super) struct CircuitState {
    pub(super) member_id: u64,
    pub(super) epoch: u64,
    /// Monotonic counter incremented on every `prune` so an earlier-admitted guard can never
    /// restore site verification cleared by `prune`, without bumping `epoch` or stranding an
    /// active half-open probe (board 15986).
    pub(super) verify_epoch: u64,
    /// `(peer_gen, transport_incarnation)` at which this peer echoed a matching site on
    /// `CasLocate` (review 517 #3317, review 556 #3584, board 15986). Bound to both ring
    /// generation and live transport incarnation so reconnects or `SetPeers` updates always force
    /// fresh site verification before transmitting payloads.
    pub(super) verified_site_incarnation: Option<(u64, u64)>,
    pub(super) failures: u32,
    pub(super) open_until: Option<Instant>,
    pub(super) probing: bool,
    pub(super) foreign: bool,
}

#[derive(Default)]
pub(super) struct CircuitsInner {
    /// Highest `Peers` ring generation installed via `prune`; admissions sampled from an older
    /// generation are rejected before creating ghost circuit state (review 526 #3391).
    pub(super) installed_peer_gen: u64,
    pub(super) next_member_id: u64,
    pub(super) next_state_epoch: u64,
    pub(super) states: HashMap<String, CircuitState>,
}

/// Cancellation-safe RAII guard for a CAS peer call admitted by [`PeerCircuits`].
pub(super) struct CircuitGuard {
    pub(super) circuits: Arc<Mutex<CircuitsInner>>,
    pub(super) address: String,
    pub(super) member_id: u64,
    pub(super) peer_gen: u64,
    pub(super) state_epoch: u64,
    pub(super) verify_epoch: u64,
    pub(super) verified_site_incarnation: Option<u64>,
    pub(super) probing: bool,
    pub(super) settled: bool,
}

impl CircuitGuard {
    pub(super) fn peer_gen(&self) -> u64 {
        self.peer_gen
    }

    pub(super) fn is_site_verified(&self, current_incarnation: Option<u64>) -> bool {
        current_incarnation.is_some() && self.verified_site_incarnation == current_incarnation
    }

    pub(super) fn mark_site_verified(&mut self, incarnation: Option<u64>) {
        self.verified_site_incarnation = incarnation;
        let Some(inc) = incarnation else {
            return;
        };
        let mut inner = self.circuits.lock().unwrap();
        if self.peer_gen < inner.installed_peer_gen {
            return;
        }
        if let Some(state) = inner.states.get_mut(&self.address)
            && state.member_id == self.member_id
            && state.epoch == self.state_epoch
            && state.verify_epoch == self.verify_epoch
        {
            state.verified_site_incarnation = Some((self.peer_gen, inc));
        }
    }

    pub(super) fn succeeded(mut self) {
        self.settled = true;
        let mut inner = self.circuits.lock().unwrap();
        let allow_site =
            self.verified_site_incarnation.filter(|_| self.peer_gen >= inner.installed_peer_gen);
        let Some(state) = inner.states.get(&self.address) else {
            return;
        };
        if state.member_id != self.member_id || state.epoch != self.state_epoch {
            // A newer transition (Open, Half-Open probe, Foreign, or peer removal) superseded it.
            return;
        }
        let next_epoch = if self.probing {
            inner.next_state_epoch = inner.next_state_epoch.saturating_add(1);
            inner.next_state_epoch
        } else {
            state.epoch
        };
        let state = inner.states.get_mut(&self.address).unwrap();
        state.epoch = next_epoch;
        state.failures = 0;
        state.open_until = None;
        state.probing = false;
        if let Some(inc) = allow_site
            && state.verify_epoch == self.verify_epoch
        {
            state.verified_site_incarnation = Some((self.peer_gen, inc));
        }
    }

    pub(super) fn failed(mut self, cas: &Cas, err: peer::CallError) {
        self.settled = true;
        if matches!(err, peer::CallError::Removed) {
            bucket_cell::buggify::probe("cas_peer_removed_mid_call");
            // Peer was removed from the active ring mid-batch; release any probe slot without
            // tripping or penalizing its circuit state (board 15983).
            if self.probing {
                let mut inner = self.circuits.lock().unwrap();
                if let Some(state) = inner.states.get_mut(&self.address)
                    && state.member_id == self.member_id
                    && state.epoch == self.state_epoch
                {
                    state.probing = false;
                }
            }
            return;
        }
        let now = Instant::now();
        let mut inner = self.circuits.lock().unwrap();
        let matches = inner
            .states
            .get(&self.address)
            .is_some_and(|st| st.member_id == self.member_id && st.epoch == self.state_epoch);
        if !matches {
            // Superseded by a newer transition or prune: ignore stale failure.
            return;
        }
        inner.next_state_epoch = inner.next_state_epoch.saturating_add(1);
        let new_epoch = inner.next_state_epoch;
        let state = inner.states.get_mut(&self.address).unwrap();
        state.epoch = new_epoch;
        state.probing = false;
        // Clear cached site verification on any failure so a restarted/replaced daemon at the same
        // address is re-verified before receiving payloads (review 526 finding 3384, board 15986).
        state.verified_site_incarnation = None;
        match err {
            peer::CallError::Removed => unreachable!("handled above"),
            peer::CallError::Foreign(why) => {
                let newly_foreign = !state.foreign;
                state.foreign = true;
                state.open_until = None;
                drop(inner);
                if newly_foreign {
                    log::warn!("cladefsd: CAS: peer {}: {why}: excluded as foreign", self.address);
                }
                cas.mark_peer_foreign(self.peer_gen, &self.address, &why);
            }
            peer::CallError::Disabled(why) => {
                let was_open = state.open_until.is_some();
                state.failures = state.failures.saturating_add(1);
                state.open_until = Some(now + CIRCUIT_DISABLED);
                drop(inner);
                if !was_open {
                    bucket_cell::buggify::probe("cas_peer_circuit_open");
                    log::warn!(
                        "cladefsd: CAS: peer {}: {why}: asked nothing for {CIRCUIT_DISABLED:?}",
                        self.address
                    );
                }
            }
            peer::CallError::Transient(why) => {
                let was_open = state.open_until.is_some();
                state.failures = state.failures.saturating_add(1);
                let shift = state.failures.saturating_sub(1).min(4);
                let backoff = CIRCUIT_BASE.saturating_mul(1u32 << shift).min(CIRCUIT_MAX);
                state.open_until = Some(now + backoff);
                drop(inner);
                if !was_open {
                    bucket_cell::buggify::probe("cas_peer_circuit_open");
                    log::warn!(
                        "cladefsd: CAS: peer {}: {why}: circuit open for {backoff:?}",
                        self.address
                    );
                }
            }
        }
    }
}

impl Drop for CircuitGuard {
    fn drop(&mut self) {
        if !self.settled && self.probing {
            let mut inner = self.circuits.lock().unwrap();
            if let Some(state) = inner.states.get_mut(&self.address)
                && state.member_id == self.member_id
                && state.epoch == self.state_epoch
            {
                state.probing = false;
            }
        }
    }
}

/// Per-peer circuit breakers for CAS RPCs, admitting a single half-open probe after backoff
/// expiry while fast-failing concurrent callers in 0 ms.
#[derive(Default)]
pub(super) struct PeerCircuits {
    pub(super) inner: Arc<Mutex<CircuitsInner>>,
}

impl PeerCircuits {
    pub(super) fn acquire_at(
        &self,
        address: &str,
        peer_gen: u64,
        incarnation: Option<u64>,
        now: Instant,
    ) -> Option<CircuitGuard> {
        let mut inner = self.inner.lock().unwrap();
        if peer_gen < inner.installed_peer_gen {
            return None;
        }
        if !inner.states.contains_key(address) {
            inner.next_member_id = inner.next_member_id.saturating_add(1);
            let member_id = inner.next_member_id;
            inner
                .states
                .insert(address.to_owned(), CircuitState { member_id, ..CircuitState::default() });
        }
        let state = inner.states.get_mut(address).unwrap();
        if state.foreign {
            return None;
        }
        let verified_site_incarnation =
            incarnation.filter(|inc| state.verified_site_incarnation == Some((peer_gen, *inc)));
        let verify_epoch = state.verify_epoch;
        let (probing, member_id, state_epoch) = match state.open_until {
            Some(until) if now < until => return None,
            Some(_) if state.probing => return None,
            Some(_) => {
                state.probing = true;
                (true, state.member_id, state.epoch)
            }
            None => (false, state.member_id, state.epoch),
        };
        Some(CircuitGuard {
            circuits: Arc::clone(&self.inner),
            address: address.to_owned(),
            member_id,
            peer_gen,
            state_epoch,
            verify_epoch,
            verified_site_incarnation,
            probing,
            settled: false,
        })
    }

    pub(super) fn prune(&self, active: &[String], peer_gen: u64) {
        let mut inner = self.inner.lock().unwrap();
        if peer_gen > inner.installed_peer_gen {
            inner.installed_peer_gen = peer_gen;
        }
        inner.states.retain(|address, _| active.contains(address));
        // Retained members keep their `member_id` and `epoch` so an active half-open probe is
        // never stranded (review 526 #3382), while clearing `verified_site_incarnation` and
        // bumping `verify_epoch` prevents any earlier-admitted guard from restoring stale site
        // verification (review 526 #3384, review 556 #3584, board 15986).
        for state in inner.states.values_mut() {
            state.verify_epoch = state.verify_epoch.saturating_add(1);
            state.verified_site_incarnation = None;
        }
    }
}
