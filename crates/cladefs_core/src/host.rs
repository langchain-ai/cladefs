// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Explicit per-host state for `cladefs` (board 10962), replacing all `node_local!` statics across
//! `ephemeral_host`, `bucket`, `host_cell`, `halt`, `evidence`, `slabs`, `cache`, and
//! `storage::collect`, and owning the underlying [`local_cell::Host`] (which in turn owns
//! [`bucket_cell::Host`]).
//!
//! Outside `madsim`, [`Host::process`] returns the process's default `Host` sharing
//! `local_cell::Host::process()` and `bucket_cell::Host::process()`. Under `madsim`, there is no
//! process-default fallback: every `cladefsd::Daemon` owns its own `Arc<Host>`, so simulated nodes
//! share zero mutable host state and dropping a node's `Arc<Daemon>` releases its arenas and state
//! deterministically.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};

/// Per-host context for one `cladefs` host / extent daemon.
pub struct Host {
    weak: Weak<Self>,
    local: Arc<local_cell::Host>,
    pub ephemeral: crate::ephemeral_host::State,
    bucket: crate::bucket::HostState,
    host_cells: Arc<crate::host_cell::State>,
    pub halts: crate::halt::Registry,
    pub evidence: crate::evidence::HostEvidence,
    hydrator: Arc<crate::hydrate::HostHydrator>,
    slabs: Arc<crate::slabs::HostSlabs>,
    cache: Arc<crate::cache::ExtentCache>,
    pub collectors: crate::collect::Registry,
    /// Placement fencing token configured from TOML (`daemon.token`), CLI (`--token`), or
    /// `CLADEFSD_TOKEN` (0 = unset).
    token: AtomicU64,
    /// Filtered KMS environment + TOML `[kms]`/`[buckets.<N>]` overrides (board 15645).
    kms_vars: OnceLock<Arc<extent_keys::kms::Vars>>,
}

// SAFETY: Every field of `Host` is `Send + Sync`, verified exhaustively by
// `_assert_host_fields_send_sync` below. Declaring `Send`/`Sync` explicitly stops rustc's trait
// solver from recursively walking `Host`'s cyclic `Weak<Self>` and deep subsystem graph at every
// downstream `Send`/`Sync` obligation.
unsafe impl Send for Host {}
// SAFETY: See `unsafe impl Send for Host`.
unsafe impl Sync for Host {}

const _: () = {
    fn assert_send_sync<T: Send + Sync>(_: &T) {}
    #[allow(dead_code)]
    fn _assert_host_fields_send_sync(h: &Host) {
        let Host {
            weak,
            local,
            ephemeral,
            bucket,
            host_cells,
            halts,
            evidence,
            hydrator,
            slabs,
            cache,
            collectors,
            token,
            kms_vars,
        } = h;
        assert_send_sync(weak);
        assert_send_sync(local);
        assert_send_sync(ephemeral);
        assert_send_sync(bucket);
        assert_send_sync(host_cells);
        assert_send_sync(halts);
        assert_send_sync(evidence);
        assert_send_sync(hydrator);
        assert_send_sync(slabs);
        assert_send_sync(cache);
        assert_send_sync(collectors);
        assert_send_sync(token);
        assert_send_sync(kms_vars);
    }
};

impl Host {
    /// Creates an isolated host context with fresh `local_cell::Host` and `bucket_cell::Host`.
    pub fn new() -> Arc<Self> {
        Self::with_local(local_cell::Host::new())
    }

    /// Creates a host context layered over `local`.
    pub fn with_local(local: Arc<local_cell::Host>) -> Arc<Self> {
        let bucket = crate::bucket::HostState::new(local.bucket().parts().clone());
        let slabs = crate::slabs::HostSlabs::new();
        let cache = crate::cache::ExtentCache::new(slabs.clone());
        let ratchet = local.bucket().ratchet().clone();
        Arc::new_cyclic(|weak| Self {
            weak: weak.clone(),
            local,
            ephemeral: crate::ephemeral_host::State::new(),
            bucket,
            host_cells: Arc::new(crate::host_cell::State::new(ratchet)),
            halts: crate::halt::Registry::new(),
            evidence: crate::evidence::HostEvidence::new(),
            hydrator: crate::hydrate::HostHydrator::new(),
            slabs,
            cache,
            collectors: crate::collect::Registry::new(),
            token: AtomicU64::new(0),
            kms_vars: OnceLock::new(),
        })
    }

    /// Applies structured TOML configuration to this host context (home bucket URL, placement
    /// token, KMS & per-bucket `[buckets.<N>]` overrides, zstd compression level, bucket and pager
    /// worker thread counts) without mutating the process environment (board 15645).
    ///
    /// Performs fallible validation and claims `kms_vars` before publishing any other host
    /// mutation so a rejected call leaves the host's prior configuration intact (review 430 #2686).
    pub fn configure(&self, cfg: &cladefs_config::Config) -> Result<(), String> {
        self.configure_with_vars(cfg, [])
    }

    /// Applies structured TOML configuration together with per-host `(NAME, VALUE)` overrides
    /// (such as cloud credentials loaded from a mount's `cladefsd.env`) without mutating the
    /// process environment.
    pub fn configure_with_vars(
        &self,
        cfg: &cladefs_config::Config,
        extra_vars: impl IntoIterator<Item = (String, String)>,
    ) -> Result<(), String> {
        let extra: Vec<(String, String)> = extra_vars.into_iter().collect();
        let vars = extent_keys::kms::Vars::from_overrides_and_env(
            extra.iter().cloned().chain(cfg.kms_and_bucket_vars()),
        )?
        .shared();
        if self.kms_vars.set(vars).is_err() {
            return Err(
                "Host::configure called after KMS variables were already initialized".to_owned()
            );
        }
        if let Some(url) = &cfg.bucket.url {
            self.host_cells.set_home_bucket(url.clone());
        }
        if let Some(token) = cfg.daemon.token {
            self.token.store(token, Ordering::Relaxed);
        }
        extent_frame::set_zstd_level(
            cfg.bucket.zstd_level.unwrap_or(extent_frame::DEFAULT_ZSTD_LEVEL),
        );
        if let Some(threads) = cfg.bucket.threads {
            self.local.set_bucket_threads(threads);
        }
        if let Some(threads) = cfg.daemon.pager_threads {
            self.cache.set_pager_threads(threads);
        }
        let options =
            Arc::new(bucket_cell::object_bucket::BucketOptions::from_config_and_vars(cfg, extra));
        self.host_cells.set_bucket_options(options);
        Ok(())
    }

    /// Configures this host's placement fencing token (non-zero).
    pub fn set_token(&self, token: u64) {
        self.token.store(token, Ordering::Relaxed);
    }

    /// Placement fencing token configured on this host, if any (non-zero).
    pub fn configured_token(&self) -> Option<u64> {
        let token = self.token.load(Ordering::Relaxed);
        (token != 0).then_some(token)
    }

    /// Home bucket URL configured on this host, if any.
    pub fn home_bucket_url(&self) -> Option<String> {
        self.host_cells.home_bucket()
    }

    /// KMS variables snapshot for this host: configured via [`Self::configure`], else read from
    /// the ambient environment once.
    pub fn kms_vars(&self) -> Result<Arc<extent_keys::kms::Vars>, String> {
        if let Some(vars) = self.kms_vars.get() {
            return Ok(Arc::clone(vars));
        }
        let vars = extent_keys::kms::Vars::from_env()?.shared();
        // Once initialized, keep the first registration.
        let _ = self.kms_vars.set(Arc::clone(&vars));
        Ok(self.kms_vars.get().cloned().unwrap_or(vars))
    }

    pub fn weak(&self) -> Weak<Self> {
        self.weak.clone()
    }

    /// The process's default host context (outside `madsim`), sharing
    /// `local_cell::Host::process()`.
    #[cfg(not(madsim))]
    pub fn process() -> &'static Arc<Self> {
        // Outside the simulation: single default host for standalone CLI/tests.
        static PROCESS: OnceLock<Arc<Host>> = OnceLock::new();
        PROCESS.get_or_init(|| Self::with_local(local_cell::Host::process().clone()))
    }

    /// The underlying `local_cell::Host`.
    pub fn local(&self) -> &Arc<local_cell::Host> {
        &self.local
    }

    /// The underlying `bucket_cell::Host`.
    pub fn bucket_host(&self) -> &Arc<bucket_cell::Host> {
        self.local.bucket()
    }

    pub fn bucket_state(&self) -> &crate::bucket::HostState {
        &self.bucket
    }

    pub fn host_cells(&self) -> &Arc<crate::host_cell::State> {
        &self.host_cells
    }

    pub fn slabs(&self) -> &Arc<crate::slabs::HostSlabs> {
        &self.slabs
    }

    pub fn cache(&self) -> &Arc<crate::cache::ExtentCache> {
        &self.cache
    }

    pub fn hydrator(&self) -> &Arc<crate::hydrate::HostHydrator> {
        &self.hydrator
    }
}
