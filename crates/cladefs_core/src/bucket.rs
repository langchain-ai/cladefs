// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs's own: what a host keeps its cells in object storage with (backlog doc-7;
//! TASK-28.5): its configuration ([`Host`], [`host_token`]), the runtime its open cells' uploaders
//! and fetches run on and their budgets ([`runtime`], [`HostFetcher`]), and the errno of each
//! failure ([`errno`]). The uploader is local_cell's (`local_cell::upload`, TASK-165.9).
//!
//! cladefs: and its KMS ([`kms`], TASK-411.3), which every process of the host's opening open cells
//! chooses alike, the extent daemon, the cladefs CLI's mounts and `cladefsctl`
//! (`bucket_cell::bucket_kms::from_env`): the one `CLADEFS_KMS` names (doc-16: `local:///DIR`,
//! OpenBao, AWS KMS, Google Cloud KMS); else, given a master key (`CLADEFS_MASTER_KEY` or
//! `CLADEFS_MASTER_KEY_FILE`), the bucket KMS, tenants' KEKs kept in the host's bucket
//! (`CLADEFSD_BUCKET`), made on each tenant's first use (TASK-411.27); else none, which every
//! such process refuses to start with ([`require_kms`], TASK-411.28): every cell is encrypted.

use crate::Errno;
use bucket_cell::bucket_kms::{BucketKms, ByBucket, Unreloaded};
use bucket_cell::cache::Cache;
use bucket_cell::fetch::{self, Budget, Limits, Priority};
#[cfg(not(madsim))]
use bucket_cell::identity::{Details, Identity, Registry};
use bucket_cell::keys;
use bucket_cell::layout::Location;
use bucket_cell::object_bucket::{ObjectBucket, RoutedBucket};
use extent_device::ExtentId;
use local_cell::upload::{Failure, Runtime, UPLOAD_BYTES};
use std::sync::Arc;

/// The fencing token of `host`'s placement: configured on `host` (from TOML `[daemon].token` or
/// CLI `--token`), else [`host_token`] (including the process host outside madsim, board 17751).
/// Not 0, which would fence nothing (TASK-45).
pub fn host_token_on(host: &crate::Host) -> Result<u64, Failure> {
    if let Some(token) = host.configured_token() {
        return Ok(token);
    }
    host_token()
}

/// The fencing token the control plane gives this placement. Outside madsim the process
/// host's configured token takes precedence over `CLADEFSD_TOKEN`. Copies never placed
/// ([`place`]) take their cells with this token, as do copies restored or taken here.
/// A host without a nonzero token keeps no cell (TASK-45).
pub fn host_token() -> Result<u64, Failure> {
    #[cfg(not(madsim))]
    if let Some(token) = process_token() {
        return Ok(token);
    }
    env_token()
}

#[cfg(not(madsim))]
pub(crate) fn process_token() -> Option<u64> {
    crate::Host::process().configured_token()
}

fn env_token() -> Result<u64, Failure> {
    let missing = || {
        Failure::msg(
            "no placement token: set daemon.token in TOML, --token, or CLADEFSD_TOKEN (non-zero)",
        )
    };
    match node_local::env::var("CLADEFSD_TOKEN") {
        Ok(token) if !token.is_empty() => match token.parse() {
            Ok(0) => Err(missing()),
            Ok(token) => Ok(token),
            Err(err) => Err(Failure::local(err, format!("CLADEFSD_TOKEN {token:?}"))),
        },
        _ => Err(missing()),
    }
}

/// This host, as one of cladefs's multi-node system, the only kind there is (TASK-45): the bucket
/// its cells are kept in, and its placement's fencing token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Host {
    /// The bucket's URL (`[bucket].url`).
    pub bucket: String,
    /// The placement's fencing token (`[daemon].token` / `--token` / `CLADEFSD_TOKEN`).
    pub token: u64,
}

impl Host {
    /// The host configured on `host`, or why it names none.
    pub fn from_host(host: &crate::Host) -> Result<Self, String> {
        Self::resolve(crate::host_cell::host_bucket_url_on(host), || host_token_on(host))
    }

    /// The host the environment names, with process host overrides outside madsim.
    pub fn from_env() -> Result<Self, String> {
        Self::resolve(crate::host_cell::host_bucket_url(), host_token)
    }

    // Look up the token only once the home bucket is known.
    fn resolve(
        bucket: Option<String>,
        token: impl FnOnce() -> Result<u64, Failure>,
    ) -> Result<Self, String> {
        let bucket = bucket.ok_or_else(|| {
            "bucket.url names no bucket: a host of cladefs's multi-node system keeps its cells in \
             one (tests and development: memory:///NAME)"
                .to_owned()
        })?;
        let token = token().map_err(|err| err.to_string())?;
        Ok(Self { bucket, token })
    }
}

/// cladefs: `details` of the bucket at `url`, its URL and provider among them, as the registry of
/// buckets records them (`bucket_cell::identity`, TASK-633.9).
#[cfg(not(madsim))]
fn located(url: &str, details: Details) -> Result<Details, crate::Error> {
    let provider = bucket_cell::object_bucket::provider_of(url)
        .map_err(|err| crate::Error::new(anyhow::anyhow!(err)))?;
    Ok(Details { provider: Some(provider.to_owned()), url: Some(url.to_owned()), ..details })
}

/// cladefs: runs `work` on the bucket runtime, its bucket failure an error with its errno.
#[cfg(not(madsim))]
fn on_buckets<T>(
    work: impl std::future::Future<Output = Result<T, bucket_cell::Error>>,
) -> Result<T, crate::Error> {
    Ok(local_cell::upload::block_on(work)?.map_err(Failure::from)?)
}

/// Validates and (when omitted) auto-populates `details.kms` or `details.master_key_id` for
/// bucket `number` from `vars` (board 15645, review 424 #2637, #2638, #2639).
///
/// - Rejects `--kms` + `--master-key-id` together.
/// - Rejects explicit `--kms` URLs carrying host-local `ca=` or `keys=` file options (which
///   `Origin::Recorded` refuses on member hosts).
/// - When auto-pinning from `[kms].url` / `[buckets.<N>].CLADEFS_KMS`, strips host-local
///   `ca=`/`keys=` options so the stored registry pin is portable across hosts.
/// - When `require_pin` is true and neither explicit flags nor host/bucket config yields a KMS,
///   refuses with `EINVAL` so new buckets cannot be created unpinned.
#[cfg(not(madsim))]
fn resolve_kms_pin(
    details: &mut Details,
    vars: &extent_keys::kms::Vars,
    number: u16,
    what: &str,
    require_pin: bool,
) -> Result<(), crate::Error> {
    if details.kms.is_some() && details.master_key_id.is_some() {
        let refused = anyhow::anyhow!("{what}: --kms and --master-key-id are mutually exclusive");
        return Err(crate::Error::new(refused.context(Errno::EINVAL)));
    }
    if let Some(url) = details.kms.as_deref() {
        extent_keys::kms::validate_pin_url(url).map_err(|why| {
            crate::Error::new(anyhow::anyhow!("{what}: {why}").context(Errno::EINVAL))
        })?;
        return Ok(());
    }
    if let Some(id) = details.master_key_id.as_deref() {
        if !extent_keys::kms::master::MasterKeyId::is_valid(id) {
            let refused = anyhow::anyhow!(
                "{what}: invalid --master-key-id (len {}): must be 16 lowercase hexadecimal \
                 characters (a master key ID, never a 64-hex raw master key)",
                id.len()
            );
            return Err(crate::Error::new(refused.context(Errno::EINVAL)));
        }
        return Ok(());
    }
    let scoped = vars.numbered(number);
    if let Some(url) = scoped.get(extent_keys::kms::KMS_VAR) {
        let portable = extent_keys::kms::portable_url(url);
        extent_keys::kms::validate_pin_url(&portable).map_err(|why| {
            crate::Error::new(anyhow::anyhow!("{what}: {why}").context(Errno::EINVAL))
        })?;
        details.kms = Some(portable);
    } else if let Some(keys) = extent_keys::kms::master::MasterKeys::from_vars(&scoped)
        .map_err(|why| crate::Error::new(anyhow::anyhow!("{what}: {why}").context(Errno::EINVAL)))?
    {
        details.master_key_id = Some(keys.newest().id().to_string());
    } else if require_pin {
        let refused = anyhow::anyhow!(
            "{what}: no KMS pin configured for bucket {number}: pass --kms or --master-key-id, \
             or configure [kms].url / CLADEFS_MASTER_KEY*"
        );
        return Err(crate::Error::new(refused.context(Errno::EINVAL)));
    }
    Ok(())
}

/// cladefs: whether the KMS choice of the bucket at `url`, `bucket`, is settled, as
/// `format-bucket` and `add-bucket` (its root) take it: formatted to the end (a member's identity,
/// or a root's and its registry's entry), or begun by a formatting that recorded its pin before it
/// was cut short (this build writes the registry first, board 16149), whose pin
/// `bucket_cell::identity::format` keeps. Only then do they skip the KMS-pin requirement (review
/// 427 #2654/#2655): any other formatting cut short (an older build's, before its registry) is
/// finished under `require_pin`, so that a retry never publishes an unpinned root. One begun with
/// no pin is refused where a pin is required (`EINVAL`): hosts may have booted under it already,
/// and an extent daemon's next cell finishes it as it began (review 675 #4247, #4248).
#[cfg(not(madsim))]
fn pin_settled(
    bucket: &impl bucket_cell::Bucket,
    url: &str,
    what: &str,
    require_pin: bool,
) -> Result<bool, crate::Error> {
    use bucket_cell::identity::{self, ROOT};
    let found = on_buckets(identity::get(bucket))?;
    let registry = on_buckets(identity::registry(bucket))?;
    let has_root_entry = registry.as_ref().is_some_and(|r| r.bucket(ROOT).is_some());
    if found.is_some_and(|id| id.number != ROOT) || (found.is_some() && has_root_entry) {
        return Ok(true);
    }
    let Some(begun) = registry.as_ref().and_then(identity::formatting).filter(|_| found.is_none())
    else {
        return Ok(false);
    };
    let pinned = begun.details.kms.is_some() || begun.details.master_key_id.is_some();
    if require_pin && !pinned {
        let refused = anyhow::anyhow!(
            "{what}: {url}'s formatting began with no KMS pin (an extent daemon's first cell) and \
             was cut short, and hosts may have booted under it: refusing to pin it now; an extent \
             daemon's next cell finishes it as it began"
        );
        return Err(crate::Error::new(refused.context(Errno::EINVAL)));
    }
    Ok(pinned)
}

/// cladefs: formats the bucket at `url` (`cladefsctl format-bucket`; `bucket_cell::identity`,
/// TASK-633.9): unless it was formatted or added, the root of buckets of its own, number 1, its
/// registry recording it, with `details`. Its identity either way.
#[cfg(not(madsim))]
pub fn format_bucket(url: &str, details: Details) -> Result<Identity, crate::Error> {
    format_bucket_on(crate::Host::process(), url, details, false)
}

/// cladefs: formats the bucket at `url` using `host`'s configured KMS/bucket snapshot, optionally
/// requiring a KMS pin when creating a new root bucket (board 15645, review 424 #2638, #2639,
/// review 427 #2655).
#[cfg(not(madsim))]
pub fn format_bucket_on(
    host: &crate::Host,
    url: &str,
    mut details: Details,
    require_pin: bool,
) -> Result<Identity, crate::Error> {
    let vars = host
        .kms_vars()
        .map_err(|why| crate::Error::new(anyhow::anyhow!("{why}").context(Errno::EINVAL)))?;
    let bucket = crate::host_cell::bucket_on(host, url).map_err(crate::Error::new)?;
    let settled = pin_settled(&*bucket, url, "format-bucket", require_pin)?;
    resolve_kms_pin(
        &mut details,
        &vars,
        bucket_cell::identity::ROOT,
        "format-bucket",
        require_pin && !settled,
    )?;
    let details = located(url, details)?;
    let identity = on_buckets(bucket_cell::identity::format(&*bucket, &details))?;
    if identity.number == bucket_cell::identity::ROOT {
        if require_pin && !settled {
            root_pinned(&*bucket, url, "format-bucket")?;
        }
        // If this root already has members (for example after repairing a mismatched root ID in a
        // multi-bucket registry; board 16303, review 693 #4325), spread the current registry to
        // every member so stale copies do not keep resolving the old root ID with ESTALE. Runs
        // unconditionally when members exist so retrying `format-bucket` finishes any interrupted
        // spread even if the root itself was already repaired.
        if let Some(registry) = on_buckets(bucket_cell::identity::registry(&*bucket))?
            && registry.buckets.len() > 1
        {
            for entry in &registry.buckets {
                if entry.number == bucket_cell::identity::ROOT {
                    continue;
                }
                if let Some(member_url) = &entry.details.url {
                    let member = crate::host_cell::bucket_of_on(host, member_url, entry.number)
                        .map_err(crate::Error::new)?;
                    on_buckets(bucket_cell::identity::spread_to(&registry, entry, &*member))?;
                }
            }
        }
    }
    Ok(identity)
}

/// cladefs: refuses (`EINVAL`) when the root bucket at `url`, `bucket`, whose KMS pin a command
/// resolved as unsettled ([`pin_settled`]), records none once it finished it: an extent daemon's
/// formatting, with no pin, landed its registry after the check, and `identity::format` kept it
/// (review 682 #4299, review 687 #4307). Said, never reported as the pinned root asked for.
#[cfg(not(madsim))]
fn root_pinned(
    bucket: &impl bucket_cell::Bucket,
    url: &str,
    what: &str,
) -> Result<(), crate::Error> {
    use bucket_cell::identity::{self, ROOT};
    let recorded = on_buckets(identity::registry(bucket))?;
    let entry = recorded.as_ref().and_then(|r| r.bucket(ROOT));
    if entry.is_none_or(|e| e.details.kms.is_none() && e.details.master_key_id.is_none()) {
        let refused = anyhow::anyhow!(
            "{what}: {url} was formatted by an extent daemon's first cell, with no KMS pin, while \
             this command ran: its root records none"
        );
        return Err(crate::Error::new(refused.context(Errno::EINVAL)));
    }
    Ok(())
}

/// cladefs: adds the bucket at `url`, with `details`, to the buckets of the root bucket at
/// `root_url` (`cladefsctl add-bucket`, TASK-633.9): the next number, by a conditional write of the
/// root's registry, which then goes to every bucket's root. Its identity: refused if it is a
/// bucket already (`EEXIST`), or the root is another bucket (`EINVAL`), or no number is left
/// (`ENOSPC`), or it is a memory bucket, its process's alone (`EINVAL`). cladefs: each bucket
/// opened with its own number's options, its credentials (`CLADEFSD_BUCKET_<N>_*`), the new one
/// with the number it is to get (board 5550); `EAGAIN` if another addition took that number
/// first, added under the next, which an addition again finishes.
#[cfg(not(madsim))]
pub fn add_bucket(root_url: &str, url: &str, details: Details) -> Result<Identity, crate::Error> {
    add_bucket_on(crate::Host::process(), root_url, url, details, false)
}

/// cladefs: adds `url` to `root_url`'s bucket cluster using `host`'s configured KMS/bucket
/// snapshot, resolving the root's and new member's KMS pins against their allocated bucket
/// numbers (board 15645, review 424 #2637, #2638, #2639, review 427 #2654, #2655, #2662).
#[cfg(not(madsim))]
pub fn add_bucket_on(
    host: &crate::Host,
    root_url: &str,
    url: &str,
    details: Details,
    require_pin: bool,
) -> Result<Identity, crate::Error> {
    if details.kms.is_some() && details.master_key_id.is_some() {
        let refused =
            anyhow::anyhow!("add-bucket: --kms and --master-key-id are mutually exclusive");
        return Err(crate::Error::new(refused.context(Errno::EINVAL)));
    }
    if let Some(kms_url) = details.kms.as_deref() {
        extent_keys::kms::validate_pin_url(kms_url).map_err(|why| {
            crate::Error::new(anyhow::anyhow!("add-bucket: {why}").context(Errno::EINVAL))
        })?;
    }
    if let Some(id) = details.master_key_id.as_deref()
        && !extent_keys::kms::master::MasterKeyId::is_valid(id)
    {
        let refused = anyhow::anyhow!(
            "add-bucket: invalid --master-key-id (len {}): must be 16 lowercase hexadecimal \
             characters (a master key ID, never a 64-hex raw master key)",
            id.len()
        );
        return Err(crate::Error::new(refused.context(Errno::EINVAL)));
    }
    let vars = host
        .kms_vars()
        .map_err(|why| crate::Error::new(anyhow::anyhow!("{why}").context(Errno::EINVAL)))?;
    let details = located(url, details)?;
    // A memory bucket is its process's alone: no other host, nor a later process, reaches it at
    // its URL, as the registry records it (TASK-633.3).
    if details.provider.as_deref() == Some("memory") {
        let refused = anyhow::anyhow!("{url}: a memory bucket is one process's, none to add");
        return Err(crate::Error::new(refused.context(Errno::EINVAL)));
    }
    use bucket_cell::identity::{self, ROOT};
    let open = |url: &str, number| {
        crate::host_cell::bucket_of_on(host, url, number).map_err(crate::Error::new)
    };
    let root = open(root_url, ROOT)?;
    let found = on_buckets(identity::registry(&*root))?;
    let mut root_details = located(root_url, Details::default())?;
    // Only resolve/require a root KMS pin when `add-bucket` is creating or finishing the root's
    // formatting; never touch a formatted root entry's KMS choice (review 427 #2654/#2655).
    let root_settled = pin_settled(&*root, root_url, "add-bucket (root)", require_pin)?;
    if !root_settled {
        resolve_kms_pin(&mut root_details, &vars, ROOT, "add-bucket (root)", require_pin)?;
    }
    let number = identity::number_for(found.as_ref(), url).map_err(Failure::from)?;
    let new = open(url, number)?;
    let member_url = details.url.clone();
    enum AddErr {
        Bucket(bucket_cell::Error),
        Core(crate::Error),
    }
    impl From<bucket_cell::Error> for AddErr {
        fn from(err: bucket_cell::Error) -> Self {
            Self::Bucket(err)
        }
    }
    let (identity, registry) = local_cell::upload::block_on(identity::add_with(
        &*root,
        &root_details,
        &*new,
        member_url.as_deref(),
        |allocated| {
            let mut d = details.clone();
            resolve_kms_pin(&mut d, &vars, allocated, "add-bucket", require_pin)
                .map_err(AddErr::Core)?;
            Ok(d)
        },
    ))?
    .map_err(|err| match err {
        AddErr::Bucket(err) => crate::Error::from(Failure::from(err)),
        AddErr::Core(err) => err,
    })?;
    if identity.number != number {
        let raced = anyhow::anyhow!(
            "{url}: added as bucket {}, another addition taking {number} first: give it its \
             CLADEFSD_BUCKET_{}_* and add it again, which finishes it",
            identity.number,
            identity.number
        );
        return Err(crate::Error::new(raced.context(Errno::EAGAIN)));
    }
    for entry in &registry.buckets {
        if let Some(url) = &entry.details.url {
            on_buckets(identity::spread_to(&registry, entry, &*open(url, entry.number)?))?;
        }
    }
    // The member added and spread: the root's missing pin said, if an extent daemon's formatting
    // finished it under one (review 687 #4307).
    if require_pin && !root_settled {
        root_pinned(&*root, root_url, "add-bucket (root)")?;
    }
    Ok(identity)
}

/// cladefs: the registry of buckets in the root of the bucket at `url`, if it has one
/// (`cladefsctl buckets`, TASK-633.9). Uses an admin handle and checks only active gate bounds
/// so inspecting a bucket below the write floor or with unreadable `storage_versions` keeps
/// working, while pre-ratchet and `< OLDEST_STORAGE` buckets are still refused.
#[cfg(not(madsim))]
pub fn bucket_registry(url: &str) -> Result<Option<Registry>, crate::Error> {
    let bucket = crate::host_cell::bucket_admin(url).map_err(crate::Error::new)?;
    on_buckets(async {
        let own = bucket.own();
        bucket_cell::gates::check_supported(&*own).await?;
        bucket_cell::identity::registry(&*bucket).await
    })
}

/// Authorize abandoning the unuploaded tail of all cells naming this volume.
#[cfg(not(madsim))]
pub fn declare_wal_lost(url: &str, id: [u8; 16], reason: &str) -> Result<(), crate::Error> {
    use bucket_cell::Bucket as _;
    let bucket = crate::host_cell::bucket(url).map_err(crate::Error::new)?;
    on_buckets(async {
        let root = bucket.own();
        bucket_cell::gates::load_for_writer(&*root, root.ratchet()).await?;
        if bucket_cell::identity::get(&*root)
            .await?
            .is_none_or(|identity| identity.number != bucket_cell::identity::ROOT)
        {
            return Err(bucket_cell::Error::Corrupt(
                "declare-wal-lost requires the formatted root bucket URL".into(),
            ));
        }
        bucket_cell::wal_loss::declare(&*root, id, reason).await
    })
}

/// cladefs: the metadata of the bucket at `url`, its storage-version ratchet's gates and the
/// storage versions it holds objects of, if any (`cladefsctl formats`, doc-28, board 17383).
/// Uses an admin handle and checks only active gate bounds so operators can inspect buckets
/// refused for being below the write floor or holding unreadable `storage_versions`, while
/// pre-ratchet and `< OLDEST_STORAGE` buckets are still refused.
#[cfg(not(madsim))]
pub fn bucket_formats(url: &str) -> Result<Option<bucket_cell::gates::Metadata>, crate::Error> {
    let bucket = crate::host_cell::bucket_admin(url).map_err(crate::Error::new)?;
    on_buckets(async {
        let own = bucket.own();
        bucket_cell::gates::check_supported(&*own).await?;
        bucket_cell::gates::metadata(&*bucket).await
    })
}

/// cladefs: monotonically advances the storage-version ratchet gates in the bucket at `url`
/// (`cladefsctl ratchet`, doc-28). When `url` is the root bucket of a multi-bucket registry,
/// spreads the updated gates to every member bucket as well. Uses an admin handle so operators
/// can raise a bucket currently below this build's write floor.
#[cfg(not(madsim))]
pub fn ratchet_bucket(
    url: &str,
    storage: Option<u32>,
    removed_fxfs: Option<u32>,
) -> Result<(formats::Gates, bool), crate::Error> {
    let bucket = crate::host_cell::bucket_admin(url).map_err(crate::Error::new)?;
    let ratcheted = on_buckets(bucket_cell::gates::ratchet(&*bucket, storage, removed_fxfs))?;
    let gates = ratcheted.to;
    // Advance this process's cached ratchet for `url` immediately too (review 288 finding 1653).
    crate::host_cell::advance_cached_ratchet_on(crate::Host::process(), url, gates)
        .map_err(crate::Error::new)?;
    if let Some(registry) = on_buckets(bucket_cell::identity::registry(&*bucket))? {
        let own = match on_buckets(bucket_cell::identity::get(&*bucket))? {
            Some(identity) => identity.number,
            // A formatting's registry, written before its identity (board 16149): the root alone.
            None if bucket_cell::identity::formatting(&registry).is_some() => {
                bucket_cell::identity::ROOT
            }
            None => {
                return Err(crate::Error::new(anyhow::anyhow!(
                    "{url} has a buckets registry of {} buckets but no identity object: finish \
                     its `cladefsctl format-bucket` or `add-bucket` before ratcheting",
                    registry.buckets.len()
                )));
            }
        };
        for entry in bucket_cell::gates::members(&registry, own) {
            on_buckets(bucket_cell::gates::spread_to_member(gates, &*bucket, entry))?;
        }
    }
    Ok((gates, ratcheted.wrote))
}

/// cladefs: the bucket numbered `number`, as this host reaches it from its own (`CLADEFSD_BUCKET`):
/// by the registry of buckets in its root, or the root bucket's, opened with its own options and
/// checked to be the one recorded (TASK-633.3). `ENOENT` if no registry records it, `ESTALE` if the
/// bucket at its URL is another.
#[cfg(not(madsim))]
pub async fn bucket_numbered(number: u16) -> Result<Arc<ObjectBucket>, crate::Error> {
    let home = Host::from_env().map_err(|err| crate::Error::new(anyhow::anyhow!(err)))?.bucket;
    Ok(crate::host_cell::bucket_numbered(&home, number).await?)
}

/// The errno of `failure`, as doc-4 and doc-7 have them: a cell this writer lost, to another
/// writer or deleted, or one nothing writes, is one the open cell takes no more commits for
/// (`EROFS`); one a later placement holds, which a placement cut off takes back no more, or one
/// another writer moved on from this host's write-ahead log, which the open cell opens no more
/// until `cladefsctl take` drops it, `ESTALE`; a cell, or a version, gone, `ENOENT`; a fork's
/// child's ID taken, `EEXIST`; a cell of a newer format, `ENOTSUP`. cladefs: a cell
/// gone, `ENOENT`; a cell's name taken, `EEXIST`, or no cell's, `EINVAL` (TASK-364); a fork of
/// another tenant's version not shared, `EACCES`, and sharing what is no version, `EINVAL`
/// (TASK-395.7). None for
/// what the open cell failed to read or write, here or in object storage, which is the caller's
/// `EIO`, logged.
/// Maps a [`bucket_cell::Error`] to its POSIX [`crate::Errno`], if any.
pub(crate) fn bucket_error_errno(err: &bucket_cell::Error) -> Option<crate::Errno> {
    use crate::Errno;
    use bucket_cell::Error;
    match err {
        Error::Fenced | Error::Deleted => Some(Errno::EROFS),
        Error::Stale | Error::Diverged => Some(Errno::ESTALE),
        Error::WalHeld { .. } => Some(Errno::EBUSY),
        Error::WalUnavailable { .. } => Some(Errno::ENOTSUP),
        Error::NoCell => Some(Errno::ENOENT),
        Error::IdTaken(_) | Error::OtherKind(_) => Some(Errno::EEXIST),
        Error::NotShared(_) => Some(Errno::EACCES),
        // cladefs: an ephemeral fork of a host decommissioned, its incarnation's references
        // retired, which forks no more until started of a new one (board 8519).
        Error::Decommissioned(_) => Some(Errno::ESTALE),
        // cladefs: a bucket refusing the host's credentials, for good, or a request of its own, or
        // answering what this build can't read: never retried (boards 5861, 5534).
        Error::Refused(refused) => Some(match refused.refusal {
            bucket_cell::bucket::Refusal::Denied => Errno::EACCES,
            bucket_cell::bucket::Refusal::NoBucket(_) => Errno::ENOENT,
            bucket_cell::bucket::Refusal::BelowWriteFloor { .. } => Errno::ENOTSUP,
            bucket_cell::bucket::Refusal::Request | bucket_cell::bucket::Refusal::Unreadable => {
                Errno::EIO
            }
        }),
        // cladefs: a tenant's KEK the KMS refused, revoked, destroyed, or unreached: its open cells
        // open no more until it is given back (TASK-411.3).
        Error::Kms(_) => Some(Errno::EACCES),
        // cladefs: an encrypted cell inherited by one whose record holds not its keys (TASK-411.4).
        Error::Inherited { .. } => Some(Errno::ENOTSUP),
        // A cell, or a bucket, of a newer format than this host reads, until it is upgraded
        // (doc-11).
        // cladefs: read evidence of another format, which its reader skips (TASK-702.2).
        Error::Format { .. }
        | Error::BucketFormat(_)
        | Error::EvidenceFormat(_)
        | Error::FormatGated { .. } => Some(Errno::ENOTSUP),
        Error::Gates(err) => Some(match err {
            formats::GateError::UnsupportedHeader(_)
            | formats::GateError::IncompatibleGate { .. }
            | formats::GateError::BelowWriteFloor { .. }
            | formats::GateError::UnreadableStorageVersions { .. }
            | formats::GateError::BeyondBuild { .. } => Errno::ENOTSUP,
            formats::GateError::CannotDowngrade { .. }
            | formats::GateError::Corrupt(_)
            | formats::GateError::TooLarge { .. } => Errno::EINVAL,
        }),
        // cladefs: a bucket to add that is a bucket already, buckets added to one not the root,
        // and no bucket number left (TASK-633.9).
        Error::Formatted(_) => Some(Errno::EEXIST),
        Error::NotRoot(_) => Some(Errno::EINVAL),
        Error::NoNumbers => Some(Errno::ENOSPC),
        // cladefs: a bucket to add whose gates are ahead of the root's (board 16149).
        Error::AheadOfRoot { .. } => Some(Errno::EINVAL),
        // cladefs: a bucket no registry records, or one other than the registry says (TASK-633.3).
        Error::NoBucket(_) => Some(Errno::ENOENT),
        Error::Mismatched { .. } => Some(Errno::ESTALE),
        // The collector's alone (TASK-395.5). cladefs: data encrypted under a key the host doesn't
        // hold is unread, as data it failed to read is (TASK-411.2); and a taking's race for the
        // cell's keys, which it takes again (`bucket_cell::keys::taking`).
        Error::Lost(_)
        | Error::Corrupt(_)
        | Error::Read(_)
        | Error::Left(_)
        | Error::NoKey(_)
        | Error::Raced => None,
    }
}

pub fn errno(failure: &Failure) -> Option<crate::Errno> {
    use crate::Errno;
    match failure {
        Failure::Bucket(err) => bucket_error_errno(err),
        Failure::VersionDropped => Some(Errno::ENOENT),
        Failure::Cancelled => Some(Errno::ECONNABORTED),
        Failure::WalUnavailable => Some(Errno::ENOTSUP),
        Failure::Local(err) => err.chain().find_map(|cause| {
            cause.downcast_ref::<bucket_cell::Error>().and_then(bucket_error_errno).or_else(|| {
                cause.downcast_ref::<std::io::Error>().and_then(|io| {
                    if io.kind() == std::io::ErrorKind::StorageFull {
                        return Some(Errno::ENOSPC);
                    }
                    match io.raw_os_error() {
                        Some(code) if code == libc::ENOSPC => Some(Errno::ENOSPC),
                        #[cfg(unix)]
                        Some(code) if code == libc::EDQUOT => Some(Errno::ENOSPC),
                        Some(code) if code == libc::EROFS => Some(Errno::EROFS),
                        Some(code) if code == libc::ENOMEM => Some(Errno::ENOMEM),
                        _ => None,
                    }
                })
            })
        }),
    }
}

impl From<crate::faults::Failpoint> for Failure {
    fn from(failpoint: crate::faults::Failpoint) -> Self {
        Self::from(anyhow::Error::new(failpoint))
    }
}

/// Explicit per-host bucket, KMS, fetch/upload budget, peer, and member state (board 10962),
/// replacing the 8 `node_local!` statics previously in `crate::bucket`.
pub struct HostState {
    pooled: std::sync::OnceLock<Arc<keys::CachingKms>>,
    /// Tenant/cell revocations observed via `forget_on` before `pooled` (`CachingKms`) was
    /// initialized: replayed atomically on first `kms_on` initialization so early startup shreds
    /// are never dropped (board 15152). `None` once `pooled` is initialized and replayed.
    early_forgets: std::sync::Mutex<Option<Vec<(keys::Scope, String)>>>,
    kms: std::sync::OnceLock<Result<HostKeys, String>>,
    budget: fetch::Budgets,
    memory: Arc<fetch::Memory>,
    uploads: std::sync::OnceLock<Arc<Budget>>,
    upload_memory: std::sync::OnceLock<u64>,
    peers: std::sync::OnceLock<(Arc<RoutedBucket>, Arc<peers::Peers>)>,
}

impl HostState {
    pub fn new(parts: Arc<bucket_cell::fetch::PartMemory>) -> Self {
        Self {
            pooled: std::sync::OnceLock::new(),
            early_forgets: std::sync::Mutex::new(Some(Vec::new())),
            kms: std::sync::OnceLock::new(),
            budget: fetch::Budgets::per_bucket(Limits { requests: 64, bytes: 64 << 20 }),
            memory: fetch::Memory::with_parts(parts),
            uploads: std::sync::OnceLock::new(),
            upload_memory: std::sync::OnceLock::new(),
            peers: std::sync::OnceLock::new(),
        }
    }

    fn uploads(&self) -> &Arc<Budget> {
        self.uploads.get_or_init(|| {
            let bytes = *self.upload_memory.get_or_init(|| UPLOAD_BYTES);
            Budget::new(Limits { requests: 64, bytes })
        })
    }

    pub fn keys(&self) -> &keys::HostRing {
        self.memory.keys()
    }
}

/// The runtime `host`'s open cells' uploaders run on, and the budget of their uploads and keys.
pub fn runtime_on(host: &crate::Host) -> Result<Runtime, Failure> {
    let state = host.bucket_state();
    let keys = keys::Host::new(kms_on(host)?, state.memory.keys().clone());
    Ok(Runtime { handle: bucket_runtime_on(host)?, uploads: state.uploads().clone(), keys })
}

/// The runtime the host's open cells' uploaders run on, and the budget of their uploads; cladefs:
/// and the host's keys, its KMS and those its fetchers share (TASK-411.3). Fails if the runtime
/// can't be made, a later call making it anew ([`bucket_runtime`]).
#[cfg(not(madsim))]
pub fn runtime() -> Result<Runtime, Failure> {
    runtime_on(crate::Host::process())
}

/// The bucket runtime for `host`.
pub fn bucket_runtime_on(host: &crate::Host) -> Result<tokio::runtime::Handle, Failure> {
    Ok(local_cell::upload::bucket_runtime_on(host.local())?.handle().clone())
}

/// The runtime every open cell's uploader, and its fetches, run on, and the calls from no runtime's
/// task (`local_cell::upload::bucket_runtime`, TASK-34, TASK-449's review): one for the process, so
/// that one runtime serves the connections to the host's buckets, whichever opened them. Fails if
/// it can't be made, a later call making it anew.
#[cfg(all(any(test, feature = "testing"), not(madsim)))]
pub fn bucket_runtime() -> Result<tokio::runtime::Handle, Failure> {
    bucket_runtime_on(crate::Host::process())
}

/// cladefs: `host`'s KMS, if something made it ([`kms_on`]): what reads it without making it, a
/// test reading what a host holds (board 15001).
#[cfg(madsim)]
pub fn made_kms_on(host: &crate::Host) -> Option<Arc<keys::CachingKms>> {
    host.bucket_state().pooled.get().cloned()
}

/// cladefs: `host`'s KMS, initialized on first use. Replays any revocations recorded by
/// [`forget_on`] before `CachingKms` existed so early `TenantShredded` / `CellShredded` /
/// `ForgetTenantKeys` calls are never lost (board 15152).
pub fn kms_on(host: &crate::Host) -> Result<Arc<keys::CachingKms>, Failure> {
    let state = host.bucket_state();
    let kms = if let Some(kms) = state.pooled.get() {
        kms.clone()
    } else {
        let runtime = bucket_runtime_on(host)?;
        state
            .pooled
            .get_or_init(|| match host_keys_on(host) {
                Ok(keys) => host_kms(host, keys.kmses.clone(), runtime),
                Err(why) => host_kms(host, one(Arc::new(Unreached(why.clone()))), runtime),
            })
            .clone()
    };
    let mut pending = state.early_forgets.lock().unwrap();
    if let Some(list) = pending.take() {
        for (scope, why) in list {
            kms.forget(scope, &why);
        }
    }
    Ok(kms)
}

/// Returns whether `cell` or its tenant has been forgotten/shredded on `host`, checking both the
/// initialized `CachingKms` and any pre-init `early_forgets` (board 15152, board 15153).
pub fn is_forgotten_on(host: &crate::Host, cell: crate::CellId) -> bool {
    let state = host.bucket_state();
    {
        let pending = state.early_forgets.lock().unwrap();
        if let Some(list) = pending.as_ref() {
            return list.iter().any(|(scope, _)| scope.covers(cell));
        }
    }
    state.pooled.get().is_some_and(|kms| kms.refuses(cell).is_some() || kms.is_shredded(cell))
}

/// cladefs: the host's KMS, as its environment chooses it the first time it is asked for
/// (`bucket_cell::bucket_kms::from_env`: `CLADEFS_KMS`'s, else the bucket KMS over the host's
/// bucket given a master key, TASK-411.27), or [`set_kms`] set it before (TASK-411.3), its pools of
/// new cell KEKs refilled on the bucket runtime. None chosen, or one that can't be had (a bad
/// `CLADEFS_KMS`, a master key unreadable, or given with no host's bucket to keep tenants' KEKs
/// in), it is a KMS refusing every call, naming why: the host then opens no open cell and makes no
/// cell. Every process that opens open cells refuses to start so first ([`require_kms`],
/// TASK-411.28). Fails, keeping nothing, if the runtime its pools refill on can't be made
/// ([`bucket_runtime`], TASK-449's review).
#[cfg(not(madsim))]
pub fn kms() -> Result<Arc<keys::CachingKms>, Failure> {
    kms_on(crate::Host::process())
}

/// cladefs: initializes and verifies `host`'s KMS against the home bucket's registry entry
/// (`home_entry`, if formatted and present in the registry; board 15645, review 424 #2635). Must
/// be called at daemon boot before any cell opens; fails hard if the host's configured KMS
/// contradicts what the home bucket pinned at format/add time — even when `host`'s KMS was
/// already initialized earlier (for example via `require_kms_on`).
pub fn initialize_kms_on(
    host: &crate::Host,
    home_entry: Option<&bucket_cell::identity::Entry>,
) -> Result<(), String> {
    let mut initialized_here = false;
    let result = host.bucket_state().kms.get_or_init(|| {
        initialized_here = true;
        build_host_keys_on(host, home_entry)
    });
    let keys = result.as_ref().map_err(|why| format!("the host's KMS: {why}"))?;
    if !initialized_here {
        // If a home bucket is configured now, a previously cached `OneKms` (initialized before
        // `[bucket].url` was set) lacks member-bucket routing (`ByBucket`) and cannot safely
        // serve a multi-bucket host (review 427 #2657).
        if crate::host_cell::host_bucket_url_on(host).is_some() && keys.by_bucket.is_none() {
            return Err("the host's KMS: initialized before the home bucket was configured \
                 (missing per-bucket KMS routing)"
                .to_owned());
        }
        if let Some(entry) = home_entry {
            // If KMS was initialized before the home bucket number was known and bucket-specific
            // overrides (`[buckets.<N>]` / `CLADEFSD_BUCKET_<N>_*`) exist for `entry.number`, the
            // cached client ignored those credentials/options and must be rejected (review 430 #2685).
            if keys.home_number != Some(entry.number)
                && host.kms_vars().is_ok_and(|vars| vars.has_numbered(entry.number))
            {
                return Err(format!(
                    "the host's KMS: initialized before home bucket {}'s identity was known, \
                     ignoring bucket-{} KMS/credential overrides",
                    entry.number, entry.number
                ));
            }
            keys.verify_home_entry(entry).map_err(|why| format!("the host's KMS: {why}"))?;
        }
    }
    Ok(())
}

/// cladefs: whether `host` has a KMS ([`kms_on`]).
pub fn require_kms_on(host: &crate::Host) -> Result<(), String> {
    host_keys_on(host).as_ref().map(drop).map_err(|why| format!("the host's KMS: {why}"))
}

/// cladefs: whether the host has a KMS ([`kms`]): the refusal, naming `CLADEFS_KMS` and
/// `CLADEFS_MASTER_KEY`, if its environment chooses none, or why the one it chooses can't be had.
/// What every process that opens open cells asks as it starts, refusing to start with none
/// (TASK-411.28): cladefsd, cladefsctl, the cladefs CLI's mounts.
#[cfg(not(madsim))]
pub fn require_kms() -> Result<(), String> {
    require_kms_on(crate::Host::process())
}

/// cladefs: `host`'s bucket KMS, if [`kms_on`] is that.
pub fn bucket_kms_on(host: &crate::Host) -> Option<Arc<BucketKms<ObjectBucket>>> {
    // None had: the process refused to start (require_kms), but in a tool that needs none.
    host_keys_on(host).as_ref().ok().and_then(|keys| keys.bucket.clone())
}

/// cladefs: `host`'s KMS ([`kms_on`]), chosen once: or why it has none.
fn host_keys_on(host: &crate::Host) -> &Result<HostKeys, String> {
    host.bucket_state().kms.get_or_init(|| build_host_keys_on(host, None))
}

/// cladefs: has `host`'s bucket KMS, if it keeps tenants' KEKs in its home bucket, take `identity`
/// as that bucket's, which the daemon's boot read and verified against the bucket's registry entry
/// (`identity::verified`): so that the first key it unwraps, a fork's, reads no identity object
/// (board 16958). Never an identity unverified: a formatting under way may still change its entry's
/// (review 1013).
pub fn identify_home_kms_on(host: &crate::Host, identity: u64) {
    if let Some(Ok(keys)) = host.bucket_state().kms.get()
        && let Some(kms) = &keys.bucket
    {
        kms.identify(identity);
    }
}

fn build_host_keys_on(
    host: &crate::Host,
    home_entry: Option<&bucket_cell::identity::Entry>,
) -> Result<HostKeys, String> {
    // cladefs: KMS variables from TOML (`Host::configure`) layered over external/secret env vars
    // (board 8593, board 15645).
    let vars = match host.kms_vars() {
        Ok(vars) => vars,
        Err(why) => {
            log::error!("cladefs: the host's KMS: {why}");
            return Err(why);
        }
    };
    let own = || host_bucket_on(host).map(|bucket| bucket.own().clone());
    let pinned =
        home_entry.is_some_and(|e| e.details.kms.is_some() || e.details.master_key_id.is_some());
    // An unformatted home bucket will auto-format as root bucket 1 on first cell creation; refuse
    // booting it ambiguously when `[buckets.1]` / `CLADEFSD_BUCKET_1_*` overrides exist so boot
    // and standalone shred can never disagree on bucket 1's KMS backend (review 431 #2699).
    if home_entry.is_none()
        && crate::host_cell::host_bucket_url_on(host).is_some()
        && vars.has_numbered(bucket_cell::identity::ROOT)
    {
        let why = "unformatted home bucket cannot boot with [buckets.1] / CLADEFSD_BUCKET_1_* \
                   overrides; run `cladefsctl format-bucket` first"
            .to_owned();
        log::error!("cladefs: the host's KMS: {why}");
        return Err(why);
    }
    // When the home bucket's allocated number is known, apply its numbered overrides
    // (`[buckets.<N>]` / `CLADEFSD_BUCKET_<N>_*`) just as `format-bucket` / `add-bucket` did
    // when pinning it (review 427 #2656).
    let home_vars = home_entry.map(|e| vars.numbered(e.number));
    let effective_vars = home_vars.as_ref().unwrap_or(&vars);
    match bucket_cell::bucket_kms::for_home_bucket(home_entry, effective_vars, own) {
        Ok(chosen) => {
            let own_mode = match &chosen {
                bucket_cell::bucket_kms::HostKms::Named(url, _) => OwnKmsMode::Named(url.clone()),
                bucket_cell::bucket_kms::HostKms::Bucket(bk) => OwnKmsMode::Bucket(Arc::clone(bk)),
            };
            let bucket = chosen.bucket().cloned();
            // cladefs: each other bucket's cells under that bucket's KMS (TASK-633.6), given the
            // host's bucket to reach them by; the host's alone without one. One named that
            // can't be had refuses the KMS: the host's alone, other buckets' cells would be
            // wrapped under it rather than their own bucket's (board 6908).
            let home = match crate::host_cell::host_bucket_url_on(host) {
                None => None,
                Some(_) => Some(host_bucket_on(host)?),
            };
            let (kmses, by_bucket): (Arc<dyn keys::Kmses>, _) = match home {
                Some(home) => {
                    let by_bucket = Arc::new(ByBucket::with_home_number(
                        home,
                        chosen,
                        vars,
                        home_entry.map(|e| e.number),
                    ));
                    (by_bucket.clone(), Some(by_bucket))
                }
                None => (one(chosen.shared()), None),
            };
            Ok(HostKeys {
                kmses,
                bucket,
                by_bucket,
                own_mode,
                home_number: home_entry.map(|e| e.number),
            })
        }
        // cladefs: this crate's own unit tests, given no KMS and an unpinned bucket, encrypt under
        // the tests' KMS, each tenant's KEK made on its first use, which the tests' readers share
        // (`bucket_cell::keys::testing`, TASK-411.28).
        #[cfg(test)]
        Err(why) if !pinned && why == bucket_cell::bucket_kms::no_kms() => Ok(HostKeys {
            kmses: one(bucket_cell::keys::testing::kms()),
            bucket: None,
            by_bucket: None,
            own_mode: OwnKmsMode::Custom,
            home_number: None,
        }),
        // cladefs: its integration tests, and the processes they start, given no KMS and an
        // unpinned bucket, encrypt under the tests' KMS, every tenant's KEK one known key
        // (`testing::encrypted`, TASK-411.28).
        #[cfg(all(feature = "tests-kms", not(test)))]
        Err(why) if !pinned && why == bucket_cell::bucket_kms::no_kms() => Ok(testing::host_keys()),
        Err(why) => {
            let _ = pinned;
            log::error!("cladefs: the host's KMS: {why}");
            Err(why)
        }
    }
}

/// cladefs: `host`'s bucket, which the bucket KMS keeps tenants' KEKs in (`[bucket].url`). Uses
/// the read-only opener so boot KMS verification runs before `[bucket] ratchet = "latest"` settles
/// a low bucket's gates and read-only opens still reach bucket KMSes on buckets below the write floor.
fn host_bucket_on(host: &crate::Host) -> Result<Arc<RoutedBucket>, String> {
    let url = crate::host_cell::host_bucket_url_on(host).ok_or("bucket.url names none")?;
    crate::host_cell::bucket_readonly_on(host, &url).map_err(|err| format!("{url}: {err:#}"))
}

enum OwnKmsMode {
    Named(String),
    Bucket(Arc<BucketKms<ObjectBucket>>),
    /// Constructed by `set_kms_on` (`not(madsim)`), `#[cfg(test)]`, and `feature = "tests-kms"`.
    #[cfg_attr(all(madsim, not(test), not(feature = "tests-kms")), allow(dead_code))]
    Custom,
}

/// cladefs: the host's KMSes, a bucket's each (TASK-633.6), its own as its environment chose it,
/// and the bucket KMS that is over its own bucket, if it is that.
struct HostKeys {
    kmses: Arc<dyn keys::Kmses>,
    bucket: Option<Arc<BucketKms<ObjectBucket>>>,
    /// Its KMSes, if it has a bucket to reach others by: what shreds a tenant in every bucket.
    by_bucket: Option<Arc<ByBucket>>,
    own_mode: OwnKmsMode,
    /// Home bucket number whose numbered overrides (`vars.numbered(n)`) were applied when building
    /// `own_mode`, or `None` if built before the home bucket's identity was known (review 430 #2685).
    home_number: Option<u16>,
}

impl HostKeys {
    fn verify_home_entry(&self, entry: &bucket_cell::identity::Entry) -> Result<(), String> {
        match (entry.details.kms.as_deref(), entry.details.master_key_id.as_deref()) {
            (Some(url), Some(master)) => Err(format!(
                "bucket {} registry entry sets both kms ({url}) and master_key_id ({master})",
                entry.number
            )),
            (Some(recorded_kms), None) => match &self.own_mode {
                OwnKmsMode::Named(host_kms) => {
                    if extent_keys::kms::portable_url(host_kms)
                        != extent_keys::kms::portable_url(recorded_kms)
                    {
                        Err(format!(
                            "home bucket {} pins KMS {recorded_kms:?}, but host configured \
                             {host_kms:?}",
                            entry.number
                        ))
                    } else {
                        Ok(())
                    }
                }
                OwnKmsMode::Bucket(_) => Err(format!(
                    "home bucket {} pins external KMS {recorded_kms:?}, but host configured \
                     bucket KMS (master key)",
                    entry.number
                )),
                OwnKmsMode::Custom => Err(format!(
                    "home bucket {} pins external KMS {recorded_kms:?}, but host initialized \
                     without a matching configured KMS",
                    entry.number
                )),
            },
            (None, Some(recorded_master)) => match &self.own_mode {
                OwnKmsMode::Named(host_kms) => Err(format!(
                    "home bucket {} pins bucket KMS master key {recorded_master:?}, but host \
                     configured external KMS {host_kms:?}",
                    entry.number
                )),
                OwnKmsMode::Bucket(bk) => {
                    let keys = bk.keys();
                    if keys.ids().iter().any(|held| held.to_string() == recorded_master) {
                        Ok(())
                    } else {
                        Err(format!(
                            "home bucket {} pins master key {recorded_master}, which this host has \
                             not (it has {})",
                            entry.number,
                            keys.named_ids()
                        ))
                    }
                }
                OwnKmsMode::Custom => Err(format!(
                    "home bucket {} pins master key {recorded_master}, but host initialized \
                     without a matching master key",
                    entry.number
                )),
            },
            (None, None) => Ok(()),
        }
    }
}

/// cladefs: `kms`, for every bucket's cells.
fn one(kms: extent_keys::kms::Shared) -> Arc<dyn keys::Kmses> {
    Arc::new(keys::OneKms(kms))
}

/// cladefs: `host`'s over `kmses`: its pools of new cell KEKs refilled in batches on `runtime`,
/// the uploaders', off the paths of forks, which take from them (TASK-411.4). Installs a
/// revocation callback so any KMS refusal immediately halts open cells on `host`.
fn host_kms(
    host: &crate::Host,
    kmses: Arc<dyn keys::Kmses>,
    runtime: tokio::runtime::Handle,
) -> Arc<keys::CachingKms> {
    let kms = keys::CachingKms::over(kmses, Some(keys::Pooling::on(runtime)));
    let weak = host.weak();
    kms.set_on_revoked(Arc::new(move |tenant, buckets, why| {
        if let Some(host) = weak.upgrade() {
            on_kms_revoked_on(&host, tenant, buckets, why);
        }
    }));
    kms
}

/// cladefs: invoked by [`keys::CachingKms`] whenever a KMS reports that `tenant`'s KEK is
/// revoked, destroyed, or missing: immediately halts open cells of `tenant` on `host` in the
/// affected buckets and evicts their extent-cache pages without waiting for external fan-out,
/// preserving multi-bucket per-KMS isolation (TASK-633.6).
fn on_kms_revoked_on(
    host: &crate::Host,
    tenant: u64,
    buckets: &std::collections::BTreeSet<u16>,
    why: &str,
) {
    // Only treat an empty bucket set as host-wide; `NAMED` (0) is the home alias, not a wildcard
    // across numbered member buckets with independent healthy KMSes (review 272 #1524).
    let all_buckets = buckets.is_empty();
    let buckets = buckets.clone();
    let matches = move |cell: crate::CellId| {
        cell.tenant == tenant
            && (all_buckets || buckets.contains(&bucket_cell::objectid::bucket_of(cell.id)))
    };
    let state = host.bucket_state();
    let (rings, kept) = (
        state.memory.keys().forget_where(matches.clone()),
        state.memory.forget_kept_where(matches.clone()),
    );
    std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
    let halted = format!("as tenant {tenant}'s keys were revoked by its KMS: {why}");
    host.hydrator().forget(matches.clone());
    let stores = crate::halt::halt_cells_on(host, matches.clone(), Errno::EACCES, &halted);
    let (bytes, extents) = host.cache().forget(matches);
    if stores > 0 || bytes > 0 || rings > 0 || kept > 0 {
        log::warn!(
            "cladefs: tenant {tenant}'s KMS revoked keys ({why}): halted {stores} stores, \
             evicted {extents} extents ({bytes} bytes), dropped {rings} rings / {kept} kept"
        );
    }
}

/// cladefs: has `host` use `kms` as its KMS, before any open cell opens. Once.
#[cfg(not(madsim))]
pub fn set_kms_on(host: &crate::Host, kms: extent_keys::kms::Shared) -> Result<(), String> {
    host.bucket_state()
        .kms
        .set(Ok(HostKeys {
            kmses: one(kms),
            bucket: None,
            by_bucket: None,
            own_mode: OwnKmsMode::Custom,
            home_number: None,
        }))
        .map_err(|_| "the host's KMS is set already".to_owned())
}

/// cladefs: has the host use `kms` as its KMS, before any open cell opens: tests' (TASK-411.3).
/// Once.
#[cfg(not(madsim))]
pub fn set_kms(kms: extent_keys::kms::Shared) -> Result<(), String> {
    set_kms_on(crate::Host::process(), kms)
}

/// cladefs: the KMS tests' and benches' processes encrypt under, their environment naming none
/// (TASK-411.28): every open cell is encrypted, and a process given no KMS opens none.
#[cfg(any(test, feature = "testing"))]
pub mod testing {
    use super::HostKeys;
    use std::sync::Arc;

    /// Has this process's open cells encrypt under the tests' KMS, every tenant's KEK one known key
    /// (`extent_keys::testing::KnownKms`), unless its environment names a KMS (`CLADEFS_KMS`) or
    /// gives a master key (`CLADEFS_MASTER_KEY`, `CLADEFS_MASTER_KEY_FILE`): a bench's first step,
    /// which measures a host's work, a real host's KMS adding its calls. cladefs's tests have it
    /// whatever they do, and the processes they start (the `tests-kms` feature). Before any open
    /// cell opens.
    #[cfg(not(madsim))]
    pub fn encrypted() {
        let named = ["CLADEFS_KMS", "CLADEFS_MASTER_KEY", "CLADEFS_MASTER_KEY_FILE"]
            .into_iter()
            .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()));
        if !named {
            let set = crate::Host::process().bucket_state().kms.set(Ok(host_keys()));
            assert!(set.is_ok(), "the tests' KMS, set before any cell opens");
        }
    }

    /// The host's keys under the tests' KMS, which every process has alike: a test's, and those it
    /// starts, whatever bucket each keeps its open cells in.
    pub(super) fn host_keys() -> HostKeys {
        let kmses = super::one(Arc::new(extent_keys::testing::KnownKms));
        HostKeys {
            kmses,
            bucket: None,
            by_bucket: None,
            own_mode: super::OwnKmsMode::Custom,
            home_number: None,
        }
    }
}

/// cladefs: what a host forgot of a tenant's or a cell's keys, told to ([`forget`], TASK-411.7).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Forgotten {
    /// The open cells open of the scope's cells it halted, which serve nothing more (`EACCES`).
    pub stores: usize,
    /// The rings of the scope's open cells its fetchers held.
    pub rings: usize,
    /// The objects' tails and parts of the scope's cells its fetchers kept in memory.
    pub kept: usize,
    /// The extents it took out of the extent cache.
    pub extents: u64,
    /// The bytes of their pages it evicted.
    pub bytes: u64,
}

/// cladefs: has `host` forget what it holds of `scope`'s keys (doc-16, Shredding; TASK-411.7).
pub fn forget_on(host: &crate::Host, scope: keys::Scope, why: &str) -> Forgotten {
    let state = host.bucket_state();
    // Publish the revocation into `CachingKms` / `early_forgets` and revoke live `HostRing` keys
    // BEFORE scanning `host.halts` (paired with a `SeqCst` fence against `OpenCell::assemble`,
    // which registers `Halt` first and then checks revocation; board 15152, board 15153, review
    // 288 finding 1648).
    let kms = {
        let mut pending = state.early_forgets.lock().unwrap();
        match pending.as_mut() {
            Some(list) => {
                list.push((scope, why.to_owned()));
                None
            }
            None => state.pooled.get().cloned(),
        }
    };
    if let Some(kms) = kms {
        kms.forget(scope, why);
    }
    // Forget keys before bumping `forget_kept`'s generation so no concurrent read can re-open or
    // re-insert plaintext after `forget_kept` runs (board 6026).
    let rings = state.memory.keys().forget(scope);
    let kept = state.memory.forget_kept(scope);
    std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);

    let halted = format!("as {scope}'s keys are forgotten: {why}");
    host.hydrator().forget(|cell| scope.covers(cell));
    let stores =
        crate::halt::halt_cells_on(host, |cell| scope.covers(cell), Errno::EACCES, &halted);
    let (bytes, extents) = host.cache().forget(|cell| scope.covers(cell));
    let forgotten = Forgotten { stores, rings, kept, extents, bytes };
    log::warn!("cladefs: {scope}'s keys forgotten, {why}: {forgotten:?}");
    forgotten
}

/// cladefs: has the host forget what it holds of `scope`'s keys (doc-16, Shredding; TASK-411.7).
#[cfg(not(madsim))]
pub fn forget(scope: keys::Scope, why: &str) -> Forgotten {
    forget_on(crate::Host::process(), scope, why)
}

/// cladefs: strips wrapped KEKs from `cell`'s head in `bucket` and publishes `CellShredded` to the
/// root bucket's `events` object so every host forgets its keys without fan-out (board 11711).
#[cfg(not(madsim))]
async fn shred_cell_in_bucket(
    bucket: &RoutedBucket,
    cell: crate::CellId,
) -> Result<usize, bucket_cell::Error> {
    let auth = bucket_cell::events::authority_writable(bucket).await?;
    let removed = bucket_cell::keys::shred(bucket, cell).await?;
    bucket_cell::events::publish(&*auth, bucket_cell::events::Publish::CellShredded(cell)).await?;
    Ok(removed)
}

/// cladefs: why [`shred_tenant`] refused or failed, distinguishing invalid input (`EINVAL`),
/// non-bucket KMS (`ENOTSUP`), and unreachable/failing buckets (`EIO`, board 5394).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ShredError {
    /// The tenant ID is not valid for shredding (e.g., the default tenant 0).
    #[error("{0}")]
    InvalidTenant(String),
    /// The host or one of its buckets uses an external named KMS rather than the bucket KMS.
    #[error("{0}")]
    Unsupported(String),
    /// One or more buckets were unreachable or failed while shredding.
    #[error("{0}")]
    Failed(String),
}

/// cladefs: shreds `cell` in `bucket` on `host`, publishes
/// [`bucket_cell::events::Publish::CellShredded`] to the root bucket's `events` object so other
/// hosts forget its keys without fan-out, and has `host` forget its keys immediately (board 11711).
pub async fn shred_cell_on(
    host: &crate::Host,
    bucket: &RoutedBucket,
    cell: crate::CellId,
) -> Result<(usize, Forgotten), bucket_cell::Error> {
    let auth = bucket_cell::events::authority_writable(bucket).await?;
    let removed = bucket_cell::keys::shred(bucket, cell).await?;
    let why = bucket_cell::keys::shredded(cell).to_string();
    // Forget locally as soon as the cell's wrapped KEKs are stripped from its head, even if
    // publishing `CellShredded` to the root bucket's `events` object fails (board 15156).
    let forgotten = forget_on(host, keys::Scope::Cell(cell), &why);
    bucket_cell::events::publish(&*auth, bucket_cell::events::Publish::CellShredded(cell)).await?;
    Ok((removed, forgotten))
}

/// cladefs: shreds `cell` in `bucket` ([`bucket_cell::keys::shred`]): its wrapped KEKs taken out of
/// its head, by a conditional update; publishes [`bucket_cell::events::Publish::CellShredded`] to
/// the root bucket's `events` object so other hosts forget its keys without fan-out; then has this
/// host forget its keys ([`forget`]). Shredded already, its head stays as it is, and the host
/// forgets them all the same. Returns how many generations of its KEK it took out, and what the
/// host forgot. Only as strong as `bucket` keeps no older version of the cell's head (doc-16).
#[cfg(not(madsim))]
pub async fn shred_cell(
    bucket: &RoutedBucket,
    cell: crate::CellId,
) -> Result<(usize, Forgotten), bucket_cell::Error> {
    shred_cell_on(crate::Host::process(), bucket, cell).await
}

/// cladefs: evaluates a multi-bucket tenant shred result, shared between [`shred_tenant_on`] and
/// [`shred_tenant_bucket`] (board 11711): checks `unsupported`, `none destroyed`, and partial
/// failures; calls `on_destroyed` once at least one bucket tombstone was confirmed (board 5552).
fn finish_tenant_shred<T>(
    tenant: u64,
    shredded: &bucket_cell::bucket_kms::Shredded,
    unsupported: impl FnOnce() -> String,
    partial_suffix: &str,
    on_destroyed: impl FnOnce() -> T,
) -> Result<(bucket_cell::bucket_kms::Destroyed, T), ShredError> {
    use bucket_cell::bucket_kms::Destroyed;
    if shredded.destroyed.is_empty() && shredded.failed.is_empty() {
        return Err(ShredError::Unsupported(unsupported()));
    }
    // cladefs: the buckets it did not shred in (TASK-633.6): under another KMS, or out of reach.
    let left: Vec<String> = (shredded.named.iter())
        .map(|(number, url)| format!("bucket {number}'s KMS {url} keeps its KEK: destroy it there"))
        .chain(shredded.failed.iter().map(|(number, why)| format!("bucket {number}: {why}")))
        .collect();
    // cladefs: if no bucket tombstone was confirmed, do not halt open cells or poison the KMS
    // cache (board 5552, board 2704).
    if shredded.destroyed.is_empty() {
        return Err(ShredError::Failed(format!(
            "tenant {tenant}: shredded in no bucket: {}",
            left.join("; ")
        )));
    }
    let now = shredded.destroyed.iter().any(|(_, destroyed)| *destroyed == Destroyed::Now);
    let destroyed = if now { Destroyed::Now } else { Destroyed::Already };
    let extra = on_destroyed();
    if !left.is_empty() {
        let done: Vec<String> = shredded.destroyed.iter().map(|(n, _)| n.to_string()).collect();
        let message = format!(
            "tenant {tenant}: shredded in buckets [{}] alone: {}{partial_suffix}",
            done.join(", "),
            left.join("; ")
        );
        return Err(if !shredded.failed.is_empty() {
            ShredError::Failed(message)
        } else {
            ShredError::Unsupported(message)
        });
    }
    Ok((destroyed, extra))
}

/// cladefs: shreds `tenant` under `host`'s bucket KMS of every bucket `host` reaches (doc-16, The
/// bucket KMS; TASK-411.27, TASK-633.6), publishes `TenantShredded` to the root bucket's `events`
/// object, and forgets `tenant`'s keys on `host` once at least one bucket was tombstoned (board
/// 5552). Refuses the default tenant 0 (`EINVAL`), non-bucket KMS (`ENOTSUP`), and unreachable or
/// failing buckets (`EIO`, board 5394).
pub async fn shred_tenant_on(
    host: &crate::Host,
    tenant: u64,
) -> Result<(bucket_cell::bucket_kms::Destroyed, Forgotten), ShredError> {
    use bucket_cell::bucket_kms::Shredded;
    if tenant == bucket_cell::layout::DEFAULT_TENANT {
        return Err(ShredError::InvalidTenant("cannot shred the default tenant (0)".to_owned()));
    }
    // None had: the process refused to start (require_kms); nothing to shred under.
    let keys = host_keys_on(host).as_ref().ok();
    let shredded = match (keys.and_then(|keys| keys.by_bucket.as_ref()), bucket_kms_on(host)) {
        (Some(by_bucket), _) => by_bucket.shred(tenant).await,
        (None, Some(kms)) => {
            let mut shredded = Shredded::default();
            shredded.destroying(0, kms.destroy(tenant).await);
            // Publish TenantShredded to `events` on the single bucket too (board 11711).
            if !shredded.destroyed.is_empty()
                && let Err(err) = bucket_cell::events::publish(
                    &**kms.bucket(),
                    bucket_cell::events::Publish::TenantShredded(tenant),
                )
                .await
            {
                shredded.failed.push((0, format!("publishing events: {err}")));
            }
            shredded
        }
        (None, None) => Shredded::default(),
    };
    finish_tenant_shred(
        tenant,
        &shredded,
        || {
            format!(
                "tenant {tenant}: this host's KMS is not the bucket KMS (CLADEFS_MASTER_KEY, no \
                 CLADEFS_KMS): destroy the tenant's KEK in its KMS, then have every host forget \
                 its keys"
            )
        },
        "; then have every host forget its keys",
        || {
            let why = extent_keys::kms::Error::Destroyed { tenant }.to_string();
            forget_on(host, keys::Scope::Tenant(tenant), &why)
        },
    )
}

/// cladefs: shreds `tenant` under the bucket KMS of every bucket the host reaches (doc-16, The
/// bucket KMS; TASK-411.27, TASK-633.6).
#[cfg(not(madsim))]
pub async fn shred_tenant(
    tenant: u64,
) -> Result<(bucket_cell::bucket_kms::Destroyed, Forgotten), ShredError> {
    shred_tenant_on(crate::Host::process(), tenant).await
}

/// cladefs: standalone, keyless tenant shred directly against the bucket at `url` (and every
/// bucket in its registry), needing neither a running extent daemon nor `CLADEFS_MASTER_KEY`.
/// Tombstones `tenants/<tenant>/kek` in every bucket-KMS bucket and publishes `TenantShredded` to
/// the root bucket's `events` object so all extent daemons halt open cells and `cladefs-gc` reaps
/// the tenant's cells.
#[cfg(not(madsim))]
pub fn shred_tenant_bucket(
    url: &str,
    tenant: u64,
) -> Result<bucket_cell::bucket_kms::Destroyed, crate::Error> {
    shred_tenant_bucket_on(crate::Host::process(), url, tenant)
}

/// cladefs: standalone, keyless tenant shred directly against `url` using `host`'s configured
/// KMS/bucket snapshot (review 424 #2632).
#[cfg(not(madsim))]
pub fn shred_tenant_bucket_on(
    host: &crate::Host,
    url: &str,
    tenant: u64,
) -> Result<bucket_cell::bucket_kms::Destroyed, crate::Error> {
    use bucket_cell::bucket_kms::{SHRED_WITHIN, shred_buckets};
    if tenant == bucket_cell::layout::DEFAULT_TENANT {
        return Err(crate::Error::new(
            anyhow::anyhow!("cannot shred the default tenant (0)").context(Errno::EINVAL),
        ));
    }
    let vars = host
        .kms_vars()
        .map_err(|why| crate::Error::new(anyhow::anyhow!("{why}").context(Errno::EINVAL)))?;
    let bucket = crate::host_cell::bucket_on(host, url).map_err(crate::Error::new)?;
    let shredded = on_buckets(async {
        use bucket_cell::Bucket as _;
        let own = bucket.own();
        bucket_cell::gates::load_for_host(&*own, own.ratchet()).await?;
        Ok(shred_buckets(&bucket, &vars, tenant, SHRED_WITHIN).await)
    })?;
    let (destroyed, ()) = finish_tenant_shred(
        tenant,
        &shredded,
        || {
            format!(
                "tenant {tenant}: {url} is not under the bucket KMS: destroy its KEK in its KMS \
                 and run `cladefs-gc {url} --delete-tenant {}`",
                base32_id::Short(tenant)
            )
        },
        "",
        || (),
    )
    .map_err(|err| {
        let errno = match &err {
            ShredError::InvalidTenant(_) => Errno::EINVAL,
            ShredError::Unsupported(_) => Errno::ENOTSUP,
            ShredError::Failed(_) => Errno::EIO,
        };
        crate::Error::new(anyhow::anyhow!("{err}").context(errno))
    })?;
    Ok(destroyed)
}

/// cladefs: standalone cell shred directly against the bucket at `url`, needing no running extent
/// daemon: strips wrapped KEKs from `cell`'s head and publishes `CellShredded` to `events`.
#[cfg(not(madsim))]
pub fn shred_cell_bucket(url: &str, cell: crate::CellId) -> Result<usize, crate::Error> {
    use bucket_cell::Bucket as _;
    let bucket = crate::host_cell::bucket(url).map_err(crate::Error::new)?;
    on_buckets(async move {
        // Validate readability and write floor before rewriting `cell`'s taking record (board
        // 15127, board 18791).
        let own = bucket.own();
        bucket_cell::gates::load_for_writer(&*own, own.ratchet()).await?;
        shred_cell_in_bucket(&bucket, cell).await
    })
}

/// cladefs: publishes a bucket-wide peer list update for the bucket at `url` to the root bucket's
/// `events` object so every extent daemon on that bucket converges without host fan-out. Returns
/// Publishes `PeersUpdated` for `bucket` using a single identity/authority resolution
/// (`bucket_cell::events::resolve_authority`, board 15441) so concurrent bucket formatting cannot
/// pair provisional number `0` with a formatted root authority.
#[cfg(any(not(madsim), test))]
async fn publish_peers_on(
    bucket: &bucket_cell::object_bucket::RoutedBucket,
    addresses: Vec<String>,
) -> Result<u64, bucket_cell::Error> {
    let (auth, number) = bucket_cell::events::resolve_authority_writable(bucket).await?;
    // Write the bucket's gates first before any other object (board 16149): `events` alone in a
    // new bucket, set up before its first daemon, would make the bucket look pre-ratchet and be
    // refused by that daemon.
    bucket_cell::gates::ensure_formatted(&*auth).await?;
    let log = bucket_cell::events::publish(
        &*auth,
        bucket_cell::events::Publish::PeersUpdated { bucket: number, addresses },
    )
    .await?;
    Ok(log.peers_for(number).map_or(0, |p| p.generation))
}

/// the new peer generation.
#[cfg(not(madsim))]
pub fn set_peers_bucket(url: &str, addresses: Vec<String>) -> Result<u64, crate::Error> {
    for address in &addresses {
        if !address.contains(':')
            || address
                .rsplit_once(':')
                .is_none_or(|(h, p)| h.is_empty() || p.parse::<u16>().is_err())
        {
            return Err(crate::Error::new(
                anyhow::anyhow!("peer address {address:?} must be HOST:PORT")
                    .context(Errno::EINVAL),
            ));
        }
    }
    let bucket = crate::host_cell::bucket(url).map_err(crate::Error::new)?;
    on_buckets(async move { publish_peers_on(&bucket, addresses).await })
}

/// cladefs: reloads `host`'s live KMS configuration (board 8487).
pub async fn reload_kms_on(
    host: &crate::Host,
) -> Result<bucket_cell::bucket_kms::Reloaded, Unreloaded> {
    let unsupported = |why: String| Unreloaded::Unsupported(format!("the host's KMS: {why}"));
    let keys = host_keys_on(host).as_ref().map_err(|why| unsupported(why.clone()))?;
    let by_bucket = keys.by_bucket.as_ref().ok_or_else(|| {
        unsupported("reloads with a bucket of the host's own alone (CLADEFSD_BUCKET)".to_owned())
    })?;
    let reloaded = by_bucket.reload().await?;
    // Its KMS, if it made it: one not made yet pooled nothing.
    if let Some(kms) = host.bucket_state().pooled.get() {
        for &tenant in &reloaded.renamed {
            kms.renamed(tenant);
        }
    }
    Ok(reloaded)
}

/// cladefs: reloads what of the host's KMS configuration reloads live (board 8487; doc-16, What
/// reloads), as [`ByBucket::reload`] does, whole or not at all; then has its pools of new cell KEKs
/// of each tenant renamed dropped, wrapped under the old name as they are
/// ([`keys::CachingKms::renamed`]). Refused, changing nothing, by a host with no KMSes by bucket
/// (no `CLADEFSD_BUCKET`, or no KMS at all), which has no bucket to check renames against.
#[cfg(not(madsim))]
pub async fn reload_kms() -> Result<bucket_cell::bucket_kms::Reloaded, Unreloaded> {
    reload_kms_on(crate::Host::process()).await
}

/// cladefs: a KMS the environment chose that can't be had (a bad `CLADEFS_KMS`, master keys
/// unreadable or with no host's bucket, TASK-411.27), or none chosen (TASK-411.28): every call
/// refused, saying why.
struct Unreached(String);

impl extent_keys::kms::Kms for Unreached {
    fn wrap(
        &self,
        tenant: u64,
        _: &extent_keys::Secret,
    ) -> impl std::future::Future<Output = Result<extent_keys::Wrapped, extent_keys::kms::Error>> + Send
    {
        std::future::ready(Err(self.refusal(tenant)))
    }

    fn unwrap(
        &self,
        tenant: u64,
        _: &extent_keys::Wrapped,
    ) -> impl std::future::Future<Output = Result<extent_keys::Secret, extent_keys::kms::Error>> + Send
    {
        std::future::ready(Err(self.refusal(tenant)))
    }
}

impl Unreached {
    fn refusal(&self, tenant: u64) -> extent_keys::kms::Error {
        let source = std::io::Error::other(self.0.clone());
        extent_keys::kms::Error::Io { tenant, source }
    }
}

/// cladefs: how many open cells' uploaders run on `host`, as it changes (TASK-141.4).
pub fn uploaders_on(host: &crate::Host) -> tokio::sync::watch::Receiver<usize> {
    local_cell::upload::uploaders_on(host.local())
}

/// cladefs: the budget of the GETs of `host`'s fetchers and the memory they keep in (doc-27).
pub fn fetching_on(host: &crate::Host) -> local_cell::upload::Fetching {
    let state = host.bucket_state();
    local_cell::upload::Fetching { budgets: state.budget.clone(), memory: state.memory.clone() }
}

/// cladefs: `host`'s fetcher memory, whose tails and unified recent/unpacked parts the memory
/// governor counts and evicts (board 6026).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn memory_on(host: &crate::Host) -> &Arc<fetch::Memory> {
    &host.bucket_state().memory
}

/// Aggregated fetch [`fetch::BudgetStats`] across all per-bucket GET budgets on `host`
/// (board 15591).
pub fn budget_stats_on(host: &crate::Host) -> fetch::BudgetStats {
    host.bucket_state().budget.stats()
}

/// cladefs: has `host`'s uploads hold at most `bytes` of the objects they upload at once
/// (TASK-317).
pub fn set_upload_memory_on(host: &crate::Host, bytes: u64) -> Result<(), String> {
    if bytes < crate::OpenCell::MAX_EXTENT {
        return Err(format!(
            "an upload memory of {bytes} bytes: less than an extent's {}",
            crate::OpenCell::MAX_EXTENT
        ));
    }
    let state = host.bucket_state();
    match state.upload_memory.set(bytes) {
        Ok(()) => Ok(()),
        // Set already, to the same: as asked.
        Err(_) if state.upload_memory.get() == Some(&bytes) => Ok(()),
        Err(_) => Err("the upload memory is set already, as cells opened".to_owned()),
    }
}

/// Sets the default upload memory budget on `host` (scaled to host RAM at daemon boot, board
/// 17253) only if no explicit `[bucket].upload_memory` or test override has already initialized it.
pub fn set_default_upload_memory_on(host: &crate::Host, bytes: u64) {
    let clamped = bytes.max(crate::OpenCell::MAX_EXTENT);
    // An existing explicit upload_memory override (or already-opened cell) takes precedence.
    let _ = host.bucket_state().upload_memory.set(clamped);
}

/// cladefs: has the host's uploads hold at most `bytes` of the objects they upload at once
/// (TASK-317): cladefsd's `CLADEFSD_UPLOAD_MEMORY`. However far behind the bucket its open cells
/// fall, what waits for it is on the host's disk, their write-ahead logs, and what of it is in
/// memory is what this lets upload at once. Before any open cell opens; no less than the largest
/// object an open cell uploads, an extent's of 64 MiB, which goes alone.
#[cfg(not(madsim))]
pub fn set_upload_memory(bytes: u64) -> Result<(), String> {
    set_upload_memory_on(crate::Host::process(), bytes)
}

/// cladefs: what the host's uploads hold of the objects they upload, in bytes (TASK-317).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UploadMemory {
    /// Held now.
    pub held: u64,
    /// The most held at once.
    pub max_held: u64,
    /// The most they may hold at once ([`set_upload_memory`]).
    pub budget: u64,
}

/// cladefs: what `host`'s uploads hold now, the most they held, and their budget (TASK-317).
pub fn upload_memory_on(host: &crate::Host) -> UploadMemory {
    let uploads = host.bucket_state().uploads();
    let (held, max_held) = uploads.held();
    UploadMemory { held, max_held, budget: uploads.limits().bytes }
}

/// Host-wide upload dispatch budget limits, queue wait stats, and per-PUT histograms (board 17254).
#[derive(Clone, Copy, Debug)]
pub struct UploadBudgetStats {
    pub limits: fetch::Limits,
    pub budget: fetch::BudgetStats,
    pub puts: fetch::UploadPutStats,
}

/// Snapshot of `host`'s upload budget limits, wait stats, and per-PUT concurrency/histograms
/// (board 17254).
pub fn upload_budget_stats_on(host: &crate::Host) -> UploadBudgetStats {
    let uploads = host.bucket_state().uploads();
    UploadBudgetStats {
        limits: uploads.limits(),
        budget: uploads.stats(),
        puts: uploads.upload_put_stats(),
    }
}

/// cladefs: what the host's uploads hold now, the most they held, and their budget (TASK-317).
#[cfg(not(madsim))]
pub fn upload_memory() -> UploadMemory {
    upload_memory_on(crate::Host::process())
}

/// cladefs: what [`HostFetcher::read_following`] / [`HostFetcher::read_following_chunks`] read:
/// fetched bytes, or what the cell holds, found again, the extent relocated into it.
pub enum Followed<T, F = Vec<u8>> {
    Fetched(F),
    Here(T),
}

/// cladefs: the most times a fetch looks its extent up again, its object found gone: each one is
/// another relocation acknowledged meanwhile ([`HostFetcher::read_following`]), which a fetch
/// outlives seldom (doc-27).
const RELOCATED_MOST: usize = 8;

/// Reads the extents an open cell holds whose data is in object storage
/// (`local_cell::LocalCell::adopt`), at their locations there, as the open cell names them: a
/// fetcher (`bucket_cell::fetch::Fetcher`) that is the host's, its reads on the bucket runtime,
/// which their uploads use too, under the host's budget of GETs and memory, asking the host's peers
/// first if it has any.
pub struct HostFetcher {
    runtime: tokio::runtime::Handle,
    parts: Arc<fetch::Fetcher<RoutedBucket>>,
    /// Optional parent-base hydrator observer notified on `Priority::Demand` `Source::Bucket`
    /// misses of inherited parent extents (excluding the fork's `own_cell`; board 15562, review
    /// 372 finding 2225).
    hydrator: Option<(Arc<crate::hydrate::HostHydrator>, bucket_cell::layout::Origin, Option<u64>)>,
}

/// cladefs: polls `future` outside tokio's cooperative budget so awaiting a `bucket_runtime`
/// `JoinHandle` inside `futures::executor::block_on` from a tokio task cannot livelock
/// (board 6525). Under madsim there is no tokio coop budget.
pub async fn unconstrained<F: std::future::Future>(future: F) -> F::Output {
    #[cfg(not(madsim))]
    {
        tokio::task::unconstrained(future).await
    }
    #[cfg(madsim)]
    {
        future.await
    }
}

impl HostFetcher {
    /// What reads extents' data from `bucket` on `host`, keeping the parts it fetches in `cache`,
    /// if given.
    pub fn new_on(
        host: &crate::Host,
        bucket: Arc<RoutedBucket>,
        cache: Option<Arc<Cache>>,
    ) -> Result<Arc<Self>, Failure> {
        Self::new_for_origin_on(host, bucket, cache, None, None)
    }

    /// Like [`HostFetcher::new_on`], also wiring foreground `Priority::Demand` `Source::Bucket`
    /// misses of inherited parent extents (excluding `own_cell`) into `host.hydrator()` for
    /// `origin` (board 15562, review 372 finding 2225).
    pub fn new_for_origin_on(
        host: &crate::Host,
        bucket: Arc<RoutedBucket>,
        cache: Option<Arc<Cache>>,
        origin: Option<bucket_cell::layout::Origin>,
        own_cell: Option<u64>,
    ) -> Result<Arc<Self>, Failure> {
        let runtime = bucket_runtime_on(host)?;
        let runs = runtime.clone();
        // A read ahead is for the guest request whose read started it, if any (TASK-260).
        let spawn: fetch::Spawn = Arc::new(move |future| {
            drop(runs.spawn(crate::request::within(crate::request::current(), future)))
        });
        let state = host.bucket_state();
        let peers = state.peers.get().filter(|(theirs, _)| Arc::ptr_eq(theirs, &bucket));
        let parts = fetch::Fetcher::new(bucket, state.budget.clone(), state.memory.clone(), cache);
        let parts = match peers {
            Some((_, peers)) => parts.asking(peers.clone()),
            None => parts,
        };
        let hydrator = origin.map(|origin| (host.hydrator().clone(), origin, own_cell));
        Ok(Arc::new(Self { runtime, parts: Arc::new(parts.reading_ahead(spawn)), hydrator }))
    }

    /// cladefs: the runtime its reads run on, which what fetches ahead for an open cell, and writes
    /// its guest's boot behind it, runs on too (doc-24, step 5; `crate::evidence`).
    pub fn runtime(&self) -> &tokio::runtime::Handle {
        &self.runtime
    }

    /// `len` bytes at `offset` in `extent`, whose data is at `location` in the bucket: as many as
    /// it holds.
    pub fn read(
        &self,
        extent: ExtentId,
        location: Location,
        offset: u64,
        len: u64,
    ) -> impl std::future::Future<Output = Result<Vec<u8>, Failure>> + Send + use<> {
        let parts = self.parts.clone();
        let hydrator = self.hydrator.clone();
        let parent = bucket_cell::trace::Parent::current();
        let reading = parent.around(async move {
            let read = parts.read_sourced(extent, &location, offset, len, Priority::Demand).await?;
            if read.bucket_bytes > 0
                && let Some((hydrator, origin, own_cell)) = hydrator
                && own_cell != Some(extent.cell)
            {
                hydrator.record_bucket_miss(origin, &location.key, read.bucket_bytes);
            }
            Ok(read.bytes)
        });
        let read = self.runtime.spawn(crate::request::within(crate::request::current(), reading));
        async move { unconstrained(read).await.map_err(|err| Failure::local(err, "fetching"))? }
    }

    /// Zero-copy counterpart to [`HostFetcher::read`] returning [`fetch::ReadChunks`] backed
    /// directly by cached [`fetch::PartBytes`] buffers (board 15886).
    pub fn read_chunks(
        &self,
        extent: ExtentId,
        location: Location,
        offset: u64,
        len: u64,
    ) -> impl std::future::Future<Output = Result<fetch::ReadChunks, Failure>> + Send + use<> {
        let parts = self.parts.clone();
        let hydrator = self.hydrator.clone();
        // cladefs: for the guest request current, if any, there too: what the object store's
        // requests for it log (TASK-260); and in the trace context current, the parent of its
        // bucket requests' spans, gathering where it went (TASK-672.2).
        let parent = bucket_cell::trace::Parent::current();
        let reading = parent.around(async move {
            let read =
                parts.read_sourced_chunks(extent, &location, offset, len, Priority::Demand).await?;
            if read.bucket_bytes > 0
                && let Some((hydrator, origin, own_cell)) = hydrator
                && own_cell != Some(extent.cell)
            {
                hydrator.record_bucket_miss(origin, &location.key, read.bucket_bytes);
            }
            Ok(read.chunks)
        });
        let read = self.runtime.spawn(crate::request::within(crate::request::current(), reading));
        // cladefs: `unconstrained` prevents tokio's thread-local coop budget from livelocking
        // when this future is polled inside `futures::executor::block_on` from a tokio task
        // (board 6525).
        async move { unconstrained(read).await.map_err(|err| Failure::local(err, "fetching"))? }
    }

    /// Reads `len` bytes at `offset` in `extent` strictly from local `PartMemory` / disk
    /// `PartCache`, with zero remote bucket or peer GETs and without invoking `Fetcher::read_ahead`
    /// (board 15816, review 461 #2938). Returns `Ok(None)` if not locally cached.
    pub fn read_local_cached(
        &self,
        extent: ExtentId,
        location: Location,
        offset: u64,
        len: u64,
    ) -> impl std::future::Future<Output = Result<Option<Vec<u8>>, Failure>> + Send + use<> {
        let parts = self.parts.clone();
        let parent = bucket_cell::trace::Parent::current();
        let reading = parent.around(async move {
            parts.read_local_cached(extent, &location, offset, len).await.map_err(Failure::from)
        });
        let read = self.runtime.spawn(crate::request::within(crate::request::current(), reading));
        async move { unconstrained(read).await.map_err(|err| Failure::local(err, "fetching"))? }
    }

    /// Spawns a bounded background wave warming small remote segment tails (`<= TAIL`) into
    /// `PartCache` and (while under half its governed limit) `PartMemory` at `Priority::Ahead`,
    /// coalescing with and yielding to foreground `Priority::Demand` reads (board 16874).
    /// Stops early whenever `should_continue()` returns `false`.
    pub fn spawn_warm_small_segments(
        &self,
        keys: Vec<(String, bool)>,
        should_continue: impl Fn() -> bool + Send + Sync + 'static,
    ) {
        if keys.is_empty() || !self.keeps_parts() {
            return;
        }
        let parts = Arc::clone(&self.parts);
        let should_continue = Arc::new(should_continue);
        drop(self.runtime.spawn(async move {
            use futures::StreamExt as _;
            let mut stream = futures::stream::iter(keys)
                .map(|(key, whole_hydrate)| {
                    let parts = Arc::clone(&parts);
                    let should_continue = Arc::clone(&should_continue);
                    async move {
                        if !should_continue() {
                            return;
                        }
                        // Best-effort speculative warm: errors are ignored here and will be
                        // surfaced authoritatively if a foreground demand read requests `key`.
                        if whole_hydrate {
                            // Speculative warming only. Demand reads report their own failures.
                            let _ = parts.hydrate_object(&key).await;
                        } else {
                            // Speculative warming only. Demand reads report their own failures.
                            let _ = parts.warm_small_tail(&key).await;
                        }
                    }
                })
                .buffer_unordered(32);
            // Stopped, it begins none more (each checks first), but lets those under way finish:
            // a whole-segment GET on the wire dropped throws away what it fetched, which the
            // cell's next opening's reads then fetch again (board 16982: a taken cell's first
            // FUSE opening, closed at once, dropped one so). Bounded by the 32 under way.
            while stream.next().await.is_some() {}
        }));
    }

    /// Zero-copy counterpart to [`HostFetcher::read_local_cached`] returning
    /// [`fetch::ReadChunks`] backed directly by cached [`fetch::PartBytes`] buffers
    /// (board 15816, board 15886).
    pub fn read_local_cached_chunks(
        &self,
        extent: ExtentId,
        location: Location,
        offset: u64,
        len: u64,
    ) -> impl std::future::Future<Output = Result<Option<fetch::ReadChunks>, Failure>> + Send + use<>
    {
        let parts = self.parts.clone();
        let parent = bucket_cell::trace::Parent::current();
        let reading = parent.around(async move {
            parts
                .read_local_cached_chunks(extent, &location, offset, len)
                .await
                .map_err(Failure::from)
        });
        let read = self.runtime.spawn(crate::request::within(crate::request::current(), reading));
        async move { unconstrained(read).await.map_err(|err| Failure::local(err, "fetching"))? }
    }

    /// cladefs: `len` bytes at `offset` in `extent`, whose data was at `location` in the bucket,
    /// as many as it holds; or, its object found gone ([`bucket_cell::Error::Lost`]), what
    /// `again`, which looks the extent up where its cell holds it now, finds (doc-27, What happens
    /// to the old segment). Moved in the bucket, as `again` fails saying
    /// ([`local_cell::BucketData`]), it is fetched there; in the cell, a relocation not
    /// acknowledged yet, it is what `again` gives ([`Followed::Here`]). Its writer relocated it,
    /// and the bucket acknowledged that, before the collector could delete where it was, which no
    /// state the collector keeps reads any more. Where it was, it is lost, as said: a fetch's
    /// error is a [`Failure`], `again`'s its own.
    pub async fn read_following<T>(
        &self,
        extent: ExtentId,
        location: Location,
        range: (u64, u64),
        again: impl FnMut() -> anyhow::Result<T>,
    ) -> anyhow::Result<Followed<T>> {
        match self.read_following_chunks(extent, location, range, again).await? {
            Followed::Fetched(chunks) => Ok(Followed::Fetched(chunks.to_vec())),
            Followed::Here(here) => Ok(Followed::Here(here)),
        }
    }

    /// Zero-copy counterpart to [`HostFetcher::read_following`] returning [`fetch::ReadChunks`]
    /// on bucket hits (board 15886).
    pub async fn read_following_chunks<T>(
        &self,
        extent: ExtentId,
        mut location: Location,
        (offset, len): (u64, u64),
        mut again: impl FnMut() -> anyhow::Result<T>,
    ) -> anyhow::Result<Followed<T, fetch::ReadChunks>> {
        let mut lost = String::new();
        for _ in 0..RELOCATED_MOST {
            lost = match self.read_chunks(extent, location.clone(), offset, len).await {
                Ok(chunks) => return Ok(Followed::Fetched(chunks)),
                Err(Failure::Bucket(bucket_cell::Error::Lost(lost))) => lost,
                Err(failure) => return Err(failure.into()),
            };
            let error = match again() {
                Ok(here) => return Ok(Followed::Here(here)),
                Err(error) => error,
            };
            match error.downcast_ref::<local_cell::BucketData>() {
                Some(data) if data.location != location => location = data.location.clone(),
                Some(_) => return Err(Failure::Bucket(bucket_cell::Error::Lost(lost)).into()),
                None => return Err(error),
            }
        }
        let moved = format!("{lost}: {extent:?} moved {RELOCATED_MOST} times as it was fetched");
        Err(Failure::Bucket(bucket_cell::Error::Lost(moved)).into())
    }

    /// cladefs: whether it keeps the parts it fetches in the host's cache, which
    /// [`HostFetcher::fetch_ahead`] fetches into (`Fetcher::keeps_parts`, board 6225).
    pub fn keeps_parts(&self) -> bool {
        self.parts.keeps_parts()
    }

    /// The disk [`Cache`] this fetcher writes parts into, if configured (board 15562).
    pub fn cache(&self) -> Option<&Arc<Cache>> {
        self.parts.cache()
    }

    /// Whether this fetcher is configured to query cooperative cluster peers (`CLADEFSD_PEERS`,
    /// board 15562).
    pub fn has_peers(&self) -> bool {
        self.parts.has_peers()
    }

    /// cladefs: fetches the parts holding the `len` bytes at `offset` in `extent`, whose data is
    /// at `location` in the bucket, into the host's cache, as read-ahead, behind reads waiting for
    /// theirs (`Fetcher::fetch_ahead`, TASK-702.3): how many it fetched itself. On the runtime its
    /// reads run on, as the caller is.
    pub async fn fetch_ahead(
        &self,
        extent: ExtentId,
        location: &Location,
        offset: u64,
        len: u64,
    ) -> Result<u64, Failure> {
        Ok(self.parts.fetch_ahead(extent, location, offset, len).await?)
    }

    /// Hydrates an entire framed segment object (`key`) into the host's disk `PartCache` in one
    /// bucket GET under `Priority::Ahead` QoS headroom without polluting `PartMemory` (board
    /// 15561).
    pub async fn hydrate_object(&self, key: &str) -> Result<fetch::Hydrated, Failure> {
        Ok(self.parts.hydrate_object(key).await?)
    }

    /// Fetches a range of parts of `key` into the host's disk `PartCache` (`PartCacheOnly`),
    /// routing peer-owned parts to warm peers and coalescing contiguous local missing parts into
    /// bounded range GETs (board 15561).
    pub async fn fetch_ahead_range(
        &self,
        key: &str,
        parts: std::ops::Range<u64>,
    ) -> Result<fetch::Hydrated, Failure> {
        Ok(self.parts.fetch_ahead_range(key, parts).await?)
    }
}

/// cladefs: has `host`'s fetchers of `bucket` ask `peers` for the parts they own before it. Once.
pub fn ask_peers_on(
    host: &crate::Host,
    bucket: Arc<RoutedBucket>,
    peers: Arc<peers::Peers>,
) -> Result<(), String> {
    host.bucket_state()
        .peers
        .set((bucket, peers))
        .map_err(|_| "the host's peers are set already".to_owned())
}

/// cladefs: the hosts sharing `host`'s bucket, if it asks them for parts ([`ask_peers_on`]).
pub fn peers_on(host: &crate::Host) -> Option<Arc<peers::Peers>> {
    host.bucket_state().peers.get().map(|(_, peers)| peers.clone())
}

/// cladefs: the hosts sharing the host's bucket, if it asks them for parts ([`ask_peers_on`]).
#[cfg(not(madsim))]
pub fn peers() -> Option<Arc<peers::Peers>> {
    peers_on(crate::Host::process())
}

/// cladefs: what serves the hosts sharing `bucket` on `host` the parts they ask it for.
pub fn serving_peers_on(
    host: &crate::Host,
    bucket: Arc<RoutedBucket>,
    cache: Arc<Cache>,
) -> Result<Serving, Failure> {
    let state = host.bucket_state();
    Ok(Serving {
        runtime: bucket_runtime_on(host)?,
        parts: Arc::new(fetch::Fetcher::new(
            bucket,
            state.budget.clone(),
            state.memory.clone(),
            Some(cache),
        )),
    })
}

/// cladefs: what serves the host's peers the parts they ask for ([`serving_peers_on`]).
#[derive(Clone)]
pub struct Serving {
    runtime: tokio::runtime::Handle,
    parts: Arc<fetch::Fetcher<RoutedBucket>>,
}

impl Serving {
    /// The stored bytes of the part `asked` names, if the host has it: kept, or
    /// fetched from the bucket once, however many ask, on the bucket runtime.
    ///
    /// Aborts the spawned task if the caller drops this future (e.g., peer RPC deadline expired),
    /// so a timed-out peer request releases its queued place in the GET budget rather than
    /// issuing an orphaned bucket GET later (TASK-542, board 2480).
    pub async fn part(&self, asked: peers::Asked) -> Result<Option<Arc<[u8]>>, Failure> {
        Ok(self.part_sourced(asked).await?.0)
    }

    /// Like [`Serving::part`], also reporting the farthest [`bucket_cell::trace::Source`]
    /// (`Memory`, `PartCache`, or `Bucket`) consulted to serve the part (board 15591).
    pub async fn part_sourced(
        &self,
        asked: peers::Asked,
    ) -> Result<(Option<Arc<[u8]>>, Option<bucket_cell::trace::Source>), Failure> {
        struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);
        impl<T> Drop for AbortOnDrop<T> {
            fn drop(&mut self) {
                self.0.abort();
            }
        }
        let parts = self.parts.clone();
        // cladefs: in the trace context current, the peer's call's, the parent of its bucket
        // requests' spans (board 8569, hotbed review 80).
        let mut serving = AbortOnDrop(self.runtime.spawn(
            bucket_cell::trace::Parent::current().around(async move {
                let peers::Asked { key, part, ahead } = asked;
                let priority = if ahead { Priority::Ahead } else { Priority::Demand };
                match parts.stored_part_sourced_with(&key, part, priority, !ahead).await? {
                    Some((bytes, source)) => Ok((Some(bytes), Some(source))),
                    None => Ok((None, None)),
                }
            }),
        ));
        (&mut serving.0).await.map_err(|err| Failure::local(err, "serving a peer"))?
    }
}

pub mod peers;

#[cfg(test)]
mod lifecycle;

#[cfg(test)]
mod write_budgets;

#[cfg(test)]
mod tests {
    use crate::{ExtentId, OpenCell, VolatileSlice};
    use bucket_cell::object_bucket::{ObjectBucket, RoutedBucket};
    use bucket_cell::recover;
    use bucket_cell::testing::read;
    use object_store::memory::InMemory;
    use std::sync::Arc;
    use std::time::Duration;

    const BLOCK: usize = OpenCell::BLOCK_SIZE as usize;

    /// The URL `bucket` is this process's by, made so if it is none's yet: a memory bucket of its
    /// own, by its address, which the open cells the tests make in it name (TASK-165.9).
    pub(super) fn url_of(bucket: &Arc<RoutedBucket>) -> String {
        let url = format!("memory:///bucket-tests-{:p}", Arc::as_ptr(bucket));
        crate::host_cell::use_bucket(&url, bucket.clone());
        url
    }

    /// A new cell directory at `path`, of `capacity` bytes, of `cell`, a new one if none, its cell
    /// kept in `bucket`, its uploader uploading as `keeping` says.
    pub(super) async fn kept_in(
        path: impl AsRef<std::path::Path>,
        (capacity, cell): (u64, Option<crate::CellId>),
        bucket: &Arc<RoutedBucket>,
        keeping: local_cell::upload::Options,
    ) -> Result<OpenCell, crate::Error> {
        let cell = cell.unwrap_or_else(crate::host_cell::new_alone);
        crate::open_cell::Opening::here(crate::ArenaChoice::PublicOnly)?
            .with_keeping(keeping)
            .create_kept(path, capacity, crate::CellOf::Named(cell), &url_of(bucket))
            .await
    }

    /// The cell directory at `path`, opened, its uploader uploading as `keeping` says.
    pub(super) async fn reopened(
        path: impl AsRef<std::path::Path>,
        keeping: local_cell::upload::Options,
    ) -> Result<OpenCell, crate::Error> {
        crate::open_cell::Opening::here(crate::ArenaChoice::PublicOnly)?
            .with_keeping(keeping)
            .open(path)
            .await
    }

    /// Uploads only when a commit waits.
    /// How this process's open cells keep their cells ([`crate::host_cell::keeping`]), but
    /// uploading nothing until a commit waits for it, or the hour is up.
    pub(super) fn idle() -> local_cell::upload::Options {
        let keeping = crate::host_cell::keeping().unwrap();
        local_cell::upload::Options {
            interval: Duration::from_secs(3600),
            upload_closed: false,
            ..keeping
        }
    }

    pub(super) fn pattern(seed: u8, len: usize) -> Vec<u8> {
        (0..len).map(|i| seed ^ (i % 251) as u8).collect()
    }

    async fn write(open_cell: &OpenCell, sequence: u64, data: &[u8]) -> ExtentId {
        let extent = ExtentId { cell: open_cell.cell().id, sequence };
        open_cell.write(extent, 0, &[VolatileSlice::from(data)]).await.unwrap();
        extent
    }

    /// A cell's extents, by sequence number, with their data, and its root.
    pub(super) type Uploaded = (Vec<(u64, Vec<u8>)>, Option<Vec<u8>>);

    /// The cell's extents and root, read back from `bucket`.
    pub(super) fn uploaded(bucket: &Arc<RoutedBucket>, cell: crate::CellId) -> Uploaded {
        futures::executor::block_on(async {
            let state = recover(&**bucket, cell, None).await.unwrap().state;
            let mut extents = Vec::new();
            for (extent, location) in &state.extents {
                extents.push((extent.sequence, read(bucket, *extent, location).await.unwrap()));
            }
            (extents, state.root)
        })
    }

    /// An object store whose requests fail while it is shut.
    #[derive(Debug)]
    struct Gated {
        backend: Arc<dyn object_store::ObjectStore>,
        shut: std::sync::atomic::AtomicBool,
    }

    impl std::fmt::Display for Gated {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "gated")
        }
    }

    impl Gated {
        /// The objects of `backend`, gated.
        fn over(backend: Arc<dyn object_store::ObjectStore>) -> Self {
            Self { backend, shut: Default::default() }
        }

        fn check(&self) -> object_store::Result<()> {
            if self.shut.load(std::sync::atomic::Ordering::Relaxed) {
                Err(object_store::Error::Generic { store: "gated", source: "shut".into() })
            } else {
                Ok(())
            }
        }
    }

    #[async_trait::async_trait]
    impl object_store::ObjectStore for Gated {
        async fn put_opts(
            &self,
            location: &object_store::path::Path,
            payload: object_store::PutPayload,
            opts: object_store::PutOptions,
        ) -> object_store::Result<object_store::PutResult> {
            self.check()?;
            self.backend.put_opts(location, payload, opts).await
        }

        async fn put_multipart_opts(
            &self,
            location: &object_store::path::Path,
            opts: object_store::PutMultipartOptions,
        ) -> object_store::Result<Box<dyn object_store::MultipartUpload>> {
            self.check()?;
            self.backend.put_multipart_opts(location, opts).await
        }

        async fn get_opts(
            &self,
            location: &object_store::path::Path,
            options: object_store::GetOptions,
        ) -> object_store::Result<object_store::GetResult> {
            self.check()?;
            self.backend.get_opts(location, options).await
        }

        fn delete_stream(
            &self,
            locations: futures::stream::BoxStream<
                'static,
                object_store::Result<object_store::path::Path>,
            >,
        ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::path::Path>>
        {
            self.backend.delete_stream(locations)
        }

        fn list(
            &self,
            prefix: Option<&object_store::path::Path>,
        ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::ObjectMeta>>
        {
            self.backend.list(prefix)
        }

        async fn list_with_delimiter(
            &self,
            prefix: Option<&object_store::path::Path>,
        ) -> object_store::Result<object_store::ListResult> {
            self.backend.list_with_delimiter(prefix).await
        }

        async fn copy_opts(
            &self,
            from: &object_store::path::Path,
            to: &object_store::path::Path,
            options: object_store::CopyOptions,
        ) -> object_store::Result<()> {
            self.backend.copy_opts(from, to, options).await
        }
    }

    /// A cell survives the loss of its host. Cut off from object storage, the host's open cell goes
    /// on committing, ordered, until the lag reaches its bound, `max_lag` commits, then waits.
    /// Lost then, its open cell, its uploader and its disk, its commits made durable, which waited
    /// for their uploads, are all in the cell, which another host's empty open cell takes, losing
    /// the lag's commits at most; and writes on. In the objects of `objects` under `prefix`.
    async fn survives_its_hosts_loss(objects: Arc<dyn object_store::ObjectStore>, prefix: &str) {
        use bucket_cell::layout;
        use std::sync::atomic::Ordering::Relaxed;
        let dir = tempfile::tempdir().unwrap();
        let gated = Arc::new(Gated::over(objects.clone()));
        let max_lag = 2;
        let options = local_cell::upload::Options {
            interval: Duration::from_millis(1),
            max_lag,
            ..Default::default()
        };
        let lost = Arc::new(
            kept_in(
                dir.path().join("lost"),
                (1 << 30, None),
                &Arc::new(ObjectBucket::new(gated.clone(), prefix).unrouted()),
                options,
            )
            .await
            .unwrap(),
        );
        let cell = lost.cell();
        write(&lost, 1, &pattern(1, BLOCK)).await;
        lost.commit(Some(b"durable")).await.unwrap();
        gated.shut.store(true, Relaxed);
        for sequence in 2..=1 + max_lag {
            write(&lost, sequence, &pattern(sequence as u8, BLOCK)).await;
            lost.commit_ordered(Some(b"ordered")).await.unwrap();
        }
        let waiting = {
            let lost = lost.clone();
            tokio::spawn(async move {
                write(&lost, 2 + max_lag, &pattern(9, BLOCK)).await;
                lost.commit_ordered(None).await
            })
        };
        let uploader = lost.uploader().unwrap();
        while uploader.stalls() == 0 {
            std::thread::yield_now();
        }
        assert!(!waiting.is_finished(), "a commit past the lag went on");
        // The uploader goes on, cut off: it closes the open cell's open segment, for the commit
        // waiting, writing to the host's disk, and takes the segment framed, the waiting commit
        // last, to upload. Only from then on does nothing write to the disk, the uploads refused,
        // never acknowledged: lost sooner, the disk would go as the uploader writes to it, which
        // runs on, forgotten (TASK-165.9: the write-ahead log's segments, before a marker).
        let last = lost.committed().unwrap();
        let segments =
            dir.path().join("lost").join(format!("segments/{}", base32_id::Padded(cell.id)));
        let framed = || -> Vec<u64> {
            let files = std::fs::read_dir(&segments).into_iter().flatten();
            let bytes = files.filter_map(|file| std::fs::read(file.unwrap().path()).ok());
            let footers = bytes.filter_map(|bytes| layout::Segment::footer(&bytes).ok());
            footers.flat_map(|footer| footer.contents.commits).collect()
        };
        while !framed().iter().any(|&tag| bucket_cell::layout::epoch_of(tag) == last) {
            // Returned, the commit waiting says the uploader failed, which never framed it.
            assert!(!waiting.is_finished(), "the commit waiting returned, its segment not framed");
            std::thread::yield_now();
        }
        // The host is lost: its open cell and uploader, forgotten, never reach object storage
        // again, and its disk is gone: renamed away at once, as its threads, forgotten, may still
        // make files in it, which a removal racing them finds (TASK-301: a log becoming a spare).
        std::mem::forget(lost);
        drop(waiting);
        std::fs::rename(dir.path().join("lost"), dir.path().join("gone")).unwrap();

        let bucket = Arc::new(ObjectBucket::new(objects, prefix).unrouted());
        let taken =
            kept_in(dir.path().join("taken"), (1 << 30, Some(cell)), &bucket.clone(), idle())
                .await
                .unwrap();
        assert_eq!(taken.root(), Ok(b"durable".to_vec()));
        let mut data = vec![0; BLOCK];
        let durable = ExtentId { cell: cell.id, sequence: 1 };
        taken.read(durable, 0, &mut [crate::VolatileSliceMut::from(&mut data[..])]).await.unwrap();
        assert_eq!(data, pattern(1, BLOCK));
        let info = taken.info().unwrap();
        let sequence = info.next_sequence.max(info.sequence_floor);
        write(&taken, sequence, &pattern(3, BLOCK)).await;
        taken.commit(Some(b"taken")).await.unwrap();
        drop(taken);
        // The lag's commits, and no more, lost. Read back in the test's runtime, whose reactor a
        // real bucket's client needs.
        let (extents, root) = uploaded(&bucket, cell);
        let sequences: Vec<u64> = extents.iter().map(|(sequence, _)| *sequence).collect();
        assert_eq!(sequences, [1, sequence]);
        assert_eq!(root, Some(b"taken".to_vec()));
    }

    /// As `cells_survive_their_hosts_loss`, in the bucket CLADEFS_S3_URL names: RustFS's
    /// (scripts/test-rustfs.sh), or another S3 bucket's.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs an S3 bucket: scripts/test-rustfs.sh, CI's object-stores job"]
    async fn rustfs_cells_survive_their_hosts_loss() {
        let url = std::env::var("CLADEFS_S3_URL").expect("CLADEFS_S3_URL names the bucket to use");
        let (objects, prefix) = bucket_cell::object_bucket::object_store_at(&url).unwrap();
        // A prefix of the run's own, in a bucket runs share.
        let prefix = format!("{prefix}/{:016x}", rand::random::<u64>());
        survives_its_hosts_loss(objects, prefix.trim_start_matches('/')).await;
    }

    /// What made the cell of `head`, and whether it lives: as the tests that are not of owners,
    /// keys or takings compare heads.
    fn made(head: bucket_cell::layout::Head) -> (bucket_cell::record::Made, bool) {
        (head.made, !head.deleted())
    }

    /// What [`made`] says of a cell no fork made, its open cell's own, of no parent, live.
    const OWN: (bucket_cell::record::Made, bool) = (bucket_cell::record::Made::Root, true);

    /// The open cell of another cell, `cell`, at `path`, attached to `bucket`, holding an extent
    /// and a root: what a guest may name as its fork's child.
    async fn others(
        path: &std::path::Path,
        bucket: &Arc<RoutedBucket>,
        cell: crate::CellId,
    ) -> OpenCell {
        let others = kept_in(path, (1 << 30, Some(cell)), &bucket.clone(), idle()).await.unwrap();
        write(&others, 1, &pattern(3, BLOCK)).await;
        others.commit(Some(b"other")).await.unwrap();
        others
    }

    /// What an open cell committing, and its commit uploading, gave, and what its cell then holds.
    type Committed = (Result<(), crate::Errno>, Result<(), crate::Errno>, Uploaded);

    /// Whether the cell of `others`, its open cell, is live still: it commits, and uploads its
    /// commits.
    async fn live(others: &OpenCell, bucket: &Arc<RoutedBucket>) -> Committed {
        write(others, 2, &pattern(4, BLOCK)).await;
        let committed = others.commit(Some(b"again")).await;
        (committed, others.wait_uploaded().await, uploaded(bucket, others.cell()))
    }

    /// What [`live`] gives for a cell live still.
    fn lives() -> Committed {
        let extents = vec![(1, pattern(3, BLOCK)), (2, pattern(4, BLOCK))];
        (Ok(()), Ok(()), (extents, Some(b"again".to_vec())))
    }

    /// TASK-79.82: a fork to a child whose ID another cell has in object storage, as a guest may
    /// name, fails with `EEXIST`, having made nothing: no footer of the parent's names the child,
    /// whose record the parent's writers would find another's, failing on it for ever, and the
    /// other cell is left as it was.
    #[tokio::test(flavor = "multi_thread")]
    async fn forks_to_a_cell_the_bucket_has_fail_with_eexist() {
        let dir = tempfile::tempdir().unwrap();
        let bucket = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), "").unrouted());
        let parent = kept_in(dir.path().join("parent"), (1 << 30, None), &bucket.clone(), idle())
            .await
            .unwrap();
        let other = crate::host_cell::fork_child(parent.cell());
        let others = others(&dir.path().join("other"), &bucket, other).await;
        write(&parent, 1, &pattern(1, BLOCK)).await;
        parent.commit(Some(b"root")).await.unwrap();
        let version_dir = dir.path().join("version");
        parent.uploaded_version_at(&version_dir).await.unwrap();
        let at_version = reopened(&version_dir, idle()).await.unwrap();
        let path = dir.path().join("child");
        let forked = at_version.fork_to(&path, other).await.map_err(|err| err.errno());
        assert_eq!((forked, path.exists()), (Err(Some(crate::Errno::EEXIST)), false));
        drop(at_version);

        // The parent commits and uploads on, its cell naming no fork.
        parent.commit(Some(b"later")).await.unwrap();
        assert_eq!(parent.wait_uploaded().await, Ok(()));
        let record = futures::executor::block_on(bucket_cell::head::get(&*bucket, other)).unwrap();
        assert_eq!((record.map(made), live(&others, &bucket).await), (Some(OWN), lives()));
    }

    /// Board 17272: a `Fsync::Wal` cell backed by a POSIX WAL must NOT stall on `max_lag` or
    /// `max_lag_bytes` while the bucket is black-holed and WAL space remains available; once
    /// bucket connectivity returns, every committed block uploads cleanly.
    #[tokio::test(flavor = "multi_thread")]
    async fn wal_cell_ignores_upload_lag_bounds_during_outage() {
        use std::sync::atomic::Ordering::Relaxed;
        let dir = tempfile::tempdir().unwrap();
        let objects: Arc<dyn object_store::ObjectStore> = Arc::new(InMemory::new());
        let gated = Arc::new(Gated::over(objects.clone()));
        let bucket = Arc::new(ObjectBucket::new(gated.clone(), "wal-lag").unrouted());
        let volume = local_cell::wal_volume::WalVolume::open(dir.path(), None).await.unwrap();
        let options = local_cell::upload::Options {
            interval: Duration::from_millis(50),
            max_lag: 2,
            max_lag_bytes: 4096,
            volume: Some(volume),
            fsync: bucket_cell::layout::Fsync::Wal,
            ..Default::default()
        };
        let cell_dir = dir.path().join("cell");
        let open = kept_in(cell_dir, (1 << 30, None), &bucket, options).await.unwrap();
        let cell = open.cell();

        // First commit establishes the cell's head before the outage begins.
        write(&open, 1, &pattern(1, BLOCK)).await;
        open.commit(Some(b"seed")).await.unwrap();
        // Verify eager/sticky WAL attachment on a `Fsync::Wal` cell before cutting the bucket.
        write(&open, 2, &pattern(2, BLOCK)).await;
        open.commit_ordered(Some(b"attached")).await.unwrap();

        // Black-hole object storage completely and commit far past both `max_lag = 2` and
        // `max_lag_bytes = 4096`.
        gated.shut.store(true, Relaxed);
        for seq in 3..=14u64 {
            write(&open, seq, &pattern(seq as u8, 2 * BLOCK)).await;
            open.commit_ordered(Some(format!("outage-{seq}").as_bytes())).await.unwrap();
        }
        assert_eq!(
            open.uploader().unwrap().stalls(),
            0,
            "Fsync::Wal cell must not stall on upload lag while WAL has space"
        );

        // Restore object storage and verify every block uploaded cleanly.
        gated.shut.store(false, Relaxed);
        open.wait_uploaded().await.unwrap();
        let (extents, root) = uploaded(&bucket, cell);
        assert_eq!(extents.len(), 14);
        assert_eq!(root.as_deref(), Some(b"outage-14".as_slice()));
    }

    /// Board 17329: default `Fsync::Ordered` cells must NOT stall on an arbitrary commit-count
    /// (`max_lag`) or 1 GiB (`max_lag_bytes`) S3 backlog cap while local disk headroom remains
    /// available; backpressure is governed by `HostDisk::under_pressure()` instead.
    #[tokio::test(flavor = "multi_thread")]
    async fn ordered_cell_default_does_not_stall_on_upload_backlog() {
        use std::sync::atomic::Ordering::Relaxed;
        let dir = tempfile::tempdir().unwrap();
        let objects: Arc<dyn object_store::ObjectStore> = Arc::new(InMemory::new());
        let gated = Arc::new(Gated::over(objects.clone()));
        let bucket = Arc::new(ObjectBucket::new(gated.clone(), "ordered-lag").unrouted());
        let options = local_cell::upload::Options {
            interval: Duration::from_millis(50),
            ..Default::default()
        };
        assert_eq!(options.max_lag, u64::MAX);
        assert_eq!(options.max_lag_bytes, u64::MAX);
        let cell_dir = dir.path().join("cell");
        let open = kept_in(cell_dir, (1 << 30, None), &bucket, options).await.unwrap();
        let cell = open.cell();

        write(&open, 1, &pattern(1, BLOCK)).await;
        open.commit(Some(b"seed")).await.unwrap();

        // Black-hole object storage and push 4,200 ordered commits (past the old 4,096 default
        // `max_lag` cap) with overwrite/free churn; zero commits may stall on S3 lag.
        gated.shut.store(true, Relaxed);
        for seq in 2..=4_201u64 {
            if seq % 32 == 0 {
                write(&open, seq, &pattern((seq % 251) as u8, BLOCK)).await;
                if seq > 64 {
                    open.free(ExtentId { cell: cell.id, sequence: seq - 32 }).unwrap();
                }
            }
            open.commit_ordered(Some(format!("ord-{seq}").as_bytes())).await.unwrap();
        }
        assert_eq!(
            open.uploader().unwrap().stalls(),
            0,
            "default Fsync::Ordered cell must not stall on S3 backlog while local disk has room"
        );

        gated.shut.store(false, Relaxed);
        open.wait_uploaded().await.unwrap();
        let (_, root) = uploaded(&bucket, cell);
        assert_eq!(root.as_deref(), Some(b"ord-4201".as_slice()));
    }

    /// Board 17374: a noisy tenant's upload backlog, filling a disk it shares with a quiet tenant
    /// into pressure, has the noisy tenant's `Fsync::Ordered` commits wait for its uploads, while
    /// the quiet tenant, within its share of the disk, commits on: the tenants' allotments sharing
    /// the disk by weight, as the daemon's governor shares it.
    #[tokio::test(flavor = "multi_thread")]
    async fn disk_pressure_stalls_only_the_tenant_past_its_share() {
        noisy_neighbour(true).await;
    }

    /// Board 17374: a disk under pressure with a lone tenant has that tenant's commits wait for
    /// its uploads: its share is of the line the pressure begins at, which it is past, not of the
    /// allowance, which it would reach only to have its writes refused.
    #[tokio::test(flavor = "multi_thread")]
    async fn disk_pressure_stalls_a_lone_tenant() {
        noisy_neighbour(false).await;
    }

    /// Opens a gated bucket as it goes: a test failing with its cells' commits not uploaded and
    /// the bucket shut would hang dropping them, as a cell dropped waits for its uploads.
    struct Reopen(Arc<Gated>);

    impl Drop for Reopen {
        fn drop(&mut self) {
            self.0.shut.store(false, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// The noisy tenant's cell, and the quiet one's if `quiet`, each in its tenant's allotment on
    /// one disk: the noisy one's backlog fills the disk into pressure, during a bucket outage, its
    /// governor's line 1 MiB below what the cells take; only the noisy one's commits wait for it.
    async fn noisy_neighbour(quiet: bool) {
        use std::sync::atomic::Ordering::Relaxed;
        const PIECE: usize = 64 * BLOCK;
        const HEADROOM: u64 = 2 << 20;
        // A host of its own: the pressure the test puts its disk under no other test's.
        let host = crate::Host::new();
        let keys = host.bucket_state().kms.set(Ok(super::testing::host_keys()));
        assert!(keys.is_ok(), "the tests' KMS, set before any cell opens");
        let dir = tempfile::tempdir().unwrap();
        let objects: Arc<dyn object_store::ObjectStore> = Arc::new(InMemory::new());
        let gated = Arc::new(Gated::over(objects));
        let bucket = Arc::new(ObjectBucket::new(gated.clone(), "noisy-neighbour").unrouted());
        let url = format!("memory:///noisy-neighbour-{:p}", Arc::as_ptr(&bucket));
        crate::host_cell::use_bucket_on(&host, &url, bucket.clone());
        let tenants = ["noisy", "quiet"].map(|tenant| dir.path().join(tenant));
        let tenants = &tenants[..if quiet { 2 } else { 1 }];
        tenants.iter().for_each(|tenant| std::fs::create_dir(tenant).unwrap());
        let allotments: Vec<_> = (tenants.iter())
            .map(|tenant| {
                host_fs::blocking(|| local_cell::footprint::allotment_on(host.local(), tenant))
                    .unwrap()
            })
            .collect();
        let options = local_cell::upload::Options {
            interval: Duration::from_millis(50),
            ..Default::default()
        };
        let open = |tenant: &std::path::Path| {
            let opening = crate::open_cell::Opening::keeping_on(
                host.clone(),
                options.clone(),
                crate::ArenaChoice::PublicOnly,
            );
            let of = crate::CellOf::Named(crate::host_cell::new_alone());
            opening.create_kept(tenant.join("cell"), 1 << 30, of, &url)
        };
        let noisy = Arc::new(open(&tenants[0]).await.unwrap());
        let quiet = match tenants.get(1) {
            Some(tenant) => Some(open(tenant).await.unwrap()),
            None => None,
        };
        let cells = || std::iter::once(&*noisy).chain(quiet.as_ref());
        for cell in cells() {
            write(cell, 1, &pattern(1, BLOCK)).await;
            cell.commit(Some(b"seed")).await.unwrap();
        }

        // The bucket out, the noisy tenant commits a backlog of 8 MiB, the quiet one a block.
        // Dropped before the cells, whatever fails.
        let _reopen = Reopen(gated.clone());
        gated.shut.store(true, Relaxed);
        for seq in 2..=33u64 {
            write(&noisy, seq, &pattern(seq as u8, PIECE)).await;
            noisy.commit_ordered(Some(format!("noisy-{seq}").as_bytes())).await.unwrap();
        }
        write(&noisy, 34, &pattern(34, BLOCK)).await;
        if let Some(quiet) = &quiet {
            write(quiet, 2, &pattern(2, BLOCK)).await;
            quiet.commit_ordered(Some(b"quiet-2")).await.unwrap();
        }
        assert_eq!(cells().map(|cell| cell.uploader().unwrap().stalls()).sum::<u64>(), 0);

        // The disk under pressure, as its governor puts it once what its cells take is past its
        // allowance less its headroom, here by 1 MiB, and shares it as the governor does, the
        // tenants alike: the noisy tenant past its share, the quiet one within it.
        let footprint = |cell: &OpenCell| local_cell::Dir::footprint(cell.local().dir()).cloned();
        let noisy_print = footprint(&noisy).unwrap();
        let disk = noisy_print.disk().unwrap().clone();
        let allowance = disk.cells.charged() + HEADROOM - (1 << 20);
        let tenants = allotments.len() as u64;
        for allotment in &allotments {
            allotment.set_share(Some(allowance / tenants));
            allotment.set_lag_share(Some((allowance - HEADROOM) / tenants));
        }
        disk.govern(allowance, HEADROOM, true);
        assert!(noisy_print.over_share(), "{disk:?}");
        if let Some(quiet) = &quiet {
            let quiet_print = footprint(quiet).unwrap();
            assert!(Arc::ptr_eq(&disk, quiet_print.disk().unwrap()), "the tenants share a disk");
            assert!(!quiet_print.over_share(), "{disk:?}");
        }

        // The noisy tenant's commit waits for its uploads.
        let waiting = tokio::spawn({
            let noisy = noisy.clone();
            async move { noisy.commit_ordered(Some(b"noisy-34")).await }
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while noisy.uploader().unwrap().stalls() == 0 {
            assert!(tokio::time::Instant::now() < deadline, "the noisy tenant never waited");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // The quiet tenant writes and commits on, never waiting for its uploads.
        if let Some(quiet) = &quiet {
            write(quiet, 3, &pattern(3, BLOCK)).await;
            let committed = quiet.commit_ordered(Some(b"quiet-3"));
            let committed = tokio::time::timeout(Duration::from_secs(30), committed).await;
            assert!(matches!(committed, Ok(Ok(_))), "the quiet tenant's commit: {committed:?}");
            assert_eq!(quiet.uploader().unwrap().stalls(), 0, "the quiet tenant waited");
        }
        assert!(!waiting.is_finished(), "the noisy tenant's commit went past its share");

        // The bucket back, the noisy tenant's uploads land and its commit is done.
        gated.shut.store(false, Relaxed);
        waiting.await.unwrap().unwrap();
        disk.govern(u64::MAX, 0, false);
        // Every commit of each acknowledged by the bucket (the host's keys its own, which
        // `uploaded`'s reading back, under the process's, can't decrypt).
        for cell in cells() {
            cell.wait_uploaded().await.unwrap();
        }
    }

    /// Board 17254: commits stalling at the upload lag bound record cumulative wait time in the
    /// host's `upload_metrics().lag_wait_ns` counter.
    #[tokio::test(flavor = "multi_thread")]
    async fn upload_lag_wait_duration_is_recorded_on_host() {
        use std::sync::atomic::Ordering::Relaxed;
        let dir = tempfile::tempdir().unwrap();
        let objects: Arc<dyn object_store::ObjectStore> = Arc::new(InMemory::new());
        let gated = Arc::new(Gated::over(objects.clone()));
        let bucket = Arc::new(ObjectBucket::new(gated.clone(), "lag-wait-metric").unrouted());
        let options = local_cell::upload::Options {
            interval: Duration::from_millis(20),
            max_lag: 1,
            max_lag_bytes: 4096,
            ..Default::default()
        };
        let open = Arc::new(
            kept_in(dir.path().join("cell"), (1 << 30, None), &bucket, options).await.unwrap(),
        );

        // Seed the first commit before black-holing the bucket.
        write(&open, 1, &pattern(1, BLOCK)).await;
        open.commit(Some(b"seed")).await.unwrap();

        let before_ns = local_cell::Host::process().upload_metrics().lag_wait_ns;

        // Black-hole object storage and write enough data to exceed `max_lag_bytes = 4096` so the
        // ordered commit stalls at `Awaited::Lag`; spawn the ungate task before committing so it
        // waits for the stall to register, holds the gate shut briefly, and then releases it.
        gated.shut.store(true, Relaxed);
        let ungate = Arc::clone(&gated);
        let open_poll = Arc::clone(&open);
        let ungate_task = tokio::spawn(async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while open_poll.uploader().unwrap().stalls() == 0
                && tokio::time::Instant::now() < deadline
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
            ungate.shut.store(false, Relaxed);
        });
        write(&open, 2, &pattern(2, 2 * BLOCK)).await;
        open.commit_ordered(Some(b"past-bound")).await.unwrap();
        write(&open, 3, &pattern(3, 2 * BLOCK)).await;
        open.commit_ordered(Some(b"stalled")).await.unwrap();
        ungate_task.await.unwrap();
        open.wait_uploaded().await.unwrap();

        let after_ns = local_cell::Host::process().upload_metrics().lag_wait_ns;
        assert!(open.uploader().unwrap().stalls() >= 1, "expected at least one upload lag stall");
        assert!(
            after_ns.saturating_sub(before_ns) >= Duration::from_millis(10).as_nanos() as u64,
            "expected lag_wait_ns to record the stall wait (before={before_ns}, after={after_ns})"
        );
    }
}
