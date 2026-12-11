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
/// CLI `--token`), else `CLADEFSD_TOKEN`. Not 0, which would fence nothing (TASK-45).
pub fn host_token_on(host: &crate::Host) -> Result<u64, Failure> {
    if let Some(token) = host.configured_token() {
        return Ok(token);
    }
    host_token()
}

/// The fencing token of this host's placement, `CLADEFSD_TOKEN`, which the system's control
/// plane gives it, and which the copies of open cells here that were never placed ([`place`]) take
/// their cells with, as open cells restored or taken here are. Not 0, which would fence nothing:
/// a host without one keeps no cell (TASK-45).
pub fn host_token() -> Result<u64, Failure> {
    #[cfg(not(madsim))]
    if let Some(token) = crate::Host::process().configured_token() {
        return Ok(token);
    }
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
        let bucket = crate::host_cell::host_bucket_url_on(host).ok_or_else(|| {
            "bucket.url names no bucket: a host of cladefs's multi-node system keeps its cells in \
             one (tests and development: memory:///NAME)"
                .to_owned()
        })?;
        let token = host_token_on(host).map_err(|err| err.to_string())?;
        Ok(Self { bucket, token })
    }

    /// The host the environment names, or why it names none.
    pub fn from_env() -> Result<Self, String> {
        let bucket = crate::host_cell::host_bucket_url().ok_or_else(|| {
            "bucket.url names no bucket: a host of cladefs's multi-node system keeps its cells in \
             one (tests and development: memory:///NAME)"
                .to_owned()
        })?;
        let token = host_token().map_err(|err| err.to_string())?;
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
/// (`cladefsctl buckets`, TASK-633.9).
#[cfg(not(madsim))]
pub fn bucket_registry(url: &str) -> Result<Option<Registry>, crate::Error> {
    let bucket = crate::host_cell::bucket(url).map_err(crate::Error::new)?;
    on_buckets(bucket_cell::identity::registry(&*bucket))
}

/// cladefs: the storage-version ratchet gates in the root of the bucket at `url`, if any
/// (`cladefsctl formats`, doc-28).
#[cfg(not(madsim))]
pub fn bucket_formats(url: &str) -> Result<Option<formats::Gates>, crate::Error> {
    let bucket = crate::host_cell::bucket(url).map_err(crate::Error::new)?;
    on_buckets(bucket_cell::gates::get(&*bucket))
}

/// cladefs: monotonically advances the storage-version ratchet gates in the bucket at `url`
/// (`cladefsctl ratchet`, doc-28). When `url` is the root bucket of a multi-bucket registry,
/// spreads the updated gates to every member bucket as well.
#[cfg(not(madsim))]
pub fn ratchet_bucket(
    url: &str,
    storage: Option<u32>,
    removed_fxfs: Option<u32>,
) -> Result<(formats::Gates, bool), crate::Error> {
    let bucket = crate::host_cell::bucket(url).map_err(crate::Error::new)?;
    let (gates, changed) =
        on_buckets(bucket_cell::gates::ratchet(&*bucket, storage, removed_fxfs))?;
    // Advance this process's cached ratchet for `url` immediately too (review 288 finding 1653).
    let _ = bucket_cell::Bucket::ratchet(&*bucket).advance(gates);
    let own = on_buckets(bucket_cell::identity::get(&*bucket))?;
    if let Some(registry) = on_buckets(bucket_cell::identity::registry(&*bucket))? {
        for entry in &registry.buckets {
            if own.is_some_and(|id| id.number == entry.number) {
                continue;
            }
            if let Some(member_url) = &entry.details.url
                && member_url != url
            {
                let member = crate::host_cell::bucket_of(member_url, entry.number)
                    .map_err(crate::Error::new)?;
                on_buckets(bucket_cell::gates::spread_to(gates, entry, &*member))?;
                let _ = bucket_cell::Bucket::ratchet(&*member).advance(gates);
            }
        }
    }
    Ok((gates, changed))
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
pub(crate) fn is_forgotten_on(host: &crate::Host, cell: crate::CellId) -> bool {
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

/// cladefs: the host's bucket KMS, if [`kms`] is that (TASK-411.27): what shreds a tenant here
/// ([`shred_tenant`]).
#[cfg(not(madsim))]
pub fn bucket_kms() -> Option<Arc<BucketKms<ObjectBucket>>> {
    bucket_kms_on(crate::Host::process())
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

/// cladefs: `host`'s bucket, which the bucket KMS keeps tenants' KEKs in (`[bucket].url`).
fn host_bucket_on(host: &crate::Host) -> Result<Arc<RoutedBucket>, String> {
    let url = crate::host_cell::host_bucket_url_on(host).ok_or("bucket.url names none")?;
    crate::host_cell::bucket_on(host, &url).map_err(|err| format!("{url}: {err:#}"))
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
    let removed = bucket_cell::keys::shred(bucket, cell).await?;
    let auth = bucket_cell::events::authority(bucket).await?;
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
    let removed = bucket_cell::keys::shred(bucket, cell).await?;
    let why = bucket_cell::keys::shredded(cell).to_string();
    // Forget locally as soon as the cell's wrapped KEKs are stripped from its head, even if
    // publishing `CellShredded` to the root bucket's `events` object fails (board 15156).
    let forgotten = forget_on(host, keys::Scope::Cell(cell), &why);
    let auth = bucket_cell::events::authority(bucket).await?;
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
    let shredded =
        local_cell::upload::block_on(shred_buckets(&bucket, &vars, tenant, SHRED_WITHIN))?;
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
        // Load the target bucket's storage format ratchet before rewriting `cell`'s head so a
        // storage-1 or pre-ratchet bucket never gets upgraded to v36 (board 15127, review 243
        // finding 1269).
        let own = bucket.own();
        if bucket_cell::gates::load_for_host(&*own, own.ratchet()).await?.is_none() {
            own.ratchet()
                .load(bucket_cell::gates::Gates::oldest())
                .map_err(bucket_cell::Error::from)?;
        }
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
    let (auth, number) = bucket_cell::events::resolve_authority(bucket).await?;
    // The bucket's `formats` first, as this build writes it before any other object of a bucket
    // (board 16149): `events` alone in a new bucket, set up before its first daemon, would make
    // the bucket pass for pre-ratchet to that daemon, pinning storage 1 and refusing disk cells.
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
                            let _ = parts.hydrate_object(&key).await;
                        } else {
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

/// cladefs: has the fetchers of `bucket`, the host's, made from now on ask `peers`, the hosts
/// sharing it, for the parts they own before it (TASK-406.2): before any open cell opens. Once.
#[cfg(not(madsim))]
pub fn ask_peers(bucket: Arc<RoutedBucket>, peers: Arc<peers::Peers>) -> Result<(), String> {
    ask_peers_on(crate::Host::process(), bucket, peers)
}

/// cladefs: the hosts sharing `host`'s bucket, if it asks them for parts ([`ask_peers_on`]).
pub fn peers_on(host: &crate::Host) -> Option<Arc<peers::Peers>> {
    host.bucket_state().peers.get().map(|(_, peers)| peers.clone())
}

/// cladefs: the hosts sharing the host's bucket, if it asks them for parts ([`ask_peers`]).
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

/// cladefs: what serves the hosts sharing `bucket`, the host's, the parts they ask it for, as
/// stored (TASK-406.2): a fetcher of it, keeping what it fetches in `cache`, the host's, as its
/// open cells' fetchers do, with them, under the host's budget, and asking no peer.
#[cfg(not(madsim))]
pub fn serving_peers(bucket: Arc<RoutedBucket>, cache: Arc<Cache>) -> Result<Serving, Failure> {
    serving_peers_on(crate::Host::process(), bucket, cache)
}

/// cladefs: what serves the host's peers the parts they ask for ([`serving_peers`]).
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
mod fork_faults;

#[cfg(test)]
mod lifecycle;

#[cfg(test)]
mod restore_faults;

#[cfg(test)]
mod write_budgets;

#[cfg(test)]
mod tests {
    use crate::test_data::noise;
    use crate::{ExtentId, OpenCell, VolatileSlice};
    use bucket_cell::object_bucket::{ObjectBucket, RoutedBucket};
    use bucket_cell::recover;
    use bucket_cell::testing::read;
    use object_store::memory::InMemory;
    use std::sync::{Arc, Mutex};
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
        crate::open_cell::Opening::here()?
            .with_keeping(keeping)
            .create_kept(path, capacity, crate::CellOf::Named(cell), &url_of(bucket))
            .await
    }

    /// Has the cell directory at `path` name `bucket` as the bucket its cell is kept in: a host
    /// restarted whose open cells reach the bucket otherwise than before, as the fault tests' do
    /// (TASK-165.9). An open cell whose host died before it described it names nothing.
    pub(super) fn naming(path: &std::path::Path, bucket: &Arc<RoutedBucket>) {
        let description = path.join("store");
        let text = match std::fs::read_to_string(&description) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
            text => text.unwrap(),
        };
        let named: String = (text.lines())
            .map(|line| match line.starts_with("bucket ") {
                true => format!("bucket {}\n", url_of(bucket)),
                false => format!("{line}\n"),
            })
            .collect();
        std::fs::write(&description, named).unwrap();
    }

    /// The cell directory at `path`, opened, its uploader uploading as `keeping` says.
    pub(super) async fn reopened(
        path: impl AsRef<std::path::Path>,
        keeping: local_cell::upload::Options,
    ) -> Result<OpenCell, crate::Error> {
        crate::open_cell::Opening::here()?.with_keeping(keeping).open(path).await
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

    /// cladefs: a byte the host's disk damaged in a file the uploader puts as it is, a sealed
    /// extent's own, fails the upload, and the commit waiting for it, rather than going to object
    /// storage under the CRC it fails (TASK-153.11).
    #[tokio::test(flavor = "multi_thread")]
    async fn files_with_flipped_bytes_are_not_uploaded() {
        let dir = tempfile::tempdir().unwrap();
        let bucket = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), "").unrouted());
        let open_cell = kept_in(dir.path().join("store"), (1 << 30, None), &bucket.clone(), idle())
            .await
            .unwrap();
        let cell = open_cell.cell();
        // Stored on its own, raw, as it doesn't compress.
        let extent = write(&open_cell, 1, &noise(1, 4 << 20)).await;
        open_cell.commit_ordered(None).await.unwrap();
        // On the disk, as the open cell's page cache holds it written (TASK-433).
        host_fs::may_block(|| local_cell::pages::shared().write_back_all().unwrap());
        let path = dir.path().join(format!(
            "store/extents/{}/{}",
            base32_id::Padded(cell.id),
            base32_id::Padded(extent.sequence)
        ));
        let mut bytes = std::fs::read(&path).unwrap();
        let stored = extent_frame::Parts::of(&bytes, &extent_frame::NoKeys).unwrap().stored[1];
        assert_eq!(stored.encoding, extent_frame::Encoding::Raw);
        bytes[stored.offset as usize + 7] ^= 0x10;
        std::fs::write(&path, bytes).unwrap();
        // Damaged behind the open cell's back: what the open cell's page cache holds of it, clean,
        // goes, so that its reads read the disk (TASK-433).
        local_cell::pages::shared().evict_to(0);
        assert_eq!(open_cell.commit(None).await, Err(crate::error::Errno::EIO));
        let listed = |kind: &str| -> Vec<String> {
            let listed = bucket_cell::testing::objects(&*bucket, cell, kind);
            futures::executor::block_on(listed).into_iter().map(|meta| meta.key).collect()
        };
        assert_eq!(listed("extent"), Vec::<String>::new());
    }

    /// TASK-39.7: an open cell's copy takes its cell with its placement's fencing token: a later
    /// placement's, higher, fences it, its commits failing, and it takes the cell back no more,
    /// though its open cell is as current as the cell; a placement later still takes it.
    #[tokio::test(flavor = "multi_thread")]
    async fn later_placements_fence_earlier_ones() {
        let dir = tempfile::tempdir().unwrap();
        let bucket = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), "").unrouted());
        let (first_path, second_path) = (dir.path().join("first"), dir.path().join("second"));
        let first = kept_in(&first_path, (1 << 30, None), &bucket.clone(), idle()).await.unwrap();
        let cell = first.cell();
        drop(first);
        host_fs::may_block(|| OpenCell::place(&first_path, 1).unwrap());
        let first = reopened(&first_path, idle()).await.unwrap();
        write(&first, 1, &pattern(1, BLOCK)).await;
        first.commit(Some(b"first")).await.unwrap();

        // The cell moves to another host, a later placement, while the first still runs.
        drop(kept_in(&second_path, (1 << 30, Some(cell)), &bucket, idle()).await.unwrap());
        host_fs::may_block(|| OpenCell::place(&second_path, 2).unwrap());
        let second = reopened(&second_path, idle()).await.unwrap();
        assert_eq!(second.root(), Ok(b"first".to_vec()));
        write(&first, 2, &pattern(2, BLOCK)).await;
        assert_eq!(first.commit(None).await, Err(crate::Errno::EROFS));
        drop((first, second));

        // The first, restarted, takes it back no more: its token is the earlier.
        let refused = reopened(&first_path, idle()).await.err().and_then(|err| err.errno());
        assert_eq!(refused, Some(crate::Errno::ESTALE));
        let head = futures::executor::block_on(bucket_cell::head::get(&*bucket, cell));
        assert_eq!(head.unwrap().unwrap().token, 2);

        // Placed later still, it does.
        host_fs::may_block(|| OpenCell::place(&first_path, 3).unwrap());
        let later = reopened(&first_path, idle()).await.unwrap();
        assert_eq!(later.root(), Ok(b"first".to_vec()));
    }

    /// What goes wrong with a write through a [`Gated`] backend, as it fails: requests that fail,
    /// the host's bucket's helpers send again.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum Mishap {
        /// It takes no effect.
        Refused,
        /// It takes effect, its answer lost.
        Unanswered,
        /// The host dies as it goes, and it takes no effect.
        Dies,
        /// It takes effect, and the host dies before its answer comes.
        DiesAnswered,
        /// The host dies as it goes, and it lands later ([`Gated::land_late`]), as a dead host's
        /// PUT may.
        DiesLandingLate,
        /// A pass of the collector, which what the host's dying does stands for here, runs to its
        /// end just before it, which goes as it would have (TASK-150.1).
        Collected,
    }

    /// A [`Mishap`] set to happen to a write, by its count ([`Gated::arm`]), and what a host's
    /// dying does.
    struct Armed {
        write: usize,
        mishap: Mishap,
        die: Arc<dyn Fn() + Send + Sync>,
    }

    impl std::fmt::Debug for Armed {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "{:?} at write {}", self.mishap, self.write)
        }
    }

    /// An object store whose requests fail while it is shut, whose writes fail while it is full,
    /// and whose writes go wrong as it is armed to, or reach a copy of its objects once severed.
    #[derive(Debug)]
    pub(super) struct Gated {
        backend: Arc<dyn object_store::ObjectStore>,
        shut: std::sync::atomic::AtomicBool,
        /// Its writes fail as a file bucket's on a full disk do, `ENOSPC` behind a generic error
        /// (TASK-314).
        full: std::sync::atomic::AtomicBool,
        /// The objects it reaches, once severed ([`Gated::sever`]).
        severed: Mutex<Option<Arc<dyn object_store::ObjectStore>>>,
        /// The writes that went since it was armed.
        writes: std::sync::atomic::AtomicUsize,
        armed: Mutex<Option<Armed>>,
        /// The writes that land later ([`Mishap::DiesLandingLate`]).
        late: Mutex<Vec<LateWrite>>,
    }

    /// A write that lands later: where, what, and how.
    type LateWrite = (object_store::path::Path, object_store::PutPayload, object_store::PutOptions);

    impl std::fmt::Display for Gated {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "gated")
        }
    }

    impl Gated {
        /// The objects of `backend`, gated.
        pub(super) fn over(backend: Arc<dyn object_store::ObjectStore>) -> Self {
            Self {
                backend,
                shut: Default::default(),
                full: Default::default(),
                severed: Default::default(),
                writes: Default::default(),
                armed: Default::default(),
                late: Default::default(),
            }
        }

        /// The objects its requests reach.
        fn reached(&self) -> Arc<dyn object_store::ObjectStore> {
            self.severed.lock().unwrap().clone().unwrap_or_else(|| self.backend.clone())
        }

        /// Cuts it off from its objects, as a host dead is: its requests reach a copy of them from
        /// now on, which nothing else sees, so that what the host had going runs to its end, doing
        /// nothing a dead host would not, rather than wait for ever.
        pub(super) fn sever(&self) {
            use object_store::{ObjectStore as _, ObjectStoreExt as _};
            let copy = InMemory::new();
            futures::executor::block_on(async {
                use futures::StreamExt as _;
                for meta in self.backend.list(None).collect::<Vec<_>>().await {
                    let location = meta.unwrap().location;
                    let bytes = self.backend.get(&location).await.unwrap().bytes().await.unwrap();
                    copy.put(&location, bytes.into()).await.unwrap();
                }
            });
            *self.severed.lock().unwrap() = Some(Arc::new(copy));
        }

        /// Has `mishap` happen to the write numbered `write`, counting from 0 from now on, `die`
        /// being what the host's dying does.
        pub(super) fn arm(&self, write: usize, mishap: Mishap, die: Arc<dyn Fn() + Send + Sync>) {
            self.writes.store(0, std::sync::atomic::Ordering::Relaxed);
            *self.armed.lock().unwrap() = Some(Armed { write, mishap, die });
        }

        /// How many writes went since it was armed.
        pub(super) fn writes(&self) -> usize {
            self.writes.load(std::sync::atomic::Ordering::Relaxed)
        }

        /// Lands the writes a dead host's PUTs left, whatever they find, at the objects it was cut
        /// off from.
        pub(super) fn land_late(&self) {
            for (location, payload, options) in std::mem::take(&mut *self.late.lock().unwrap()) {
                let landed = self.backend.put_opts(&location, payload, options);
                if let Err(err) = futures::executor::block_on(landed) {
                    eprintln!("{location} landing late: {err}");
                }
            }
        }

        /// What happens to the write of `payload` to `location`, armed with `armed`.
        async fn mishap(
            &self,
            armed: Armed,
            location: &object_store::path::Path,
            payload: object_store::PutPayload,
            options: object_store::PutOptions,
        ) -> object_store::Result<object_store::PutResult> {
            match armed.mishap {
                Mishap::Collected => {
                    let collecting = std::thread::spawn(move || (armed.die)());
                    collecting.join().unwrap();
                    return self.reached().put_opts(location, payload, options).await;
                }
                Mishap::Refused => {}
                Mishap::Unanswered => {
                    self.reached().put_opts(location, payload, options).await?;
                }
                Mishap::Dies => (armed.die)(),
                Mishap::DiesAnswered => {
                    self.reached().put_opts(location, payload, options).await?;
                    (armed.die)();
                }
                Mishap::DiesLandingLate => {
                    (armed.die)();
                    self.late.lock().unwrap().push((location.clone(), payload, options));
                }
            }
            Err(object_store::Error::Generic { store: "gated", source: "a mishap".into() })
        }

        fn check(&self) -> object_store::Result<()> {
            if self.shut.load(std::sync::atomic::Ordering::Relaxed) {
                Err(object_store::Error::Generic { store: "gated", source: "shut".into() })
            } else {
                Ok(())
            }
        }

        /// Whether it has room for a write: not while full.
        fn room(&self) -> object_store::Result<()> {
            match self.full.load(std::sync::atomic::Ordering::Relaxed) {
                true => Err(object_store::Error::Generic {
                    store: "gated",
                    source: Box::new(std::io::Error::from_raw_os_error(libc::ENOSPC)),
                }),
                false => Ok(()),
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
            self.room()?;
            let write = self.writes.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let armed = self.armed.lock().unwrap().take_if(|armed| armed.write == write);
            if let Some(armed) = armed {
                return self.mishap(armed, location, payload, opts).await;
            }
            self.reached().put_opts(location, payload, opts).await
        }

        async fn put_multipart_opts(
            &self,
            location: &object_store::path::Path,
            opts: object_store::PutMultipartOptions,
        ) -> object_store::Result<Box<dyn object_store::MultipartUpload>> {
            self.check()?;
            self.room()?;
            self.reached().put_multipart_opts(location, opts).await
        }

        async fn get_opts(
            &self,
            location: &object_store::path::Path,
            options: object_store::GetOptions,
        ) -> object_store::Result<object_store::GetResult> {
            self.check()?;
            self.reached().get_opts(location, options).await
        }

        fn delete_stream(
            &self,
            locations: futures::stream::BoxStream<
                'static,
                object_store::Result<object_store::path::Path>,
            >,
        ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::path::Path>>
        {
            self.reached().delete_stream(locations)
        }

        fn list(
            &self,
            prefix: Option<&object_store::path::Path>,
        ) -> futures::stream::BoxStream<'static, object_store::Result<object_store::ObjectMeta>>
        {
            self.reached().list(prefix)
        }

        async fn list_with_delimiter(
            &self,
            prefix: Option<&object_store::path::Path>,
        ) -> object_store::Result<object_store::ListResult> {
            self.reached().list_with_delimiter(prefix).await
        }

        async fn copy_opts(
            &self,
            from: &object_store::path::Path,
            to: &object_store::path::Path,
            options: object_store::CopyOptions,
        ) -> object_store::Result<()> {
            self.reached().copy_opts(from, to, options).await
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

    /// TASK-411.4: `points_fork_into_other_tenants_cells_while_shared`, both tenants' KEKs in the
    /// host's KMS: the version's fork into the other tenant's cell keeps the DEK it inherits
    /// rewrapped under its own cell's KEK. The version dropped, the collector run, and the
    /// version's tenant's KEK destroyed, the host told so: the clone still reads all it inherited,
    /// and the source forks no more.
    #[tokio::test(flavor = "multi_thread")]
    async fn encrypted_versions_fork_into_other_tenants_cells_while_shared() {
        let keys = tempfile::tempdir().unwrap();
        let kms = Arc::new(extent_keys::kms::LocalKms::open(keys.path().join("kms")).unwrap());
        for tenant in [1, 2] {
            kms.create(tenant).unwrap();
        }
        crate::bucket::set_kms(kms.clone()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let bucket = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), "").unrouted());
        let of = |tenant| crate::host_cell::named(tenant);
        let source = dir.path().join("source");
        let source = kept_in(&source, (1 << 30, Some(of(1))), &bucket, idle()).await.unwrap();
        let extent = write(&source, 1, &pattern(1, BLOCK)).await;
        source.commit(Some(b"base")).await.unwrap();
        let path = dir.path().join("copy");
        let version = source.uploaded_version_at(&path).await.unwrap();
        source.free(extent).unwrap();
        source.commit(Some(b"later")).await.unwrap();
        let delete = async |path: &std::path::Path| {
            crate::host_cell::delete(path, Some(&bucket), crate::host_cell::token).await.unwrap()
        };
        let copy = reopened(&path, idle()).await.unwrap();
        let fork = async |name: &str, tenant| {
            let to = dir.path().join(name);
            let forked = copy.fork_to(&to, of(tenant)).await.map_err(|err| err.errno());
            (forked, to.exists())
        };
        assert_eq!(fork("refused", 2).await, (Err(Some(crate::Errno::EACCES)), false));
        assert_eq!(fork("ours", 1).await, (Ok(()), true));
        source.share_version(version, true).await.unwrap();
        assert_eq!(fork("theirs", 2).await, (Ok(()), true));
        let theirs = reopened(dir.path().join("theirs"), idle()).await.unwrap();
        let record = futures::executor::block_on(bucket_cell::head::get(&*bucket, theirs.cell()));
        let record = record.unwrap().unwrap();
        let inherited: Vec<_> = record.inherited.iter().map(|had| had.cell).collect();
        assert_eq!((record.deks.len(), inherited), (1, vec![source.cell()]));
        drop(theirs);

        drop(copy);
        delete(&dir.path().join("ours")).await;
        delete(&path).await;
        source.drop_versions(&[version].into()).await.unwrap();
        for holder in 1..=2 {
            let pass = bucket_cell::collector::collect(&*bucket, holder);
            futures::executor::block_on(pass).unwrap();
        }
        kms.destroy(1).unwrap();
        crate::bucket::kms().unwrap().revoked(1, "tenant 1: its KEK is destroyed");
        crate::cache::evict_least_used(None, |_| false);
        let theirs = reopened(dir.path().join("theirs"), idle()).await.unwrap();
        assert_eq!(theirs.root().unwrap(), b"base");
        let mut data = vec![0; BLOCK];
        theirs.read(extent, 0, &mut [crate::VolatileSliceMut::from(&mut data[..])]).await.unwrap();
        assert!(data == pattern(1, BLOCK), "the fork reads other bytes");
        let refused =
            source.fork_to(dir.path().join("after"), of(1)).await.map_err(|err| err.errno());
        assert_eq!(refused, Err(Some(crate::Errno::EACCES)));
    }

    /// TASK-411.19, as TASK-411.28 left it: a tenant whose KEK the KMS has forgotten (answering
    /// as for a tenant that never had one), and a tenant that never had one, get no open cell
    /// opened here, encrypted or in the clear: `EACCES`, the cell not made.
    #[tokio::test(flavor = "multi_thread")]
    async fn tenants_with_no_kek_in_the_kms_open_no_cell() {
        let keys = tempfile::tempdir().unwrap();
        let local = extent_keys::kms::LocalKms::open(keys.path().join("kms")).unwrap();
        local.create(1).unwrap();
        local.destroy(1).unwrap();
        crate::bucket::set_kms(Arc::new(extent_keys::testing::Forgetting::new(local))).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let bucket = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), "").unrouted());
        let of = |tenant| crate::host_cell::named(tenant);
        for (name, tenant) in [("forgotten", 1), ("never", 2)] {
            let cell = of(tenant);
            let refused =
                kept_in(dir.path().join(name), (1 << 30, Some(cell)), &bucket, idle()).await;
            let refused = refused.map(drop).map_err(|err| err.errno());
            assert_eq!(refused, Err(Some(crate::Errno::EACCES)), "{name}");
            let cell = futures::executor::block_on(bucket_cell::head::get(&*bucket, cell));
            assert_eq!(cell, Ok(None), "{name}");
        }
    }

    /// TASK-411.7: a host told a cell is shredded, or a tenant's KEK destroyed, forgets their keys:
    /// their open cells open here are halted, every request failing with `EACCES`, as their
    /// openings do; their extents leave the extent cache, pages and all; its fetchers forget their
    /// rings. The tenant's other cell's open cell, until its tenant goes, and another tenant's,
    /// read on, their extents cached still. No file of the cell directories holds what they wrote.
    #[tokio::test(flavor = "multi_thread")]
    async fn open_cells_of_shredded_cells_and_tenants_are_halted_and_leave_the_cache() {
        let keys = tempfile::tempdir().unwrap();
        let kms = Arc::new(extent_keys::kms::LocalKms::open(keys.path().join("kms")).unwrap());
        for tenant in [1, 2] {
            kms.create(tenant).unwrap();
        }
        crate::bucket::set_kms(kms.clone()).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let bucket = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), "").unrouted());
        let of = |tenant| crate::host_cell::named(tenant);
        let names = ["ours", "sibling", "theirs"];
        let mut open_cells: Vec<(OpenCell, ExtentId, Vec<u8>)> = Vec::new();
        for (at, (name, tenant)) in names.iter().zip([1, 1, 2]).enumerate() {
            let open_cell =
                kept_in(dir.path().join(name), (1 << 30, Some(of(tenant))), &bucket, idle()).await;
            let open_cell = open_cell.unwrap();
            let data = noise(at as u64 + 1, 4 * BLOCK);
            let extent = write(&open_cell, 1, &data).await;
            open_cell.commit(None).await.unwrap();
            open_cell.wait_uploaded().await.unwrap();
            open_cells.push((open_cell, extent, data));
        }
        let read = async |at: usize| {
            let (open_cell, extent, data) = &open_cells[at];
            let mut read = vec![0; data.len()];
            let done = open_cell
                .read(*extent, 0, &mut [crate::VolatileSliceMut::from(&mut read[..])])
                .await;
            done.map(|()| read == *data)
        };
        let cached = || {
            let extents: std::collections::BTreeSet<ExtentId> =
                crate::cache::keys().into_iter().map(|(_, extent)| extent).collect();
            open_cells.iter().map(|(_, extent, _)| extents.contains(extent)).collect::<Vec<_>>()
        };
        assert_eq!(
            futures::future::join_all((0..3).map(read)).await,
            [Ok(true), Ok(true), Ok(true)]
        );
        assert_eq!(cached(), [true, true, true]);
        let reopened_errno = async |at: usize| {
            reopened(dir.path().join(names[at]), idle()).await.map(drop).map_err(|err| err.errno())
        };

        let cell = open_cells[0].0.cell();
        let shredded = futures::executor::block_on(crate::bucket::shred_cell(&*bucket, cell));
        let (removed, forgotten) = shredded.unwrap();
        assert_eq!(removed, 1);
        assert_eq!(
            (forgotten.stores, forgotten.rings, forgotten.extents),
            (1, 1, 1),
            "{forgotten:?}"
        );
        assert_eq!(
            futures::future::join_all((0..3).map(read)).await,
            [Err(crate::Errno::EACCES), Ok(true), Ok(true)]
        );
        assert_eq!(cached(), [false, true, true]);
        assert_eq!(open_cells[0].0.commit(None).await, Err(crate::Errno::EACCES));
        // Nor what the control API changes of it: its capacity, its versions (TASK-611).
        let ours = &open_cells[0].0;
        assert_eq!(ours.set_capacity(2 << 30).await, Err(crate::Errno::EACCES));
        let dropped = ours.drop_versions(&[1].into()).await.map_err(|err| err.errno());
        assert_eq!(dropped, Err(Some(crate::Errno::EACCES)));
        let shared = ours.share_version(1, true).await.map_err(|err| err.errno());
        assert_eq!(shared, Err(Some(crate::Errno::EACCES)));

        kms.destroy(1).unwrap();
        let why = "tenant 1: its KEK is destroyed";
        let forgotten = crate::bucket::forget(bucket_cell::keys::Scope::Tenant(1), why);
        assert_eq!(
            (forgotten.stores, forgotten.rings, forgotten.extents),
            (1, 1, 1),
            "{forgotten:?}"
        );
        assert_eq!(
            futures::future::join_all((0..3).map(read)).await,
            [Err(crate::Errno::EACCES), Err(crate::Errno::EACCES), Ok(true)]
        );
        assert_eq!(cached(), [false, false, true]);
        assert_eq!(crate::bucket::kms().unwrap().in_pool(1), 0);

        // Closed by their holders, the open cells of the tenant open no more; the other's does.
        let written: Vec<Vec<u8>> = open_cells.into_iter().map(|(_, _, data)| data).collect();
        assert_eq!(
            futures::future::join_all((0..3).map(reopened_errno)).await,
            [Err(Some(crate::Errno::EACCES)), Err(Some(crate::Errno::EACCES)), Ok(())]
        );

        let pieces: Vec<&[u8]> = written[..2].iter().map(|data| &data[..64]).collect();
        let held = crate::testing::files_holding(dir.path(), &pieces);
        assert_eq!(held, Vec::<String>::new(), "files holding a cell's data");
    }

    /// board 8365: `add_bucket` verifies every target bucket's identity before spreading the
    /// updated registry, so a registry entry pointing at an unrelated bucket (even an older root
    /// bucket with a lower registry version) is refused and left untouched.
    #[tokio::test(flavor = "multi_thread")]
    async fn add_bucket_refuses_to_overwrite_an_unrelated_buckets_registry() {
        use bucket_cell::identity::Details;
        let dir = tempfile::tempdir().unwrap();
        let url_of = |name: &str| {
            let path = dir.path().join(name);
            std::fs::create_dir_all(&path).unwrap();
            url::Url::from_directory_path(&path).unwrap().to_string()
        };
        let (root_a, second, third, root_b) =
            (url_of("root_a"), url_of("second"), url_of("third"), url_of("root_b"));

        super::format_bucket(&root_a, Details::default()).unwrap();
        super::format_bucket(&root_b, Details::default()).unwrap();
        super::add_bucket(&root_a, &second, Details::default()).unwrap();

        // Snapshot root_b's registry bytes before swapping it into `second`'s path.
        let root_b_buckets = std::fs::read(dir.path().join("root_b/buckets")).unwrap();
        let root_b_before = super::bucket_registry(&root_b).unwrap().unwrap();
        assert_eq!(root_b_before.version, 1);

        // Swap `second` out and place `root_b` at `second`'s URL so root_a's registry entry #2
        // now points at the unrelated root bucket `root_b`.
        std::fs::rename(dir.path().join("second"), dir.path().join("second_orig")).unwrap();
        std::fs::rename(dir.path().join("root_b"), dir.path().join("second")).unwrap();

        let err = super::add_bucket(&root_a, &third, Details::default()).unwrap_err();
        assert_eq!(err.errno(), Some(crate::Errno::ESTALE), "unexpected error: {err:#}");

        // The unrelated bucket's registry bytes must be completely intact.
        let root_b_after = std::fs::read(dir.path().join("second/buckets")).unwrap();
        assert_eq!(root_b_after, root_b_buckets);
    }

    /// TASK-411.27: a host whose KMS is not the bucket KMS shreds no tenant: its KEK is its KMS's
    /// to destroy. Nothing is written.
    #[test]
    fn hosts_of_another_kms_shred_no_tenant() {
        let keys = tempfile::tempdir().unwrap();
        let kms = Arc::new(extent_keys::kms::LocalKms::open(keys.path().join("kms")).unwrap());
        crate::bucket::set_kms(kms).unwrap();
        let refused = futures::executor::block_on(crate::bucket::shred_tenant(1)).unwrap_err();
        assert_eq!(
            refused,
            crate::bucket::ShredError::Unsupported(
                "tenant 1: this host's KMS is not the bucket KMS (CLADEFS_MASTER_KEY, no CLADEFS_KMS): \
                 destroy the tenant's KEK in its KMS, then have every host forget its keys"
                    .to_owned()
            )
        );
    }

    /// TASK-395.9: an open cell with a writer forks into a cell of another tenant's only if it is
    /// the default tenant's (0). Another tenant's open cell is refused with `EACCES` by every kind
    /// of fork, into any other tenant's cell, the default tenant's too, leaving nothing at the
    /// fork's path nor in the bucket; into its own tenant's it forks. An open cell of the default
    /// tenant's, as public bases are, forks into two tenants' cells, each reading what it holds.
    #[tokio::test(flavor = "multi_thread")]
    async fn open_cells_with_writers_fork_into_other_tenants_cells_from_the_common_tenant_alone() {
        let dir = tempfile::tempdir().unwrap();
        let bucket = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), "").unrouted());
        let of = |tenant| crate::host_cell::named(tenant);
        let listed = || {
            let listed = futures::executor::block_on(bucket_cell::Bucket::list(&*bucket, ""));
            listed.unwrap()
        };
        let open_cell = async |name: &str, tenant| {
            let open_cell =
                kept_in(dir.path().join(name), (1 << 30, Some(of(tenant))), &bucket, idle()).await;
            let open_cell = open_cell.unwrap();
            write(&open_cell, 1, &pattern(tenant as u8, BLOCK)).await;
            open_cell.commit(Some(name.as_bytes())).await.unwrap();
            open_cell.wait_uploaded().await.unwrap();
            open_cell
        };

        let acme = open_cell("acme", 1).await;
        let before = listed();
        let errno = |forked: Result<(), crate::Error>| forked.map_err(|err| err.errno());
        for tenant in [2, crate::host_cell::DEFAULT_TENANT] {
            let to = dir.path().join(format!("refused-{tenant}"));
            let refused = [
                ("fork", errno(acme.fork(&to, tenant).await.map(drop))),
                ("fork_quiescent", errno(acme.fork_quiescent(&to, tenant).await.map(drop))),
                ("fork_to", errno(acme.fork_to(&to, of(tenant)).await)),
            ];
            for (how, refused) in refused {
                assert_eq!(refused, Err(Some(crate::Errno::EACCES)), "{how} to tenant {tenant}");
                assert!(!to.exists(), "{how} to tenant {tenant} made a cell");
            }
        }
        assert_eq!(listed(), before, "a refused fork wrote to the bucket");
        let ours = dir.path().join("ours");
        assert_eq!(acme.fork(&ours, 1).await.unwrap().tenant, 1);
        assert_eq!(reopened(&ours, idle()).await.unwrap().root().unwrap(), b"acme");

        let base = open_cell("base", crate::host_cell::DEFAULT_TENANT).await;
        for tenant in [1, 2] {
            let to = dir.path().join(format!("base-{tenant}"));
            assert_eq!(base.fork(&to, tenant).await.unwrap().tenant, tenant);
            let fork = reopened(&to, idle()).await.unwrap();
            assert_eq!(fork.root().unwrap(), b"base");
            let mut data = vec![0; BLOCK];
            let extent = ExtentId { cell: base.cell().id, sequence: 1 };
            fork.read(extent, 0, &mut [crate::VolatileSliceMut::from(&mut data[..])])
                .await
                .unwrap();
            assert!(data == pattern(0, BLOCK), "tenant {tenant}'s fork reads other bytes");
        }
    }

    /// TASK-141.2: a cell whose record says a format newer than this daemon's is refused, naming
    /// the cell and the format, before anything of it is read or written: no open cell takes it,
    /// its head is as it was, and no segment of it is written.
    #[tokio::test(flavor = "multi_thread")]
    async fn cells_of_newer_formats_are_refused() {
        use bucket_cell::Bucket as _;
        use bucket_cell::bucket::PutMode;
        let dir = tempfile::tempdir().unwrap();
        let bucket = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), "").unrouted());
        let first = kept_in(dir.path().join("first"), (1 << 30, None), &bucket.clone(), idle())
            .await
            .unwrap();
        let cell = first.cell();
        write(&first, 1, &pattern(1, BLOCK)).await;
        first.commit(Some(b"root")).await.unwrap();
        drop(first);
        // A later release's record, whose format says first what follows, which this one can't
        // read.
        let mut newer = (bucket_cell::layout::FORMAT.current + 1).to_le_bytes().to_vec();
        newer.extend_from_slice(b"what a later format holds");
        let (key, overwrite) = (bucket_cell::layout::head(cell), PutMode::Overwrite);
        futures::executor::block_on(bucket.put(&key, newer.into(), overwrite)).unwrap();
        let listed = || {
            let listed = futures::executor::block_on(bucket.list("")).unwrap();
            listed.into_iter().map(|meta| (meta.key, meta.version)).collect::<Vec<_>>()
        };
        let before = listed();

        let taken = kept_in(dir.path().join("taken"), (1 << 30, Some(cell)), &bucket, idle()).await;
        let refused = taken.err().unwrap();
        let format = bucket_cell::layout::FORMAT;
        let named =
            format!("cell {cell}: {}", formats::Refused { format, found: format.current + 1 });
        assert!(format!("{refused:#}").contains(&named), "{refused:#}");
        assert_eq!(refused.errno(), Some(crate::Errno::ENOTSUP));
        assert_eq!(listed(), before, "a cell of a newer format was written to");
    }

    /// The host whose disk is at `from`, crashed, restarted with its disk as the crash left it at
    /// `to`: its open cells copied there, no open cell of them open. What the crashed host's writes
    /// had in flight may land still, as a dead host's PUTs may.
    ///
    /// Copied again if a file it listed went before it copied it, renamed or removed by the
    /// host's open cells meanwhile, as they go on: a crash leaves a renamed file under one name or
    /// the other, where a copy that listed it under the first would have neither. The open cells
    /// rename files on threads of their own, framings made durable and the next segment's log
    /// placed ahead of it (TASK-384), which a copy raced.
    pub(super) fn restart(from: &std::path::Path, to: &std::path::Path) {
        for _ in 0..100 {
            match copy_dir(from, to) {
                Ok(()) => return,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    std::fs::remove_dir_all(to).unwrap();
                }
                Err(err) => panic!("copying {}: {err}", from.display()),
            }
        }
        panic!("copying {}: its files went as it was copied, again and again", from.display());
    }

    /// Copies the directory `from` to `to`, every file in it as it is.
    fn copy_dir(from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
        std::fs::create_dir(to)?;
        for entry in std::fs::read_dir(from)? {
            let entry = entry?;
            let (from, to) = (entry.path(), to.join(entry.file_name()));
            match entry.file_type()?.is_dir() {
                true => copy_dir(&from, &to)?,
                false => drop(std::fs::copy(&from, &to)?),
            }
        }
        Ok(())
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
        let path = dir.path().join("child");
        let forked = parent.fork_to(&path, other).await.map_err(|err| err.errno());
        assert_eq!((forked, path.exists()), (Err(Some(crate::Errno::EEXIST)), false));

        // The parent commits and uploads on, its cell naming no fork.
        parent.commit(Some(b"later")).await.unwrap();
        assert_eq!(parent.wait_uploaded().await, Ok(()));
        let record = futures::executor::block_on(bucket_cell::head::get(&*bucket, other)).unwrap();
        assert_eq!((record.map(made), live(&others, &bucket).await), (Some(OWN), lives()));
    }

    /// TASK-601 (board 2598): `shred_cell` evicts cached extents of a cell even after every
    /// `OpenCell` of that cell has already been closed.
    #[tokio::test(flavor = "multi_thread")]
    async fn shred_cell_evicts_cached_extents_of_closed_store() {
        let keys = tempfile::tempdir().unwrap();
        let kms = Arc::new(extent_keys::kms::LocalKms::open(keys.path().join("kms")).unwrap());
        kms.create(1).unwrap();
        crate::bucket::set_kms(kms).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let bucket = Arc::new(ObjectBucket::new(Arc::new(InMemory::new()), "").unrouted());
        let open_cell = kept_in(
            dir.path().join("closed"),
            (1 << 30, Some(crate::host_cell::named(1))),
            &bucket,
            idle(),
        )
        .await
        .unwrap();
        let cell = open_cell.cell();
        let data = noise(1, 4 * BLOCK);
        let extent = write(&open_cell, 1, &data).await;
        open_cell.commit(None).await.unwrap();
        open_cell.wait_uploaded().await.unwrap();
        let mut buf = vec![0u8; data.len()];
        open_cell
            .read(extent, 0, &mut [crate::VolatileSliceMut::from(&mut buf[..])])
            .await
            .unwrap();
        assert_eq!(buf, data);
        // Close the store completely before shredding.
        open_cell.close().await;
        assert!(
            crate::cache::keys().iter().any(|(_, e)| *e == extent),
            "closed store's extent should still be cached before shred_cell"
        );

        let (removed, forgotten) = crate::bucket::shred_cell(&*bucket, cell).await.unwrap();
        assert_eq!(removed, 1);
        assert!(
            forgotten.extents >= 1,
            "shred_cell must evict closed store's cached extents: {forgotten:?}"
        );
        assert!(
            !crate::cache::keys().iter().any(|(_, e)| *e == extent),
            "closed store's extent remained in cache after shred_cell"
        );
    }

    /// board 11667: when a per-bucket KMS revokes a tenant on a subset of buckets (`!all_buckets`),
    /// `on_kms_revoked_on` must evict cached `HostRing` DEKs and `fetch::Memory` plaintext tails
    /// and unpacked parts for the revoked tenant's cells in the affected bucket(s) while leaving
    /// unaffected buckets' rings and cached plaintext intact.
    #[tokio::test(flavor = "multi_thread")]
    async fn per_bucket_kms_revocation_evicts_rings_and_kept_plaintext_for_affected_bucket_only() {
        use bucket_cell::Bucket as _;
        use bucket_cell::bucket::PutMode;
        use bucket_cell::fetch::{Budget, Fetcher, Limits, Priority};
        use bucket_cell::keys::{Ring, Scope};
        use bucket_cell::layout::{self, CellId, Chain, Contents, KeyArg as _, Location, Segment};
        use bucket_cell::object_bucket::ObjectBucket;
        use bucket_cell::s3_server::S3Server;
        use extent_device::ExtentId;
        use extent_frame::Secret;
        use std::collections::BTreeSet;

        let host = crate::Host::new();
        let state = host.bucket_state();
        let server = S3Server::start(None);
        let bucket = Arc::new(ObjectBucket::new(server.objects(), "rev-11667"));
        let tenant = 7u64;
        let c1 = CellId { tenant, id: (1u64 << 48) | 1 };
        let c2 = CellId { tenant, id: (2u64 << 48) | 2 };
        let r1 = Ring::writing_under(c1, Secret::random());
        let r2 = Ring::writing_under(c2, Secret::random());
        let _h1 = state.memory.keys().hold(r1.clone());
        let _h2 = state.memory.keys().hold(r2.clone());

        // Write and fetch one encrypted segment for each cell through `state.memory` (with a part
        // cache attached so `fetch::Memory` caches both `tails` and `recent` unpacked parts).
        let cache_dir = tempfile::tempdir().unwrap();
        let cache_path = cache_dir.path().to_path_buf();
        let cache = Arc::new(
            local_cell::upload::blocking(move || {
                bucket_cell::cache::Cache::open(&cache_path, 16 << 20)
            })
            .unwrap(),
        );
        let fetcher = Fetcher::new(
            bucket.clone(),
            Budget::new(Limits::UNBOUNDED),
            state.memory.clone(),
            Some(cache),
        );
        for (cell, ring) in [(c1, &r1), (c2, &r2)] {
            let ext = ExtentId::new(cell.id, 1);
            let payload = vec![0x5a; 4096];
            let contents =
                Contents { extents: vec![(ext, 0, payload.len() as u64)], ..Contents::default() };
            let footer = Chain::new(cell, 1, 0, 0).close(contents);
            let encoded =
                Segment { data: payload.clone(), footer }.encode(ring.encrypting().as_key());
            let key = layout::flat::segment(cell, 1, 1);
            bucket.put(&key, encoded.into(), PutMode::Create).await.unwrap();
            let loc = Location { key: key.into(), offset: 0, len: payload.len() as u64 };
            let read =
                fetcher.read(ext, &loc, 0, payload.len() as u64, Priority::Demand).await.unwrap();
            assert_eq!(read, payload);
        }
        assert!(state.memory.tails_bytes() > 0 && state.memory.recent_bytes() > 0);

        // Revoke tenant 7 ONLY on bucket 1 (`!all_buckets`).
        super::on_kms_revoked_on(&host, tenant, &BTreeSet::from([1]), "revoked in bucket 1");

        assert!(r1.is_revoked(), "bucket 1 ring must be revoked in place");
        assert!(
            !state.memory.keys().ring().cells().contains(&c1.id),
            "bucket 1 cell DEK must be dropped from HostRing union"
        );
        assert_eq!(
            state.memory.forget_kept(Scope::Cell(c1)),
            0,
            "bucket 1 cell tails and unpacked plaintext parts must already be evicted"
        );

        assert!(!r2.is_revoked(), "unaffected bucket 2 ring must remain valid");
        assert!(
            state.memory.keys().ring().cells().contains(&c2.id),
            "unaffected bucket 2 cell DEK must stay in HostRing union"
        );
        assert!(
            state.memory.forget_kept(Scope::Cell(c2)) > 0,
            "unaffected bucket 2 cached tails/parts must remain until explicitly forgotten"
        );
    }

    #[test]
    fn unrelated_tenant_forget_strips_closed_holder_and_hides_cached_plaintext_from_shred() {
        use crate::VolatileSliceMut;
        use bucket_cell::keys::Scope;
        use bucket_cell::layout::CellId;

        let host = crate::Host::new();
        tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap().block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let bucket = Arc::new(
                ObjectBucket::new(Arc::new(InMemory::new()), "forget-strip-test").unrouted(),
            );
            let url = format!("memory:///forget-strip-{:p}", Arc::as_ptr(&bucket));
            crate::host_cell::use_bucket_on(&host, &url, bucket.clone());

            let tenant_a = 11u64;
            let tenant_b = 22u64;
            let cell_a = CellId { tenant: tenant_a, id: bucket_cell::objectid::named() };
            let open_cell = crate::open_cell::Opening::here_on(host.clone())
                .unwrap()
                .create_kept(dir.path().join("cell_a"), 1 << 20, crate::CellOf::Named(cell_a), &url)
                .await
                .unwrap();
            let arena = open_cell.arena();
            let ext = ExtentId::new(cell_a.id, 1);
            let secret = vec![0xABu8; BLOCK];
            open_cell.write(ext, 0, &[VolatileSlice::from(secret.as_slice())]).await.unwrap();
            open_cell.commit(None).await.unwrap();

            let mut read_back = vec![0u8; BLOCK];
            open_cell
                .read(ext, 0, &mut [VolatileSliceMut::from(read_back.as_mut_slice())])
                .await
                .unwrap();
            assert_eq!(read_back, secret);
            assert!(host.cache().cached_cells().contains(&cell_a));

            // Close tenant A's cell; its sealed extent remains cached in `ExtentCache` with a closed
            // holder so a future shred of tenant A can evict it.
            open_cell.close().await;
            assert!(host.cache().cached_cells().contains(&cell_a));
            assert!(host.cache().find(arena, ext).is_some());

            // Forgetting an UNRELATED tenant B must not strip tenant A's closed holder from the cache.
            let unrelated =
                super::forget_on(&host, Scope::Tenant(tenant_b), "unrelated tenant B forgotten");
            assert_eq!(unrelated.extents, 0);

            // Now shred/forget tenant A: its cached plaintext extent MUST be evicted.
            let forgotten = super::forget_on(&host, Scope::Tenant(tenant_a), "tenant A shredded");
            let leaked = host.cache().find(arena, ext);
            let mut leaked_bytes = vec![0u8; BLOCK];
            let leaked_readable = match &leaked {
                Some(cached) => cached.read(0, &mut leaked_bytes).await.is_ok(),
                None => false,
            };
            assert!(
                forgotten.extents >= 1 && leaked.is_none(),
                "tenant A's cached extent survived forget_on(Scope::Tenant(A)) after unrelated tenant \
                 B forget: forgotten={forgotten:?}, still_in_cache={}, leaked_readable={leaked_readable}, \
                 first_byte={:#x}",
                leaked.is_some(),
                leaked_bytes[0],
            );
        });
    }

    /// Board 16294 (review 662 #4169): `ratchet_bucket` must verify each member bucket's identity
    /// before spreading updated `formats` gates so a repointed member URL cannot advance an
    /// unrelated older bucket.
    #[test]
    fn ratchet_bucket_refuses_repointed_unrelated_member_url() {
        let dir = tempfile::tempdir().unwrap();
        let root_dir = dir.path().join("root");
        let member_dir = dir.path().join("member");
        let old_dir = dir.path().join("unrelated");
        std::fs::create_dir_all(&root_dir).unwrap();
        std::fs::create_dir_all(&member_dir).unwrap();
        std::fs::create_dir_all(&old_dir).unwrap();
        let root_url = format!("file://{}", root_dir.display());
        let member_url = format!("file://{}", member_dir.display());

        let old_gates = formats::Gates {
            storage: formats::gates::OLDEST_STORAGE,
            removed_fxfs: formats::gates::OLDEST_REMOVED_FXFS,
        };
        let root_bucket = bucket_cell::object_bucket::ObjectBucket::from_url(&root_url).unwrap();
        let member_bucket =
            bucket_cell::object_bucket::ObjectBucket::from_url(&member_url).unwrap();
        local_cell::upload::block_on(async {
            bucket_cell::bucket::create(
                &root_bucket,
                bucket_cell::layout::FORMATS,
                old_gates.encode(),
            )
            .await
            .unwrap();
            let root_details = bucket_cell::identity::Details {
                url: Some(root_url.clone()),
                ..Default::default()
            };
            let member_details = bucket_cell::identity::Details {
                url: Some(member_url.clone()),
                ..Default::default()
            };
            bucket_cell::identity::format(&root_bucket, &root_details).await.unwrap();
            bucket_cell::identity::add(&root_bucket, &root_details, &member_bucket, member_details)
                .await
                .unwrap();

            // Prepare an unrelated older bucket and swap it into `member_dir` (repointed URL).
            let unrelated_url = format!("file://{}", old_dir.display());
            let unrelated =
                bucket_cell::object_bucket::ObjectBucket::from_url(&unrelated_url).unwrap();
            bucket_cell::bucket::create(
                &unrelated,
                bucket_cell::layout::FORMATS,
                old_gates.encode(),
            )
            .await
            .unwrap();
            bucket_cell::identity::format(&unrelated, &bucket_cell::identity::Details::default())
                .await
                .unwrap();
        })
        .unwrap();

        let displaced = dir.path().join("member-displaced");
        std::fs::rename(&member_dir, &displaced).unwrap();
        std::fs::rename(&old_dir, &member_dir).unwrap();

        let err = super::ratchet_bucket(&root_url, Some(formats::gates::CURRENT_STORAGE), None)
            .unwrap_err();
        assert_eq!(
            err.errno(),
            Some(crate::Errno::ESTALE),
            "expected ESTALE for repointed URL: {err:#}"
        );

        let unrelated_after =
            bucket_cell::object_bucket::ObjectBucket::from_url(&member_url).unwrap();
        let gates_after = local_cell::upload::block_on(bucket_cell::gates::get(&unrelated_after))
            .unwrap()
            .unwrap();
        assert_eq!(
            gates_after,
            Some(old_gates),
            "unrelated bucket at repointed URL must not have its formats ratcheted"
        );
    }
}
