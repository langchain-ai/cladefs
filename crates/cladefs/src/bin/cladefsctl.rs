// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! cladefs's host tool for VMs' disks, the cells cladefsd serves: makes them, of cells kept
//! in object storage (backlog doc-7) or of container images, places, forks, deletes and resizes
//! them, makes them public bases, and waits for their uploads:
//!
//! ```sh
//! # Through the daemon (`CLADEFSD_GRPC`, or `--config PATH` naming it): cells by TENANT/CELL.
//! cladefsctl create [--tenant TENANT] [--kind disk|sqlite|memory] CAPACITY
//! cladefsctl take [--kind disk|sqlite|memory] CAPACITY TENANT/CELL [TOKEN]
//! cladefsctl place TENANT/CELL TOKEN
//! cladefsctl sync TENANT/CELL
//! cladefsctl import [--fs xfs|ext4|raw] [--version] [--ephemeral] [--tenant TENANT] CAPACITY IMAGE [REF]
//! cladefsctl import-memory [--version] [--tenant TENANT] FILE
//! cladefsctl fork [--tenant TENANT] TENANT/CELL
//! cladefsctl fork-version [--ephemeral] [--tenant TENANT] TENANT/CELL VERSION
//! cladefsctl version TENANT/CELL
//! cladefsctl versions TENANT/CELL
//! cladefsctl drop-versions TENANT/CELL VERSION...
//! cladefsctl share TENANT/CELL VERSION
//! cladefsctl unshare TENANT/CELL VERSION
//! cladefsctl delete TENANT/CELL
//! cladefsctl drop TENANT/CELL
//! cladefsctl resize TENANT/CELL CAPACITY
//! cladefsctl public TENANT/CELL
//! cladefsctl stat TENANT/CELL
//! cladefsctl stats [--json] [--wait SECONDS] [--leave-out histograms|guests|vms]...
//! cladefsctl cells [--json]
//! cladefsctl counters [--json]
//! cladefsctl disks [--json]
//! cladefsctl set-disk ID [--cap BYTES|none] [--cache-cap BYTES|none] [--headroom SPEC|none]
//!     [--dirty-budget BYTES|none] [--placement read_write|drain|read_only]
//! cladefsctl set-peers [--bucket URL] [ADDRESS...]
//! cladefsctl migrate-ephemeral TENANT/CELL PEER
//! cladefsctl hand-over-ephemeral TENANT/CELL
//! cladefsctl wait-ephemeral-hand-over [--migration ID] TENANT/CELL
//! cladefsctl abort-ephemeral-migration TENANT/CELL
//! cladefsctl prepare-promote-ephemeral [--token TOKEN] TENANT/CELL
//! cladefsctl promote-ephemeral [--token TOKEN] TENANT/CELL
//! cladefsctl abort-promote-ephemeral TENANT/CELL
//! cladefsctl memory-limit [--tenant TENANT] BYTES|none
//! cladefsctl memory-weight TENANT WEIGHT
//! cladefsctl in-flight [--tenant TENANT] BYTES|default
//! cladefsctl shrink-memory [--tenant TENANT] TARGET
//! cladefsctl disk-limit [--tenant TENANT] BYTES|none
//! cladefsctl disk-weight TENANT WEIGHT
//! cladefsctl tenant-disk [--tenant TENANT] [--json]
//! cladefsctl grant TENANT [UID [GID]]
//! cladefsctl revoke TENANT
//! cladefsctl shred-cell [--bucket URL] TENANT/CELL
//! cladefsctl forget-tenant-keys TENANT
//! cladefsctl shred-tenant [--bucket URL] TENANT
//! cladefsctl kms reload
//! cladefsctl decommission-host [--none-ok] INCARNATION
//! cladefsctl ephemeral-hosts
//! cladefsctl mount-disk TENANT/CELL VERSION
//! cladefsctl unmount-disk [--force] TENANT/CELL VERSION
//! cladefsctl serve-9p [--ro] [--listen ADDR] TENANT/CELL [VERSION]
//! cladefsctl stop-9p [--force] TENANT/CELL [VERSION]
//! cladefsctl list-9p [--json]
//! cladefsctl mount-9p [--ro] [--tls-dir DIR] [--server-name NAME] ADDR MOUNTPOINT
//! cladefsctl serve-nfs [--ro] [--listen ADDR] TENANT/CELL [VERSION]
//! cladefsctl stop-nfs [--force] TENANT/CELL [VERSION]
//! cladefsctl list-nfs [--json]
//! cladefsctl mount-nfs [--ro] [--vers 4|4.0|4.1|4.2] [--tls-dir DIR] [--server-name NAME] ADDR MOUNTPOINT
//! cladefsctl mounted-disks
//!
//! # Without the daemon: bucket administration.
//! cladefsctl shred-cell TENANT/CELL       # with CLADEFSD_BUCKET, as with --bucket
//! cladefsctl shred-tenant TENANT          # with CLADEFSD_BUCKET, as with --bucket
//!
//! # With or without it: on buckets themselves.
//! cladefsctl set-peers --bucket URL [ADDRESS...]
//! cladefsctl shred-cell --bucket URL TENANT/CELL
//! cladefsctl shred-tenant --bucket URL TENANT
//! cladefsctl format-bucket URL [DETAILS]
//! cladefsctl add-bucket ROOT URL [DETAILS]
//! cladefsctl buckets URL
//! cladefsctl formats URL
//! cladefsctl ratchet URL [--storage N] [--fxfs N]
//!
//! cladefsctl --version
//! ```
//!
//! Any command may be preceded by `--config PATH` (`-c PATH`, or `CLADEFS_CONFIG` set to PATH), a
//! TOML file whose settings apply as the environment's would, its daemon's control socket among
//! them, and by `--timeout SECONDS` (or `CLADEFSCTL_TIMEOUT` set to SECONDS),
//! which bounds connecting to the daemon and its call as a deadline (board 8585): one that takes
//! longer fails with `ETIMEDOUT`, the daemon going on with it, which may still complete it, as it
//! completes every call whether or not its caller waits. No command has one unless given, `sync`,
//! `import` and `fork` taking minutes, others as long as their cells or VMs take. It bounds the
//! control API's calls alone: not what cladefsctl does without the daemon.
//!
//! With `CLADEFSD_GRPC` naming the control socket of the extent daemon (TASK-43.5), commands go
//! through its control API (`cladefs::cladefsd::control`) and act on cells as the daemon serves
//! them: on a cell a VM has open, live, or not at all (`EBUSY`). Without `CLADEFSD_GRPC` (board
//! 11705, hotbed question 542), only bucket administration runs (`format-bucket`, `add-bucket`,
//! `buckets`, and keyless `shred-tenant`/`shred-cell`/`set-peers`). Every command on a cell
//! (`create`, `take`, `import`, `import-memory`, `stat`, `fork`, ...) requires `CLADEFSD_GRPC`: a
//! host's one daemon owns its cells, which nothing else opens (the user, 2026-11-26, board 14305).
//!
//! Below, "the cell at DIR" is the cell a command names, TENANT/CELL, the daemon placing a new
//! cell's directory itself, of the default tenant's unless `--tenant` names another.
//!
//! `create` makes an empty cell at DIR, of CAPACITY bytes, of a new cell, a new cell's of the
//! default tenant's (doc-20), its ID its bucket's to give (TASK-364), and prints the cell. `take`
//! makes an empty cell at DIR, of CAPACITY bytes, of CELL (`TENANT/CELL`, each in base 32, its
//! cell's, TASK-364), which its bucket has (`ENOENT` otherwise): once cladefsd opens it, with
//! `CLADEFSD_BUCKET` naming the cell's bucket, it takes what the cell holds there, whose data it
//! fetches as it is read; placed at TOKEN, if given, as `place` places it. A version, a VM
//! snapshot's or another, it reads, taking no head, as any number of hosts do at once. `place`
//! places the cell at DIR at the placement whose fencing token, its boot ID, is TOKEN (TASK-39.7):
//! its writer takes its cell in object storage with that token from then on, which a later
//! placement's exceeds, so that a placement cut off takes no cell back from the one after it
//! (`ESTALE`), and its commits fail once a later one takes it. `sync` returns once every commit of
//! the cell at DIR is durable and in object
//! storage, as before a clean stop: through the daemon, a cell a VM has open as of then. `import`
//! makes a disk cell at DIR, of CAPACITY bytes, holding a filesystem (XFS, ext4, or raw image) of
//! the container image IMAGE
//! (TASK-39.5), a base for VMs to boot forks of: IMAGE is an OCI image layout, as `skopeo copy`
//! makes, or `docker save` (whose tarball is one, once extracted), holding the image REF names, or
//! its only image; or a tar archive of one layer, gzipped or not, as `docker export` makes. Files
//! keep their owners, permissions, times and extended attributes; see `cladefs::import`. `fork`
//! copies the cell it names (SRC without the daemon) to a new cell (at DST without it; of the
//! tenant `--tenant` names through it, the cell's own otherwise), which it prints: through the
//! daemon, live, if a VM has the cell open, once nothing is open on it, as with the guest's
//! filesystem frozen (fsfreeze), and refused otherwise (TASK-39.3). The new cell is a fork of the
//! cell's in its bucket, made once its commits are uploaded, holding its extents without uploading
//! them again; the fork is a cell of its own, which reads them there (TASK-165.7). `version` makes
//! a version of the cell of the cell at DIR, once nothing is open on it: one commit here, uploaded
//! behind, which it prints the ID of, in hexadecimal. `fork-version`, through the daemon alone,
//! forks the version VERSION of the cell TENANT/CELL to a new cell, which it prints, of the tenant
//! `--tenant` names, the cell's own otherwise, ephemeral with `--ephemeral`, on any host, as many
//! hosts at once as wanted, the version uploaded first. `versions` lists
//! the cell's versions, `drop-versions` drops some, what forks of them inherited staying until they
//! go. `share` shares a version (TASK-395.7): it forks into cells of other tenants' than its own,
//! as a base image many tenants fork, which a version not shared refuses (`EACCES`); `unshare`
//! stops such forks, those made living on. The cell's head says it, for every host. `delete`
//! deletes a cell, a fork or not: its cell in its bucket, its forks' living on, and its directory
//! (TASK-39.4). `drop` deletes the cell at DIR as `delete` does, this host's copy of it, its cell
//! staying in the bucket (TASK-154): what `take` made, once this host is done with it. `resize`
//! sets the cell's capacity, the size of the disk its guest sees, to CAPACITY bytes: through the
//! daemon, a cell its VM has open grows at once, the guest seeing the new size while mounted, and
//! shrinks if the guest's filesystem agrees, no lower than what it holds; otherwise, it grows, and
//! does not shrink. `public` makes the cell at DIR a public base, whose pages every tenant's forks
//! of it share (TASK-43). `stat` prints what the cell at DIR is and holds, one `name value` a line:
//! its cell (base 32), capacity, used and available bytes, and of those used, its own (its cell
//! wrote them) and inherited (from the cells it was forked from), what billing it alone charges it
//! and what it shares (TASK-49); how many extents it holds, own and inherited (`own_extents`,
//! `inherited_extents`), which what an open cell takes of the daemon's memory grows with
//! (TASK-443.2, TASK-454); whether it is public, and, through the daemon, open. A cell no VM has
//! open, it opens, locally or through the daemon, as a VM's would, to say: time, and memory till it
//! is done, as its extents. `--version` prints the commit it was built of (`cladefs::BUILD_COMMIT`,
//! TASK-111.7).
//!
//! cladefs: on Linux, it logs on standard error what is as grave as a warning.
//!
//! `stats`, through the daemon alone, prints what the daemon, its VM processes and their guests
//! counted, as of one moment, each with the commit it was built of (the control API's
//! `GetStats`, TASK-111.4): with `--json`, as one JSON object, of `taken_unix_ns`, `cladefsd`
//! (`build`, `counters`, `gauges`, and `incarnation`, its ephemeral cells' directory's, in base
//! 32, null if it keeps none) and `vms`, each VM process's `connection`, `cell` (base 32),
//! `path`, `vmm` (`build`, `counters`, `gauges`), `window`, `answered`, `answer_ns` and
//! `guest` (`build`, `counters`, `histograms`), null where it has none; otherwise as lines of a
//! path through that object and a value, `vms.0.guest.counters.seals 12`. Counters only grow: a
//! measurement is the difference of two. `--wait` waits for the VM processes' answers SECONDS at
//! most (2 unless given, 60 at most); `--leave-out` leaves the guests' histograms out, or their
//! stats, or the VM processes, the daemon's own stats alone, as a host of many VMs needs once its
//! stats are past the most the daemon answers (board 8581).
//!
//! The commands below, through the daemon alone too, are the control API's calls of the same
//! names (board 8585), for operators and scripts; each prints what its call answers, as `stats`
//! does, one `name value` a line, or with `--json` where it takes it, one JSON object; those that
//! answer nothing print nothing. TENANT is in base 32; `--tenant` names one, its absence every
//! tenant, or, for `shrink-memory`, the daemon's memory whole. `cells` lists the cells VM processes
//! have open (`ListCells`), each's `path` and what `StatCell` says of it, by path, under `cells`
//! (`cells.0.path`). `counters` prints the daemon's counters since it started (`GetCounters`),
//! with its bucket's under `object_storage`. `disks` lists the host's managed disks and their
//! governance (`ListDisks`); `set-disk` changes disk ID's, at least one flag given
//! (`SetDiskGovernance`). `set-peers` has the hosts sharing the daemon's bucket be those at the
//! ADDRESSes, each `HOST:PORT`, none without any (`SetPeers`); with `--bucket URL`, with or without
//! the daemon, it publishes them to the bucket at URL instead, for every daemon on it to take, and
//! prints `generation N`, the peer list's new generation. `migrate-ephemeral` begins the live
//! migration of the ephemeral cell TENANT/CELL to the daemon whose peer address is PEER, and prints
//! `migration ID` (`MigrateEphemeralCell`); `hand-over-ephemeral` hands the ephemeral cell over to
//! its migration's target (`HandOverEphemeralCell`); `wait-ephemeral-hand-over` waits on the target
//! daemon until an incoming ephemeral hand-over of TENANT/CELL is accepted or fails
//! (`WaitEphemeralHandOver`); `abort-ephemeral-migration` ends its migration, the cell then free to
//! migrate again (`AbortEphemeralMigration`). Bucket-backed cells move
//! through the bucket instead (`sync`, `take`/`place`, `drop`). `memory-limit` limits the memory the daemon holds extents' pages in
//! to BYTES, or lifts the limit with `none` (`SetMemoryLimit`); `memory-weight` weighs a tenant's
//! memory against the others' (`SetMemoryWeight`); `in-flight` sets the bytes in flight a tenant's
//! connections share, or the default with `default` (`SetTenantInFlight`); `shrink-memory` evicts
//! pages down to TARGET bytes, and prints `bytes`, what is held then (`ShrinkMemory`).
//! `disk-limit`, `disk-weight` and `tenant-disk` are the disk's (`SetDiskLimit`, `SetDiskWeight`,
//! `GetTenantDisk`): `tenant-disk` prints `bytes`, `limit_bytes` (null without one) and
//! `reserved_bytes`.
//!
//! `grant` and `revoke`, through the daemon alone, are the control API's `Grant` and `Revoke`
//! (TASK-43.4), for tests and operators (TASK-71): `grant` gives the tenant TENANT, its ID in the
//! bucket, in base 32 and not 0, the default tenant's (TASK-364), a VM socket of its own,
//! `TENANT.sock`, its VM processes naming cells in the tenant's directory alone, of its own cells,
//! the socket given to the user UID and the group GID if named, the daemon's own otherwise, and
//! prints its path; granting a tenant again prints it again. `revoke` takes the tenant TENANT's socket away (base 32): its VM processes
//! connected keep their cells, and no more connect.
//!
//! `shred-cell` and `forget-tenant-keys`, through the daemon alone, are the control API's
//! `ShredCell` and `ForgetTenantKeys` (TASK-411.7, backlog doc-16, Shredding). `shred-cell` shreds
//! the cell TENANT/CELL (each in base 32): takes its wrapped KEKs out of its object in the daemon's
//! bucket, so that its keys unwrap no more, and has the daemon forget what it holds of them,
//! halting its cells open there (`EACCES`); run it against every host's daemon, the first
//! shredding, each forgetting. A bucket that keeps object versions keeps the KEKs in the cell
//! object's older versions until a lifecycle rule expires them. `forget-tenant-keys` has the daemon
//! forget the keys of the tenant TENANT (base 32), once its KEK is destroyed, or revoked, in the
//! KMS: its cells there are halted, their pages leave the cache, its fetchers' and KMS's keys of it
//! go. `shred-tenant`, through the daemon alone too, is the control API's `ShredTenant`
//! (TASK-411.27, doc-16 The bucket KMS): under the bucket KMS (a master key, no `CLADEFS_KMS`), it
//! replaces the tenant TENANT's (base 32) KEK object in the daemon's bucket by a tombstone, so that
//! no key its KEK wrapped unwraps anywhere and none is made it again, and has the daemon forget its
//! keys; run it against every host's daemon, the first shredding, each forgetting, and printing
//! `shredded_now 1` or `0`. A bucket that keeps object versions keeps the KEK in the object's older
//! versions until a lifecycle rule expires them. A daemon of another KMS refuses it: destroy the
//! tenant's KEK there, then `forget-tenant-keys`. Each prints what the daemon forgot, one `name
//! value` a line. With `--bucket URL`, or without the daemon with `CLADEFSD_BUCKET` naming the
//! bucket, `shred-cell` and `shred-tenant` shred in the bucket at URL themselves, no daemon
//! forgetting, and print `keks_removed N` and `shredded_now 1` or `0`.
//!
//! `kms reload`, through the daemon alone, is the control API's `ReloadKms` (board 8487, doc-16
//! What reloads): the daemon reads its KMS's key overrides file (`keys=FILE`) and its master keys
//! (`CLADEFS_MASTER_KEY_FILE`) again, applying them whole or refusing, changing nothing, naming
//! the file and line of what is not one, or the tenant or master key in use a change would lose.
//! Run it against every host's daemon. It prints `renamed TENANT` for each tenant whose KEK's name
//! changed, then `master_key_added BUCKET ID` and `master_key_removed BUCKET ID` for each master key
//! of a bucket KMS, one a line.
//!
//! `decommission-host` and `ephemeral-hosts`, through the daemon alone, are the control API's
//! `DecommissionHost` and `ListEphemeralHosts` (doc-25, boards 8517, 8519, 8521).
//! `decommission-host` decommissions the host of incarnation INCARNATION (base 32, as the daemon's
//! log, `stats` and `ephemeral-hosts` print it), gone for good, its disk lost: no host of it forks
//! an ephemeral cell, or starts, from then on, and the references of its ephemeral cells, in
//! every bucket, are retired, so that the collector reclaims what they kept. It calls again while
//! the daemon says it left some, and prints `retired N`; having retired none, it says
//! `retired 0: no references of that incarnation` and fails, a wrong INCARNATION the likely cause,
//! unless `--none-ok`. The daemon refuses its own incarnation (`EINVAL`). `ephemeral-hosts` prints
//! every incarnation whose ephemeral cells have references in the buckets, or that was
//! decommissioned, a line each, `INCARNATION REFERENCES`, then `decommissioned` after one that
//! was: a lost host's incarnation, found without its disk or its log.
//!
//! `format-bucket`, `add-bucket` and `buckets` act on buckets themselves, with or without the
//! daemon (TASK-633.9, backlog doc-23). A bucket's number is in the high bits of every cell ID it
//! gives, so that no two buckets give one ID. `format-bucket` makes the bucket at URL, unless it
//! was formatted or added, the root of buckets of its own, number 1, and prints its number; a
//! bucket never formatted is made a root so by the first host that makes a cell in it. `add-bucket`
//! adds the bucket at URL, never formatted, to the buckets of the root bucket at ROOT: the next
//! number, which it prints, given by a conditional write of the root's record of every bucket,
//! which then goes to the root of every bucket. Refused if URL is a bucket already (`EEXIST`), or
//! ROOT is not the root (`EINVAL`). DETAILS, recorded of the bucket, are any of `--region REGION`,
//! `--endpoint URL`, `--kms URI` (its `CLADEFS_KMS`) and `--master-key-id ID` (under the bucket
//! KMS): never a key or a credential. Its provider and URL are recorded too. `buckets` prints the
//! record in the root of the bucket at URL: its version, then each bucket, a line each, its number
//! and its details, `name=value`.

// Every unsafe block says why it is sound, other threads included (TASK-444.4).
#![deny(clippy::undocumented_unsafe_blocks)]
// cladefs: its commands' futures, which hold the cells' (TASK-685.3), nest deeper than the default.
#![recursion_limit = "256"]

// cladefs: Linux release binaries of cladefsctl are static musl builds only (with mimalloc).
#[cfg(all(target_os = "linux", not(target_env = "musl"), not(debug_assertions)))]
compile_error!(
    "Linux release builds of cladefsctl must target musl (use scripts/build-musl.sh or \
     --target <arch>-unknown-linux-musl)"
);

// cladefs: musl's default mallocng allocator contends heavily under multi-threaded allocation;
// mimalloc uses lock-free per-thread heaps and detects OS page size at runtime.
#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(not(madsim))]
fn main() -> anyhow::Result<()> {
    cli::main()
}

#[cfg(madsim)]
fn main() {
    eprintln!("cladefsctl does not run under madsim");
    std::process::exit(2);
}

#[cfg(not(madsim))]
mod cli {
    use anyhow::{Context as _, bail};
    use std::path::{Path, PathBuf};

    /// The ID `given` writes, in base 32 (`base32_id`): `what`, as a refusal names it.
    fn id(what: &str, given: &str) -> anyhow::Result<u64> {
        base32_id::parse(given).with_context(|| format!("{what} must be in base 32"))
    }

    /// cladefs: a host's incarnation, in base 32, as the daemon's log, `stats` and `ephemeral-hosts`
    /// print it (board 8521, hotbed question 480).
    fn incarnation(given: &str) -> anyhow::Result<u64> {
        id("INCARNATION", given)
    }

    /// cladefs: what `ephemeral-hosts` prints of `hosts`: a line each, `INCARNATION REFERENCES`, in
    /// base 32 and decimal, then `decommissioned` after one that was (board 8521).
    fn ephemeral_hosts_lines(hosts: &[cladefs::cladefsd::control::proto::EphemeralHost]) -> String {
        let line = |host: &cladefs::cladefsd::control::proto::EphemeralHost| {
            let decommissioned = if host.decommissioned { " decommissioned" } else { "" };
            let incarnation = base32_id::Short(host.incarnation);
            format!("{incarnation} {}{decommissioned}\n", host.references)
        };
        hosts.iter().map(line).collect()
    }

    /// cladefs: the number `given` writes, in decimal: `what`, as a refusal names it.
    fn number(what: &str, given: &str) -> anyhow::Result<u64> {
        given.parse().with_context(|| format!("{what} must be a number"))
    }

    /// cladefs: the tenant `args` name, `--tenant TENANT` first, if they do, and the one word after
    /// (board 8585).
    fn of_tenant<'a>(args: &[&'a str]) -> anyhow::Result<(Option<u64>, &'a str)> {
        match *args {
            ["--tenant", tenant, word] => Ok((Some(id("TENANT", tenant)?), word)),
            [word] => Ok((None, word)),
            _ => bail!(usage()),
        }
    }

    /// cladefs: the bytes `given` writes, or none if it is `word` (board 8585).
    fn bytes_or(given: &str, word: &str) -> anyhow::Result<Option<u64>> {
        match given == word {
            true => Ok(None),
            false => number(&format!("BYTES (or {word})"), given).map(Some),
        }
    }

    /// cladefs: the `stats` command `args` say, the words after `stats` (TASK-111.4, board 8581).
    fn stats(args: &[&str]) -> anyhow::Result<Command> {
        let (mut json, mut wait, mut leave_out) = (false, None, [false; 3]);
        let mut rest = args;
        loop {
            rest = match *rest {
                [] => break,
                ["--json", ref rest @ ..] => {
                    json = true;
                    rest
                }
                ["--wait", given, ref rest @ ..] => {
                    wait = Some(seconds("--wait", given)?);
                    rest
                }
                ["--leave-out", what, ref rest @ ..] => {
                    let named =
                        ["histograms", "guests", "vms"].iter().position(|&named| named == what);
                    let Some(left_out) = named else { bail!(usage()) };
                    leave_out[left_out] = true;
                    rest
                }
                _ => bail!(usage()),
            };
        }
        Ok(Command::Stats { json, wait, leave_out })
    }

    /// cladefs: the time `given` writes, a positive number of seconds: `what`, as a refusal names it
    /// (board 8585).
    fn seconds(what: &str, given: &str) -> anyhow::Result<std::time::Duration> {
        // Not a number, or not one a time is: refused below.
        let seconds = given.parse::<f64>().ok().filter(|seconds| *seconds > 0.0);
        // Past what a time holds: refused below.
        let duration =
            seconds.and_then(|seconds| std::time::Duration::try_from_secs_f64(seconds).ok());
        duration.with_context(|| format!("{what} must be a positive number of seconds: {given:?}"))
    }

    /// A version's ID, in hexadecimal, as `version` prints it.
    fn version(id: &str) -> anyhow::Result<u64> {
        u64::from_str_radix(id, 16).map_err(|_| anyhow::anyhow!("bad version {id:?}: hexadecimal"))
    }

    /// Prints `versions`, one a line: its ID, in hexadecimal, and whether it is uploaded and shared.
    fn print_versions(versions: &[cladefs::VersionInfo]) {
        for cladefs::VersionInfo { id, uploaded, shared } in versions {
            let uploaded = if *uploaded { "uploaded" } else { "local" };
            let shared = if *shared { " shared" } else { "" };
            println!("{id:x} {uploaded}{shared}");
        }
    }

    /// Parses a `TENANT/CELL` identifier in Crockford base 32.
    fn parse_cell(given: &str) -> anyhow::Result<cladefs::CellId> {
        given.parse().map_err(anyhow::Error::msg).context("CELL must be TENANT/CELL in base 32")
    }

    /// Parses a `ByteSize` value or `"none"` (to clear a cap/budget).
    fn byte_size_or_none(what: &str, given: &str) -> anyhow::Result<Option<u64>> {
        if given == "none" {
            return Ok(None);
        }
        given
            .parse::<cladefs::config::ByteSize>()
            .map(|b| Some(b.bytes()))
            .map_err(|err| anyhow::anyhow!("{what}: {err}"))
    }

    /// Parses a headroom spec (`"10%"`, `"8GiB"`, `"1073741824"`, or `"none"`).
    #[derive(Clone, Copy)]
    enum HeadroomArg {
        Clear,
        Bytes(u64),
        Percent(u32),
    }

    fn parse_headroom_arg(given: &str) -> anyhow::Result<HeadroomArg> {
        if given == "none" {
            return Ok(HeadroomArg::Clear);
        }
        if let Some(pct) = given.strip_suffix('%') {
            let pct: u32 = pct
                .trim()
                .parse()
                .with_context(|| format!("--headroom percentage invalid: {given:?}"))?;
            if pct >= 100 {
                bail!("--headroom percentage must be 0..100, got {pct}%");
            }
            return Ok(HeadroomArg::Percent(pct));
        }
        let bytes: cladefs::config::ByteSize =
            given.parse().map_err(|err| anyhow::anyhow!("--headroom: {err}"))?;
        Ok(HeadroomArg::Bytes(bytes.bytes()))
    }

    /// Parses a `set-disk` subcommand's flags (`--cap`, `--cache-cap`, `--headroom`,
    /// `--dirty-budget`, `--placement`).
    fn parse_set_disk(id: &str, args: &[&str]) -> anyhow::Result<Command> {
        let mut cap: Option<Option<u64>> = None;
        let mut cache_cap: Option<Option<u64>> = None;
        let mut headroom: Option<HeadroomArg> = None;
        let mut dirty_budget: Option<Option<u64>> = None;
        let mut placement: Option<String> = None;
        let mut rest = args;
        while !rest.is_empty() {
            rest = match *rest {
                ["--cap", val, ref tail @ ..] => {
                    cap = Some(byte_size_or_none("--cap", val)?);
                    tail
                }
                ["--cache-cap", val, ref tail @ ..] => {
                    cache_cap = Some(byte_size_or_none("--cache-cap", val)?);
                    tail
                }
                ["--headroom", val, ref tail @ ..] => {
                    headroom = Some(parse_headroom_arg(val)?);
                    tail
                }
                ["--dirty-budget", val, ref tail @ ..] => {
                    dirty_budget = Some(byte_size_or_none("--dirty-budget", val)?);
                    tail
                }
                ["--placement", val, ref tail @ ..] => {
                    if !matches!(val, "read_write" | "drain" | "read_only") {
                        bail!("--placement must be read_write, drain, or read_only (got {val:?})");
                    }
                    placement = Some(val.to_owned());
                    tail
                }
                _ => bail!(usage()),
            };
        }
        Ok(Command::SetDisk {
            id: id.to_owned(),
            cap,
            cache_cap,
            headroom,
            dirty_budget,
            placement,
        })
    }

    fn usage() -> anyhow::Error {
        anyhow::anyhow!(
            "usage (daemon via --config PATH / CLADEFSD_GRPC): \
         cladefsctl create [--tenant TENANT] [--kind disk|sqlite|memory] CAPACITY | \
         cladefsctl take [--kind disk|sqlite|memory] CAPACITY TENANT/CELL [TOKEN] | \
         cladefsctl place TENANT/CELL TOKEN | \
         cladefsctl sync TENANT/CELL | \
         cladefsctl import [--fs xfs|ext4|raw] [--version] [--ephemeral] [--tenant TENANT] CAPACITY IMAGE [REF] | \
         cladefsctl import-memory [--version] [--tenant TENANT] FILE | \
         cladefsctl fork [--tenant TENANT] TENANT/CELL | \
         cladefsctl fork-version [--ephemeral] [--tenant TENANT] TENANT/CELL VERSION | \
         cladefsctl version TENANT/CELL | cladefsctl versions TENANT/CELL | \
         cladefsctl drop-versions TENANT/CELL VERSION... | \
         cladefsctl share TENANT/CELL VERSION | cladefsctl unshare TENANT/CELL VERSION | \
         cladefsctl delete TENANT/CELL | cladefsctl drop TENANT/CELL | \
         cladefsctl resize TENANT/CELL CAPACITY | \
         cladefsctl public TENANT/CELL | \
         cladefsctl stat TENANT/CELL | \
         cladefsctl stats [--json] [--wait SECONDS] [--leave-out histograms|guests|vms]... | \
         cladefsctl cells [--json] | cladefsctl counters [--json] | \
         cladefsctl disks [--json] | \
         cladefsctl set-disk ID [--cap BYTES|none] [--cache-cap BYTES|none] \
         [--headroom SPEC|none] [--dirty-budget BYTES|none] \
         [--placement read_write|drain|read_only] | \
         cladefsctl set-peers [--bucket URL] [ADDRESS...] | \
         cladefsctl migrate-ephemeral TENANT/CELL PEER | \
         cladefsctl hand-over-ephemeral TENANT/CELL | \
         cladefsctl wait-ephemeral-hand-over [--migration ID] TENANT/CELL | \
         cladefsctl abort-ephemeral-migration TENANT/CELL | \
         cladefsctl prepare-promote-ephemeral [--token TOKEN] TENANT/CELL | \
         cladefsctl promote-ephemeral [--token TOKEN] TENANT/CELL | \
         cladefsctl abort-promote-ephemeral TENANT/CELL | \
         cladefsctl memory-limit [--tenant TENANT] BYTES|none | \
         cladefsctl memory-weight TENANT WEIGHT | \
         cladefsctl in-flight [--tenant TENANT] BYTES|default | \
         cladefsctl shrink-memory [--tenant TENANT] TARGET | \
         cladefsctl disk-limit [--tenant TENANT] BYTES|none | cladefsctl disk-weight TENANT WEIGHT | \
         cladefsctl tenant-disk [--tenant TENANT] [--json] | \
         cladefsctl grant TENANT [UID [GID]] | \
         cladefsctl revoke TENANT | cladefsctl shred-cell [--bucket URL] TENANT/CELL | \
         cladefsctl forget-tenant-keys TENANT | cladefsctl shred-tenant [--bucket URL] TENANT | \
         cladefsctl kms reload | \
         cladefsctl decommission-host [--none-ok] INCARNATION | cladefsctl ephemeral-hosts | \
         cladefsctl mount-disk TENANT/CELL VERSION | \
         cladefsctl unmount-disk [--force] TENANT/CELL VERSION | cladefsctl mounted-disks | \
         cladefsctl serve-9p [--ro] [--listen ADDR] TENANT/CELL [VERSION] | \
         cladefsctl stop-9p [--force] TENANT/CELL [VERSION] | cladefsctl list-9p [--json] | \
         cladefsctl mount-9p [--ro] [--tls-dir DIR] [--server-name NAME] ADDR MOUNTPOINT | \
         cladefsctl serve-nfs [--ro] [--listen ADDR] TENANT/CELL [VERSION] | \
         cladefsctl stop-nfs [--force] TENANT/CELL [VERSION] | cladefsctl list-nfs [--json] | \
         cladefsctl mount-nfs [--ro] [--vers 4|4.0|4.1|4.2] [--tls-dir DIR] [--server-name NAME] ADDR MOUNTPOINT | \
         cladefsctl format-bucket URL [DETAILS] | cladefsctl add-bucket ROOT URL [DETAILS] | \
         cladefsctl buckets URL | cladefsctl formats URL | \
         cladefsctl ratchet URL [--storage N] [--fxfs N] | cladefsctl --version; \
         without CLADEFSD_GRPC, bucket administration alone; \
         global flags: [--config PATH] [--timeout SECONDS]"
        )
    }

    /// cladefs: what a daemon forgot of a tenant's or a cell's keys, one `name value` a line
    /// (TASK-411.7).
    fn forgotten_lines(forgotten: &cladefs::cladefsd::control::proto::Forgotten) -> String {
        let cladefs::cladefsd::control::proto::Forgotten { stores, rings, kept, extents, bytes } =
            forgotten;
        format!(
            "stores_halted {stores}\nrings_forgotten {rings}\nkept_dropped {kept}\n\
         extents_evicted {extents}\nbytes_evicted {bytes}\n"
        )
    }

    /// cladefs: what a reload of the daemon's KMS changed, one `name values` a line, tenants in base 32
    /// (board 8487).
    fn reloaded_lines(reloaded: &cladefs::cladefsd::control::proto::ReloadKmsResponse) -> String {
        let renamed = (reloaded.renamed.iter())
            .map(|&tenant| format!("renamed {}\n", base32_id::Short(tenant)));
        let keys = reloaded.master_keys.iter().flat_map(|keys| {
            let added =
                keys.added.iter().map(|id| format!("master_key_added {} {id}\n", keys.bucket));
            let removed =
                keys.removed.iter().map(|id| format!("master_key_removed {} {id}\n", keys.bucket));
            added.chain(removed)
        });
        renamed.chain(keys).collect()
    }

    /// What cladefsctl was asked to do. cladefs: what only the daemon does is read by `through`
    /// alone.
    enum Command {
        /// cladefs: a new cell, its ID its bucket's to give (TASK-364, hotbed question 547).
        Create {
            tenant: u64,
            capacity: u64,
            kind: cladefs::cladefsd::control::proto::CellKind,
        },
        Take {
            capacity: u64,
            cell: cladefs::CellId,
            token: Option<u64>,
            kind: cladefs::cladefsd::control::proto::CellKind,
        },
        Place {
            target: cladefs::CellId,
            token: u64,
        },
        Sync {
            target: cladefs::CellId,
        },
        Import {
            tenant: u64,
            capacity: u64,
            image: PathBuf,
            reference: Option<String>,
            filesystem: cladefs::cladefsd::control::proto::ImportFilesystem,
            make_version: bool,
            ephemeral: bool,
        },
        /// cladefs: a new memory cell holding a snapshot memory file (board 11222).
        ImportMemory {
            tenant: u64,
            file: PathBuf,
            make_version: bool,
        },
        Fork {
            src: cladefs::CellId,
            target_tenant: Option<u64>,
        },
        /// cladefs: a version made (doc-20).
        Version {
            target: cladefs::CellId,
        },
        Versions {
            target: cladefs::CellId,
        },
        DropVersions {
            target: cladefs::CellId,
            versions: Vec<u64>,
        },
        /// cladefs: a version shared, or no longer (TASK-395.7).
        Share {
            target: cladefs::CellId,
            version: u64,
            shared: bool,
        },
        /// cladefs: a version forked, on any host.
        ForkVersion {
            from: cladefs::CellVersion,
            ephemeral: bool,
            target_tenant: Option<u64>,
        },
        Delete {
            target: cladefs::CellId,
        },
        Drop {
            target: cladefs::CellId,
        },
        Resize {
            target: cladefs::CellId,
            capacity: u64,
        },
        Public {
            target: cladefs::CellId,
        },
        Stat {
            target: cladefs::CellId,
        },
        /// cladefs: the stats of the daemon, its VM processes and their guests, as JSON if `json`
        /// (TASK-111.4), the VM processes' answers waited for `wait` at most, the daemon's default
        /// without, and what `leave_out` says left out: the guests' histograms, their stats, the VM
        /// processes (board 8581).
        Stats {
            json: bool,
            wait: Option<std::time::Duration>,
            leave_out: [bool; 3],
        },
        /// cladefs: the cells VM processes have open, and what each is and holds (board 8585).
        Cells {
            json: bool,
        },
        /// cladefs: the daemon's counters (board 8585).
        Counters {
            json: bool,
        },
        /// cladefs: all managed host disks and their live governance state (hotbed question 547).
        Disks {
            json: bool,
        },
        /// cladefs: live runtime governance update for one managed disk (hotbed question 547).
        SetDisk {
            id: String,
            cap: Option<Option<u64>>,
            cache_cap: Option<Option<u64>>,
            headroom: Option<HeadroomArg>,
            dirty_budget: Option<Option<u64>>,
            placement: Option<String>,
        },
        /// cladefs: the hosts sharing the daemon's bucket (board 8585), or published cluster-wide
        /// to `events` when `bucket` is given.
        SetPeers {
            bucket: Option<String>,
            addresses: Vec<String>,
        },
        /// cladefs: an ephemeral cell's live migration begun, to `peer` (board 8585, hotbed
        /// question 547).
        Migrate {
            cell: cladefs::CellId,
            peer: String,
        },
        /// cladefs: an ephemeral cell migrating handed over to its target (board 8585).
        HandOver {
            cell: cladefs::CellId,
        },
        /// cladefs: waits on the target daemon until an incoming hand-over of `cell` is accepted
        /// or fails (`WaitHandOver`).
        WaitHandOver {
            cell: cladefs::CellId,
            migration: u64,
        },
        /// cladefs: a cell's migration ended (board 8577).
        AbortMigration {
            cell: cladefs::CellId,
        },
        /// cladefs: begins background pre-copy promotion of an ephemeral disk cell into its home
        /// bucket (board 14975).
        PreparePromote {
            cell: cladefs::CellId,
            token: u64,
        },
        /// cladefs: promotes a quiesced ephemeral disk cell into its home bucket (board 14975).
        Promote {
            cell: cladefs::CellId,
            token: u64,
        },
        /// cladefs: cancels an in-progress pre-copy promotion of an ephemeral disk cell
        /// (board 14975).
        AbortPromote {
            cell: cladefs::CellId,
        },
        /// cladefs: a tenant's memory limited, or every tenant's without one, or lifted without
        /// `bytes` (board 8585).
        MemoryLimit {
            tenant: Option<u64>,
            bytes: Option<u64>,
        },
        /// cladefs: a tenant's memory weighed against the others' (board 8585).
        MemoryWeight {
            tenant: u64,
            weight: u64,
        },
        /// cladefs: the bytes in flight a tenant's connections share, or every tenant's without one,
        /// the default without `bytes` (board 8585).
        InFlight {
            tenant: Option<u64>,
            bytes: Option<u64>,
        },
        /// cladefs: a tenant's pages evicted, or the daemon's without one, down to `target` bytes
        /// (board 8585).
        ShrinkMemory {
            tenant: Option<u64>,
            target: u64,
        },
        /// cladefs: a tenant's disk limited, or every tenant's without one, or lifted without `bytes`
        /// (board 8585).
        DiskLimit {
            tenant: Option<u64>,
            bytes: Option<u64>,
        },
        /// cladefs: a tenant's disk weighed against the others' (board 8585).
        DiskWeight {
            tenant: u64,
            weight: u64,
        },
        /// cladefs: what a tenant's disk takes, or every tenant's without one (board 8585).
        TenantDisk {
            tenant: Option<u64>,
            json: bool,
        },
        /// cladefs: a tenant, of the ID `tenant` in the bucket (TASK-364), granted a VM socket of its
        /// own across all managed JBOD disks, given to `uid` and `gid` if named (hotbed question
        /// 547).
        Grant {
            tenant: u64,
            uid: Option<u32>,
            gid: Option<u32>,
        },
        /// cladefs: a tenant's grant revoked (TASK-71).
        Revoke {
            tenant: u64,
        },
        /// cladefs: a cell shredded (TASK-411.7), through the daemon or directly against `bucket`.
        ShredCell {
            bucket: Option<String>,
            cell: cladefs::CellId,
        },
        /// cladefs: a tenant's keys forgotten, its KEK revoked or destroyed (TASK-411.7).
        ForgetTenantKeys {
            tenant: u64,
        },
        /// cladefs: a tenant shredded under the bucket KMS (TASK-411.27), through the daemon or
        /// keylessly against `bucket`.
        ShredTenant {
            bucket: Option<String>,
            tenant: u64,
        },
        /// cladefs: the daemon's KMS configuration reloaded (board 8487).
        KmsReload,
        /// cladefs: a host of incarnation `incarnation` decommissioned, retiring none refused unless
        /// `none_ok` (boards 8519, 8521).
        DecommissionHost {
            incarnation: u64,
            none_ok: bool,
        },
        /// cladefs: the incarnations of hosts with ephemeral cells' references (board 8521).
        EphemeralHosts,
        /// cladefs: a version of a disk cell mounted on the host as a read-only block device
        /// (board 15893).
        MountDisk {
            target: cladefs::CellId,
            version: u64,
        },
        /// cladefs: a mounted disk detached, even while open if `force` (board 15893).
        UnmountDisk {
            target: cladefs::CellId,
            version: u64,
            force: bool,
        },
        /// cladefs: the mounted disks (board 15893).
        MountedDisks,
        /// cladefs: a disk cell or version exported remotely over 9P2000.L (board 16073).
        Serve9p {
            target: cladefs::CellId,
            version: u64,
            read_only: bool,
            listen_addr: String,
        },
        /// cladefs: a 9P2000.L export stopped, even while clients are connected if `force` (board
        /// 16073).
        Stop9p {
            target: cladefs::CellId,
            version: u64,
            force: bool,
        },
        /// cladefs: active 9P2000.L exports (board 16073).
        List9p {
            json: bool,
        },
        /// cladefs: mounts a remote 9P2000.L export on Linux (`trans=tcp`, or `trans=fd` with
        /// mTLS when `--tls-dir` is given; board 16073).
        Mount9p {
            addr: String,
            mountpoint: PathBuf,
            read_only: bool,
            tls_dir: Option<PathBuf>,
            server_name: Option<String>,
        },
        /// cladefs: a disk cell or version exported remotely over NFSv4 (board 16074).
        ServeNfs {
            target: cladefs::CellId,
            version: u64,
            read_only: bool,
            listen_addr: String,
        },
        /// cladefs: an NFSv4 export stopped, even while clients are connected if `force` (board
        /// 16074).
        StopNfs {
            target: cladefs::CellId,
            version: u64,
            force: bool,
        },
        /// cladefs: active NFSv4 exports (board 16074).
        ListNfs {
            json: bool,
        },
        /// cladefs: mounts a remote NFSv4 export on Linux (`mount -t nfs4`) or macOS
        /// (`mount_nfs -o vers=4`), optionally tunneling through a local loopback mTLS proxy when
        /// `--tls-dir` is given (board 16074).
        MountNfs {
            addr: String,
            mountpoint: PathBuf,
            read_only: bool,
            vers: Option<String>,
            tls_dir: Option<PathBuf>,
            server_name: Option<String>,
        },
        /// cladefs: a bucket formatted, a root of its own unless formatted or added (TASK-633.9).
        FormatBucket {
            url: String,
            details: bucket_cell::identity::Details,
        },
        /// cladefs: a bucket added to a root bucket's (TASK-633.9).
        AddBucket {
            root: String,
            url: String,
            details: bucket_cell::identity::Details,
        },
        /// cladefs: the record of every bucket in a bucket's root (TASK-633.9).
        Buckets {
            url: String,
        },
        /// cladefs: the storage-version ratchet gates in a bucket's root (doc-28).
        Formats {
            url: String,
        },
        /// cladefs: monotonically advance a bucket's storage-version ratchet (doc-28).
        Ratchet {
            url: String,
            storage: Option<u32>,
            removed_fxfs: Option<u32>,
        },
    }

    async fn connect_within<T>(
        timeout: Option<std::time::Duration>,
        socket: &Path,
        call: impl std::future::Future<Output = Result<T, tonic::transport::Error>>,
    ) -> anyhow::Result<T> {
        let what =
            format!("connecting to the extent daemon's control socket at {}", socket.display());
        within(timeout, &what, call).await?.context(what)
    }

    async fn within<T>(
        timeout: Option<std::time::Duration>,
        what: &str,
        call: impl std::future::Future<Output = T>,
    ) -> anyhow::Result<T> {
        match timeout {
        Some(timeout) => tokio::time::timeout(timeout, call).await.map_err(|_| {
            let said = format!(
                "no answer within {timeout:?}: the extent daemon may still complete the call, as it \
                 completes every call whether or not its caller waits"
            );
            anyhow::Error::new(cladefs::Errno::ETIMEDOUT).context(said).context(what.to_owned())
        }),
        None => Ok(call.await),
    }
    }

    async fn rpc<T>(
        timeout: Option<std::time::Duration>,
        what: impl Into<String>,
        call: impl std::future::Future<Output = Result<tonic::Response<T>, tonic::Status>>,
    ) -> anyhow::Result<T> {
        let what = what.into();
        // Keep the daemon's errno and the explanation it sent.
        let answered = within(timeout, &what, call).await?;
        Ok(answered
            .map_err(|status| cladefs::cladefsd::control::failed(what, status))?
            .into_inner())
    }

    fn name(path: &Path) -> Result<String, cladefs::Error> {
        path.to_str().map(str::to_owned).ok_or_else(|| cladefs::Errno::EINVAL.into())
    }

    fn whom(tenant: Option<u64>, none: &str) -> String {
        tenant.map_or_else(
            || none.to_owned(),
            |tenant| format!("tenant {}", base32_id::Short(tenant)),
        )
    }

    impl Command {
        fn parse(args: &[String]) -> anyhow::Result<Self> {
            let capacity = |capacity: &str| capacity.parse().context("CAPACITY must be a number");
            let token = |token: &str| token.parse().context("TOKEN must be a number");
            let id =
                |id: &str, what| id.parse().with_context(|| format!("{what} must be a number"));
            let tenant = |tenant: &str| self::id("TENANT", tenant);
            let target = parse_cell;
            let cell_kind = |name: &str| {
                use cladefs::cladefsd::control::proto::CellKind;
                match name {
                    "sqlite" => Ok(CellKind::Sqlite),
                    "memory" => Ok(CellKind::Memory),
                    "disk" => Ok(CellKind::Disk),
                    other => {
                        anyhow::bail!("unknown --kind {other:?} (expected disk, sqlite, or memory)")
                    }
                }
            };
            let words: Vec<&str> = args.iter().map(String::as_str).collect();
            Ok(match words[..] {
                ["take", ref rest @ ..] => {
                    let mut kind = cladefs::cladefsd::control::proto::CellKind::Disk;
                    let mut r = rest;
                    while let ["--kind", k, tail @ ..] = r {
                        kind = cell_kind(k)?;
                        r = tail;
                    }
                    match r {
                        [size, cell, tail @ ..] if tail.len() <= 1 => Self::Take {
                            capacity: capacity(size)?,
                            cell: parse_cell(cell)?,
                            token: tail.first().map(|rest| token(rest)).transpose()?,
                            kind,
                        },
                        _ => return Err(usage()),
                    }
                }
                ["create", ref rest @ ..] => {
                    let mut t = bucket_cell::layout::DEFAULT_TENANT;
                    let mut kind = cladefs::cladefsd::control::proto::CellKind::Disk;
                    let mut r = rest;
                    loop {
                        match r {
                            ["--tenant", v, tail @ ..] => {
                                t = tenant(v)?;
                                r = tail;
                            }
                            ["--kind", k, tail @ ..] => {
                                kind = cell_kind(k)?;
                                r = tail;
                            }
                            _ => break,
                        }
                    }
                    match r {
                        [size] => Self::Create { tenant: t, capacity: capacity(size)?, kind },
                        _ => return Err(usage()),
                    }
                }
                ["place", cell, given] => {
                    Self::Place { target: target(cell)?, token: token(given)? }
                }
                ["sync", cell] => Self::Sync { target: target(cell)? },
                ["import", ref rest @ ..] => {
                    use cladefs::cladefsd::control::proto::ImportFilesystem;
                    let mut t = bucket_cell::layout::DEFAULT_TENANT;
                    let mut filesystem = ImportFilesystem::Xfs;
                    let mut make_version = false;
                    let mut ephemeral = false;
                    let mut r = rest;
                    loop {
                        r = match *r {
                            ["--tenant", given, ref tail @ ..] => {
                                t = tenant(given)?;
                                tail
                            }
                            ["--fs", given, ref tail @ ..] => {
                                filesystem = match given {
                                    "ext4" => ImportFilesystem::Ext4,
                                    "xfs" => ImportFilesystem::Xfs,
                                    "raw" => ImportFilesystem::Raw,
                                    _ => {
                                        bail!("unknown --fs {given:?} (expected xfs, ext4, or raw)")
                                    }
                                };
                                tail
                            }
                            ["--version", ref tail @ ..] => {
                                make_version = true;
                                tail
                            }
                            ["--ephemeral", ref tail @ ..] => {
                                ephemeral = true;
                                tail
                            }
                            _ => break,
                        };
                    }
                    let (size, image, reference) = match *r {
                        [size, image] => (size, image, None),
                        [size, image, reference] => (size, image, Some(reference.to_string())),
                        _ => bail!(usage()),
                    };
                    Self::Import {
                        tenant: t,
                        capacity: capacity(size)?,
                        image: image.into(),
                        reference,
                        filesystem,
                        make_version,
                        ephemeral,
                    }
                }
                ["import-memory", ref rest @ ..] => {
                    let mut make_version = false;
                    let mut t = bucket_cell::layout::DEFAULT_TENANT;
                    let mut r = rest;
                    loop {
                        r = match *r {
                            ["--version", ref tail @ ..] => {
                                make_version = true;
                                tail
                            }
                            ["--tenant", given, ref tail @ ..] => {
                                t = tenant(given)?;
                                tail
                            }
                            _ => break,
                        };
                    }
                    let [file] = *r else { bail!(usage()) };
                    Self::ImportMemory { tenant: t, file: file.into(), make_version }
                }
                ["fork", "--tenant", t, src] => {
                    Self::Fork { src: parse_cell(src)?, target_tenant: Some(tenant(t)?) }
                }
                ["fork", src] => Self::Fork { src: parse_cell(src)?, target_tenant: None },
                ["version", cell] => Self::Version { target: target(cell)? },
                ["versions", cell] => Self::Versions { target: target(cell)? },
                ["drop-versions", cell, ref ids @ ..] if !ids.is_empty() => Self::DropVersions {
                    target: target(cell)?,
                    versions: ids.iter().map(|id| version(id)).collect::<anyhow::Result<_>>()?,
                },
                ["share", cell, id] => {
                    Self::Share { target: target(cell)?, version: version(id)?, shared: true }
                }
                ["unshare", cell, id] => {
                    Self::Share { target: target(cell)?, version: version(id)?, shared: false }
                }
                ["fork-version", ref rest @ ..] => {
                    let mut ephemeral = false;
                    let mut target_tenant = None;
                    let mut r = rest;
                    loop {
                        r = match *r {
                            ["--ephemeral", ref tail @ ..] => {
                                ephemeral = true;
                                tail
                            }
                            ["--tenant", given, ref tail @ ..] => {
                                target_tenant = Some(tenant(given)?);
                                tail
                            }
                            _ => break,
                        };
                    }
                    let [cell, id] = *r else { bail!(usage()) };
                    let cell = parse_cell(cell)?;
                    let from = cladefs::CellVersion {
                        tenant: cell.tenant,
                        cell: cell.id,
                        version: version(id)?,
                    };
                    Self::ForkVersion { from, ephemeral, target_tenant }
                }
                ["delete", cell] => Self::Delete { target: target(cell)? },
                ["drop", cell] => Self::Drop { target: target(cell)? },
                ["resize", cell, size] => {
                    Self::Resize { target: target(cell)?, capacity: capacity(size)? }
                }
                ["public", cell] => Self::Public { target: target(cell)? },
                ["stat", cell] => Self::Stat { target: target(cell)? },
                ["stats", ref rest @ ..] => stats(rest)?,
                ["cells"] => Self::Cells { json: false },
                ["cells", "--json"] => Self::Cells { json: true },
                ["counters"] => Self::Counters { json: false },
                ["counters", "--json"] => Self::Counters { json: true },
                ["disks"] => Self::Disks { json: false },
                ["disks", "--json"] => Self::Disks { json: true },
                ["set-disk", disk_id, ref rest @ ..] if !rest.is_empty() => {
                    parse_set_disk(disk_id, rest)?
                }
                ["set-peers", "--bucket", url, ref addresses @ ..] => Self::SetPeers {
                    bucket: Some((*url).to_owned()),
                    addresses: addresses.iter().map(|&address| address.into()).collect(),
                },
                ["set-peers", ref addresses @ ..] => Self::SetPeers {
                    bucket: None,
                    addresses: addresses.iter().map(|&address| address.into()).collect(),
                },
                ["migrate-ephemeral", cell, peer] => {
                    Self::Migrate { cell: parse_cell(cell)?, peer: peer.to_owned() }
                }
                ["hand-over-ephemeral", cell] => Self::HandOver { cell: parse_cell(cell)? },
                ["wait-ephemeral-hand-over", cell] => {
                    Self::WaitHandOver { cell: parse_cell(cell)?, migration: 0 }
                }
                ["wait-ephemeral-hand-over", "--migration", migration, cell] => {
                    Self::WaitHandOver {
                        cell: parse_cell(cell)?,
                        migration: number("MIGRATION", migration)?,
                    }
                }
                ["abort-ephemeral-migration", cell] => {
                    Self::AbortMigration { cell: parse_cell(cell)? }
                }
                ["prepare-promote-ephemeral", cell] => {
                    Self::PreparePromote { cell: parse_cell(cell)?, token: 0 }
                }
                ["prepare-promote-ephemeral", "--token", token, cell] => {
                    Self::PreparePromote { cell: parse_cell(cell)?, token: number("TOKEN", token)? }
                }
                ["promote-ephemeral", cell] => Self::Promote { cell: parse_cell(cell)?, token: 0 },
                ["promote-ephemeral", "--token", token, cell] => {
                    Self::Promote { cell: parse_cell(cell)?, token: number("TOKEN", token)? }
                }
                ["abort-promote-ephemeral", cell] => Self::AbortPromote { cell: parse_cell(cell)? },
                ["memory-limit", ref rest @ ..] => {
                    let (tenant, bytes) = of_tenant(rest)?;
                    Self::MemoryLimit { tenant, bytes: bytes_or(bytes, "none")? }
                }
                ["memory-weight", given, weight] => {
                    Self::MemoryWeight { tenant: tenant(given)?, weight: number("WEIGHT", weight)? }
                }
                ["in-flight", ref rest @ ..] => {
                    let (tenant, bytes) = of_tenant(rest)?;
                    Self::InFlight { tenant, bytes: bytes_or(bytes, "default")? }
                }
                ["shrink-memory", ref rest @ ..] => {
                    let (tenant, target) = of_tenant(rest)?;
                    Self::ShrinkMemory { tenant, target: number("TARGET", target)? }
                }
                ["disk-limit", ref rest @ ..] => {
                    let (tenant, bytes) = of_tenant(rest)?;
                    Self::DiskLimit { tenant, bytes: bytes_or(bytes, "none")? }
                }
                ["disk-weight", given, weight] => {
                    Self::DiskWeight { tenant: tenant(given)?, weight: number("WEIGHT", weight)? }
                }
                ["tenant-disk", ref rest @ ..] => {
                    let (json, rest) = match rest {
                        [rest @ .., "--json"] => (true, rest),
                        rest => (false, rest),
                    };
                    let tenant = match rest {
                        [] => None,
                        ["--tenant", given] => Some(tenant(given)?),
                        _ => bail!(usage()),
                    };
                    Self::TenantDisk { tenant, json }
                }
                ["grant", given, ref ids @ ..] if ids.len() <= 2 => Self::Grant {
                    tenant: tenant(given)?,
                    uid: ids.first().map(|uid| id(uid, "UID")).transpose()?,
                    gid: ids.get(1).map(|gid| id(gid, "GID")).transpose()?,
                },
                ["revoke", given] => Self::Revoke { tenant: tenant(given)? },
                ["shred-cell", "--bucket", url, cell] => {
                    let (tenant, id) = cell.split_once('/').context("CELL must be TENANT/CELL")?;
                    let cell = cladefs::CellId {
                        tenant: self::id("TENANT", tenant)?,
                        id: self::id("CELL", id)?,
                    };
                    Self::ShredCell { bucket: Some((*url).to_owned()), cell }
                }
                ["shred-cell", cell] => {
                    let (tenant, id) = cell.split_once('/').context("CELL must be TENANT/CELL")?;
                    let cell = cladefs::CellId {
                        tenant: self::id("TENANT", tenant)?,
                        id: self::id("CELL", id)?,
                    };
                    Self::ShredCell { bucket: None, cell }
                }
                ["forget-tenant-keys", given] => Self::ForgetTenantKeys { tenant: tenant(given)? },
                ["shred-tenant", "--bucket", url, given] => {
                    Self::ShredTenant { bucket: Some((*url).to_owned()), tenant: tenant(given)? }
                }
                ["shred-tenant", given] => {
                    Self::ShredTenant { bucket: None, tenant: tenant(given)? }
                }
                ["kms", "reload"] => Self::KmsReload,
                ["decommission-host", given] => {
                    Self::DecommissionHost { incarnation: incarnation(given)?, none_ok: false }
                }
                ["decommission-host", "--none-ok", given] => {
                    Self::DecommissionHost { incarnation: incarnation(given)?, none_ok: true }
                }
                ["ephemeral-hosts"] => Self::EphemeralHosts,
                ["mount-disk", cell, id] => {
                    Self::MountDisk { target: target(cell)?, version: version(id)? }
                }
                ["unmount-disk", cell, id] => {
                    Self::UnmountDisk { target: target(cell)?, version: version(id)?, force: false }
                }
                ["unmount-disk", "--force", cell, id] => {
                    Self::UnmountDisk { target: target(cell)?, version: version(id)?, force: true }
                }
                ["mounted-disks"] => Self::MountedDisks,
                ["serve-9p", ref rest @ ..] => parse_serve_9p(rest)?,
                ["stop-9p", ref rest @ ..] => parse_stop_9p(rest)?,
                ["list-9p"] => Self::List9p { json: false },
                ["list-9p", "--json"] => Self::List9p { json: true },
                ["mount-9p", ref rest @ ..] => parse_mount_9p(rest)?,
                ["serve-nfs", ref rest @ ..] => parse_serve_nfs(rest)?,
                ["stop-nfs", ref rest @ ..] => parse_stop_nfs(rest)?,
                ["list-nfs"] => Self::ListNfs { json: false },
                ["list-nfs", "--json"] => Self::ListNfs { json: true },
                ["mount-nfs", ref rest @ ..] => parse_mount_nfs(rest)?,
                ["format-bucket", url, ref rest @ ..] => {
                    Self::FormatBucket { url: url.to_owned(), details: details(rest)? }
                }
                ["add-bucket", root, url, ref rest @ ..] => {
                    let details = details(rest)?;
                    Self::AddBucket { root: root.to_owned(), url: url.to_owned(), details }
                }
                ["buckets", url] => Self::Buckets { url: url.to_owned() },
                ["formats", url] => Self::Formats { url: url.to_owned() },
                ["ratchet", url, ref rest @ ..] => {
                    let (storage, removed_fxfs) = parse_ratchet(rest)?;
                    Self::Ratchet { url: url.to_owned(), storage, removed_fxfs }
                }
                _ => bail!(usage()),
            })
        }

        /// Does it through the control API of the daemon whose control socket is at `socket`, within
        /// `timeout` if given (board 8585).
        async fn through(
            self,
            socket: &Path,
            timeout: Option<std::time::Duration>,
        ) -> anyhow::Result<()> {
            use cladefs::cladefsd::control::{self, proto::*};

            let mut daemon = connect_within(timeout, socket, control::connect(socket)).await?;
            macro_rules! call {
                ($what:expr, $method:ident, $request:expr) => {
                    rpc(timeout, $what, daemon.$method($request)).await?
                };
            }
            match self {
                Self::Create { tenant, capacity, kind } => {
                    let request = CreateCellRequest {
                        capacity,
                        tenant,
                        kind: kind.into(),
                        ..Default::default()
                    };
                    let made = call!("making a cell", create_cell, request);
                    println!("{}", cladefs::CellId { tenant: made.tenant, id: made.cell });
                }
                Self::Take { capacity, cell, token, kind } => {
                    let request = CreateCellRequest {
                        capacity,
                        tenant: cell.tenant,
                        cell: cell.id,
                        token,
                        kind: kind.into(),
                        ..Default::default()
                    };
                    call!(format!("taking cell {cell}"), create_cell, request);
                }
                Self::Place { target, token } => {
                    let cell = target;
                    let request = PlaceCellRequest { tenant: cell.tenant, cell: cell.id, token };
                    call!(format!("placing cell {cell}"), place_cell, request);
                }
                Self::Sync { target } => {
                    let cell = target;
                    let request = SyncCellRequest { tenant: cell.tenant, cell: cell.id };
                    call!(format!("waiting for cell {cell} to be uploaded"), sync_cell, request);
                }
                Self::Import {
                    tenant,
                    capacity,
                    image,
                    reference,
                    filesystem,
                    make_version,
                    ephemeral,
                } => {
                    let request = ImportImageRequest {
                        capacity,
                        image: name(&image)?,
                        reference: reference.unwrap_or_default(),
                        tenant,
                        filesystem: filesystem.into(),
                        make_version,
                        ephemeral,
                    };
                    let made =
                        call!(format!("importing {}", image.display()), import_image, request);
                    let cell = cladefs::CellId { tenant: made.tenant, id: made.cell };
                    if made.version != 0 {
                        println!("{cell} {:x}", made.version);
                    } else {
                        println!("{cell}");
                    }
                }
                Self::ImportMemory { tenant, file, make_version, .. } => {
                    let request = ImportMemoryRequest {
                        file: name(&file)?,
                        tenant,
                        make_version,
                        ephemeral: false,
                    };
                    let imported = call!(
                        format!("importing memory {}", file.display()),
                        import_memory,
                        request
                    );
                    let cell = cladefs::CellId { tenant: imported.tenant, id: imported.cell };
                    if imported.version != 0 {
                        println!("{cell} {:x}", imported.version);
                    } else {
                        println!("{cell}");
                    }
                }
                Self::Fork { src, target_tenant, .. } => {
                    let cell = src;
                    let request = ForkCellRequest {
                        tenant: cell.tenant,
                        cell: cell.id,
                        target_tenant,
                        ..Default::default()
                    };
                    let made = call!(format!("forking cell {cell}"), fork_cell, request);
                    println!("{}", cladefs::CellId { tenant: made.tenant, id: made.cell });
                }
                Self::Version { target } => {
                    let cell = target;
                    let request =
                        MakeVersionRequest { tenant: cell.tenant, cell: cell.id, keep_last: 0 };
                    let made =
                        call!(format!("making a version of cell {cell}"), make_version, request);
                    println!("{:x}", made.version);
                }
                Self::Versions { target } => {
                    let cell = target;
                    let request = ListVersionsRequest { tenant: cell.tenant, cell: cell.id };
                    let listed = call!(
                        format!("listing the versions of cell {cell}"),
                        list_versions,
                        request
                    );
                    let versions: Vec<_> = listed
                        .versions
                        .into_iter()
                        .map(|Version { id, uploaded, shared }| cladefs::VersionInfo {
                            id,
                            uploaded,
                            shared,
                        })
                        .collect();
                    print_versions(&versions);
                }
                Self::DropVersions { target, versions } => {
                    let cell = target;
                    let request =
                        DropVersionsRequest { tenant: cell.tenant, cell: cell.id, versions };
                    call!(format!("dropping versions of cell {cell}"), drop_versions, request);
                }
                Self::Share { target, version, shared } => {
                    let cell = target;
                    let request =
                        ShareVersionRequest { tenant: cell.tenant, cell: cell.id, version, shared };
                    call!(
                        format!("sharing version {version} of cell {cell}"),
                        share_version,
                        request
                    );
                }
                Self::ForkVersion { from, ephemeral, target_tenant } => {
                    let cladefs::CellVersion { tenant, cell, version } = from;
                    let request = ForkCellRequest {
                        version,
                        tenant,
                        cell,
                        target_tenant,
                        persistent: Some(!ephemeral),
                        ..Default::default()
                    };
                    let made = call!(
                        format!("forking version {version:x} of cell {cell:x}"),
                        fork_cell,
                        request
                    );
                    println!("{}", cladefs::CellId { tenant: made.tenant, id: made.cell });
                }
                Self::Delete { target } => {
                    let cell = target;
                    let request = DeleteCellRequest { tenant: cell.tenant, cell: cell.id };
                    call!(format!("deleting cell {cell}"), delete_cell, request);
                }
                Self::Drop { target } => {
                    let cell = target;
                    let request = DropCellRequest { tenant: cell.tenant, cell: cell.id };
                    call!(format!("dropping cell {cell}"), drop_cell, request);
                }
                Self::Resize { target, capacity } => {
                    let cell = target;
                    let request =
                        ResizeCellRequest { tenant: cell.tenant, cell: cell.id, capacity };
                    call!(
                        format!("resizing cell {cell} to {capacity} bytes"),
                        resize_cell,
                        request
                    );
                }
                Self::Public { target } => {
                    let cell = target;
                    let request = MakePublicRequest { tenant: cell.tenant, cell: cell.id };
                    call!(format!("making cell {cell} public"), make_public, request);
                }
                Self::Stat { target } => {
                    let cell = target;
                    let request = StatCellRequest { tenant: cell.tenant, cell: cell.id };
                    let stat = call!(format!("asking what cell {cell} holds"), stat_cell, request);
                    let cell = cladefs::CellId { tenant: stat.tenant, id: stat.cell };
                    let whose = |own, inherited| cladefs::Whose { own, inherited };
                    print!(
                        "{}",
                        Stat {
                            cell,
                            capacity: stat.capacity,
                            used: stat.used,
                            available: stat.available,
                            holding: cladefs::CellHolding {
                                bytes: whose(stat.own, stat.inherited),
                                extents: whose(stat.own_extents, stat.inherited_extents),
                            },
                            public: stat.public,
                            open: Some(stat.open),
                        }
                    );
                }
                Self::Stats { json, wait, leave_out } => {
                    // At least a millisecond: 0 asks for the daemon's default (hotbed review 67).
                    let wait_ms = wait.map_or(Ok(0), |wait| u32::try_from(wait.as_millis().max(1)));
                    let [leave_out_histograms, leave_out_guests, leave_out_vms] = leave_out;
                    let request = GetStatsRequest {
                        wait_ms: wait_ms.context("--wait: past what the daemon waits")?,
                        leave_out_histograms,
                        leave_out_guests,
                        leave_out_vms,
                    };
                    let stats = call!("asking the extent daemon for its stats", get_stats, request);
                    print_value(&stats_json(&stats), json)?;
                }
                Self::Cells { json } => {
                    let mut cells =
                        call!("listing the daemon's cells", list_cells, ListCellsRequest {}).stores;
                    cells.sort_by_key(|c| (c.tenant, c.cell));
                    let cells = cells.iter().map(|cell| {
                        let mut listed = serde_json::json!({
                            "tenant": base32_id::Short(cell.tenant).to_string(),
                            "cell": base32_id::Short(cell.cell).to_string(),
                            "disk_id": cell.disk_id,
                        });
                        if let Some(stat) = &cell.stat {
                            listed["stat"] = stat_json(stat);
                        }
                        listed
                    });
                    print_value(&serde_json::json!({ "cells": cells.collect::<Vec<_>>() }), json)?;
                }
                Self::Counters { json } => {
                    let counters = call!(
                        "asking the extent daemon for its counters",
                        get_counters,
                        GetCountersRequest {}
                    );
                    print_value(&counters_json(&counters), json)?;
                }
                Self::Disks { json } => {
                    let listed = call!("listing managed disks", list_disks, ListDisksRequest {});
                    let disks: Vec<_> = listed.disks.iter().map(disk_json).collect();
                    print_value(&serde_json::json!({ "disks": disks }), json)?;
                }
                Self::SetDisk { id, cap, cache_cap, headroom, dirty_budget, placement } => {
                    let placement = placement.map(|p| match p.as_str() {
                        "drain" => DiskPlacementMode::DiskPlacementDrain as i32,
                        "read_only" => DiskPlacementMode::DiskPlacementReadOnly as i32,
                        _ => DiskPlacementMode::DiskPlacementReadWrite as i32,
                    });
                    let (headroom_bytes, headroom_percent, clear_headroom) = match headroom {
                        None => (None, None, false),
                        Some(HeadroomArg::Clear) => (None, None, true),
                        Some(HeadroomArg::Bytes(b)) => (Some(b), None, false),
                        Some(HeadroomArg::Percent(p)) => (None, Some(p), false),
                    };
                    let request = SetDiskGovernanceRequest {
                        id: id.clone(),
                        cap_bytes: cap.flatten(),
                        clear_cap: matches!(cap, Some(None)),
                        cache_cap_bytes: cache_cap.flatten(),
                        clear_cache_cap: matches!(cache_cap, Some(None)),
                        headroom_bytes,
                        headroom_percent,
                        clear_headroom,
                        dirty_budget_bytes: dirty_budget.flatten(),
                        clear_dirty_budget: matches!(dirty_budget, Some(None)),
                        placement,
                    };
                    call!(
                        format!("updating governance of disk {id}"),
                        set_disk_governance,
                        request
                    );
                    let listed = call!("listing managed disks", list_disks, ListDisksRequest {});
                    if let Some(disk) = listed.disks.iter().find(|d| d.id == id) {
                        print_value(&disk_json(disk), false)?;
                    }
                }
                Self::SetPeers { addresses, bucket: None } => {
                    call!(
                        "setting the daemon's peers",
                        set_peers,
                        SetPeersRequest { addresses, ..SetPeersRequest::default() }
                    );
                }
                Self::SetPeers { bucket: Some(_), .. } => unreachable!("served above"),
                Self::Migrate { cell, peer } => {
                    let what = format!("migrating cell {cell} to {peer}");
                    let request =
                        MigrateEphemeralCellRequest { peer, tenant: cell.tenant, cell: cell.id };
                    println!(
                        "migration {}",
                        call!(what, migrate_ephemeral_cell, request).migration
                    );
                }
                Self::HandOver { cell } => {
                    let request =
                        HandOverEphemeralCellRequest { tenant: cell.tenant, cell: cell.id };
                    call!(format!("handing cell {cell} over"), hand_over_ephemeral_cell, request);
                }
                Self::WaitHandOver { cell, migration } => {
                    let request = WaitEphemeralHandOverRequest {
                        tenant: cell.tenant,
                        cell: cell.id,
                        migration,
                    };
                    let ready = call!(
                        format!("waiting for a hand-over of cell {cell}"),
                        wait_ephemeral_hand_over,
                        request
                    );
                    println!("migration {}", ready.migration);
                    println!("{}", cladefs::CellId { tenant: ready.tenant, id: ready.cell });
                }
                Self::AbortMigration { cell } => {
                    let request =
                        AbortEphemeralMigrationRequest { tenant: cell.tenant, cell: cell.id };
                    call!(
                        format!("aborting the migration of cell {cell}"),
                        abort_ephemeral_migration,
                        request
                    );
                }
                Self::PreparePromote { cell, token } => {
                    let request = PrepareEphemeralPromotionRequest {
                        tenant: cell.tenant,
                        cell: cell.id,
                        token,
                    };
                    let prepared = call!(
                        format!("preparing promotion of ephemeral cell {cell}"),
                        prepare_ephemeral_promotion,
                        request
                    );
                    println!("{}", cladefs::CellId { tenant: prepared.tenant, id: prepared.cell });
                }
                Self::Promote { cell, token } => {
                    let request =
                        PromoteEphemeralCellRequest { tenant: cell.tenant, cell: cell.id, token };
                    let promoted = call!(
                        format!("promoting ephemeral cell {cell} into bucket"),
                        promote_ephemeral_cell,
                        request
                    );
                    println!(
                        "{} segments={} extents={} bytes={}",
                        cladefs::CellId { tenant: promoted.tenant, id: promoted.cell },
                        promoted.segments_uploaded,
                        promoted.extents_uploaded,
                        promoted.bytes_uploaded
                    );
                }
                Self::AbortPromote { cell } => {
                    let request =
                        AbortEphemeralPromotionRequest { tenant: cell.tenant, cell: cell.id };
                    call!(
                        format!("aborting promotion of ephemeral cell {cell}"),
                        abort_ephemeral_promotion,
                        request
                    );
                }
                Self::MemoryLimit { tenant, bytes } => {
                    call!(
                        format!("limiting the memory of {}", whom(tenant, "every tenant")),
                        set_memory_limit,
                        SetMemoryLimitRequest { tenant, bytes }
                    );
                }
                Self::MemoryWeight { tenant, weight } => {
                    call!(
                        format!("weighing the memory of {}", whom(Some(tenant), "")),
                        set_memory_weight,
                        SetMemoryWeightRequest { tenant, weight }
                    );
                }
                Self::InFlight { tenant, bytes } => {
                    call!(
                        format!("setting the bytes in flight of {}", whom(tenant, "every tenant")),
                        set_tenant_in_flight,
                        SetTenantInFlightRequest { tenant, bytes }
                    );
                }
                Self::ShrinkMemory { tenant, target } => {
                    let request = ShrinkMemoryRequest { tenant, target_bytes: target };
                    let shrunk = call!(
                        format!("shrinking the memory of {}", whom(tenant, "the daemon")),
                        shrink_memory,
                        request
                    );
                    println!("bytes {}", shrunk.bytes);
                }
                Self::DiskLimit { tenant, bytes } => {
                    call!(
                        format!("limiting the disk of {}", whom(tenant, "every tenant")),
                        set_disk_limit,
                        SetDiskLimitRequest { tenant, bytes }
                    );
                }
                Self::DiskWeight { tenant, weight } => {
                    call!(
                        format!("weighing the disk of {}", whom(Some(tenant), "")),
                        set_disk_weight,
                        SetDiskWeightRequest { tenant, weight }
                    );
                }
                Self::TenantDisk { tenant, json } => {
                    let disk = call!(
                        format!("counting the disk of {}", whom(tenant, "every tenant")),
                        get_tenant_disk,
                        GetTenantDiskRequest { tenant }
                    );
                    let disk = serde_json::json!({
                        "bytes": disk.bytes,
                        "limit_bytes": disk.limit_bytes,
                        "reserved_bytes": disk.reserved_bytes,
                    });
                    print_value(&disk, json)?;
                }
                Self::Grant { tenant, uid, gid } => {
                    let request = GrantRequest { tenant, uid, gid };
                    let grant =
                        call!(format!("granting {}", whom(Some(tenant), "")), grant, request);
                    println!("{}", grant.socket);
                }
                Self::Revoke { tenant } => {
                    call!(
                        format!("revoking {}", whom(Some(tenant), "")),
                        revoke,
                        RevokeRequest { tenant }
                    );
                }
                Self::ShredCell { cell, bucket: None } => {
                    let request = ShredCellRequest { tenant: cell.tenant, cell: cell.id };
                    let answer = call!(format!("shredding cell {cell}"), shred_cell, request);
                    let removed = answer.keks_removed;
                    let forgotten = answer.forgotten.unwrap_or_default();
                    print!("keks_removed {removed}\n{}", forgotten_lines(&forgotten));
                }
                Self::ShredCell { bucket: Some(_), .. } => unreachable!("served above"),
                Self::ForgetTenantKeys { tenant } => {
                    let why = format!(
                        "tenant {tenant}: its KEK is revoked or destroyed, cladefsctl says"
                    );
                    let request = ForgetTenantKeysRequest { tenant, why };
                    let answer = call!(
                        format!("having the daemon forget tenant {tenant}'s keys"),
                        forget_tenant_keys,
                        request
                    );
                    print!("{}", forgotten_lines(&answer.forgotten.unwrap_or_default()));
                }
                Self::ShredTenant { tenant, bucket: None } => {
                    let answer = call!(
                        format!("shredding tenant {tenant}"),
                        shred_tenant,
                        ShredTenantRequest { tenant }
                    );
                    let now = answer.shredded_now;
                    let forgotten = answer.forgotten.unwrap_or_default();
                    print!("shredded_now {}\n{}", u8::from(now), forgotten_lines(&forgotten));
                }
                Self::ShredTenant { bucket: Some(_), .. } => unreachable!("served above"),
                Self::KmsReload => {
                    let reloaded =
                        call!("reloading the daemon's KMS", reload_kms, ReloadKmsRequest {});
                    print!("{}", reloaded_lines(&reloaded));
                }
                Self::DecommissionHost { incarnation, none_ok } => {
                    // Called again while the daemon left some, each call retiring its most (board
                    // 8523); one that retired none, of a listing it says is not empty, would never end.
                    let mut retired = 0;
                    loop {
                        let request = DecommissionHostRequest { incarnation, most: 0 };
                        let done = call!(
                            format!(
                                "decommissioning incarnation {}",
                                base32_id::Short(incarnation)
                            ),
                            decommission_host,
                            request
                        );
                        retired += done.retired;
                        if done.left == 0 || done.retired == 0 {
                            break;
                        }
                        eprintln!("retired {retired}, {} left", done.left);
                    }
                    match retired {
                        0 => {
                            println!("retired 0: no references of that incarnation");
                            if !none_ok {
                                bail!(
                                    "incarnation {}: nothing retired, a wrong INCARNATION the likely \
                                 cause (cladefsctl ephemeral-hosts lists them; --none-ok takes it)",
                                    base32_id::Short(incarnation)
                                );
                            }
                        }
                        retired => println!("retired {retired}"),
                    }
                }
                Self::EphemeralHosts => {
                    let listed = call!(
                        "listing the ephemeral cells' hosts",
                        list_ephemeral_hosts,
                        ListEphemeralHostsRequest {}
                    );
                    print!("{}", ephemeral_hosts_lines(&listed.hosts));
                }
                Self::MountDisk { target: cell, version } => {
                    let request = MountDiskRequest { tenant: cell.tenant, cell: cell.id, version };
                    let mounted = call!(
                        format!("mounting version {version:x} of cell {cell}"),
                        mount_disk,
                        request
                    );
                    println!("{} {}", mounted.device, mounted.size);
                }
                Self::UnmountDisk { target: cell, version, force } => {
                    let request =
                        UnmountDiskRequest { tenant: cell.tenant, cell: cell.id, version, force };
                    call!(
                        format!("unmounting version {version:x} of cell {cell}"),
                        unmount_disk,
                        request
                    );
                }
                Self::MountedDisks => {
                    let listed = call!(
                        "listing the mounted disks",
                        list_mounted_disks,
                        ListMountedDisksRequest {}
                    );
                    for disk in listed.disks {
                        let cell = cladefs::CellId { tenant: disk.tenant, id: disk.cell };
                        println!(
                            "{cell} {:x} {} {} reads={} bytes_read={} errors={}",
                            disk.version,
                            disk.device,
                            disk.size,
                            disk.reads,
                            disk.bytes_read,
                            disk.errors
                        );
                    }
                }
                Self::Serve9p { target: cell, version, read_only, listen_addr } => {
                    let request = Serve9pRequest {
                        tenant: cell.tenant,
                        cell: cell.id,
                        version,
                        read_only,
                        listen_addr,
                    };
                    let exported = call!(
                        format!("exporting cell {cell} (version {version:x}) over 9P"),
                        serve9p,
                        request
                    );
                    let mode = if exported.read_only { "ro" } else { "rw" };
                    let transport = if exported.tls { "mtls" } else { "tcp" };
                    println!("{} {mode} {transport}", exported.address);
                }
                Self::Stop9p { target: cell, version, force } => {
                    let request = Stop9pRequest {
                        tenant: cell.tenant,
                        cell: cell.id,
                        version,
                        force,
                    };
                    call!(
                        format!("stopping 9P export of cell {cell} (version {version:x})"),
                        stop9p,
                        request
                    );
                }
                Self::List9p { json } => {
                    let listed = call!(
                        "listing active 9P exports",
                        list9p_exports,
                        List9pExportsRequest {}
                    );
                    if json {
                        let rows: Vec<_> = listed
                            .exports
                            .iter()
                            .map(|e| {
                                serde_json::json!({
                                    "tenant": e.tenant,
                                    "cell": e.cell,
                                    "version": e.version,
                                    "address": e.address,
                                    "read_only": e.read_only,
                                    "tls": e.tls,
                                    "connections": e.connections,
                                    "bytes_sent": e.bytes_sent,
                                    "bytes_received": e.bytes_received,
                                    "errors": e.errors,
                                })
                            })
                            .collect();
                        println!("{}", serde_json::to_string(&rows)?);
                    } else {
                        for e in listed.exports {
                            let cell = cladefs::CellId { tenant: e.tenant, id: e.cell };
                            let mode = if e.read_only { "ro" } else { "rw" };
                            let transport = if e.tls { "mtls" } else { "tcp" };
                            println!(
                                "{cell} {:x} {} {mode} {transport} conns={} tx={} rx={} errors={}",
                                e.version,
                                e.address,
                                e.connections,
                                e.bytes_sent,
                                e.bytes_received,
                                e.errors
                            );
                        }
                    }
                }
                Self::Mount9p { .. } | Self::MountNfs { .. } => unreachable!("handled above"),
                Self::ServeNfs { target: cell, version, read_only, listen_addr } => {
                    let request = ServeNfsRequest {
                        tenant: cell.tenant,
                        cell: cell.id,
                        version,
                        read_only,
                        listen_addr,
                    };
                    let exported = call!(
                        format!("exporting cell {cell} (version {version:x}) over NFSv4"),
                        serve_nfs,
                        request
                    );
                    let mode = if exported.read_only { "ro" } else { "rw" };
                    let transport = if exported.tls { "mtls" } else { "tcp" };
                    println!("{} {mode} {transport}", exported.address);
                }
                Self::StopNfs { target: cell, version, force } => {
                    let request = StopNfsRequest {
                        tenant: cell.tenant,
                        cell: cell.id,
                        version,
                        force,
                    };
                    call!(
                        format!("stopping NFSv4 export of cell {cell} (version {version:x})"),
                        stop_nfs,
                        request
                    );
                }
                Self::ListNfs { json } => {
                    let listed = call!(
                        "listing active NFSv4 exports",
                        list_nfs_exports,
                        ListNfsExportsRequest {}
                    );
                    if json {
                        let rows: Vec<_> = listed
                            .exports
                            .iter()
                            .map(|e| {
                                serde_json::json!({
                                    "tenant": e.tenant,
                                    "cell": e.cell,
                                    "version": e.version,
                                    "address": e.address,
                                    "read_only": e.read_only,
                                    "tls": e.tls,
                                    "connections": e.connections,
                                    "bytes_sent": e.bytes_sent,
                                    "bytes_received": e.bytes_received,
                                    "errors": e.errors,
                                })
                            })
                            .collect();
                        println!("{}", serde_json::to_string(&rows)?);
                    } else {
                        for e in listed.exports {
                            let cell = cladefs::CellId { tenant: e.tenant, id: e.cell };
                            let mode = if e.read_only { "ro" } else { "rw" };
                            let transport = if e.tls { "mtls" } else { "tcp" };
                            println!(
                                "{cell} {:x} {} {mode} {transport} conns={} tx={} rx={} errors={}",
                                e.version,
                                e.address,
                                e.connections,
                                e.bytes_sent,
                                e.bytes_received,
                                e.errors
                            );
                        }
                    }
                }
                Self::FormatBucket { .. }
                | Self::AddBucket { .. }
                | Self::Buckets { .. }
                | Self::Formats { .. }
                | Self::Ratchet { .. } => unreachable!("served above"),
            }
            Ok(())
        }

        /// cladefs: whether it acts on buckets themselves, with or without the daemon (TASK-633.9).
        fn is_on_buckets(&self) -> bool {
            matches!(
                self,
                Self::FormatBucket { .. }
                    | Self::AddBucket { .. }
                    | Self::Buckets { .. }
                    | Self::Formats { .. }
                    | Self::Ratchet { .. }
                    | Self::ShredTenant { bucket: Some(_), .. }
                    | Self::ShredCell { bucket: Some(_), .. }
                    | Self::SetPeers { bucket: Some(_), .. }
                    | Self::Mount9p { .. }
                    | Self::MountNfs { .. }
            )
        }

        /// cladefs: does what it does to buckets, and prints what it says (TASK-633.9).
        fn on_buckets(self, _cfg: &cladefs_config::Config) -> anyhow::Result<()> {
            let printable = |err: cladefs::Error| anyhow::anyhow!("{err:#}");
            match self {
                Self::FormatBucket { url, details } => {
                    let identity = cladefs::bucket::format_bucket_on(
                        cladefs::Host::process(),
                        &url,
                        details,
                        true,
                    )
                    .map_err(printable);
                    println!("{}", identity.with_context(|| format!("formatting {url}"))?.number);
                }
                Self::AddBucket { root, url, details } => {
                    let identity = cladefs::bucket::add_bucket_on(
                        cladefs::Host::process(),
                        &root,
                        &url,
                        details,
                        true,
                    )
                    .map_err(printable);
                    let added =
                        identity.with_context(|| format!("adding {url} to {root}'s buckets"))?;
                    println!("{}", added.number);
                }
                Self::Buckets { url } => {
                    let registry = cladefs::bucket::bucket_registry(&url).map_err(printable);
                    let registry = registry.with_context(|| format!("reading {url}'s buckets"))?;
                    let registry = registry.with_context(|| format!("{url} records no buckets"))?;
                    print!("{}", buckets_lines(&registry));
                }
                Self::Formats { url } => {
                    let gates = cladefs::bucket::bucket_formats(&url).map_err(printable);
                    let gates = gates.with_context(|| format!("reading {url}'s format gates"))?;
                    let gates = gates.with_context(|| format!("{url} records no format gates"))?;
                    print!("{}", formats_lines(gates));
                }
                Self::Ratchet { url, storage, removed_fxfs } => {
                    let (storage, removed_fxfs) = match (storage, removed_fxfs) {
                        (None, None) => (
                            Some(formats::gates::CURRENT_STORAGE),
                            Some(formats::gates::CURRENT_REMOVED_FXFS),
                        ),
                        explicit => explicit,
                    };
                    let (gates, changed) =
                        cladefs::bucket::ratchet_bucket(&url, storage, removed_fxfs)
                            .map_err(printable)
                            .with_context(|| format!("ratcheting {url}'s format gates"))?;
                    print!("{}", formats_lines(gates));
                    println!("changed {}", u8::from(changed));
                }
                Self::ShredTenant { bucket: Some(url), tenant } => {
                    let destroyed =
                        cladefs::bucket::shred_tenant_bucket(&url, tenant).map_err(printable)?;
                    let now = destroyed == bucket_cell::bucket_kms::Destroyed::Now;
                    println!("shredded_now {}", u8::from(now));
                }
                Self::ShredCell { bucket: Some(url), cell } => {
                    let removed =
                        cladefs::bucket::shred_cell_bucket(&url, cell).map_err(printable)?;
                    println!("keks_removed {removed}");
                }
                Self::SetPeers { bucket: Some(url), addresses } => {
                    let generation =
                        cladefs::bucket::set_peers_bucket(&url, addresses).map_err(printable)?;
                    println!("generation {generation}");
                }
                Self::Mount9p { addr, mountpoint, read_only, tls_dir, server_name } => {
                    mount_9p(
                        &addr,
                        &mountpoint,
                        read_only,
                        tls_dir.as_deref(),
                        server_name.as_deref(),
                    )?;
                }
                Self::MountNfs { addr, mountpoint, read_only, vers, tls_dir, server_name } => {
                    mount_nfs(
                        &addr,
                        &mountpoint,
                        read_only,
                        vers.as_deref(),
                        tls_dir.as_deref(),
                        server_name.as_deref(),
                    )?;
                }
                _ => unreachable!("acts on no bucket"),
            }
            Ok(())
        }

        /// Commands when no control socket is configured (board 11705, hotbed question 542): bucket
        /// administration alone.
        fn locally(self, cfg: &cladefs_config::Config) -> anyhow::Result<()> {
            if self.is_on_buckets() {
                return self.on_buckets(cfg);
            }
            // Standalone keyless fallback when no control socket is configured and `[bucket].url`
            // is set.
            if let Some(url) = cfg.bucket.url.clone().filter(|v| !v.is_empty()) {
                match self {
                    Self::ShredTenant { bucket: None, tenant } => {
                        return Self::ShredTenant { bucket: Some(url), tenant }.on_buckets(cfg);
                    }
                    Self::ShredCell { bucket: None, cell } => {
                        return Self::ShredCell { bucket: Some(url), cell }.on_buckets(cfg);
                    }
                    _ => {}
                }
            }
            let what = match self {
                Self::Stats { .. } => "stats are",
                Self::Grant { .. } | Self::Revoke { .. } => "tenants' grants are",
                Self::ShredCell { .. }
                | Self::ForgetTenantKeys { .. }
                | Self::ShredTenant { .. } => "shredding and forgetting keys are",
                Self::KmsReload => "reloading the KMS is",
                Self::DecommissionHost { .. } | Self::EphemeralHosts => {
                    "decommissioning hosts, and listing them, are"
                }
                Self::MountDisk { .. } | Self::UnmountDisk { .. } | Self::MountedDisks => {
                    "mounted disks are"
                }
                Self::Serve9p { .. } | Self::Stop9p { .. } | Self::List9p { .. } => {
                    "9P exports are"
                }
                Self::ServeNfs { .. } | Self::StopNfs { .. } | Self::ListNfs { .. } => {
                    "NFS exports are"
                }
                Self::Mount9p { .. } | Self::MountNfs { .. } => unreachable!("handled above"),
                Self::Cells { .. } => "the cells VM processes have open are",
                Self::Counters { .. } => "its counters are",
                Self::SetPeers { .. } => "its peers are",
                Self::Migrate { .. }
                | Self::HandOver { .. }
                | Self::WaitHandOver { .. }
                | Self::AbortMigration { .. } => "migrations are",
                Self::PreparePromote { .. } | Self::Promote { .. } | Self::AbortPromote { .. } => {
                    "ephemeral promotions are"
                }
                Self::MemoryLimit { .. }
                | Self::MemoryWeight { .. }
                | Self::InFlight { .. }
                | Self::ShrinkMemory { .. } => "its memory is",
                Self::DiskLimit { .. }
                | Self::DiskWeight { .. }
                | Self::TenantDisk { .. }
                | Self::Disks { .. }
                | Self::SetDisk { .. } => "its disks are",
                Self::Create { .. }
                | Self::Take { .. }
                | Self::Place { .. }
                | Self::Sync { .. }
                | Self::Fork { .. }
                | Self::Version { .. }
                | Self::Versions { .. }
                | Self::DropVersions { .. }
                | Self::Share { .. }
                | Self::ForkVersion { .. }
                | Self::Delete { .. }
                | Self::Drop { .. }
                | Self::Resize { .. }
                | Self::Public { .. } => "live cell commands are",
                Self::Import { .. } | Self::ImportMemory { .. } => "its imports are",
                Self::Stat { .. } => "its cells' stats are",
                Self::FormatBucket { .. }
                | Self::AddBucket { .. }
                | Self::Buckets { .. }
                | Self::Formats { .. }
                | Self::Ratchet { .. } => unreachable!("handled above"),
            };
            bail!("{what} the extent daemon's: pass --socket PATH or --config PATH");
        }
    }

    /// cladefs: the details `args` say of a bucket, `--region`, `--endpoint`, `--kms` and
    /// `--master-key-id`, each with its value (TASK-633.9).
    fn details(args: &[&str]) -> anyhow::Result<bucket_cell::identity::Details> {
        let mut details = bucket_cell::identity::Details::default();
        let mut args = args.iter();
        while let Some(&name) = args.next() {
            let given = args.next().with_context(|| format!("{name} takes a value"))?.to_string();
            let value = Some(given);
            match name {
                "--region" => details.region = value,
                "--endpoint" => details.endpoint = value,
                "--kms" => details.kms = value,
                "--master-key-id" => details.master_key_id = value,
                _ => bail!(usage()),
            }
        }
        Ok(details)
    }

    /// cladefs: parses `[--ro] [--listen ADDR] TENANT/CELL [VERSION]` for `cladefsctl serve-9p`
    /// (board 16073).
    fn parse_serve_9p(args: &[&str]) -> anyhow::Result<Command> {
        let mut read_only = false;
        let mut listen_addr = String::new();
        let mut pos = Vec::new();
        let mut iter = args.iter();
        while let Some(&arg) = iter.next() {
            match arg {
                "--ro" | "--read-only" => read_only = true,
                "--listen" => {
                    listen_addr = iter
                        .next()
                        .with_context(|| "--listen takes HOST:PORT")?
                        .to_string();
                }
                other if other.starts_with("--") => bail!(usage()),
                other => pos.push(other),
            }
        }
        let (cell, ver) = match pos.as_slice() {
            [cell] => (parse_cell(cell)?, 0),
            [cell, ver] => (parse_cell(cell)?, version(ver)?),
            _ => bail!(usage()),
        };
        Ok(Command::Serve9p { target: cell, version: ver, read_only, listen_addr })
    }

    /// cladefs: parses `[--force] TENANT/CELL [VERSION]` for `cladefsctl stop-9p` (board 16073).
    fn parse_stop_9p(args: &[&str]) -> anyhow::Result<Command> {
        let mut force = false;
        let mut pos = Vec::new();
        for &arg in args {
            match arg {
                "--force" => force = true,
                other if other.starts_with("--") => bail!(usage()),
                other => pos.push(other),
            }
        }
        let (cell, ver) = match pos.as_slice() {
            [cell] => (parse_cell(cell)?, 0),
            [cell, ver] => (parse_cell(cell)?, version(ver)?),
            _ => bail!(usage()),
        };
        Ok(Command::Stop9p { target: cell, version: ver, force })
    }

    /// cladefs: parses `[--ro] [--tls-dir DIR] [--server-name NAME] ADDR MOUNTPOINT` for
    /// `cladefsctl mount-9p` (board 16073).
    fn parse_mount_9p(args: &[&str]) -> anyhow::Result<Command> {
        let mut read_only = false;
        let mut tls_dir = None;
        let mut server_name = None;
        let mut pos = Vec::new();
        let mut iter = args.iter();
        while let Some(&arg) = iter.next() {
            match arg {
                "--ro" | "--read-only" => read_only = true,
                "--tls-dir" => {
                    tls_dir = Some(PathBuf::from(
                        iter.next().with_context(|| "--tls-dir takes a path")?,
                    ));
                }
                "--server-name" => {
                    server_name = Some(
                        iter.next()
                            .with_context(|| "--server-name takes a DNS name or IP")?
                            .to_string(),
                    );
                }
                other if other.starts_with("--") => bail!(usage()),
                other => pos.push(other),
            }
        }
        let [addr, mountpoint] = pos.as_slice() else {
            bail!(usage());
        };
        Ok(Command::Mount9p {
            addr: (*addr).to_owned(),
            mountpoint: PathBuf::from(mountpoint),
            read_only,
            tls_dir,
            server_name,
        })
    }

    /// cladefs: mounts a remote 9P2000.L export on Linux (direct `trans=tcp`, or mTLS tunnel over
    /// `trans=fd` when `tls_dir` is given; board 16073).
    fn mount_9p(
        addr: &str,
        mountpoint: &Path,
        read_only: bool,
        tls_dir: Option<&Path>,
        server_name: Option<&str>,
    ) -> anyhow::Result<()> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (addr, mountpoint, read_only, tls_dir, server_name);
            bail!("mount-9p requires Linux's 9p kernel filesystem");
        }
        #[cfg(target_os = "linux")]
        {
            use std::ffi::CString;
            use std::io::{Read as _, Write as _};
            use std::net::{SocketAddr, TcpStream};
            use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
            use std::os::unix::ffi::OsStrExt as _;
            use std::os::unix::net::UnixStream;
            use std::sync::Arc;

            let sock_addr: SocketAddr = addr
                .parse()
                .with_context(|| format!("invalid 9P server address {addr:?} (expected IP:PORT)"))?;
            let flags = if read_only { libc::MS_RDONLY } else { 0 };
            let target_c = CString::new(mountpoint.as_os_str().as_bytes())
                .context("mountpoint contains NUL")?;
            let fstype_c = c"9p";

            let Some(tls_dir) = tls_dir else {
                let source_c = CString::new(sock_addr.ip().to_string())?;
                let opts = format!(
                    "trans=tcp,port={},version=9p2000.L,msize=1048576,cache=loose",
                    sock_addr.port()
                );
                let opts_c = CString::new(opts)?;
                // SAFETY: all C strings are NUL-terminated.
                let rc = unsafe {
                    libc::mount(
                        source_c.as_ptr(),
                        target_c.as_ptr(),
                        fstype_c.as_ptr(),
                        flags,
                        opts_c.as_ptr().cast(),
                    )
                };
                if rc != 0 {
                    return Err(std::io::Error::last_os_error()).with_context(|| {
                        format!("mounting 9P export {addr} on {}", mountpoint.display())
                    });
                }
                return Ok(());
            };

            use rustls::pki_types::pem::PemObject as _;
            use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};

            let ca_path = tls_dir.join("ca.crt");
            let cert_path = if tls_dir.join("client.crt").exists() {
                tls_dir.join("client.crt")
            } else {
                tls_dir.join("peer.crt")
            };
            let key_path = if tls_dir.join("client.key").exists() {
                tls_dir.join("client.key")
            } else {
                tls_dir.join("peer.key")
            };
            let mut roots = rustls::RootCertStore::empty();
            for cert in CertificateDer::pem_file_iter(&ca_path)
                .with_context(|| format!("reading {}", ca_path.display()))?
            {
                roots.add(cert?)?;
            }
            let certs = CertificateDer::pem_file_iter(&cert_path)
                .with_context(|| format!("reading {}", cert_path.display()))?
                .collect::<Result<Vec<_>, _>>()?;
            let key = PrivateKeyDer::from_pem_file(&key_path)
                .with_context(|| format!("reading {}", key_path.display()))?;
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let tls_cfg = Arc::new(
                rustls::ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()?
                    .with_root_certificates(roots)
                    .with_client_auth_cert(certs, key)?,
            );
            let sni: ServerName<'static> = match server_name {
                Some(name) => ServerName::try_from(name.to_owned())
                    .map_err(|e| anyhow::anyhow!("invalid --server-name {name:?}: {e}"))?,
                None => ServerName::from(sock_addr.ip()),
            };

            let mut tcp = TcpStream::connect(sock_addr)
                .with_context(|| format!("connecting to 9P mTLS server {addr}"))?;
            // TCP_NODELAY is a latency hint; proceed even if unsupported on this socket.
            if let Err(err) = tcp.set_nodelay(true) {
                log::debug!("cladefsctl: mount-9p set_nodelay failed: {err}");
            }
            let mut tls_conn = rustls::ClientConnection::new(tls_cfg, sni)?;
            while tls_conn.is_handshaking() {
                tls_conn.complete_io(&mut tcp)?;
            }

            let mut fds = [-1i32; 2];
            // SAFETY: valid 2-int array for `socketpair`.
            if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) }
                != 0
            {
                return Err(std::io::Error::last_os_error()).context("socketpair for 9P trans=fd");
            }
            // SAFETY: `fds[0]` is a valid descriptor returned by `socketpair`.
            let kernel_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
            // SAFETY: `fds[1]` is a valid descriptor returned by `socketpair`.
            let mut proxy_sock = unsafe { UnixStream::from_raw_fd(fds[1]) };

            tcp.set_nonblocking(true)?;
            proxy_sock.set_nonblocking(true)?;
            let proxy = std::thread::Builder::new()
                .name("cladefs-9p-mtls".into())
                .spawn(move || -> std::io::Result<()> {
                    let mut to_unix: Vec<u8> = Vec::new();
                    let mut to_unix_off = 0usize;
                    let mut scratch = vec![0u8; 64 * 1024];
                    let mut tcp_eof = false;
                    let mut unix_eof = false;
                    loop {
                        while tls_conn.wants_write() {
                            match tls_conn.write_tls(&mut tcp) {
                                Ok(0) => break,
                                Ok(_) => {}
                                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                                Err(e) => return Err(e),
                            }
                        }
                        if tcp_eof
                            && to_unix_off == to_unix.len()
                            && unix_eof
                            && !tls_conn.wants_write()
                        {
                            break;
                        }
                        let mut pfds = [
                            libc::pollfd {
                                fd: tcp.as_raw_fd(),
                                events: (if !tcp_eof
                                    && tls_conn.wants_read()
                                    && to_unix_off == to_unix.len()
                                {
                                    libc::POLLIN
                                } else {
                                    0
                                }) | (if tls_conn.wants_write() { libc::POLLOUT } else { 0 }),
                                revents: 0,
                            },
                            libc::pollfd {
                                fd: proxy_sock.as_raw_fd(),
                                events: (if !unix_eof { libc::POLLIN } else { 0 })
                                    | (if to_unix_off < to_unix.len() { libc::POLLOUT } else { 0 }),
                                revents: 0,
                            },
                        ];
                        // SAFETY: `pfds` is a valid two-element `pollfd` array for this call.
                        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, 100) };
                        if rc < 0 {
                            let err = std::io::Error::last_os_error();
                            if err.kind() == std::io::ErrorKind::Interrupted {
                                continue;
                            }
                            return Err(err);
                        }
                        if rc == 0 {
                            continue;
                        }
                        if !tcp_eof && (pfds[0].revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
                            match tls_conn.read_tls(&mut tcp) {
                                Ok(0) => tcp_eof = true,
                                Ok(_) => {
                                    tls_conn.process_new_packets().map_err(|e| {
                                        std::io::Error::new(std::io::ErrorKind::InvalidData, e)
                                    })?;
                                    loop {
                                        match tls_conn.reader().read(&mut scratch) {
                                            Ok(0) => break,
                                            Ok(n) => to_unix.extend_from_slice(&scratch[..n]),
                                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                                break;
                                            }
                                            Err(e) => return Err(e),
                                        }
                                    }
                                }
                                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                                Err(e) => return Err(e),
                            }
                        }
                        if to_unix_off < to_unix.len() {
                            match proxy_sock.write(&to_unix[to_unix_off..]) {
                                Ok(n) => {
                                    to_unix_off += n;
                                    if to_unix_off == to_unix.len() {
                                        to_unix.clear();
                                        to_unix_off = 0;
                                    }
                                }
                                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                                Err(e) => return Err(e),
                            }
                        }
                        if !unix_eof && (pfds[1].revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
                            match proxy_sock.read(&mut scratch) {
                                Ok(0) => {
                                    unix_eof = true;
                                    tls_conn.send_close_notify();
                                }
                                Ok(n) => tls_conn.writer().write_all(&scratch[..n])?,
                                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                                Err(e) => return Err(e),
                            }
                        }
                    }
                    Ok(())
                })?;

            let fd_num = kernel_fd.as_raw_fd();
            let source_c = CString::new(format!("cladefs-9p:{addr}"))?;
            let opts_c = CString::new(format!(
                "trans=fd,rfdno={fd_num},wfdno={fd_num},version=9p2000.L,msize=1048576,cache=loose"
            ))?;
            // SAFETY: all C strings are NUL-terminated.
            let rc = unsafe {
                libc::mount(
                    source_c.as_ptr(),
                    target_c.as_ptr(),
                    fstype_c.as_ptr(),
                    flags,
                    opts_c.as_ptr().cast(),
                )
            };
            drop(kernel_fd);
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                // Mount failed; join the proxy thread best-effort before returning the mount errno.
                if let Err(join_err) = proxy.join() {
                    log::debug!("cladefsctl: mount-9p proxy thread ended on mount error: {join_err:?}");
                }
                return Err(err).with_context(|| {
                    format!("mounting 9P mTLS export {addr} on {}", mountpoint.display())
                });
            }
            println!("mounted {addr} (mTLS) on {}; waiting until unmount", mountpoint.display());
            proxy.join().map_err(|_| anyhow::anyhow!("9P mTLS proxy thread panicked"))??;
            Ok(())
        }
    }

    /// cladefs: parses `[--ro] [--listen ADDR] TENANT/CELL [VERSION]` for `cladefsctl serve-nfs`
    /// (board 16074).
    fn parse_serve_nfs(args: &[&str]) -> anyhow::Result<Command> {
        let mut read_only = false;
        let mut listen_addr = String::new();
        let mut pos = Vec::new();
        let mut iter = args.iter();
        while let Some(&arg) = iter.next() {
            match arg {
                "--ro" | "--read-only" => read_only = true,
                "--listen" => {
                    listen_addr = iter
                        .next()
                        .with_context(|| "--listen takes HOST:PORT")?
                        .to_string();
                }
                other if other.starts_with("--") => bail!(usage()),
                other => pos.push(other),
            }
        }
        let (cell, ver) = match pos.as_slice() {
            [cell] => (parse_cell(cell)?, 0),
            [cell, ver] => (parse_cell(cell)?, version(ver)?),
            _ => bail!(usage()),
        };
        Ok(Command::ServeNfs { target: cell, version: ver, read_only, listen_addr })
    }

    /// cladefs: parses `[--force] TENANT/CELL [VERSION]` for `cladefsctl stop-nfs` (board 16074).
    fn parse_stop_nfs(args: &[&str]) -> anyhow::Result<Command> {
        let mut force = false;
        let mut pos = Vec::new();
        for &arg in args {
            match arg {
                "--force" => force = true,
                other if other.starts_with("--") => bail!(usage()),
                other => pos.push(other),
            }
        }
        let (cell, ver) = match pos.as_slice() {
            [cell] => (parse_cell(cell)?, 0),
            [cell, ver] => (parse_cell(cell)?, version(ver)?),
            _ => bail!(usage()),
        };
        Ok(Command::StopNfs { target: cell, version: ver, force })
    }

    /// cladefs: parses `[--ro] [--vers 4|4.0|4.1|4.2] [--tls-dir DIR] [--server-name NAME] ADDR MOUNTPOINT`
    /// for `cladefsctl mount-nfs` (board 16074).
    fn parse_mount_nfs(args: &[&str]) -> anyhow::Result<Command> {
        let mut read_only = false;
        let mut vers = None;
        let mut tls_dir = None;
        let mut server_name = None;
        let mut pos = Vec::new();
        let mut iter = args.iter();
        while let Some(&arg) = iter.next() {
            match arg {
                "--ro" | "--read-only" => read_only = true,
                "--vers" => {
                    vers = Some(
                        iter.next()
                            .with_context(|| "--vers takes 4, 4.0, 4.1, or 4.2")?
                            .to_string(),
                    );
                }
                "--tls-dir" => {
                    tls_dir = Some(PathBuf::from(
                        iter.next().with_context(|| "--tls-dir takes a path")?,
                    ));
                }
                "--server-name" => {
                    server_name = Some(
                        iter.next()
                            .with_context(|| "--server-name takes a DNS name or IP")?
                            .to_string(),
                    );
                }
                other if other.starts_with("--") => bail!(usage()),
                other => pos.push(other),
            }
        }
        let [addr, mountpoint] = pos.as_slice() else {
            bail!(usage());
        };
        Ok(Command::MountNfs {
            addr: (*addr).to_owned(),
            mountpoint: PathBuf::from(mountpoint),
            read_only,
            vers,
            tls_dir,
            server_name,
        })
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn load_mtls_client_config(
        tls_dir: &Path,
    ) -> anyhow::Result<std::sync::Arc<rustls::ClientConfig>> {
        use rustls::pki_types::pem::PemObject as _;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        use std::sync::Arc;

        let ca_path = tls_dir.join("ca.crt");
        let cert_path = if tls_dir.join("client.crt").exists() {
            tls_dir.join("client.crt")
        } else {
            tls_dir.join("peer.crt")
        };
        let key_path = if tls_dir.join("client.key").exists() {
            tls_dir.join("client.key")
        } else {
            tls_dir.join("peer.key")
        };
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(&ca_path)
            .with_context(|| format!("reading {}", ca_path.display()))?
        {
            roots.add(cert?)?;
        }
        let certs = CertificateDer::pem_file_iter(&cert_path)
            .with_context(|| format!("reading {}", cert_path.display()))?
            .collect::<Result<Vec<_>, _>>()?;
        let key = PrivateKeyDer::from_pem_file(&key_path)
            .with_context(|| format!("reading {}", key_path.display()))?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_client_auth_cert(certs, key)?;
        Ok(Arc::new(tls_cfg))
    }

    /// cladefs: mounts a remote NFSv4 export on Linux (`mount -t nfs4`) or macOS (`mount_nfs`),
    /// optionally tunneling over a local loopback mTLS proxy when `tls_dir` is given (board 16074).
    fn mount_nfs(
        addr: &str,
        mountpoint: &Path,
        read_only: bool,
        vers: Option<&str>,
        tls_dir: Option<&Path>,
        server_name: Option<&str>,
    ) -> anyhow::Result<()> {
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (addr, mountpoint, read_only, vers, tls_dir, server_name);
            bail!("mount-nfs is supported on Linux and macOS only");
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            use rustls::pki_types::ServerName;
            use std::io::{Read as _, Write as _};
            use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
            use std::os::fd::AsRawFd as _;
            use std::sync::atomic::{AtomicBool, Ordering};
            use std::sync::{Arc, OnceLock};
            use std::time::Duration;

            let sock_addr: SocketAddr = addr
                .parse()
                .with_context(|| format!("invalid NFS server address {addr:?} (expected IP:PORT)"))?;

            let nfs_vers = match vers {
                Some("4" | "4.0") => "4.0",
                Some("4.1") => {
                    #[cfg(target_os = "macos")]
                    bail!("macOS mount_nfs supports NFSv4.0 only (--vers 4)");
                    #[cfg(target_os = "linux")]
                    "4.1"
                }
                Some("4.2") => {
                    #[cfg(target_os = "macos")]
                    bail!("macOS mount_nfs supports NFSv4.0 only (--vers 4)");
                    #[cfg(target_os = "linux")]
                    "4.2"
                }
                Some(other) => {
                    bail!("unsupported NFS version {other:?} (expected 4, 4.0, 4.1, or 4.2)")
                }
                None => {
                    #[cfg(target_os = "macos")]
                    {
                        "4.0"
                    }
                    #[cfg(target_os = "linux")]
                    {
                        "4.2"
                    }
                }
            };

            let invoke_mount = |host_ip: IpAddr, port: u16| -> anyhow::Result<()> {
                let host = if host_ip.is_ipv6() {
                    format!("[{host_ip}]")
                } else {
                    host_ip.to_string()
                };
                let ro_opt = if read_only { ",ro" } else { "" };
                #[cfg(target_os = "linux")]
                let output = std::process::Command::new("mount")
                    .args([
                        "-t",
                        "nfs4",
                        "-o",
                        &format!("vers={nfs_vers},port={port},proto=tcp,nodev,nosuid{ro_opt}"),
                        &format!("{host}:/"),
                    ])
                    .arg(mountpoint)
                    .output()
                    .with_context(|| {
                        format!(
                            "invoking mount -t nfs4 for {host}:{port} on {}",
                            mountpoint.display()
                        )
                    })?;
                #[cfg(target_os = "macos")]
                let output = {
                    let _ = nfs_vers;
                    std::process::Command::new("mount_nfs")
                        .args([
                            "-o",
                            &format!("vers=4,tcp,port={port},nodev,nosuid{ro_opt}"),
                            &format!("{host}:/"),
                        ])
                        .arg(mountpoint)
                        .output()
                        .with_context(|| {
                            format!(
                                "invoking mount_nfs for {host}:{port} on {}",
                                mountpoint.display()
                            )
                        })?
                };
                if !output.status.success() {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    bail!(
                        "mounting NFSv4 export {host}:{port} on {} failed ({}): {}",
                        mountpoint.display(),
                        output.status,
                        stderr.trim()
                    );
                }
                Ok(())
            };

            let Some(tls_dir) = tls_dir else {
                return invoke_mount(sock_addr.ip(), sock_addr.port());
            };

            let tls_cfg = load_mtls_client_config(tls_dir)?;
            let sni: ServerName<'static> = match server_name {
                Some(name) => ServerName::try_from(name.to_owned())
                    .map_err(|e| anyhow::anyhow!("invalid --server-name {name:?}: {e}"))?,
                None => ServerName::from(sock_addr.ip()),
            };

            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .context("binding local NFSv4 mTLS proxy listener")?;
            let local_port = listener.local_addr()?.port();
            listener.set_nonblocking(true)?;

            let stop = Arc::new(AtomicBool::new(false));
            let stop_accept = Arc::clone(&stop);
            let proxy = std::thread::Builder::new()
                .name("cladefs-nfs-mtls".into())
                .spawn(move || {
                    let mut workers: Vec<std::thread::JoinHandle<()>> = Vec::new();
                    while !stop_accept.load(Ordering::Acquire) {
                        let mut pfd = libc::pollfd {
                            fd: listener.as_raw_fd(),
                            events: libc::POLLIN,
                            revents: 0,
                        };
                        // SAFETY: `pfd` is a valid single-element `pollfd` array for this call.
                        let rc = unsafe { libc::poll(&mut pfd, 1, 100) };
                        if rc <= 0 {
                            continue;
                        }
                        let Ok((mut local, _)) = listener.accept() else {
                            continue;
                        };
                        if let Err(err) = local.set_nodelay(true) {
                            log::debug!("cladefsctl: mount-nfs local set_nodelay failed: {err}");
                        }
                        let tls_cfg = Arc::clone(&tls_cfg);
                        let sni = sni.clone();
                        let stop_conn = Arc::clone(&stop_accept);
                        if let Ok(h) = std::thread::Builder::new()
                            .name("cladefs-nfs-conn".into())
                            .spawn(move || {
                                let run = || -> std::io::Result<()> {
                                    let mut remote = TcpStream::connect_timeout(
                                        &sock_addr,
                                        Duration::from_secs(15),
                                    )?;
                                    if let Err(err) = remote.set_nodelay(true) {
                                        log::debug!(
                                            "cladefsctl: mount-nfs remote set_nodelay failed: {err}"
                                        );
                                    }
                                    remote.set_read_timeout(Some(Duration::from_secs(15)))?;
                                    remote.set_write_timeout(Some(Duration::from_secs(15)))?;
                                    let mut tls_conn = rustls::ClientConnection::new(tls_cfg, sni)
                                        .map_err(|e| {
                                            std::io::Error::new(std::io::ErrorKind::InvalidData, e)
                                        })?;
                                    while tls_conn.is_handshaking() {
                                        tls_conn.complete_io(&mut remote)?;
                                    }
                                    remote.set_read_timeout(None)?;
                                    remote.set_write_timeout(None)?;
                                    remote.set_nonblocking(true)?;
                                    local.set_nonblocking(true)?;
                                    let mut to_local: Vec<u8> = Vec::new();
                                    let mut to_local_off = 0usize;
                                    let mut scratch = vec![0u8; 64 * 1024];
                                    let mut remote_eof = false;
                                    let mut local_eof = false;
                                    let mut local_shutdown = false;
                                    while !stop_conn.load(Ordering::Acquire) {
                                        while tls_conn.wants_write() {
                                            match tls_conn.write_tls(&mut remote) {
                                                Ok(0) => break,
                                                Ok(_) => {}
                                                Err(e)
                                                    if e.kind()
                                                        == std::io::ErrorKind::WouldBlock =>
                                                {
                                                    break;
                                                }
                                                Err(e) => return Err(e),
                                            }
                                        }
                                        if remote_eof
                                            && to_local_off == to_local.len()
                                            && !local_shutdown
                                        {
                                            // Best-effort TCP half-close toward local NFS client.
                                            let _ = local.shutdown(Shutdown::Write);
                                            local_shutdown = true;
                                        }
                                        if remote_eof
                                            && to_local_off == to_local.len()
                                            && local_eof
                                            && !tls_conn.wants_write()
                                        {
                                            break;
                                        }
                                        let mut pfds = [
                                            libc::pollfd {
                                                fd: remote.as_raw_fd(),
                                                events: (if !remote_eof
                                                    && tls_conn.wants_read()
                                                    && to_local_off == to_local.len()
                                                {
                                                    libc::POLLIN
                                                } else {
                                                    0
                                                }) | (if tls_conn.wants_write() {
                                                    libc::POLLOUT
                                                } else {
                                                    0
                                                }),
                                                revents: 0,
                                            },
                                            libc::pollfd {
                                                fd: local.as_raw_fd(),
                                                events: (if !local_eof && !tls_conn.wants_write() {
                                                    libc::POLLIN
                                                } else {
                                                    0
                                                }) | (if to_local_off < to_local.len() {
                                                    libc::POLLOUT
                                                } else {
                                                    0
                                                }),
                                                revents: 0,
                                            },
                                        ];
                                        // SAFETY: `pfds` is a valid two-element `pollfd` array.
                                        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, 100) };
                                        if rc < 0 {
                                            let err = std::io::Error::last_os_error();
                                            if err.kind() == std::io::ErrorKind::Interrupted {
                                                continue;
                                            }
                                            return Err(err);
                                        }
                                        if rc == 0 {
                                            continue;
                                        }
                                        if !remote_eof
                                            && (pfds[0].revents & (libc::POLLIN | libc::POLLHUP))
                                                != 0
                                        {
                                            match tls_conn.read_tls(&mut remote) {
                                                Ok(0) => remote_eof = true,
                                                Ok(_) => {
                                                    tls_conn.process_new_packets().map_err(
                                                        |e| {
                                                            std::io::Error::new(
                                                                std::io::ErrorKind::InvalidData,
                                                                e,
                                                            )
                                                        },
                                                    )?;
                                                    loop {
                                                        match tls_conn.reader().read(&mut scratch) {
                                                            Ok(0) => break,
                                                            Ok(n) => to_local
                                                                .extend_from_slice(&scratch[..n]),
                                                            Err(e)
                                                                if e.kind()
                                                                    == std::io::ErrorKind::WouldBlock =>
                                                            {
                                                                break;
                                                            }
                                                            Err(e) => return Err(e),
                                                        }
                                                    }
                                                }
                                                Err(e)
                                                    if e.kind()
                                                        == std::io::ErrorKind::WouldBlock => {}
                                                Err(e) => return Err(e),
                                            }
                                        }
                                        if to_local_off < to_local.len() {
                                            match local.write(&to_local[to_local_off..]) {
                                                Ok(n) => {
                                                    to_local_off += n;
                                                    if to_local_off == to_local.len() {
                                                        to_local.clear();
                                                        to_local_off = 0;
                                                    }
                                                }
                                                Err(e)
                                                    if e.kind()
                                                        == std::io::ErrorKind::WouldBlock => {}
                                                Err(e) => return Err(e),
                                            }
                                        }
                                        if !local_eof
                                            && !tls_conn.wants_write()
                                            && (pfds[1].revents & (libc::POLLIN | libc::POLLHUP))
                                                != 0
                                        {
                                            match local.read(&mut scratch) {
                                                Ok(0) => {
                                                    local_eof = true;
                                                    tls_conn.send_close_notify();
                                                }
                                                Ok(n) => {
                                                    tls_conn.writer().write_all(&scratch[..n])?;
                                                }
                                                Err(e)
                                                    if e.kind()
                                                        == std::io::ErrorKind::WouldBlock => {}
                                                Err(e) => return Err(e),
                                            }
                                        }
                                    }
                                    Ok(())
                                };
                                if let Err(err) = run() {
                                    log::debug!("cladefsctl: mount-nfs connection ended: {err}");
                                }
                            })
                        {
                            workers.push(h);
                        }
                        workers.retain(|h| !h.is_finished());
                    }
                    for h in workers {
                        if let Err(err) = h.join() {
                            log::debug!("cladefsctl: mount-nfs worker ended: {err:?}");
                        }
                    }
                })?;

            if let Err(err) = invoke_mount(IpAddr::V4(Ipv4Addr::LOCALHOST), local_port) {
                stop.store(true, Ordering::Release);
                if let Err(join_err) = proxy.join() {
                    log::debug!("cladefsctl: mount-nfs proxy ended on mount error: {join_err:?}");
                }
                return Err(err);
            }

            static STOP_FLAG: OnceLock<Arc<AtomicBool>> = OnceLock::new();
            // `mount-nfs` runs once per `cladefsctl` process invocation; ignore re-initialization.
            let _ = STOP_FLAG.set(Arc::clone(&stop));
            extern "C" fn on_signal(_sig: libc::c_int) {
                if let Some(flag) = STOP_FLAG.get() {
                    flag.store(true, Ordering::Release);
                }
            }
            // SAFETY: installing a simple async-signal-safe atomic store handler for SIGINT/SIGTERM.
            unsafe {
                libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
                libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
            }

            println!(
                "mounted {addr} (NFSv4 mTLS via 127.0.0.1:{local_port}) on {}; press Ctrl-C after unmounting",
                mountpoint.display()
            );
            while !stop.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(100));
            }
            if let Err(join_err) = proxy.join() {
                log::debug!("cladefsctl: mount-nfs proxy ended: {join_err:?}");
            }
            Ok(())
        }
    }

    /// cladefs: parses `[--storage N] [--fxfs N]` for `cladefsctl ratchet` (doc-28).
    fn parse_ratchet(args: &[&str]) -> anyhow::Result<(Option<u32>, Option<u32>)> {
        let (mut storage, mut fxfs) = (None, None);
        let mut iter = args.iter();
        while let Some(&flag) = iter.next() {
            let raw = iter.next().with_context(|| format!("{flag} takes a version number"))?;
            let val: u32 =
                raw.parse().with_context(|| format!("bad version {raw:?} for {flag}"))?;
            match flag {
                "--storage" => storage = Some(val),
                "--fxfs" => fxfs = Some(val),
                _ => bail!(usage()),
            }
        }
        Ok((storage, fxfs))
    }

    /// cladefs: what `formats` and `ratchet` print of a bucket's ratchet gates (doc-28).
    fn formats_lines(gates: formats::Gates) -> String {
        format!(
            "storage {} (build {}..={})\nfxfs {} (build {}..={})\n",
            gates.storage,
            formats::gates::OLDEST_STORAGE,
            formats::gates::CURRENT_STORAGE,
            gates.removed_fxfs,
            formats::gates::OLDEST_REMOVED_FXFS,
            formats::gates::CURRENT_REMOVED_FXFS,
        )
    }

    /// cladefs: what `buckets` prints of `registry`: `version VERSION`, then each bucket, a line each,
    /// its number and the details recorded, `name=value` (TASK-633.9).
    fn buckets_lines(registry: &bucket_cell::identity::Registry) -> String {
        let mut lines = format!("version {}\n", registry.version);
        for entry in &registry.buckets {
            let bucket_cell::identity::Details {
                provider,
                region,
                url,
                endpoint,
                kms,
                master_key_id,
            } = &entry.details;
            let named = [
                ("provider", provider),
                ("region", region),
                ("url", url),
                ("endpoint", endpoint),
                ("kms", kms),
                ("master_key_id", master_key_id),
            ];
            lines += &entry.number.to_string();
            for (name, value) in named {
                if let Some(value) = value {
                    lines += &format!(" {name}={value}");
                }
            }
            lines += "\n";
        }
        lines
    }

    /// What `stat` says of a cell, which it prints one `name value` a line.
    struct Stat {
        cell: cladefs::CellId,
        capacity: u64,
        used: u64,
        available: u64,
        holding: cladefs::CellHolding,
        public: bool,
        /// Whether the cell is open, if known.
        open: Option<bool>,
    }

    impl std::fmt::Display for Stat {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            let Self { cell, capacity, used, available, holding, public, open } = self;
            let cladefs::CellHolding { bytes, extents } = holding;
            writeln!(f, "cell {cell}\ncapacity {capacity}\nused {used}\navailable {available}")?;
            writeln!(f, "own {}\ninherited {}", bytes.own, bytes.inherited)?;
            writeln!(f, "own_extents {}\ninherited_extents {}", extents.own, extents.inherited)?;
            writeln!(f, "public {public}")?;
            if let Some(open) = open {
                writeln!(f, "open {open}")?;
            }
            Ok(())
        }
    }

    /// cladefs: `stats` as `stats --json` prints it (TASK-111.4): see the module docs. Maps' keys in
    /// order.
    fn stats_json(
        stats: &cladefs::cladefsd::control::proto::GetStatsResponse,
    ) -> serde_json::Value {
        use serde_json::{Value, json};
        let named = |map: &std::collections::HashMap<String, u64>| -> Value {
            map.iter().map(|(name, value)| (name.clone(), Value::from(*value))).collect()
        };
        let nonempty = |text: &str| (!text.is_empty()).then(|| text.to_owned());
        let vms = stats.vms.iter().map(|vm| {
            let guest = vm.guest.as_ref().map(|guest| {
                let histograms: serde_json::Map<String, Value> = (guest.histograms.iter())
                    .map(|(name, histogram)| (name.clone(), json!(histogram.buckets)))
                    .collect();
                json!({
                    "build": nonempty(&guest.build),
                    "counters": named(&guest.counters),
                    "histograms": histograms,
                })
            });
            json!({
                "connection": vm.connection,
                "tenant": base32_id::Short(vm.tenant).to_string(),
                "cell": base32_id::Short(vm.cell).to_string(),
                "vmm": {
                    "build": nonempty(&vm.build),
                    "counters": named(&vm.counters),
                    "gauges": named(&vm.gauges),
                },
                "window": (!vm.window.is_empty()).then(|| named(&vm.window)),
                "answered": vm.answered,
                "answer_ns": vm.answered.then_some(vm.answer_ns),
                "guest": guest,
            })
        });
        json!({
            "taken_unix_ns": stats.taken_unix_ns,
            "cladefsd": {
                "build": stats.build,
                "counters": named(&stats.counters),
                "gauges": named(&stats.gauges),
                // cladefs: in base 32, as `decommission-host` takes it (board 8521).
                "incarnation": (stats.incarnation != 0)
                    .then(|| base32_id::Short(stats.incarnation).to_string()),
            },
            "vms": vms.collect::<Vec<_>>(),
        })
    }

    /// cladefs: prints `value`, as one JSON object if `json`, otherwise as its lines ([`flattened`]):
    /// as `stats` and the API's other answers print (board 8585).
    fn print_value(value: &serde_json::Value, json: bool) -> anyhow::Result<()> {
        match json {
            true => println!("{}", serde_json::to_string_pretty(value)?),
            false => print!("{}", flattened(value)),
        }
        Ok(())
    }

    /// cladefs: what `StatCell` says of a cell, `stat`, every field by its name, as `cells` prints it
    /// (board 8585): its tenant and cell in base 32, its fsync level by name.
    fn stat_json(stat: &cladefs::cladefsd::control::proto::StatCellResponse) -> serde_json::Value {
        let cladefs::cladefsd::control::proto::StatCellResponse {
            tenant,
            cell,
            capacity,
            used,
            available,
            public,
            open,
            own,
            inherited,
            own_extents,
            inherited_extents,
            committed,
            uploading,
            taken_token,
            taken_epoch,
            taken_unix_ms,
            uploaded,
            pending_upload_bytes,
            oldest_pending_ms,
            fsync: _,
            fast_wal,
            fast_wal_bucket,
            fast_wal_degraded,
            ephemeral,
            placement_token,
            disk_bytes,
            disk_charged_bytes,
            disk_granted_bytes,
        } = stat;
        serde_json::json!({
            "tenant": base32_id::Short(*tenant).to_string(),
            "cell": base32_id::Short(*cell).to_string(),
            "capacity": capacity,
            "used": used,
            "available": available,
            "public": public,
            "open": open,
            "own": own,
            "inherited": inherited,
            "own_extents": own_extents,
            "inherited_extents": inherited_extents,
            "committed": committed,
            "uploading": uploading,
            "placement_token": placement_token,
            "taken_token": taken_token,
            "taken_epoch": taken_epoch,
            "taken_unix_ms": taken_unix_ms,
            "uploaded": uploaded,
            "pending_upload_bytes": pending_upload_bytes,
            "oldest_pending_ms": oldest_pending_ms,
            "fsync": stat.fsync().as_str_name(),
            "fast_wal": fast_wal,
            "fast_wal_bucket": fast_wal_bucket,
            "fast_wal_degraded": fast_wal_degraded,
            "ephemeral": ephemeral,
            "disk_bytes": disk_bytes,
            "disk_charged_bytes": disk_charged_bytes,
            "disk_granted_bytes": disk_granted_bytes,
        })
    }

    /// cladefs: what `GetCounters` answers, `counters`, every field by its name, its bucket's under
    /// `object_storage`, as `counters` prints it (board 8585).
    fn counters_json(
        counters: &cladefs::cladefsd::control::proto::GetCountersResponse,
    ) -> serde_json::Value {
        let cladefs::cladefsd::control::proto::GetCountersResponse {
            maps,
            map_ns,
            faults,
            fault_ns,
            page_ins,
            page_in_bytes,
            fetched_bytes,
            reads,
            read_bytes,
            read_stored_bytes,
            prefetches,
            unpacks,
            object_storage,
            commits,
            commit_ns,
            commit_store_ns,
            commit_wait_ns,
            segment_closes,
            segment_close_ns,
        } = counters;
        fn ordered(
            map: &std::collections::HashMap<String, u64>,
        ) -> std::collections::BTreeMap<&str, u64> {
            map.iter().map(|(name, value)| (name.as_str(), *value)).collect()
        }
        let object_storage = object_storage.as_ref().map(|storage| {
            serde_json::json!({
                "requests": ordered(&storage.requests),
                "uploaded_bytes": ordered(&storage.uploaded_bytes),
                "downloaded_bytes": storage.downloaded_bytes,
                "failures": ordered(&storage.failures),
            })
        });
        serde_json::json!({
            "maps": maps,
            "map_ns": map_ns,
            "faults": faults,
            "fault_ns": fault_ns,
            "page_ins": page_ins,
            "page_in_bytes": page_in_bytes,
            "fetched_bytes": fetched_bytes,
            "reads": reads,
            "read_bytes": read_bytes,
            "read_stored_bytes": read_stored_bytes,
            "prefetches": prefetches,
            "unpacks": unpacks,
            "object_storage": object_storage,
            "commits": commits,
            "commit_ns": commit_ns,
            "commit_store_ns": commit_store_ns,
            "commit_wait_ns": commit_wait_ns,
            "segment_closes": segment_closes,
            "segment_close_ns": segment_close_ns,
        })
    }

    /// cladefs: `value`, as lines of a path through it, its keys and indices joined by dots, and a
    /// value there that holds no other: what `stats` prints without `--json`.
    fn flattened(value: &serde_json::Value) -> String {
        use serde_json::Value;
        fn lines(at: &str, value: &Value, out: &mut String) {
            let within =
                |name: &str| if at.is_empty() { name.to_owned() } else { format!("{at}.{name}") };
            match value {
                Value::Object(map) => {
                    map.iter().for_each(|(name, value)| lines(&within(name), value, out))
                }
                Value::Array(values) => (values.iter().enumerate())
                    .for_each(|(index, value)| lines(&within(&index.to_string()), value, out)),
                Value::String(text) => *out += &format!("{at} {text}\n"),
                value => *out += &format!("{at} {value}\n"),
            }
        }
        let mut out = String::new();
        lines("", value, &mut out);
        out
    }

    /// Formats a `DiskInfo` for `cladefsctl disks [--json]`.
    fn disk_json(disk: &cladefs::cladefsd::control::proto::DiskInfo) -> serde_json::Value {
        use cladefs::cladefsd::control::proto::{DiskHealthMode, DiskPlacementMode};
        let health = match disk.state() {
            DiskHealthMode::DiskHealthOnline => "online",
            DiskHealthMode::DiskHealthSuspect => "suspect",
            DiskHealthMode::DiskHealthOffline => "offline",
            DiskHealthMode::DiskHealthReturning => "returning",
        };
        let placement = match disk.placement() {
            DiskPlacementMode::DiskPlacementReadWrite => "read_write",
            DiskPlacementMode::DiskPlacementDrain => "drain",
            DiskPlacementMode::DiskPlacementReadOnly => "read_only",
        };
        let opt = |v: u64| (v != 0).then_some(v);
        serde_json::json!({
            "id": disk.id,
            "device": disk.device,
            "health": health,
            "placement": placement,
            "size_bytes": disk.size_bytes,
            "free_bytes": disk.free_bytes,
            "cap_bytes": opt(disk.cap_bytes),
            "headroom_bytes": disk.headroom_bytes,
            "allowance_bytes": disk.allowance_bytes,
            "cells_bytes": disk.cells_bytes,
            "reserved_bytes": disk.reserved_bytes,
            "cache_bytes": disk.cache_bytes,
            "cache_cap_bytes": opt(disk.cache_cap_bytes),
            "spare_bytes": disk.spare_bytes,
            "under_pressure": disk.under_pressure,
            "dirty_budget_bytes": opt(disk.dirty_budget_bytes),
        })
    }

    pub(super) fn main() -> anyhow::Result<()> {
        // cladefs: its threads' stacks on SIGQUIT, as an import that hung needed (TASK-98, TASK-44.13).
        #[cfg(target_os = "linux")]
        cladefs::stacks::on_sigquit()?;
        // cladefs: warnings, as of reading what the collector marked (TASK-264).
        {
            use cladefs::cladefsd::logging;
            let warnings =
                logging::Settings { level: log::LevelFilter::Warn, ..Default::default() };
            logging::install(warnings)?;
        }
        let args: Vec<String> = std::env::args().skip(1).collect();
        // cladefs: the commit it was built of (TASK-111.7).
        if args == ["--version"] {
            println!("cladefsctl {}", cladefs::BUILD_COMMIT);
            return Ok(());
        }
        // Global flags before the subcommand: `--config PATH` / `-c PATH`, `--socket PATH`,
        // `--timeout SECONDS`.
        let mut config_path: Option<PathBuf> = None;
        let mut socket_cli: Option<PathBuf> = None;
        let mut timeout_cli: Option<std::time::Duration> = None;
        let mut idx = 0usize;
        while idx < args.len() {
            match args[idx].as_str() {
                "--config" | "-c" => {
                    let Some(path) = args.get(idx + 1) else {
                        bail!("--config requires a TOML file path");
                    };
                    config_path = Some(PathBuf::from(path));
                    idx += 2;
                }
                s if s.starts_with("--config=") => {
                    config_path = Some(PathBuf::from(s.trim_start_matches("--config=")));
                    idx += 1;
                }
                "--socket" => {
                    let Some(path) = args.get(idx + 1) else {
                        bail!("--socket requires a control socket path");
                    };
                    socket_cli = Some(PathBuf::from(path));
                    idx += 2;
                }
                s if s.starts_with("--socket=") => {
                    socket_cli = Some(PathBuf::from(s.trim_start_matches("--socket=")));
                    idx += 1;
                }
                "--timeout" => {
                    let Some(given) = args.get(idx + 1) else {
                        bail!("--timeout requires a number of seconds");
                    };
                    timeout_cli = Some(seconds("--timeout", given)?);
                    idx += 2;
                }
                _ => break,
            }
        }
        let rest = &args[idx..];
        let config_path = config_path.or_else(|| {
            std::env::var_os(cladefs_config::CONFIG_ENV)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        });
        let cfg = match config_path {
            Some(path) => cladefs_config::Config::from_toml_file(&path)
                .map_err(anyhow::Error::msg)
                .with_context(|| format!("loading {}", path.display()))?,
            None => cladefs_config::Config::default(),
        };
        cladefs::Host::process().configure(&cfg).map_err(anyhow::Error::msg)?;
        let timeout =
            timeout_cli.or_else(|| cfg.ctl.timeout_secs.map(std::time::Duration::from_secs));
        let control_socket = socket_cli.or_else(|| cfg.control_socket().map(Path::to_path_buf));
        let command = Command::parse(rest)?;
        match control_socket {
            Some(_) if command.is_on_buckets() => command.on_buckets(&cfg),
            Some(socket) => tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(command.through(&socket, timeout)),
            None => command.locally(&cfg),
        }
    }
}
