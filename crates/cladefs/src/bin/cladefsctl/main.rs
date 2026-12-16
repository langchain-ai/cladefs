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
//! cladefsctl stat [--json] TENANT/CELL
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
//! cladefsctl declare-wal-lost ROOT UUID [REASON]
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

#[cfg(madsim)]
fn main() {
    eprintln!("cladefsctl does not run under madsim");
    std::process::exit(2);
}

#[cfg(not(madsim))]
mod exports;
#[cfg(not(madsim))]
mod parse;
#[cfg(not(madsim))]
mod render;
#[cfg(not(madsim))]
mod run;

#[cfg(not(madsim))]
fn main() -> anyhow::Result<()> {
    use anyhow::{Context as _, bail};
    use parse::{Command, seconds};
    use std::path::{Path, PathBuf};

    // cladefs: its threads' stacks on SIGQUIT, as an import that hung needed (TASK-98, TASK-44.13).
    #[cfg(target_os = "linux")]
    cladefs::stacks::on_sigquit()?;
    // cladefs: warnings, as of reading what the collector marked (TASK-264).
    {
        use cladefs::cladefsd::logging;
        let warnings = logging::Settings { level: log::LevelFilter::Warn, ..Default::default() };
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
        std::env::var_os(cladefs_config::CONFIG_ENV).filter(|v| !v.is_empty()).map(PathBuf::from)
    });
    let cfg = match config_path {
        Some(path) => cladefs_config::Config::from_toml_file(&path)
            .map_err(anyhow::Error::msg)
            .with_context(|| format!("loading {}", path.display()))?,
        None => cladefs_config::Config::default(),
    };
    cladefs::Host::process().configure(&cfg).map_err(anyhow::Error::msg)?;
    let timeout = timeout_cli.or_else(|| cfg.ctl.timeout_secs.map(std::time::Duration::from_secs));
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
