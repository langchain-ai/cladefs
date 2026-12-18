// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Commands, their arguments and usage errors.

use anyhow::{Context as _, bail};
use std::path::PathBuf;

/// The ID `given` writes, in base 32 (`base32_id`): `what`, as a refusal names it.
fn id(what: &str, given: &str) -> anyhow::Result<u64> {
    base32_id::parse(given).with_context(|| format!("{what} must be in base 32"))
}

/// cladefs: a host's incarnation, in base 32, as the daemon's log, `stats` and `ephemeral-hosts`
/// print it (board 8521, hotbed question 480).
fn incarnation(given: &str) -> anyhow::Result<u64> {
    id("INCARNATION", given)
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
                let named = ["histograms", "guests", "vms"].iter().position(|&named| named == what);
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
pub(super) fn seconds(what: &str, given: &str) -> anyhow::Result<std::time::Duration> {
    // Not a number, or not one a time is: refused below.
    let seconds = given.parse::<f64>().ok().filter(|seconds| *seconds > 0.0);
    // Past what a time holds: refused below.
    let duration = seconds.and_then(|seconds| std::time::Duration::try_from_secs_f64(seconds).ok());
    duration.with_context(|| format!("{what} must be a positive number of seconds: {given:?}"))
}

/// A version's ID, in hexadecimal, as `version` prints it.
fn version(id: &str) -> anyhow::Result<u64> {
    u64::from_str_radix(id, 16).map_err(|_| anyhow::anyhow!("bad version {id:?}: hexadecimal"))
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
pub(super) enum HeadroomArg {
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
    Ok(Command::SetDisk { id: id.to_owned(), cap, cache_cap, headroom, dirty_budget, placement })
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
     cladefsctl stat [--json] TENANT/CELL | \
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
     cladefsctl declare-wal-lost ROOT UUID [REASON] | cladefsctl ratchet URL [--storage N] [--fxfs N] | \
     cladefsctl migrate-to-states URL [--storage N] [--dry-run] [--concurrency N] | cladefsctl --version; \
     without CLADEFSD_GRPC, bucket administration alone; \
     global flags: [--config PATH] [--timeout SECONDS]"
    )
}

#[derive(Clone, Copy)]
pub(super) enum Protocol {
    NineP,
    Nfs,
}

/// What cladefsctl was asked to do. cladefs: what only the daemon does is read by `through`
/// alone.
pub(super) enum Command {
    /// cladefs: a new cell, its ID its bucket's to give (TASK-364, hotbed question 547).
    Create {
        tenant: u64,
        capacity: u64,
        kind: cladefs::cladefsd::control::proto::CellKind,
        fsync: cladefs::cladefsd::control::proto::FsyncLevel,
    },
    Take {
        capacity: u64,
        cell: cladefs::CellId,
        token: Option<u64>,
        kind: cladefs::cladefsd::control::proto::CellKind,
        fsync: cladefs::cladefsd::control::proto::FsyncLevel,
        force_drop_wal: bool,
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
    /// cladefs: what a cell is and holds, as JSON if `json` (`cells --json`'s `stat`).
    Stat {
        target: cladefs::CellId,
        json: bool,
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
    /// A disk cell or version exported over 9P2000.L or NFSv4 (boards 16073, 16074).
    Serve {
        protocol: Protocol,
        target: cladefs::CellId,
        version: u64,
        read_only: bool,
        listen_addr: String,
    },
    /// Stop an export, even while clients are connected if `force`.
    Stop {
        protocol: Protocol,
        target: cladefs::CellId,
        version: u64,
        force: bool,
    },
    /// Active exports of this protocol.
    List {
        protocol: Protocol,
        json: bool,
    },
    /// Mount a remote export, tunneling over mTLS when `--tls-dir` is given.
    Mount {
        protocol: Protocol,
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
    DeclareWalLost {
        url: String,
        id: [u8; 16],
        reason: String,
    },
    /// cladefs: monotonically advance a bucket's storage-version ratchet (doc-28).
    Ratchet {
        url: String,
        storage: Option<u32>,
        removed_fxfs: Option<u32>,
    },
    /// cladefs: metadata-only whole-bucket migration from layouts 31–38 to 39+ (hotbed question
    /// 738).
    MigrateToStates {
        url: String,
        options: bucket_cell::migrate::Options,
    },
}

impl Command {
    pub(super) fn parse(args: &[String]) -> anyhow::Result<Self> {
        let capacity = |capacity: &str| capacity.parse().context("CAPACITY must be a number");
        let token = |token: &str| token.parse().context("TOKEN must be a number");
        let id = |id: &str, what| id.parse().with_context(|| format!("{what} must be a number"));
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
        let fsync_level = |name: &str| {
            use cladefs::cladefsd::control::proto::FsyncLevel;
            match name {
                "ordered" => Ok(FsyncLevel::Ordered),
                "wal" => Ok(FsyncLevel::Wal),
                other => anyhow::bail!("unknown --fsync {other:?} (expected ordered or wal)"),
            }
        };
        let words: Vec<&str> = args.iter().map(String::as_str).collect();
        Ok(match words[..] {
            ["take", ref rest @ ..] => {
                let mut kind = cladefs::cladefsd::control::proto::CellKind::Disk;
                let mut fsync = cladefs::cladefsd::control::proto::FsyncLevel::Ordered;
                let mut force_drop_wal = false;
                let mut r = rest;
                loop {
                    match r {
                        ["--kind", k, tail @ ..] => {
                            kind = cell_kind(k)?;
                            r = tail;
                        }
                        ["--fsync", level, tail @ ..] => {
                            fsync = fsync_level(level)?;
                            r = tail;
                        }
                        ["--force-drop-wal", tail @ ..] => {
                            force_drop_wal = true;
                            r = tail;
                        }
                        _ => break,
                    }
                }
                match r {
                    [size, cell, tail @ ..] if tail.len() <= 1 => Self::Take {
                        capacity: capacity(size)?,
                        cell: parse_cell(cell)?,
                        token: tail.first().map(|rest| token(rest)).transpose()?,
                        kind,
                        fsync,
                        force_drop_wal,
                    },
                    _ => return Err(usage()),
                }
            }
            ["create", ref rest @ ..] => {
                let mut t = bucket_cell::layout::DEFAULT_TENANT;
                let mut kind = cladefs::cladefsd::control::proto::CellKind::Disk;
                let mut fsync = cladefs::cladefsd::control::proto::FsyncLevel::Ordered;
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
                        ["--fsync", level, tail @ ..] => {
                            fsync = fsync_level(level)?;
                            r = tail;
                        }
                        _ => break,
                    }
                }
                match r {
                    [size] => Self::Create { tenant: t, capacity: capacity(size)?, kind, fsync },
                    _ => return Err(usage()),
                }
            }
            ["place", cell, given] => Self::Place { target: target(cell)?, token: token(given)? },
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
            ["stat", cell] => Self::Stat { target: target(cell)?, json: false },
            ["stat", "--json", cell] => Self::Stat { target: target(cell)?, json: true },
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
            ["wait-ephemeral-hand-over", "--migration", migration, cell] => Self::WaitHandOver {
                cell: parse_cell(cell)?,
                migration: number("MIGRATION", migration)?,
            },
            ["abort-ephemeral-migration", cell] => Self::AbortMigration { cell: parse_cell(cell)? },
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
            ["shred-tenant", given] => Self::ShredTenant { bucket: None, tenant: tenant(given)? },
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
            ["serve-9p", ref rest @ ..] => parse_serve(Protocol::NineP, rest)?,
            ["stop-9p", ref rest @ ..] => parse_stop(Protocol::NineP, rest)?,
            ["list-9p", ref rest @ ..] => parse_list(Protocol::NineP, rest)?,
            ["mount-9p", ref rest @ ..] => parse_mount(Protocol::NineP, rest)?,
            ["serve-nfs", ref rest @ ..] => parse_serve(Protocol::Nfs, rest)?,
            ["stop-nfs", ref rest @ ..] => parse_stop(Protocol::Nfs, rest)?,
            ["list-nfs", ref rest @ ..] => parse_list(Protocol::Nfs, rest)?,
            ["mount-nfs", ref rest @ ..] => parse_mount(Protocol::Nfs, rest)?,
            ["format-bucket", url, ref rest @ ..] => {
                Self::FormatBucket { url: url.to_owned(), details: details(rest)? }
            }
            ["add-bucket", root, url, ref rest @ ..] => {
                let details = details(rest)?;
                Self::AddBucket { root: root.to_owned(), url: url.to_owned(), details }
            }
            ["buckets", url] => Self::Buckets { url: url.to_owned() },
            ["declare-wal-lost", url, uuid, ref rest @ ..] if rest.len() <= 1 => {
                let id = bucket_cell::layout::parse_wal_uuid(uuid)
                    .context("expected a volume UUIDv7")?;
                Self::DeclareWalLost {
                    url: url.to_owned(),
                    id,
                    reason: rest.first().copied().unwrap_or_default().to_owned(),
                }
            }
            ["formats", url] => Self::Formats { url: url.to_owned() },
            ["ratchet", url, ref rest @ ..] => {
                let (storage, removed_fxfs) = parse_ratchet(rest)?;
                Self::Ratchet { url: url.to_owned(), storage, removed_fxfs }
            }
            ["migrate-to-states", url, ref rest @ ..] => {
                let options = parse_migrate_to_states(rest)?;
                Self::MigrateToStates { url: url.to_owned(), options }
            }
            _ => bail!(usage()),
        })
    }
}

/// Parses `[--storage N] [--dry-run] [--concurrency N]` for `migrate-to-states`.
fn parse_migrate_to_states(args: &[&str]) -> anyhow::Result<bucket_cell::migrate::Options> {
    let mut options = bucket_cell::migrate::Options::default();
    let mut iter = args.iter();
    while let Some(&flag) = iter.next() {
        match flag {
            "--dry-run" => options.dry_run = true,
            "--storage" => {
                let val = iter.next().with_context(|| "--storage takes a version number")?;
                options.target_storage =
                    val.parse::<u32>().with_context(|| format!("--storage: {val:?}"))?;
            }
            "--concurrency" => {
                let val = iter.next().with_context(|| "--concurrency takes a positive integer")?;
                let parsed =
                    val.parse::<usize>().with_context(|| format!("--concurrency: {val:?}"))?;
                if parsed == 0 {
                    bail!("--concurrency must be >= 1");
                }
                options.concurrency = parsed;
            }
            _ => bail!(usage()),
        }
    }
    Ok(options)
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

fn export_target(args: &[&str]) -> anyhow::Result<(cladefs::CellId, u64)> {
    match args {
        [cell] => Ok((parse_cell(cell)?, 0)),
        [cell, ver] => Ok((parse_cell(cell)?, version(ver)?)),
        _ => bail!(usage()),
    }
}

/// Parse `[--ro] [--listen ADDR] TENANT/CELL [VERSION]`.
fn parse_serve(protocol: Protocol, args: &[&str]) -> anyhow::Result<Command> {
    let mut read_only = false;
    let mut listen_addr = String::new();
    let mut pos = Vec::new();
    let mut iter = args.iter();
    while let Some(&arg) = iter.next() {
        match arg {
            "--ro" | "--read-only" => read_only = true,
            "--listen" => {
                listen_addr = iter.next().with_context(|| "--listen takes HOST:PORT")?.to_string();
            }
            other if other.starts_with("--") => bail!(usage()),
            other => pos.push(other),
        }
    }
    let (target, version) = export_target(&pos)?;
    Ok(Command::Serve { protocol, target, version, read_only, listen_addr })
}

/// Parse `[--force] TENANT/CELL [VERSION]`.
fn parse_stop(protocol: Protocol, args: &[&str]) -> anyhow::Result<Command> {
    let mut force = false;
    let mut pos = Vec::new();
    for &arg in args {
        match arg {
            "--force" => force = true,
            other if other.starts_with("--") => bail!(usage()),
            other => pos.push(other),
        }
    }
    let (target, version) = export_target(&pos)?;
    Ok(Command::Stop { protocol, target, version, force })
}

fn parse_list(protocol: Protocol, args: &[&str]) -> anyhow::Result<Command> {
    let json = match args {
        [] => false,
        ["--json"] => true,
        _ => bail!(usage()),
    };
    Ok(Command::List { protocol, json })
}

/// Only NFS accepts `--vers`. Its platform-specific validation happens at mount time.
fn parse_mount(protocol: Protocol, args: &[&str]) -> anyhow::Result<Command> {
    let mut read_only = false;
    let mut vers = None;
    let mut tls_dir = None;
    let mut server_name = None;
    let mut pos = Vec::new();
    let mut iter = args.iter();
    while let Some(&arg) = iter.next() {
        match arg {
            "--ro" | "--read-only" => read_only = true,
            "--vers" if matches!(protocol, Protocol::Nfs) => {
                vers = Some(
                    iter.next().with_context(|| "--vers takes 4, 4.0, 4.1, or 4.2")?.to_string(),
                );
            }
            "--tls-dir" => {
                tls_dir =
                    Some(PathBuf::from(iter.next().with_context(|| "--tls-dir takes a path")?));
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
    Ok(Command::Mount {
        protocol,
        addr: (*addr).to_owned(),
        mountpoint: PathBuf::from(mountpoint),
        read_only,
        vers,
        tls_dir,
        server_name,
    })
}

/// cladefs: parses `[--storage N] [--fxfs N]` for `cladefsctl ratchet` (doc-28).
fn parse_ratchet(args: &[&str]) -> anyhow::Result<(Option<u32>, Option<u32>)> {
    let (mut storage, mut fxfs) = (None, None);
    let mut iter = args.iter();
    while let Some(&flag) = iter.next() {
        let raw = iter.next().with_context(|| format!("{flag} takes a version number"))?;
        let val: u32 = raw.parse().with_context(|| format!("bad version {raw:?} for {flag}"))?;
        match flag {
            "--storage" => storage = Some(val),
            "--fxfs" => fxfs = Some(val),
            _ => bail!(usage()),
        }
    }
    Ok((storage, fxfs))
}
