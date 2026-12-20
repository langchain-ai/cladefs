// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Live migration of an ephemeral or bucket-backed cell between two extent daemons sharing a
//! bucket (backlog doc-25, TASK-698.4, board 11369): forked from a version on the first, written
//! there while the second takes its kept segments in rounds, handed over once its guest is gone,
//! read whole on the second; its reference then the second's alone. A hand-over while its cell is
//! open is refused, and one asked again after it was accepted answers so again.

#![cfg(target_os = "linux")]

mod common;
use common::process::SpawnedDaemon;

use cladefs::cladefsd::control::proto::{
    AbortEphemeralMigrationRequest, ForkCellRequest, HandOverEphemeralCellRequest,
    MakeVersionRequest, MigrateEphemeralCellRequest, StatCellRequest, SyncCellRequest,
};
use cladefs::testing::Control;
use cladefs::{CellClient, CellId, ExtentId, VolatileSlice, VolatileSliceMut};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

const CAPACITY: u64 = 1 << 31;
const EXTENT: usize = 1 << 20;
/// Extents written before the migration begins: past eight segments of 32 MiB, so that some are
/// kept, which the rounds send while the guest runs.
const BEFORE: u64 = 300;
/// Extents written while the migration's rounds run.
const DURING: u64 = 40;

/// Canonical on-disk cell directory for `cell` on a host rooted at `host_dir`.
fn cell_dir(host_dir: &Path, cell: CellId) -> PathBuf {
    host_dir
        .join("disk0/cells")
        .join(base32_id::Padded(cell.tenant).to_string())
        .join(base32_id::Padded(cell.id).to_string())
}

/// A daemon of a host: its process, its VM socket, a client of its control API, and its
/// ephemeral cells' directory.
struct Daemon {
    process: SpawnedDaemon,
    vms: PathBuf,
    control: Control,
    ephemeral: PathBuf,
}

/// A daemon serving in `dir`, keeping its cells in the file bucket at `bucket`, its
/// ephemeral cells' directory in `dir`, serving its peers at `peers`' first address.
fn daemon(dir: &Path, bucket: &Path, peers: &[String]) -> Daemon {
    daemon_with(dir, bucket, peers, &[])
}

/// A daemon as [`daemon`] starts one, its environment `env` besides: failpoints (FAILPOINTS) its
/// build has, as this crate's tests build it with the `failpoints` feature.
fn daemon_with(dir: &Path, bucket: &Path, peers: &[String], env: &[(&str, &str)]) -> Daemon {
    daemon_logging(dir, bucket, peers, env, Stdio::inherit())
}

/// A daemon as [`daemon_with`] starts one, what it logs going to `log`.
fn daemon_logging(
    dir: &Path,
    bucket: &Path,
    peers: &[String],
    env: &[(&str, &str)],
    log: Stdio,
) -> Daemon {
    let disk = dir.join("disk0");
    std::fs::create_dir_all(&disk).unwrap();
    let (vms, control, ephemeral) =
        (dir.join("cladefsd.sock"), dir.join("control.sock"), dir.join("ephemeral"));
    // A daemon killed before leaves its sockets, which one started again would bind.
    for socket in [&vms, &control] {
        let _ = std::fs::remove_file(socket);
    }
    let mut cfg = cladefs::config::Config::default();
    cfg.daemon.vm_socket = Some(vms.clone());
    cfg.daemon.control_socket = Some(control.clone());
    cfg.daemon.token = Some(1);
    cfg.bucket.url = Some(format!("file://{}/", bucket.display()));
    cfg.disk.part_cache = true;
    cfg.disk.ephemeral_journal = Some(ephemeral.clone());
    cfg.disks.push(common::process::disk0(disk));
    cfg.peers.address = Some(peers[0].clone());
    cfg.peers.peers = peers.to_vec();
    cfg.peers.tls_dir = Some(
        std::env::var_os("CLADEFSD_PEER_TLS")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/peer-tls")
            }),
    );
    let mut command = Command::new(env!("CARGO_BIN_EXE_cladefsd"));
    for (name, value) in env {
        match *name {
            "CLADEFSD_MIGRATION_IDLE" => {
                cfg.peers.migration_idle_secs = Some(value.parse().unwrap())
            }
            "CLADEFSD_UPLOAD_INTERVAL" => {
                cfg.bucket.upload_interval_secs = Some(value.parse().unwrap());
            }
            other => {
                command.env(other, value);
            }
        }
    }
    let config_path = dir.join("cladefs.toml");
    std::fs::write(&config_path, cfg.to_toml_string().unwrap()).unwrap();
    command.args(["--config", config_path.to_str().unwrap()]).stderr(log);
    let process = SpawnedDaemon::start(&mut command, &vms);
    // The daemon binds the VM socket first. A queued VM connection says nothing
    // about whether control is listening yet, especially on restart (board 17864).
    common::process::wait_for_sockets(&[&control], |socket| {
        format!("the daemon never served control at {}", socket.display())
    });
    let control = Control::connect(&control).unwrap();
    Daemon { process, vms, control, ephemeral }
}

impl Daemon {
    fn migrate(&self, cell: CellId, peer: &str) -> Result<u64, cladefs::Error> {
        let request = MigrateEphemeralCellRequest {
            tenant: cell.tenant,
            cell: cell.id,
            peer: peer.to_owned(),
        };
        self.control
            .call(async |client| client.migrate_ephemeral_cell(request).await)
            .map(|response| response.migration)
    }

    fn hand_over(&self, cell: CellId) -> Result<(), cladefs::Error> {
        let request = HandOverEphemeralCellRequest { tenant: cell.tenant, cell: cell.id };
        self.control.call(async |client| client.hand_over_ephemeral_cell(request).await).map(drop)
    }

    fn abort_migration(&self, cell: CellId) -> Result<(), cladefs::Error> {
        let request = AbortEphemeralMigrationRequest { tenant: cell.tenant, cell: cell.id };
        self.control.call(async |client| client.abort_ephemeral_migration(request).await).map(drop)
    }

    /// Reads the host's persisted ephemeral incarnation (`cladefs ephemeral host 2`).
    fn incarnation(&self) -> u64 {
        let raw = std::fs::read_to_string(self.ephemeral.join("incarnation")).unwrap();
        let (format, value) = raw.split_once('\n').unwrap();
        assert_eq!(format, "cladefs ephemeral host 2");
        value.trim().parse().unwrap()
    }

    /// Kills its process, as a crash does.
    fn kill(&mut self) {
        self.process.reap();
    }
}

/// Two loopback addresses no one listens at yet.
fn addresses() -> [String; 2] {
    let listeners = [(); 2].map(|()| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
    listeners.map(|listener| listener.local_addr().unwrap().to_string())
}

/// Bytes of extent `sequence` that don't compress.
fn data(sequence: u64) -> Vec<u8> {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64 ^ sequence;
    (0..EXTENT)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

fn write(client: &CellClient, extent: ExtentId) {
    client.write(extent, 0, &[VolatileSlice::from(&data(extent.sequence)[..])]).unwrap();
    client.commit(None).unwrap();
}

fn read(client: &CellClient, extent: ExtentId) -> Vec<u8> {
    let mut read = vec![0; EXTENT];
    client.read(extent, 0, &mut [VolatileSliceMut::from(&mut read[..])]).unwrap();
    read
}

/// Decodes `<cell>head` directly from the file bucket at `bucket`.
fn read_head(bucket: &Path, cell: CellId) -> bucket_cell::layout::Record {
    let bytes = std::fs::read(bucket.join(bucket_cell::layout::head(cell))).unwrap();
    bucket_cell::layout::Record::decode(cell, &bytes).unwrap()
}

/// Whether the permanent clone reference `<parent>refs/<at>/<child>` exists in `bucket`.
fn clone_ref_exists(bucket: &Path, origin: bucket_cell::layout::Origin, child: CellId) -> bool {
    bucket.join(bucket_cell::layout::reference(origin.parent, origin.at, child)).exists()
}

/// Legacy v10 `ephemeral.*` per-host reference objects in `bucket` (storage v11 writes none).
fn legacy_ephemeral_refs(bucket: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut dirs = vec![bucket.to_owned()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if path.is_dir() {
                dirs.push(path);
            } else if let Some(rest) = name.strip_prefix("ephemeral.") {
                found.push(rest.split('.').next().unwrap().to_owned());
            }
        }
    }
    found.sort();
    found
}

#[test]
fn ephemeral_cells_migrate_live_between_hosts() {
    let dir = tempfile::tempdir().unwrap();
    let bucket = dir.path().join("bucket");
    let hosts = [dir.path().join("source"), dir.path().join("target")];
    for path in [&bucket, &hosts[0], &hosts[1]] {
        std::fs::create_dir(path).unwrap();
    }
    let [source_at, target_at] = addresses();
    let source = daemon(&hosts[0], &bucket, &[source_at.clone(), target_at.clone()]);
    let target = daemon(&hosts[1], &bucket, &[target_at.clone(), source_at]);

    // A version on the source, its parent's extent inherited by the ephemeral cell forked from it.
    let client = CellClient::connect_new(&source.vms, 0, CAPACITY).unwrap();
    let base = CellId { tenant: 0, id: client.cell() };
    let inherited = ExtentId { cell: base.id, sequence: 1 };
    write(&client, inherited);
    drop(client);
    let version = source
        .control
        .call(async |client| {
            client.make_version(MakeVersionRequest { tenant: 0, cell: base.id, keep_last: 0 }).await
        })
        .map(|response| response.version)
        .unwrap();
    source
        .control
        .call(async |client| client.sync_cell(SyncCellRequest { tenant: 0, cell: base.id }).await)
        .map(drop)
        .unwrap();
    let stated = source
        .control
        .call(async |client| client.stat_cell(StatCellRequest { tenant: 0, cell: base.id }).await)
        .unwrap();
    let from = cladefs::CellVersion { tenant: stated.tenant, cell: stated.cell, version };
    let child = source
        .control
        .call(async |client| {
            let cladefs::CellVersion { tenant, cell, version } = from;
            client
                .fork_cell(ForkCellRequest {
                    tenant,
                    cell,
                    version,
                    persistent: Some(false),
                    ..Default::default()
                })
                .await
        })
        .map(|response| CellId { tenant: response.tenant, id: response.cell })
        .unwrap();
    let here = cell_dir(&hosts[0], child);
    let there = cell_dir(&hosts[1], child);
    let source_inc = source.incarnation();
    let target_inc = target.incarnation();
    let initial_head = read_head(&bucket, child);
    assert!(!initial_head.deleted(), "newly forked ephemeral head is live");
    assert_eq!(initial_head.ephemeral_owner, Some(source_inc), "head names source incarnation");
    assert!(initial_head.transfer.is_none(), "no pending transfer before hand-over");
    assert!(
        !initial_head.keks.is_empty(),
        "ephemeral fork head must carry a wrapped KEK (board 19189)"
    );
    assert!(
        !initial_head.deks.is_empty(),
        "ephemeral fork head must carry its initial DEK (board 19189)"
    );
    assert!(
        !initial_head.inherited.is_empty(),
        "ephemeral fork head must carry inherited parent DEKs (board 19189)"
    );
    let origin = initial_head.made.origin().expect("ephemeral fork records its origin");
    assert!(clone_ref_exists(&bucket, origin, child), "permanent clone reference written at fork");

    let client = CellClient::connect_cell(&source.vms, child).unwrap();
    let own = |sequence| ExtentId { cell: child.id, sequence };
    for sequence in 1..=BEFORE {
        write(&client, own(sequence));
    }
    source.migrate(child, &target_at).unwrap();
    for sequence in BEFORE + 1..=BEFORE + DURING {
        write(&client, own(sequence));
    }
    std::thread::sleep(Duration::from_secs(2));
    // Open still, the cell is not handed over.
    let busy = source.hand_over(child).unwrap_err();
    assert_eq!(busy.errno(), Some(cladefs::Errno::EBUSY));
    drop(client);
    source.hand_over(child).unwrap();
    assert!(!here.exists(), "the source's cell directory goes once handed over");
    assert!(there.exists(), "the target's cell directory is installed once handed over");
    let head = read_head(&bucket, child);
    assert!(!head.deleted(), "handed-over ephemeral head is live");
    assert_eq!(head.ephemeral_owner, Some(target_inc), "head names the target incarnation alone");
    assert!(head.transfer.is_none(), "hand-over transfer settled and cleared");
    assert_eq!(head.made.origin(), Some(origin), "origin preserved across hand-over");
    assert_eq!(head.keks, initial_head.keks, "wrapped KEKs preserved across hand-over");
    assert_eq!(head.deks, initial_head.deks, "DEKs preserved across hand-over");
    assert_eq!(head.inherited, initial_head.inherited, "inherited DEKs preserved across hand-over");
    assert!(clone_ref_exists(&bucket, origin, child), "permanent clone reference stays in place");
    assert!(
        legacy_ephemeral_refs(&bucket).is_empty(),
        "storage v11 writes no legacy ephemeral.* reference objects"
    );

    let client = CellClient::connect_cell(&target.vms, child).unwrap();
    assert_eq!(client.cell(), child.id);
    assert!(read(&client, inherited) == data(1), "the parent's extent read otherwise");
    for sequence in 1..=BEFORE + DURING {
        assert!(read(&client, own(sequence)) == data(sequence), "extent {sequence} read otherwise");
    }
    let next = own(BEFORE + DURING + 1);
    write(&client, next);
    drop(client);
    let client = CellClient::connect_cell(&target.vms, child).unwrap();
    assert!(read(&client, next) == data(next.sequence));
    drop(client);
    println!(
        "{} MiB migrated, the target's incarnation {target_inc:x}, head owner {:?}",
        BEFORE + DURING,
        head.ephemeral_owner
    );
}

/// A cell forked on the source, written there, closed: the directory the bucket and both
/// hosts are in, each host's peers, the source's and target's daemons, and the cell's ID.
struct Forked {
    dir: tempfile::TempDir,
    peers: [[String; 2]; 2],
    source: Daemon,
    target: Daemon,
    child: CellId,
    inherited: ExtentId,
}

/// Forks an ephemeral cell on a source, of a version of a base there, and writes `extents` of its
/// own, closed after.
fn forked(extents: u64) -> Forked {
    let dir = tempfile::tempdir().unwrap();
    let bucket = dir.path().join("bucket");
    let hosts = [dir.path().join("source"), dir.path().join("target")];
    for path in [&bucket, &hosts[0], &hosts[1]] {
        std::fs::create_dir(path).unwrap();
    }
    let [source_at, target_at] = addresses();
    let peers = [[source_at.clone(), target_at.clone()], [target_at, source_at]];
    let source = daemon(&hosts[0], &bucket, &peers[0]);
    let target = daemon(&hosts[1], &bucket, &peers[1]);
    let client = CellClient::connect_new(&source.vms, 0, CAPACITY).unwrap();
    let base = CellId { tenant: 0, id: client.cell() };
    let inherited = ExtentId { cell: base.id, sequence: 1 };
    write(&client, inherited);
    drop(client);
    let version = source
        .control
        .call(async |client| {
            client.make_version(MakeVersionRequest { tenant: 0, cell: base.id, keep_last: 0 }).await
        })
        .map(|response| response.version)
        .unwrap();
    source
        .control
        .call(async |client| client.sync_cell(SyncCellRequest { tenant: 0, cell: base.id }).await)
        .map(drop)
        .unwrap();
    let stated = source
        .control
        .call(async |client| client.stat_cell(StatCellRequest { tenant: 0, cell: base.id }).await)
        .unwrap();
    let from = cladefs::CellVersion { tenant: stated.tenant, cell: stated.cell, version };
    let child = source
        .control
        .call(async |client| {
            let cladefs::CellVersion { tenant, cell, version } = from;
            client
                .fork_cell(ForkCellRequest {
                    tenant,
                    cell,
                    version,
                    persistent: Some(false),
                    ..Default::default()
                })
                .await
        })
        .map(|response| CellId { tenant: response.tenant, id: response.cell })
        .unwrap();
    let client = CellClient::connect_cell(&source.vms, child).unwrap();
    for sequence in 1..=extents {
        write(&client, ExtentId { cell: child.id, sequence });
    }
    drop(client);
    Forked { dir, peers, source, target, child, inherited }
}

impl Forked {
    fn bucket(&self) -> PathBuf {
        self.dir.path().join("bucket")
    }

    /// The directory of host `host`: 0 the source's, 1 the target's.
    fn host(&self, host: usize) -> PathBuf {
        self.dir.path().join(["source", "target"][host])
    }

    fn here(&self) -> PathBuf {
        cell_dir(&self.host(0), self.child)
    }

    fn there(&self) -> PathBuf {
        cell_dir(&self.host(1), self.child)
    }

    /// The target's peer address.
    fn target_at(&self) -> &str {
        &self.peers[1][0]
    }

    /// Host `host`'s daemon, killed, as a crash does, and started again.
    fn restart(&mut self, host: usize) {
        self.restart_with(host, &[]);
    }

    /// Host `host`'s daemon, killed, as a crash does, and started again with `env` besides.
    fn restart_with(&mut self, host: usize, env: &[(&str, &str)]) {
        self.restart_logging(host, env, Stdio::inherit());
    }

    /// Host `host`'s daemon, killed, as a crash does, and started again with `env` besides, what
    /// it logs going to `log`.
    fn restart_logging(&mut self, host: usize, env: &[(&str, &str)], log: Stdio) {
        let (dir, bucket) = (self.host(host), self.bucket());
        let killed = match host {
            0 => &mut self.source,
            _ => &mut self.target,
        };
        killed.kill();
        *killed = daemon_logging(&dir, &bucket, &self.peers[host], env, log);
    }

    /// Asserts the cell served on the source again, the target holding nothing of it: `<child>head`
    /// owned by the source with no pending transfer, its permanent clone reference intact, and its
    /// `extents` reading as written.
    fn assert_served_again(&self, extents: u64) {
        assert!(!self.there().exists(), "the target holds no cell directory");
        assert!(self.here().exists(), "the source keeps its cell directory");
        let source_inc = self.source.incarnation();
        let head = read_head(&self.bucket(), self.child);
        assert!(!head.deleted(), "aborted hand-over leaves head live");
        assert_eq!(head.ephemeral_owner, Some(source_inc), "head names the source incarnation");
        assert!(head.transfer.is_none(), "aborted transfer cleared from head");
        let origin = head.made.origin().expect("ephemeral fork preserves its origin");
        assert!(
            clone_ref_exists(&self.bucket(), origin, self.child),
            "permanent clone reference stays in place"
        );
        assert!(
            legacy_ephemeral_refs(&self.bucket()).is_empty(),
            "storage v11 writes no legacy ephemeral.* reference objects"
        );
        let client = CellClient::connect_cell(&self.source.vms, self.child).unwrap();
        assert!(read(&client, self.inherited) == data(1), "the parent's extent read otherwise");
        for sequence in [1, extents / 2, extents] {
            let extent = ExtentId { cell: self.child.id, sequence };
            assert!(read(&client, extent) == data(sequence), "extent {sequence} read otherwise");
        }
    }
}

/// A hand-over the target never answers reserves a pending `Transfer` in `<child>head` targeting
/// the target incarnation, fencing local opens on the source even across a source restart; after
/// the target restarts without having accepted, aborting the migration clears the pending
/// `Transfer` by conditional write (`EAGAIN`), and the source serves the cell again with all
/// written extents intact.
#[test]
fn hand_overs_refused_leave_the_source_serving() {
    let mut forked = forked(4);
    let source_inc = forked.source.incarnation();
    let target_inc = forked.target.incarnation();
    let origin = read_head(&forked.bucket(), forked.child)
        .made
        .origin()
        .expect("ephemeral fork records its origin");

    forked.source.migrate(forked.child, forked.target_at()).unwrap();
    let prepared = read_head(&forked.bucket(), forked.child);
    assert_eq!(prepared.ephemeral_owner, Some(source_inc), "pre-copy leaves source as owner");
    assert!(prepared.transfer.is_none(), "pre-copy does not reserve Transfer yet");
    assert!(clone_ref_exists(&forked.bucket(), origin, forked.child));
    assert!(legacy_ephemeral_refs(&forked.bucket()).is_empty());

    forked.target.kill();
    let unanswered = forked.source.hand_over(forked.child).unwrap_err();
    assert_eq!(unanswered.errno(), Some(cladefs::Errno::ENOTCONN));
    let pending = read_head(&forked.bucket(), forked.child);
    assert!(!pending.deleted());
    assert_eq!(pending.ephemeral_owner, Some(source_inc), "source remains owner while pending");
    let transfer = pending.transfer.as_ref().expect("unanswered hand-over reserves Transfer");
    assert_eq!(transfer.target_incarnation(), target_inc, "Transfer names target incarnation");
    assert_eq!(transfer.decision(), None, "Transfer decision still undecided");
    let opens = |forked: &Forked| CellClient::connect_cell(&forked.source.vms, forked.child);
    assert!(opens(&forked).is_err(), "fenced by pending Transfer, it opens not");
    // The source restarted keeps the cell fenced by `<child>head.transfer`.
    forked.restart(0);
    assert!(opens(&forked).is_err(), "fenced by pending Transfer across source restart");
    let after_source_restart = read_head(&forked.bucket(), forked.child);
    assert_eq!(after_source_restart.ephemeral_owner, Some(source_inc));
    let transfer = after_source_restart
        .transfer
        .as_ref()
        .expect("pending Transfer persists across source restart");
    assert_eq!(transfer.target_incarnation(), target_inc);
    assert_eq!(transfer.decision(), None);

    forked.restart(1);
    assert!(!forked.there().exists(), "restarted target holds no uncommitted cell directory");
    let aborted = forked.source.abort_migration(forked.child).unwrap_err();
    assert_eq!(aborted.errno(), Some(cladefs::Errno::EAGAIN));
    forked.assert_served_again(4);
}
