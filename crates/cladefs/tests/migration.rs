// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Live migration of an ephemeral or bucket-backed cell between two extent daemons sharing a
//! bucket (backlog doc-25, TASK-698.4, board 11369): forked from a version on the first, written
//! there while the second takes its kept segments in rounds, handed over once its guest is gone,
//! read whole on the second; its reference then the second's alone. A hand-over while its cell is
//! open is refused, and one asked again after it was accepted answers so again.

#![cfg(target_os = "linux")]

use cladefs::cladefsd::control::proto::{
    ForkCellRequest, HandOverEphemeralCellRequest, MakeVersionRequest, MigrateEphemeralCellRequest,
    StatCellRequest, SyncCellRequest,
};
use cladefs::testing::Control;
use cladefs::{CellClient, CellId, ExtentId, VolatileSlice, VolatileSliceMut};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const CAPACITY: u64 = 1 << 31;
const EXTENT: usize = 1 << 20;
/// Extents written before the migration begins: past eight segments of 32 MiB, so that some are
/// kept, which the rounds send while the guest runs.
const BEFORE: u64 = 300;
/// Extents written while the migration's rounds run.
const DURING: u64 = 40;

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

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
    process: KillOnDrop,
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
    cfg.disks.push(cladefs::config::DiskEntryConfig {
        id: Some("disk0".to_owned()),
        path: disk,
        cap: None,
        headroom: None,
        cache_cap: None,
        dirty_budget: None,
        placement: cladefs::config::PlacementSpec::ReadWrite,
        durable: false,
        wal_dir: None,
    });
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
    let process =
        command.args(["--config", config_path.to_str().unwrap()]).stderr(log).spawn().unwrap();
    let process = KillOnDrop(process);
    let deadline = Instant::now() + Duration::from_secs(30);
    // The daemon binds the VM socket first. A queued VM connection says nothing
    // about whether control is listening yet, especially on restart (board 17864).
    for socket in [&vms, &control] {
        while let Err(error) = std::os::unix::net::UnixStream::connect(socket) {
            assert!(Instant::now() < deadline, "connecting to {}: {error}", socket.display());
            std::thread::sleep(Duration::from_millis(20));
        }
    }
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

    /// Kills its process, as a crash does.
    fn kill(&mut self) {
        let _ = self.process.0.kill();
        let _ = self.process.0.wait();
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

/// The incarnations the ephemeral cells' references in the bucket at `bucket` name.
fn referring(bucket: &Path) -> Vec<String> {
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
    let incarnation = std::fs::read_to_string(target.ephemeral.join("incarnation")).unwrap();
    // Its version's line (`cladefs ephemeral host 2`, board 8461, doc-28), then the number.
    let (format, incarnation) = incarnation.split_once('\n').unwrap();
    assert_eq!(format, "cladefs ephemeral host 2");
    let incarnation: u64 = incarnation.trim().parse().unwrap();
    let named = referring(&bucket);
    assert_eq!(named.len(), 1, "one reference: {named:?}");
    let noted =
        |daemon: &Daemon| std::fs::read_dir(daemon.ephemeral.join("cells")).unwrap().count();
    assert_eq!((noted(&source), noted(&target)), (0, 1), "the cell is the target's alone");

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
        "{} MiB migrated, the target's incarnation {incarnation:x}, its reference {named:?}",
        BEFORE + DURING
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

    /// How many cells each host's journal notes: the source's, then the target's.
    fn noted(&self) -> (usize, usize) {
        let noted =
            |daemon: &Daemon| std::fs::read_dir(daemon.ephemeral.join("cells")).unwrap().count();
        (noted(&self.source), noted(&self.target))
    }

    /// Asserts the cell served on the source again, the target holding nothing of it: noted on
    /// the source alone, referred to by it alone, its `extents` reading as written.
    fn assert_served_again(&self, extents: u64) {
        assert!(!self.there().exists());
        assert_eq!(self.noted(), (1, 0), "the cell is the source's alone");
        assert_eq!(referring(&self.bucket()).len(), 1, "the source's reference alone");
        let client = CellClient::connect_cell(&self.source.vms, self.child).unwrap();
        assert!(read(&client, self.inherited) == data(1), "the parent's extent read otherwise");
        for sequence in [1, extents / 2, extents] {
            let extent = ExtentId { cell: self.child.id, sequence };
            assert!(read(&client, extent) == data(sequence), "extent {sequence} read otherwise");
        }
    }
}

/// A hand-over the target never answers leaves the cell given up on the source, open
/// there no more, the source restarted too; the target restarted gives up the migration it was
/// taking, and its reference;
/// asked again, it refuses, and the source serves the cell again, holding all it held, the only
/// one referring to its origin.
#[test]
fn hand_overs_refused_leave_the_source_serving() {
    let mut forked = forked(4);
    forked.source.migrate(forked.child, forked.target_at()).unwrap();
    assert_eq!(referring(&forked.bucket()).len(), 2, "the source's and the target's");

    forked.target.kill();
    let unanswered = forked.source.hand_over(forked.child).unwrap_err();
    assert_eq!(unanswered.errno(), Some(cladefs::Errno::ENOTCONN));
    let opens = |forked: &Forked| CellClient::connect_cell(&forked.source.vms, forked.child);
    assert!(opens(&forked).is_err(), "given up, it opens not");
    // The source restarted keeps the cell given up, its reference with it.
    forked.restart(0);
    assert!(opens(&forked).is_err(), "given up, it opens not");
    assert_eq!(referring(&forked.bucket()).len(), 2, "the source's kept as it started again");

    forked.restart(1);
    assert_eq!(referring(&forked.bucket()).len(), 1, "the target's given up as it started again");
    let refused = forked.source.hand_over(forked.child).unwrap_err();
    assert_eq!(refused.errno(), Some(cladefs::Errno::EAGAIN));
    forked.assert_served_again(4);
}
