// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The CAS of extent daemons sharing a bucket, as hosts of a build farm run them (board 15894):
//! blobs put on one host read on the others before the bucket has them, through their owners;
//! packed into the bucket at their interval, on a flush, or as a daemon drains; recovered from a
//! host's disk after it crashed, then uploaded; read from the bucket by a host that never saw
//! them; action results kept by their owners at once, and in the bucket only once their outputs
//! are; and what is not what it says refused, from a caller or from the bucket.

#![cfg(target_os = "linux")]

use cladefs::cladefsd::cas::proto::{
    BatchGetBlobsRequest, BatchPutBlobsRequest, Digest, FindMissingBlobsRequest, FlushRequest,
    GetActionResultRequest, GetBlobRequest, PutActionResultRequest, PutBlobRequest,
};
use cladefs::testing::Cas;
use sha2::Digest as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};
use tonic::Code;

/// A pack's interval long enough that none closes by it during a test.
const NEVER: u64 = 3_600_000;

/// A daemon of a host: its process, its configuration, its control and VM sockets.
struct Daemon {
    process: Option<Child>,
    config: PathBuf,
    control: PathBuf,
    vms: PathBuf,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if let Some(mut process) = self.process.take() {
            let _ = process.kill();
            let _ = process.wait();
        }
    }
}

/// Loopback addresses no one listens at yet.
fn addresses(count: usize) -> Vec<String> {
    let listeners: Vec<_> =
        (0..count).map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap()).collect();
    listeners.iter().map(|listener| listener.local_addr().unwrap().to_string()).collect()
}

impl Daemon {
    /// A daemon in `dir`, of the file bucket at `bucket`, its packs closed every `flush_ms`; at
    /// `peers[me]` among `peers`, if given.
    fn start(dir: &Path, bucket: &Path, peers: Option<(&[String], usize)>, flush_ms: u64) -> Self {
        Self::start_with(dir, bucket, peers, flush_ms, |_| {})
    }

    /// [`Daemon::start`], its configuration changed by `change` last.
    fn start_with(
        dir: &Path,
        bucket: &Path,
        peers: Option<(&[String], usize)>,
        flush_ms: u64,
        change: impl FnOnce(&mut cladefs::config::Config),
    ) -> Self {
        let disk = dir.join("disk0");
        std::fs::create_dir_all(&disk).unwrap();
        let mut cfg = cladefs::config::Config::default();
        let control = dir.join("control.sock");
        let vms = dir.join("cladefsd.sock");
        cfg.daemon.vm_socket = Some(vms.clone());
        cfg.daemon.control_socket = Some(control.clone());
        cfg.daemon.token = Some(1);
        cfg.bucket.url = Some(format!("file://{}/", bucket.display()));
        cfg.disk.part_cache = true;
        cfg.disks.push(cladefs::config::DiskEntryConfig {
            id: Some("disk0".to_owned()),
            path: disk,
            cap: None,
            headroom: None,
            cache_cap: None,
            dirty_budget: None,
            placement: cladefs::config::PlacementSpec::ReadWrite,
        });
        cfg.cas.enabled = true;
        cfg.cas.flush_ms = Some(flush_ms);
        cfg.cas.manifest_secs = Some(1);
        if let Some((peers, me)) = peers {
            cfg.peers.address = Some(peers[me].clone());
            cfg.peers.peers = peers.to_vec();
            cfg.peers.tls_dir = Some(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/peer-tls"));
        }
        change(&mut cfg);
        let config = dir.join("cladefs.toml");
        std::fs::write(&config, cfg.to_toml_string().unwrap()).unwrap();
        let mut daemon = Self { process: None, config, control, vms };
        daemon.run();
        daemon
    }

    /// Starts its process, as it was configured, and waits for its control API: the sockets a
    /// crashed one left removed first, as its host's service manager does.
    fn run(&mut self) {
        for socket in [&self.control, &self.vms] {
            match std::fs::remove_file(socket) {
                Err(err) if err.kind() != std::io::ErrorKind::NotFound => panic!("{err}"),
                _ => {}
            }
        }
        let mut command = Command::new(env!("CARGO_BIN_EXE_cladefsd"));
        command.args(["--config", self.config.to_str().unwrap()]);
        self.process = Some(command.spawn().unwrap());
        let deadline = Instant::now() + Duration::from_secs(30);
        while std::os::unix::net::UnixStream::connect(&self.control).is_err() {
            assert!(Instant::now() < deadline, "the daemon never served");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn cas(&self) -> Cas {
        Cas::connect(&self.control).unwrap()
    }

    /// Kills it, as a crash does.
    fn crash(&mut self) {
        let mut process = self.process.take().unwrap();
        process.kill().unwrap();
        process.wait().unwrap();
    }

    /// Has it drain (SIGTERM) and waits for it to exit: its status.
    fn terminate(&mut self) -> std::process::ExitStatus {
        let mut process = self.process.take().unwrap();
        let killed = Command::new("kill").args(["-TERM", &process.id().to_string()]).status();
        assert!(killed.unwrap().success());
        let deadline = Instant::now() + Duration::from_secs(90);
        loop {
            if let Some(status) = process.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "the daemon never exited");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// `len` bytes of `seed`'s, which don't compress.
fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64 ^ seed.wrapping_mul(0x2545_f491_4f6c_dd1d);
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

/// Blobs of a build: many small ones, compressible and not, an empty one.
fn blobs(seed: u64) -> Vec<Vec<u8>> {
    let mut blobs: Vec<Vec<u8>> =
        (0..40).map(|at| noise(seed * 1000 + at, 100 + at as usize * 97)).collect();
    blobs.push(format!("int main() {{ return {seed}; }}\n").repeat(500).into_bytes());
    blobs.push(Vec::new());
    blobs
}

fn digest(blob: &[u8]) -> Digest {
    Digest { sha256: sha2::Sha256::digest(blob).to_vec(), size: blob.len() as u64 }
}

fn put(cas: &Cas, blobs: &[Vec<u8>]) {
    let request = BatchPutBlobsRequest {
        blobs: blobs
            .iter()
            .map(|blob| PutBlobRequest { digest: Some(digest(blob)), data: blob.clone() })
            .collect(),
    };
    let answer = cas.call(async |cas| cas.batch_put_blobs(request).await).unwrap();
    let codes: Vec<i32> = answer.statuses.iter().map(|status| status.code).collect();
    assert_eq!(codes, vec![0; blobs.len()], "{:?}", answer.statuses);
}

fn get(cas: &Cas, blob: &[u8], hint: &str) -> Result<Vec<u8>, Code> {
    let request = GetBlobRequest { digest: Some(digest(blob)), hint_peer: hint.to_owned() };
    cas.call(async |cas| cas.get_blob(request).await).map(|got| got.data).map_err(|s| s.code())
}

fn flush(cas: &Cas) {
    cas.call(async |cas| cas.flush(FlushRequest {}).await).unwrap();
}

/// The files under `dir` of the bucket, recursively, if any.
fn files(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut found = Vec::new();
    for entry in entries {
        let path = entry.unwrap().path();
        match path.is_dir() {
            true => found.extend(files(&path)),
            false => found.push(path),
        }
    }
    found.sort();
    found
}

fn packs(bucket: &Path) -> Vec<PathBuf> {
    files(&bucket.join("_cas/packs"))
}

/// Blobs put on one host are read on the others before the bucket has any: through their
/// owners, who were told where they are, or from the peer hinted; FindMissingBlobs finds them,
/// and none but what no host has.
#[test]
fn blobs_are_read_from_peers_before_the_bucket_has_them() {
    let dir = tempfile::tempdir().unwrap();
    let bucket = dir.path().join("bucket");
    let peers = addresses(3);
    let hosts: Vec<Daemon> = (0..3)
        .map(|at| {
            Daemon::start(&dir.path().join(format!("h{at}")), &bucket, Some((&peers, at)), NEVER)
        })
        .collect();
    let blobs = blobs(1);
    put(&hosts[0].cas(), &blobs);
    for blob in &blobs {
        assert_eq!(get(&hosts[1].cas(), blob, "").as_deref(), Ok(&blob[..]));
        assert_eq!(get(&hosts[2].cas(), blob, &peers[0]).as_deref(), Ok(&blob[..]));
    }
    let request = BatchGetBlobsRequest {
        digests: blobs.iter().map(|blob| digest(blob)).collect(),
        hint_peer: String::new(),
    };
    let batch = hosts[2].cas().call(async |cas| cas.batch_get_blobs(request).await).unwrap();
    let got: Vec<Vec<u8>> = batch.blobs.into_iter().map(|blob| blob.data).collect();
    assert_eq!(got, blobs);
    let unknown = noise(99, 1000);
    let mut asked: Vec<Digest> = blobs.iter().map(|blob| digest(blob)).collect();
    asked.push(digest(&unknown));
    let request = FindMissingBlobsRequest { digests: asked };
    let missing = hosts[1].cas().call(async |cas| cas.find_missing_blobs(request).await).unwrap();
    assert_eq!(missing.missing, vec![digest(&unknown)]);
    assert_eq!(get(&hosts[1].cas(), &unknown, ""), Err(Code::NotFound));
    assert_eq!(packs(&bucket), Vec::<PathBuf>::new(), "no pack closed by its interval yet");
}

/// A host killed before its packs closed loses no blob it acknowledged: as it starts again, its
/// open pack is closed and uploaded; meanwhile its peers find the blobs nowhere, and say so (no
/// small blob given its owner here, which would find it there).
#[test]
fn a_crashed_host_uploads_its_blobs_as_it_starts_again() {
    let dir = tempfile::tempdir().unwrap();
    let bucket = dir.path().join("bucket");
    let peers = addresses(2);
    let unpushed = |cfg: &mut cladefs::config::Config| {
        cfg.cas.push_below_bytes = Some(cladefs::config::ByteSize(0));
    };
    let start = |name: &str, me: usize| {
        Daemon::start_with(&dir.path().join(name), &bucket, Some((&peers, me)), NEVER, unpushed)
    };
    let mut writer = start("writer", 0);
    let reader = start("reader", 1);
    let blobs = blobs(2);
    put(&writer.cas(), &blobs);
    writer.crash();
    assert_eq!(packs(&bucket), Vec::<PathBuf>::new());
    assert_eq!(get(&reader.cas(), &blobs[0], &peers[0]), Err(Code::NotFound));
    writer.run();
    flush(&writer.cas());
    assert!(!packs(&bucket).is_empty(), "the recovered pack uploaded");
    let clean = Daemon::start(&dir.path().join("clean"), &bucket, None, NEVER);
    for blob in &blobs {
        assert_eq!(get(&clean.cas(), blob, "").as_deref(), Ok(&blob[..]));
    }
}

/// A flush packs every blob given into the bucket, small ones together, a large one alone; a host
/// that never saw them reads them from there, as its index of the bucket says.
#[test]
fn a_clean_host_reads_flushed_blobs_from_the_bucket() {
    let dir = tempfile::tempdir().unwrap();
    let bucket = dir.path().join("bucket");
    let writer = Daemon::start(&dir.path().join("writer"), &bucket, None, NEVER);
    let mut all = blobs(3);
    all.push(noise(3, 3 << 20));
    put(&writer.cas(), &all);
    flush(&writer.cas());
    assert_eq!(packs(&bucket).len(), 2, "the small blobs' pack and the large one's");
    assert!(!files(&bucket.join("_cas/index")).is_empty(), "an index manifest of them");
    let clean = Daemon::start(&dir.path().join("clean"), &bucket, None, NEVER);
    for blob in &all {
        assert_eq!(get(&clean.cas(), blob, "").as_deref(), Ok(&blob[..]));
    }
    let request =
        FindMissingBlobsRequest { digests: all.iter().map(|blob| digest(blob)).collect() };
    let missing = clean.cas().call(async |cas| cas.find_missing_blobs(request).await).unwrap();
    assert_eq!(missing.missing, Vec::new());
}

/// A draining daemon uploads every blob it was given before it exits, its packs closed long
/// before their interval.
#[test]
fn a_draining_daemon_uploads_every_blob() {
    let dir = tempfile::tempdir().unwrap();
    let bucket = dir.path().join("bucket");
    let mut writer = Daemon::start(&dir.path().join("writer"), &bucket, None, NEVER);
    let blobs = blobs(4);
    put(&writer.cas(), &blobs);
    assert_eq!(packs(&bucket), Vec::<PathBuf>::new());
    assert!(writer.terminate().success());
    assert_eq!(packs(&bucket).len(), 1);
    let clean = Daemon::start(&dir.path().join("clean"), &bucket, None, NEVER);
    for blob in &blobs {
        assert_eq!(get(&clean.cas(), blob, "").as_deref(), Ok(&blob[..]));
    }
}

/// An action's result is served by its owner at once, and written to the bucket only once its
/// outputs are there: a host reading it from the bucket finds its outputs there too. One naming
/// an output found nowhere is refused.
#[test]
fn action_results_reach_the_bucket_only_after_their_outputs() {
    let dir = tempfile::tempdir().unwrap();
    let bucket = dir.path().join("bucket");
    let peers = addresses(2);
    let worker = Daemon::start(&dir.path().join("worker"), &bucket, Some((&peers, 0)), NEVER);
    let other = Daemon::start(&dir.path().join("other"), &bucket, Some((&peers, 1)), NEVER);
    let outputs = blobs(5);
    put(&worker.cas(), &outputs);
    let actions: Vec<Vec<u8>> = (0..8u8).map(|at| sha2::Sha256::digest([at]).to_vec()).collect();
    for action in &actions {
        let request = PutActionResultRequest {
            action: action.clone(),
            result: b"an ActionResult".to_vec(),
            outputs: outputs.iter().map(|blob| digest(blob)).collect(),
        };
        worker.cas().call(async |cas| cas.put_action_result(request).await).unwrap();
    }
    for action in &actions {
        let request = GetActionResultRequest { action: action.clone() };
        let got = other.cas().call(async |cas| cas.get_action_result(request).await).unwrap();
        assert_eq!(got.result, b"an ActionResult");
        assert_eq!(got.outputs.len(), outputs.len());
    }
    assert_eq!(files(&bucket.join("_cas/ac")), Vec::<PathBuf>::new(), "outputs not uploaded yet");
    flush(&worker.cas());
    assert_eq!(files(&bucket.join("_cas/ac")).len(), actions.len());
    let clean = Daemon::start(&dir.path().join("clean"), &bucket, None, NEVER);
    let request = GetActionResultRequest { action: actions[0].clone() };
    let got = clean.cas().call(async |cas| cas.get_action_result(request).await).unwrap();
    assert_eq!(got.result, b"an ActionResult");
    for blob in &outputs {
        assert_eq!(get(&clean.cas(), blob, "").as_deref(), Ok(&blob[..]));
    }
    let request = PutActionResultRequest {
        action: actions[0].clone(),
        result: Vec::new(),
        outputs: vec![digest(&noise(77, 10))],
    };
    let refused = clean.cas().call(async |cas| cas.put_action_result(request).await);
    assert_eq!(refused.map(drop).map_err(|status| status.code()), Err(Code::FailedPrecondition));
}

/// What a caller gives that is not what it says is refused; a pack in the bucket corrupt is never
/// read as its blobs.
#[test]
fn what_is_not_what_it_says_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let bucket = dir.path().join("bucket");
    let writer = Daemon::start(&dir.path().join("writer"), &bucket, None, NEVER);
    let cas = writer.cas();
    let blob = noise(6, 5000);
    let refused = |request: PutBlobRequest| {
        cas.call(async |cas| cas.put_blob(request).await).map(drop).map_err(|status| status.code())
    };
    let named = |sha256: Vec<u8>, size: u64| Some(Digest { sha256, size });
    let other = sha2::Sha256::digest(b"other").to_vec();
    let sha = digest(&blob).sha256;
    for (digest, code) in [
        (named(other, 5000), Code::InvalidArgument),
        (named(sha[..31].to_vec(), 5000), Code::InvalidArgument),
        (named([sha.clone(), vec![0]].concat(), 5000), Code::InvalidArgument),
        (named(sha.clone(), 4999), Code::InvalidArgument),
        (named(sha.clone(), (48 << 20) + 1), Code::OutOfRange),
        (named(sha.clone(), u64::MAX), Code::OutOfRange),
        (None, Code::InvalidArgument),
    ] {
        assert_eq!(refused(PutBlobRequest { digest, data: blob.clone() }), Err(code));
    }
    put(&cas, std::slice::from_ref(&blob));
    flush(&cas);
    let [pack] = &packs(&bucket)[..] else { panic!("one pack") };
    let mut bytes = std::fs::read(pack).unwrap();
    bytes[100] ^= 0x10;
    std::fs::write(pack, bytes).unwrap();
    let clean = Daemon::start(&dir.path().join("clean"), &bucket, None, NEVER);
    assert_eq!(get(&clean.cas(), &blob, ""), Err(Code::NotFound));
}
