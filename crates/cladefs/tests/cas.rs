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
            .map(|blob| PutBlobRequest {
                digest: Some(digest(blob)),
                data: blob.clone(),
                offset: 0,
            })
            .collect(),
    };
    let answer = cas.call(async |cas| cas.batch_put_blobs(request).await).unwrap();
    let codes: Vec<i32> = answer.statuses.iter().map(|status| status.code).collect();
    assert_eq!(codes, vec![0; blobs.len()], "{:?}", answer.statuses);
}

fn get(cas: &Cas, blob: &[u8], hint: &str) -> Result<Vec<u8>, Code> {
    let request = GetBlobRequest {
        digest: Some(digest(blob)),
        hint_peer: hint.to_owned(),
        offset: 0,
        limit: 0,
    };
    cas.run(async |cas| {
        let mut stream = cas.get_blob(request).await.map_err(|s| s.code())?.into_inner();
        let mut out = Vec::new();
        while let Some(chunk) = stream.message().await.map_err(|s| s.code())? {
            assert_eq!(chunk.offset, out.len() as u64);
            out.extend_from_slice(&chunk.data);
        }
        Ok(out)
    })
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
    // Ignore in-flight `LocalFileSystem` staging files (`<id>.pack#<n>`) until atomically renamed
    // to `.pack` (board 16347).
    files(&bucket.join("_cas/packs"))
        .into_iter()
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("pack"))
        .collect()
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
        cas.call(async |cas| cas.put_blob(futures::stream::iter([request])).await)
            .map(drop)
            .map_err(|status| status.code())
    };
    let named = |sha256: Vec<u8>, size: u64| Some(Digest { sha256, size });
    let other = sha2::Sha256::digest(b"other").to_vec();
    let sha = digest(&blob).sha256;
    for (digest, code) in [
        (named(other, 5000), Code::InvalidArgument),
        (named(sha[..31].to_vec(), 5000), Code::InvalidArgument),
        (named([sha.clone(), vec![0]].concat(), 5000), Code::InvalidArgument),
        (named(sha.clone(), 4999), Code::InvalidArgument),
        (named(sha.clone(), (4 << 30) + 1), Code::OutOfRange),
        (named(sha.clone(), u64::MAX), Code::OutOfRange),
        (None, Code::InvalidArgument),
    ] {
        assert_eq!(refused(PutBlobRequest { digest, data: blob.clone(), offset: 0 }), Err(code));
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

/// Two peerless daemons (different DCs, zero `:9185` ingress) sharing one bucket exchange blobs
/// and action results immediately over the bucket without waiting for `[cas].manifest_secs`:
/// - `Flush()` writes an index manifest discovered on-demand by `FindMissingBlobs` and `GetBlob`
///   (including back-to-back flushes);
/// - background `flush_ms` packs uploaded before any manifest are discovered on `GetBlob` miss
///   via suffix-table scan;
/// - `GetActionResult` reads `_cas/ac/<sha256>` directly and learns output pack coordinates so
///   follow-up `GetBlob` calls range-read from the bucket immediately.
#[test]
fn cross_dc_peerless_sharing_over_bucket() {
    let dir = tempfile::tempdir().unwrap();
    let bucket = dir.path().join("bucket");
    let no_poll = |cfg: &mut cladefs::config::Config| {
        cfg.cas.manifest_secs = Some(3600);
    };
    let writer = Daemon::start_with(&dir.path().join("writer"), &bucket, None, NEVER, no_poll);
    let reader = Daemon::start_with(&dir.path().join("reader"), &bucket, None, NEVER, no_poll);

    // 1. Flush batch 1 on writer; already-running reader finds it immediately via on-demand
    // manifest refresh (manifest_secs = 3600 never fires).
    let batch1 = blobs(10);
    put(&writer.cas(), &batch1);
    flush(&writer.cas());
    let missing1 = reader
        .cas()
        .call(async |cas| {
            cas.find_missing_blobs(FindMissingBlobsRequest {
                digests: batch1.iter().map(|b| digest(b)).collect(),
            })
            .await
        })
        .unwrap();
    assert_eq!(missing1.missing, Vec::new(), "FindMissingBlobs must see flushed batch1");
    for blob in &batch1 {
        assert_eq!(get(&reader.cas(), blob, "").as_deref(), Ok(&blob[..]));
    }

    // 2. Back-to-back Flush batch 2 immediately after: reader must not be blocked by cooldown.
    let batch2 = blobs(11);
    put(&writer.cas(), &batch2);
    flush(&writer.cas());
    for blob in &batch2 {
        assert_eq!(get(&reader.cas(), blob, "").as_deref(), Ok(&blob[..]));
    }

    // 3. Background `flush_ms` pack uploaded WITHOUT `Flush()` (no new `.idx` manifest):
    // reader discovers the unlisted pack on `GetBlob` miss via suffix scan.
    let manifests_before = files(&bucket.join("_cas/index")).len();
    let packs_before: std::collections::BTreeSet<PathBuf> = packs(&bucket).into_iter().collect();
    let bg_writer = Daemon::start_with(&dir.path().join("bg-writer"), &bucket, None, 100, no_poll);
    let batch3 = blobs(12);
    put(&bg_writer.cas(), &batch3);
    let expected_shas: Vec<Vec<u8>> =
        batch3.iter().filter(|b| !b.is_empty()).map(|b| digest(b).sha256).collect();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        // Under parallel CPU load `flush_ms = 100` can split `batch3` across more than one pack;
        // wait until every non-empty blob's SHA-256 appears in the newly uploaded bucket packs
        // before `reader` probes the bucket (board 16347).
        let new_bytes: Vec<Vec<u8>> = packs(&bucket)
            .into_iter()
            .filter(|p| !packs_before.contains(p))
            .filter_map(|p| std::fs::read(p).ok())
            .collect();
        let all_uploaded = !new_bytes.is_empty()
            && expected_shas.iter().all(|sha| {
                new_bytes.iter().any(|pack| pack.windows(sha.len()).any(|w| w == sha.as_slice()))
            });
        if all_uploaded {
            break;
        }
        assert!(Instant::now() < deadline, "background flush_ms never uploaded pack");
        std::thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(
        files(&bucket.join("_cas/index")).len(),
        manifests_before,
        "manifest_secs=3600 must not have written a manifest yet"
    );
    for blob in &batch3 {
        assert_eq!(get(&reader.cas(), blob, "").as_deref(), Ok(&blob[..]));
    }

    // 4. Cross-DC peerless Action Cache: PutActionResult + Flush on writer -> GetActionResult on
    // a fresh already-running reader -> immediate GetBlob of every output from learned pack coords.
    let ac_reader =
        Daemon::start_with(&dir.path().join("ac-reader"), &bucket, None, NEVER, no_poll);
    let outputs = blobs(13);
    put(&writer.cas(), &outputs);
    let action = sha2::Sha256::digest(b"cross-dc-action").to_vec();
    writer
        .cas()
        .call(async |cas| {
            cas.put_action_result(PutActionResultRequest {
                action: action.clone(),
                result: b"cross-dc-result".to_vec(),
                outputs: outputs.iter().map(|b| digest(b)).collect(),
            })
            .await
        })
        .unwrap();
    flush(&writer.cas());
    let got = ac_reader
        .cas()
        .call(async |cas| cas.get_action_result(GetActionResultRequest { action }).await)
        .unwrap();
    assert_eq!(got.result, b"cross-dc-result");
    assert_eq!(got.outputs.len(), outputs.len());
    for blob in &outputs {
        assert_eq!(get(&ac_reader.cas(), blob, "").as_deref(), Ok(&blob[..]));
    }
}

/// Hosts in two peer sites (`home-lan` and `vultr-cdg`) plus a standalone peerless host sharing
/// one bucket:
/// - broadcasting the full fleet via `SetPeers(peers, scoped=true)` isolates each site's peer ring
///   without clobbering the other site through bucket `events`;
/// - same-site peers read un-flushed blobs over TCP; cross-site peers (even with cross-site
///   `hint_peer`) never read un-flushed blobs over TCP and seamlessly share blobs via the bucket
///   once flushed.
#[test]
fn site_scoped_peering_isolates_dcs_and_prevents_events_clobber() {
    use cladefs::cladefsd::control::proto::{PeerEndpoint, SetScopedPeersRequest};
    use cladefs::testing::Control;

    let dir = tempfile::tempdir().unwrap();
    let bucket = dir.path().join("bucket");
    let addrs = addresses(4);
    let start_site = |name: &str, addr_idx: Option<usize>, site: &str| {
        let peers_arg = addr_idx.map(|i| (std::slice::from_ref(&addrs[i]), 0usize));
        Daemon::start_with(&dir.path().join(name), &bucket, peers_arg, NEVER, |cfg| {
            cfg.peers.site = Some(site.to_owned());
            cfg.cas.manifest_secs = Some(3600);
            cfg.daemon.events_poll_ms = Some(100);
        })
    };
    let h0 = start_site("h0", Some(0), "home-lan");
    let h1 = start_site("h1", Some(1), "home-lan");
    let v0 = start_site("v0", Some(2), "vultr-cdg");
    let v1 = start_site("v1", Some(3), "vultr-cdg");
    let standalone = start_site("standalone", None, "vultr-ewr");

    // Broadcast the whole fleet's endpoints with site tags to every peered daemon.
    let fleet = vec![
        PeerEndpoint { address: addrs[0].clone(), site: "home-lan".into() },
        PeerEndpoint { address: addrs[1].clone(), site: "home-lan".into() },
        PeerEndpoint { address: addrs[2].clone(), site: "vultr-cdg".into() },
        PeerEndpoint { address: addrs[3].clone(), site: "vultr-cdg".into() },
    ];
    for host in [&h0, &h1, &v0, &v1] {
        let req = SetScopedPeersRequest { peers: fleet.clone() };
        Control::connect(&host.control)
            .unwrap()
            .call(async |client| client.set_scoped_peers(req).await)
            .unwrap();
    }
    // Standalone node (no `[peers].address`, zero ingress) refuses SetScopedPeers with ENOTSUP.
    let req = SetScopedPeersRequest { peers: fleet };
    let err = Control::connect(&standalone.control)
        .unwrap()
        .call(async |client| client.set_scoped_peers(req).await)
        .unwrap_err();
    assert_eq!(err.errno(), Some(cladefs::Errno::ENOTSUP));

    // Same-site peers share un-flushed blobs over TCP; cross-site peers do not.
    let home_blobs = blobs(20);
    put(&h0.cas(), &home_blobs);
    assert_eq!(packs(&bucket), Vec::<PathBuf>::new());
    for blob in &home_blobs {
        assert_eq!(get(&h1.cas(), blob, &addrs[0]).as_deref(), Ok(&blob[..]));
    }
    // Cross-site read before flush misses immediately (even when passing h0 as `hint_peer`).
    assert_eq!(get(&v0.cas(), &home_blobs[0], &addrs[0]), Err(Code::NotFound));
    assert_eq!(get(&standalone.cas(), &home_blobs[0], &addrs[0]), Err(Code::NotFound));

    // vultr-cdg peers share un-flushed blobs with each other too.
    let vultr_blobs = blobs(21);
    put(&v0.cas(), &vultr_blobs);
    for blob in &vultr_blobs {
        assert_eq!(get(&v1.cas(), blob, &addrs[2]).as_deref(), Ok(&blob[..]));
    }
    assert_eq!(get(&h0.cas(), &vultr_blobs[0], &addrs[2]), Err(Code::NotFound));

    // Once flushed, every site (and standalone zero-ingress node) reads from the bucket on the
    // very first GetBlob call (linearizable even inside an empty-scan cooldown; review 517 #3314),
    // without waiting for `manifest_secs = 3600`.
    flush(&h0.cas());
    flush(&v0.cas());
    for blob in &home_blobs {
        assert_eq!(get(&v0.cas(), blob, "").as_deref(), Ok(&blob[..]));
        assert_eq!(get(&standalone.cas(), blob, "").as_deref(), Ok(&blob[..]));
    }
    for blob in &vultr_blobs {
        assert_eq!(get(&h0.cas(), blob, "").as_deref(), Ok(&blob[..]));
    }
    // Bucket `events` was never polluted by SetScopedPeers.
    assert!(!bucket.join("events").exists(), "SetScopedPeers must not write flat bucket events");
}

/// An unreachable/wedged same-DC peer (accepts TCP but never answers TLS/HTTP2) fails within the
/// short CAS metadata/announce deadline (never stalling 30 s), trips the circuit breaker, and
/// subsequent CAS RPCs fast-fail in milliseconds.
#[test]
fn unreachable_same_dc_peer_fast_fails_via_circuit_breaker() {
    let dir = tempfile::tempdir().unwrap();
    let bucket = dir.path().join("bucket");

    // Raw TCP listener that accepts sockets and holds them open without speaking TLS/HTTP2,
    // simulating a wedged or blackholed peer.
    let blackhole = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let blackhole_addr = blackhole.local_addr().unwrap().to_string();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_accept = std::sync::Arc::clone(&stop);
    let accepted = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let accepted_bg = std::sync::Arc::clone(&accepted);
    let acceptor = std::thread::spawn(move || {
        blackhole.set_nonblocking(true).unwrap();
        let mut held = Vec::new();
        while !stop_accept.load(std::sync::atomic::Ordering::Relaxed) {
            match blackhole.accept() {
                Ok((stream, _)) => {
                    accepted_bg.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                    held.push(stream);
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
        drop(held);
    });

    let [me] = &addresses(1)[..] else { unreachable!() };
    let peers = vec![me.clone(), blackhole_addr.clone()];
    let host =
        Daemon::start_with(&dir.path().join("host"), &bucket, Some((&peers, 0)), NEVER, |cfg| {
            cfg.peers.site = Some("home-lan".to_owned());
            cfg.cas.manifest_secs = Some(3600);
        });

    // Put enough blobs that at least one hashes to `blackhole_addr` as owner, triggering
    // `CasAnnounce` (bounded by ANNOUNCE_DEADLINE = 3s, well below the old 30s stall).
    let sample = blobs(30);
    let started = Instant::now();
    put(&host.cas(), &sample);
    let first_elapsed = started.elapsed();
    let accepted_after_first = accepted.load(std::sync::atomic::Ordering::Acquire);
    assert!(
        accepted_after_first >= 1,
        "first PutBlob must have attempted blackhole peer to trip circuit breaker"
    );
    assert!(
        first_elapsed < Duration::from_secs(20),
        "first PutBlob with wedged peer stalled for {first_elapsed:?} (expected bounded deadline)"
    );

    // Circuit breaker is now OPEN for `blackhole_addr`: measure by TCP connections sent to the
    // wedged peer rather than a brittle wall-clock bound that flakes under host load (board 16450,
    // review 765). Compute the exact upper bound on legitimate half-open probes allowed by the
    // exponential backoff schedule (5 s, 10 s, 20 s, 30 s, ...) measured conservatively from
    // `started` (BEFORE `put(&sample)` opened the breaker) so scheduling stalls can never cause a
    // false failure, while issuing enough blackhole-targeted calls (>= 9) that an unguarded peer
    // would exceed the bound.
    let sample2 = blobs(31);
    put(&host.cas(), &sample2);
    let unknown = noise(999, 512);
    let missing = host
        .cas()
        .call(async |cas| {
            cas.find_missing_blobs(FindMissingBlobsRequest { digests: vec![digest(&unknown)] })
                .await
        })
        .unwrap();
    assert_eq!(missing.missing, vec![digest(&unknown)]);
    const HINTED_GETS: usize = 8;
    for _ in 0..HINTED_GETS {
        assert_eq!(get(&host.cas(), &unknown, &blackhole_addr), Err(Code::NotFound));
    }
    let total_elapsed = started.elapsed();
    let accepted_after_phase2 = accepted.load(std::sync::atomic::Ordering::Acquire);
    let new_conns = accepted_after_phase2.saturating_sub(accepted_after_first);
    let max_legitimate_probes = {
        let mut remaining = total_elapsed;
        let mut probes = 0usize;
        let mut backoff = Duration::from_secs(5);
        while remaining >= backoff {
            remaining -= backoff;
            probes += 1;
            backoff = backoff.saturating_mul(2).min(Duration::from_secs(30));
        }
        probes
    };
    assert!(
        new_conns <= max_legitimate_probes,
        "open circuit breaker sent {new_conns} new connection(s) across PutBlob + FindMissingBlobs \
         + {HINTED_GETS} hinted GetBlobs over {total_elapsed:?} (at most {max_legitimate_probes} \
         legitimate half-open probe(s) allowed)"
    );

    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = acceptor.join();
}

/// Reads a Linux process's peak resident set size (`VmHWM`) in bytes from `/proc/<pid>/status`.
fn peak_rss_bytes(pid: u32) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let kib: u64 = rest.split_whitespace().next().unwrap().parse().unwrap();
            return kib * 1024;
        }
    }
    panic!("VmHWM not found in /proc/{pid}/status");
}

/// Board 15908 / hotbed question 710: a 1 GiB blob (far past the old 48 MiB unary cap) is streamed
/// chunk-by-chunk through `PutBlob`, read peer-first via streaming `Peer.CasRead` -> `GetBlob`
/// while bucket uploads are deterministically gated, flushed via streaming create-if-absent upload,
/// and then read by a clean host from the bucket (full, ranged, and zero-length at EOF), while
/// proving peak daemon RSS (`VmHWM`) stays well below 1 GiB on every host (AC #1, review 861
/// #5039/#5040/#5049). Also verifies that corrupt bytes in the bucket fail ranged `GetBlob` and a
/// vanished pack fails `offset == size` with `NOT_FOUND`.
#[test]
fn large_blob_past_48mib_streams_peer_first_and_from_bucket() {
    const CHUNK: usize = 1 << 20;
    const TOTAL_CHUNKS: usize = 1024; // 1 GiB (Board 15908 AC #1)
    const TOTAL_BYTES: u64 = (CHUNK * TOTAL_CHUNKS) as u64;
    const RSS_CEILING: u64 = 512 << 20; // strictly < half the 1 GiB blob size
    let dir = tempfile::tempdir().unwrap();
    let bucket = dir.path().join("bucket");
    // Deterministically block bucket pack creation (works even as root) while verifying peer-first
    // streaming so the background uploader cannot race the peer assertions (review 861 #5049).
    let packs_blocker = bucket.join("_cas/packs");
    std::fs::create_dir_all(packs_blocker.parent().unwrap()).unwrap();
    std::fs::write(&packs_blocker, b"block-dir-creation").unwrap();

    let peers = addresses(2);
    let writer = Daemon::start(&dir.path().join("writer"), &bucket, Some((&peers, 0)), NEVER);
    let peer = Daemon::start(&dir.path().join("peer"), &bucket, Some((&peers, 1)), NEVER);

    // Fast deterministic incompressible 1 MiB chunk generator (base pattern + per-chunk header).
    let base_pattern: Vec<u8> = noise(0x55aa_1234_5678_9abc, CHUNK);
    let fill_chunk = |idx: usize, dst: &mut [u8]| {
        dst.copy_from_slice(&base_pattern);
        let tag = (idx as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15).to_le_bytes();
        for off in (0..CHUNK).step_by(4096) {
            dst[off..off + 8].copy_from_slice(&tag);
        }
    };
    let mut full_hasher = sha2::Sha256::new();
    let mut scratch = vec![0u8; CHUNK];
    for idx in 0..TOTAL_CHUNKS {
        fill_chunk(idx, &mut scratch);
        full_hasher.update(&scratch);
    }
    let expected_sha = full_hasher.finalize().to_vec();
    let d = Digest { sha256: expected_sha.clone(), size: TOTAL_BYTES };

    // 1. Stream-put 1 GiB in 1 MiB chunks on `writer`.
    let d_put = d.clone();
    let base_for_put = base_pattern.clone();
    writer.cas().run(async |cas| {
        let (tx, rx) = tokio::sync::mpsc::channel::<PutBlobRequest>(4);
        let prod = tokio::spawn(async move {
            for idx in 0..TOTAL_CHUNKS {
                let mut block = base_for_put.clone();
                let tag = (idx as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15).to_le_bytes();
                for off in (0..CHUNK).step_by(4096) {
                    block[off..off + 8].copy_from_slice(&tag);
                }
                let req = PutBlobRequest {
                    digest: (idx == 0).then(|| d_put.clone()),
                    data: block,
                    offset: (idx * CHUNK) as u64,
                };
                tx.send(req).await.unwrap();
            }
        });
        cas.put_blob(tokio_stream::wrappers::ReceiverStream::new(rx)).await.unwrap();
        prod.await.unwrap();
    });

    // 2. Stream-read peer-first on `peer` while bucket pack directory is blocked (zero race).
    assert!(packs(&bucket).is_empty(), "bucket pack uploads must be blocked during peer test");
    let verify_stream = |cas: &Cas, hint: &str| {
        let req = GetBlobRequest {
            digest: Some(d.clone()),
            hint_peer: hint.to_owned(),
            offset: 0,
            limit: 0,
        };
        cas.run(async |client| {
            let mut stream = client.get_blob(req).await.unwrap().into_inner();
            let mut hasher = sha2::Sha256::new();
            let mut got = 0u64;
            let mut chunks = 0usize;
            while let Some(chunk) = stream.message().await.unwrap() {
                assert!(chunk.data.len() <= CHUNK);
                assert_eq!(chunk.offset, got);
                hasher.update(&chunk.data);
                got += chunk.data.len() as u64;
                chunks += 1;
            }
            assert_eq!(got, TOTAL_BYTES);
            assert!(chunks >= TOTAL_CHUNKS);
            assert_eq!(hasher.finalize().to_vec(), expected_sha);
        });
    };
    verify_stream(&peer.cas(), &peers[0]);
    verify_stream(&peer.cas(), "");
    assert!(packs(&bucket).is_empty(), "peer reads must succeed with nothing in the bucket");

    // 3. Ungate bucket, flush to bucket (streaming create-if-absent), and stream-read from a clean
    //    peerless host.
    std::fs::remove_file(&packs_blocker).unwrap();
    flush(&writer.cas());
    let uploaded_packs = packs(&bucket);
    assert!(!uploaded_packs.is_empty());
    let clean = Daemon::start(&dir.path().join("clean"), &bucket, None, NEVER);
    verify_stream(&clean.cas(), "");

    // 4. Ranged `GetBlob` from bucket: read 1.5 MiB starting at chunk 900 + 123 bytes.
    let range_off = (900 * CHUNK + 123) as u64;
    let range_len = (CHUNK + CHUNK / 2) as u64;
    let mut c900 = vec![0u8; CHUNK];
    let mut c901 = vec![0u8; CHUNK];
    fill_chunk(900, &mut c900);
    fill_chunk(901, &mut c901);
    let mut expected_range = Vec::new();
    expected_range.extend_from_slice(&c900[123..]);
    expected_range.extend_from_slice(&c901[..(range_len as usize - (CHUNK - 123))]);
    let got_range = clean.cas().run(async |client| {
        let mut stream = client
            .get_blob(GetBlobRequest {
                digest: Some(d.clone()),
                hint_peer: String::new(),
                offset: range_off,
                limit: range_len,
            })
            .await
            .unwrap()
            .into_inner();
        let mut out = Vec::new();
        while let Some(chunk) = stream.message().await.unwrap() {
            assert_eq!(chunk.offset, range_off + out.len() as u64);
            out.extend_from_slice(&chunk.data);
        }
        out
    });
    assert_eq!(got_range, expected_range);

    // 5. Verify bounded memory across every daemon (Board 15908 AC #1).
    for (name, daemon) in [("writer", &writer), ("peer", &peer), ("clean", &clean)] {
        let pid = daemon.process.as_ref().unwrap().id();
        let hwm = peak_rss_bytes(pid);
        assert!(
            hwm < RSS_CEILING,
            "{name} peak RSS {hwm} bytes exceeded {RSS_CEILING} bytes for 1 GiB streaming blob"
        );
    }

    // 6. Corrupt a byte inside the bucket pack and confirm a ranged `GetBlob` rejects it rather
    //    than returning unverified corrupt bytes with Ok (review 861 #5039).
    let pack_path = &uploaded_packs[0];
    {
        use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
        let mut f = std::fs::OpenOptions::new().read(true).write(true).open(pack_path).unwrap();
        f.seek(SeekFrom::Start(64 + range_off + 16)).unwrap();
        let mut b = [0u8; 1];
        f.read_exact(&mut b).unwrap();
        b[0] ^= 0xff;
        f.seek(SeekFrom::Start(64 + range_off + 16)).unwrap();
        f.write_all(&b).unwrap();
    }
    let corrupt_host = Daemon::start(&dir.path().join("corrupt-reader"), &bucket, None, NEVER);
    let corrupt_err = corrupt_host.cas().run(async |client| {
        let mut stream = client
            .get_blob(GetBlobRequest {
                digest: Some(d.clone()),
                hint_peer: String::new(),
                offset: range_off,
                limit: range_len,
            })
            .await
            .unwrap()
            .into_inner();
        loop {
            match stream.message().await {
                Ok(Some(_)) => {}
                Ok(None) => return None,
                Err(status) => return Some(status.code()),
            }
        }
    });
    assert!(
        matches!(corrupt_err, Some(Code::DataLoss | Code::NotFound)),
        "corrupt ranged bucket read must fail, got {corrupt_err:?}"
    );

    // 7. Remove the pack from the bucket and confirm a zero-length read at `offset == size` on
    //    `clean` (whose index still holds the manifest coordinate for the deleted pack) does not
    //    return Ok(empty) for a vanished pack (review 861 #5040).
    std::fs::remove_file(pack_path).unwrap();
    let eof_missing = clean.cas().run(async |client| {
        let mut stream = client
            .get_blob(GetBlobRequest {
                digest: Some(d.clone()),
                hint_peer: String::new(),
                offset: TOTAL_BYTES,
                limit: 0,
            })
            .await
            .unwrap()
            .into_inner();
        loop {
            match stream.message().await {
                Ok(Some(_)) => {}
                Ok(None) => return None,
                Err(status) => return Some(status.code()),
            }
        }
    });
    assert_eq!(eof_missing, Some(Code::NotFound));
}
