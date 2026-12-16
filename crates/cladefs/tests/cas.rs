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
    GetBlobRequest, PutBlobRequest,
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
            durable: false,
            wal_dir: None,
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
