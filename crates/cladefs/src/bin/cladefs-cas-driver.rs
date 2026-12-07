// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Concurrent RewindVM exploration driver and integrity oracle for the Packed CAS + Peer Blob
//! Service (`cladefs.cas.v1`, board 15894).
//!
//! Two subcommands:
//! - `proxy`: runs alongside `cladefsd` on each host VM (`host-a`, `host-b`), exposing the local
//!   Unix-domain `control.sock` over TCP (default `0.0.0.0:9102`) with zero serialization overhead
//!   so multi-MiB gRPC `cladefs.cas.v1.Cas` and `cladefs.cladefsd.v1.Cladefsd` calls flow directly
//!   from the `driver` VM to `cladefsd`.
//! - `orchestrate`: runs on the `driver` VM against `host-a` and `host-b`, spawning `--workers`
//!   concurrent async tasks exercising `PutBlob`, `BatchPutBlobs`, `GetBlob` (with and without
//!   `hint_peer`), `BatchGetBlobs`, `FindMissingBlobs`, `PutActionResult`, `GetActionResult`,
//!   `Flush`, and `ShrinkMemory` across diverse blob sizes (0B, 1B, small packed, medium,
//!   multi-MiB, compressible, incompressible, mixed, and concurrent duplicate puts).
//!
//! Enforces strict SHA-256 byte-for-byte integrity and linearizable post-commit / post-flush
//! durability invariants via `bucket_cell::buggify::always_fail`, while remaining fault-aware
//! across RewindVM nemesis partitions, host crashes/restarts, and S3 fault injection.

#![deny(clippy::undocumented_unsafe_blocks)]

#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(all(target_os = "linux", not(madsim)))]
fn main() {
    if let Err(err) = linux_main::run() {
        eprintln!("CAS_DRIVER_FATAL: {err:#}");
        std::process::exit(1);
    }
}

#[cfg(not(all(target_os = "linux", not(madsim))))]
fn main() {
    eprintln!("cladefs-cas-driver requires Linux outside madsim");
    std::process::exit(2);
}

#[cfg(all(target_os = "linux", not(madsim)))]
mod linux_main {
    use anyhow::{Context as _, Result, anyhow, bail};
    use bucket_cell::buggify;
    use cladefs::cladefsd::cas;
    use cladefs::cladefsd::cas::proto::cas_client::CasClient;
    use cladefs::cladefsd::cas::proto::{
        BatchGetBlobsRequest, BatchPutBlobsRequest, Digest, FindMissingBlobsRequest, FlushRequest,
        GetActionResultRequest, GetBlobRequest, PutActionResultRequest, PutBlobRequest,
    };
    use cladefs::cladefsd::control;
    use cladefs::cladefsd::control::proto::cladefsd_client::CladefsdClient;
    use cladefs::cladefsd::control::proto::{
        GetStatsRequest, PeerEndpoint, SetDiskGovernanceRequest, SetScopedPeersRequest,
        ShrinkMemoryRequest,
    };
    use std::collections::HashSet;
    use std::fs::File;
    use std::future::poll_fn;
    use std::io::{Read as _, Write as _};
    use std::net::TcpStream as StdTcpStream;
    use std::path::{Path, PathBuf};
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::Poll;
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio::net::{TcpListener, TcpStream, UnixStream};
    use tonic::Code;
    use tonic::transport::{Channel, Endpoint};

    const DEFAULT_PROXY_LISTEN: &str = "0.0.0.0:9102";
    const DEFAULT_CONTROL_SOCK: &str = "/run/cladefsd/control.sock";
    const DEFAULT_WORKERS: usize = 6;
    const DEFAULT_BUDGET_MS: u64 = 4000;
    const CONNECT_TIMEOUT: Duration = Duration::from_millis(1500);
    const RPC_TIMEOUT: Duration = Duration::from_millis(3500);
    const FLUSH_TIMEOUT: Duration = Duration::from_millis(6000);
    const READY_TIMEOUT: Duration = Duration::from_secs(15);
    const FINAL_VERIFY_TIMEOUT: Duration = Duration::from_secs(4);

    /// Cap unique blobs kept in the oracle well below `[cas].index_entries` (4096 / 1024 under
    /// `--pressure`) so local-index LRU eviction never invalidates pre-upload presence assertions.
    const MAX_UNIQUE_BLOBS: usize = 480;

    /// Cap total unique incompressible bytes uploaded per run so eviction past `disk_bytes = 64MiB`
    /// triggers reliably without exhausting the bucket VM's disk.
    const MAX_INCOMPRESSIBLE_BYTES: u64 = 74 << 20;

    pub fn run() -> Result<()> {
        let mut args = std::env::args().skip(1);
        let cmd = args.next().ok_or_else(|| anyhow!(usage()))?;
        let rest: Vec<String> = args.collect();
        match cmd.as_str() {
            "proxy" => run_proxy(&rest),
            "orchestrate" => run_orchestrate(&rest),
            "--help" | "-h" | "help" => {
                println!("{}", usage());
                Ok(())
            }
            other => bail!("unknown subcommand {other:?}\n{}", usage()),
        }
    }

    fn usage() -> &'static str {
        "usage:\n  \
         cladefs-cas-driver proxy [--listen 0.0.0.0:9102] [--control /run/cladefsd/control.sock]\n  \
         cladefs-cas-driver orchestrate <host_a> <host_b> \
         [--peer-a 10.0.0.2:7000] [--peer-b 10.0.0.3:7000] \
         [--agents 10.0.0.2:9100,10.0.0.3:9100] [--workers 6] [--budget-ms 4000] \
         [--seed N] [--model-out PATH] [--pressure]"
    }

    fn next_flag<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> Result<&'a str> {
        *idx += 1;
        args.get(*idx).map(String::as_str).ok_or_else(|| anyhow!("missing value for {flag}"))
    }

    fn fail_hard(id: &str, msg: &str) -> ! {
        buggify::always_fail(id, msg);
        eprintln!("CAS_ORACLE_VIOLATION id={id} msg={msg}");
        std::process::exit(99);
    }

    // =========================================================================
    // Subcommand 1: TCP -> Unix domain socket transparent proxy (`proxy`)
    // =========================================================================

    fn run_proxy(args: &[String]) -> Result<()> {
        let mut listen = DEFAULT_PROXY_LISTEN.to_owned();
        let mut control_sock = PathBuf::from(DEFAULT_CONTROL_SOCK);
        let mut i = 0usize;
        while i < args.len() {
            let arg = args[i].as_str();
            if let Some(val) = arg.strip_prefix("--listen=") {
                listen = val.to_owned();
            } else if arg == "--listen" {
                listen = next_flag(args, &mut i, arg)?.to_owned();
            } else if let Some(val) = arg.strip_prefix("--control=") {
                control_sock = PathBuf::from(val);
            } else if arg == "--control" {
                control_sock = PathBuf::from(next_flag(args, &mut i, arg)?);
            } else if arg == "-h" || arg == "--help" {
                println!("{}", usage());
                return Ok(());
            } else {
                bail!("unknown proxy argument {arg:?}\n{}", usage());
            }
            i += 1;
        }
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .context("building proxy tokio runtime")?;
        rt.block_on(async move {
            let listener = TcpListener::bind(&listen)
                .await
                .with_context(|| format!("binding CAS proxy on {listen}"))?;
            let control_sock = Arc::new(control_sock);
            loop {
                let (tcp, _) = match listener.accept().await {
                    Ok(conn) => conn,
                    Err(err) => {
                        eprintln!("cas-proxy accept error: {err}");
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        continue;
                    }
                };
                // Latency only: a connection without it still serves.
                let _ = tcp.set_nodelay(true);
                let sock = Arc::clone(&control_sock);
                tokio::spawn(async move {
                    // Either side gone: the forwarded connection ends; its client retries.
                    let _ = forward_connection(tcp, &sock).await;
                });
            }
        })
    }

    async fn forward_connection(tcp: TcpStream, control_sock: &Path) -> std::io::Result<()> {
        let uds =
            match tokio::time::timeout(CONNECT_TIMEOUT, UnixStream::connect(control_sock)).await {
                Ok(Ok(stream)) => stream,
                Ok(Err(err)) => return Err(err),
                Err(_) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "control socket connect timed out",
                    ));
                }
            };
        let (mut tcp_r, mut tcp_w) = tcp.into_split();
        let (mut uds_r, mut uds_w) = uds.into_split();
        let c2s = copy_half(&mut tcp_r, &mut uds_w);
        let s2c = copy_half(&mut uds_r, &mut tcp_w);
        tokio::select! {
            res = c2s => res,
            res = s2c => res,
        }
    }

    async fn copy_half<R, W>(reader: &mut R, writer: &mut W) -> std::io::Result<()>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = poll_fn(|cx| {
                let mut rb = ReadBuf::new(&mut buf);
                match Pin::new(&mut *reader).poll_read(cx, &mut rb) {
                    Poll::Ready(Ok(())) => Poll::Ready(Ok(rb.filled().len())),
                    Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                    Poll::Pending => Poll::Pending,
                }
            })
            .await?;
            if n == 0 {
                // Its peer gone already: shut either way.
                let _ = poll_fn(|cx| Pin::new(&mut *writer).poll_shutdown(cx)).await;
                return Ok(());
            }
            let mut written = 0usize;
            while written < n {
                let chunk = &buf[written..n];
                let w = poll_fn(|cx| Pin::new(&mut *writer).poll_write(cx, chunk)).await?;
                if w == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "proxy write zero",
                    ));
                }
                written += w;
            }
        }
    }

    // =========================================================================
    // Deterministic PRNG & procedural blob generator (zero RAM bloat in oracle)
    // =========================================================================

    fn splitmix64(mut x: u64) -> u64 {
        x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    struct Rng {
        state: u64,
    }

    impl Rng {
        fn new(seed: u64) -> Self {
            Self { state: if seed == 0 { 0x9e37_79b9_7f4a_7c15 } else { seed } }
        }

        fn from_urandom(salt: u64) -> Self {
            let mut buf = [0u8; 8];
            let raw = File::open("/dev/urandom")
                .and_then(|mut f| f.read_exact(&mut buf))
                .map(|()| u64::from_le_bytes(buf))
                .unwrap_or(0x517c_c1b7_2722_0a95);
            Self::new(raw ^ splitmix64(salt.wrapping_add(1)))
        }

        fn next_u64(&mut self) -> u64 {
            self.state = splitmix64(self.state);
            self.state
        }

        fn range(&mut self, upper: usize) -> usize {
            if upper <= 1 { 0 } else { (self.next_u64() as usize) % upper }
        }

        fn chance(&mut self, pct: u64) -> bool {
            (self.next_u64() % 100) < pct
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum BlobShape {
        Empty,
        OneByte(u8),
        Compressible,
        Incompressible,
        Mixed,
    }

    #[derive(Clone, Debug)]
    struct BlobSpec {
        seed: u64,
        size: usize,
        shape: BlobShape,
        sha256: [u8; 32],
    }

    impl BlobSpec {
        fn build(seed: u64, size: usize, shape: BlobShape) -> Self {
            let actual_size = match shape {
                BlobShape::Empty => 0,
                BlobShape::OneByte(_) => 1,
                _ => size,
            };
            let bytes = materialize_raw(seed, actual_size, shape);
            let sha256 = cas::sha256(&bytes);
            Self { seed, size: actual_size, shape, sha256 }
        }

        fn materialize(&self) -> Vec<u8> {
            materialize_raw(self.seed, self.size, self.shape)
        }

        fn digest(&self) -> Digest {
            Digest { sha256: self.sha256.to_vec(), size: self.size as u64 }
        }

        fn hex(&self) -> String {
            hex_sha(&self.sha256)
        }

        fn verify_bytes(&self, got: &[u8], context: &str) {
            if got.len() != self.size {
                fail_hard(
                    "cas_data_corrupt",
                    &format!(
                        "{context}: digest={} length mismatch got={} expected={}",
                        self.hex(),
                        got.len(),
                        self.size
                    ),
                );
            }
            let got_sha = cas::sha256(got);
            if got_sha != self.sha256 {
                fail_hard(
                    "cas_data_corrupt",
                    &format!(
                        "{context}: sha256 mismatch expected={} got={} size={}",
                        self.hex(),
                        hex_sha(&got_sha),
                        self.size
                    ),
                );
            }
            let expected = self.materialize();
            if got != expected.as_slice() {
                let pos = got.iter().zip(expected.iter()).position(|(a, b)| a != b).unwrap_or(0);
                fail_hard(
                    "cas_data_corrupt",
                    &format!(
                        "{context}: byte mismatch at {pos} digest={} got={:#04x} expected={:#04x}",
                        self.hex(),
                        got[pos],
                        expected[pos]
                    ),
                );
            }
        }
    }

    fn materialize_raw(seed: u64, size: usize, shape: BlobShape) -> Vec<u8> {
        match shape {
            BlobShape::Empty => Vec::new(),
            BlobShape::OneByte(b) => vec![b],
            BlobShape::Compressible => {
                let mut out = Vec::with_capacity(size);
                let pattern =
                    format!("cladefs-cas-compressible-{seed:016x}-block-0123456789abcdef\n");
                let pat = pattern.as_bytes();
                let mut seq = 0u64;
                while out.len() < size {
                    if out.len().is_multiple_of(4096) {
                        let tag = format!("@{seq:08x}:");
                        let take = tag.len().min(size - out.len());
                        out.extend_from_slice(&tag.as_bytes()[..take]);
                        seq += 1;
                    } else {
                        let take = pat.len().min(size - out.len());
                        out.extend_from_slice(&pat[..take]);
                    }
                }
                out
            }
            BlobShape::Incompressible => {
                let mut out = vec![0u8; size];
                let mut st = splitmix64(seed ^ 0x4341_5349_4e43_4f4d);
                let mut chunks = out.chunks_exact_mut(8);
                for chunk in &mut chunks {
                    st = splitmix64(st);
                    chunk.copy_from_slice(&st.to_le_bytes());
                }
                let rem = chunks.into_remainder();
                if !rem.is_empty() {
                    st = splitmix64(st);
                    let tail = st.to_le_bytes();
                    rem.copy_from_slice(&tail[..rem.len()]);
                }
                out
            }
            BlobShape::Mixed => {
                let half = size / 2;
                let mut out = materialize_raw(seed, half, BlobShape::Compressible);
                out.extend_from_slice(&materialize_raw(
                    seed ^ 0xa5a5_5a5a_f0f0_0f0f,
                    size - half,
                    BlobShape::Incompressible,
                ));
                out
            }
        }
    }

    fn hex_sha(sha: &[u8; 32]) -> String {
        use std::fmt::Write as _;
        let mut s = String::with_capacity(64);
        for b in sha {
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    // =========================================================================
    // Shared Oracle State
    // =========================================================================

    #[derive(Clone, Debug)]
    struct KnownBlob {
        spec: BlobSpec,
        put_on: [bool; 2],
        put_seq: [u64; 2],
        /// Daemon `incarnation` observed before the put on each host; a subsequent `Flush` only
        /// marks this blob durable if the same incarnation is still alive after `Flush` returns.
        put_inc: [u64; 2],
        flushed: bool,
    }

    #[derive(Clone, Debug)]
    struct KnownAction {
        action_sha: [u8; 32],
        result: Vec<u8>,
        output_indices: Vec<usize>,
        put_on: [bool; 2],
        put_seq: [u64; 2],
        put_inc: [u64; 2],
        /// True only when every referenced output blob was ALREADY durably flushed in S3 before
        /// `PutActionResult`, guaranteeing `action_patience` cannot expire it before `Flush`.
        durable_outputs: bool,
        flushed: bool,
    }

    #[derive(Default)]
    struct OracleState {
        blobs: Vec<KnownBlob>,
        seen_shas: HashSet<[u8; 32]>,
        actions: Vec<KnownAction>,
        host_put_seq: [u64; 2],
        host_action_seq: [u64; 2],
        incompressible_bytes: u64,
        next_seed: u64,
    }

    impl OracleState {
        fn new(base_seed: u64) -> Self {
            let mut state = Self { next_seed: base_seed.wrapping_add(1), ..Self::default() };
            // Seed a compact hot pool covering every size/encoding class for concurrent racing.
            let initial: &[(usize, BlobShape)] = &[
                (0, BlobShape::Empty),
                (1, BlobShape::OneByte(0x00)),
                (1, BlobShape::OneByte(0xA5)),
                (64, BlobShape::Compressible),
                (512, BlobShape::Incompressible),
                (4096, BlobShape::Compressible),
                (12 * 1024, BlobShape::Incompressible),
                (24 * 1024, BlobShape::Compressible),
                (48 * 1024, BlobShape::Incompressible),
                (128 * 1024, BlobShape::Mixed),
                (600 * 1024, BlobShape::Incompressible),
                (1536 * 1024, BlobShape::Compressible),
                (2200 * 1024, BlobShape::Incompressible),
            ];
            for &(size, shape) in initial {
                let seed = state.alloc_seed();
                let spec = BlobSpec::build(seed, size, shape);
                state.register_spec(spec);
            }
            state
        }

        fn alloc_seed(&mut self) -> u64 {
            self.next_seed = self.next_seed.wrapping_add(1);
            splitmix64(self.next_seed)
        }

        fn register_spec(&mut self, spec: BlobSpec) -> usize {
            if let Some(pos) = self.blobs.iter().position(|b| b.spec.sha256 == spec.sha256) {
                return pos;
            }
            if matches!(spec.shape, BlobShape::Incompressible | BlobShape::Mixed) {
                self.incompressible_bytes =
                    self.incompressible_bytes.saturating_add(spec.size as u64);
            }
            self.seen_shas.insert(spec.sha256);
            let idx = self.blobs.len();
            let is_empty = spec.size == 0;
            self.blobs.push(KnownBlob {
                spec,
                put_on: [is_empty, is_empty],
                put_seq: [0, 0],
                put_inc: [0, 0],
                flushed: is_empty,
            });
            idx
        }

        fn pick_or_create_blob(&mut self, rng: &mut Rng, force_large_incomp: bool) -> usize {
            if !force_large_incomp && self.blobs.len() >= MAX_UNIQUE_BLOBS {
                return rng.range(self.blobs.len());
            }
            if !force_large_incomp && !self.blobs.is_empty() && rng.chance(30) {
                // Intentionally race duplicate puts of existing blobs (including hot pool).
                let hot_bound = self.blobs.len().min(16);
                return if rng.chance(60) {
                    rng.range(hot_bound)
                } else {
                    rng.range(self.blobs.len())
                };
            }
            let allow_incomp_large = self.incompressible_bytes < MAX_INCOMPRESSIBLE_BYTES;
            let (size, shape) = if force_large_incomp && allow_incomp_large {
                let sz = (1536 * 1024) + rng.range(1024 * 1024);
                (sz, BlobShape::Incompressible)
            } else {
                let roll = rng.range(100);
                match roll {
                    0..=3 => (0, BlobShape::Empty),
                    4..=8 => (1, BlobShape::OneByte((rng.next_u64() & 0xff) as u8)),
                    9..=28 => (16 + rng.range(12 * 1024), BlobShape::Compressible),
                    29..=48 => (16 + rng.range(12 * 1024), BlobShape::Incompressible),
                    49..=64 => (20 * 1024 + rng.range(110 * 1024), BlobShape::Compressible),
                    65..=78 => (20 * 1024 + rng.range(110 * 1024), BlobShape::Incompressible),
                    79..=86 => (32 * 1024 + rng.range(96 * 1024), BlobShape::Mixed),
                    87..=93 => (600 * 1024 + rng.range(1536 * 1024), BlobShape::Compressible),
                    _ => {
                        if allow_incomp_large {
                            (600 * 1024 + rng.range(1800 * 1024), BlobShape::Incompressible)
                        } else {
                            (600 * 1024 + rng.range(1200 * 1024), BlobShape::Compressible)
                        }
                    }
                }
            };
            let seed = self.alloc_seed();
            let spec = BlobSpec::build(seed, size, shape);
            self.register_spec(spec)
        }

        fn record_put_ok(&mut self, host: usize, idx: usize, inc: u64) {
            self.host_put_seq[host] = self.host_put_seq[host].saturating_add(1);
            let seq = self.host_put_seq[host];
            let blob = &mut self.blobs[idx];
            if !blob.put_on[host] || (inc != 0 && blob.put_inc[host] != inc) {
                blob.put_on[host] = true;
                blob.put_seq[host] = seq;
                blob.put_inc[host] = inc;
            }
        }

        fn record_flush_ok(&mut self, host: usize, put_seq: u64, action_seq: u64, inc: u64) {
            if inc == 0 {
                return;
            }
            for blob in &mut self.blobs {
                if blob.put_on[host] && blob.put_seq[host] <= put_seq && blob.put_inc[host] == inc {
                    blob.flushed = true;
                }
            }
            for action in &mut self.actions {
                if action.put_on[host]
                    && action.put_seq[host] <= action_seq
                    && action.put_inc[host] == inc
                {
                    action.flushed = true;
                }
            }
        }
    }

    #[derive(Default)]
    struct Metrics {
        puts_ok: AtomicU64,
        batch_puts_ok: AtomicU64,
        dup_puts_ok: AtomicU64,
        gets_ok: AtomicU64,
        cross_host_gets_ok: AtomicU64,
        batch_gets_ok: AtomicU64,
        find_missing_ok: AtomicU64,
        flushes_ok: AtomicU64,
        actions_put_ok: AtomicU64,
        actions_get_ok: AtomicU64,
        shrinks_ok: AtomicU64,
        disk_urges_ok: AtomicU64,
        peer_churns_ok: AtomicU64,
        corrupt_injects_ok: AtomicU64,
        restarts_ok: AtomicU64,
        neg_checks_ok: AtomicU64,
        transient_errs: AtomicU64,
    }

    // =========================================================================
    // Host Connection Wrapper (TCP proxy or direct Unix socket)
    // =========================================================================

    #[derive(Clone)]
    struct HostTarget {
        name: String,
        endpoint: String,
        peer_addr: String,
        agent: Option<String>,
        channel: Arc<tokio::sync::Mutex<Option<Channel>>>,
    }

    impl HostTarget {
        fn new(name: &str, raw_endpoint: &str, peer_addr: &str, agent: Option<String>) -> Self {
            Self {
                name: name.to_owned(),
                endpoint: raw_endpoint.to_owned(),
                peer_addr: peer_addr.to_owned(),
                agent,
                channel: Arc::new(tokio::sync::Mutex::new(None)),
            }
        }

        async fn channel(&self) -> Result<Channel> {
            let mut guard = self.channel.lock().await;
            if let Some(ch) = guard.as_ref() {
                return Ok(ch.clone());
            }
            let ch = if let Some(path) = self.endpoint.strip_prefix("unix://") {
                tokio::time::timeout(CONNECT_TIMEOUT, control::channel(Path::new(path)))
                    .await
                    .map_err(|_| anyhow!("unix connect timeout to {path}"))?
                    .map_err(|err| anyhow!("unix connect to {path}: {err}"))?
            } else {
                let uri = if self.endpoint.starts_with("http://")
                    || self.endpoint.starts_with("https://")
                {
                    self.endpoint.clone()
                } else {
                    format!("http://{}", self.endpoint)
                };
                Endpoint::from_shared(uri)
                    .context("invalid CAS endpoint URI")?
                    .connect_timeout(CONNECT_TIMEOUT)
                    .timeout(FLUSH_TIMEOUT)
                    .tcp_nodelay(true)
                    .connect_lazy()
            };
            *guard = Some(ch.clone());
            Ok(ch)
        }

        async fn reset_channel(&self) {
            if self.endpoint.starts_with("unix://") {
                *self.channel.lock().await = None;
            }
        }

        async fn cas_client(&self) -> Result<CasClient<Channel>> {
            let ch = self.channel().await?;
            Ok(CasClient::new(ch)
                .max_decoding_message_size(control::MAX_MESSAGE_BYTES)
                .max_encoding_message_size(control::MAX_MESSAGE_BYTES))
        }

        async fn control_client(&self) -> Result<CladefsdClient<Channel>> {
            let ch = self.channel().await?;
            Ok(CladefsdClient::new(ch).max_decoding_message_size(control::MAX_MESSAGE_BYTES))
        }

        async fn agent_exec(&self, timeout_ms: u64, shell_cmd: &str) -> Option<(bool, String)> {
            let agent_addr = self.agent.as_deref()?;
            // Unreachable, timed out or cut off (a host down, as chaos makes it): none, as for a
            // host with no agent; callers take the step for not done.
            let reply = Self::agent_reply(agent_addr, timeout_ms, shell_cmd).await.ok()?;
            let (hdr, body) = reply.split_once('\n')?;
            Some((hdr.starts_with("RC 0 "), body.trim().to_owned()))
        }

        /// The agent at `agent_addr`'s reply to `shell_cmd`, run there within `timeout_ms`: its
        /// header line, then what the command printed.
        async fn agent_reply(
            agent_addr: &str,
            timeout_ms: u64,
            shell_cmd: &str,
        ) -> std::io::Result<String> {
            let mut stream = tokio::time::timeout(
                Duration::from_millis(500),
                tokio::net::TcpStream::connect(agent_addr),
            )
            .await??;
            let line = format!("EXEC {timeout_ms} {shell_cmd}\n");
            tokio::time::timeout(
                Duration::from_millis(500),
                tokio::io::AsyncWriteExt::write_all(&mut stream, line.as_bytes()),
            )
            .await??;
            let mut buf = Vec::new();
            tokio::time::timeout(
                Duration::from_millis(timeout_ms.saturating_add(500)),
                tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut buf),
            )
            .await??;
            Ok(String::from_utf8_lossy(&buf).into_owned())
        }

        async fn fetch_incarnation(&self) -> u64 {
            // Query the host's kernel boot_id + cladefsd PID + process start time via chaos-agent
            // so hard VM crashes/reboots (which preserve `/data/ephemeral`'s on-disk incarnation)
            // always produce a distinct live-daemon token.
            if let Some(agent_addr) = self.agent.as_deref() {
                if let Ok(Ok(mut stream)) = tokio::time::timeout(
                    Duration::from_millis(500),
                    tokio::net::TcpStream::connect(agent_addr),
                )
                .await
                {
                    let cmd = b"EXEC 500 cat /proc/sys/kernel/random/boot_id /run/cladefsd/cladefsd.pid && awk '{print $22}' /proc/$(cat /run/cladefsd/cladefsd.pid)/stat\n";
                    if tokio::time::timeout(
                        Duration::from_millis(500),
                        tokio::io::AsyncWriteExt::write_all(&mut stream, cmd),
                    )
                    .await
                    .is_ok_and(|r| r.is_ok())
                    {
                        let mut buf = Vec::new();
                        if tokio::time::timeout(
                            Duration::from_millis(500),
                            tokio::io::AsyncReadExt::read_to_end(&mut stream, &mut buf),
                        )
                        .await
                        .is_ok_and(|r| r.is_ok())
                        {
                            let reply = String::from_utf8_lossy(&buf);
                            if let Some((hdr, body)) = reply.split_once('\n')
                                && hdr.starts_with("RC 0 ")
                                && !body.trim().is_empty()
                            {
                                let digest = cas::sha256(body.trim().as_bytes());
                                let token =
                                    u64::from_le_bytes(digest[..8].try_into().expect("8 bytes"));
                                return token.max(1);
                            }
                        }
                    }
                }
                return 0;
            }
            let Ok(mut ctrl) = self.control_client().await else {
                return 0;
            };
            let req = GetStatsRequest {
                wait_ms: 0,
                leave_out_histograms: true,
                leave_out_guests: true,
                leave_out_vms: true,
            };
            match tokio::time::timeout(Duration::from_millis(800), ctrl.get_stats(req)).await {
                Ok(Ok(resp)) => resp.into_inner().incarnation,
                _ => 0,
            }
        }
    }

    fn is_transient_code(code: Code) -> bool {
        matches!(
            code,
            Code::Unavailable
                | Code::DeadlineExceeded
                | Code::Cancelled
                | Code::Unknown
                | Code::ResourceExhausted
                | Code::Aborted
        )
    }

    fn check_agent_panics(agents: &[String]) {
        for addr in agents {
            let Ok(mut stream) = StdTcpStream::connect_timeout(
                &match addr.parse() {
                    Ok(sa) => sa,
                    // Not an address: no agent there to ask.
                    Err(_) => continue,
                },
                Duration::from_millis(500),
            ) else {
                continue;
            };
            // Not zero: can't fail.
            let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
            // Not zero: can't fail.
            let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
            if stream.write_all(b"HEALTH\n").is_err() {
                continue;
            }
            let mut reply = String::new();
            // A reply cut short: no PANIC in it, as no reply; the next check asks again.
            let _ = stream.read_to_string(&mut reply);
            if reply.starts_with("PANIC") {
                fail_hard("cladefsd_panic", &format!("agent={addr} reply={}", reply.trim()));
            }
        }
    }

    // =========================================================================
    // Subcommand 2: Concurrent CAS Chaos Orchestrator (`orchestrate`)
    // =========================================================================

    struct OrchestrateArgs {
        host_a: String,
        host_b: String,
        peer_a: String,
        peer_b: String,
        agents: Vec<String>,
        workers: usize,
        budget_ms: u64,
        seed: Option<u64>,
        model_out: Option<PathBuf>,
        pressure: bool,
    }

    fn parse_orchestrate_args(args: &[String]) -> Result<OrchestrateArgs> {
        let mut positional = Vec::new();
        let mut peer_a = "10.0.0.2:7000".to_owned();
        let mut peer_b = "10.0.0.3:7000".to_owned();
        let mut agents = Vec::new();
        let mut workers = DEFAULT_WORKERS;
        let mut budget_ms = DEFAULT_BUDGET_MS;
        let mut seed = None;
        let mut model_out = None;
        let mut pressure = false;

        let mut i = 0usize;
        while i < args.len() {
            let arg = args[i].as_str();
            if let Some(val) = arg.strip_prefix("--peer-a=") {
                peer_a = val.to_owned();
            } else if arg == "--peer-a" {
                peer_a = next_flag(args, &mut i, arg)?.to_owned();
            } else if let Some(val) = arg.strip_prefix("--peer-b=") {
                peer_b = val.to_owned();
            } else if arg == "--peer-b" {
                peer_b = next_flag(args, &mut i, arg)?.to_owned();
            } else if let Some(val) = arg.strip_prefix("--agents=") {
                agents = val
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .collect();
            } else if arg == "--agents" {
                let val = next_flag(args, &mut i, arg)?;
                agents = val
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .collect();
            } else if let Some(val) = arg.strip_prefix("--workers=") {
                workers = val.parse().context("invalid --workers")?;
            } else if arg == "--workers" {
                workers = next_flag(args, &mut i, arg)?.parse().context("invalid --workers")?;
            } else if let Some(val) = arg.strip_prefix("--budget-ms=") {
                budget_ms = val.parse().context("invalid --budget-ms")?;
            } else if arg == "--budget-ms" {
                budget_ms = next_flag(args, &mut i, arg)?.parse().context("invalid --budget-ms")?;
            } else if let Some(val) = arg.strip_prefix("--seed=") {
                seed = Some(val.parse().context("invalid --seed")?);
            } else if arg == "--seed" {
                seed = Some(next_flag(args, &mut i, arg)?.parse().context("invalid --seed")?);
            } else if let Some(val) = arg.strip_prefix("--model-out=") {
                model_out = Some(PathBuf::from(val));
            } else if arg == "--model-out" {
                model_out = Some(PathBuf::from(next_flag(args, &mut i, arg)?));
            } else if arg == "--pressure" {
                pressure = true;
            } else if arg == "-h" || arg == "--help" {
                println!("{}", usage());
                std::process::exit(0);
            } else if arg.starts_with('-') {
                bail!("unknown flag {arg:?}\n{}", usage());
            } else {
                positional.push(arg.to_owned());
            }
            i += 1;
        }
        if positional.len() < 2 {
            bail!("orchestrate requires <host_a> <host_b>\n{}", usage());
        }
        Ok(OrchestrateArgs {
            host_a: positional[0].clone(),
            host_b: positional[1].clone(),
            peer_a,
            peer_b,
            agents,
            workers: workers.clamp(1, 32),
            budget_ms: budget_ms.max(200),
            seed,
            model_out,
            pressure,
        })
    }

    fn run_orchestrate(args: &[String]) -> Result<()> {
        let cfg = parse_orchestrate_args(args)?;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(cfg.workers.clamp(2, 6))
            .enable_all()
            .build()
            .context("building orchestrate tokio runtime")?;
        rt.block_on(orchestrate_async(cfg))
    }

    async fn wait_hosts_ready(hosts: &[HostTarget; 2], agents: &[String]) -> [bool; 2] {
        let empty = BlobSpec::build(0, 0, BlobShape::Empty).digest();
        let deadline = Instant::now() + READY_TIMEOUT;
        let mut ready = [false; 2];
        let mut first_ready_at: Option<Instant> = None;
        while Instant::now() < deadline {
            check_agent_panics(agents);
            for (idx, host) in hosts.iter().enumerate() {
                if ready[idx] {
                    continue;
                }
                if let Ok(mut client) = host.cas_client().await {
                    let req = FindMissingBlobsRequest { digests: vec![empty.clone()] };
                    if let Ok(Ok(resp)) = tokio::time::timeout(
                        Duration::from_millis(800),
                        client.find_missing_blobs(req),
                    )
                    .await
                    {
                        if !resp.into_inner().missing.is_empty() {
                            fail_hard(
                                "cas_empty_blob_missing",
                                &format!(
                                    "host={} reported empty blob missing on startup",
                                    host.name
                                ),
                            );
                        }
                        ready[idx] = true;
                        first_ready_at.get_or_insert_with(Instant::now);
                    }
                }
            }
            if ready[0] && ready[1] {
                break;
            }
            // If one host is up and the other is delayed (e.g. nemesis partition), wait up to 3s
            // for both before proceeding so we never stall the branch waiting on a crashed peer.
            if let Some(t0) = first_ready_at
                && t0.elapsed() >= Duration::from_secs(3)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(75)).await;
        }
        ready
    }

    async fn orchestrate_async(cfg: OrchestrateArgs) -> Result<()> {
        let base_seed = match cfg.seed {
            Some(s) => s,
            None => Rng::from_urandom(0xca5c_4a05).next_u64(),
        };
        let hosts = Arc::new([
            HostTarget::new("host-a", &cfg.host_a, &cfg.peer_a, cfg.agents.first().cloned()),
            HostTarget::new("host-b", &cfg.host_b, &cfg.peer_b, cfg.agents.get(1).cloned()),
        ]);
        let agents = Arc::new(cfg.agents.clone());

        let ready = wait_hosts_ready(&hosts, &agents).await;
        if !ready[0] && !ready[1] {
            check_agent_panics(&agents);
            eprintln!(
                "CAS_DRIVER_WARN: neither host answered CAS readiness within {READY_TIMEOUT:?}"
            );
            write_model_out(cfg.model_out.as_deref())?;
            return Ok(());
        }

        let oracle = Arc::new(Mutex::new(OracleState::new(base_seed)));
        let metrics = Arc::new(Metrics::default());
        let stop = Arc::new(AtomicBool::new(false));
        let chaos_gate = Arc::new(tokio::sync::Mutex::new(()));
        let deadline = Instant::now() + Duration::from_millis(cfg.budget_ms);

        // Prime initial hot pool on host-a (or host-b if host-a is down) so workers immediately
        // have cross-host peer fetch targets before any flush occurs.
        let prime_host = usize::from(!ready[0]);
        prime_hot_pool(&hosts, &oracle, &metrics, prime_host).await;

        let mut handles = Vec::with_capacity(cfg.workers);
        for worker_id in 0..cfg.workers {
            let hosts = Arc::clone(&hosts);
            let oracle = Arc::clone(&oracle);
            let metrics = Arc::clone(&metrics);
            let stop = Arc::clone(&stop);
            let agents = Arc::clone(&agents);
            let chaos_gate = Arc::clone(&chaos_gate);
            let pressure = cfg.pressure;
            let worker_seed = splitmix64(base_seed ^ (worker_id as u64).wrapping_mul(0x9e37_79b9));
            handles.push(tokio::spawn(async move {
                worker_loop(
                    worker_id,
                    worker_seed,
                    deadline,
                    pressure,
                    hosts,
                    oracle,
                    metrics,
                    stop,
                    agents,
                    chaos_gate,
                )
                .await;
            }));
        }

        for h in handles {
            // A worker's panic is the driver's bug: the run fails, never passes without it.
            h.await.context("a CAS worker panicked")?;
        }
        stop.store(true, Ordering::Relaxed);

        // Fault-aware final verification pass: flush reachable hosts and verify committed/flushed
        // blobs and actions across both hosts (including post-eviction bucket fallback).
        final_verification_pass(&hosts, &oracle, &metrics, &agents).await;
        check_agent_panics(&agents);

        write_model_out(cfg.model_out.as_deref())?;

        let puts = metrics.puts_ok.load(Ordering::Relaxed);
        let batch_puts = metrics.batch_puts_ok.load(Ordering::Relaxed);
        let dups = metrics.dup_puts_ok.load(Ordering::Relaxed);
        let gets = metrics.gets_ok.load(Ordering::Relaxed);
        let xgets = metrics.cross_host_gets_ok.load(Ordering::Relaxed);
        let bgets = metrics.batch_gets_ok.load(Ordering::Relaxed);
        let fmb = metrics.find_missing_ok.load(Ordering::Relaxed);
        let flushes = metrics.flushes_ok.load(Ordering::Relaxed);
        let aputs = metrics.actions_put_ok.load(Ordering::Relaxed);
        let agets = metrics.actions_get_ok.load(Ordering::Relaxed);
        let shrinks = metrics.shrinks_ok.load(Ordering::Relaxed);
        let urges = metrics.disk_urges_ok.load(Ordering::Relaxed);
        let churns = metrics.peer_churns_ok.load(Ordering::Relaxed);
        let corrupts = metrics.corrupt_injects_ok.load(Ordering::Relaxed);
        let restarts = metrics.restarts_ok.load(Ordering::Relaxed);
        let negs = metrics.neg_checks_ok.load(Ordering::Relaxed);
        let errs = metrics.transient_errs.load(Ordering::Relaxed);

        buggify::probe("cas_driver_completed");
        buggify::probe_max("cas_driver_puts", puts + batch_puts);
        buggify::probe_max("cas_driver_gets_ok", gets + bgets);
        buggify::probe_max("cas_driver_cross_host_gets", xgets);
        buggify::probe_max("cas_driver_flushes_ok", flushes);
        buggify::probe_max("cas_driver_actions_ok", aputs + agets);
        buggify::probe_max("cas_driver_find_missing_ok", fmb);

        println!(
            "CAS_CHAOS_OK seed={base_seed} puts={puts} batch_puts={batch_puts} dups={dups} \
             gets={gets} cross_host_gets={xgets} batch_gets={bgets} find_missing={fmb} \
             flushes={flushes} actions_put={aputs} actions_get={agets} shrinks={shrinks} \
             urges={urges} peer_churns={churns} corrupts={corrupts} restarts={restarts} \
             neg_checks={negs} transient_errs={errs}"
        );
        Ok(())
    }

    fn write_model_out(path: Option<&Path>) -> Result<()> {
        if let Some(path) = path {
            std::fs::write(path, b"{\"cells\":{}}\n")
                .with_context(|| format!("writing model file {}", path.display()))?;
        }
        Ok(())
    }

    async fn prime_hot_pool(
        hosts: &[HostTarget; 2],
        oracle: &Mutex<OracleState>,
        metrics: &Metrics,
        host_idx: usize,
    ) {
        let specs: Vec<(usize, BlobSpec)> = {
            let guard = oracle.lock().unwrap();
            guard.blobs.iter().enumerate().take(10).map(|(idx, b)| (idx, b.spec.clone())).collect()
        };
        let req = BatchPutBlobsRequest {
            blobs: specs
                .iter()
                .map(|(_, s)| PutBlobRequest {
                    digest: Some(s.digest()),
                    data: s.materialize(),
                    offset: 0,
                })
                .collect(),
        };
        let inc_before = hosts[host_idx].fetch_incarnation().await;
        let Ok(mut client) = hosts[host_idx].cas_client().await else {
            return;
        };
        if let Ok(Ok(resp)) = tokio::time::timeout(RPC_TIMEOUT, client.batch_put_blobs(req)).await {
            let statuses = resp.into_inner().statuses;
            let mut guard = oracle.lock().unwrap();
            for ((idx, _), status) in specs.iter().zip(statuses.iter()) {
                if status.code == 0 {
                    guard.record_put_ok(host_idx, *idx, inc_before);
                    metrics.batch_puts_ok.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn worker_loop(
        worker_id: usize,
        seed: u64,
        deadline: Instant,
        pressure: bool,
        hosts: Arc<[HostTarget; 2]>,
        oracle: Arc<Mutex<OracleState>>,
        metrics: Arc<Metrics>,
        stop: Arc<AtomicBool>,
        agents: Arc<Vec<String>>,
        chaos_gate: Arc<tokio::sync::Mutex<()>>,
    ) {
        let mut rng = Rng::new(seed);
        let mut step = 0u64;
        while Instant::now() < deadline && !stop.load(Ordering::Relaxed) {
            step = step.wrapping_add(1);
            if worker_id == 0 && step.is_multiple_of(16) {
                check_agent_panics(&agents);
            }
            let roll = rng.range(100);
            match roll {
                0..=19 => op_put_blob(&hosts, &oracle, &metrics, &mut rng, false).await,
                20..=35 => op_batch_put_blobs(&hosts, &oracle, &metrics, &mut rng).await,
                36..=55 => op_get_blob(&hosts, &oracle, &metrics, &mut rng).await,
                56..=67 => op_batch_get_blobs(&hosts, &oracle, &metrics, &mut rng).await,
                68..=77 => op_find_missing(&hosts, &oracle, &metrics, &mut rng).await,
                78..=85 => op_action_roundtrip(&hosts, &oracle, &metrics, &mut rng).await,
                86..=89 => op_flush(&hosts, &oracle, &metrics, &mut rng).await,
                90..=92 => {
                    op_eviction_and_pressure(&hosts, &oracle, &metrics, &mut rng, pressure).await
                }
                93..=94 => op_corrupt_up_pack(&hosts, &oracle, &metrics, &mut rng).await,
                95 => op_peer_churn(&hosts, &metrics, &mut rng, &chaos_gate).await,
                96..=97 => {
                    op_restart_and_recover(
                        &hosts,
                        &oracle,
                        &metrics,
                        &mut rng,
                        deadline,
                        &chaos_gate,
                    )
                    .await
                }
                _ => op_negative_checks(&hosts, &metrics, &mut rng).await,
            }
        }
    }

    fn put_blob_chunks(
        digest: Digest,
        data: Vec<u8>,
    ) -> impl futures::Stream<Item = PutBlobRequest> {
        const CHUNK: usize = 1 << 20;
        let mut chunks = Vec::new();
        if data.is_empty() {
            chunks.push(PutBlobRequest { digest: Some(digest), data, offset: 0 });
        } else {
            let mut offset = 0usize;
            while offset < data.len() {
                let end = (offset + CHUNK).min(data.len());
                chunks.push(PutBlobRequest {
                    digest: (offset == 0).then(|| digest.clone()),
                    data: data[offset..end].to_vec(),
                    offset: offset as u64,
                });
                offset = end;
            }
        }
        futures::stream::iter(chunks)
    }

    async fn op_put_blob(
        hosts: &[HostTarget; 2],
        oracle: &Mutex<OracleState>,
        metrics: &Metrics,
        rng: &mut Rng,
        force_large_incomp: bool,
    ) {
        let host_idx = rng.range(2);
        let (idx, spec, already_put) = {
            let mut guard = oracle.lock().unwrap();
            let idx = guard.pick_or_create_blob(rng, force_large_incomp);
            let b = &guard.blobs[idx];
            (idx, b.spec.clone(), b.put_on[0] || b.put_on[1])
        };
        let inc_before = hosts[host_idx].fetch_incarnation().await;
        let Ok(mut client) = hosts[host_idx].cas_client().await else {
            metrics.transient_errs.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let stream = put_blob_chunks(spec.digest(), spec.materialize());
        match tokio::time::timeout(RPC_TIMEOUT, client.put_blob(stream)).await {
            Ok(Ok(_)) => {
                oracle.lock().unwrap().record_put_ok(host_idx, idx, inc_before);
                metrics.puts_ok.fetch_add(1, Ordering::Relaxed);
                if already_put {
                    metrics.dup_puts_ok.fetch_add(1, Ordering::Relaxed);
                }
                // Immediately test cross-host peer fetch before upload with high probability.
                if rng.chance(40) {
                    let other = 1 - host_idx;
                    verify_single_get(
                        hosts,
                        oracle,
                        metrics,
                        other,
                        idx,
                        if rng.chance(50) { &hosts[host_idx].peer_addr } else { "" },
                    )
                    .await;
                }
            }
            Ok(Err(status)) if is_transient_code(status.code()) => {
                metrics.transient_errs.fetch_add(1, Ordering::Relaxed);
                hosts[host_idx].reset_channel().await;
            }
            Ok(Err(status)) => {
                fail_hard(
                    "cas_put_unexpected_error",
                    &format!(
                        "host={} PutBlob digest={} size={} failed unexpectedly: {:?} {}",
                        hosts[host_idx].name,
                        spec.hex(),
                        spec.size,
                        status.code(),
                        status.message()
                    ),
                );
            }
            // Timed out: counted transient; the channel remade.
            Err(_) => {
                metrics.transient_errs.fetch_add(1, Ordering::Relaxed);
                hosts[host_idx].reset_channel().await;
            }
        }
    }

    async fn op_batch_put_blobs(
        hosts: &[HostTarget; 2],
        oracle: &Mutex<OracleState>,
        metrics: &Metrics,
        rng: &mut Rng,
    ) {
        let host_idx = rng.range(2);
        let count = 2 + rng.range(10);
        let mut items: Vec<(usize, BlobSpec)> = Vec::with_capacity(count);
        let mut total_bytes = 0usize;
        {
            let mut guard = oracle.lock().unwrap();
            for _ in 0..count {
                let idx = if !items.is_empty() && rng.chance(20) {
                    // Duplicate digest inside the same BatchPutBlobs call.
                    items[rng.range(items.len())].0
                } else {
                    guard.pick_or_create_blob(rng, false)
                };
                let spec = guard.blobs[idx].spec.clone();
                if total_bytes.saturating_add(spec.size) > 4 << 20 {
                    continue;
                }
                total_bytes = total_bytes.saturating_add(spec.size);
                items.push((idx, spec));
            }
        }
        if items.is_empty() {
            return;
        }
        let inc_before = hosts[host_idx].fetch_incarnation().await;
        let Ok(mut client) = hosts[host_idx].cas_client().await else {
            metrics.transient_errs.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let req = BatchPutBlobsRequest {
            blobs: items
                .iter()
                .map(|(_, spec)| PutBlobRequest {
                    digest: Some(spec.digest()),
                    data: spec.materialize(),
                    offset: 0,
                })
                .collect(),
        };
        match tokio::time::timeout(RPC_TIMEOUT, client.batch_put_blobs(req)).await {
            Ok(Ok(resp)) => {
                let statuses = resp.into_inner().statuses;
                if statuses.len() != items.len() {
                    fail_hard(
                        "cas_batch_put_len_mismatch",
                        &format!(
                            "host={} BatchPutBlobs returned {} statuses for {} blobs",
                            hosts[host_idx].name,
                            statuses.len(),
                            items.len()
                        ),
                    );
                }
                let mut guard = oracle.lock().unwrap();
                for ((idx, spec), st) in items.iter().zip(statuses.iter()) {
                    if st.code == 0 {
                        guard.record_put_ok(host_idx, *idx, inc_before);
                        metrics.batch_puts_ok.fetch_add(1, Ordering::Relaxed);
                    } else {
                        let code = Code::from_i32(st.code);
                        if is_transient_code(code) {
                            metrics.transient_errs.fetch_add(1, Ordering::Relaxed);
                        } else {
                            fail_hard(
                                "cas_batch_put_unexpected_error",
                                &format!(
                                    "host={} BatchPutBlobs digest={} failed: {:?} {}",
                                    hosts[host_idx].name,
                                    spec.hex(),
                                    code,
                                    st.message
                                ),
                            );
                        }
                    }
                }
            }
            Ok(Err(status)) if is_transient_code(status.code()) => {
                metrics.transient_errs.fetch_add(1, Ordering::Relaxed);
                hosts[host_idx].reset_channel().await;
            }
            Ok(Err(status)) => {
                fail_hard(
                    "cas_batch_put_rpc_error",
                    &format!(
                        "host={} BatchPutBlobs RPC failed: {:?} {}",
                        hosts[host_idx].name,
                        status.code(),
                        status.message()
                    ),
                );
            }
            // Timed out: counted transient; the channel remade.
            Err(_) => {
                metrics.transient_errs.fetch_add(1, Ordering::Relaxed);
                hosts[host_idx].reset_channel().await;
            }
        }
    }

    async fn verify_single_get(
        hosts: &[HostTarget; 2],
        oracle: &Mutex<OracleState>,
        metrics: &Metrics,
        host_idx: usize,
        blob_idx: usize,
        hint_peer: &str,
    ) {
        // Snapshot linearizable happens-before presence state BEFORE issuing the RPC.
        let (spec, must_exist, is_cross_host) = {
            let guard = oracle.lock().unwrap();
            let b = &guard.blobs[blob_idx];
            let must_exist = b.flushed || b.put_on[host_idx] || b.spec.size == 0;
            let is_cross_host = !b.put_on[host_idx] && b.put_on[1 - host_idx];
            (b.spec.clone(), must_exist, is_cross_host)
        };
        let Ok(mut client) = hosts[host_idx].cas_client().await else {
            metrics.transient_errs.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let req = GetBlobRequest {
            digest: Some(spec.digest()),
            hint_peer: hint_peer.to_owned(),
            offset: 0,
            limit: 0,
        };
        let get_res = tokio::time::timeout(RPC_TIMEOUT, async {
            let mut stream = client.get_blob(req).await?.into_inner();
            let mut data = Vec::new();
            while let Some(chunk) = stream.message().await? {
                data.extend_from_slice(&chunk.data);
            }
            Ok::<Vec<u8>, tonic::Status>(data)
        })
        .await;
        match get_res {
            Ok(Ok(data)) => {
                spec.verify_bytes(
                    &data,
                    &format!("GetBlob host={} hint={hint_peer:?}", hosts[host_idx].name),
                );
                metrics.gets_ok.fetch_add(1, Ordering::Relaxed);
                if is_cross_host {
                    metrics.cross_host_gets_ok.fetch_add(1, Ordering::Relaxed);
                }
            }
            Ok(Err(status)) if status.code() == Code::NotFound => {
                if must_exist {
                    fail_hard(
                        "cas_committed_blob_lost",
                        &format!(
                            "host={} GetBlob returned NOT_FOUND for committed/flushed digest={} \
                             size={} hint={hint_peer:?}",
                            hosts[host_idx].name,
                            spec.hex(),
                            spec.size
                        ),
                    );
                }
            }
            Ok(Err(status)) if is_transient_code(status.code()) => {
                metrics.transient_errs.fetch_add(1, Ordering::Relaxed);
                hosts[host_idx].reset_channel().await;
            }
            Ok(Err(status)) => {
                fail_hard(
                    "cas_get_unexpected_error",
                    &format!(
                        "host={} GetBlob digest={} failed: {:?} {}",
                        hosts[host_idx].name,
                        spec.hex(),
                        status.code(),
                        status.message()
                    ),
                );
            }
            // Timed out: counted transient; the channel remade.
            Err(_) => {
                metrics.transient_errs.fetch_add(1, Ordering::Relaxed);
                hosts[host_idx].reset_channel().await;
            }
        }
    }

    async fn op_get_blob(
        hosts: &[HostTarget; 2],
        oracle: &Mutex<OracleState>,
        metrics: &Metrics,
        rng: &mut Rng,
    ) {
        let host_idx = rng.range(2);
        let other = 1 - host_idx;
        let blob_idx = {
            let guard = oracle.lock().unwrap();
            let committed: Vec<usize> = guard
                .blobs
                .iter()
                .enumerate()
                .filter(|(_, b)| b.put_on[0] || b.put_on[1] || b.flushed)
                .map(|(idx, _)| idx)
                .collect();
            if committed.is_empty() {
                return;
            }
            // Prefer blobs written on the OTHER host or already flushed to exercise peer fetch
            // and bucket fallback heavily.
            let preferred: Vec<usize> = committed
                .iter()
                .copied()
                .filter(|&idx| {
                    let b = &guard.blobs[idx];
                    b.flushed || (!b.put_on[host_idx] && b.put_on[other])
                })
                .collect();
            if !preferred.is_empty() && rng.chance(70) {
                preferred[rng.range(preferred.len())]
            } else {
                committed[rng.range(committed.len())]
            }
        };
        let hint = if rng.chance(45) { hosts[other].peer_addr.as_str() } else { "" };
        verify_single_get(hosts, oracle, metrics, host_idx, blob_idx, hint).await;
    }

    async fn op_batch_get_blobs(
        hosts: &[HostTarget; 2],
        oracle: &Mutex<OracleState>,
        metrics: &Metrics,
        rng: &mut Rng,
    ) {
        let host_idx = rng.range(2);
        let other = 1 - host_idx;
        let (planned, unknown_digest) = {
            let guard = oracle.lock().unwrap();
            let committed: Vec<usize> = guard
                .blobs
                .iter()
                .enumerate()
                .filter(|(_, b)| b.put_on[0] || b.put_on[1] || b.flushed)
                .map(|(idx, _)| idx)
                .collect();
            if committed.is_empty() {
                return;
            }
            let count = (2 + rng.range(8)).min(committed.len());
            let mut planned: Vec<(BlobSpec, bool, bool)> = Vec::with_capacity(count);
            let mut total_bytes = 0usize;
            for _ in 0..count {
                let idx = committed[rng.range(committed.len())];
                let b = &guard.blobs[idx];
                if total_bytes.saturating_add(b.spec.size) > 4 << 20 {
                    continue;
                }
                total_bytes = total_bytes.saturating_add(b.spec.size);
                let must_exist = b.flushed || b.put_on[host_idx] || b.spec.size == 0;
                let cross = !b.put_on[host_idx] && b.put_on[other];
                planned.push((b.spec.clone(), must_exist, cross));
            }
            let unk_seed = rng.next_u64() ^ 0xdead_beef_1234_5678;
            let unk = BlobSpec::build(unk_seed, 64, BlobShape::Incompressible);
            let unk_digest =
                if !guard.seen_shas.contains(&unk.sha256) { Some(unk.digest()) } else { None };
            (planned, unk_digest)
        };
        if planned.is_empty() {
            return;
        }
        let mut digests: Vec<Digest> = planned.iter().map(|(s, _, _)| s.digest()).collect();
        if let Some(unk) = &unknown_digest {
            digests.push(unk.clone());
        }
        let hint = if rng.chance(50) { hosts[other].peer_addr.clone() } else { String::new() };
        let Ok(mut client) = hosts[host_idx].cas_client().await else {
            metrics.transient_errs.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let req = BatchGetBlobsRequest { digests, hint_peer: hint.clone() };
        match tokio::time::timeout(RPC_TIMEOUT, client.batch_get_blobs(req)).await {
            Ok(Ok(resp)) => {
                let blobs = resp.into_inner().blobs;
                let expected_len = planned.len() + usize::from(unknown_digest.is_some());
                if blobs.len() != expected_len {
                    fail_hard(
                        "cas_batch_get_len_mismatch",
                        &format!(
                            "host={} BatchGetBlobs returned {} items, expected {}",
                            hosts[host_idx].name,
                            blobs.len(),
                            expected_len
                        ),
                    );
                }
                for ((spec, must_exist, cross), got) in planned.iter().zip(blobs.iter()) {
                    let code =
                        got.status.as_ref().map_or(Code::Unknown, |s| Code::from_i32(s.code));
                    if code == Code::Ok {
                        spec.verify_bytes(
                            &got.data,
                            &format!("BatchGetBlobs host={} hint={hint:?}", hosts[host_idx].name),
                        );
                        metrics.batch_gets_ok.fetch_add(1, Ordering::Relaxed);
                        if *cross {
                            metrics.cross_host_gets_ok.fetch_add(1, Ordering::Relaxed);
                        }
                    } else if code == Code::NotFound {
                        if *must_exist {
                            fail_hard(
                                "cas_committed_blob_lost",
                                &format!(
                                    "host={} BatchGetBlobs returned NOT_FOUND for committed/flushed \
                                     digest={} size={}",
                                    hosts[host_idx].name,
                                    spec.hex(),
                                    spec.size
                                ),
                            );
                        }
                    } else if is_transient_code(code) {
                        metrics.transient_errs.fetch_add(1, Ordering::Relaxed);
                    } else {
                        fail_hard(
                            "cas_batch_get_unexpected_error",
                            &format!(
                                "host={} BatchGetBlobs digest={} failed: {:?}",
                                hosts[host_idx].name,
                                spec.hex(),
                                code
                            ),
                        );
                    }
                }
                if unknown_digest.is_some()
                    && let Some(last) = blobs.last()
                {
                    let code =
                        last.status.as_ref().map_or(Code::Unknown, |s| Code::from_i32(s.code));
                    if code == Code::Ok {
                        fail_hard(
                            "cas_phantom_hit",
                            &format!(
                                "host={} BatchGetBlobs returned OK for never-put unknown digest",
                                hosts[host_idx].name
                            ),
                        );
                    }
                }
            }
            Ok(Err(status)) if is_transient_code(status.code()) => {
                metrics.transient_errs.fetch_add(1, Ordering::Relaxed);
                hosts[host_idx].reset_channel().await;
            }
            Ok(Err(status)) => {
                fail_hard(
                    "cas_batch_get_rpc_error",
                    &format!(
                        "host={} BatchGetBlobs RPC failed: {:?} {}",
                        hosts[host_idx].name,
                        status.code(),
                        status.message()
                    ),
                );
            }
            // Timed out: counted transient; the channel remade.
            Err(_) => {
                metrics.transient_errs.fetch_add(1, Ordering::Relaxed);
                hosts[host_idx].reset_channel().await;
            }
        }
    }

    async fn op_find_missing(
        hosts: &[HostTarget; 2],
        oracle: &Mutex<OracleState>,
        metrics: &Metrics,
        rng: &mut Rng,
    ) {
        let host_idx = rng.range(2);
        let (checked, unknown) = {
            let guard = oracle.lock().unwrap();
            let mut checked: Vec<(BlobSpec, bool)> = Vec::new();
            // Always include the empty blob (index 0) to verify intrinsic presence.
            if let Some(empty) = guard.blobs.first() {
                checked.push((empty.spec.clone(), true));
            }
            let candidates: Vec<usize> = guard
                .blobs
                .iter()
                .enumerate()
                .filter(|(_, b)| b.flushed || b.put_on[0] || b.put_on[1])
                .map(|(idx, _)| idx)
                .collect();
            let take = 8.min(candidates.len());
            for _ in 0..take {
                let idx = candidates[rng.range(candidates.len())];
                let b = &guard.blobs[idx];
                let must_be_present = b.flushed || b.put_on[host_idx] || b.spec.size == 0;
                checked.push((b.spec.clone(), must_be_present));
            }
            let unk = BlobSpec::build(
                rng.next_u64() ^ 0x55aa_00ff_1122_3344,
                73,
                BlobShape::Incompressible,
            );
            let unknown = (!guard.seen_shas.contains(&unk.sha256)).then_some(unk);
            (checked, unknown)
        };
        let mut digests: Vec<Digest> = checked.iter().map(|(s, _)| s.digest()).collect();
        if let Some(unk) = &unknown {
            digests.push(unk.digest());
        }
        let Ok(mut client) = hosts[host_idx].cas_client().await else {
            metrics.transient_errs.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let req = FindMissingBlobsRequest { digests };
        match tokio::time::timeout(RPC_TIMEOUT, client.find_missing_blobs(req)).await {
            Ok(Ok(resp)) => {
                let missing_shas: HashSet<Vec<u8>> =
                    resp.into_inner().missing.into_iter().map(|d| d.sha256).collect();
                for (spec, must_be_present) in &checked {
                    if *must_be_present && missing_shas.contains(spec.sha256.as_slice()) {
                        let id = if spec.size == 0 {
                            "cas_empty_blob_missing"
                        } else {
                            "cas_committed_blob_missing"
                        };
                        fail_hard(
                            id,
                            &format!(
                                "host={} FindMissingBlobs reported committed/flushed digest={} \
                                 size={} as missing",
                                hosts[host_idx].name,
                                spec.hex(),
                                spec.size
                            ),
                        );
                    }
                }
                if let Some(unk) = &unknown
                    && !missing_shas.contains(unk.sha256.as_slice())
                {
                    fail_hard(
                        "cas_phantom_hit",
                        &format!(
                            "host={} FindMissingBlobs claimed unknown digest={} is present",
                            hosts[host_idx].name,
                            unk.hex()
                        ),
                    );
                }
                metrics.find_missing_ok.fetch_add(1, Ordering::Relaxed);
            }
            Ok(Err(status)) if is_transient_code(status.code()) => {
                metrics.transient_errs.fetch_add(1, Ordering::Relaxed);
                hosts[host_idx].reset_channel().await;
            }
            Ok(Err(status)) => {
                fail_hard(
                    "cas_find_missing_error",
                    &format!(
                        "host={} FindMissingBlobs failed: {:?} {}",
                        hosts[host_idx].name,
                        status.code(),
                        status.message()
                    ),
                );
            }
            // Timed out: counted transient; the channel remade.
            Err(_) => {
                metrics.transient_errs.fetch_add(1, Ordering::Relaxed);
                hosts[host_idx].reset_channel().await;
            }
        }
    }

    async fn op_action_roundtrip(
        hosts: &[HostTarget; 2],
        oracle: &Mutex<OracleState>,
        metrics: &Metrics,
        rng: &mut Rng,
    ) {
        let host_idx = rng.range(2);
        let other = 1 - host_idx;
        if rng.chance(55) {
            // PutActionResult referencing either durable/local blobs or (30% chance) an unflushed
            // blob held on the peer so `action_patience` expiry (`cas_action_given_up`) is also
            // exercised under partitions/delays without breaking linearizability assertions.
            let cross_unflushed = rng.chance(30);
            let picked = {
                let mut guard = oracle.lock().unwrap();
                let eligible: Vec<usize> = if cross_unflushed {
                    let cross: Vec<usize> = guard
                        .blobs
                        .iter()
                        .enumerate()
                        .filter(|(_, b)| !b.flushed && !b.put_on[host_idx] && b.put_on[other])
                        .map(|(idx, _)| idx)
                        .collect();
                    if cross.is_empty() {
                        guard
                            .blobs
                            .iter()
                            .enumerate()
                            .filter(|(_, b)| b.put_on[host_idx] || b.flushed)
                            .map(|(idx, _)| idx)
                            .collect()
                    } else {
                        cross
                    }
                } else {
                    guard
                        .blobs
                        .iter()
                        .enumerate()
                        .filter(|(_, b)| b.put_on[host_idx] || b.flushed)
                        .map(|(idx, _)| idx)
                        .collect()
                };
                if eligible.is_empty() || guard.actions.len() >= 128 {
                    None
                } else {
                    let n = (1 + rng.range(4)).min(eligible.len());
                    let mut out_indices = Vec::with_capacity(n);
                    let mut out_digests = Vec::with_capacity(n);
                    let mut durable_outputs = true;
                    for _ in 0..n {
                        let idx = eligible[rng.range(eligible.len())];
                        if !out_indices.contains(&idx) {
                            durable_outputs &= guard.blobs[idx].flushed;
                            out_indices.push(idx);
                            out_digests.push(guard.blobs[idx].spec.digest());
                        }
                    }
                    let seed = guard.alloc_seed();
                    let action_sha = cas::sha256(format!("cas-action-{seed:016x}").as_bytes());
                    let result = format!("action-result-{seed:016x}-host-{host_idx}").into_bytes();
                    Some((action_sha, result, out_indices, out_digests, durable_outputs))
                }
            };
            let Some((action_sha, result, out_indices, out_digests, durable_outputs)) = picked
            else {
                return;
            };
            let inc_before = hosts[host_idx].fetch_incarnation().await;
            let Ok(mut client) = hosts[host_idx].cas_client().await else {
                metrics.transient_errs.fetch_add(1, Ordering::Relaxed);
                return;
            };
            let req = PutActionResultRequest {
                action: action_sha.to_vec(),
                result: result.clone(),
                outputs: out_digests.clone(),
            };
            match tokio::time::timeout(RPC_TIMEOUT, client.put_action_result(req)).await {
                Ok(Ok(_)) => {
                    {
                        let mut guard = oracle.lock().unwrap();
                        guard.host_action_seq[host_idx] =
                            guard.host_action_seq[host_idx].saturating_add(1);
                        let seq = guard.host_action_seq[host_idx];
                        let mut put_on = [false; 2];
                        let mut put_seq = [0u64; 2];
                        let mut put_inc = [0u64; 2];
                        put_on[host_idx] = true;
                        put_seq[host_idx] = seq;
                        put_inc[host_idx] = inc_before;
                        guard.actions.push(KnownAction {
                            action_sha,
                            result: result.clone(),
                            output_indices: out_indices,
                            put_on,
                            put_seq,
                            put_inc,
                            durable_outputs,
                            flushed: false,
                        });
                    }
                    metrics.actions_put_ok.fetch_add(1, Ordering::Relaxed);
                    // Immediately verify cross-host GetActionResult (hits owner before flush).
                    verify_get_action(
                        hosts,
                        oracle,
                        metrics,
                        other,
                        action_sha,
                        &result,
                        &out_digests,
                        false,
                    )
                    .await;
                }
                Ok(Err(status))
                    if is_transient_code(status.code())
                        || status.code() == Code::FailedPrecondition =>
                {
                    metrics.transient_errs.fetch_add(1, Ordering::Relaxed);
                }
                Ok(Err(status)) => {
                    fail_hard(
                        "cas_put_action_error",
                        &format!(
                            "host={} PutActionResult failed: {:?} {}",
                            hosts[host_idx].name,
                            status.code(),
                            status.message()
                        ),
                    );
                }
                // Timed out: counted transient; the channel remade.
                Err(_) => {
                    metrics.transient_errs.fetch_add(1, Ordering::Relaxed);
                    hosts[host_idx].reset_channel().await;
                }
            }
        } else {
            // Read an existing known action on a random host.
            let target = {
                let guard = oracle.lock().unwrap();
                if guard.actions.is_empty() {
                    return;
                }
                let act = &guard.actions[rng.range(guard.actions.len())];
                let digests: Vec<Digest> =
                    act.output_indices.iter().map(|&idx| guard.blobs[idx].spec.digest()).collect();
                (act.action_sha, act.result.clone(), digests, act.flushed && act.durable_outputs)
            };
            verify_get_action(
                hosts, oracle, metrics, host_idx, target.0, &target.1, &target.2, target.3,
            )
            .await;
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn verify_get_action(
        hosts: &[HostTarget; 2],
        _oracle: &Mutex<OracleState>,
        metrics: &Metrics,
        host_idx: usize,
        action_sha: [u8; 32],
        expected_result: &[u8],
        expected_outputs: &[Digest],
        must_exist: bool,
    ) {
        let Ok(mut client) = hosts[host_idx].cas_client().await else {
            metrics.transient_errs.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let req = GetActionResultRequest { action: action_sha.to_vec() };
        match tokio::time::timeout(RPC_TIMEOUT, client.get_action_result(req)).await {
            Ok(Ok(resp)) => {
                let inner = resp.into_inner();
                if inner.result != expected_result || inner.outputs != expected_outputs {
                    fail_hard(
                        "cas_action_corrupt",
                        &format!(
                            "host={} GetActionResult action={} mismatch: result_len={} (exp {}), \
                             outputs={} (exp {})",
                            hosts[host_idx].name,
                            hex_sha(&action_sha),
                            inner.result.len(),
                            expected_result.len(),
                            inner.outputs.len(),
                            expected_outputs.len()
                        ),
                    );
                }
                metrics.actions_get_ok.fetch_add(1, Ordering::Relaxed);
            }
            Ok(Err(status)) if status.code() == Code::NotFound => {
                if must_exist {
                    fail_hard(
                        "cas_flushed_action_lost",
                        &format!(
                            "host={} GetActionResult returned NOT_FOUND for flushed action={}",
                            hosts[host_idx].name,
                            hex_sha(&action_sha)
                        ),
                    );
                }
            }
            Ok(Err(status)) if is_transient_code(status.code()) => {
                metrics.transient_errs.fetch_add(1, Ordering::Relaxed);
                hosts[host_idx].reset_channel().await;
            }
            Ok(Err(status)) => {
                fail_hard(
                    "cas_get_action_error",
                    &format!(
                        "host={} GetActionResult failed: {:?} {}",
                        hosts[host_idx].name,
                        status.code(),
                        status.message()
                    ),
                );
            }
            // Timed out: counted transient; the channel remade.
            Err(_) => {
                metrics.transient_errs.fetch_add(1, Ordering::Relaxed);
                hosts[host_idx].reset_channel().await;
            }
        }
    }

    async fn op_flush(
        hosts: &[HostTarget; 2],
        oracle: &Mutex<OracleState>,
        metrics: &Metrics,
        rng: &mut Rng,
    ) {
        let host_idx = rng.range(2);
        flush_host(hosts, oracle, metrics, host_idx).await;
    }

    async fn flush_host(
        hosts: &[HostTarget; 2],
        oracle: &Mutex<OracleState>,
        metrics: &Metrics,
        host_idx: usize,
    ) -> bool {
        let (put_seq, action_seq) = {
            let guard = oracle.lock().unwrap();
            (guard.host_put_seq[host_idx], guard.host_action_seq[host_idx])
        };
        let Ok(mut client) = hosts[host_idx].cas_client().await else {
            metrics.transient_errs.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        match tokio::time::timeout(FLUSH_TIMEOUT, client.flush(FlushRequest {})).await {
            Ok(Ok(_)) => {
                let inc_after = hosts[host_idx].fetch_incarnation().await;
                oracle.lock().unwrap().record_flush_ok(host_idx, put_seq, action_seq, inc_after);
                metrics.flushes_ok.fetch_add(1, Ordering::Relaxed);
                true
            }
            Ok(Err(status)) if status.code() == Code::DataLoss => {
                fail_hard(
                    "cas_flush_data_loss",
                    &format!(
                        "host={} Flush returned DATA_LOSS: {}",
                        hosts[host_idx].name,
                        status.message()
                    ),
                );
            }
            Ok(Err(status))
                if is_transient_code(status.code())
                    || status.code() == Code::FailedPrecondition =>
            {
                // FailedPrecondition can happen if an action result's output lived on a peer that
                // stayed crashed past action_patience; transient errors occur under partitions.
                metrics.transient_errs.fetch_add(1, Ordering::Relaxed);
                false
            }
            Ok(Err(status)) => {
                fail_hard(
                    "cas_flush_unexpected_error",
                    &format!(
                        "host={} Flush failed unexpectedly: {:?} {}",
                        hosts[host_idx].name,
                        status.code(),
                        status.message()
                    ),
                );
            }
            // Timed out: counted transient; the channel remade.
            Err(_) => {
                metrics.transient_errs.fetch_add(1, Ordering::Relaxed);
                hosts[host_idx].reset_channel().await;
                false
            }
        }
    }

    async fn op_eviction_and_pressure(
        hosts: &[HostTarget; 2],
        oracle: &Mutex<OracleState>,
        metrics: &Metrics,
        rng: &mut Rng,
        pressure: bool,
    ) {
        let host_idx = rng.range(2);
        // 1. Trigger memory cache trim (`cas_trim_memory`) so subsequent reads hit disk / peers /
        //    bucket instead of RAM.
        if let Ok(mut ctrl) = hosts[host_idx].control_client().await {
            if let Ok(Ok(_)) = tokio::time::timeout(
                Duration::from_millis(1200),
                ctrl.shrink_memory(ShrinkMemoryRequest { tenant: None, target_bytes: 0 }),
            )
            .await
            {
                metrics.shrinks_ok.fetch_add(1, Ordering::Relaxed);
            }
            // 2. Toggle disk headroom on `disk-0` to transition `pressure: false -> true`, waking
            //    the disk governor to invoke `Cas::urge` (`cas_urge_evict` + `cas_disk_evict`).
            let urge_req = SetDiskGovernanceRequest {
                id: "disk-0".to_owned(),
                cap_bytes: None,
                clear_cap: false,
                cache_cap_bytes: None,
                clear_cache_cap: false,
                headroom_bytes: None,
                headroom_percent: Some(80),
                clear_headroom: false,
                dirty_budget_bytes: None,
                clear_dirty_budget: false,
                placement: None,
            };
            if let Ok(Ok(_)) =
                tokio::time::timeout(Duration::from_millis(800), ctrl.set_disk_governance(urge_req))
                    .await
            {
                metrics.disk_urges_ok.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(60)).await;
                let relax_req = SetDiskGovernanceRequest {
                    id: "disk-0".to_owned(),
                    cap_bytes: None,
                    clear_cap: false,
                    cache_cap_bytes: None,
                    clear_cache_cap: false,
                    headroom_bytes: None,
                    headroom_percent: Some(1),
                    clear_headroom: false,
                    dirty_budget_bytes: None,
                    clear_dirty_budget: false,
                    placement: None,
                };
                // Chaos, best effort: restored by the final pass if lost.
                let _ = tokio::time::timeout(
                    Duration::from_millis(800),
                    ctrl.set_disk_governance(relax_req),
                )
                .await;
            }
        }
        // 3. Push large incompressible blobs to exercise pack roll, disk-cap eviction, and
        //    `cas_disk_admit_exhausted` past the tight exploration `disk_bytes` cap.
        let bursts = if pressure || rng.chance(60) { 2 } else { 1 };
        for _ in 0..bursts {
            op_put_blob(hosts, oracle, metrics, rng, true).await;
        }
        // 4. Re-read an oldest flushed blob to verify bucket fallback + evicted-index recovery.
        let oldest_flushed = {
            let guard = oracle.lock().unwrap();
            guard
                .blobs
                .iter()
                .enumerate()
                .find(|(_, b)| b.flushed && b.spec.size > 0)
                .map(|(idx, _)| idx)
        };
        if let Some(idx) = oldest_flushed {
            verify_single_get(hosts, oracle, metrics, host_idx, idx, "").await;
        }
    }

    async fn op_corrupt_up_pack(
        hosts: &[HostTarget; 2],
        oracle: &Mutex<OracleState>,
        metrics: &Metrics,
        rng: &mut Rng,
    ) {
        let host_idx = rng.range(2);
        // Corrupt 4 payload bytes (offset 64, right after the 64-byte Record header read only at
        // recovery) inside EVERY ALREADY-UPLOADED + MANIFESTED `*.up` pack on disk so local disk
        // reads detect CRC/SHA corruption (`cas_corrupt_detected`) and transparently fall back to
        // the intact copy in S3/peer with zero data loss.
        let cmd = "hit=0; \
                   for f in /data/cells/cas/*.up; do \
                     [ -f \"$f\" ] || continue; \
                     printf '\\377\\000\\252\\125' | dd of=\"$f\" bs=1 seek=64 count=4 conv=notrunc 2>/dev/null; \
                     hit=1; \
                   done; \
                   [ \"$hit\" = 1 ] && echo CORRUPTED || true";
        let Some((true, out)) = hosts[host_idx].agent_exec(1200, cmd).await else {
            return;
        };
        if !out.contains("CORRUPTED") {
            return;
        }
        metrics.corrupt_injects_ok.fetch_add(1, Ordering::Relaxed);
        // Clear RAM cache so subsequent reads MUST touch the corrupted `.up` pack on disk. Not
        // cleared, the reads would find the bytes in memory and exercise no recovery: the probe is
        // inconclusive, counted transient, and ends.
        let shrunk = match hosts[host_idx].control_client().await {
            Ok(mut ctrl) => matches!(
                tokio::time::timeout(
                    Duration::from_millis(800),
                    ctrl.shrink_memory(ShrinkMemoryRequest { tenant: None, target_bytes: 0 }),
                )
                .await,
                Ok(Ok(_))
            ),
            // No control channel: not shrunk, as above.
            Err(_) => false,
        };
        if !shrunk {
            metrics.transient_errs.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let sample: Vec<usize> = {
            let guard = oracle.lock().unwrap();
            let mut flushed: Vec<usize> = guard
                .blobs
                .iter()
                .enumerate()
                .filter(|(_, b)| b.flushed && b.spec.size > 0)
                .map(|(idx, _)| idx)
                .collect();
            // Check both the newest flushed blobs (most likely still resident in the newest `.up`
            // pack rather than evicted) and a few oldest ones.
            let mut chosen = Vec::new();
            for idx in flushed.iter().rev().take(8) {
                chosen.push(*idx);
            }
            for idx in flushed.drain(..).take(4) {
                if !chosen.contains(&idx) {
                    chosen.push(idx);
                }
            }
            chosen
        };
        for idx in sample {
            verify_single_get(hosts, oracle, metrics, host_idx, idx, "").await;
        }
    }

    async fn op_peer_churn(
        hosts: &[HostTarget; 2],
        metrics: &Metrics,
        rng: &mut Rng,
        chaos_gate: &tokio::sync::Mutex<()>,
    ) {
        let Ok(_guard) = chaos_gate.try_lock() else {
            return;
        };
        let host_idx = rng.range(2);
        let Ok(mut ctrl) = hosts[host_idx].control_client().await else {
            return;
        };
        // Temporarily drop the remote peer via `SetScopedPeers` to bump `peer_gen`, prune peer
        // circuits (`cas_peer_prune`), and exercise `cas_peer_removed_mid_call`, then restore.
        let solo = SetScopedPeersRequest {
            peers: vec![PeerEndpoint {
                address: hosts[host_idx].peer_addr.clone(),
                site: String::new(),
            }],
        };
        if tokio::time::timeout(Duration::from_millis(800), ctrl.set_scoped_peers(solo))
            .await
            .is_ok_and(|r| r.is_ok())
        {
            metrics.peer_churns_ok.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(Duration::from_millis(35)).await;
            let both = SetScopedPeersRequest {
                peers: vec![
                    PeerEndpoint { address: hosts[0].peer_addr.clone(), site: String::new() },
                    PeerEndpoint { address: hosts[1].peer_addr.clone(), site: String::new() },
                ],
            };
            // Chaos, best effort: the final pass restores the ring.
            let _ =
                tokio::time::timeout(Duration::from_millis(800), ctrl.set_scoped_peers(both)).await;
        }
    }

    async fn op_restart_and_recover(
        hosts: &[HostTarget; 2],
        oracle: &Mutex<OracleState>,
        metrics: &Metrics,
        rng: &mut Rng,
        deadline: Instant,
        chaos_gate: &tokio::sync::Mutex<()>,
    ) {
        // Leave enough tail time for the restarted daemon to come back healthy before final verify,
        // and cap to at most 2 intentional restarts per branch so throughput stays high.
        if deadline.saturating_duration_since(Instant::now()) < Duration::from_millis(450)
            || metrics.restarts_ok.load(Ordering::Relaxed) >= 2
        {
            return;
        }
        let Ok(_guard) = chaos_gate.try_lock() else {
            return;
        };
        if metrics.restarts_ok.load(Ordering::Relaxed) >= 2 {
            return;
        }
        let host_idx = rng.range(2);
        let other = 1 - host_idx;

        // With 50% chance, stage an expirable cross-host action (output held only on `other`
        // without flushing `other`) right before SIGTERM so `Cas::drain` exercises both
        // `cas_action_given_up` and `cas_drain_err`.
        let use_sigterm = rng.chance(70);
        if use_sigterm && rng.chance(60) {
            let fresh_idx = {
                let mut guard = oracle.lock().unwrap();
                let seed = guard.alloc_seed();
                let spec = BlobSpec::build(seed, 512, BlobShape::Incompressible);
                guard.register_spec(spec)
            };
            let spec = oracle.lock().unwrap().blobs[fresh_idx].spec.clone();
            let inc_other = hosts[other].fetch_incarnation().await;
            if let Ok(mut other_client) = hosts[other].cas_client().await
                && tokio::time::timeout(
                    Duration::from_millis(800),
                    other_client.put_blob(put_blob_chunks(spec.digest(), spec.materialize())),
                )
                .await
                .is_ok_and(|r| r.is_ok())
            {
                oracle.lock().unwrap().record_put_ok(other, fresh_idx, inc_other);
                if let Ok(mut target_client) = hosts[host_idx].cas_client().await {
                    let act_seed = oracle.lock().unwrap().alloc_seed();
                    let action_sha =
                        cas::sha256(format!("cas-drain-expire-{act_seed:016x}").as_bytes());
                    // Chaos, best effort: the action's outcome is not the oracle's.
                    let _ = tokio::time::timeout(
                        Duration::from_millis(800),
                        target_client.put_action_result(PutActionResultRequest {
                            action: action_sha.to_vec(),
                            result: b"drain-expire".to_vec(),
                            outputs: vec![spec.digest()],
                        }),
                    )
                    .await;
                }
            }
        }

        // Stage one empty `.open` file and one torn-header `.open` file with unique random pack IDs
        // so restart exercises `cas_recover_empty_pack` and `cas_recover_torn_pack` cleanly, then
        // mark `/tmp/intentional-kill` and send SIGTERM (clean drain + peer ForceClose/linger) or
        // SIGKILL (crash recovery of live `.open` packs).
        let id1 = format!("{:016x}{:016x}", rng.next_u64(), rng.next_u64());
        let id2 = format!("{:016x}{:016x}", rng.next_u64(), rng.next_u64());
        let sig = if use_sigterm { "TERM" } else { "KILL" };
        let cmd = format!(
            "mkdir -p /data/cells/cas && \
             : > /data/cells/cas/20261127-{id1}.open && \
             printf 'CLADEFS_TORN_PACK_01' > /data/cells/cas/20261127-{id2}.open && \
             touch /tmp/intentional-kill && \
             if [ -f /run/cladefsd/cladefsd.pid ]; then \
               kill -{sig} \"$(cat /run/cladefsd/cladefsd.pid)\" 2>/dev/null || true; \
             fi"
        );
        if hosts[host_idx].agent_exec(1200, &cmd).await.is_some() {
            metrics.restarts_ok.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(Duration::from_millis(250)).await;
            hosts[host_idx].reset_channel().await;
        }
    }

    async fn op_negative_checks(hosts: &[HostTarget; 2], metrics: &Metrics, rng: &mut Rng) {
        let host_idx = rng.range(2);
        let Ok(mut client) = hosts[host_idx].cas_client().await else {
            return;
        };
        let payload = materialize_raw(rng.next_u64(), 128, BlobShape::Incompressible);
        let mut bad_sha = cas::sha256(&payload);
        bad_sha[0] ^= 0x01;
        let stream = put_blob_chunks(
            Digest { sha256: bad_sha.to_vec(), size: payload.len() as u64 },
            payload,
        );
        match tokio::time::timeout(RPC_TIMEOUT, client.put_blob(stream)).await {
            Ok(Ok(_)) => {
                fail_hard(
                    "cas_bad_digest_accepted",
                    &format!(
                        "host={} accepted PutBlob with mismatched SHA-256",
                        hosts[host_idx].name
                    ),
                );
            }
            Ok(Err(status)) if status.code() == Code::InvalidArgument => {
                metrics.neg_checks_ok.fetch_add(1, Ordering::Relaxed);
            }
            Ok(Err(status)) if is_transient_code(status.code()) => {
                metrics.transient_errs.fetch_add(1, Ordering::Relaxed);
            }
            Ok(Err(status)) => {
                fail_hard(
                    "cas_bad_digest_wrong_code",
                    &format!(
                        "host={} PutBlob bad digest returned {:?} instead of InvalidArgument",
                        hosts[host_idx].name,
                        status.code()
                    ),
                );
            }
            // Timed out: counted transient.
            Err(_) => {
                metrics.transient_errs.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    async fn final_verification_pass(
        hosts: &[HostTarget; 2],
        oracle: &Mutex<OracleState>,
        metrics: &Metrics,
        agents: &[String],
    ) {
        let deadline = Instant::now() + FINAL_VERIFY_TIMEOUT;
        // Best-effort restore full peer ring, relax disk headroom, shrink + flush on each host.
        for host_idx in 0..2 {
            if Instant::now() >= deadline {
                break;
            }
            if let Ok(mut ctrl) = hosts[host_idx].control_client().await {
                let both = SetScopedPeersRequest {
                    peers: vec![
                        PeerEndpoint { address: hosts[0].peer_addr.clone(), site: String::new() },
                        PeerEndpoint { address: hosts[1].peer_addr.clone(), site: String::new() },
                    ],
                };
                // Best effort before the final verification, which checks what is reachable.
                let _ =
                    tokio::time::timeout(Duration::from_millis(500), ctrl.set_scoped_peers(both))
                        .await;
                let relax = SetDiskGovernanceRequest {
                    id: "disk-0".to_owned(),
                    cap_bytes: None,
                    clear_cap: false,
                    cache_cap_bytes: None,
                    clear_cache_cap: false,
                    headroom_bytes: None,
                    headroom_percent: Some(1),
                    clear_headroom: false,
                    dirty_budget_bytes: None,
                    clear_dirty_budget: false,
                    placement: None,
                };
                // Best effort before the final verification, which checks what is reachable.
                let _ = tokio::time::timeout(
                    Duration::from_millis(500),
                    ctrl.set_disk_governance(relax),
                )
                .await;
                // Best effort before the final verification, which checks what is reachable.
                let _ = tokio::time::timeout(
                    Duration::from_millis(800),
                    ctrl.shrink_memory(ShrinkMemoryRequest { tenant: None, target_bytes: 0 }),
                )
                .await;
            }
            // Flushed or not: the oracle records only what a flush acknowledged.
            let _ = flush_host(hosts, oracle, metrics, host_idx).await;
        }
        check_agent_panics(agents);

        // Verify a representative slice of flushed and locally committed blobs across both hosts.
        let sample_indices: Vec<usize> = {
            let guard = oracle.lock().unwrap();
            let mut out = Vec::new();
            // Always verify the oldest flushed blobs (most likely evicted from local disk) and
            // newest committed blobs.
            for (idx, b) in guard.blobs.iter().enumerate() {
                if (b.flushed || b.put_on[0] || b.put_on[1]) && out.len() < 24 {
                    out.push(idx);
                }
            }
            for (idx, b) in guard.blobs.iter().enumerate().rev() {
                if (b.flushed || b.put_on[0] || b.put_on[1])
                    && !out.contains(&idx)
                    && out.len() < 40
                {
                    out.push(idx);
                }
            }
            out
        };

        for host_idx in 0..2 {
            if Instant::now() >= deadline {
                break;
            }
            // Batch check via FindMissingBlobs for all blobs that must be present on `host_idx`.
            let must_present: Vec<BlobSpec> = {
                let guard = oracle.lock().unwrap();
                sample_indices
                    .iter()
                    .filter_map(|&idx| {
                        let b = &guard.blobs[idx];
                        (b.flushed || b.put_on[host_idx] || b.spec.size == 0)
                            .then(|| b.spec.clone())
                    })
                    .collect()
            };
            if !must_present.is_empty()
                && let Ok(mut client) = hosts[host_idx].cas_client().await
            {
                let req = FindMissingBlobsRequest {
                    digests: must_present.iter().map(BlobSpec::digest).collect(),
                };
                if let Ok(Ok(resp)) = tokio::time::timeout(
                    Duration::from_millis(1500),
                    client.find_missing_blobs(req),
                )
                .await
                {
                    let missing: HashSet<Vec<u8>> =
                        resp.into_inner().missing.into_iter().map(|d| d.sha256).collect();
                    for spec in &must_present {
                        if missing.contains(spec.sha256.as_slice()) {
                            fail_hard(
                                "cas_final_verify_missing",
                                &format!(
                                    "host={} final FindMissingBlobs lost committed/flushed \
                                     digest={} size={}",
                                    hosts[host_idx].name,
                                    spec.hex(),
                                    spec.size
                                ),
                            );
                        }
                    }
                    metrics.find_missing_ok.fetch_add(1, Ordering::Relaxed);
                }
            }

            // Byte-for-byte GetBlob verification across sample blobs (bounded by remaining budget).
            for &idx in sample_indices.iter().take(12) {
                if Instant::now() >= deadline {
                    break;
                }
                verify_single_get(hosts, oracle, metrics, host_idx, idx, "").await;
            }
        }

        // Verify flushed action results (with durable outputs) on both hosts.
        let flushed_actions: Vec<([u8; 32], Vec<u8>, Vec<Digest>)> = {
            let guard = oracle.lock().unwrap();
            guard
                .actions
                .iter()
                .filter(|a| a.flushed && a.durable_outputs)
                .take(6)
                .map(|a| {
                    let digests = a
                        .output_indices
                        .iter()
                        .map(|&idx| guard.blobs[idx].spec.digest())
                        .collect();
                    (a.action_sha, a.result.clone(), digests)
                })
                .collect()
        };
        for (action_sha, result, digests) in flushed_actions {
            for host_idx in 0..2 {
                if Instant::now() >= deadline {
                    return;
                }
                verify_get_action(
                    hosts, oracle, metrics, host_idx, action_sha, &result, &digests, true,
                )
                .await;
            }
        }
    }
}
