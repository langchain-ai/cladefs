// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! High-throughput in-process concurrent async chaos driver for RewindVM exploration (board 15730).
//!
//! Replaces the serial `/bin/sh` + `cladefsctl` shell-out loop with two subcommands:
//! - `agent`: runs alongside `cladefsd` on each host VM, maintaining a reconnecting persistent
//!   multiplexed gRPC channel to `control.sock` and direct `vms.sock` (`cladefs_wire::CellClient`)
//!   + `ServeMemory` / `F_DISK` connections, serving concurrent JSON-lines TCP connections with
//!   zero subprocess spawning.
//! - `orchestrate`: runs on the `driver` VM, spawning `--workers` concurrent async tasks sharing
//!   an `Arc<Mutex<SharedModel>>` over a small high-contention set of 2–3 shared cells across both
//!   hosts, emitting RewindVM coverage probes, enforcing strict corruption/data-loss/size-regression
//!   invariants via `bucket_cell::buggify::always_fail`, and writing `--model-out` on completion.

#![deny(clippy::undocumented_unsafe_blocks)]
#![recursion_limit = "256"]

// cladefs: musl's default mallocng allocator contends heavily under multi-threaded allocation;
// mimalloc uses lock-free per-thread heaps and detects OS page size at runtime.
#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(all(target_os = "linux", not(madsim)))]
fn main() {
    if let Err(err) = linux_main::run() {
        eprintln!("CHAOS_CLIENT_FATAL: {err:#}");
        std::process::exit(1);
    }
}

#[cfg(not(all(target_os = "linux", not(madsim))))]
fn main() {
    eprintln!("cladefs-chaos-client requires Linux outside madsim");
    std::process::exit(2);
}

#[cfg(all(target_os = "linux", not(madsim)))]
mod linux_main {
    use anyhow::{Context as _, Result, anyhow, bail, ensure};
    use cladefs::cladefsd::control::proto::cladefsd_client::CladefsdClient;
    use cladefs::cladefsd::control::{self, proto};
    use cladefs::extent_requests::protocol as doc4;
    use cladefs::{
        CellClient, CellId, Commit, DaemonConnection, Errno, ExtentId, VolatileSlice,
        VolatileSliceMut, WriteBarriers,
    };
    use cladefs_wire::memory_backend::{self as mem_proto, Entry, FromVmm, GuestRegion, ToVmm};
    use serde_json::{Value, json};
    use std::collections::{HashMap, VecDeque};
    use std::fs::{File, OpenOptions};
    use std::io::{Read as _, Write as _};
    use std::os::fd::{AsFd as _, AsRawFd as _, FromRawFd as _};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::ptr::NonNull;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::{Duration, Instant};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::Mutex;
    use tonic::transport::Channel;
    use tonic::{Code, Status};

    const BLOCK_SIZE: usize = 4096;
    const EXTENT_MAGIC: &[u8; 8] = b"CLCHAO01";
    const FDISK_PAGE_MAGIC: u64 = 0x434C_4348_414F_5331; // "CLCHAOS1"
    const MAX_JSON_LINE_BYTES: usize = 256 * 1024;
    const DEFAULT_CELL_CAPACITY: u64 = 8 * 1024 * 1024;
    const DEFAULT_FDISK_CAPACITY: u64 = 256 * 1024;
    const MAX_FDISK_CAPACITY: u64 = 4 * 1024 * 1024;
    const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_millis(2500);
    const CLADEFSD_LOG_PATH: &str = "/tmp/logs/cladefsd.log";

    // =========================================================================
    // CLI entry point
    // =========================================================================

    pub fn run() -> Result<()> {
        let mut args = std::env::args().skip(1);
        let cmd = args.next().ok_or_else(|| anyhow!(usage()))?;
        let rest: Vec<String> = args.collect();
        match cmd.as_str() {
            "agent" => run_agent(&rest),
            "orchestrate" => run_orchestrate(&rest),
            "vm-session" => run_vm_session(&rest),
            "--help" | "-h" | "help" => {
                println!("{}", usage());
                Ok(())
            }
            other => bail!("unknown subcommand {other:?}\n{}", usage()),
        }
    }

    fn usage() -> &'static str {
        "usage:\n  \
         cladefs-chaos-client agent [--listen ADDR] [--control PATH] [--vms PATH] [--data-root PATH]\n  \
         cladefs-chaos-client orchestrate <host_addr_1> <host_addr_2> [--suite concurrent_control|same_path_crash|discard_resize|multi_vm_density|full_chaos|mixed] [--workers N] [--budget-ms MS] [--model-out PATH]"
    }

    // =========================================================================
    // Shared deterministic PRNG, hashing, payload verification & manifest
    // =========================================================================

    fn splitmix64(mut x: u64) -> u64 {
        x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn fnv1a64(bytes: &[u8]) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h
    }

    fn page_size() -> u64 {
        // SAFETY: `sysconf(_SC_PAGESIZE)` is a read-only libc query with no preconditions.
        let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if ps > 0 { ps as u64 } else { 4096 }
    }

    struct ChaosRng {
        state: u64,
    }

    impl ChaosRng {
        fn from_urandom(salt: u64) -> Self {
            let seed = Self::read_urandom_u64() ^ splitmix64(salt.wrapping_add(1));
            Self { state: if seed == 0 { 0x9e37_79b9_7f4a_7c15 } else { seed } }
        }

        fn read_urandom_u64() -> u64 {
            let mut buf = [0u8; 8];
            if let Ok(mut f) = File::open("/dev/urandom")
                && f.read_exact(&mut buf).is_ok()
            {
                let v = u64::from_le_bytes(buf);
                return if v == 0 { 0x9e37_79b9_7f4a_7c15 } else { v };
            }
            0x517c_c1b7_2722_0a95
        }

        fn remix_urandom(&mut self) {
            self.state ^= Self::read_urandom_u64();
            self.state = splitmix64(self.state);
        }

        fn next_u64(&mut self) -> u64 {
            self.state = splitmix64(self.state);
            self.state
        }

        fn range(&mut self, upper: usize) -> usize {
            if upper <= 1 {
                return 0;
            }
            (self.next_u64() as usize) % upper
        }

        fn chance(&mut self, pct: u64) -> bool {
            (self.next_u64() % 100) < pct
        }
    }

    /// Deterministic verifiable extent payload keyed by `(cell_id, seq, offset, seed)`.
    fn build_extent_payload(cell_id: u64, seq: u64, blocks: u64, seed: u64) -> Vec<u8> {
        let count = usize::try_from(blocks.max(1)).expect("blocks fits usize");
        let mut buf = vec![0u8; count * BLOCK_SIZE];
        for b in 0..count {
            let offset = (b * BLOCK_SIZE) as u64;
            let block = &mut buf[b * BLOCK_SIZE..(b + 1) * BLOCK_SIZE];
            block[0..8].copy_from_slice(EXTENT_MAGIC);
            block[8..16].copy_from_slice(&cell_id.to_le_bytes());
            block[16..24].copy_from_slice(&seq.to_le_bytes());
            block[24..32].copy_from_slice(&offset.to_le_bytes());
            block[32..40].copy_from_slice(&seed.to_le_bytes());
            let mut st = seed
                ^ cell_id.rotate_left(17)
                ^ seq.wrapping_mul(0x9e37_79b9_7f4a_7c15)
                ^ offset.wrapping_mul(0xbf58_476d_1ce4_e5b9);
            for chunk in block[40..4088].chunks_exact_mut(8) {
                st = splitmix64(st);
                chunk.copy_from_slice(&st.to_le_bytes());
            }
            let csum = fnv1a64(&block[0..4088]);
            block[4088..4096].copy_from_slice(&csum.to_le_bytes());
        }
        buf
    }

    fn verify_extent_payload(
        buf: &[u8],
        cell_id: u64,
        seq: u64,
        blocks: u64,
        seed: u64,
    ) -> Result<()> {
        let expected = build_extent_payload(cell_id, seq, blocks, seed);
        ensure!(
            buf.len() == expected.len(),
            "CORRUPT extent ({cell_id}, {seq}) length mismatch: got {} expected {}",
            buf.len(),
            expected.len()
        );
        if buf != expected.as_slice() {
            let pos = buf.iter().zip(expected.iter()).position(|(a, b)| a != b).unwrap_or(0);
            let block_idx = pos / BLOCK_SIZE;
            let b_off = block_idx * BLOCK_SIZE;
            let got_blk = &buf[b_off..b_off + BLOCK_SIZE];
            let exp_blk = &expected[b_off..b_off + BLOCK_SIZE];
            let got_csum = fnv1a64(&got_blk[0..4088]);
            let stored_csum = u64::from_le_bytes(got_blk[4088..4096].try_into().expect("8 bytes"));
            bail!(
                "CORRUPT extent ({cell_id}, {seq}) block={block_idx} byte={pos}: \
                 got={:#04x} exp={:#04x} csum_match={} got_hdr={:02x?} exp_hdr={:02x?}",
                buf[pos],
                expected[pos],
                got_csum == stored_csum,
                &got_blk[0..40],
                &exp_blk[0..40]
            );
        }
        Ok(())
    }

    fn fill_fdisk_page(buf: &mut [u8], cell_id: u64, page_idx: u64, seed: u64) {
        let ps = buf.len();
        assert!(ps >= 40 && ps.is_multiple_of(8));
        buf[0..8].copy_from_slice(&FDISK_PAGE_MAGIC.to_le_bytes());
        buf[8..16].copy_from_slice(&cell_id.to_le_bytes());
        buf[16..24].copy_from_slice(&page_idx.to_le_bytes());
        buf[24..32].copy_from_slice(&seed.to_le_bytes());
        let mut st = FDISK_PAGE_MAGIC
            ^ cell_id.rotate_left(13)
            ^ page_idx.wrapping_mul(0x9e37_79b9_7f4a_7c15)
            ^ seed;
        for chunk in buf[32..ps - 8].chunks_exact_mut(8) {
            st = splitmix64(st);
            chunk.copy_from_slice(&st.to_le_bytes());
        }
        let csum = fnv1a64(&buf[0..ps - 8]);
        buf[ps - 8..ps].copy_from_slice(&csum.to_le_bytes());
    }

    fn verify_fdisk_page(got: &[u8], cell_id: u64, page_idx: u64, seed: u64) -> Result<()> {
        let mut expected = vec![0u8; got.len()];
        fill_fdisk_page(&mut expected, cell_id, page_idx, seed);
        if got != expected.as_slice() {
            let first = got.iter().zip(expected.iter()).position(|(a, b)| a != b).unwrap_or(0);
            bail!(
                "CORRUPT fdisk cell={cell_id} page={page_idx} byte={first}: got={:#04x} exp={:#04x} (seed={seed})",
                got[first],
                expected[first],
            );
        }
        Ok(())
    }

    /// Atomic root manifest tracking committed extent runs across forks and failovers.
    /// Format: `v1|commits=<N>|runs=<start>-<end>:<owner_cell>:<blocks>:<seed>;...`
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct ExtentRun {
        start: u64,
        end: u64,
        owner_cell: u64,
        blocks: u64,
        seed: u64,
    }

    #[derive(Clone, Debug, Default)]
    struct Manifest {
        commits: u64,
        runs: VecDeque<ExtentRun>,
    }

    impl Manifest {
        fn parse(bytes: &[u8], default_owner_cell: u64) -> Result<Self> {
            if bytes.is_empty() {
                return Ok(Self::default());
            }
            let text = std::str::from_utf8(bytes)
                .with_context(|| format!("CORRUPT root is not UTF-8 ({} bytes)", bytes.len()))?;
            let mut parts = text.split('|');
            let ver = parts.next().ok_or_else(|| anyhow!("CORRUPT empty root"))?;
            ensure!(ver == "v1", "CORRUPT unexpected root version {ver:?}");
            let commits_s = parts
                .next()
                .ok_or_else(|| anyhow!("CORRUPT missing commits field in root"))?
                .strip_prefix("commits=")
                .ok_or_else(|| anyhow!("CORRUPT malformed commits prefix in root"))?;
            let commits: u64 =
                commits_s.parse().with_context(|| format!("CORRUPT bad commits {commits_s:?}"))?;
            let runs_s = parts
                .next()
                .ok_or_else(|| anyhow!("CORRUPT missing runs field in root"))?
                .strip_prefix("runs=")
                .ok_or_else(|| anyhow!("CORRUPT malformed runs prefix in root"))?;
            let mut runs = VecDeque::new();
            if !runs_s.is_empty() {
                for item in runs_s.split(';') {
                    let fields: Vec<&str> = item.split(':').collect();
                    ensure!(
                        fields.len() == 3 || fields.len() == 4,
                        "CORRUPT malformed run {item:?} in root"
                    );
                    let (start_s, end_s) = fields[0]
                        .split_once('-')
                        .ok_or_else(|| anyhow!("CORRUPT malformed run range {:?}", fields[0]))?;
                    let start: u64 = start_s.parse()?;
                    let end: u64 = end_s.parse()?;
                    ensure!(start <= end, "CORRUPT inverted run range {start}-{end}");
                    let (owner_cell, blocks, seed) = if fields.len() == 4 {
                        (fields[1].parse()?, fields[2].parse()?, fields[3].parse()?)
                    } else {
                        (default_owner_cell, fields[1].parse()?, fields[2].parse()?)
                    };
                    runs.push_back(ExtentRun { start, end, owner_cell, blocks, seed });
                }
            }
            Ok(Self { commits, runs })
        }

        fn encode(&self) -> String {
            let mut out = format!("v1|commits={}|runs=", self.commits);
            for (idx, r) in self.runs.iter().enumerate() {
                if idx > 0 {
                    out.push(';');
                }
                use std::fmt::Write as _;
                let _ =
                    write!(out, "{}-{}:{}:{}:{}", r.start, r.end, r.owner_cell, r.blocks, r.seed);
            }
            out
        }

        fn append_extent(&mut self, owner_cell: u64, seq: u64, blocks: u64, seed: u64) {
            self.commits += 1;
            if let Some(last) = self.runs.back_mut()
                && last.owner_cell == owner_cell
                && last.end + 1 == seq
                && last.blocks == blocks
                && last.seed == seed
            {
                last.end = seq;
                return;
            }
            self.runs.push_back(ExtentRun { start: seq, end: seq, owner_cell, blocks, seed });
            // Keep encoded root safely under `cladefsd`'s 4096-byte VM wire root limit.
            while self.runs.len() > 64 {
                self.runs.pop_front();
            }
            while self.runs.len() > 1 && self.encode().len() > 3800 {
                self.runs.pop_front();
            }
        }

        fn live_count(&self) -> u64 {
            self.runs.iter().map(|r| r.end - r.start + 1).sum()
        }

        fn pop_oldest(&mut self) -> Option<(u64, u64)> {
            let first = self.runs.front_mut()?;
            let out = (first.owner_cell, first.start);
            if first.start == first.end {
                self.runs.pop_front();
            } else {
                first.start += 1;
            }
            Some(out)
        }

        fn next_own_seq(&self, owner_cell: u64, floor: u64) -> u64 {
            let max_own = self
                .runs
                .iter()
                .filter(|r| r.owner_cell == owner_cell)
                .map(|r| r.end + 1)
                .max()
                .unwrap_or(1);
            floor.max(max_own).max(1)
        }
    }

    // =========================================================================
    // Async JSON-lines TCP framing (uses tokio `net` only — no `io-util` needed)
    // =========================================================================

    async fn tcp_write_all(stream: &TcpStream, mut data: &[u8]) -> std::io::Result<()> {
        while !data.is_empty() {
            stream.writable().await?;
            match stream.try_write(data) {
                Ok(0) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "tcp write returned 0 bytes",
                    ));
                }
                Ok(n) => data = &data[n..],
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    async fn tcp_read_line(
        stream: &TcpStream,
        buf: &mut Vec<u8>,
        max_len: usize,
    ) -> std::io::Result<Option<String>> {
        loop {
            if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                let line_bytes: Vec<u8> = buf.drain(..=pos).collect();
                let line = String::from_utf8(line_bytes).map_err(|e| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, format!("utf8: {e}"))
                })?;
                return Ok(Some(line));
            }
            if buf.len() >= max_len {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "json line exceeded max_len",
                ));
            }
            stream.readable().await?;
            let mut tmp = [0u8; 4096];
            match stream.try_read(&mut tmp) {
                Ok(0) => {
                    if buf.is_empty() {
                        return Ok(None);
                    }
                    let rem = std::mem::take(buf);
                    let line = String::from_utf8(rem).map_err(|e| {
                        std::io::Error::new(std::io::ErrorKind::InvalidData, format!("utf8: {e}"))
                    })?;
                    return Ok(Some(line));
                }
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }

    async fn tcp_write_json(stream: &TcpStream, value: &Value) -> std::io::Result<()> {
        let mut line = serde_json::to_string(value)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        line.push('\n');
        tcp_write_all(stream, line.as_bytes()).await
    }

    // =========================================================================
    // Panic log inspection & strict error classification
    // =========================================================================

    fn find_daemon_panic_line() -> Option<String> {
        // Not there yet (no daemon started), or unreadable for now: none this time; the watchdog
        // reads it again in 150 ms, and the host audit at the end fails on a log it can't read.
        // Read lossily: a byte not UTF-8 (a line torn by a crash) must not hide a panic after it.
        let content = std::fs::read(CLADEFSD_LOG_PATH).ok()?;
        let content = String::from_utf8_lossy(&content);
        for line in content.lines() {
            if line.contains("panicked at")
                || line.contains("BUGGIFY VIOLATION")
                || line.contains("SIGSEGV")
                || line.contains("SIGABRT")
                || line.contains("fatal runtime error")
                || line.contains("assertion failed")
            {
                return Some(line.chars().take(240).collect());
            }
        }
        None
    }

    fn is_fatal_message(msg: &str) -> bool {
        let upper = msg.to_ascii_uppercase();
        upper.contains("CORRUPT")
            || upper.contains("DATA_LOSS")
            || upper.contains("DATA LOSS")
            || upper.contains("PANIC")
            || upper.contains("BUGGIFY VIOLATION")
            || upper.contains("ASSERTION FAILED")
            || upper.contains("INVARIANT")
            || upper.contains("SIZE_REGRESSION")
            || upper.contains("RESIZE_LOST")
            || upper.contains("DISCARD_CORRUPT")
            || upper.contains("SIGSEGV")
            || upper.contains("SIGABRT")
    }

    fn is_fatal_errno(errno: Errno) -> bool {
        matches!(errno, Errno::EBADMSG | Errno::EUCLEAN)
    }

    fn is_transport_status(status: &Status) -> bool {
        if status.code() == Code::Unavailable {
            return true;
        }
        if control::errno(status).is_some() {
            return false;
        }
        let msg = status.message().to_ascii_lowercase();
        msg.contains("transport")
            || msg.contains("broken pipe")
            || msg.contains("connection reset")
            || msg.contains("connection refused")
            || msg.contains("h2 protocol error")
            || msg.contains("eof")
            || msg.contains("closed")
    }

    fn classify_tonic_status(op: &str, status: &Status) -> Value {
        let errno = control::errno(status);
        let errno_name = errno.and_then(Errno::name).unwrap_or("NONE");
        let msg = status.message();
        let fatal = errno.is_some_and(is_fatal_errno)
            || is_fatal_message(msg)
            || (status.code() == Code::Internal && errno.is_none() && !is_transport_status(status));
        if fatal {
            let detail = format!("{op}: code={:?} errno={errno_name} msg={msg}", status.code());
            bucket_cell::buggify::always_fail("internal_invariant", &detail);
            return json!({
                "ok": false,
                "fatal": true,
                "kind": "internal_invariant",
                "code": format!("{:?}", status.code()),
                "errno": errno_name,
                "error": detail,
            });
        }
        json!({
            "ok": false,
            "fatal": false,
            "code": format!("{:?}", status.code()),
            "errno": errno_name,
            "error": format!("{op}: {:?} ({errno_name}): {msg}", status.code()),
        })
    }

    fn classify_errno(op: &str, errno: Errno) -> Value {
        let name = errno.name().unwrap_or("UNKNOWN");
        if is_fatal_errno(errno) {
            let detail = format!("{op}: fatal errno {name} ({})", errno.raw());
            bucket_cell::buggify::always_fail("extent_corrupt", &detail);
            return json!({
                "ok": false,
                "fatal": true,
                "kind": "extent_corrupt",
                "errno": name,
                "error": detail,
            });
        }
        json!({
            "ok": false,
            "fatal": false,
            "errno": name,
            "error": format!("{op}: errno {name}"),
        })
    }

    fn classify_cladefs_error(op: &str, err: &cladefs::Error) -> Value {
        if let Some(errno) = err.errno() {
            if is_fatal_errno(errno) {
                let detail = format!("{op}: {err:#}");
                bucket_cell::buggify::always_fail("extent_corrupt", &detail);
                return json!({
                    "ok": false,
                    "fatal": true,
                    "kind": "extent_corrupt",
                    "errno": errno.name().unwrap_or("UNKNOWN"),
                    "error": detail,
                });
            }
            return json!({
                "ok": false,
                "fatal": false,
                "errno": errno.name().unwrap_or("UNKNOWN"),
                "error": format!("{op}: {err:#}"),
            });
        }
        let msg = format!("{err:#}");
        if is_fatal_message(&msg) {
            let detail = format!("{op}: {msg}");
            bucket_cell::buggify::always_fail("extent_corrupt", &detail);
            return json!({
                "ok": false,
                "fatal": true,
                "kind": "extent_corrupt",
                "error": detail,
            });
        }
        json!({
            "ok": false,
            "fatal": false,
            "error": format!("{op}: {msg}"),
        })
    }

    fn fatal_reply(kind: &str, msg: impl Into<String>) -> Value {
        let msg = msg.into();
        bucket_cell::buggify::always_fail(kind, &msg);
        json!({
            "ok": false,
            "fatal": true,
            "kind": kind,
            "error": msg,
        })
    }

    /// Whether `err`, a read's on a socket with a timeout, is that timeout.
    fn is_timeout(err: &std::io::Error) -> bool {
        matches!(err.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
    }

    /// A task of the client's that panicked: a fatal answer of its own kind, so that the run fails
    /// on the client's bug, never passes over it, and no corruption is claimed.
    fn harness_panic(msg: impl Into<String>) -> Value {
        let msg = msg.into();
        bucket_cell::buggify::always_fail("harness_panic", &msg);
        json!({ "ok": false, "fatal": true, "kind": "harness_panic", "error": msg })
    }

    fn transient_reply(msg: impl Into<String>) -> Value {
        json!({
            "ok": false,
            "fatal": false,
            "error": msg.into(),
        })
    }

    // JSON helpers
    fn req_str<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
        v.get(key).and_then(Value::as_str)
    }

    fn req_u64(v: &Value, key: &str, default: u64) -> u64 {
        v.get(key).and_then(Value::as_u64).unwrap_or(default)
    }

    fn req_opt_u64(v: &Value, key: &str) -> Option<u64> {
        v.get(key).and_then(Value::as_u64)
    }

    fn req_bool(v: &Value, key: &str, default: bool) -> bool {
        v.get(key).and_then(Value::as_bool).unwrap_or(default)
    }

    fn req_opt_bool(v: &Value, key: &str) -> Option<bool> {
        v.get(key).and_then(Value::as_bool)
    }

    fn parse_cell_kind(kind: &str) -> i32 {
        match kind {
            "sqlite" => proto::CellKind::Sqlite as i32,
            "memory" => proto::CellKind::Memory as i32,
            _ => proto::CellKind::Disk as i32,
        }
    }

    // =========================================================================
    // AGENT subcommand
    // =========================================================================

    struct AgentConfig {
        listen: String,
        control_sock: PathBuf,
        vms_sock: PathBuf,
        data_root: PathBuf,
    }

    fn parse_agent_args(args: &[String]) -> Result<AgentConfig> {
        let mut listen = "0.0.0.0:9101".to_owned();
        let mut control_sock = PathBuf::from("/run/cladefsd/control.sock");
        let mut vms_sock = PathBuf::from("/run/cladefsd/vms.sock");
        let mut data_root = PathBuf::from("/data");
        let mut i = 0;
        while i < args.len() {
            let arg = args[i].as_str();
            if let Some(val) = arg.strip_prefix("--listen=") {
                listen = val.to_owned();
                i += 1;
            } else if arg == "--listen" {
                listen = args.get(i + 1).context("--listen requires ADDR")?.clone();
                i += 2;
            } else if let Some(val) = arg.strip_prefix("--control=") {
                control_sock = PathBuf::from(val);
                i += 1;
            } else if arg == "--control" {
                control_sock = PathBuf::from(args.get(i + 1).context("--control requires PATH")?);
                i += 2;
            } else if let Some(val) = arg.strip_prefix("--vms=") {
                vms_sock = PathBuf::from(val);
                i += 1;
            } else if arg == "--vms" {
                vms_sock = PathBuf::from(args.get(i + 1).context("--vms requires PATH")?);
                i += 2;
            } else if let Some(val) = arg.strip_prefix("--data-root=") {
                data_root = PathBuf::from(val);
                i += 1;
            } else if arg == "--data-root" {
                data_root = PathBuf::from(args.get(i + 1).context("--data-root requires PATH")?);
                i += 2;
            } else {
                bail!("unexpected agent argument {arg:?}\n{}", usage());
            }
        }
        Ok(AgentConfig { listen, control_sock, vms_sock, data_root })
    }

    fn detect_home_bucket() -> String {
        // Unset (or not unicode): the default bucket.
        std::env::var("CLADEFSD_BUCKET")
            .ok()
            .and_then(|raw| {
                let trimmed = raw.trim();
                let without_scheme = trimmed
                    .strip_prefix("s3://")
                    .or_else(|| trimmed.strip_prefix("S3://"))
                    .unwrap_or(trimmed);
                let bucket = without_scheme.split('/').next().unwrap_or("").trim();
                if bucket.is_empty() { None } else { Some(bucket.to_owned()) }
            })
            .unwrap_or_else(|| "cladefs".to_owned())
    }

    struct AgentState {
        control_sock: PathBuf,
        vms_sock: PathBuf,
        _data_root: PathBuf,
        home_bucket: String,
        fast_wal_enabled: bool,
        control_client: Mutex<Option<CladefsdClient<Channel>>>,
        open_cells: Mutex<HashMap<(u64, u64), Arc<CellClient>>>,
        cell_io_locks: Mutex<HashMap<(u64, u64), Arc<Mutex<()>>>>,
        seeded_eager_cells: Mutex<[Option<(u64, u64, u64)>; 2]>,
        panic_line: Mutex<Option<String>>,
        tmp_seq: AtomicU64,
    }

    impl AgentState {
        fn new(cfg: &AgentConfig) -> Self {
            // Unset (or not unicode): no fast WAL.
            let fast_wal_enabled = std::env::var("CLADEFSD_FAST_WAL_BUCKET")
                .ok()
                .is_some_and(|v| !v.trim().is_empty());
            Self {
                control_sock: cfg.control_sock.clone(),
                vms_sock: cfg.vms_sock.clone(),
                _data_root: cfg.data_root.clone(),
                home_bucket: detect_home_bucket(),
                fast_wal_enabled,
                control_client: Mutex::new(None),
                open_cells: Mutex::new(HashMap::new()),
                cell_io_locks: Mutex::new(HashMap::new()),
                seeded_eager_cells: Mutex::new([None, None]),
                panic_line: Mutex::new(None),
                tmp_seq: AtomicU64::new(1),
            }
        }

        async fn check_panic(&self) -> Option<String> {
            if let Some(line) = self.panic_line.lock().await.clone() {
                return Some(line);
            }
            if let Some(line) = find_daemon_panic_line() {
                bucket_cell::buggify::always_fail("cladefsd_panic", &line);
                *self.panic_line.lock().await = Some(line.clone());
                return Some(line);
            }
            None
        }

        async fn control_client(&self) -> Result<CladefsdClient<Channel>, String> {
            if let Some(c) = self.control_client.lock().await.clone() {
                return Ok(c);
            }
            let connected = tokio::time::timeout(
                Duration::from_millis(600),
                control::connect(&self.control_sock),
            )
            .await
            .map_err(|_| format!("timeout connecting to {}", self.control_sock.display()))?
            .map_err(|e| format!("connecting to {}: {e}", self.control_sock.display()))?;
            let mut guard = self.control_client.lock().await;
            *guard = Some(connected.clone());
            Ok(connected)
        }

        async fn invalidate_control(&self) {
            *self.control_client.lock().await = None;
        }

        async fn cell_io_lock(&self, key: (u64, u64)) -> Arc<Mutex<()>> {
            let mut map = self.cell_io_locks.lock().await;
            Arc::clone(map.entry(key).or_insert_with(|| Arc::new(Mutex::new(()))))
        }

        async fn take_open_cell(&self, key: (u64, u64)) -> Option<Arc<CellClient>> {
            self.open_cells.lock().await.remove(&key)
        }

        async fn get_or_open_cell(
            &self,
            tenant: u64,
            cell: u64,
            keep_open: bool,
        ) -> Result<Arc<CellClient>, Value> {
            let key = (tenant, cell);
            {
                let mut guard = self.open_cells.lock().await;
                if let Some(existing) = guard.get(&key) {
                    if !existing.daemon_lost() {
                        return Ok(Arc::clone(existing));
                    }
                    guard.remove(&key);
                }
            }
            let vms_sock = self.vms_sock.clone();
            let cid = CellId { tenant, id: cell };
            let opened = tokio::task::spawn_blocking(move || {
                DaemonConnection::connect(&vms_sock)?.open_cell(cid)
            })
            .await
            .map_err(|e| transient_reply(format!("open_cell join: {e}")))?
            .map_err(|e| classify_cladefs_error("open_cell", &e))?;
            let arc = Arc::new(opened);
            if keep_open {
                let mut guard = self.open_cells.lock().await;
                guard.insert(key, Arc::clone(&arc));
            }
            Ok(arc)
        }

        async fn evict_if_lost(&self, key: (u64, u64), client: &Arc<CellClient>) {
            if client.daemon_lost() {
                let mut guard = self.open_cells.lock().await;
                if guard.get(&key).is_some_and(|c| Arc::ptr_eq(c, client)) {
                    guard.remove(&key);
                }
            }
        }

        async fn close_cell_now(&self, key: (u64, u64)) -> bool {
            if let Some(client) = self.take_open_cell(key).await {
                // A panic in its drop was printed by the hook; closed either way.
                let _ = tokio::task::spawn_blocking(move || drop(client)).await;
                true
            } else {
                false
            }
        }

        async fn close_all_cells(&self) -> usize {
            let drained: Vec<Arc<CellClient>> = {
                let mut open = self.open_cells.lock().await;
                open.drain().map(|(_, c)| c).collect()
            };
            let count = drained.len();
            if count > 0 {
                // A panic in its drop was printed by the hook; closed either way.
                let _ = tokio::task::spawn_blocking(move || drop(drained)).await;
            }
            count
        }
    }

    fn run_agent(args: &[String]) -> Result<()> {
        let cfg = parse_agent_args(args)?;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .context("building agent tokio runtime")?;
        rt.block_on(agent_main(cfg))
    }

    async fn agent_main(cfg: AgentConfig) -> Result<()> {
        let state = Arc::new(AgentState::new(&cfg));

        // Background daemon panic watchdog so crashes fail immediately even during partitions.
        let watchdog = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                if let Some(line) = find_daemon_panic_line() {
                    bucket_cell::buggify::always_fail("cladefsd_panic", &line);
                    *watchdog.panic_line.lock().await = Some(line.clone());
                    eprintln!("CHAOS_AGENT_PANIC_DETECTED: {line}");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
        });

        let listener = TcpListener::bind(&cfg.listen)
            .await
            .with_context(|| format!("binding chaos agent on {}", cfg.listen))?;
        println!(
            "CHAOS_CLIENT_AGENT_READY listen={} control={} vms={}",
            cfg.listen,
            cfg.control_sock.display(),
            cfg.vms_sock.display()
        );
        // No one reads stdout: the agent serves all the same.
        let _ = std::io::stdout().flush();

        loop {
            let (stream, _peer) = match listener.accept().await {
                Ok(pair) => pair,
                // An accept failed (descriptors out, for now): tried again shortly.
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
            };
            // Latency only: a connection without it still serves.
            let _ = stream.set_nodelay(true);
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                handle_agent_connection(st, stream).await;
            });
        }
    }

    async fn handle_agent_connection(state: Arc<AgentState>, stream: TcpStream) {
        let mut buf = Vec::with_capacity(4096);
        loop {
            let line = match tcp_read_line(&stream, &mut buf, MAX_JSON_LINE_BYTES).await {
                Ok(Some(line)) => line,
                // The connection closed or broken: its orchestrator reconnects.
                Ok(None) | Err(_) => return,
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let reply = match serde_json::from_str::<Value>(trimmed) {
                Ok(req) => dispatch_agent_op(&state, &req).await,
                Err(e) => transient_reply(format!("bad json request: {e}")),
            };
            if tcp_write_json(&stream, &reply).await.is_err() {
                return;
            }
        }
    }

    async fn dispatch_agent_op(state: &Arc<AgentState>, req: &Value) -> Value {
        let Some(op) = req_str(req, "op") else {
            return transient_reply("missing op field");
        };
        if let Some(panic_line) = state.check_panic().await {
            return json!({
                "ok": false,
                "fatal": true,
                "kind": "cladefsd_panic",
                "status": "panic",
                "error": panic_line,
            });
        }
        match op {
            "Health" => op_health(state).await,
            "CreateCell" => op_create_cell(state, req).await,
            "OpenCell" => op_open_cell(state, req).await,
            "AttachCell" => op_attach_cell(state, req).await,
            "CloseCell" => op_close_cell(state, req).await,
            "CloseAllCells" => {
                let closed = state.close_all_cells().await;
                json!({ "ok": true, "closed": closed })
            }
            "DeleteCell" => op_delete_cell(state, req).await,
            "ForkCell" => op_fork_cell(state, req).await,
            "MakeVersion" => op_make_version(state, req).await,
            "CommitExtents" => op_commit_extents(state, req).await,
            "VerifyExtents" => op_verify_extents(state, req).await,
            "UploadCell" => op_upload_cell(state, req).await,
            "SyncCell" => op_sync_cell(state, req).await,
            "StatCell" => op_stat_cell(state, req).await,
            "WarmVersion" => op_warm_version(state, req).await,
            "ShrinkMemory" => op_shrink_memory(state, req).await,
            "PlaceCell" => op_place_cell(state, req).await,
            "PromoteCell" => op_promote_cell(state, req).await,
            "MigrateCell" => op_migrate_cell(state, req).await,
            "ResizeCell" => op_resize_cell(state, req).await,
            "BlockDiscardAndResize" => op_block_discard_and_resize(state, req).await,
            "MultiVmBurst" => op_multi_vm_burst(state, req).await,
            "CancelMidRpc" => op_cancel_mid_rpc(state, req).await,
            "SetDiskGovernance" => op_set_disk_governance(state, req).await,
            "StreamAbuse" => op_stream_abuse(state, req).await,
            other => transient_reply(format!("unknown op {other:?}")),
        }
    }

    async fn op_health(state: &AgentState) -> Value {
        if !state.vms_sock.exists() || !state.control_sock.exists() {
            return json!({ "ok": false, "fatal": false, "status": "starting" });
        }
        let mut client = match state.control_client().await {
            Ok(c) => c,
            Err(e) => {
                return json!({ "ok": false, "fatal": false, "status": "starting", "error": e });
            }
        };
        match tokio::time::timeout(
            Duration::from_millis(500),
            client.get_counters(proto::GetCountersRequest {}),
        )
        .await
        {
            Ok(Ok(_)) => json!({ "ok": true, "status": "ok", "bucket": state.home_bucket }),
            Ok(Err(status)) => {
                if is_transport_status(&status) {
                    state.invalidate_control().await;
                }
                let mut v = classify_tonic_status("Health", &status);
                if v.get("fatal").and_then(Value::as_bool) != Some(true) {
                    v["status"] = json!("starting");
                }
                v
            }
            // Timed out: answered as starting, the control channel remade.
            Err(_) => {
                state.invalidate_control().await;
                json!({ "ok": false, "fatal": false, "status": "starting", "error": "health timeout" })
            }
        }
    }

    async fn op_create_cell(state: &AgentState, req: &Value) -> Value {
        let capacity = req_u64(req, "capacity", DEFAULT_CELL_CAPACITY);
        let tenant = req_u64(req, "tenant", 0);
        let cell = req_u64(req, "cell", 0);
        let kind_str = req_str(req, "kind").unwrap_or("disk");
        let ephemeral = req_bool(req, "ephemeral", false);
        let token = req_opt_u64(req, "token");
        let fast_wal = req_opt_bool(req, "fast_wal")
            .or_else(|| (!ephemeral && state.fast_wal_enabled).then_some(true));
        let via_vms = req_bool(req, "via_vms", false) && !(fast_wal == Some(true) && !ephemeral);

        if via_vms && cell == 0 {
            let vms_sock = state.vms_sock.clone();
            let opened = tokio::task::spawn_blocking(move || {
                let conn = DaemonConnection::connect(&vms_sock)?;
                if ephemeral {
                    let target = CellId { tenant, id: 0 }.to_string();
                    conn.open_disk_ephemeral(Path::new(&target), capacity)
                } else {
                    conn.create_disk_cell(tenant, capacity)
                }
            })
            .await;
            return match opened {
                Ok(Ok(client)) => {
                    let cid = CellId { tenant: client.tenant(), id: client.cell() };
                    let cap = client.capacity();
                    let keep_open = req_bool(req, "keep_open", false);
                    if keep_open {
                        state
                            .open_cells
                            .lock()
                            .await
                            .insert((cid.tenant, cid.id), Arc::new(client));
                    } else {
                        // A panic in its drop was printed by the hook; closed either way.
                        let _ = tokio::task::spawn_blocking(move || drop(client)).await;
                    }
                    json!({
                        "ok": true,
                        "tenant": cid.tenant,
                        "cell": cid.id,
                        "cell_str": cid.to_string(),
                        "capacity": cap,
                        "bucket": state.home_bucket,
                    })
                }
                Ok(Err(err)) => classify_cladefs_error("CreateCell(vms)", &err),
                Err(e) => transient_reply(format!("CreateCell(vms) join: {e}")),
            };
        }

        let mut client = match state.control_client().await {
            Ok(c) => c,
            Err(e) => return transient_reply(e),
        };
        let grpc_req = proto::CreateCellRequest {
            capacity,
            token: if ephemeral { None } else { token },
            tenant,
            cell,
            kind: parse_cell_kind(kind_str),
            fsync: if !ephemeral && fast_wal == Some(true) {
                proto::FsyncLevel::FastWal as i32
            } else {
                proto::FsyncLevel::Ordered as i32
            },
            upload_interval_ms: None,
            fast_wal: if ephemeral { None } else { fast_wal },
            ephemeral,
        };
        match tokio::time::timeout(DEFAULT_RPC_TIMEOUT, client.create_cell(grpc_req)).await {
            Ok(Ok(resp)) => {
                let r = resp.into_inner();
                let cid = CellId { tenant: r.tenant, id: r.cell };
                json!({
                    "ok": true,
                    "tenant": r.tenant,
                    "cell": r.cell,
                    "cell_str": cid.to_string(),
                    "capacity": capacity,
                    "bucket": state.home_bucket,
                })
            }
            Ok(Err(status)) => {
                if is_transport_status(&status) {
                    state.invalidate_control().await;
                }
                classify_tonic_status("CreateCell", &status)
            }
            // Timed out: answered as a transient failure, naming the call.
            Err(_) => {
                state.invalidate_control().await;
                transient_reply("CreateCell timeout")
            }
        }
    }

    async fn op_open_cell(state: &AgentState, req: &Value) -> Value {
        let tenant = req_u64(req, "tenant", 0);
        let cell = req_u64(req, "cell", 0);
        if cell == 0 {
            return transient_reply("OpenCell requires non-zero cell");
        }
        let force_reopen = req_bool(req, "force_reopen", false);
        let race_duplicate = req_bool(req, "race_duplicate", false);
        let key = (tenant, cell);

        if force_reopen {
            // Whether it was open: closed now either way; no error.
            let _ = state.close_cell_now(key).await;
        }
        if race_duplicate {
            let vms_sock = state.vms_sock.clone();
            let cid = CellId { tenant, id: cell };
            let opened = tokio::task::spawn_blocking(move || {
                DaemonConnection::connect(&vms_sock)?.open_cell(cid)
            })
            .await;
            return match opened {
                Ok(Ok(c)) => {
                    let cap = c.capacity();
                    let eph = c.is_ephemeral();
                    state.open_cells.lock().await.insert(key, Arc::new(c));
                    json!({ "ok": true, "tenant": tenant, "cell": cell, "capacity": cap, "ephemeral": eph })
                }
                Ok(Err(err)) => classify_cladefs_error("OpenCell(race)", &err),
                Err(e) => transient_reply(format!("OpenCell(race) join: {e}")),
            };
        }

        match state.get_or_open_cell(tenant, cell, true).await {
            Ok(c) => json!({
                "ok": true,
                "tenant": c.tenant(),
                "cell": c.cell(),
                "capacity": c.capacity(),
                "ephemeral": c.is_ephemeral(),
            }),
            Err(v) => v,
        }
    }

    async fn op_attach_cell(state: &AgentState, req: &Value) -> Value {
        let tenant = req_u64(req, "tenant", 0);
        let cell = req_u64(req, "cell", 0);
        if cell == 0 {
            return transient_reply("AttachCell requires non-zero cell");
        }
        let capacity = req_u64(req, "capacity", DEFAULT_CELL_CAPACITY);
        let token = req_opt_u64(req, "token");
        let kind_str = req_str(req, "kind").unwrap_or("disk");
        let drop_first = req_bool(req, "drop_first", false);
        let place_after = req_bool(req, "place_after", false);

        if drop_first {
            // Whether it was open: closed now either way; no error.
            let _ = state.close_cell_now((tenant, cell)).await;
            if let Ok(mut c) = state.control_client().await {
                // Chaos, best effort: dropped or not, the next step tracks either.
                let _ = tokio::time::timeout(
                    Duration::from_millis(1200),
                    c.drop_cell(proto::DropCellRequest { tenant, cell }),
                )
                .await;
            }
        }

        let mut client = match state.control_client().await {
            Ok(c) => c,
            Err(e) => return transient_reply(e),
        };
        let grpc_req = proto::CreateCellRequest {
            capacity,
            token,
            tenant,
            cell,
            kind: parse_cell_kind(kind_str),
            fsync: if state.fast_wal_enabled {
                proto::FsyncLevel::FastWal as i32
            } else {
                proto::FsyncLevel::Ordered as i32
            },
            upload_interval_ms: None,
            fast_wal: state.fast_wal_enabled.then_some(true),
            ephemeral: false,
        };
        match tokio::time::timeout(DEFAULT_RPC_TIMEOUT, client.create_cell(grpc_req)).await {
            Ok(Ok(resp)) => {
                let r = resp.into_inner();
                if place_after && let Some(tok) = token {
                    // Chaos, best effort: placed or not, the next step tracks either.
                    let _ = tokio::time::timeout(
                        Duration::from_millis(1200),
                        client.place_cell(proto::PlaceCellRequest {
                            tenant: r.tenant,
                            cell: r.cell,
                            token: tok,
                        }),
                    )
                    .await;
                }
                json!({ "ok": true, "tenant": r.tenant, "cell": r.cell })
            }
            Ok(Err(status)) => {
                if is_transport_status(&status) {
                    state.invalidate_control().await;
                }
                classify_tonic_status("AttachCell", &status)
            }
            // Timed out: answered as a transient failure, naming the call.
            Err(_) => {
                state.invalidate_control().await;
                transient_reply("AttachCell timeout")
            }
        }
    }

    async fn op_close_cell(state: &AgentState, req: &Value) -> Value {
        let tenant = req_u64(req, "tenant", 0);
        let cell = req_u64(req, "cell", 0);
        let drop_local = req_bool(req, "drop_local", false);
        let was_open = state.close_cell_now((tenant, cell)).await;
        if drop_local && cell != 0 {
            let mut client = match state.control_client().await {
                Ok(c) => c,
                Err(e) => return transient_reply(e),
            };
            match tokio::time::timeout(
                DEFAULT_RPC_TIMEOUT,
                client.drop_cell(proto::DropCellRequest { tenant, cell }),
            )
            .await
            {
                Ok(Ok(_)) => return json!({ "ok": true, "was_open": was_open, "dropped": true }),
                Ok(Err(status)) => {
                    if is_transport_status(&status) {
                        state.invalidate_control().await;
                    }
                    return classify_tonic_status("DropCell", &status);
                }
                // Timed out: answered as a transient failure, naming the call.
                Err(_) => {
                    state.invalidate_control().await;
                    return transient_reply("DropCell timeout");
                }
            }
        }
        json!({ "ok": true, "was_open": was_open, "dropped": false })
    }

    async fn op_delete_cell(state: &AgentState, req: &Value) -> Value {
        let tenant = req_u64(req, "tenant", 0);
        let cell = req_u64(req, "cell", 0);
        if cell == 0 {
            return transient_reply("DeleteCell requires non-zero cell");
        }
        let close_first = req_bool(req, "close_first", true);
        let drop_only = req_bool(req, "drop_only", false);
        if close_first {
            // Whether it was open: closed now either way; no error.
            let _ = state.close_cell_now((tenant, cell)).await;
        }
        let mut client = match state.control_client().await {
            Ok(c) => c,
            Err(e) => return transient_reply(e),
        };
        let res = if drop_only {
            tokio::time::timeout(
                DEFAULT_RPC_TIMEOUT,
                client.drop_cell(proto::DropCellRequest { tenant, cell }),
            )
            .await
            .map(|r| r.map(|_| ()))
        } else {
            tokio::time::timeout(
                DEFAULT_RPC_TIMEOUT,
                client.delete_cell(proto::DeleteCellRequest { tenant, cell }),
            )
            .await
            .map(|r| r.map(|_| ()))
        };
        match res {
            Ok(Ok(())) => json!({ "ok": true, "drop_only": drop_only }),
            Ok(Err(status)) => {
                if is_transport_status(&status) {
                    state.invalidate_control().await;
                }
                classify_tonic_status(if drop_only { "DropCell" } else { "DeleteCell" }, &status)
            }
            // Timed out: answered as a transient failure, naming the call.
            Err(_) => {
                state.invalidate_control().await;
                transient_reply("DeleteCell timeout")
            }
        }
    }

    async fn op_fork_cell(state: &AgentState, req: &Value) -> Value {
        let tenant = req_u64(req, "tenant", 0);
        let cell = req_u64(req, "cell", 0);
        if cell == 0 {
            return transient_reply("ForkCell requires non-zero cell");
        }
        let version = req_u64(req, "version", 0);
        let ephemeral = req_bool(req, "ephemeral", false) && version != 0;
        let warm = req_opt_bool(req, "warm");
        let target_tenant = req_opt_u64(req, "target_tenant");
        let mut client = match state.control_client().await {
            Ok(c) => c,
            Err(e) => return transient_reply(e),
        };
        #[allow(deprecated)]
        let grpc_req = proto::ForkCellRequest {
            version,
            tenant,
            cell,
            ephemeral,
            target_tenant,
            persistent: Some(!ephemeral),
            warm,
            token: None,
            capacity: None,
            fast_wal: None,
            fsync: 0,
        };
        match tokio::time::timeout(DEFAULT_RPC_TIMEOUT, client.fork_cell(grpc_req)).await {
            Ok(Ok(resp)) => {
                let r = resp.into_inner();
                let cid = CellId { tenant: r.tenant, id: r.cell };
                json!({
                    "ok": true,
                    "tenant": r.tenant,
                    "cell": r.cell,
                    "cell_str": cid.to_string(),
                    "ephemeral": ephemeral,
                    "bucket": state.home_bucket,
                })
            }
            Ok(Err(status)) => {
                if is_transport_status(&status) {
                    state.invalidate_control().await;
                }
                classify_tonic_status("ForkCell", &status)
            }
            // Timed out: answered as a transient failure, naming the call.
            Err(_) => {
                state.invalidate_control().await;
                transient_reply("ForkCell timeout")
            }
        }
    }

    async fn op_make_version(state: &AgentState, req: &Value) -> Value {
        let tenant = req_u64(req, "tenant", 0);
        let cell = req_u64(req, "cell", 0);
        let keep_last = req_u64(req, "keep_last", 8).min(u32::MAX as u64) as u32;
        if cell == 0 {
            return transient_reply("MakeVersion requires non-zero cell");
        }
        let mut client = match state.control_client().await {
            Ok(c) => c,
            Err(e) => return transient_reply(e),
        };
        let grpc_req = proto::MakeVersionRequest { keep_last, tenant, cell };
        match tokio::time::timeout(DEFAULT_RPC_TIMEOUT, client.make_version(grpc_req)).await {
            Ok(Ok(resp)) => {
                let v = resp.into_inner().version;
                json!({ "ok": true, "version": v, "version_hex": format!("{v:x}") })
            }
            Ok(Err(status)) => {
                if is_transport_status(&status) {
                    state.invalidate_control().await;
                }
                classify_tonic_status("MakeVersion", &status)
            }
            // Timed out: answered as a transient failure, naming the call.
            Err(_) => {
                state.invalidate_control().await;
                transient_reply("MakeVersion timeout")
            }
        }
    }

    async fn op_commit_extents(state: &AgentState, req: &Value) -> Value {
        let tenant = req_u64(req, "tenant", 0);
        let cell = req_u64(req, "cell", 0);
        if cell == 0 {
            return transient_reply("CommitExtents requires non-zero cell");
        }
        let count = req_u64(req, "count", 2).clamp(1, 16);
        let blocks = req_u64(req, "blocks", 2).clamp(1, 8);
        let seed = req_u64(req, "seed", 1);
        let uploaded = req_bool(req, "uploaded", true);
        let free_old = req_bool(req, "free_old", false);
        let keep_open = req_bool(req, "keep_open", true);

        let key = (tenant, cell);
        let io_lock = state.cell_io_lock(key).await;
        let _guard = io_lock.lock().await;

        let client = match state.get_or_open_cell(tenant, cell, keep_open).await {
            Ok(c) => c,
            Err(v) => return v,
        };
        let info = match tokio::time::timeout(DEFAULT_RPC_TIMEOUT, client.info_async()).await {
            Ok(Ok(info)) => info,
            Ok(Err(errno)) => {
                state.evict_if_lost(key, &client).await;
                return classify_errno("CommitExtents.info", errno);
            }
            // Timed out: answered as a transient failure, naming the call.
            Err(_) => {
                state.evict_if_lost(key, &client).await;
                return transient_reply("CommitExtents.info timeout");
            }
        };
        let root_bytes = match tokio::time::timeout(DEFAULT_RPC_TIMEOUT, client.root_async()).await
        {
            Ok(Ok(root)) => root,
            Ok(Err(errno)) => {
                state.evict_if_lost(key, &client).await;
                return classify_errno("CommitExtents.root", errno);
            }
            // Timed out: answered as a transient failure, naming the call.
            Err(_) => {
                state.evict_if_lost(key, &client).await;
                return transient_reply("CommitExtents.root timeout");
            }
        };
        let mut manifest = match Manifest::parse(&root_bytes, client.cell()) {
            Ok(m) => m,
            Err(e) => return fatal_reply("extent_corrupt", format!("CommitExtents root: {e:#}")),
        };
        let mut next_seq =
            manifest.next_own_seq(client.cell(), info.next_sequence.max(info.sequence_floor));
        let mut last_seq = next_seq;
        let mut last_hash = 0u64;
        let mut committed_now = 0u64;

        for i in 0..count {
            let seq = next_seq;
            next_seq += 1;
            let payload = build_extent_payload(client.cell(), seq, blocks, seed);
            let h = fnv1a64(&payload);
            let write_res = tokio::time::timeout(
                DEFAULT_RPC_TIMEOUT,
                client.write_with_barriers_async(
                    ExtentId { cell: client.cell(), sequence: seq },
                    0,
                    &[VolatileSlice::from(payload.as_slice())],
                    WriteBarriers::default(),
                ),
            )
            .await;
            match write_res {
                Ok(Ok(())) => {}
                Ok(Err(errno)) => {
                    state.evict_if_lost(key, &client).await;
                    if committed_now > 0 {
                        return json!({
                            "ok": true,
                            "partial": true,
                            "commits": manifest.commits,
                            "committed_now": committed_now,
                            "last_seq": last_seq,
                            "hash": format!("{last_hash:016x}"),
                            "capacity": info.capacity,
                            "used": info.used,
                            "uploaded": false,
                        });
                    }
                    return classify_errno("CommitExtents.write", errno);
                }
                // Timed out: answered as a transient failure, naming the call.
                Err(_) => {
                    state.evict_if_lost(key, &client).await;
                    return transient_reply("CommitExtents.write timeout");
                }
            }

            let mut next_manifest = manifest.clone();
            let to_free = if free_old && next_manifest.live_count() > 24 {
                next_manifest.pop_oldest()
            } else {
                None
            };
            next_manifest.append_extent(client.cell(), seq, blocks, seed);
            let encoded = next_manifest.encode();
            let commit_mode = if uploaded && (i + 1 == count || count == 1) {
                Commit::Uploaded
            } else {
                Commit::Ordered
            };
            let commit_res = tokio::time::timeout(
                DEFAULT_RPC_TIMEOUT,
                client.commit_async(Some(encoded.as_bytes()), commit_mode),
            )
            .await;
            match commit_res {
                Ok(Ok(())) => {
                    // Free the retired extent only AFTER the new root stops referencing it;
                    // `LocalCell::free` removes the extent from uncommitted in-memory state
                    // immediately, so freeing before a failed `commit` would leave the old root
                    // pointing at an already-freed extent on the same open handle.
                    if let Some((old_owner, old_seq)) = to_free {
                        // Freed or not: the old extent is the cell's to collect either way.
                        let _ = tokio::time::timeout(
                            Duration::from_millis(800),
                            client.free_async(ExtentId { cell: old_owner, sequence: old_seq }),
                        )
                        .await;
                    }
                    manifest = next_manifest;
                    last_seq = seq;
                    last_hash = h;
                    committed_now += 1;
                }
                Ok(Err(errno)) => {
                    state.evict_if_lost(key, &client).await;
                    if committed_now > 0 {
                        return json!({
                            "ok": true,
                            "partial": true,
                            "commits": manifest.commits,
                            "committed_now": committed_now,
                            "last_seq": last_seq,
                            "hash": format!("{last_hash:016x}"),
                            "capacity": info.capacity,
                            "used": info.used,
                            "uploaded": false,
                        });
                    }
                    return classify_errno("CommitExtents.commit", errno);
                }
                // Timed out: answered as a transient failure, naming the call.
                Err(_) => {
                    state.evict_if_lost(key, &client).await;
                    return transient_reply("CommitExtents.commit timeout");
                }
            }
        }

        if !keep_open {
            drop(client);
        }
        json!({
            "ok": true,
            "commits": manifest.commits,
            "committed_now": committed_now,
            "last_seq": last_seq,
            "hash": format!("{last_hash:016x}"),
            "capacity": info.capacity,
            "used": info.used,
            "uploaded": uploaded,
        })
    }

    async fn op_verify_extents(state: &AgentState, req: &Value) -> Value {
        let tenant = req_u64(req, "tenant", 0);
        let cell = req_u64(req, "cell", 0);
        if cell == 0 {
            return transient_reply("VerifyExtents requires non-zero cell");
        }
        let expected_min_commits = req_u64(req, "expected_min_commits", 0);
        let expected_min_size = req_u64(req, "expected_min_size", 0);
        let strict_min = req_bool(req, "strict_min", false);
        let max_extents = req_u64(req, "max_extents", 24).clamp(1, 256) as usize;
        let keep_open = req_bool(req, "keep_open", true);

        let key = (tenant, cell);
        let io_lock = state.cell_io_lock(key).await;
        let _guard = io_lock.lock().await;

        let client = match state.get_or_open_cell(tenant, cell, keep_open).await {
            Ok(c) => c,
            Err(v) => return v,
        };
        let info = match tokio::time::timeout(DEFAULT_RPC_TIMEOUT, client.info_async()).await {
            Ok(Ok(info)) => info,
            Ok(Err(errno)) => {
                state.evict_if_lost(key, &client).await;
                return classify_errno("VerifyExtents.info", errno);
            }
            // Timed out: answered as a transient failure, naming the call.
            Err(_) => {
                state.evict_if_lost(key, &client).await;
                return transient_reply("VerifyExtents.info timeout");
            }
        };
        if strict_min && info.capacity < expected_min_size {
            return fatal_reply(
                "size_regression",
                format!(
                    "DATA_LOSS size regression on cell {tenant}/{cell}: got {} < expected_min_size {}",
                    info.capacity, expected_min_size
                ),
            );
        }
        let root_bytes = match tokio::time::timeout(DEFAULT_RPC_TIMEOUT, client.root_async()).await
        {
            Ok(Ok(root)) => root,
            Ok(Err(errno)) => {
                state.evict_if_lost(key, &client).await;
                return classify_errno("VerifyExtents.root", errno);
            }
            // Timed out: answered as a transient failure, naming the call.
            Err(_) => {
                state.evict_if_lost(key, &client).await;
                return transient_reply("VerifyExtents.root timeout");
            }
        };
        let manifest = match Manifest::parse(&root_bytes, client.cell()) {
            Ok(m) => m,
            Err(e) => {
                return fatal_reply(
                    "extent_corrupt",
                    format!("VerifyExtents root {tenant}/{cell}: {e:#}"),
                );
            }
        };
        if strict_min && manifest.commits < expected_min_commits {
            return fatal_reply(
                "data_loss",
                format!(
                    "DATA_LOSS commit regression on cell {tenant}/{cell}: got {} < expected_min_commits {}",
                    manifest.commits, expected_min_commits
                ),
            );
        }

        // Gather up to `max_extents` committed extents (prioritizing newest + oldest).
        let mut to_check: Vec<(u64, u64, u64, u64)> = Vec::new();
        for run in manifest.runs.iter().rev() {
            let mut seq = run.end;
            loop {
                to_check.push((run.owner_cell, seq, run.blocks, run.seed));
                if to_check.len() >= max_extents || seq == run.start {
                    break;
                }
                seq -= 1;
            }
            if to_check.len() >= max_extents {
                break;
            }
        }
        if let Some(first) = manifest.runs.front() {
            let entry = (first.owner_cell, first.start, first.blocks, first.seed);
            if !to_check.contains(&entry) {
                to_check.push(entry);
            }
        }

        let mut verified = 0u64;
        for (owner_cell, seq, blocks, seed) in to_check {
            let len = usize::try_from(blocks.max(1)).expect("blocks fits usize") * BLOCK_SIZE;
            let mut buf = vec![0u8; len];
            let read_res = {
                let mut slices = [VolatileSliceMut::from(buf.as_mut_slice())];
                tokio::time::timeout(
                    DEFAULT_RPC_TIMEOUT,
                    client.read_async(ExtentId { cell: owner_cell, sequence: seq }, 0, &mut slices),
                )
                .await
            };
            match read_res {
                Ok(Ok(())) => {
                    if let Err(err) = verify_extent_payload(&buf, owner_cell, seq, blocks, seed) {
                        return fatal_reply(
                            "extent_corrupt",
                            format!("VerifyExtents cell {tenant}/{cell}: {err:#}"),
                        );
                    }
                    verified += 1;
                }
                Ok(Err(Errno::ENOENT)) => {
                    return fatal_reply(
                        "extent_corrupt",
                        format!(
                            "CORRUPT missing committed extent ({owner_cell}, {seq}) in cell {tenant}/{cell} (commits={})",
                            manifest.commits
                        ),
                    );
                }
                Ok(Err(errno)) => {
                    state.evict_if_lost(key, &client).await;
                    return classify_errno("VerifyExtents.read", errno);
                }
                // Timed out: answered as a transient failure, naming the call.
                Err(_) => {
                    state.evict_if_lost(key, &client).await;
                    return transient_reply("VerifyExtents.read timeout");
                }
            }
        }

        if !keep_open {
            drop(client);
        }
        json!({
            "ok": true,
            "commits": manifest.commits,
            "verified_extents": verified,
            "capacity": info.capacity,
            "used": info.used,
        })
    }

    async fn op_upload_cell(state: &AgentState, req: &Value) -> Value {
        let tenant = req_u64(req, "tenant", 0);
        let cell = req_u64(req, "cell", 0);
        if cell == 0 {
            return transient_reply("UploadCell requires non-zero cell");
        }
        // If held open locally, flush via Commit::Uploaded first.
        let maybe_open = state.open_cells.lock().await.get(&(tenant, cell)).cloned();
        if let Some(open) = maybe_open
            && !open.daemon_lost()
        {
            match tokio::time::timeout(
                DEFAULT_RPC_TIMEOUT,
                open.commit_async(None, Commit::Uploaded),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(errno)) => {
                    state.evict_if_lost((tenant, cell), &open).await;
                    if is_fatal_errno(errno) {
                        return classify_errno("UploadCell.commit", errno);
                    }
                }
                // Timed out under faults: this check skipped; a fatal answer is checked above.
                Err(_) => {}
            }
        }
        op_sync_cell(state, req).await
    }

    async fn op_sync_cell(state: &AgentState, req: &Value) -> Value {
        let tenant = req_u64(req, "tenant", 0);
        let cell = req_u64(req, "cell", 0);
        if cell == 0 {
            return transient_reply("SyncCell requires non-zero cell");
        }
        let mut client = match state.control_client().await {
            Ok(c) => c,
            Err(e) => return transient_reply(e),
        };
        match tokio::time::timeout(
            DEFAULT_RPC_TIMEOUT,
            client.sync_cell(proto::SyncCellRequest { tenant, cell }),
        )
        .await
        {
            Ok(Ok(_)) => json!({ "ok": true }),
            Ok(Err(status)) => {
                if is_transport_status(&status) {
                    state.invalidate_control().await;
                }
                classify_tonic_status("SyncCell", &status)
            }
            // Timed out: answered as a transient failure, naming the call.
            Err(_) => {
                state.invalidate_control().await;
                transient_reply("SyncCell timeout")
            }
        }
    }

    async fn op_stat_cell(state: &AgentState, req: &Value) -> Value {
        let tenant = req_u64(req, "tenant", 0);
        let cell = req_u64(req, "cell", 0);
        if cell == 0 {
            return transient_reply("StatCell requires non-zero cell");
        }
        let mut client = match state.control_client().await {
            Ok(c) => c,
            Err(e) => return transient_reply(e),
        };
        match tokio::time::timeout(
            DEFAULT_RPC_TIMEOUT,
            client.stat_cell(proto::StatCellRequest { tenant, cell }),
        )
        .await
        {
            Ok(Ok(resp)) => {
                let s = resp.into_inner();
                json!({
                    "ok": true,
                    "tenant": s.tenant,
                    "cell": s.cell,
                    "capacity": s.capacity,
                    "used": s.used,
                    "committed": s.committed,
                    "uploaded": s.uploaded,
                    "open": s.open,
                    "ephemeral": s.ephemeral,
                    "placement_token": s.placement_token,
                })
            }
            Ok(Err(status)) => {
                if is_transport_status(&status) {
                    state.invalidate_control().await;
                }
                classify_tonic_status("StatCell", &status)
            }
            // Timed out: answered as a transient failure, naming the call.
            Err(_) => {
                state.invalidate_control().await;
                transient_reply("StatCell timeout")
            }
        }
    }

    async fn op_warm_version(state: &AgentState, req: &Value) -> Value {
        let tenant = req_u64(req, "tenant", 0);
        let cell = req_u64(req, "cell", 0);
        let version = req_u64(req, "version", 0);
        if cell == 0 || version == 0 {
            return transient_reply("WarmVersion requires non-zero cell and version");
        }
        let mut client = match state.control_client().await {
            Ok(c) => c,
            Err(e) => return transient_reply(e),
        };
        let grpc_req = proto::WarmVersionRequest {
            tenant,
            cell,
            version,
            target_tenant: req_opt_u64(req, "target_tenant"),
        };
        match tokio::time::timeout(DEFAULT_RPC_TIMEOUT, client.warm_version(grpc_req)).await {
            Ok(Ok(resp)) => json!({ "ok": true, "scheduled": resp.into_inner().scheduled }),
            Ok(Err(status)) => {
                if is_transport_status(&status) {
                    state.invalidate_control().await;
                }
                classify_tonic_status("WarmVersion", &status)
            }
            // Timed out: answered as a transient failure, naming the call.
            Err(_) => {
                state.invalidate_control().await;
                transient_reply("WarmVersion timeout")
            }
        }
    }

    async fn op_shrink_memory(state: &AgentState, req: &Value) -> Value {
        let tenant = req_opt_u64(req, "tenant").filter(|&t| t != 0);
        let target_bytes = req_u64(req, "target_bytes", 0);
        let mut client = match state.control_client().await {
            Ok(c) => c,
            Err(e) => return transient_reply(e),
        };
        let grpc_req = proto::ShrinkMemoryRequest { tenant, target_bytes };
        match tokio::time::timeout(DEFAULT_RPC_TIMEOUT, client.shrink_memory(grpc_req)).await {
            Ok(Ok(resp)) => json!({ "ok": true, "bytes": resp.into_inner().bytes }),
            Ok(Err(status)) => {
                if is_transport_status(&status) {
                    state.invalidate_control().await;
                }
                classify_tonic_status("ShrinkMemory", &status)
            }
            // Timed out: answered as a transient failure, naming the call.
            Err(_) => {
                state.invalidate_control().await;
                transient_reply("ShrinkMemory timeout")
            }
        }
    }

    async fn op_place_cell(state: &AgentState, req: &Value) -> Value {
        let tenant = req_u64(req, "tenant", 0);
        let cell = req_u64(req, "cell", 0);
        let token = req_u64(req, "token", 1);
        if cell == 0 {
            return transient_reply("PlaceCell requires non-zero cell");
        }
        let mut client = match state.control_client().await {
            Ok(c) => c,
            Err(e) => return transient_reply(e),
        };
        let grpc_req = proto::PlaceCellRequest { token, tenant, cell };
        match tokio::time::timeout(DEFAULT_RPC_TIMEOUT, client.place_cell(grpc_req)).await {
            Ok(Ok(_)) => json!({ "ok": true, "token": token }),
            Ok(Err(status)) => {
                if is_transport_status(&status) {
                    state.invalidate_control().await;
                }
                classify_tonic_status("PlaceCell", &status)
            }
            // Timed out: answered as a transient failure, naming the call.
            Err(_) => {
                state.invalidate_control().await;
                transient_reply("PlaceCell timeout")
            }
        }
    }

    async fn op_promote_cell(state: &AgentState, req: &Value) -> Value {
        let tenant = req_u64(req, "tenant", 0);
        let cell = req_u64(req, "cell", 0);
        let token = req_u64(req, "token", 0);
        let phase = req_str(req, "phase").unwrap_or("full");
        if cell == 0 {
            return transient_reply("PromoteCell requires non-zero cell");
        }
        let mut client = match state.control_client().await {
            Ok(c) => c,
            Err(e) => return transient_reply(e),
        };
        match phase {
            "prepare" => {
                let grpc_req = proto::PrepareEphemeralPromotionRequest { tenant, cell, token };
                match tokio::time::timeout(
                    DEFAULT_RPC_TIMEOUT,
                    client.prepare_ephemeral_promotion(grpc_req),
                )
                .await
                {
                    Ok(Ok(resp)) => {
                        let r = resp.into_inner();
                        json!({
                            "ok": true,
                            "phase": "prepare",
                            "tenant": r.tenant,
                            "cell": r.cell,
                            "bucket": state.home_bucket,
                        })
                    }
                    Ok(Err(status)) => {
                        if is_transport_status(&status) {
                            state.invalidate_control().await;
                        }
                        classify_tonic_status("PrepareEphemeralPromotion", &status)
                    }
                    // Timed out: answered as a transient failure, naming the call.
                    Err(_) => {
                        state.invalidate_control().await;
                        transient_reply("PrepareEphemeralPromotion timeout")
                    }
                }
            }
            "abort" => {
                let grpc_req = proto::AbortEphemeralPromotionRequest { tenant, cell };
                match tokio::time::timeout(
                    DEFAULT_RPC_TIMEOUT,
                    client.abort_ephemeral_promotion(grpc_req),
                )
                .await
                {
                    Ok(Ok(_)) => json!({ "ok": true, "phase": "abort" }),
                    Ok(Err(status)) => {
                        if is_transport_status(&status) {
                            state.invalidate_control().await;
                        }
                        classify_tonic_status("AbortEphemeralPromotion", &status)
                    }
                    // Timed out: answered as a transient failure, naming the call.
                    Err(_) => {
                        state.invalidate_control().await;
                        transient_reply("AbortEphemeralPromotion timeout")
                    }
                }
            }
            _ => {
                if phase == "full" {
                    let prepared = tokio::time::timeout(
                        Duration::from_millis(1200),
                        client.prepare_ephemeral_promotion(
                            proto::PrepareEphemeralPromotionRequest { tenant, cell, token },
                        ),
                    )
                    .await;
                    // A fatal refusal fails the step; any other the promotion after answers for,
                    // preparing what it must itself.
                    if let Ok(Err(status)) = &prepared {
                        let reply = classify_tonic_status("PrepareEphemeralPromotion", status);
                        if reply.get("fatal").and_then(Value::as_bool) == Some(true) {
                            return reply;
                        }
                    }
                }
                if req_bool(req, "close_first", true) {
                    // Whether it was open: closed now either way; no error.
                    let _ = state.close_cell_now((tenant, cell)).await;
                }
                let grpc_req = proto::PromoteEphemeralCellRequest { tenant, cell, token };
                match tokio::time::timeout(
                    DEFAULT_RPC_TIMEOUT,
                    client.promote_ephemeral_cell(grpc_req),
                )
                .await
                {
                    Ok(Ok(resp)) => {
                        let r = resp.into_inner();
                        json!({
                            "ok": true,
                            "phase": "promote",
                            "tenant": r.tenant,
                            "cell": r.cell,
                            "bucket": state.home_bucket,
                            "segments_uploaded": r.segments_uploaded,
                            "extents_uploaded": r.extents_uploaded,
                            "bytes_uploaded": r.bytes_uploaded,
                        })
                    }
                    Ok(Err(status)) => {
                        if is_transport_status(&status) {
                            state.invalidate_control().await;
                        }
                        classify_tonic_status("PromoteEphemeralCell", &status)
                    }
                    // Timed out: answered as a transient failure, naming the call.
                    Err(_) => {
                        state.invalidate_control().await;
                        transient_reply("PromoteEphemeralCell timeout")
                    }
                }
            }
        }
    }

    async fn op_migrate_cell(state: &AgentState, req: &Value) -> Value {
        let tenant = req_u64(req, "tenant", 0);
        let cell = req_u64(req, "cell", 0);
        let phase = req_str(req, "phase").unwrap_or("start");
        if cell == 0 {
            return transient_reply("MigrateCell requires non-zero cell");
        }
        let mut client = match state.control_client().await {
            Ok(c) => c,
            Err(e) => return transient_reply(e),
        };
        match phase {
            "start" => {
                let Some(peer) = req_str(req, "peer") else {
                    return transient_reply("MigrateCell(start) requires peer");
                };
                let grpc_req =
                    proto::MigrateEphemeralCellRequest { peer: peer.to_owned(), tenant, cell };
                match tokio::time::timeout(
                    DEFAULT_RPC_TIMEOUT,
                    client.migrate_ephemeral_cell(grpc_req),
                )
                .await
                {
                    Ok(Ok(resp)) => {
                        json!({ "ok": true, "phase": "start", "migration": resp.into_inner().migration })
                    }
                    Ok(Err(status)) => {
                        if is_transport_status(&status) {
                            state.invalidate_control().await;
                        }
                        classify_tonic_status("MigrateEphemeralCell", &status)
                    }
                    // Timed out: answered as a transient failure, naming the call.
                    Err(_) => {
                        state.invalidate_control().await;
                        transient_reply("MigrateEphemeralCell timeout")
                    }
                }
            }
            "handover" => {
                if req_bool(req, "close_first", true) {
                    // Whether it was open: closed now either way; no error.
                    let _ = state.close_cell_now((tenant, cell)).await;
                }
                let grpc_req = proto::HandOverEphemeralCellRequest { tenant, cell };
                match tokio::time::timeout(
                    DEFAULT_RPC_TIMEOUT,
                    client.hand_over_ephemeral_cell(grpc_req),
                )
                .await
                {
                    Ok(Ok(_)) => json!({ "ok": true, "phase": "handover" }),
                    Ok(Err(status)) => {
                        if is_transport_status(&status) {
                            state.invalidate_control().await;
                        }
                        classify_tonic_status("HandOverEphemeralCell", &status)
                    }
                    // Timed out: answered as a transient failure, naming the call.
                    Err(_) => {
                        state.invalidate_control().await;
                        transient_reply("HandOverEphemeralCell timeout")
                    }
                }
            }
            "wait" => {
                let migration = req_u64(req, "migration", 0);
                let grpc_req = proto::WaitEphemeralHandOverRequest { tenant, cell, migration };
                match tokio::time::timeout(
                    DEFAULT_RPC_TIMEOUT,
                    client.wait_ephemeral_hand_over(grpc_req),
                )
                .await
                {
                    Ok(Ok(resp)) => {
                        let r = resp.into_inner();
                        json!({ "ok": true, "phase": "wait", "migration": r.migration, "tenant": r.tenant, "cell": r.cell })
                    }
                    Ok(Err(status)) => {
                        if is_transport_status(&status) {
                            state.invalidate_control().await;
                        }
                        classify_tonic_status("WaitEphemeralHandOver", &status)
                    }
                    // Timed out: answered as a transient failure, naming the call.
                    Err(_) => {
                        state.invalidate_control().await;
                        transient_reply("WaitEphemeralHandOver timeout")
                    }
                }
            }
            "abort" => {
                let grpc_req = proto::AbortEphemeralMigrationRequest { tenant, cell };
                match tokio::time::timeout(
                    DEFAULT_RPC_TIMEOUT,
                    client.abort_ephemeral_migration(grpc_req),
                )
                .await
                {
                    Ok(Ok(_)) => json!({ "ok": true, "phase": "abort" }),
                    Ok(Err(status)) => {
                        if is_transport_status(&status) {
                            state.invalidate_control().await;
                        }
                        classify_tonic_status("AbortEphemeralMigration", &status)
                    }
                    // Timed out: answered as a transient failure, naming the call.
                    Err(_) => {
                        state.invalidate_control().await;
                        transient_reply("AbortEphemeralMigration timeout")
                    }
                }
            }
            other => transient_reply(format!("unknown MigrateCell phase {other:?}")),
        }
    }

    async fn op_resize_cell(state: &AgentState, req: &Value) -> Value {
        let tenant = req_u64(req, "tenant", 0);
        let cell = req_u64(req, "cell", 0);
        let capacity = req_u64(req, "capacity", 0);
        if cell == 0 || capacity == 0 {
            return transient_reply("ResizeCell requires non-zero cell and capacity");
        }
        let mut client = match state.control_client().await {
            Ok(c) => c,
            Err(e) => return transient_reply(e),
        };
        let grpc_req = proto::ResizeCellRequest { capacity, tenant, cell };
        match tokio::time::timeout(DEFAULT_RPC_TIMEOUT, client.resize_cell(grpc_req)).await {
            Ok(Ok(_)) => json!({ "ok": true, "capacity": capacity }),
            Ok(Err(status)) => {
                if is_transport_status(&status) {
                    state.invalidate_control().await;
                }
                classify_tonic_status("ResizeCell", &status)
            }
            // Timed out: answered as a transient failure, naming the call.
            Err(_) => {
                state.invalidate_control().await;
                transient_reply("ResizeCell timeout")
            }
        }
    }

    // -------------------------------------------------------------------------
    // F_DISK pmem-window + GUEST_STREAM(disk=true) + UNMAP discard + online ResizeCell
    // -------------------------------------------------------------------------

    fn open_userfaultfd(wp: bool) -> Result<File> {
        const fn ioc(dir: u64, nr: u64, size: usize) -> u64 {
            (dir << 30) | ((size as u64) << 16) | (0xaa << 8) | nr
        }
        const UFFD_FEATURE_EVENT_REMAP: u64 = 1 << 2;
        const UFFD_FEATURE_WP_HUGETLBFS_SHMEM: u64 = 1 << 12;
        const UFFD_FEATURE_WP_UNPOPULATED: u64 = 1 << 13;
        #[repr(C)]
        struct Api {
            api: u64,
            features: u64,
            ioctls: u64,
        }
        let device = OpenOptions::new().read(true).write(true).open("/dev/userfaultfd")?;
        // SAFETY: `USERFAULTFD_IOC_NEW` creates a new userfaultfd owned exclusively by this process.
        let fd = unsafe {
            libc::ioctl(device.as_raw_fd(), ioc(0, 0, 0) as _, libc::O_CLOEXEC | libc::O_NONBLOCK)
        };
        if fd < 0 {
            bail!("USERFAULTFD_IOC_NEW failed: {}", std::io::Error::last_os_error());
        }
        // SAFETY: `fd` is a freshly created valid descriptor owned by this process.
        let uffd = unsafe { File::from_raw_fd(fd) };
        let features = if wp {
            UFFD_FEATURE_EVENT_REMAP | UFFD_FEATURE_WP_HUGETLBFS_SHMEM | UFFD_FEATURE_WP_UNPOPULATED
        } else {
            0
        };
        let mut api = Api { api: 0xaa, features, ioctls: 0 };
        // SAFETY: `UFFDIO_API` operates on a valid mutable `Api` struct on the open uffd.
        let rc =
            unsafe { libc::ioctl(fd, ioc(3, 0x3f, std::mem::size_of::<Api>()) as _, &mut api) };
        if rc != 0 {
            bail!("UFFDIO_API failed: {}", std::io::Error::last_os_error());
        }
        Ok(uffd)
    }

    fn reserve_memory(size: u64) -> Result<NonNull<u8>> {
        // SAFETY: Reserves an anonymous private address range owned exclusively by this process.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                -1,
                0,
            )
        };
        if base == libc::MAP_FAILED {
            bail!("mmap({size}) failed: {}", std::io::Error::last_os_error());
        }
        NonNull::new(base.cast()).context("mmap returned null")
    }

    struct MultiRegionVmm {
        regions: Vec<(NonNull<u8>, u64)>,
        uffd: Option<File>,
        wp: bool,
        stream: UnixStream,
        send_lock: std::sync::Mutex<()>,
        saw_file_entry: AtomicBool,
    }

    // SAFETY: `regions` point to process-owned mmaps coordinated over `stream` for the lifetime of
    // `MultiRegionVmm`; `send_lock` serializes writes to `stream`.
    unsafe impl Send for MultiRegionVmm {}
    // SAFETY: As above.
    unsafe impl Sync for MultiRegionVmm {}

    impl Drop for MultiRegionVmm {
        fn drop(&mut self) {
            for (base, size) in &self.regions {
                // SAFETY: Each `(base, size)` was mapped by `reserve_memory(*size)`.
                unsafe {
                    let _rc = libc::munmap(base.as_ptr().cast(), *size as usize);
                }
            }
        }
    }

    impl MultiRegionVmm {
        fn apply(&self, id: u64, region: usize, entries: &[Entry], fds: &[File]) -> Result<()> {
            let (base, size) =
                *self.regions.get(region).with_context(|| format!("unknown region {region}"))?;
            const MISSING: u64 = 1;
            const WP: u64 = 2;
            const MINOR: u64 = 4;
            let tracked = if self.wp && region > 0 { WP } else { 0 };
            for entry in entries {
                let (offset, len, fd, file_offset, mode, open) = match *entry {
                    Entry::File { fd, file_offset, offset, len } => {
                        self.saw_file_entry.store(true, Ordering::Release);
                        (
                            offset,
                            len,
                            fds[fd].as_raw_fd(),
                            file_offset,
                            Some(MISSING | MINOR | tracked),
                            true,
                        )
                    }
                    Entry::Zeros { offset, len } => (offset, len, -1, 0, None, true),
                    Entry::None { offset, len } => (offset, len, -1, 0, None, false),
                    Entry::Lazy { offset, len } => {
                        (offset, len, -1, 0, Some(MISSING | tracked), true)
                    }
                };
                if offset + len > size {
                    bail!(
                        "CORRUPT map {offset}..{} past region {region} size {size}",
                        offset + len
                    );
                }
                let mode = mode.filter(|_| self.uffd.is_some());
                let addr = base.as_ptr() as u64 + offset;
                let anonymous = if fd < 0 { libc::MAP_ANONYMOUS } else { 0 };
                let prot = if open && mode.is_none() {
                    libc::PROT_READ | libc::PROT_WRITE
                } else {
                    libc::PROT_NONE
                };
                // SAFETY: Replaces a subrange inside our reserved region mapping.
                let mapped = unsafe {
                    libc::mmap(
                        addr as *mut libc::c_void,
                        len as usize,
                        prot,
                        libc::MAP_PRIVATE | libc::MAP_FIXED | libc::MAP_NORESERVE | anonymous,
                        fd,
                        file_offset as libc::off_t,
                    )
                };
                if mapped == libc::MAP_FAILED {
                    bail!("mmap failed: {}", std::io::Error::last_os_error());
                }
                if let Some(mode) = mode {
                    #[repr(C)]
                    struct Register {
                        start: u64,
                        len: u64,
                        mode: u64,
                        ioctls: u64,
                    }
                    let mut register = Register { start: addr, len, mode, ioctls: 0 };
                    let request = (3u64 << 30)
                        | ((std::mem::size_of::<Register>() as u64) << 16)
                        | (0xaa << 8);
                    let uffd_fd = self.uffd.as_ref().context("missing uffd")?.as_raw_fd();
                    // SAFETY: Registers the freshly mapped subrange on our uffd.
                    let done = unsafe { libc::ioctl(uffd_fd, request as _, &mut register) };
                    if done != 0 {
                        bail!("UFFDIO_REGISTER failed: {}", std::io::Error::last_os_error());
                    }
                }
                if open && mode.is_some() {
                    // SAFETY: Opens the newly registered subrange for guest reads/writes.
                    let opened = unsafe {
                        libc::mprotect(
                            addr as *mut libc::c_void,
                            len as usize,
                            libc::PROT_READ | libc::PROT_WRITE,
                        )
                    };
                    if opened != 0 {
                        bail!("mprotect failed: {}", std::io::Error::last_os_error());
                    }
                }
            }
            let _guard = self.send_lock.lock().expect("send_lock");
            mem_proto::send(&self.stream, &FromVmm::Mapped { id }, &[])
                .map_err(|err| anyhow!("sending Mapped({id}): {err}"))
        }
    }

    fn fdisk_doc4_req(type_: u32, flags: u32, unique: u64, args: &[u8], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + args.len() + data.len());
        out.extend_from_slice(&type_.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&unique.to_le_bytes());
        out.extend_from_slice(args);
        out.extend_from_slice(data);
        out
    }

    fn fdisk_send(s: &mut UnixStream, tag: u64, readable: &[u8], writable: u32) -> Result<()> {
        let mut hdr = [0u8; 16];
        hdr[0..8].copy_from_slice(&tag.to_le_bytes());
        hdr[8..12].copy_from_slice(&(readable.len() as u32).to_le_bytes());
        hdr[12..16].copy_from_slice(&writable.to_le_bytes());
        s.write_all(&hdr)?;
        s.write_all(readable)?;
        Ok(())
    }

    fn fdisk_recv(s: &mut UnixStream) -> Result<(u64, Vec<u8>, u32)> {
        let mut hdr = [0u8; 16];
        s.read_exact(&mut hdr)?;
        let tag = u64::from_le_bytes(hdr[0..8].try_into().expect("8 bytes"));
        let wlen = u32::from_le_bytes(hdr[8..12].try_into().expect("4 bytes")) as usize;
        let mut body = vec![0u8; wlen];
        s.read_exact(&mut body)?;
        if body.len() < 8 {
            bail!("CORRUPT short fdisk reply len={wlen}");
        }
        let status =
            u32::from_le_bytes(body[body.len() - 8..body.len() - 4].try_into().expect("4 bytes"));
        body.truncate(body.len() - 8);
        Ok((tag, body, status))
    }

    enum FdiskOutcome {
        Ok { final_size: u64, resized: bool, discard_page: u64, tail_page: Option<(u64, u64)> },
        Transient(String),
        Fatal { kind: &'static str, msg: String },
    }

    async fn op_block_discard_and_resize(state: &Arc<AgentState>, req: &Value) -> Value {
        let tenant = req_u64(req, "tenant", 0);
        let cell = req_u64(req, "cell", 0);
        if cell == 0 {
            return transient_reply("BlockDiscardAndResize requires non-zero cell");
        }
        let req_new_size = req_u64(req, "new_size", 0);
        let expected_min_size = req_u64(req, "expected_min_size", 0);
        let strict_min = req_bool(req, "strict_min", false);
        let seed = req_u64(req, "seed", 1);
        let discard_page = req_u64(req, "discard_page", 1);
        let verify_reopen = req_bool(req, "verify_reopen", true);
        let verify_only = req_bool(req, "verify_only", false);
        let expected_seed = req_u64(req, "expected_seed", 0);
        let expected_discard_page = req_u64(req, "expected_discard_page", 1);
        let expected_tail_page = req_opt_u64(req, "expected_tail_page");
        let expected_tail_seed = req_opt_u64(req, "expected_tail_seed");

        let key = (tenant, cell);
        let io_lock = state.cell_io_lock(key).await;
        let _guard = io_lock.lock().await;
        // Whether it was open: closed now either way; no error.
        let _ = state.close_cell_now(key).await;

        let mut control = match state.control_client().await {
            Ok(c) => c,
            Err(e) => return transient_reply(e),
        };
        let stat = match tokio::time::timeout(
            DEFAULT_RPC_TIMEOUT,
            control.stat_cell(proto::StatCellRequest { tenant, cell }),
        )
        .await
        {
            Ok(Ok(r)) => r.into_inner(),
            Ok(Err(status)) => {
                if is_transport_status(&status) {
                    state.invalidate_control().await;
                }
                return classify_tonic_status("BlockDiscardAndResize.stat", &status);
            }
            // Timed out: answered as a transient failure, naming the call.
            Err(_) => {
                state.invalidate_control().await;
                return transient_reply("BlockDiscardAndResize.stat timeout");
            }
        };
        if strict_min && stat.capacity < expected_min_size {
            return fatal_reply(
                "size_regression",
                format!(
                    "DATA_LOSS size regression on fdisk cell {tenant}/{cell}: stat={} < expected_min={}",
                    stat.capacity, expected_min_size
                ),
            );
        }

        let ps = page_size();
        let ram_bytes = (256 * 1024u64).max(4 * ps).next_multiple_of(ps);
        // `StatCell.capacity` on an initialized `Kind::Disk` cell is its CoW-padded storage quota
        // (`disk_cell_capacity`, ~9x + 320 MiB; boards 15833, 15947), not its logical BlockDevice
        // size. Compute the target logical disk size and window from `expected_min_size` /
        // `req_new_size` clamped to `MAX_FDISK_CAPACITY` so repeated calls never feed the 9x
        // padded quota back into `ResizeCell`.
        let logical_base = expected_min_size
            .max(DEFAULT_FDISK_CAPACITY)
            .min(MAX_FDISK_CAPACITY)
            .next_multiple_of(ps);
        let target_size = if verify_only {
            logical_base
        } else if req_new_size > logical_base {
            req_new_size.min(MAX_FDISK_CAPACITY).next_multiple_of(ps)
        } else if logical_base < MAX_FDISK_CAPACITY {
            (logical_base + (64 * 1024u64).max(ps)).min(MAX_FDISK_CAPACITY).next_multiple_of(ps)
        } else {
            logical_base
        };
        let window_bytes = target_size
            .max(logical_base)
            .max(DEFAULT_FDISK_CAPACITY)
            .min(MAX_FDISK_CAPACITY)
            .next_multiple_of(ps);

        // Create temporary ephemeral memory cell to host the ServeMemory pmem window.
        let mem_resp = match tokio::time::timeout(
            DEFAULT_RPC_TIMEOUT,
            control.create_cell(proto::CreateCellRequest {
                capacity: ram_bytes,
                token: None,
                tenant: 0,
                cell: 0,
                kind: proto::CellKind::Memory as i32,
                fsync: proto::FsyncLevel::Ordered as i32,
                upload_interval_ms: None,
                fast_wal: None,
                ephemeral: true,
            }),
        )
        .await
        {
            Ok(Ok(r)) => r.into_inner(),
            Ok(Err(status)) => {
                if is_transport_status(&status) {
                    state.invalidate_control().await;
                }
                return classify_tonic_status("BlockDiscardAndResize.create_mem", &status);
            }
            // Timed out: answered as a transient failure, naming the call.
            Err(_) => {
                state.invalidate_control().await;
                return transient_reply("BlockDiscardAndResize.create_mem timeout");
            }
        };
        let mem_cid = (mem_resp.tenant, mem_resp.cell);

        let uniq = state.tmp_seq.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let mem_sock = PathBuf::from(format!("/tmp/chaos-mem-{pid}-{uniq}.sock"));
        let stream_sock = PathBuf::from(format!("/tmp/chaos-fdisk-{pid}-{uniq}.sock"));
        // Cleanup: a socket path gone already, or left in /tmp, harms no later run.
        let _ = std::fs::remove_file(&mem_sock);
        // Cleanup: a socket path gone already, or left in /tmp, harms no later run.
        let _ = std::fs::remove_file(&stream_sock);

        let serve_res = tokio::time::timeout(
            DEFAULT_RPC_TIMEOUT,
            control.serve_memory(proto::ServeMemoryRequest {
                tenant: mem_cid.0,
                cell: mem_cid.1,
                socket: mem_sock.to_string_lossy().into_owned(),
                persist_deadline_ms: 15_000,
                uid: None,
                gid: None,
                connect_deadline_ms: 15_000,
                diff_files: Vec::new(),
            }),
        )
        .await;
        // Failed (timed out, or refused, given on below): its socket and cell cleaned up first.
        if let Err(_) | Ok(Err(_)) = &serve_res {
            // Cleanup: a socket path gone already, or left in /tmp, harms no later run.
            let _ = std::fs::remove_file(&mem_sock);
            // Cleanup, best effort: a temporary cell left is swept with its host.
            let _ = tokio::time::timeout(
                Duration::from_millis(800),
                control
                    .delete_cell(proto::DeleteCellRequest { tenant: mem_cid.0, cell: mem_cid.1 }),
            )
            .await;
            return match serve_res {
                Ok(Err(status)) => {
                    if is_transport_status(&status) {
                        state.invalidate_control().await;
                    }
                    classify_tonic_status("BlockDiscardAndResize.serve_memory", &status)
                }
                _ => {
                    state.invalidate_control().await;
                    transient_reply("BlockDiscardAndResize.serve_memory timeout")
                }
            };
        }

        let vms_sock = state.vms_sock.clone();
        let mem_sock_c = mem_sock.clone();
        let stream_sock_c = stream_sock.clone();
        let resize_control = control.clone();
        let rt_handle = tokio::runtime::Handle::current();

        let outcome = tokio::task::spawn_blocking(move || -> FdiskOutcome {
            let (uffd, wp) = match open_userfaultfd(true) {
                Ok(fd) => (Some(fd), true),
                // No write-protect userfaultfd here: a plain one, then none (below).
                Err(_) => match open_userfaultfd(false) {
                    Ok(fd) => (Some(fd), false),
                    // No userfaultfd here (its kernel or rights): the eager path, which the client
                    // covers too.
                    Err(_) => (None, false),
                },
            };
            let ram_base = match reserve_memory(ram_bytes) {
                Ok(b) => b,
                Err(e) => return FdiskOutcome::Transient(format!("reserve ram: {e:#}")),
            };
            let disk_base = match reserve_memory(window_bytes) {
                Ok(b) => b,
                Err(e) => {
                    // SAFETY: `ram_base` was just mapped with `ram_bytes`.
                    unsafe {
                        // Unmapping what it mapped: fails only for a range not mapped.
                        let _ = libc::munmap(ram_base.as_ptr().cast(), ram_bytes as usize);
                    }
                    return FdiskOutcome::Transient(format!("reserve disk: {e:#}"));
                }
            };
            let stream = match UnixStream::connect(&mem_sock_c) {
                Ok(s) => s,
                Err(e) => {
                    // SAFETY: Both `ram_base` and `disk_base` were mapped above.
                    unsafe {
                        // Unmapping what it mapped: fails only for a range not mapped.
                        let _ = libc::munmap(ram_base.as_ptr().cast(), ram_bytes as usize);
                        // Unmapping what it mapped: fails only for a range not mapped.
                        let _ = libc::munmap(disk_base.as_ptr().cast(), window_bytes as usize);
                    }
                    return FdiskOutcome::Transient(format!("connect mem_sock: {e}"));
                }
            };
            // Not zero: can't fail.
            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
            // Not zero: can't fail.
            let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

            let regions = vec![
                GuestRegion {
                    base_host_virt_addr: ram_base.as_ptr() as u64,
                    size: ram_bytes as usize,
                    offset: 0,
                    page_size: ps as usize,
                    pmem_id: None,
                    guest_phys_addr: None,
                },
                GuestRegion {
                    base_host_virt_addr: disk_base.as_ptr() as u64,
                    size: window_bytes as usize,
                    offset: 0,
                    page_size: ps as usize,
                    pmem_id: Some("disk0".to_owned()),
                    guest_phys_addr: None,
                },
            ];
            let fds: Vec<_> = uffd.iter().map(File::as_raw_fd).collect();
            let vmm = Arc::new(MultiRegionVmm {
                regions: vec![(ram_base, ram_bytes), (disk_base, window_bytes)],
                uffd,
                wp,
                stream,
                send_lock: std::sync::Mutex::new(()),
                saw_file_entry: AtomicBool::new(false),
            });
            if let Err(e) = mem_proto::send(&vmm.stream, &FromVmm::Handshake { regions }, &fds) {
                return FdiskOutcome::Transient(format!("mem handshake send: {e}"));
            }
            loop {
                match mem_proto::recv::<ToVmm>(&vmm.stream) {
                    Ok((ToVmm::Map { id, region, entries }, fds)) => {
                        if let Err(e) = vmm.apply(id, region, &entries, &fds) {
                            return FdiskOutcome::Transient(format!("mem handshake apply: {e:#}"));
                        }
                    }
                    Ok((ToVmm::Ready, _)) => break,
                    Ok((ToVmm::Persisted { .. }, _)) => {
                        return FdiskOutcome::Transient("unexpected Persisted before Ready".into());
                    }
                    Ok((
                        ToVmm::CommitQueueAttached { .. }
                        | ToVmm::CommitQueueRefused { .. }
                        | ToVmm::CommitQueueState { .. },
                        _,
                    )) => {}
                    Err(e) => return FdiskOutcome::Transient(format!("mem handshake recv: {e}")),
                }
            }
            let vmm_reader = Arc::clone(&vmm);
            let reader_thread = std::thread::spawn(move || {
                while let Ok((msg, fds)) = mem_proto::recv::<ToVmm>(&vmm_reader.stream) {
                    if let ToVmm::Map { id, region, entries } = msg
                        && vmm_reader.apply(id, region, &entries, &fds).is_err()
                    {
                        break;
                    }
                }
            });

            let result = (|| -> FdiskOutcome {
                let cid = CellId { tenant, id: cell };
                let cell_client = match CellClient::connect_cell(&vms_sock, cid) {
                    Ok(c) => c,
                    Err(e) => return FdiskOutcome::Transient(format!("connect_cell: {e:#}")),
                };
                let listener = match UnixListener::bind(&stream_sock_c) {
                    Ok(l) => l,
                    Err(e) => return FdiskOutcome::Transient(format!("bind stream_sock: {e}")),
                };
                let mut token = [0u8; doc4::STREAM_TOKEN_LEN];
                for (idx, b) in token.iter_mut().enumerate() {
                    *b = ((seed.wrapping_add(idx as u64 * 29)) & 0xff) as u8;
                }
                if let Err(errno) = cell_client.guest_stream(
                    false,
                    false,
                    token,
                    Some("disk0"),
                    true,
                    false,
                    listener.as_fd(),
                ) {
                    if is_fatal_errno(errno) {
                        return FdiskOutcome::Fatal {
                            kind: "extent_corrupt",
                            msg: format!("guest_stream fatal errno {errno:?}"),
                        };
                    }
                    return FdiskOutcome::Transient(format!("guest_stream: {errno:?}"));
                }
                drop(listener);

                let mut gs = match UnixStream::connect(&stream_sock_c) {
                    Ok(s) => s,
                    Err(e) => return FdiskOutcome::Transient(format!("connect stream_sock: {e}")),
                };
                // Not zero: can't fail.
                let _ = gs.set_read_timeout(Some(Duration::from_secs(3)));
                // Not zero: can't fail.
                let _ = gs.set_write_timeout(Some(Duration::from_secs(3)));
                if let Err(e) = gs.write_all(&token) {
                    return FdiskOutcome::Transient(format!("write token: {e}"));
                }

                // 1. INFO -> verify attached disk size.
                let info_req = fdisk_doc4_req(doc4::VIRTIO_EXTENT_T_INFO, 0, 1, &[], &[]);
                if let Err(e) = fdisk_send(&mut gs, 1, &info_req, 48 + 8) {
                    return FdiskOutcome::Transient(format!("INFO send: {e:#}"));
                }
                let (_, body, status) = match fdisk_recv(&mut gs) {
                    Ok(r) => r,
                    Err(e) => return FdiskOutcome::Transient(format!("INFO recv: {e:#}")),
                };
                if status != 0 || body.len() != 48 {
                    let errno = Errno::from_raw(status as i32);
                    if is_fatal_errno(errno) {
                        return FdiskOutcome::Fatal {
                            kind: "extent_corrupt",
                            msg: format!("CORRUPT fdisk INFO status={status} len={}", body.len()),
                        };
                    }
                    return FdiskOutcome::Transient(format!(
                        "INFO status={status} len={}",
                        body.len()
                    ));
                }
                let disk_size = u64::from_le_bytes(body[0..8].try_into().expect("8 bytes"));
                if disk_size == 0 || disk_size > window_bytes {
                    return FdiskOutcome::Fatal {
                        kind: "size_regression",
                        msg: format!(
                            "CORRUPT fdisk attached size={disk_size} window={window_bytes}"
                        ),
                    };
                }
                if strict_min && disk_size < expected_min_size {
                    return FdiskOutcome::Fatal {
                        kind: "size_regression",
                        msg: format!(
                            "DATA_LOSS fdisk size regression: attached {disk_size} < expected_min {expected_min_size}"
                        ),
                    };
                }

                let read_win_page = |page: u64| -> Vec<u8> {
                    let off = (page * ps) as usize;
                    let mut out = vec![0u8; ps as usize];
                    for (k, slot) in out.iter_mut().enumerate() {
                        // SAFETY: `off + k < window_bytes` inside `disk_base`.
                        *slot = unsafe { disk_base.as_ptr().add(off + k).read_volatile() };
                    }
                    out
                };

                let write_win_page = |page: u64, pseed: u64| -> Vec<u8> {
                    let mut buf = vec![0u8; ps as usize];
                    fill_fdisk_page(&mut buf, cell, page, pseed);
                    let off = (page * ps) as usize;
                    for (k, &b) in buf.iter().enumerate() {
                        // SAFETY: `off + k < window_bytes` inside `disk_base`.
                        unsafe { disk_base.as_ptr().add(off + k).write_volatile(b) };
                    }
                    buf
                };

                if verify_only {
                    let check_pages = (disk_size / ps).min(4);
                    if expected_seed != 0 && check_pages >= 2 {
                        let dp = expected_discard_page % check_pages;
                        let got_dp = read_win_page(dp);
                        if got_dp.iter().any(|&b| b != 0) {
                            return FdiskOutcome::Fatal {
                                kind: "discard_corrupt",
                                msg: format!(
                                    "DISCARD_CORRUPT cell {tenant}/{cell} page {dp} non-zero on reopen"
                                ),
                            };
                        }
                        let live_p = if dp == 0 { 1 } else { 0 };
                        let got_live = read_win_page(live_p);
                        if let Err(e) = verify_fdisk_page(
                            &got_live,
                            cell,
                            live_p,
                            expected_seed.wrapping_add(live_p),
                        ) {
                            return FdiskOutcome::Fatal {
                                kind: "extent_corrupt",
                                msg: format!("reopen verify cell {tenant}/{cell}: {e:#}"),
                            };
                        }
                        if let (Some(tail_page), Some(tail_seed)) =
                            (expected_tail_page, expected_tail_seed)
                            && (tail_page + 1).saturating_mul(ps) <= disk_size
                        {
                            let got_tail = read_win_page(tail_page);
                            if let Err(e) = verify_fdisk_page(&got_tail, cell, tail_page, tail_seed)
                            {
                                return FdiskOutcome::Fatal {
                                    kind: "extent_corrupt",
                                    msg: format!("reopen tail verify cell {tenant}/{cell}: {e:#}"),
                                };
                            }
                        }
                    }
                    return FdiskOutcome::Ok {
                        final_size: disk_size,
                        resized: false,
                        discard_page: expected_discard_page,
                        tail_page: None,
                    };
                }

                // 2. Write deterministic pages 0..check_pages and COMMIT_DIRTY.
                let check_pages = (disk_size / ps).min(4).max(1);
                let mut shadow = vec![0u8; (check_pages * ps) as usize];
                for p in 0..check_pages {
                    let data = write_win_page(p, seed.wrapping_add(p));
                    shadow[(p * ps) as usize..((p + 1) * ps) as usize].copy_from_slice(&data);
                }
                let mut dirty_runs = Vec::with_capacity(16);
                dirty_runs.extend_from_slice(&0u64.to_le_bytes());
                dirty_runs.extend_from_slice(&(check_pages * ps).to_le_bytes());
                let cargs = [0u8; 8];
                let c_dirty = fdisk_doc4_req(
                    doc4::VIRTIO_EXTENT_T_COMMIT,
                    doc4::VIRTIO_EXTENT_COMMIT_DIRTY,
                    2,
                    &cargs,
                    &dirty_runs,
                );
                if let Err(e) = fdisk_send(&mut gs, 2, &c_dirty, 8) {
                    return FdiskOutcome::Transient(format!("COMMIT_DIRTY send: {e:#}"));
                }
                let (_, _, st) = match fdisk_recv(&mut gs) {
                    Ok(r) => r,
                    Err(e) => return FdiskOutcome::Transient(format!("COMMIT_DIRTY recv: {e:#}")),
                };
                if st != 0 {
                    let errno = Errno::from_raw(st as i32);
                    if is_fatal_errno(errno) {
                        return FdiskOutcome::Fatal {
                            kind: "extent_corrupt",
                            msg: format!("COMMIT_DIRTY fatal status={st}"),
                        };
                    }
                    return FdiskOutcome::Transient(format!("COMMIT_DIRTY status={st}"));
                }

                // 3. UNMAP (discard_disk) on page `dp` and verify immediate zeros!
                let dp = discard_page % check_pages;
                let mut uargs = [0u8; 16];
                uargs[0..8].copy_from_slice(&(dp * ps).to_le_bytes());
                uargs[8..16].copy_from_slice(&ps.to_le_bytes());
                let ureq = fdisk_doc4_req(doc4::VIRTIO_EXTENT_T_UNMAP, 0, 3, &uargs, &[]);
                if let Err(e) = fdisk_send(&mut gs, 3, &ureq, 8) {
                    return FdiskOutcome::Transient(format!("UNMAP send: {e:#}"));
                }
                let (_, _, st) = match fdisk_recv(&mut gs) {
                    Ok(r) => r,
                    Err(e) => return FdiskOutcome::Transient(format!("UNMAP recv: {e:#}")),
                };
                if st != 0 {
                    let errno = Errno::from_raw(st as i32);
                    if is_fatal_errno(errno) {
                        return FdiskOutcome::Fatal {
                            kind: "extent_corrupt",
                            msg: format!("UNMAP fatal status={st}"),
                        };
                    }
                    return FdiskOutcome::Transient(format!("UNMAP status={st}"));
                }
                shadow[(dp * ps) as usize..((dp + 1) * ps) as usize].fill(0);
                let got_dp = read_win_page(dp);
                if got_dp.iter().any(|&b| b != 0) {
                    return FdiskOutcome::Fatal {
                        kind: "discard_corrupt",
                        msg: format!(
                            "DISCARD_CORRUPT page {dp} of cell {tenant}/{cell} not zero after UNMAP"
                        ),
                    };
                }

                // 4. Online gRPC ResizeCell (`resize_disk`) while F_DISK window is attached!
                let mut final_size = disk_size;
                let mut resized = false;
                let mut tail_expected: Option<(u64, Vec<u8>)> = None;
                if target_size > disk_size {
                    let mut rc = resize_control;
                    let resize_res = rt_handle.block_on(tokio::time::timeout(
                        Duration::from_millis(2000),
                        rc.resize_cell(proto::ResizeCellRequest {
                            capacity: target_size,
                            tenant,
                            cell,
                        }),
                    ));
                    match resize_res {
                        Ok(Ok(_)) => {
                            final_size = target_size;
                            resized = true;
                            let tail_page = (final_size / ps) - 1;
                            let tail_data = write_win_page(tail_page, seed.wrapping_add(99));
                            let mut tdirty = Vec::with_capacity(16);
                            tdirty.extend_from_slice(&(tail_page * ps).to_le_bytes());
                            tdirty.extend_from_slice(&ps.to_le_bytes());
                            let c_tail = fdisk_doc4_req(
                                doc4::VIRTIO_EXTENT_T_COMMIT,
                                doc4::VIRTIO_EXTENT_COMMIT_DIRTY,
                                4,
                                &cargs,
                                &tdirty,
                            );
                            if let Err(e) = fdisk_send(&mut gs, 4, &c_tail, 8) {
                                return FdiskOutcome::Transient(format!("tail COMMIT send: {e:#}"));
                            }
                            let (_, _, st) = match fdisk_recv(&mut gs) {
                                Ok(r) => r,
                                Err(e) => {
                                    return FdiskOutcome::Transient(format!(
                                        "tail COMMIT recv: {e:#}"
                                    ));
                                }
                            };
                            if st != 0 {
                                return FdiskOutcome::Transient(format!(
                                    "tail COMMIT status={st}"
                                ));
                            }
                            tail_expected = Some((tail_page, tail_data));
                        }
                        Ok(Err(status)) => {
                            let errno = control::errno(&status);
                            if errno.is_some_and(is_fatal_errno)
                                || is_fatal_message(status.message())
                            {
                                return FdiskOutcome::Fatal {
                                    kind: "internal_invariant",
                                    msg: format!("ResizeCell fatal: {status}"),
                                };
                            }
                        }
                        // Timed out under faults: this check skipped; a fatal answer is checked
                        // above.
                        Err(_) => {}
                    }
                }

                // 5. Full COMMIT_UPLOADED (flushes discards + dirty pages durably).
                let c_full = fdisk_doc4_req(
                    doc4::VIRTIO_EXTENT_T_COMMIT,
                    doc4::VIRTIO_EXTENT_COMMIT_UPLOADED,
                    5,
                    &cargs,
                    &[],
                );
                if let Err(e) = fdisk_send(&mut gs, 5, &c_full, 8) {
                    return FdiskOutcome::Transient(format!("full COMMIT send: {e:#}"));
                }
                let (_, _, st) = match fdisk_recv(&mut gs) {
                    Ok(r) => r,
                    Err(e) => return FdiskOutcome::Transient(format!("full COMMIT recv: {e:#}")),
                };
                if st != 0 {
                    let errno = Errno::from_raw(st as i32);
                    if is_fatal_errno(errno) {
                        return FdiskOutcome::Fatal {
                            kind: "extent_corrupt",
                            msg: format!("full COMMIT fatal status={st}"),
                        };
                    }
                    return FdiskOutcome::Transient(format!("full COMMIT status={st}"));
                }

                // 6. Verify all pages in live window match shadow + grown tail.
                for p in 0..check_pages {
                    let got = read_win_page(p);
                    let exp = &shadow[(p * ps) as usize..((p + 1) * ps) as usize];
                    if got.as_slice() != exp {
                        return FdiskOutcome::Fatal {
                            kind: "extent_corrupt",
                            msg: format!(
                                "CORRUPT fdisk cell {tenant}/{cell} page {p} mismatch after commit"
                            ),
                        };
                    }
                }
                if let Some((tail_page, ref exp_tail)) = tail_expected {
                    let got_tail = read_win_page(tail_page);
                    if got_tail.as_slice() != exp_tail.as_slice() {
                        return FdiskOutcome::Fatal {
                            kind: "extent_corrupt",
                            msg: format!(
                                "CORRUPT fdisk cell {tenant}/{cell} tail page {tail_page} mismatch after resize+commit"
                            ),
                        };
                    }
                }

                let written_tail = tail_expected.as_ref().map(|(p, _)| (*p, seed.wrapping_add(99)));
                FdiskOutcome::Ok { final_size, resized, discard_page: dp, tail_page: written_tail }
            })();

            // Its peer gone already: shut either way.
            let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
            // Closing: a reader's panic was printed; its replies are read already.
            let _ = reader_thread.join();
            result
        })
        .await;

        // Clean up temp sockets & temp ephemeral memory cell.
        let _ = std::fs::remove_file(&mem_sock);
        // Cleanup: a socket path gone already, or left in /tmp, harms no later run.
        let _ = std::fs::remove_file(&stream_sock);
        // Cleanup, best effort: a temporary cell left is swept with its host.
        let _ = tokio::time::timeout(
            Duration::from_millis(800),
            control.delete_cell(proto::DeleteCellRequest { tenant: mem_cid.0, cell: mem_cid.1 }),
        )
        .await;

        let (final_size, resized, dp, tail_page) = match outcome {
            Ok(FdiskOutcome::Ok { final_size, resized, discard_page, tail_page }) => {
                (final_size, resized, discard_page, tail_page)
            }
            Ok(FdiskOutcome::Transient(msg)) => return transient_reply(msg),
            Ok(FdiskOutcome::Fatal { kind, msg }) => return fatal_reply(kind, msg),
            Err(e) => return transient_reply(format!("BlockDiscardAndResize join: {e}")),
        };

        // Reopen & verify persisted size immediately (catches board 15661 class regressions!).
        if !verify_only && verify_reopen {
            match tokio::time::timeout(
                DEFAULT_RPC_TIMEOUT,
                control.stat_cell(proto::StatCellRequest { tenant, cell }),
            )
            .await
            {
                Ok(Ok(r)) => {
                    let got_cap = r.into_inner().capacity;
                    if got_cap < final_size {
                        return fatal_reply(
                            "resize_lost_on_reopen",
                            format!(
                                "DATA_LOSS resize lost on reopen (StatCell) for cell {tenant}/{cell}: got {got_cap} < committed {final_size}"
                            ),
                        );
                    }
                }
                Ok(Err(status)) => {
                    if is_transport_status(&status) {
                        state.invalidate_control().await;
                    }
                    let v = classify_tonic_status("BlockDiscardAndResize.reopen_stat", &status);
                    if v.get("fatal").and_then(Value::as_bool) == Some(true) {
                        return v;
                    }
                }
                // Timed out under faults: this check skipped; a fatal answer is checked above.
                Err(_) => {}
            }

            let vms_sock2 = state.vms_sock.clone();
            let cid = CellId { tenant, id: cell };
            let reopen = tokio::task::spawn_blocking(move || {
                let c = CellClient::connect_cell(&vms_sock2, cid)?;
                let info = c.info().map_err(cladefs::Error::new)?;
                Ok::<u64, cladefs::Error>(info.capacity)
            })
            .await;
            if let Ok(Ok(reopen_cap)) = reopen
                && reopen_cap < final_size
            {
                return fatal_reply(
                    "resize_lost_on_reopen",
                    format!(
                        "DATA_LOSS resize lost on reopen (CellClient.info) for cell {tenant}/{cell}: got {reopen_cap} < committed {final_size}"
                    ),
                );
            }
        }

        json!({
            "ok": true,
            "size": final_size,
            "resized": resized,
            "discard_page": dp,
            "seed": seed,
            "tail_page": tail_page.map(|(p, _)| p),
            "tail_seed": tail_page.map(|(_, s)| s),
            "verified_reopen": verify_reopen && !verify_only,
        })
    }

    // -------------------------------------------------------------------------
    // MultiVmBurst & out-of-process `vm-session` child runner (high-density stress)
    // -------------------------------------------------------------------------

    fn run_vm_session(args: &[String]) -> Result<()> {
        let mut spec_raw: Option<String> = None;
        let mut i = 0;
        while i < args.len() {
            let arg = args[i].as_str();
            if let Some(val) = arg.strip_prefix("--spec=") {
                spec_raw = Some(val.to_owned());
                i += 1;
            } else if arg == "--spec" {
                spec_raw = Some(args.get(i + 1).context("--spec requires JSON")?.clone());
                i += 2;
            } else {
                bail!("unexpected vm-session argument {arg:?}");
            }
        }
        let spec_str = spec_raw.context("vm-session requires --spec JSON")?;
        let spec: Value = serde_json::from_str(&spec_str).context("parsing vm-session spec")?;
        let reply = match req_str(&spec, "mode").unwrap_or("") {
            "eager_seed" => vm_session_eager_seed(&spec),
            "eager_disconnect" => vm_session_eager_disconnect(&spec),
            "fdisk_uffd" => vm_session_fdisk_uffd(&spec),
            "fdisk_verify_post_resize" => vm_session_fdisk_verify_post_resize(&spec),
            other => transient_reply(format!("unknown vm-session mode {other:?}")),
        };
        println!("{}", serde_json::to_string(&reply)?);
        // No one reads stdout: the agent serves all the same.
        let _ = std::io::stdout().flush();
        Ok(())
    }

    fn read_mapped_page(base: NonNull<u8>, page: u64, ps: u64) -> Vec<u8> {
        let off = (page * ps) as usize;
        let mut out = vec![0u8; ps as usize];
        for (k, slot) in out.iter_mut().enumerate() {
            // SAFETY: Caller guarantees `(page + 1) * ps <= region_size` inside `base`.
            *slot = unsafe { base.as_ptr().add(off + k).read_volatile() };
        }
        out
    }

    fn write_mapped_page(base: NonNull<u8>, page: u64, ps: u64, data: &[u8]) {
        let off = (page * ps) as usize;
        for (k, &b) in data.iter().enumerate() {
            // SAFETY: Caller guarantees `(page + 1) * ps <= region_size` inside `base`.
            unsafe { base.as_ptr().add(off + k).write_volatile(b) };
        }
    }

    fn vm_session_eager_seed(spec: &Value) -> Value {
        let Some(mem_sock) = req_str(spec, "mem_sock") else {
            return transient_reply("eager_seed missing mem_sock");
        };
        let ps = page_size();
        let ram_bytes = req_u64(spec, "ram_bytes", 64 * 1024).max(4 * ps).next_multiple_of(ps);
        let cell = req_u64(spec, "cell", 1);
        let seed = req_u64(spec, "seed", 1);

        let ram_base = match reserve_memory(ram_bytes) {
            Ok(b) => b,
            Err(e) => return transient_reply(format!("eager_seed reserve: {e:#}")),
        };
        let stream = match UnixStream::connect(mem_sock) {
            Ok(s) => s,
            Err(e) => {
                // SAFETY: `ram_base` was just mapped with `ram_bytes`.
                unsafe {
                    // Unmapping what it mapped: fails only for a range not mapped.
                    let _ = libc::munmap(ram_base.as_ptr().cast(), ram_bytes as usize);
                }
                return transient_reply(format!("eager_seed connect: {e}"));
            }
        };
        // Not zero: can't fail.
        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
        // Not zero: can't fail.
        let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

        let regions = vec![GuestRegion {
            base_host_virt_addr: ram_base.as_ptr() as u64,
            size: ram_bytes as usize,
            offset: 0,
            page_size: ps as usize,
            pmem_id: None,
            guest_phys_addr: None,
        }];
        let vmm = Arc::new(MultiRegionVmm {
            regions: vec![(ram_base, ram_bytes)],
            uffd: None,
            wp: false,
            stream,
            send_lock: std::sync::Mutex::new(()),
            saw_file_entry: AtomicBool::new(false),
        });
        if let Err(e) = mem_proto::send(&vmm.stream, &FromVmm::Handshake { regions }, &[]) {
            return transient_reply(format!("eager_seed handshake send: {e}"));
        }
        loop {
            match mem_proto::recv::<ToVmm>(&vmm.stream) {
                Ok((ToVmm::Map { id, region, entries }, fds)) => {
                    if let Err(e) = vmm.apply(id, region, &entries, &fds) {
                        return transient_reply(format!("eager_seed apply: {e:#}"));
                    }
                }
                Ok((ToVmm::Ready, _)) => break,
                Ok((ToVmm::Persisted { .. }, _)) => {
                    return transient_reply("eager_seed unexpected Persisted before Ready");
                }
                Ok((
                    ToVmm::CommitQueueAttached { .. }
                    | ToVmm::CommitQueueRefused { .. }
                    | ToVmm::CommitQueueState { .. },
                    _,
                )) => {}
                Err(e) => return transient_reply(format!("eager_seed handshake recv: {e}")),
            }
        }

        let (persisted_tx, persisted_rx) = std::sync::mpsc::channel::<Value>();
        let vmm_reader = Arc::clone(&vmm);
        let reader_thread = std::thread::spawn(move || {
            while let Ok((msg, fds)) = mem_proto::recv::<ToVmm>(&vmm_reader.stream) {
                match msg {
                    ToVmm::Map { id, region, entries } => {
                        if vmm_reader.apply(id, region, &entries, &fds).is_err() {
                            break;
                        }
                    }
                    ToVmm::Persisted { result, .. } => {
                        // Its waiter gone: the session is over.
                        let _ = persisted_tx.send(result);
                    }
                    ToVmm::Ready
                    | ToVmm::CommitQueueAttached { .. }
                    | ToVmm::CommitQueueRefused { .. }
                    | ToVmm::CommitQueueState { .. } => {}
                }
            }
        });

        let seed_pages = (ram_bytes / ps).min(4);
        let mut page_buf = vec![0u8; ps as usize];
        for p in 0..seed_pages {
            fill_fdisk_page(&mut page_buf, cell, p, seed.wrapping_add(p));
            write_mapped_page(ram_base, p, ps, &page_buf);
        }

        let priv_path = format!("/tmp/chaos-priv-{}-{cell}-{seed}.bin", std::process::id());
        let priv_file = match OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&priv_path)
        {
            Ok(f) => {
                // Cleanup: a socket path gone already, or left in /tmp, harms no later run.
                let _ = std::fs::remove_file(&priv_path);
                f
            }
            Err(e) => {
                // Its peer gone already: shut either way.
                let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
                // Closing: a reader's panic was printed; its replies are read already.
                let _ = reader_thread.join();
                return transient_reply(format!("eager_seed open priv file: {e}"));
            }
        };
        let run = 0u64..(seed_pages * ps);
        let pages =
            match mem_proto::write_private(&priv_file, std::slice::from_ref(&run), ps, |run| {
                // SAFETY: `run` lies inside `0..ram_bytes` of our exclusively owned `ram_base`.
                unsafe {
                    std::slice::from_raw_parts(
                        ram_base.as_ptr().add(run.start as usize),
                        (run.end - run.start) as usize,
                    )
                }
            }) {
                Ok(p) => p,
                Err(e) => {
                    // Its peer gone already: shut either way.
                    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
                    // Closing: a reader's panic was printed; its replies are read already.
                    let _ = reader_thread.join();
                    return transient_reply(format!("eager_seed write_private: {e}"));
                }
            };

        let send_res = {
            let _guard = vmm.send_lock.lock().expect("send_lock");
            mem_proto::send(
                &vmm.stream,
                &FromVmm::Persist { id: None, private: Some(pages) },
                &[priv_file.as_raw_fd()],
            )
        };
        let reply = if let Err(e) = send_res {
            transient_reply(format!("eager_seed persist send: {e}"))
        } else {
            match persisted_rx.recv_timeout(Duration::from_secs(3)) {
                Ok(res) => {
                    if let Some(err) = res.get("error").and_then(Value::as_str) {
                        if is_fatal_message(err) {
                            fatal_reply("extent_corrupt", format!("eager_seed persist: {err}"))
                        } else {
                            transient_reply(format!("eager_seed persist error: {err}"))
                        }
                    } else {
                        json!({ "ok": true, "seeded": true })
                    }
                }
                // Timed out: answered as a transient failure, naming the call.
                Err(_) => transient_reply("eager_seed persist timeout"),
            }
        };

        // Its peer gone already: shut either way.
        let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
        // Closing: a reader's panic was printed; its replies are read already.
        let _ = reader_thread.join();
        reply
    }

    fn vm_session_eager_disconnect(spec: &Value) -> Value {
        let Some(mem_sock) = req_str(spec, "mem_sock") else {
            return transient_reply("eager_disconnect missing mem_sock");
        };
        let ps = page_size();
        let ram_bytes = req_u64(spec, "ram_bytes", 64 * 1024).max(4 * ps).next_multiple_of(ps);
        let cell = req_u64(spec, "cell", 1);
        let seed = req_u64(spec, "seed", 1);
        let hold_ms = req_u64(spec, "hold_ms", 30).min(200);

        let ram_base = match reserve_memory(ram_bytes) {
            Ok(b) => b,
            Err(e) => return transient_reply(format!("eager_disconnect reserve: {e:#}")),
        };
        let stream = match UnixStream::connect(mem_sock) {
            Ok(s) => s,
            Err(e) => {
                // SAFETY: `ram_base` was just mapped with `ram_bytes`.
                unsafe {
                    // Unmapping what it mapped: fails only for a range not mapped.
                    let _ = libc::munmap(ram_base.as_ptr().cast(), ram_bytes as usize);
                }
                return transient_reply(format!("eager_disconnect connect: {e}"));
            }
        };
        // Not zero: can't fail.
        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
        // Not zero: can't fail.
        let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

        let regions = vec![GuestRegion {
            base_host_virt_addr: ram_base.as_ptr() as u64,
            size: ram_bytes as usize,
            offset: 0,
            page_size: ps as usize,
            pmem_id: None,
            guest_phys_addr: None,
        }];
        let vmm = Arc::new(MultiRegionVmm {
            regions: vec![(ram_base, ram_bytes)],
            uffd: None,
            wp: false,
            stream,
            send_lock: std::sync::Mutex::new(()),
            saw_file_entry: AtomicBool::new(false),
        });
        if let Err(e) = mem_proto::send(&vmm.stream, &FromVmm::Handshake { regions }, &[]) {
            return transient_reply(format!("eager_disconnect handshake send: {e}"));
        }
        loop {
            match mem_proto::recv::<ToVmm>(&vmm.stream) {
                Ok((ToVmm::Map { id, region, entries }, fds)) => {
                    if let Err(e) = vmm.apply(id, region, &entries, &fds) {
                        return transient_reply(format!("eager_disconnect apply: {e:#}"));
                    }
                }
                Ok((ToVmm::Ready, _)) => break,
                Ok((ToVmm::Persisted { .. }, _)) => {
                    return transient_reply("eager_disconnect unexpected Persisted before Ready");
                }
                Ok((
                    ToVmm::CommitQueueAttached { .. }
                    | ToVmm::CommitQueueRefused { .. }
                    | ToVmm::CommitQueueState { .. },
                    _,
                )) => {}
                Err(e) => return transient_reply(format!("eager_disconnect handshake recv: {e}")),
            }
        }

        // Verify page 0 before disconnect, leaving page 1 unfaulted so it minor-faults from the
        // pinned arena memfd only AFTER we disconnect and ShrinkMemory(0) fires concurrently!
        let got0 = read_mapped_page(ram_base, 0, ps);
        if let Err(e) = verify_fdisk_page(&got0, cell, 0, seed) {
            return fatal_reply(
                "extent_corrupt",
                format!("eager_disconnect pre-disconnect page 0 cell={cell}: {e:#}"),
            );
        }

        // Abruptly disconnect `mem_sock` while retaining our `MAP_PRIVATE` arena mapping.
        let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
        std::thread::sleep(Duration::from_millis(hold_ms));

        let got0_after = read_mapped_page(ram_base, 0, ps);
        if let Err(e) = verify_fdisk_page(&got0_after, cell, 0, seed) {
            return fatal_reply(
                "extent_corrupt",
                format!("eager_disconnect post-fence page 0 cell={cell}: {e:#}"),
            );
        }
        let got1_after = read_mapped_page(ram_base, 1, ps);
        if let Err(e) = verify_fdisk_page(&got1_after, cell, 1, seed.wrapping_add(1)) {
            return fatal_reply(
                "extent_corrupt",
                format!("eager_disconnect post-fence unfaulted page 1 cell={cell}: {e:#}"),
            );
        }
        let saw_file = vmm.saw_file_entry.load(Ordering::Acquire);
        json!({
            "ok": true,
            "disconnected": true,
            "saw_file_entry": saw_file,
        })
    }

    fn do_child_grpc_resize(
        control_sock: &str,
        tenant: u64,
        cell: u64,
        capacity: u64,
    ) -> std::result::Result<(), Value> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| transient_reply(format!("resize rt: {e}")))?;
        rt.block_on(async move {
            let mut client = tokio::time::timeout(
                Duration::from_millis(600),
                control::connect(Path::new(control_sock)),
            )
            .await
            .map_err(|_| transient_reply("resize control connect timeout"))?
            .map_err(|e| transient_reply(format!("resize control connect: {e}")))?;
            match tokio::time::timeout(
                Duration::from_millis(2000),
                client.resize_cell(proto::ResizeCellRequest { capacity, tenant, cell }),
            )
            .await
            {
                Ok(Ok(_)) => Ok(()),
                Ok(Err(status)) => Err(classify_tonic_status("MultiVmBurst.ResizeCell", &status)),
                Err(_) => Err(transient_reply("MultiVmBurst.ResizeCell timeout")),
            }
        })
    }

    fn vm_session_fdisk_uffd(spec: &Value) -> Value {
        let Some(control_sock) = req_str(spec, "control_sock") else {
            return transient_reply("fdisk_uffd missing control_sock");
        };
        let Some(vms_sock) = req_str(spec, "vms_sock") else {
            return transient_reply("fdisk_uffd missing vms_sock");
        };
        let Some(mem_sock) = req_str(spec, "mem_sock") else {
            return transient_reply("fdisk_uffd missing mem_sock");
        };
        let Some(stream_sock) = req_str(spec, "stream_sock") else {
            return transient_reply("fdisk_uffd missing stream_sock");
        };
        let tenant = req_u64(spec, "tenant", 0);
        let cell = req_u64(spec, "cell", 0);
        if cell == 0 {
            return transient_reply("fdisk_uffd requires non-zero cell");
        }
        let ps = page_size();
        let ram_bytes = req_u64(spec, "ram_bytes", 64 * 1024).max(4 * ps).next_multiple_of(ps);
        let window_bytes = req_u64(spec, "window_bytes", DEFAULT_FDISK_CAPACITY)
            .max(DEFAULT_FDISK_CAPACITY)
            .next_multiple_of(ps);
        let target_size = req_u64(spec, "target_size", DEFAULT_FDISK_CAPACITY).next_multiple_of(ps);
        let expected_min_size = req_u64(spec, "expected_min_size", 0);
        let strict_min = req_bool(spec, "strict_min", false);
        let seed = req_u64(spec, "seed", 1);
        let discard_page = req_u64(spec, "discard_page", 1);
        let disconnect_stage = req_str(spec, "disconnect_stage").unwrap_or("none");

        let (uffd, wp) = match open_userfaultfd(true) {
            Ok(fd) => (fd, true),
            // No write-protect userfaultfd here: a plain one, then none (below).
            Err(_) => match open_userfaultfd(false) {
                Ok(fd) => (fd, false),
                Err(e) => return transient_reply(format!("fdisk_uffd open_userfaultfd: {e:#}")),
            },
        };
        let ram_base = match reserve_memory(ram_bytes) {
            Ok(b) => b,
            Err(e) => return transient_reply(format!("fdisk_uffd reserve ram: {e:#}")),
        };
        let disk_base = match reserve_memory(window_bytes) {
            Ok(b) => b,
            Err(e) => {
                // SAFETY: `ram_base` was just mapped with `ram_bytes`.
                unsafe {
                    // Unmapping what it mapped: fails only for a range not mapped.
                    let _ = libc::munmap(ram_base.as_ptr().cast(), ram_bytes as usize);
                }
                return transient_reply(format!("fdisk_uffd reserve disk: {e:#}"));
            }
        };
        let stream = match UnixStream::connect(mem_sock) {
            Ok(s) => s,
            Err(e) => {
                // SAFETY: Both `ram_base` and `disk_base` were mapped above.
                unsafe {
                    // Unmapping what it mapped: fails only for a range not mapped.
                    let _ = libc::munmap(ram_base.as_ptr().cast(), ram_bytes as usize);
                    // Unmapping what it mapped: fails only for a range not mapped.
                    let _ = libc::munmap(disk_base.as_ptr().cast(), window_bytes as usize);
                }
                return transient_reply(format!("fdisk_uffd connect mem_sock: {e}"));
            }
        };
        // Not zero: can't fail.
        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
        // Not zero: can't fail.
        let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

        let regions = vec![
            GuestRegion {
                base_host_virt_addr: ram_base.as_ptr() as u64,
                size: ram_bytes as usize,
                offset: 0,
                page_size: ps as usize,
                pmem_id: None,
                guest_phys_addr: None,
            },
            GuestRegion {
                base_host_virt_addr: disk_base.as_ptr() as u64,
                size: window_bytes as usize,
                offset: 0,
                page_size: ps as usize,
                pmem_id: Some("disk0".to_owned()),
                guest_phys_addr: None,
            },
        ];
        let uffd_raw = uffd.as_raw_fd();
        let vmm = Arc::new(MultiRegionVmm {
            regions: vec![(ram_base, ram_bytes), (disk_base, window_bytes)],
            uffd: Some(uffd),
            wp,
            stream,
            send_lock: std::sync::Mutex::new(()),
            saw_file_entry: AtomicBool::new(false),
        });
        if let Err(e) = mem_proto::send(&vmm.stream, &FromVmm::Handshake { regions }, &[uffd_raw]) {
            return transient_reply(format!("fdisk_uffd handshake send: {e}"));
        }
        loop {
            match mem_proto::recv::<ToVmm>(&vmm.stream) {
                Ok((ToVmm::Map { id, region, entries }, fds)) => {
                    if let Err(e) = vmm.apply(id, region, &entries, &fds) {
                        return transient_reply(format!("fdisk_uffd handshake apply: {e:#}"));
                    }
                }
                Ok((ToVmm::Ready, _)) => break,
                Ok((ToVmm::Persisted { .. }, _)) => {
                    return transient_reply("fdisk_uffd unexpected Persisted before Ready");
                }
                Ok((
                    ToVmm::CommitQueueAttached { .. }
                    | ToVmm::CommitQueueRefused { .. }
                    | ToVmm::CommitQueueState { .. },
                    _,
                )) => {}
                Err(e) => return transient_reply(format!("fdisk_uffd handshake recv: {e}")),
            }
        }
        let vmm_reader = Arc::clone(&vmm);
        let reader_thread = std::thread::spawn(move || {
            while let Ok((msg, fds)) = mem_proto::recv::<ToVmm>(&vmm_reader.stream) {
                if let ToVmm::Map { id, region, entries } = msg
                    && vmm_reader.apply(id, region, &entries, &fds).is_err()
                {
                    break;
                }
            }
        });

        let reply = (|| -> Value {
            let cid = CellId { tenant, id: cell };
            let cell_client = match CellClient::connect_cell(Path::new(vms_sock), cid) {
                Ok(c) => c,
                Err(e) => return transient_reply(format!("fdisk_uffd connect_cell: {e:#}")),
            };
            let listener = match UnixListener::bind(stream_sock) {
                Ok(l) => l,
                Err(e) => return transient_reply(format!("fdisk_uffd bind stream_sock: {e}")),
            };
            let mut token = [0u8; doc4::STREAM_TOKEN_LEN];
            for (idx, b) in token.iter_mut().enumerate() {
                *b = ((seed.wrapping_add(idx as u64 * 31)) & 0xff) as u8;
            }
            if let Err(errno) = cell_client.guest_stream(
                false,
                false,
                token,
                Some("disk0"),
                true,
                false,
                listener.as_fd(),
            ) {
                return classify_errno("fdisk_uffd.guest_stream", errno);
            }
            drop(listener);

            let mut gs = match UnixStream::connect(stream_sock) {
                Ok(s) => s,
                Err(e) => return transient_reply(format!("fdisk_uffd connect stream_sock: {e}")),
            };
            // Not zero: can't fail.
            let _ = gs.set_read_timeout(Some(Duration::from_secs(3)));
            // Not zero: can't fail.
            let _ = gs.set_write_timeout(Some(Duration::from_secs(3)));
            if let Err(e) = gs.write_all(&token) {
                return transient_reply(format!("fdisk_uffd write token: {e}"));
            }

            // 1. INFO -> verify attached disk size.
            let info_req = fdisk_doc4_req(doc4::VIRTIO_EXTENT_T_INFO, 0, 1, &[], &[]);
            if let Err(e) = fdisk_send(&mut gs, 1, &info_req, 48 + 8) {
                return transient_reply(format!("fdisk_uffd INFO send: {e:#}"));
            }
            let (_, body, status) = match fdisk_recv(&mut gs) {
                Ok(r) => r,
                Err(e) => return transient_reply(format!("fdisk_uffd INFO recv: {e:#}")),
            };
            if status != 0 || body.len() != 48 {
                let errno = Errno::from_raw(status as i32);
                if is_fatal_errno(errno) {
                    return fatal_reply(
                        "extent_corrupt",
                        format!("CORRUPT fdisk_uffd INFO status={status} len={}", body.len()),
                    );
                }
                return transient_reply(format!(
                    "fdisk_uffd INFO status={status} len={}",
                    body.len()
                ));
            }
            let disk_size = u64::from_le_bytes(body[0..8].try_into().expect("8 bytes"));
            if disk_size == 0 || disk_size > window_bytes {
                return fatal_reply(
                    "size_regression",
                    format!("CORRUPT fdisk_uffd attached size={disk_size} window={window_bytes}"),
                );
            }
            if strict_min && disk_size < expected_min_size {
                return fatal_reply(
                    "size_regression",
                    format!(
                        "DATA_LOSS fdisk_uffd size regression cell {tenant}/{cell}: attached {disk_size} < expected_min {expected_min_size}"
                    ),
                );
            }

            let cargs = [0u8; 8];
            let total_pages = (disk_size / ps).max(1);
            let base_pages = total_pages.min(4);

            // 2a. Spread page writes across the disk to stress `block_device` radix-tree `node_pool`.
            let mut spread_pages: Vec<u64> = (0..base_pages).collect();
            if total_pages > base_pages {
                spread_pages.push(total_pages / 2);
                spread_pages.push(total_pages - 1);
            }
            spread_pages.sort_unstable();
            spread_pages.dedup();
            let mut spread_runs = Vec::with_capacity(spread_pages.len() * 16);
            let mut scratch = vec![0u8; ps as usize];
            for &p in &spread_pages {
                fill_fdisk_page(&mut scratch, cell, p, seed.wrapping_add(p).wrapping_add(0x1000));
                write_mapped_page(disk_base, p, ps, &scratch);
                spread_runs.extend_from_slice(&(p * ps).to_le_bytes());
                spread_runs.extend_from_slice(&ps.to_le_bytes());
            }
            let c_spread = fdisk_doc4_req(
                doc4::VIRTIO_EXTENT_T_COMMIT,
                doc4::VIRTIO_EXTENT_COMMIT_DIRTY,
                2,
                &cargs,
                &spread_runs,
            );
            if let Err(e) = fdisk_send(&mut gs, 2, &c_spread, 8) {
                return transient_reply(format!("fdisk_uffd spread COMMIT_DIRTY send: {e:#}"));
            }
            let (_, _, st) = match fdisk_recv(&mut gs) {
                Ok(r) => r,
                Err(e) => {
                    return transient_reply(format!("fdisk_uffd spread COMMIT_DIRTY recv: {e:#}"));
                }
            };
            if st != 0 {
                return classify_errno("fdisk_uffd.spread_commit", Errno::from_raw(st as i32));
            }

            // 2b. Overwrite base pages 0..base_pages with `seed + p` and commit.
            let mut shadow = vec![0u8; (base_pages * ps) as usize];
            for p in 0..base_pages {
                fill_fdisk_page(&mut scratch, cell, p, seed.wrapping_add(p));
                write_mapped_page(disk_base, p, ps, &scratch);
                shadow[(p * ps) as usize..((p + 1) * ps) as usize].copy_from_slice(&scratch);
            }
            if disconnect_stage == "after_resize" {
                // Durably commit `0..base_pages` before issuing the uncommitted `UNMAP` + online
                // `ResizeCell` so post-disconnect reopen can verify atomic non-leaking discard.
                let c_base = fdisk_doc4_req(
                    doc4::VIRTIO_EXTENT_T_COMMIT,
                    doc4::VIRTIO_EXTENT_COMMIT_UPLOADED,
                    3,
                    &cargs,
                    &[],
                );
                if let Err(e) = fdisk_send(&mut gs, 3, &c_base, 8) {
                    return transient_reply(format!("fdisk_uffd base COMMIT_UPLOADED send: {e:#}"));
                }
                let (_, _, st) = match fdisk_recv(&mut gs) {
                    Ok(r) => r,
                    Err(e) => {
                        return transient_reply(format!(
                            "fdisk_uffd base COMMIT_UPLOADED recv: {e:#}"
                        ));
                    }
                };
                if st != 0 {
                    return classify_errno("fdisk_uffd.base_commit", Errno::from_raw(st as i32));
                }
            } else {
                let mut base_runs = Vec::with_capacity(16);
                base_runs.extend_from_slice(&0u64.to_le_bytes());
                base_runs.extend_from_slice(&(base_pages * ps).to_le_bytes());
                let c_base = fdisk_doc4_req(
                    doc4::VIRTIO_EXTENT_T_COMMIT,
                    doc4::VIRTIO_EXTENT_COMMIT_DIRTY,
                    3,
                    &cargs,
                    &base_runs,
                );
                if let Err(e) = fdisk_send(&mut gs, 3, &c_base, 8) {
                    return transient_reply(format!("fdisk_uffd base COMMIT_DIRTY send: {e:#}"));
                }
                let (_, _, st) = match fdisk_recv(&mut gs) {
                    Ok(r) => r,
                    Err(e) => {
                        return transient_reply(format!(
                            "fdisk_uffd base COMMIT_DIRTY recv: {e:#}"
                        ));
                    }
                };
                if st != 0 {
                    return classify_errno("fdisk_uffd.base_commit", Errno::from_raw(st as i32));
                }
            }

            // 3. UNMAP (discard_disk) on page `dp` and verify immediate zeros in the window.
            let dp = discard_page % base_pages;
            let mut uargs = [0u8; 16];
            uargs[0..8].copy_from_slice(&(dp * ps).to_le_bytes());
            uargs[8..16].copy_from_slice(&ps.to_le_bytes());
            let ureq = fdisk_doc4_req(doc4::VIRTIO_EXTENT_T_UNMAP, 0, 4, &uargs, &[]);
            if let Err(e) = fdisk_send(&mut gs, 4, &ureq, 8) {
                return transient_reply(format!("fdisk_uffd UNMAP send: {e:#}"));
            }
            let (_, _, st) = match fdisk_recv(&mut gs) {
                Ok(r) => r,
                Err(e) => return transient_reply(format!("fdisk_uffd UNMAP recv: {e:#}")),
            };
            if st != 0 {
                return classify_errno("fdisk_uffd.unmap", Errno::from_raw(st as i32));
            }
            let got_dp = read_mapped_page(disk_base, dp, ps);
            if got_dp.iter().any(|&b| b != 0) {
                return fatal_reply(
                    "discard_corrupt",
                    format!(
                        "DISCARD_CORRUPT fdisk_uffd page {dp} of cell {tenant}/{cell} not zero after UNMAP"
                    ),
                );
            }

            // 4. Branch by disconnect stage.
            if disconnect_stage == "after_commit_dirty" {
                // Fire COMMIT_UPLOADED onto the wire and abruptly drop both sockets mid-flight!
                let c_full = fdisk_doc4_req(
                    doc4::VIRTIO_EXTENT_T_COMMIT,
                    doc4::VIRTIO_EXTENT_COMMIT_UPLOADED,
                    5,
                    &cargs,
                    &[],
                );
                // Fired, then dropped mid-flight on purpose: the daemon must survive a commit cut
                // off, landed or not.
                let _ = fdisk_send(&mut gs, 5, &c_full, 8);
                // Its peer gone already: shut either way.
                let _ = gs.shutdown(std::net::Shutdown::Both);
                // Its peer gone already: shut either way.
                let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
                return json!({
                    "ok": true,
                    "size": disk_size,
                    "resized": false,
                    "disconnected": true,
                    "disconnected_after_resize": false,
                    "uploaded": false,
                    "discard_page": dp,
                    "seed": seed,
                });
            }

            if disconnect_stage == "after_resize" && target_size > disk_size {
                // Dirty a neighbor page in guest RAM (uncommitted) alongside the uncommitted UNMAP,
                // run online `ResizeCell`, and abruptly disconnect WITHOUT `COMMIT_UPLOADED`.
                let live_page = if base_pages >= 2 {
                    let lp = (dp + 1) % base_pages;
                    fill_fdisk_page(&mut scratch, cell, lp, seed.wrapping_add(0x5555));
                    write_mapped_page(disk_base, lp, ps, &scratch);
                    Some(lp)
                } else {
                    None
                };
                match do_child_grpc_resize(control_sock, tenant, cell, target_size) {
                    Ok(()) => {
                        // Its peer gone already: shut either way.
                        let _ = gs.shutdown(std::net::Shutdown::Both);
                        // Its peer gone already: shut either way.
                        let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
                        return json!({
                            "ok": true,
                            "size": target_size,
                            "resized": true,
                            "disconnected": true,
                            "disconnected_after_resize": true,
                            "uploaded": false,
                            "discard_page": dp,
                            "live_page": live_page,
                            "seed": seed,
                        });
                    }
                    Err(err_val) => {
                        if err_val.get("fatal").and_then(Value::as_bool) == Some(true) {
                            return err_val;
                        }
                        // Its peer gone already: shut either way.
                        let _ = gs.shutdown(std::net::Shutdown::Both);
                        // Its peer gone already: shut either way.
                        let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
                        return json!({
                            "ok": true,
                            "size": disk_size,
                            "resized": false,
                            "disconnected": true,
                            "disconnected_after_resize": false,
                            "uploaded": false,
                            "discard_page": dp,
                            "seed": seed,
                        });
                    }
                }
            }

            // Clean full path: online ResizeCell + tail write + COMMIT_UPLOADED + byte-exact verify.
            shadow[(dp * ps) as usize..((dp + 1) * ps) as usize].fill(0);
            let mut final_size = disk_size;
            let mut resized = false;
            let mut tail_expected: Option<(u64, u64, Vec<u8>)> = None;
            if target_size > disk_size {
                match do_child_grpc_resize(control_sock, tenant, cell, target_size) {
                    Ok(()) => {
                        final_size = target_size;
                        resized = true;
                        let tail_page = (final_size / ps) - 1;
                        let tail_seed = seed.wrapping_add(99);
                        let mut tail_data = vec![0u8; ps as usize];
                        fill_fdisk_page(&mut tail_data, cell, tail_page, tail_seed);
                        write_mapped_page(disk_base, tail_page, ps, &tail_data);
                        let mut tdirty = Vec::with_capacity(16);
                        tdirty.extend_from_slice(&(tail_page * ps).to_le_bytes());
                        tdirty.extend_from_slice(&ps.to_le_bytes());
                        let c_tail = fdisk_doc4_req(
                            doc4::VIRTIO_EXTENT_T_COMMIT,
                            doc4::VIRTIO_EXTENT_COMMIT_DIRTY,
                            5,
                            &cargs,
                            &tdirty,
                        );
                        if let Err(e) = fdisk_send(&mut gs, 5, &c_tail, 8) {
                            return transient_reply(format!("fdisk_uffd tail COMMIT send: {e:#}"));
                        }
                        let (_, _, st) = match fdisk_recv(&mut gs) {
                            Ok(r) => r,
                            Err(e) => {
                                return transient_reply(format!(
                                    "fdisk_uffd tail COMMIT recv: {e:#}"
                                ));
                            }
                        };
                        if st != 0 {
                            return classify_errno(
                                "fdisk_uffd.tail_commit",
                                Errno::from_raw(st as i32),
                            );
                        }
                        tail_expected = Some((tail_page, tail_seed, tail_data));
                    }
                    Err(err_val) => {
                        if err_val.get("fatal").and_then(Value::as_bool) == Some(true) {
                            return err_val;
                        }
                    }
                }
            }

            let c_full = fdisk_doc4_req(
                doc4::VIRTIO_EXTENT_T_COMMIT,
                doc4::VIRTIO_EXTENT_COMMIT_UPLOADED,
                6,
                &cargs,
                &[],
            );
            if let Err(e) = fdisk_send(&mut gs, 6, &c_full, 8) {
                return transient_reply(format!("fdisk_uffd full COMMIT send: {e:#}"));
            }
            let (_, _, st) = match fdisk_recv(&mut gs) {
                Ok(r) => r,
                Err(e) => return transient_reply(format!("fdisk_uffd full COMMIT recv: {e:#}")),
            };
            if st != 0 {
                return classify_errno("fdisk_uffd.full_commit", Errno::from_raw(st as i32));
            }

            for p in 0..base_pages {
                let got = read_mapped_page(disk_base, p, ps);
                let exp = &shadow[(p * ps) as usize..((p + 1) * ps) as usize];
                if got.as_slice() != exp {
                    return fatal_reply(
                        "extent_corrupt",
                        format!(
                            "CORRUPT fdisk_uffd cell {tenant}/{cell} page {p} mismatch after commit"
                        ),
                    );
                }
            }
            if let Some((tail_page, _, ref exp_tail)) = tail_expected {
                let got_tail = read_mapped_page(disk_base, tail_page, ps);
                if got_tail.as_slice() != exp_tail.as_slice() {
                    return fatal_reply(
                        "extent_corrupt",
                        format!(
                            "CORRUPT fdisk_uffd cell {tenant}/{cell} tail page {tail_page} mismatch after resize+commit"
                        ),
                    );
                }
            }

            json!({
                "ok": true,
                "size": final_size,
                "resized": resized,
                "disconnected": false,
                "disconnected_after_resize": false,
                "uploaded": true,
                "discard_page": dp,
                "seed": seed,
                "tail_page": tail_expected.as_ref().map(|(p, _, _)| *p),
                "tail_seed": tail_expected.as_ref().map(|(_, s, _)| *s),
            })
        })();

        // Its peer gone already: shut either way.
        let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
        // Closing: a reader's panic was printed; its replies are read already.
        let _ = reader_thread.join();
        reply
    }

    fn vm_session_fdisk_verify_post_resize(spec: &Value) -> Value {
        let Some(vms_sock) = req_str(spec, "vms_sock") else {
            return transient_reply("verify_post_resize missing vms_sock");
        };
        let Some(mem_sock) = req_str(spec, "mem_sock") else {
            return transient_reply("verify_post_resize missing mem_sock");
        };
        let Some(stream_sock) = req_str(spec, "stream_sock") else {
            return transient_reply("verify_post_resize missing stream_sock");
        };
        let tenant = req_u64(spec, "tenant", 0);
        let cell = req_u64(spec, "cell", 0);
        let ps = page_size();
        let ram_bytes = req_u64(spec, "ram_bytes", 64 * 1024).max(4 * ps).next_multiple_of(ps);
        let expected_min_size = req_u64(spec, "expected_min_size", DEFAULT_FDISK_CAPACITY);
        let window_bytes = expected_min_size.max(DEFAULT_FDISK_CAPACITY).next_multiple_of(ps);
        let dp = req_u64(spec, "discard_page", 0);
        let live_page = req_opt_u64(spec, "live_page");
        let seed = req_u64(spec, "seed", 1);

        let (uffd, wp) = match open_userfaultfd(true) {
            Ok(fd) => (fd, true),
            // No write-protect userfaultfd here: a plain one, then none (below).
            Err(_) => match open_userfaultfd(false) {
                Ok(fd) => (fd, false),
                Err(e) => return transient_reply(format!("verify_post_resize uffd: {e:#}")),
            },
        };
        let ram_base = match reserve_memory(ram_bytes) {
            Ok(b) => b,
            Err(e) => return transient_reply(format!("verify_post_resize reserve ram: {e:#}")),
        };
        let disk_base = match reserve_memory(window_bytes) {
            Ok(b) => b,
            Err(e) => {
                // SAFETY: `ram_base` was just mapped with `ram_bytes`.
                unsafe {
                    // Unmapping what it mapped: fails only for a range not mapped.
                    let _ = libc::munmap(ram_base.as_ptr().cast(), ram_bytes as usize);
                }
                return transient_reply(format!("verify_post_resize reserve disk: {e:#}"));
            }
        };
        let stream = match UnixStream::connect(mem_sock) {
            Ok(s) => s,
            Err(e) => {
                // SAFETY: Both `ram_base` and `disk_base` were mapped above.
                unsafe {
                    // Unmapping what it mapped: fails only for a range not mapped.
                    let _ = libc::munmap(ram_base.as_ptr().cast(), ram_bytes as usize);
                    // Unmapping what it mapped: fails only for a range not mapped.
                    let _ = libc::munmap(disk_base.as_ptr().cast(), window_bytes as usize);
                }
                return transient_reply(format!("verify_post_resize connect mem_sock: {e}"));
            }
        };
        // Not zero: can't fail.
        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
        // Not zero: can't fail.
        let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

        let regions = vec![
            GuestRegion {
                base_host_virt_addr: ram_base.as_ptr() as u64,
                size: ram_bytes as usize,
                offset: 0,
                page_size: ps as usize,
                pmem_id: None,
                guest_phys_addr: None,
            },
            GuestRegion {
                base_host_virt_addr: disk_base.as_ptr() as u64,
                size: window_bytes as usize,
                offset: 0,
                page_size: ps as usize,
                pmem_id: Some("disk0".to_owned()),
                guest_phys_addr: None,
            },
        ];
        let uffd_raw = uffd.as_raw_fd();
        let vmm = Arc::new(MultiRegionVmm {
            regions: vec![(ram_base, ram_bytes), (disk_base, window_bytes)],
            uffd: Some(uffd),
            wp,
            stream,
            send_lock: std::sync::Mutex::new(()),
            saw_file_entry: AtomicBool::new(false),
        });
        if let Err(e) = mem_proto::send(&vmm.stream, &FromVmm::Handshake { regions }, &[uffd_raw]) {
            return transient_reply(format!("verify_post_resize handshake send: {e}"));
        }
        loop {
            match mem_proto::recv::<ToVmm>(&vmm.stream) {
                Ok((ToVmm::Map { id, region, entries }, fds)) => {
                    if let Err(e) = vmm.apply(id, region, &entries, &fds) {
                        return transient_reply(format!("verify_post_resize apply: {e:#}"));
                    }
                }
                Ok((ToVmm::Ready, _)) => break,
                Ok((ToVmm::Persisted { .. }, _)) => {
                    return transient_reply("verify_post_resize unexpected Persisted");
                }
                Ok((
                    ToVmm::CommitQueueAttached { .. }
                    | ToVmm::CommitQueueRefused { .. }
                    | ToVmm::CommitQueueState { .. },
                    _,
                )) => {}
                Err(e) => {
                    return transient_reply(format!("verify_post_resize handshake recv: {e}"));
                }
            }
        }
        let vmm_reader = Arc::clone(&vmm);
        let reader_thread = std::thread::spawn(move || {
            while let Ok((msg, fds)) = mem_proto::recv::<ToVmm>(&vmm_reader.stream) {
                if let ToVmm::Map { id, region, entries } = msg
                    && vmm_reader.apply(id, region, &entries, &fds).is_err()
                {
                    break;
                }
            }
        });

        let reply = (|| -> Value {
            let cid = CellId { tenant, id: cell };
            let cell_client = match CellClient::connect_cell(Path::new(vms_sock), cid) {
                Ok(c) => c,
                Err(e) => {
                    return transient_reply(format!("verify_post_resize connect_cell: {e:#}"));
                }
            };
            let listener = match UnixListener::bind(stream_sock) {
                Ok(l) => l,
                Err(e) => return transient_reply(format!("verify_post_resize bind: {e}")),
            };
            let mut token = [0u8; doc4::STREAM_TOKEN_LEN];
            for (idx, b) in token.iter_mut().enumerate() {
                *b = ((seed.wrapping_add(idx as u64 * 37)) & 0xff) as u8;
            }
            if let Err(errno) = cell_client.guest_stream(
                false,
                false,
                token,
                Some("disk0"),
                true,
                false,
                listener.as_fd(),
            ) {
                return classify_errno("verify_post_resize.guest_stream", errno);
            }
            drop(listener);

            let mut gs = match UnixStream::connect(stream_sock) {
                Ok(s) => s,
                Err(e) => return transient_reply(format!("verify_post_resize connect gs: {e}")),
            };
            // Not zero: can't fail.
            let _ = gs.set_read_timeout(Some(Duration::from_secs(3)));
            // Not zero: can't fail.
            let _ = gs.set_write_timeout(Some(Duration::from_secs(3)));
            if let Err(e) = gs.write_all(&token) {
                return transient_reply(format!("verify_post_resize token: {e}"));
            }

            let info_req = fdisk_doc4_req(doc4::VIRTIO_EXTENT_T_INFO, 0, 1, &[], &[]);
            if let Err(e) = fdisk_send(&mut gs, 1, &info_req, 48 + 8) {
                return transient_reply(format!("verify_post_resize INFO send: {e:#}"));
            }
            let (_, body, status) = match fdisk_recv(&mut gs) {
                Ok(r) => r,
                Err(e) => return transient_reply(format!("verify_post_resize INFO recv: {e:#}")),
            };
            if status != 0 || body.len() != 48 {
                return classify_errno("verify_post_resize.info", Errno::from_raw(status as i32));
            }
            let disk_size = u64::from_le_bytes(body[0..8].try_into().expect("8 bytes"));
            if disk_size < expected_min_size {
                return fatal_reply(
                    "resize_lost_on_reopen",
                    format!(
                        "DATA_LOSS resize lost after abrupt disconnect on cell {tenant}/{cell}: got {disk_size} < expected_min {expected_min_size}"
                    ),
                );
            }

            // Uncommitted UNMAP on `dp` MUST NOT have been committed by `resize_disk`.
            if (dp + 1).saturating_mul(ps) <= disk_size {
                let got_dp = read_mapped_page(disk_base, dp, ps);
                if let Err(e) = verify_fdisk_page(&got_dp, cell, dp, seed.wrapping_add(dp)) {
                    return fatal_reply(
                        "discard_corrupt",
                        format!(
                            "DISCARD_CORRUPT uncommitted UNMAP leaked across resize_disk on cell {tenant}/{cell} page {dp}: {e:#}"
                        ),
                    );
                }
            }
            // Uncommitted dirty neighbor `lp` must hold either its pre-dirty committed bytes or its
            // post-dirty bytes — never zeros or torn garbage.
            if let Some(lp) = live_page
                && (lp + 1).saturating_mul(ps) <= disk_size
            {
                let got_lp = read_mapped_page(disk_base, lp, ps);
                let ok_old = verify_fdisk_page(&got_lp, cell, lp, seed.wrapping_add(lp)).is_ok();
                let ok_new =
                    verify_fdisk_page(&got_lp, cell, lp, seed.wrapping_add(0x5555)).is_ok();
                if !ok_old && !ok_new {
                    return fatal_reply(
                        "extent_corrupt",
                        format!(
                            "CORRUPT cell {tenant}/{cell} neighbor page {lp} corrupted after resize_disk + abrupt disconnect"
                        ),
                    );
                }
            }
            json!({ "ok": true, "size": disk_size })
        })();

        // Its peer gone already: shut either way.
        let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
        // Closing: a reader's panic was printed; its replies are read already.
        let _ = reader_thread.join();
        reply
    }

    fn spawn_vm_session_child(spec: Value, timeout: Duration) -> Value {
        let exe = match std::env::current_exe() {
            Ok(p) => p,
            Err(e) => return transient_reply(format!("current_exe: {e}")),
        };
        let spec_str = match serde_json::to_string(&spec) {
            Ok(s) => s,
            Err(e) => return transient_reply(format!("serialize vm-session spec: {e}")),
        };
        let mut child = match std::process::Command::new(exe)
            .arg("vm-session")
            .arg("--spec")
            .arg(&spec_str)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => return transient_reply(format!("spawn vm-session: {e}")),
        };
        let deadline = Instant::now() + timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        // Exited already: nothing to kill; answered as a timeout.
                        let _ = child.kill();
                        // Reaped already, or killed just now: answered as a timeout.
                        let _ = child.wait();
                        return transient_reply("vm-session timeout");
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    // Exited already: nothing to kill; answered as a timeout.
                    let _ = child.kill();
                    // Reaped already, or killed just now: answered as a timeout.
                    let _ = child.wait();
                    return transient_reply(format!("vm-session try_wait: {e}"));
                }
            }
        };
        let mut out = String::new();
        if let Some(mut stdout) = child.stdout.take() {
            // Its output cut short: no reply line in it, answered as such below.
            let _ = stdout.read_to_string(&mut out);
        }
        for line in out.lines().rev() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                return val;
            }
        }
        if is_fatal_message(&out) {
            return fatal_reply("extent_corrupt", format!("vm-session fatal output: {out}"));
        }
        // A panic (Rust's exit code 101) is the client's bug: fatal, never a pass. Killed by a
        // signal (a SIGBUS once its daemon is gone, as chaos makes it) or exited otherwise
        // without a reply: transient, its status named.
        if status.code() == Some(101) {
            return harness_panic(format!("vm-session panicked: {status}"));
        }
        transient_reply(format!("vm-session exited without JSON reply: {status}"))
    }

    async fn serve_memory_with_retry(
        state: &AgentState,
        control: &mut CladefsdClient<Channel>,
        tenant: u64,
        cell: u64,
        mem_sock: &Path,
    ) -> std::result::Result<(), (bool, Value)> {
        let mut last_not_found = false;
        for attempt in 0..5 {
            let res = tokio::time::timeout(
                DEFAULT_RPC_TIMEOUT,
                control.serve_memory(proto::ServeMemoryRequest {
                    tenant,
                    cell,
                    socket: mem_sock.to_string_lossy().into_owned(),
                    persist_deadline_ms: 15_000,
                    uid: None,
                    gid: None,
                    connect_deadline_ms: 15_000,
                    diff_files: Vec::new(),
                }),
            )
            .await;
            match res {
                Ok(Ok(_)) => return Ok(()),
                Ok(Err(status)) => {
                    if is_transport_status(&status) {
                        state.invalidate_control().await;
                    }
                    let errno = control::errno(&status);
                    if matches!(errno, Some(Errno::EBUSY)) && attempt < 4 {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        continue;
                    }
                    if matches!(errno, Some(Errno::ENOENT)) || status.code() == Code::NotFound {
                        last_not_found = true;
                    }
                    return Err((
                        last_not_found,
                        classify_tonic_status("MultiVmBurst.serve_memory", &status),
                    ));
                }
                // Timed out: answered as a transient failure, naming the call.
                Err(_) => {
                    state.invalidate_control().await;
                    return Err((false, transient_reply("MultiVmBurst.serve_memory timeout")));
                }
            }
        }
        Err((last_not_found, transient_reply("MultiVmBurst.serve_memory busy")))
    }

    async fn ensure_seeded_eager_cell(
        state: &Arc<AgentState>,
        slot: usize,
        seed: u64,
    ) -> std::result::Result<(u64, u64, u64), Value> {
        if let Some(existing) = state.seeded_eager_cells.lock().await[slot] {
            return Ok(existing);
        }
        let ps = page_size();
        let ram_bytes = (64 * 1024u64).max(4 * ps).next_multiple_of(ps);
        let mut control = state.control_client().await.map_err(transient_reply)?;
        let created = match tokio::time::timeout(
            DEFAULT_RPC_TIMEOUT,
            control.create_cell(proto::CreateCellRequest {
                capacity: ram_bytes,
                token: None,
                tenant: 0,
                cell: 0,
                kind: proto::CellKind::Memory as i32,
                fsync: proto::FsyncLevel::Ordered as i32,
                upload_interval_ms: None,
                fast_wal: None,
                ephemeral: true,
            }),
        )
        .await
        {
            Ok(Ok(r)) => r.into_inner(),
            Ok(Err(status)) => {
                if is_transport_status(&status) {
                    state.invalidate_control().await;
                }
                return Err(classify_tonic_status("MultiVmBurst.create_eager_mem", &status));
            }
            // Timed out: answered as a transient failure, naming the call.
            Err(_) => {
                state.invalidate_control().await;
                return Err(transient_reply("MultiVmBurst.create_eager_mem timeout"));
            }
        };
        let (tenant, cell) = (created.tenant, created.cell);
        let uniq = state.tmp_seq.fetch_add(1, Ordering::Relaxed);
        let mem_sock =
            PathBuf::from(format!("/tmp/chaos-eseed-{}-{uniq}.sock", std::process::id()));
        // Cleanup: a socket path gone already, or left in /tmp, harms no later run.
        let _ = std::fs::remove_file(&mem_sock);
        if let Err((_, err_val)) =
            serve_memory_with_retry(state, &mut control, tenant, cell, &mem_sock).await
        {
            // Cleanup: a socket path gone already, or left in /tmp, harms no later run.
            let _ = std::fs::remove_file(&mem_sock);
            // Cleanup, best effort: a temporary cell left is swept with its host.
            let _ = tokio::time::timeout(
                Duration::from_millis(800),
                control.delete_cell(proto::DeleteCellRequest { tenant, cell }),
            )
            .await;
            return Err(err_val);
        }
        let spec = json!({
            "mode": "eager_seed",
            "mem_sock": mem_sock.to_string_lossy(),
            "ram_bytes": ram_bytes,
            "cell": cell,
            "seed": seed,
        });
        let res = tokio::task::spawn_blocking(move || {
            spawn_vm_session_child(spec, Duration::from_secs(5))
        })
        .await
        // A panic of its blocking task: a fatal answer naming it (harness_panic).
        .unwrap_or_else(|e| harness_panic(format!("eager_seed join: {e}")));
        // Cleanup: a socket path gone already, or left in /tmp, harms no later run.
        let _ = std::fs::remove_file(&mem_sock);
        if res.get("ok").and_then(Value::as_bool) != Some(true) {
            // Cleanup, best effort: a temporary cell left is swept with its host.
            let _ = tokio::time::timeout(
                Duration::from_millis(800),
                control.delete_cell(proto::DeleteCellRequest { tenant, cell }),
            )
            .await;
            return Err(res);
        }
        state.seeded_eager_cells.lock().await[slot] = Some((tenant, cell, seed));
        Ok((tenant, cell, seed))
    }

    async fn op_multi_vm_burst(state: &Arc<AgentState>, req: &Value) -> Value {
        let seed = req_u64(req, "seed", 1);
        let shrink_rounds = req_u64(req, "shrink_rounds", 3).clamp(1, 6);
        let ps = page_size();
        let ram_bytes = (64 * 1024u64).max(4 * ps).next_multiple_of(ps);

        #[derive(Clone)]
        struct BurstCellReq {
            tenant: u64,
            cell: u64,
            new_size: u64,
            expected_min_size: u64,
            strict_min: bool,
            discard_page: u64,
            tracked: bool,
        }

        let mut requested_cells: Vec<BurstCellReq> = Vec::new();
        if let Some(arr) = req.get("cells").and_then(Value::as_array) {
            for item in arr.iter().take(4) {
                let tenant = req_u64(item, "tenant", 0);
                let cell = req_u64(item, "cell", 0);
                if cell != 0 {
                    requested_cells.push(BurstCellReq {
                        tenant,
                        cell,
                        new_size: req_u64(item, "new_size", 0),
                        expected_min_size: req_u64(item, "expected_min_size", 0),
                        strict_min: req_bool(item, "strict_min", false),
                        discard_page: req_u64(item, "discard_page", 1),
                        tracked: true,
                    });
                }
            }
        }
        requested_cells.sort_by_key(|c| (c.tenant, c.cell));
        requested_cells.dedup_by_key(|c| (c.tenant, c.cell));

        // Lock tracked cells in canonical `(tenant, cell)` order and drop any cached `CellClient`.
        let mut _io_guards = Vec::with_capacity(requested_cells.len());
        for c in &requested_cells {
            let lock = state.cell_io_lock((c.tenant, c.cell)).await;
            _io_guards.push(lock.lock_owned().await);
            // Whether it was open: closed now either way; no error.
            let _ = state.close_cell_now((c.tenant, c.cell)).await;
        }

        let mut control = match state.control_client().await {
            Ok(c) => c,
            Err(e) => return transient_reply(e),
        };

        // Always aim for 4 concurrent UFFD F_DISK sessions + 2 concurrent Eager ServeMemory sessions
        // (= 6 simultaneous VM sessions on this host!).
        let mut temp_cells: Vec<(u64, u64)> = Vec::new();
        let mut temp_socks: Vec<PathBuf> = Vec::new();

        struct PreparedUffd {
            req: BurstCellReq,
            spec: Value,
        }
        struct PreparedEager {
            spec: Value,
        }

        let mut uffd_sessions: Vec<PreparedUffd> = Vec::new();
        let mut eager_sessions: Vec<PreparedEager> = Vec::new();

        // Fill up to 4 F_DISK slots using temporary ephemeral disk cells if fewer tracked cells
        // currently reside on this host.
        let mut fdisk_candidates = requested_cells;
        while fdisk_candidates.len() < 4 {
            match tokio::time::timeout(
                DEFAULT_RPC_TIMEOUT,
                control.create_cell(proto::CreateCellRequest {
                    capacity: DEFAULT_FDISK_CAPACITY,
                    token: None,
                    tenant: 0,
                    cell: 0,
                    kind: proto::CellKind::Disk as i32,
                    fsync: proto::FsyncLevel::Ordered as i32,
                    upload_interval_ms: None,
                    fast_wal: None,
                    ephemeral: true,
                }),
            )
            .await
            {
                Ok(Ok(resp)) => {
                    let r = resp.into_inner();
                    temp_cells.push((r.tenant, r.cell));
                    fdisk_candidates.push(BurstCellReq {
                        tenant: r.tenant,
                        cell: r.cell,
                        new_size: DEFAULT_FDISK_CAPACITY + (256 * 1024),
                        expected_min_size: DEFAULT_FDISK_CAPACITY,
                        strict_min: false,
                        discard_page: (fdisk_candidates.len() as u64) % 4,
                        tracked: false,
                    });
                }
                Ok(Err(status)) => {
                    if is_transport_status(&status) {
                        state.invalidate_control().await;
                    }
                    let v = classify_tonic_status("MultiVmBurst.create_temp_disk", &status);
                    if v.get("fatal").and_then(Value::as_bool) == Some(true) {
                        return v;
                    }
                    break;
                }
                // Timed out: the control channel remade; this step of the burst ends early.
                Err(_) => {
                    state.invalidate_control().await;
                    break;
                }
            }
        }

        // Prepare ServeMemory sockets for all 4 UFFD F_DISK sessions before launching children so
        // all 6 VMs connect and hammer `cladefsd` simultaneously!
        for (idx, cand) in fdisk_candidates.into_iter().enumerate() {
            let stat = match tokio::time::timeout(
                DEFAULT_RPC_TIMEOUT,
                control.stat_cell(proto::StatCellRequest { tenant: cand.tenant, cell: cand.cell }),
            )
            .await
            {
                Ok(Ok(r)) => r.into_inner(),
                Ok(Err(status)) => {
                    if is_transport_status(&status) {
                        state.invalidate_control().await;
                    }
                    let v = classify_tonic_status("MultiVmBurst.stat", &status);
                    if v.get("fatal").and_then(Value::as_bool) == Some(true) {
                        return v;
                    }
                    continue;
                }
                // Timed out: the control channel remade; this step of the burst ends early.
                Err(_) => {
                    state.invalidate_control().await;
                    continue;
                }
            };
            if cand.strict_min && stat.capacity < cand.expected_min_size {
                return fatal_reply(
                    "size_regression",
                    format!(
                        "DATA_LOSS size regression on density fdisk cell {}/{}: stat={} < expected_min={}",
                        cand.tenant, cand.cell, stat.capacity, cand.expected_min_size
                    ),
                );
            }
            let cur_cap = stat.capacity.max(ps).next_multiple_of(ps);
            let target_size = if cand.new_size > cur_cap {
                cand.new_size.min(MAX_FDISK_CAPACITY).next_multiple_of(ps)
            } else if cur_cap < MAX_FDISK_CAPACITY {
                (cur_cap + (256 * 1024u64).max(ps)).min(MAX_FDISK_CAPACITY).next_multiple_of(ps)
            } else {
                cur_cap
            };
            let window_bytes =
                target_size.max(cur_cap).max(DEFAULT_FDISK_CAPACITY).next_multiple_of(ps);

            let mem_resp = match tokio::time::timeout(
                DEFAULT_RPC_TIMEOUT,
                control.create_cell(proto::CreateCellRequest {
                    capacity: ram_bytes,
                    token: None,
                    tenant: 0,
                    cell: 0,
                    kind: proto::CellKind::Memory as i32,
                    fsync: proto::FsyncLevel::Ordered as i32,
                    upload_interval_ms: None,
                    fast_wal: None,
                    ephemeral: true,
                }),
            )
            .await
            {
                Ok(Ok(r)) => r.into_inner(),
                Ok(Err(status)) => {
                    if is_transport_status(&status) {
                        state.invalidate_control().await;
                    }
                    let v = classify_tonic_status("MultiVmBurst.create_mem", &status);
                    if v.get("fatal").and_then(Value::as_bool) == Some(true) {
                        return v;
                    }
                    continue;
                }
                // Timed out: the control channel remade; this step of the burst ends early.
                Err(_) => {
                    state.invalidate_control().await;
                    continue;
                }
            };
            let mem_cid = (mem_resp.tenant, mem_resp.cell);
            temp_cells.push(mem_cid);

            let uniq = state.tmp_seq.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let mem_sock = PathBuf::from(format!("/tmp/chaos-dmem-{pid}-{uniq}.sock"));
            let stream_sock = PathBuf::from(format!("/tmp/chaos-dfdisk-{pid}-{uniq}.sock"));
            // Cleanup: a socket path gone already, or left in /tmp, harms no later run.
            let _ = std::fs::remove_file(&mem_sock);
            // Cleanup: a socket path gone already, or left in /tmp, harms no later run.
            let _ = std::fs::remove_file(&stream_sock);
            temp_socks.push(mem_sock.clone());
            temp_socks.push(stream_sock.clone());

            if let Err((_, err_val)) =
                serve_memory_with_retry(state, &mut control, mem_cid.0, mem_cid.1, &mem_sock).await
            {
                if err_val.get("fatal").and_then(Value::as_bool) == Some(true) {
                    return err_val;
                }
                continue;
            }

            let disconnect_stage = match idx {
                0 => "none",
                1 => "after_resize",
                2 => {
                    if seed.is_multiple_of(2) {
                        "after_commit_dirty"
                    } else {
                        "none"
                    }
                }
                _ => {
                    if seed.is_multiple_of(3) {
                        "after_resize"
                    } else {
                        "none"
                    }
                }
            };
            let cell_seed = seed.wrapping_add((idx as u64 + 1) * 0x10001).max(1);
            let spec = json!({
                "mode": "fdisk_uffd",
                "control_sock": state.control_sock.to_string_lossy(),
                "vms_sock": state.vms_sock.to_string_lossy(),
                "mem_sock": mem_sock.to_string_lossy(),
                "stream_sock": stream_sock.to_string_lossy(),
                "tenant": cand.tenant,
                "cell": cand.cell,
                "ram_bytes": ram_bytes,
                "window_bytes": window_bytes,
                "target_size": target_size,
                "expected_min_size": cand.expected_min_size,
                "strict_min": cand.strict_min,
                "seed": cell_seed,
                "discard_page": cand.discard_page,
                "disconnect_stage": disconnect_stage,
            });
            uffd_sessions.push(PreparedUffd { req: cand, spec });
        }

        // Prepare 2 concurrent Eager ServeMemory sessions to hammer `16cce816b` eager-VM exit
        // fencing under concurrent `ShrinkMemory(0)` governor pressure!
        for slot in 0..2 {
            let eager_seed = seed.wrapping_add((slot as u64 + 1) * 997).max(1);
            let (e_tenant, e_cell, e_seed) =
                match ensure_seeded_eager_cell(state, slot, eager_seed).await {
                    Ok(triple) => triple,
                    Err(err_val) => {
                        if err_val.get("fatal").and_then(Value::as_bool) == Some(true) {
                            return err_val;
                        }
                        continue;
                    }
                };
            let uniq = state.tmp_seq.fetch_add(1, Ordering::Relaxed);
            let mem_sock =
                PathBuf::from(format!("/tmp/chaos-deager-{}-{uniq}.sock", std::process::id()));
            // Cleanup: a socket path gone already, or left in /tmp, harms no later run.
            let _ = std::fs::remove_file(&mem_sock);
            temp_socks.push(mem_sock.clone());
            match serve_memory_with_retry(state, &mut control, e_tenant, e_cell, &mem_sock).await {
                Ok(()) => {}
                Err((not_found, err_val)) => {
                    if not_found {
                        state.seeded_eager_cells.lock().await[slot] = None;
                    }
                    if err_val.get("fatal").and_then(Value::as_bool) == Some(true) {
                        return err_val;
                    }
                    continue;
                }
            }
            let spec = json!({
                "mode": "eager_disconnect",
                "mem_sock": mem_sock.to_string_lossy(),
                "ram_bytes": ram_bytes,
                "cell": e_cell,
                "seed": e_seed,
                "hold_ms": 25 + ((seed + slot as u64 * 17) % 35),
            });
            eager_sessions.push(PreparedEager { spec });
        }

        let uffd_count = uffd_sessions.len() as u64;
        let eager_count = eager_sessions.len() as u64;
        let vms_started = uffd_count + eager_count;

        // Launch all UFFD + Eager child VM sessions simultaneously alongside ShrinkMemory(0) pressure!
        let mut uffd_handles = Vec::with_capacity(uffd_sessions.len());
        for s in uffd_sessions {
            let req_meta = s.req;
            let spec = s.spec;
            uffd_handles.push(tokio::spawn(async move {
                let res = tokio::task::spawn_blocking(move || {
                    spawn_vm_session_child(spec, Duration::from_secs(6))
                })
                .await
                // A panic of its blocking task: a fatal answer naming it (harness_panic).
                .unwrap_or_else(|e| harness_panic(format!("uffd child join: {e}")));
                (req_meta, res)
            }));
        }

        let mut eager_handles = Vec::with_capacity(eager_sessions.len());
        for s in eager_sessions {
            let spec = s.spec;
            eager_handles.push(tokio::spawn(async move {
                tokio::task::spawn_blocking(move || {
                    spawn_vm_session_child(spec, Duration::from_secs(5))
                })
                .await
                // A panic of its blocking task: a fatal answer naming it (harness_panic).
                .unwrap_or_else(|e| harness_panic(format!("eager child join: {e}")))
            }));
        }

        // Concurrent governor pressure task firing ShrinkMemory(0) while all 6 VMs are active!
        let shrink_state = Arc::clone(state);
        let shrink_handle = tokio::spawn(async move {
            let mut completed = 0u64;
            let mut fatal_err: Option<Value> = None;
            for r in 0..shrink_rounds {
                tokio::time::sleep(Duration::from_millis(12)).await;
                let Ok(mut c) = shrink_state.control_client().await else {
                    continue;
                };
                let target_bytes = if r.is_multiple_of(2) { 0 } else { 4 * 1024 * 1024 };
                match tokio::time::timeout(
                    Duration::from_millis(1500),
                    c.shrink_memory(proto::ShrinkMemoryRequest { tenant: None, target_bytes }),
                )
                .await
                {
                    Ok(Ok(_)) => completed += 1,
                    Ok(Err(status)) => {
                        if is_transport_status(&status) {
                            shrink_state.invalidate_control().await;
                        }
                        let v = classify_tonic_status("MultiVmBurst.ShrinkMemory", &status);
                        if v.get("fatal").and_then(Value::as_bool) == Some(true) {
                            fatal_err = Some(v);
                            break;
                        }
                    }
                    // Timed out: the control channel remade; the next round tries again.
                    Err(_) => {
                        shrink_state.invalidate_control().await;
                    }
                }
            }
            (completed, fatal_err)
        });

        let mut uffd_results = Vec::with_capacity(uffd_handles.len());
        let mut uffd_panic = None;
        for h in uffd_handles {
            match h.await {
                Ok(pair) => uffd_results.push(pair),
                // Its panic fails the burst, after any fatal answer (below).
                Err(err) => uffd_panic = Some(harness_panic(format!("uffd child task: {err}"))),
            }
        }
        let mut eager_results = Vec::with_capacity(eager_handles.len());
        for h in eager_handles {
            eager_results.push(match h.await {
                Ok(res) => res,
                // Its panic answered as a failed reply, naming it, as the uffd children's are.
                Err(err) => harness_panic(format!("eager child task: {err}")),
            });
        }
        let (shrinks_done, shrink_fatal, shrink_panic) = match shrink_handle.await {
            Ok((done, fatal)) => (done, fatal, None),
            // Its panic fails the burst, after any fatal answer of the VMs' (below).
            Err(err) => (0, None, Some(harness_panic(format!("MultiVmBurst shrink task: {err}")))),
        };

        // Clean up temp sockets right away; keep temp cells until post-burst reopen checks finish.
        for sock in &temp_socks {
            // Cleanup: a socket path gone already, or left in /tmp, harms no later run.
            let _ = std::fs::remove_file(sock);
        }

        // Propagate any fatal answer, ShrinkMemory's or a VM's, immediately; then a task's panic,
        // a fatal answer too.
        let is_fatal = |res: &&Value| res.get("fatal").and_then(Value::as_bool) == Some(true);
        let is_found =
            |res: &&Value| is_fatal(res) && req_str(res, "kind") != Some("harness_panic");
        let vm_results = || eager_results.iter().chain(uffd_results.iter().map(|(_, res)| res));
        let failed = shrink_fatal
            .or_else(|| vm_results().find(is_found).cloned())
            .or_else(|| vm_results().find(is_fatal).cloned())
            .or(uffd_panic)
            .or(shrink_panic);
        if let Some(failed) = failed {
            for &(t, c) in &temp_cells {
                // Cleanup, best effort: a temporary cell left is swept with its host.
                let _ = tokio::time::timeout(
                    Duration::from_millis(400),
                    control.delete_cell(proto::DeleteCellRequest { tenant: t, cell: c }),
                )
                .await;
            }
            return failed;
        }

        let mut disconnects = 0u64;
        let mut resizes = 0u64;
        for res in &eager_results {
            if res.get("ok").and_then(Value::as_bool) == Some(true)
                && req_bool(res, "disconnected", false)
            {
                disconnects += 1;
            }
        }

        let mut cell_summaries: Vec<Value> = Vec::new();
        for (req_meta, res) in uffd_results {
            if res.get("ok").and_then(Value::as_bool) != Some(true) {
                continue;
            }
            let final_size = req_u64(&res, "size", req_meta.expected_min_size);
            let resized = req_bool(&res, "resized", false);
            let disconnected = req_bool(&res, "disconnected", false);
            let disconnected_after_resize = req_bool(&res, "disconnected_after_resize", false);
            let mut uploaded = req_bool(&res, "uploaded", false);
            let dp = req_u64(&res, "discard_page", req_meta.discard_page);
            let cell_seed = req_u64(&res, "seed", seed);
            let live_page = req_opt_u64(&res, "live_page");
            if disconnected {
                disconnects += 1;
            }
            if resized {
                resizes += 1;
            }

            // Immediate reopen durability + atomicity verification after online `ResizeCell`
            // (including across abrupt mid-flight disconnect without `COMMIT_UPLOADED`!).
            if resized {
                match tokio::time::timeout(
                    DEFAULT_RPC_TIMEOUT,
                    control.stat_cell(proto::StatCellRequest {
                        tenant: req_meta.tenant,
                        cell: req_meta.cell,
                    }),
                )
                .await
                {
                    Ok(Ok(r)) => {
                        let got_cap = r.into_inner().capacity;
                        if got_cap < final_size {
                            return fatal_reply(
                                "resize_lost_on_reopen",
                                format!(
                                    "DATA_LOSS density resize lost on reopen (StatCell) cell {}/{}: got {got_cap} < committed {final_size}",
                                    req_meta.tenant, req_meta.cell
                                ),
                            );
                        }
                    }
                    Ok(Err(status)) => {
                        if is_transport_status(&status) {
                            state.invalidate_control().await;
                        }
                        let v = classify_tonic_status("MultiVmBurst.reopen_stat", &status);
                        if v.get("fatal").and_then(Value::as_bool) == Some(true) {
                            return v;
                        }
                    }
                    // Timed out under faults: this check skipped; a fatal answer is checked above.
                    Err(_) => {}
                }

                let vms_sock2 = state.vms_sock.clone();
                let cid = CellId { tenant: req_meta.tenant, id: req_meta.cell };
                let reopen = tokio::task::spawn_blocking(move || {
                    let c = CellClient::connect_cell(&vms_sock2, cid)?;
                    let info = c.info().map_err(cladefs::Error::new)?;
                    Ok::<u64, cladefs::Error>(info.capacity)
                })
                .await;
                if let Ok(Ok(reopen_cap)) = reopen
                    && reopen_cap < final_size
                {
                    return fatal_reply(
                        "resize_lost_on_reopen",
                        format!(
                            "DATA_LOSS density resize lost on reopen (CellClient.info) cell {}/{}: got {reopen_cap} < committed {final_size}",
                            req_meta.tenant, req_meta.cell
                        ),
                    );
                }

                if disconnected_after_resize && req_meta.tracked {
                    // Verify via fresh UFFD F_DISK reopen that uncommitted UNMAP did not leak
                    // across `resize_disk` and grown size persisted atomically.
                    if let Ok(Ok(vmem)) = tokio::time::timeout(
                        DEFAULT_RPC_TIMEOUT,
                        control.create_cell(proto::CreateCellRequest {
                            capacity: ram_bytes,
                            token: None,
                            tenant: 0,
                            cell: 0,
                            kind: proto::CellKind::Memory as i32,
                            fsync: proto::FsyncLevel::Ordered as i32,
                            upload_interval_ms: None,
                            fast_wal: None,
                            ephemeral: true,
                        }),
                    )
                    .await
                    {
                        let vr = vmem.into_inner();
                        let uniq = state.tmp_seq.fetch_add(1, Ordering::Relaxed);
                        let pid = std::process::id();
                        let v_msock = PathBuf::from(format!("/tmp/chaos-dvmem-{pid}-{uniq}.sock"));
                        let v_ssock = PathBuf::from(format!("/tmp/chaos-dvstr-{pid}-{uniq}.sock"));
                        // Cleanup: a socket path gone already, or left in /tmp, harms no later run.
                        let _ = std::fs::remove_file(&v_msock);
                        // Cleanup: a socket path gone already, or left in /tmp, harms no later run.
                        let _ = std::fs::remove_file(&v_ssock);
                        if serve_memory_with_retry(
                            state,
                            &mut control,
                            vr.tenant,
                            vr.cell,
                            &v_msock,
                        )
                        .await
                        .is_ok()
                        {
                            let vspec = json!({
                                "mode": "fdisk_verify_post_resize",
                                "vms_sock": state.vms_sock.to_string_lossy(),
                                "mem_sock": v_msock.to_string_lossy(),
                                "stream_sock": v_ssock.to_string_lossy(),
                                "tenant": req_meta.tenant,
                                "cell": req_meta.cell,
                                "ram_bytes": ram_bytes,
                                "expected_min_size": final_size,
                                "discard_page": dp,
                                "live_page": live_page,
                                "seed": cell_seed,
                            });
                            let vres = tokio::task::spawn_blocking(move || {
                                spawn_vm_session_child(vspec, Duration::from_secs(5))
                            })
                            .await
                            // A panic of its blocking task: a fatal answer naming it (harness_panic).
                            .unwrap_or_else(|e| {
                                harness_panic(format!("verify_post_resize join: {e}"))
                            });
                            // Cleanup: a socket path gone already, or left in /tmp, harms no later
                            // run.
                            let _ = std::fs::remove_file(&v_msock);
                            // Cleanup: a socket path gone already, or left in /tmp, harms no later
                            // run.
                            let _ = std::fs::remove_file(&v_ssock);
                            // Cleanup, best effort: a temporary cell left is swept with its host.
                            let _ = tokio::time::timeout(
                                Duration::from_millis(800),
                                control.delete_cell(proto::DeleteCellRequest {
                                    tenant: vr.tenant,
                                    cell: vr.cell,
                                }),
                            )
                            .await;
                            if vres.get("fatal").and_then(Value::as_bool) == Some(true) {
                                return vres;
                            }
                        } else {
                            // Cleanup: a socket path gone already, or left in /tmp, harms no later
                            // run.
                            let _ = std::fs::remove_file(&v_msock);
                            // Cleanup: a socket path gone already, or left in /tmp, harms no later
                            // run.
                            let _ = std::fs::remove_file(&v_ssock);
                            // Cleanup, best effort: a temporary cell left is swept with its host.
                            let _ = tokio::time::timeout(
                                Duration::from_millis(800),
                                control.delete_cell(proto::DeleteCellRequest {
                                    tenant: vr.tenant,
                                    cell: vr.cell,
                                }),
                            )
                            .await;
                        }
                    }

                    // Upload resized root + capacity to S3 so cross-host failover & audit see it!
                    if let Ok(Ok(_)) = tokio::time::timeout(
                        DEFAULT_RPC_TIMEOUT,
                        control.sync_cell(proto::SyncCellRequest {
                            tenant: req_meta.tenant,
                            cell: req_meta.cell,
                        }),
                    )
                    .await
                    {
                        uploaded = true;
                    }
                }
            }

            if req_meta.tracked {
                cell_summaries.push(json!({
                    "tenant": req_meta.tenant,
                    "cell": req_meta.cell,
                    "ok": true,
                    "size": final_size,
                    "resized": resized,
                    "disconnected": disconnected,
                    "uploaded": uploaded,
                    "discard_page": dp,
                    "seed": cell_seed,
                    "tail_page": req_opt_u64(&res, "tail_page"),
                    "tail_seed": req_opt_u64(&res, "tail_seed"),
                }));
            }
        }

        // Delete all temporary ephemeral memory and disk cells created for this burst.
        for (t, c) in temp_cells {
            // Cleanup, best effort: a temporary cell left is swept with its host.
            let _ = tokio::time::timeout(
                Duration::from_millis(800),
                control.delete_cell(proto::DeleteCellRequest { tenant: t, cell: c }),
            )
            .await;
        }

        // Catch any `OpenCell::drop` or daemon panics immediately after the burst tears down!
        if let Some(panic_line) = state.check_panic().await {
            return json!({
                "ok": false,
                "fatal": true,
                "kind": "cladefsd_panic",
                "status": "panic",
                "error": panic_line,
            });
        }

        json!({
            "ok": true,
            "vms_started": vms_started,
            "uffd_vms": uffd_count,
            "eager_vms": eager_count,
            "disconnects": disconnects,
            "resizes": resizes,
            "shrinks": shrinks_done,
            "cells": cell_summaries,
        })
    }

    // -------------------------------------------------------------------------
    // CancelMidRpc: mid-flight future drop / Unix socket close cancellation
    // -------------------------------------------------------------------------

    async fn op_cancel_mid_rpc(state: &Arc<AgentState>, req: &Value) -> Value {
        let target_rpc = req_str(req, "target_rpc").unwrap_or("warm_version");
        let delay_ms = req_u64(req, "delay_ms", 5).min(15);
        let close_socket = req_bool(req, "close_socket", false);
        let tenant = req_u64(req, "tenant", 0);
        let cell = req_u64(req, "cell", 0);
        let version = req_u64(req, "version", 1);
        let token = req_u64(req, "token", 2);
        let peer = req_str(req, "peer").unwrap_or("10.0.0.3:7000").to_owned();
        let capacity = req_u64(req, "capacity", DEFAULT_CELL_CAPACITY);
        let seed = req_u64(req, "seed", 1);

        if target_rpc == "vms_write" {
            if cell == 0 {
                return json!({ "ok": true, "cancelled": false, "rpc": "vms_write" });
            }
            let vms_sock = state.vms_sock.clone();
            let cid = CellId { tenant, id: cell };
            let opened = tokio::task::spawn_blocking(move || {
                DaemonConnection::connect(&vms_sock)?.open_cell(cid)
            })
            .await;
            let Ok(Ok(client)) = opened else {
                return json!({ "ok": true, "cancelled": false, "rpc": "vms_write" });
            };
            let seq =
                match tokio::time::timeout(Duration::from_millis(300), client.info_async()).await {
                    Ok(Ok(info)) => info.next_sequence.max(info.sequence_floor) + 64 + (seed % 32),
                    _ => 999_000 + (seed % 1000),
                };
            let payload = build_extent_payload(client.cell(), seq, 4, seed);
            let write_fut = async {
                // Cancelled mid-flight on purpose: its outcome is not the check; the reopen after
                // is.
                let _ = client
                    .write_with_barriers_async(
                        ExtentId { cell: client.cell(), sequence: seq },
                        0,
                        &[VolatileSlice::from(payload.as_slice())],
                        WriteBarriers::default(),
                    )
                    .await;
                // Cancelled mid-flight on purpose: its outcome is not the check; the reopen after
                // is.
                let _ = client.commit_async(None, Commit::Uploaded).await;
            };
            let cancelled = tokio::select! {
                () = write_fut => false,
                () = tokio::time::sleep(Duration::from_millis(delay_ms)) => true,
            };
            // Drop `client` immediately to close the Unix socket mid-flight!
            let _ = tokio::task::spawn_blocking(move || drop(client)).await;
            return json!({
                "ok": true,
                "cancelled": cancelled,
                "rpc": "vms_write",
                "delay_ms": delay_ms,
            });
        }

        // Either open a dedicated Unix socket channel (to drop/close socket mid-RPC) or clone the
        // persistent multiplexed channel (to emit HTTP/2 RST_STREAM mid-RPC).
        let mut client = if close_socket {
            match tokio::time::timeout(
                Duration::from_millis(500),
                control::connect(&state.control_sock),
            )
            .await
            {
                Ok(Ok(c)) => c,
                _ => return transient_reply("CancelMidRpc connect failed"),
            }
        } else {
            match state.control_client().await {
                Ok(c) => c,
                Err(e) => return transient_reply(e),
            }
        };

        let sleep = tokio::time::sleep(Duration::from_millis(delay_ms));
        tokio::pin!(sleep);

        let result: Option<std::result::Result<(), Status>> = match target_rpc {
            "warm_version" => tokio::select! {
                r = client.warm_version(proto::WarmVersionRequest {
                    tenant,
                    cell: cell.max(1),
                    version: version.max(1),
                    target_tenant: None,
                }) => Some(r.map(|_| ())),
                () = &mut sleep => None,
            },
            "place_cell" => tokio::select! {
                r = client.place_cell(proto::PlaceCellRequest { token, tenant, cell: cell.max(1) }) => {
                    Some(r.map(|_| ()))
                }
                () = &mut sleep => None,
            },
            "promote" => tokio::select! {
                r = client.prepare_ephemeral_promotion(proto::PrepareEphemeralPromotionRequest {
                    tenant,
                    cell: cell.max(1),
                    token,
                }) => Some(r.map(|_| ())),
                () = &mut sleep => None,
            },
            "migrate" => tokio::select! {
                r = client.migrate_ephemeral_cell(proto::MigrateEphemeralCellRequest {
                    peer,
                    tenant,
                    cell: cell.max(1),
                }) => Some(r.map(|_| ())),
                () = &mut sleep => None,
            },
            "create_cell" => tokio::select! {
                r = client.create_cell(proto::CreateCellRequest {
                    capacity,
                    token: Some(token),
                    tenant,
                    cell,
                    kind: proto::CellKind::Disk as i32,
                    fsync: if state.fast_wal_enabled {
                        proto::FsyncLevel::FastWal as i32
                    } else {
                        proto::FsyncLevel::Ordered as i32
                    },
                    upload_interval_ms: None,
                    fast_wal: state.fast_wal_enabled.then_some(true),
                    ephemeral: false,
                }) => Some(r.map(|_| ())),
                () = &mut sleep => None,
            },
            "fork" => {
                #[allow(deprecated)]
                let freq = proto::ForkCellRequest {
                    version,
                    tenant,
                    cell: cell.max(1),
                    ephemeral: version != 0,
                    target_tenant: None,
                    persistent: Some(version == 0),
                    warm: Some(true),
                    token: None,
                    capacity: None,
                    fast_wal: None,
                    fsync: 0,
                };
                tokio::select! {
                    r = client.fork_cell(freq) => Some(r.map(|_| ())),
                    () = &mut sleep => None,
                }
            }
            "upload" => tokio::select! {
                r = client.sync_cell(proto::SyncCellRequest { tenant, cell: cell.max(1) }) => {
                    Some(r.map(|_| ()))
                }
                () = &mut sleep => None,
            },
            "resize" => tokio::select! {
                r = client.resize_cell(proto::ResizeCellRequest {
                    capacity: capacity.max(DEFAULT_FDISK_CAPACITY),
                    tenant,
                    cell: cell.max(1),
                }) => Some(r.map(|_| ())),
                () = &mut sleep => None,
            },
            "shrink_memory" => tokio::select! {
                r = client.shrink_memory(proto::ShrinkMemoryRequest {
                    tenant: None,
                    target_bytes: 0,
                }) => Some(r.map(|_| ())),
                () = &mut sleep => None,
            },
            _ => None,
        };

        // Explicitly drop `client` (closing the dedicated Unix socket if `close_socket`).
        drop(client);

        if let Some(Err(ref status)) = result {
            let classified = classify_tonic_status("CancelMidRpc", &status);
            if classified.get("fatal").and_then(Value::as_bool) == Some(true) {
                return classified;
            }
        }
        json!({
            "ok": true,
            "cancelled": result.is_none(),
            "rpc": target_rpc,
            "delay_ms": delay_ms,
            "close_socket": close_socket,
        })
    }

    // -------------------------------------------------------------------------
    // SetDiskGovernance: live disk cap / cache_cap / dirty_budget / headroom updates
    // Exercises `disks.rs::update_governance` (`disk_pool_governance_update`).
    // -------------------------------------------------------------------------

    async fn op_set_disk_governance(state: &Arc<AgentState>, req: &Value) -> Value {
        let id = req_str(req, "disk_id").unwrap_or("disk-0").to_owned();
        let cap_bytes = req.get("cap_bytes").and_then(Value::as_u64);
        let clear_cap = req_bool(req, "clear_cap", false);
        let cache_cap_bytes = req.get("cache_cap_bytes").and_then(Value::as_u64);
        let clear_cache_cap = req_bool(req, "clear_cache_cap", false);
        let dirty_budget_bytes = req.get("dirty_budget_bytes").and_then(Value::as_u64);
        let clear_dirty_budget = req_bool(req, "clear_dirty_budget", false);
        // Past a u32: no headroom percent, as if none asked.
        let headroom_percent =
            req.get("headroom_percent").and_then(Value::as_u64).and_then(|v| u32::try_from(v).ok());
        let clear_headroom = req_bool(req, "clear_headroom", false);

        let mut client = match state.control_client().await {
            Ok(c) => c,
            Err(e) => return transient_reply(e),
        };
        let grpc_req = proto::SetDiskGovernanceRequest {
            id: id.clone(),
            cap_bytes,
            clear_cap,
            cache_cap_bytes,
            clear_cache_cap,
            headroom_bytes: None,
            headroom_percent,
            clear_headroom,
            dirty_budget_bytes,
            clear_dirty_budget,
            placement: None,
        };
        match tokio::time::timeout(DEFAULT_RPC_TIMEOUT, client.set_disk_governance(grpc_req)).await
        {
            Ok(Ok(_)) => json!({ "ok": true, "disk_id": id }),
            Ok(Err(status)) => {
                if is_transport_status(&status) {
                    state.invalidate_control().await;
                }
                if status.code() == Code::NotFound {
                    return transient_reply(format!("SetDiskGovernance disk {id} not found"));
                }
                classify_tonic_status("SetDiskGovernance", &status)
            }
            // Timed out: answered as a transient failure, naming the call.
            Err(_) => {
                state.invalidate_control().await;
                transient_reply("SetDiskGovernance timeout")
            }
        }
    }

    // -------------------------------------------------------------------------
    // StreamAbuse: exercise doc-4 guest Unix stream error/supersede/backpressure paths
    // (`stream_bounds_err`, `stream_supersede`, `stream_credit_wait`, `stream_partial_write`).
    // -------------------------------------------------------------------------

    async fn op_stream_abuse(state: &Arc<AgentState>, req: &Value) -> Value {
        let tenant = req_u64(req, "tenant", 0);
        let cell = req_u64(req, "cell", 0);
        let seed = req_u64(req, "seed", 1);
        if cell == 0 {
            return transient_reply("StreamAbuse requires non-zero cell");
        }
        let vms_sock = state.vms_sock.clone();
        let pid = std::process::id();
        static ABUSE_SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = ABUSE_SEQ.fetch_add(1, Ordering::Relaxed);
        let stream_sock = PathBuf::from(format!("/tmp/cladefs-stream-abuse-{pid}-{seq}.sock"));

        let res = tokio::task::spawn_blocking(move || -> Value {
            // Cleanup: a socket path gone already, or left in /tmp, harms no later run.
            let _ = std::fs::remove_file(&stream_sock);
            let cid = CellId { tenant, id: cell };
            let cell_client = match CellClient::connect_cell(&vms_sock, cid) {
                Ok(c) => c,
                Err(e) => return transient_reply(format!("StreamAbuse connect_cell: {e:#}")),
            };
            let listener = match UnixListener::bind(&stream_sock) {
                Ok(l) => l,
                Err(e) => return transient_reply(format!("StreamAbuse bind: {e}")),
            };
            let mut token = [0u8; doc4::STREAM_TOKEN_LEN];
            for (idx, b) in token.iter_mut().enumerate() {
                *b = ((seed.wrapping_add((idx as u64).wrapping_mul(31))) & 0xff) as u8;
            }
            if let Err(errno) = cell_client.guest_stream(
                false,
                false,
                token,
                None,
                false,
                false,
                listener.as_fd(),
            ) {
                // Cleanup: a socket path gone already, or left in /tmp, harms no later run.
                let _ = std::fs::remove_file(&stream_sock);
                if is_fatal_errno(errno) {
                    return json!({
                        "ok": false,
                        "fatal": true,
                        "kind": "extent_corrupt",
                        "error": format!("StreamAbuse guest_stream fatal errno {errno:?}"),
                    });
                }
                return transient_reply(format!("StreamAbuse guest_stream: {errno:?}"));
            }
            drop(listener);

            let info_req = fdisk_doc4_req(doc4::VIRTIO_EXTENT_T_INFO, 0, 1, &[], &[]);
            let mut bounds_closed = false;
            let mut superseded = false;
            let mut pipelined_ok = 0u64;

            // 1. Out-of-bounds StreamRequest header -> `stream_bounds_err`.
            if let Ok(mut s1) = UnixStream::connect(&stream_sock) {
                // Not zero: can't fail.
                let _ = s1.set_read_timeout(Some(Duration::from_secs(2)));
                // Not zero: can't fail.
                let _ = s1.set_write_timeout(Some(Duration::from_secs(2)));
                if s1.write_all(&token).is_ok() {
                    let mut bad_hdr = [0u8; 16];
                    bad_hdr[0..8].copy_from_slice(&1u64.to_le_bytes());
                    // readable=0, writable=0 -> violates `size_of::<RequestHeader>()..=MAX_READABLE`.
                    let _ = s1.write_all(&bad_hdr);
                    let mut probe_buf = [0u8; 16];
                    match s1.read(&mut probe_buf) {
                        // No answer within its timeout: inconclusive, not counted as closed.
                        Err(err) if is_timeout(&err) => {}
                        // Closed or reset: the daemon refused the out-of-bounds request, as it
                        // should.
                        Ok(0) | Err(_) => bounds_closed = true,
                        Ok(n) => {
                            // Cleanup: a socket path gone already, or left in /tmp, harms no later
                            // run.
                            let _ = std::fs::remove_file(&stream_sock);
                            return json!({
                                "ok": false,
                                "fatal": true,
                                "kind": "protocol_violation",
                                "error": format!("StreamAbuse expected EOF on out-of-bounds header, got {n} bytes"),
                            });
                        }
                    }
                }
            }

            // 2. Concurrent second authenticated stream -> `stream_supersede`.
            if let Ok(mut s2) = UnixStream::connect(&stream_sock) {
                // Not zero: can't fail.
                let _ = s2.set_read_timeout(Some(Duration::from_secs(2)));
                // Not zero: can't fail.
                let _ = s2.set_write_timeout(Some(Duration::from_secs(2)));
                if s2.write_all(&token).is_ok()
                    && fdisk_send(&mut s2, 2, &info_req, 48 + 8).is_ok()
                    && matches!(fdisk_recv(&mut s2), Ok((_, ref b, 0)) if b.len() == 48)
                {
                    // Keep `s2` open while opening `s3` with the same token to supersede `s2`.
                    if let Ok(mut s3) = UnixStream::connect(&stream_sock) {
                        // Not zero: can't fail.
                        let _ = s3.set_read_timeout(Some(Duration::from_secs(3)));
                        // Not zero: can't fail.
                        let _ = s3.set_write_timeout(Some(Duration::from_secs(3)));
                        if s3.write_all(&token).is_ok()
                            && fdisk_send(&mut s3, 3, &info_req, 48 + 8).is_ok()
                            && matches!(fdisk_recv(&mut s3), Ok((_, ref b, 0)) if b.len() == 48)
                        {
                            let mut eof_buf = [0u8; 16];
                            // Superseded only if the old stream was closed or reset; an answer,
                            // or none within its timeout, leaves it unconfirmed.
                            superseded = match s2.read(&mut eof_buf) {
                                Ok(n) => n == 0,
                                Err(err) => !is_timeout(&err),
                            };
                            drop(s2);

                            // 3. Shrink client SO_RCVBUF and pipeline INFO requests with large
                            //    declared `writable` (512 KiB each; 280 * 512 KiB = 140 MiB >
                            //    STREAM_BYTES 64 MiB and 280 > STREAM_REQUESTS 256) before
                            //    draining replies -> `stream_partial_write` + `stream_credit_wait`.
                            let small_buf: libc::c_int = 4096;
                            // SAFETY: `s3` is a valid open UnixStream fd and `small_buf` is a
                            // properly initialized `c_int` of size `size_of::<libc::c_int>()`.
                            let _ = unsafe {
                                libc::setsockopt(
                                    s3.as_raw_fd(),
                                    libc::SOL_SOCKET,
                                    libc::SO_RCVBUF,
                                    (&raw const small_buf).cast(),
                                    size_of::<libc::c_int>() as libc::socklen_t,
                                )
                            };
                            let burst: u64 = 280;
                            let mut sent: u64 = 0;
                            for k in 0..burst {
                                let req_bytes = fdisk_doc4_req(
                                    doc4::VIRTIO_EXTENT_T_INFO,
                                    0,
                                    100 + k,
                                    &[],
                                    &[],
                                );
                                if fdisk_send(&mut s3, 100 + k, &req_bytes, 512 * 1024).is_err() {
                                    break;
                                }
                                sent += 1;
                            }
                            std::thread::sleep(Duration::from_millis(25));
                            for _ in 0..sent {
                                match fdisk_recv(&mut s3) {
                                    Ok((_, body, 0)) if body.len() == 48 => {
                                        pipelined_ok += 1;
                                    }
                                    Ok((_, body, status)) => {
                                        let errno = Errno::from_raw(status as i32);
                                        if is_fatal_errno(errno) {
                                            // Cleanup: a socket path gone already, or left in /tmp,
                                            // harms no later run.
                                            let _ = std::fs::remove_file(&stream_sock);
                                            return json!({
                                                "ok": false,
                                                "fatal": true,
                                                "kind": "extent_corrupt",
                                                "error": format!("StreamAbuse pipelined INFO fatal status={status} len={}", body.len()),
                                            });
                                        }
                                        break;
                                    }
                                    // The connection broken: the pipeline ends; what it got is
                                    // checked below.
                                    Err(_) => break,
                                }
                            }
                        }
                    }
                }
            }

            // Cleanup: a socket path gone already, or left in /tmp, harms no later run.
            let _ = std::fs::remove_file(&stream_sock);
            drop(cell_client);
            json!({
                "ok": true,
                "bounds_closed": bounds_closed,
                "superseded": superseded,
                "pipelined_ok": pipelined_ok,
            })
        })
        .await;

        match res {
            Ok(v) => v,
            Err(e) => transient_reply(format!("StreamAbuse task join: {e}")),
        }
    }

    // =========================================================================
    // ORCHESTRATE subcommand
    // =========================================================================

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Suite {
        ConcurrentControl,
        SamePathCrash,
        DiscardResize,
        MultiVmDensity,
        FullChaos,
        PressureReclaimGc,
    }

    impl Suite {
        fn parse(s: &str) -> Result<(Self, String)> {
            let suite = match s {
                "concurrent_control" => Self::ConcurrentControl,
                "same_path_crash" => Self::SamePathCrash,
                "discard_resize" => Self::DiscardResize,
                "multi_vm_density" => Self::MultiVmDensity,
                "full_chaos" | "mixed" => Self::FullChaos,
                "pressure_reclaim_gc" => Self::PressureReclaimGc,
                other => bail!(
                    "unknown --suite {other:?} (expected concurrent_control|same_path_crash|discard_resize|multi_vm_density|full_chaos|pressure_reclaim_gc|mixed)"
                ),
            };
            Ok((suite, s.to_owned()))
        }
    }

    struct OrchestrateConfig {
        hosts: [String; 2],
        peer_addrs: [String; 2],
        suite: Suite,
        suite_name: String,
        workers: usize,
        budget_ms: u64,
        model_out: PathBuf,
    }

    fn derive_peer_addr(agent_addr: &str) -> String {
        let ip = agent_addr.rsplit_once(':').map_or(agent_addr, |(h, _)| h);
        format!("{ip}:7000")
    }

    fn parse_orchestrate_args(args: &[String]) -> Result<OrchestrateConfig> {
        let mut positional = Vec::new();
        let mut suite_str = "full_chaos".to_owned();
        let mut workers: usize = 6;
        let mut budget_ms: u64 = 3000;
        let mut model_out = PathBuf::from("/tmp/chaos-model.json");

        let mut i = 0;
        while i < args.len() {
            let arg = args[i].as_str();
            if let Some(val) = arg.strip_prefix("--suite=") {
                suite_str = val.to_owned();
                i += 1;
            } else if arg == "--suite" {
                suite_str = args.get(i + 1).context("--suite requires NAME")?.clone();
                i += 2;
            } else if let Some(val) = arg.strip_prefix("--workers=") {
                workers = val.parse().context("parsing --workers")?;
                i += 1;
            } else if arg == "--workers" {
                workers = args
                    .get(i + 1)
                    .context("--workers requires N")?
                    .parse()
                    .context("parsing --workers")?;
                i += 2;
            } else if let Some(val) = arg.strip_prefix("--budget-ms=") {
                budget_ms = val.parse().context("parsing --budget-ms")?;
                i += 1;
            } else if arg == "--budget-ms" {
                budget_ms = args
                    .get(i + 1)
                    .context("--budget-ms requires MS")?
                    .parse()
                    .context("parsing --budget-ms")?;
                i += 2;
            } else if let Some(val) = arg.strip_prefix("--model-out=") {
                model_out = PathBuf::from(val);
                i += 1;
            } else if arg == "--model-out" {
                model_out = PathBuf::from(args.get(i + 1).context("--model-out requires PATH")?);
                i += 2;
            } else if arg == "--ops" {
                // Accepted for compatibility with older scripts; budget-ms governs duration.
                i += 2;
            } else if arg.starts_with("--ops=") {
                i += 1;
            } else if arg.starts_with('-') {
                bail!("unknown orchestrate flag {arg:?}\n{}", usage());
            } else {
                positional.push(arg.to_owned());
                i += 1;
            }
        }
        ensure!(
            positional.len() >= 2,
            "orchestrate requires <host_addr_1> <host_addr_2>\n{}",
            usage()
        );
        let hosts = [positional[0].clone(), positional[1].clone()];
        let peer_addrs = [derive_peer_addr(&hosts[0]), derive_peer_addr(&hosts[1])];
        let (suite, suite_name) = Suite::parse(&suite_str)?;
        Ok(OrchestrateConfig {
            hosts,
            peer_addrs,
            suite,
            suite_name,
            workers: workers.clamp(1, 32),
            budget_ms: budget_ms.max(100),
            model_out,
        })
    }

    #[derive(Default)]
    struct Probes {
        ops_completed: AtomicU64,
        commits: AtomicU64,
        cancels: AtomicU64,
        migrations: AtomicU64,
        warm_races: AtomicU64,
        place_races: AtomicU64,
        resizes: AtomicU64,
        verifies: AtomicU64,
        density_vms: AtomicU64,
        density_disconnects: AtomicU64,
    }

    impl Probes {
        fn inc_ops(&self) -> u64 {
            let v = self.ops_completed.fetch_add(1, Ordering::Relaxed) + 1;
            bucket_cell::buggify::probe("chaos_ops_completed");
            bucket_cell::buggify::probe_max("chaos_ops_completed", v);
            v
        }

        fn add_commits(&self, n: u64) {
            if n == 0 {
                return;
            }
            let v = self.commits.fetch_add(n, Ordering::Relaxed) + n;
            bucket_cell::buggify::probe("chaos_commits");
            bucket_cell::buggify::probe_max("chaos_commits", v);
        }

        fn inc_cancels(&self) {
            let v = self.cancels.fetch_add(1, Ordering::Relaxed) + 1;
            bucket_cell::buggify::probe("chaos_cancels");
            bucket_cell::buggify::probe_max("chaos_cancels", v);
        }

        fn inc_migrations(&self) {
            let v = self.migrations.fetch_add(1, Ordering::Relaxed) + 1;
            bucket_cell::buggify::probe("chaos_migrations");
            bucket_cell::buggify::probe_max("chaos_migrations", v);
        }

        fn inc_warm_races(&self) {
            let v = self.warm_races.fetch_add(1, Ordering::Relaxed) + 1;
            bucket_cell::buggify::probe("chaos_warm_races");
            bucket_cell::buggify::probe_max("chaos_warm_races", v);
        }

        fn inc_place_races(&self) {
            let v = self.place_races.fetch_add(1, Ordering::Relaxed) + 1;
            bucket_cell::buggify::probe("chaos_place_races");
            bucket_cell::buggify::probe_max("chaos_place_races", v);
        }

        fn inc_resizes(&self) {
            self.add_resizes(1);
        }

        fn add_resizes(&self, n: u64) {
            if n == 0 {
                return;
            }
            let v = self.resizes.fetch_add(n, Ordering::Relaxed) + n;
            bucket_cell::buggify::probe("chaos_resizes");
            bucket_cell::buggify::probe_max("chaos_resizes", v);
        }

        fn inc_verifies(&self) {
            let v = self.verifies.fetch_add(1, Ordering::Relaxed) + 1;
            bucket_cell::buggify::probe("chaos_verifies");
            bucket_cell::buggify::probe_max("chaos_verifies", v);
        }

        fn add_density_vms(&self, n: u64) {
            if n == 0 {
                return;
            }
            let v = self.density_vms.fetch_add(n, Ordering::Relaxed) + n;
            bucket_cell::buggify::probe("chaos_density_vms");
            bucket_cell::buggify::probe_max("chaos_density_vms", v);
        }

        fn add_density_disconnects(&self, n: u64) {
            if n == 0 {
                return;
            }
            let v = self.density_disconnects.fetch_add(n, Ordering::Relaxed) + n;
            bucket_cell::buggify::probe("chaos_density_disconnects");
            bucket_cell::buggify::probe_max("chaos_density_disconnects", v);
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum CellMode {
        Extent,
        Fdisk,
    }

    #[derive(Clone)]
    struct TrackedCell {
        logical_id: String,
        cladefs_id: Option<(u64, u64)>,
        kind: String,
        mode: CellMode,
        deleted: bool,
        expected_min_size: u64,
        expected_min_commits: u64,
        pending_ordered_commits: u64,
        bucket: String,
        owner_host_idx: usize,
        owner_gen: u64,
        token: u64,
        versions: Vec<u64>,
        last_fdisk_seed: u64,
        last_fdisk_discard_page: u64,
        last_fdisk_tail: Option<(u64, u64)>,
        fdisk_lock: Arc<tokio::sync::Mutex<()>>,
    }

    #[derive(Clone)]
    struct EphemeralCell {
        tenant: u64,
        cell: u64,
        owner_host_idx: usize,
        token: u64,
        promoted: bool,
        migrating_to: Option<(usize, u64)>,
    }

    struct SharedModel {
        suite: String,
        hosts: [String; 2],
        host_buckets: [String; 2],
        cells: Vec<TrackedCell>,
        ephemerals: Vec<EphemeralCell>,
        next_token: u64,
    }

    impl SharedModel {
        fn new(suite: Suite, suite_name: String, hosts: [String; 2]) -> Self {
            let modes: Vec<CellMode> = match suite {
                Suite::DiscardResize => vec![CellMode::Fdisk, CellMode::Fdisk, CellMode::Fdisk],
                Suite::MultiVmDensity => vec![CellMode::Fdisk; 6],
                Suite::FullChaos => vec![CellMode::Extent, CellMode::Extent, CellMode::Fdisk],
                Suite::PressureReclaimGc => vec![
                    CellMode::Extent,
                    CellMode::Extent,
                    CellMode::Extent,
                    CellMode::Fdisk,
                    CellMode::Fdisk,
                ],
                Suite::ConcurrentControl | Suite::SamePathCrash => {
                    vec![CellMode::Extent, CellMode::Extent, CellMode::Extent]
                }
            };
            let cells = modes
                .into_iter()
                .enumerate()
                .map(|(idx, mode)| TrackedCell {
                    logical_id: format!("cell-{idx}"),
                    cladefs_id: None,
                    kind: "disk".to_owned(),
                    mode,
                    deleted: false,
                    expected_min_size: 0,
                    expected_min_commits: 0,
                    pending_ordered_commits: 0,
                    bucket: "cladefs".to_owned(),
                    owner_host_idx: idx % 2,
                    owner_gen: 1,
                    token: 2 + idx as u64,
                    versions: Vec::new(),
                    last_fdisk_seed: 0,
                    last_fdisk_discard_page: 1,
                    last_fdisk_tail: None,
                    fdisk_lock: Arc::new(tokio::sync::Mutex::new(())),
                })
                .collect();
            Self {
                suite: suite_name,
                hosts,
                host_buckets: ["cladefs".to_owned(), "cladefs".to_owned()],
                cells,
                ephemerals: Vec::new(),
                next_token: 10,
            }
        }

        fn alloc_token(&mut self) -> u64 {
            let t = self.next_token;
            self.next_token += 1;
            t
        }

        fn to_output_json(&self, ops_completed: u64) -> Value {
            let cells: Vec<Value> = self
                .cells
                .iter()
                .filter_map(|c| {
                    let (tenant, cell) = c.cladefs_id?;
                    let cell_id =
                        format!("{}/{}", base32_id::Short(tenant), base32_id::Short(cell));
                    Some(json!({
                        "id": cell_id,
                        "logical_id": c.logical_id,
                        "kind": c.kind,
                        "deleted": c.deleted,
                        "expected_min_size": c.expected_min_size,
                        "expected_min_commits": c.expected_min_commits,
                        "bucket": c.bucket,
                        "owner_host": self.hosts[c.owner_host_idx],
                    }))
                })
                .collect();
            json!({
                "suite": self.suite,
                "ops_completed": ops_completed,
                "cells": cells,
            })
        }
    }

    struct OrchestrateCtx {
        cfg: OrchestrateConfig,
        model: Arc<Mutex<SharedModel>>,
        probes: Arc<Probes>,
        fatal_flag: Arc<AtomicBool>,
        fatal_msg: Arc<Mutex<Option<String>>>,
        density_burst_locks: [Arc<Mutex<()>>; 2],
        deadline: Instant,
    }

    impl OrchestrateCtx {
        async fn record_fatal(&self, kind: &str, msg: String) {
            if !self.fatal_flag.swap(true, Ordering::AcqRel) {
                bucket_cell::buggify::always_fail(kind, &msg);
                *self.fatal_msg.lock().await = Some(format!("{kind}: {msg}"));
                eprintln!("CHAOS_FATAL [{kind}]: {msg}");
            }
        }

        fn is_stopped(&self) -> bool {
            self.fatal_flag.load(Ordering::Acquire) || Instant::now() >= self.deadline
        }
    }

    /// Persistent TCP JSON-lines client per worker to both host agents.
    struct AgentClients {
        hosts: [String; 2],
        conns: [Option<(TcpStream, Vec<u8>)>; 2],
    }

    impl AgentClients {
        fn new(hosts: [String; 2]) -> Self {
            Self { hosts, conns: [None, None] }
        }

        async fn call(
            &mut self,
            ctx: &OrchestrateCtx,
            host_idx: usize,
            req: &Value,
            timeout_dur: Duration,
        ) -> Option<Value> {
            let addr = self.hosts[host_idx].clone();
            if self.conns[host_idx].is_none() {
                let connected =
                    tokio::time::timeout(Duration::from_millis(350), TcpStream::connect(&addr))
                        .await;
                let Ok(Ok(stream)) = connected else {
                    return None;
                };
                // Latency only: a connection without it still serves.
                let _ = stream.set_nodelay(true);
                self.conns[host_idx] = Some((stream, Vec::with_capacity(4096)));
            }
            let (stream, buf) = self.conns[host_idx].as_mut().expect("connected");
            let io_res = tokio::time::timeout(timeout_dur, async {
                tcp_write_json(stream, req).await?;
                tcp_read_line(stream, buf, MAX_JSON_LINE_BYTES).await
            })
            .await;

            let line = match io_res {
                Ok(Ok(Some(line))) => line,
                _ => {
                    self.conns[host_idx] = None;
                    return None;
                }
            };
            let val = match serde_json::from_str::<Value>(line.trim()) {
                Ok(v) => v,
                // An answer not JSON: the connection dropped, answered as none (lost), as chaos
                // may.
                Err(_) => {
                    self.conns[host_idx] = None;
                    return None;
                }
            };
            if val.get("fatal").and_then(Value::as_bool) == Some(true) {
                let kind = req_str(&val, "kind").unwrap_or("chaos_invariant");
                let err = req_str(&val, "error").unwrap_or("fatal agent error").to_owned();
                ctx.record_fatal(kind, format!("host={} {err}", self.hosts[host_idx])).await;
            }
            Some(val)
        }
    }

    fn run_orchestrate(args: &[String]) -> Result<()> {
        let cfg = parse_orchestrate_args(args)?;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(cfg.workers.clamp(2, 8))
            .enable_all()
            .build()
            .context("building orchestrate tokio runtime")?;
        rt.block_on(orchestrate_main(cfg))
    }

    async fn orchestrate_main(cfg: OrchestrateConfig) -> Result<()> {
        let model = Arc::new(Mutex::new(SharedModel::new(
            cfg.suite,
            cfg.suite_name.clone(),
            cfg.hosts.clone(),
        )));
        let probes = Arc::new(Probes::default());
        let fatal_flag = Arc::new(AtomicBool::new(false));
        let fatal_msg = Arc::new(Mutex::new(None));

        // 1. Wait for host agents to report Health == ok (prefer both up, require at least one).
        let mut boot_clients = AgentClients::new(cfg.hosts.clone());
        let mut ready = [false; 2];
        let boot_deadline = Instant::now() + Duration::from_secs(20);
        let mut first_ready_at: Option<Instant> = None;
        let tmp_ctx = Arc::new(OrchestrateCtx {
            cfg,
            model,
            probes,
            fatal_flag,
            fatal_msg,
            density_burst_locks: [Arc::new(Mutex::new(())), Arc::new(Mutex::new(()))],
            deadline: Instant::now() + Duration::from_secs(3600),
        });

        while Instant::now() < boot_deadline {
            if tmp_ctx.fatal_flag.load(Ordering::Acquire) {
                let msg = tmp_ctx
                    .fatal_msg
                    .lock()
                    .await
                    .clone()
                    .unwrap_or_else(|| "fatal error during boot".into());
                bail!("{msg}");
            }
            for h in 0..2 {
                if let Some(resp) = boot_clients
                    .call(&tmp_ctx, h, &json!({ "op": "Health" }), Duration::from_millis(500))
                    .await
                {
                    ready[h] = resp.get("ok").and_then(Value::as_bool) == Some(true);
                    if let Some(b) = req_str(&resp, "bucket") {
                        tmp_ctx.model.lock().await.host_buckets[h] = b.to_owned();
                    }
                }
            }
            if ready[0] && ready[1] {
                break;
            }
            if ready[0] || ready[1] {
                let since = *first_ready_at.get_or_insert_with(Instant::now);
                if since.elapsed() >= Duration::from_millis(1200) {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        ensure!(
            ready[0] || ready[1],
            "neither chaos agent became healthy ({:?})",
            tmp_ctx.cfg.hosts
        );
        bucket_cell::buggify::probe("cluster_ready");
        // Short pause so RewindVM warm_ms snapshot lands cleanly before per-branch urandom seeding.
        tokio::time::sleep(Duration::from_millis(20)).await;

        let budget_ms = tmp_ctx.cfg.budget_ms;
        let ctx = Arc::new(OrchestrateCtx {
            cfg: OrchestrateConfig {
                hosts: tmp_ctx.cfg.hosts.clone(),
                peer_addrs: tmp_ctx.cfg.peer_addrs.clone(),
                suite: tmp_ctx.cfg.suite,
                suite_name: tmp_ctx.cfg.suite_name.clone(),
                workers: tmp_ctx.cfg.workers,
                budget_ms,
                model_out: tmp_ctx.cfg.model_out.clone(),
            },
            model: Arc::clone(&tmp_ctx.model),
            probes: Arc::clone(&tmp_ctx.probes),
            fatal_flag: Arc::clone(&tmp_ctx.fatal_flag),
            fatal_msg: Arc::clone(&tmp_ctx.fatal_msg),
            density_burst_locks: [
                Arc::clone(&tmp_ctx.density_burst_locks[0]),
                Arc::clone(&tmp_ctx.density_burst_locks[1]),
            ],
            deadline: Instant::now() + Duration::from_millis(budget_ms),
        });

        // 2. Seed initial shared working set (cell-0, cell-1, cell-2) so all workers collide immediately.
        seed_initial_cells(&ctx, &mut boot_clients, ready).await;
        if ctx.fatal_flag.load(Ordering::Acquire) {
            let msg =
                ctx.fatal_msg.lock().await.clone().unwrap_or_else(|| "fatal seed error".into());
            bail!("{msg}");
        }

        // 3. Spawn `--workers` concurrent async worker tasks hammering the shared working set!
        let mut handles = Vec::with_capacity(ctx.cfg.workers);
        for worker_id in 0..ctx.cfg.workers {
            let w_ctx = Arc::clone(&ctx);
            handles.push(tokio::spawn(async move {
                worker_loop(w_ctx, worker_id).await;
            }));
        }
        for h in handles {
            if let Err(e) = h.await {
                ctx.record_fatal("worker_panic", format!("worker task panicked: {e}")).await;
            }
        }

        if ctx.fatal_flag.load(Ordering::Acquire) {
            let msg =
                ctx.fatal_msg.lock().await.clone().unwrap_or_else(|| "fatal chaos error".into());
            bail!("{msg}");
        }

        // 4. Final quiescent health + integrity verification pass on all live shared cells.
        final_verification_pass(&ctx, &mut boot_clients).await;
        if ctx.fatal_flag.load(Ordering::Acquire) {
            let msg = ctx
                .fatal_msg
                .lock()
                .await
                .clone()
                .unwrap_or_else(|| "fatal verification error".into());
            bail!("{msg}");
        }

        // 5. Write `--model-out` JSON with exact schema.
        let ops_completed = ctx.probes.ops_completed.load(Ordering::Relaxed);
        let model_json = {
            let m = ctx.model.lock().await;
            m.to_output_json(ops_completed)
        };
        if let Some(parent) = ctx.cfg.model_out.parent()
            && !parent.as_os_str().is_empty()
        {
            // Its failure shows in the write after, which fails the run.
            let _ = std::fs::create_dir_all(parent);
        }
        let serialized = serde_json::to_string_pretty(&model_json)?;
        let tmp_out = ctx.cfg.model_out.with_extension("json.tmp");
        std::fs::write(&tmp_out, &serialized)
            .with_context(|| format!("writing {}", tmp_out.display()))?;
        std::fs::rename(&tmp_out, &ctx.cfg.model_out).with_context(|| {
            format!("renaming {} -> {}", tmp_out.display(), ctx.cfg.model_out.display())
        })?;

        bucket_cell::buggify::probe("chaos_oracle_done");
        println!(
            "CHAOS_ORCHESTRATE_OK suite={} workers={} ops={} commits={} verifies={} cancels={} migrations={} warm_races={} place_races={} resizes={} density_vms={} density_disconnects={} model={}",
            ctx.cfg.suite_name,
            ctx.cfg.workers,
            ops_completed,
            ctx.probes.commits.load(Ordering::Relaxed),
            ctx.probes.verifies.load(Ordering::Relaxed),
            ctx.probes.cancels.load(Ordering::Relaxed),
            ctx.probes.migrations.load(Ordering::Relaxed),
            ctx.probes.warm_races.load(Ordering::Relaxed),
            ctx.probes.place_races.load(Ordering::Relaxed),
            ctx.probes.resizes.load(Ordering::Relaxed),
            ctx.probes.density_vms.load(Ordering::Relaxed),
            ctx.probes.density_disconnects.load(Ordering::Relaxed),
            ctx.cfg.model_out.display(),
        );
        Ok(())
    }

    async fn seed_initial_cells(
        ctx: &OrchestrateCtx,
        clients: &mut AgentClients,
        ready: [bool; 2],
    ) {
        let count = ctx.model.lock().await.cells.len();
        for idx in 0..count {
            let (mode, preferred) = {
                let m = ctx.model.lock().await;
                (m.cells[idx].mode, m.cells[idx].owner_host_idx)
            };
            let host_idx = if ready[preferred] {
                preferred
            } else if ready[1 - preferred] {
                1 - preferred
            } else {
                continue;
            };
            let cap = match mode {
                CellMode::Extent => DEFAULT_CELL_CAPACITY,
                CellMode::Fdisk => DEFAULT_FDISK_CAPACITY,
            };
            let req = json!({
                "op": "CreateCell",
                "capacity": cap,
                "tenant": 0,
                "cell": 0,
                "kind": "disk",
                "ephemeral": false,
            });
            if let Some(resp) = clients.call(ctx, host_idx, &req, Duration::from_secs(2)).await
                && resp.get("ok").and_then(Value::as_bool) == Some(true)
            {
                let tenant = req_u64(&resp, "tenant", 0);
                let cell = req_u64(&resp, "cell", 0);
                let resp_bucket = req_str(&resp, "bucket").map(str::to_owned);
                if cell != 0 {
                    let mut m = ctx.model.lock().await;
                    let bucket = resp_bucket.unwrap_or_else(|| m.host_buckets[host_idx].clone());
                    let c = &mut m.cells[idx];
                    c.cladefs_id = Some((tenant, cell));
                    c.bucket = bucket;
                    c.owner_host_idx = host_idx;
                    c.deleted = false;
                    c.expected_min_size = cap;
                    c.expected_min_commits = 0;
                    c.pending_ordered_commits = 0;
                }
            }
        }
    }

    async fn worker_loop(ctx: Arc<OrchestrateCtx>, worker_id: usize) {
        let mut rng = ChaosRng::from_urandom((worker_id as u64 + 1) * 0x9e37_79b9);
        let mut clients = AgentClients::new(ctx.cfg.hosts.clone());
        let mut local_ops = 0u64;

        while !ctx.is_stopped() {
            if local_ops % 4 == 0 {
                rng.remix_urandom();
            }
            local_ops += 1;

            match ctx.cfg.suite {
                Suite::ConcurrentControl => {
                    step_concurrent_control(&ctx, &mut clients, &mut rng).await;
                }
                Suite::SamePathCrash => {
                    step_same_path_crash(&ctx, &mut clients, &mut rng).await;
                }
                Suite::DiscardResize => {
                    step_discard_resize(&ctx, &mut clients, &mut rng).await;
                }
                Suite::MultiVmDensity => {
                    step_multi_vm_density(&ctx, &mut clients, &mut rng).await;
                }
                Suite::FullChaos => {
                    step_full_chaos(&ctx, &mut clients, &mut rng).await;
                }
                Suite::PressureReclaimGc => {
                    step_pressure_reclaim_gc(&ctx, &mut clients, &mut rng).await;
                }
            }
            ctx.probes.inc_ops();
        }
    }

    // =========================================================================
    // Shared operation primitives used across suites
    // =========================================================================

    async fn ensure_slot_created(
        ctx: &OrchestrateCtx,
        clients: &mut AgentClients,
        rng: &mut ChaosRng,
        slot_idx: usize,
    ) -> Option<TrackedCell> {
        let snap = {
            let m = ctx.model.lock().await;
            m.cells[slot_idx].clone()
        };
        if snap.cladefs_id.is_some() && !snap.deleted {
            return Some(snap);
        }
        let host_idx = rng.range(2);
        let cap = match snap.mode {
            CellMode::Extent => DEFAULT_CELL_CAPACITY,
            CellMode::Fdisk => DEFAULT_FDISK_CAPACITY,
        };
        let req = json!({
            "op": "CreateCell",
            "capacity": cap,
            "tenant": 0,
            "cell": 0,
            "kind": "disk",
            "ephemeral": false,
            "via_vms": snap.mode == CellMode::Extent && rng.chance(25),
        });
        let resp = clients.call(ctx, host_idx, &req, Duration::from_secs(2)).await?;
        if resp.get("ok").and_then(Value::as_bool) == Some(true) {
            let tenant = req_u64(&resp, "tenant", 0);
            let cell = req_u64(&resp, "cell", 0);
            let resp_bucket = req_str(&resp, "bucket").map(str::to_owned);
            if cell != 0 {
                let mut m = ctx.model.lock().await;
                let tok = m.alloc_token();
                let bucket = resp_bucket.unwrap_or_else(|| m.host_buckets[host_idx].clone());
                let c = &mut m.cells[slot_idx];
                if c.cladefs_id.is_none() || c.deleted {
                    c.cladefs_id = Some((tenant, cell));
                    c.bucket = bucket;
                    c.deleted = false;
                    c.owner_host_idx = host_idx;
                    c.owner_gen += 1;
                    c.token = tok;
                    c.expected_min_size = cap;
                    c.expected_min_commits = 0;
                    c.pending_ordered_commits = 0;
                    c.versions.clear();
                    c.last_fdisk_seed = 0;
                    c.last_fdisk_tail = None;
                }
                return Some(c.clone());
            }
        }
        None
    }

    async fn do_commit_extents(
        ctx: &OrchestrateCtx,
        clients: &mut AgentClients,
        rng: &mut ChaosRng,
        slot_idx: usize,
        force_uploaded: bool,
    ) {
        let write_lock = {
            let m = ctx.model.lock().await;
            Arc::clone(&m.cells[slot_idx].fdisk_lock)
        };
        let _write_guard = write_lock.lock().await;
        let Some(slot) = ensure_slot_created(ctx, clients, rng, slot_idx).await else {
            return;
        };
        if slot.mode != CellMode::Extent {
            return;
        }
        let Some((tenant, cell)) = slot.cladefs_id else {
            return;
        };
        let uploaded = force_uploaded || rng.chance(65);
        let count = 1 + (rng.next_u64() % 4);
        // Occasionally write 5..=8 blocks (20..=32 KiB) so Fast WAL hits its
        // large-extent pre-upload threshold (`CLADEFSD_FAST_WAL_LARGE_EXTENT_BYTES=16384`).
        let blocks =
            if rng.chance(25) { 5 + (rng.next_u64() % 4) } else { 1 + (rng.next_u64() % 3) };
        let seed = rng.next_u64().max(1);
        let free_old = rng.chance(30);
        let keep_open = rng.chance(75);
        let req = json!({
            "op": "CommitExtents",
            "tenant": tenant,
            "cell": cell,
            "count": count,
            "blocks": blocks,
            "seed": seed,
            "uploaded": uploaded,
            "free_old": free_old,
            "keep_open": keep_open,
        });
        let Some(resp) = clients.call(ctx, slot.owner_host_idx, &req, Duration::from_secs(3)).await
        else {
            return;
        };
        if resp.get("ok").and_then(Value::as_bool) == Some(true) {
            let commits = req_u64(&resp, "commits", 0);
            let committed_now = req_u64(&resp, "committed_now", 0);
            let did_upload = req_bool(&resp, "uploaded", false);
            ctx.probes.add_commits(committed_now);
            let mut m = ctx.model.lock().await;
            let c = &mut m.cells[slot_idx];
            if c.cladefs_id == Some((tenant, cell)) && !c.deleted {
                if did_upload {
                    c.expected_min_commits = c.expected_min_commits.max(commits);
                    c.pending_ordered_commits = c.pending_ordered_commits.max(commits);
                } else if c.owner_gen == slot.owner_gen {
                    c.pending_ordered_commits = c.pending_ordered_commits.max(commits);
                }
            }
        }
    }

    async fn do_verify_extents(
        ctx: &OrchestrateCtx,
        clients: &mut AgentClients,
        rng: &mut ChaosRng,
        slot_idx: usize,
        strict_min: bool,
    ) {
        let slot = {
            let m = ctx.model.lock().await;
            m.cells[slot_idx].clone()
        };
        if slot.deleted || slot.mode != CellMode::Extent {
            return;
        }
        let Some((tenant, cell)) = slot.cladefs_id else {
            return;
        };
        let req = json!({
            "op": "VerifyExtents",
            "tenant": tenant,
            "cell": cell,
            "expected_min_commits": slot.expected_min_commits,
            "expected_min_size": slot.expected_min_size,
            "strict_min": strict_min,
            "max_extents": 16,
            "keep_open": rng.chance(70),
        });
        let Some(resp) = clients.call(ctx, slot.owner_host_idx, &req, Duration::from_secs(3)).await
        else {
            return;
        };
        if resp.get("ok").and_then(Value::as_bool) == Some(true) {
            ctx.probes.inc_verifies();
            let got_commits = req_u64(&resp, "commits", 0);
            let got_cap = req_u64(&resp, "capacity", 0);
            // Linearizable check: if the cell was not deleted or moved while verify ran, it MUST
            // observe at least the uploaded commits and capacity that preceded verify!
            let m = ctx.model.lock().await;
            let cur = &m.cells[slot_idx];
            if cur.cladefs_id == Some((tenant, cell))
                && !cur.deleted
                && cur.owner_gen == slot.owner_gen
            {
                if got_commits < slot.expected_min_commits {
                    drop(m);
                    ctx.record_fatal(
                        "data_loss",
                        format!(
                            "DATA_LOSS linearizable commit regression on {} ({tenant}/{cell}): got {got_commits} < expected_min {}",
                            slot.logical_id, slot.expected_min_commits
                        ),
                    )
                    .await;
                    return;
                }
                if got_cap < slot.expected_min_size {
                    drop(m);
                    ctx.record_fatal(
                        "size_regression",
                        format!(
                            "DATA_LOSS size regression on {} ({tenant}/{cell}): got {got_cap} < expected_min {}",
                            slot.logical_id, slot.expected_min_size
                        ),
                    )
                    .await;
                }
            }
        }
    }

    async fn do_upload_or_sync(
        ctx: &OrchestrateCtx,
        clients: &mut AgentClients,
        rng: &mut ChaosRng,
        slot_idx: usize,
    ) {
        let slot = {
            let m = ctx.model.lock().await;
            m.cells[slot_idx].clone()
        };
        if slot.deleted {
            return;
        }
        let Some((tenant, cell)) = slot.cladefs_id else {
            return;
        };
        let op = if rng.chance(50) { "UploadCell" } else { "SyncCell" };
        let req = json!({ "op": op, "tenant": tenant, "cell": cell });
        let Some(resp) = clients.call(ctx, slot.owner_host_idx, &req, Duration::from_secs(3)).await
        else {
            return;
        };
        if resp.get("ok").and_then(Value::as_bool) == Some(true) {
            let mut m = ctx.model.lock().await;
            let c = &mut m.cells[slot_idx];
            if c.cladefs_id == Some((tenant, cell)) && !c.deleted && c.owner_gen == slot.owner_gen {
                c.expected_min_commits = c.expected_min_commits.max(slot.pending_ordered_commits);
            }
        }
    }

    async fn do_make_version_and_warm(
        ctx: &OrchestrateCtx,
        clients: &mut AgentClients,
        rng: &mut ChaosRng,
        slot_idx: usize,
    ) {
        let slot = {
            let m = ctx.model.lock().await;
            m.cells[slot_idx].clone()
        };
        if slot.deleted {
            return;
        }
        let Some((tenant, cell)) = slot.cladefs_id else {
            return;
        };
        let version = if slot.versions.is_empty() || rng.chance(40) {
            let req = json!({
                "op": "MakeVersion",
                "tenant": tenant,
                "cell": cell,
                "keep_last": 6,
            });
            let Some(resp) =
                clients.call(ctx, slot.owner_host_idx, &req, Duration::from_secs(2)).await
            else {
                return;
            };
            if resp.get("ok").and_then(Value::as_bool) != Some(true) {
                return;
            }
            let v = req_u64(&resp, "version", 0);
            if v == 0 {
                return;
            }
            // Upload so the version is visible on both hosts!
            let _ = clients
                .call(
                    ctx,
                    slot.owner_host_idx,
                    &json!({ "op": "SyncCell", "tenant": tenant, "cell": cell }),
                    Duration::from_secs(2),
                )
                .await;
            let mut m = ctx.model.lock().await;
            let c = &mut m.cells[slot_idx];
            if c.cladefs_id == Some((tenant, cell)) && !c.deleted {
                if !c.versions.contains(&v) {
                    c.versions.push(v);
                    if c.versions.len() > 6 {
                        c.versions.remove(0);
                    }
                }
            }
            v
        } else {
            slot.versions[rng.range(slot.versions.len())]
        };

        // Fire WarmVersion + ShrinkMemory race across hosts!
        let target_host = rng.range(2);
        let warm_req = json!({
            "op": "WarmVersion",
            "tenant": tenant,
            "cell": cell,
            "version": version,
        });
        // Chaos: call records a fatal answer itself; a lost or refused one is the chaos's.
        let _ = clients.call(ctx, target_host, &warm_req, Duration::from_secs(2)).await;
        ctx.probes.inc_warm_races();

        if rng.chance(55) {
            let target_bytes = if rng.chance(50) { 0 } else { 4 * 1024 * 1024 };
            // Chaos: call records a fatal answer itself; a lost or refused one is the chaos's.
            let _ = clients
                .call(
                    ctx,
                    target_host,
                    &json!({ "op": "ShrinkMemory", "target_bytes": target_bytes }),
                    Duration::from_secs(2),
                )
                .await;
        }
    }

    async fn do_open_close_storm(
        ctx: &OrchestrateCtx,
        clients: &mut AgentClients,
        rng: &mut ChaosRng,
        slot_idx: usize,
    ) {
        let slot = {
            let m = ctx.model.lock().await;
            m.cells[slot_idx].clone()
        };
        if slot.deleted || slot.mode != CellMode::Extent {
            return;
        }
        let Some((tenant, cell)) = slot.cladefs_id else {
            return;
        };
        let host = slot.owner_host_idx;
        if rng.chance(60) {
            let req = json!({
                "op": "OpenCell",
                "tenant": tenant,
                "cell": cell,
                "force_reopen": rng.chance(30),
                "race_duplicate": rng.chance(35),
            });
            // Chaos: call records a fatal answer itself; a lost or refused one is the chaos's.
            let _ = clients.call(ctx, host, &req, Duration::from_secs(2)).await;
        } else {
            let req = json!({
                "op": "CloseCell",
                "tenant": tenant,
                "cell": cell,
                "drop_local": false,
            });
            // Chaos: call records a fatal answer itself; a lost or refused one is the chaos's.
            let _ = clients.call(ctx, host, &req, Duration::from_secs(2)).await;
        }
    }

    async fn do_place_or_failover(
        ctx: &OrchestrateCtx,
        clients: &mut AgentClients,
        rng: &mut ChaosRng,
        slot_idx: usize,
        allow_same_host_reattach: bool,
    ) {
        let (slot, new_tok) = {
            let mut m = ctx.model.lock().await;
            let tok = m.alloc_token();
            (m.cells[slot_idx].clone(), tok)
        };
        if slot.deleted {
            return;
        }
        let Some((tenant, cell)) = slot.cladefs_id else {
            return;
        };
        ctx.probes.inc_place_races();

        // Sync before takeover so uploaded durability invariants advance cleanly.
        if rng.chance(70) {
            // Chaos: call records a fatal answer itself; a lost or refused one is the chaos's.
            let _ = clients
                .call(
                    ctx,
                    slot.owner_host_idx,
                    &json!({ "op": "SyncCell", "tenant": tenant, "cell": cell }),
                    Duration::from_secs(2),
                )
                .await;
        }

        let target_host = if allow_same_host_reattach && rng.chance(45) {
            slot.owner_host_idx
        } else {
            1 - slot.owner_host_idx
        };

        if target_host == slot.owner_host_idx && rng.chance(40) {
            // In-place PlaceCell fencing token bump on current host.
            let req = json!({
                "op": "PlaceCell",
                "tenant": tenant,
                "cell": cell,
                "token": new_tok,
            });
            if let Some(resp) = clients.call(ctx, target_host, &req, Duration::from_secs(2)).await
                && resp.get("ok").and_then(Value::as_bool) == Some(true)
            {
                let mut m = ctx.model.lock().await;
                let c = &mut m.cells[slot_idx];
                if c.cladefs_id == Some((tenant, cell)) && !c.deleted {
                    c.token = c.token.max(new_tok);
                }
            }
            return;
        }

        // Same-path / cross-host drop + AttachCell (`CreateCell` with explicit `cell != 0`)!
        let cap = slot.expected_min_size.max(match slot.mode {
            CellMode::Extent => DEFAULT_CELL_CAPACITY,
            CellMode::Fdisk => DEFAULT_FDISK_CAPACITY,
        });
        let drop_first = target_host == slot.owner_host_idx || rng.chance(75);
        if drop_first && target_host == slot.owner_host_idx {
            // Invalidate any in-flight `SyncCell` / local-only `Ordered` commits from the prior
            // generation BEFORE calling `DropCell` on the current owner, so a concurrent
            // `SyncCell` that lands after `DropCell` + re-attach cannot promote discarded local
            // commits into `expected_min_commits`.
            let mut m = ctx.model.lock().await;
            let c = &mut m.cells[slot_idx];
            if c.cladefs_id == Some((tenant, cell)) && !c.deleted {
                c.owner_gen += 1;
                c.pending_ordered_commits = c.expected_min_commits;
            }
        }
        let req = json!({
            "op": "AttachCell",
            "tenant": tenant,
            "cell": cell,
            "capacity": cap,
            "token": new_tok,
            "kind": "disk",
            "drop_first": drop_first,
            "place_after": rng.chance(40),
        });
        if let Some(resp) = clients.call(ctx, target_host, &req, Duration::from_secs(3)).await
            && resp.get("ok").and_then(Value::as_bool) == Some(true)
        {
            let old_host = slot.owner_host_idx;
            {
                let mut m = ctx.model.lock().await;
                let c = &mut m.cells[slot_idx];
                if c.cladefs_id == Some((tenant, cell)) && !c.deleted && new_tok >= c.token {
                    c.owner_host_idx = target_host;
                    c.owner_gen += 1;
                    c.token = new_tok;
                    c.pending_ordered_commits = c.expected_min_commits;
                }
            }
            if old_host != target_host && rng.chance(60) {
                // Chaos: call records a fatal answer itself; a lost or refused one is the chaos's.
                let _ = clients
                    .call(
                        ctx,
                        old_host,
                        &json!({ "op": "CloseCell", "tenant": tenant, "cell": cell, "drop_local": true }),
                        Duration::from_secs(2),
                    )
                    .await;
            }
        }
    }

    async fn do_fork_promote_migrate(
        ctx: &OrchestrateCtx,
        clients: &mut AgentClients,
        rng: &mut ChaosRng,
        slot_idx: usize,
    ) {
        // Either create an ephemeral fork from a version of `slot_idx` OR act on an existing
        // ephemeral fork (Promote / Migrate / HandOver / Abort / Delete).
        let existing_eph = {
            let m = ctx.model.lock().await;
            if m.ephemerals.is_empty() {
                None
            } else {
                let i = rng.range(m.ephemerals.len());
                Some((i, m.ephemerals[i].clone()))
            }
        };

        if existing_eph.is_none() || rng.chance(30) {
            let slot = {
                let m = ctx.model.lock().await;
                m.cells[slot_idx].clone()
            };
            if slot.deleted {
                return;
            }
            let Some((tenant, cell)) = slot.cladefs_id else {
                return;
            };
            let (version, ephemeral) = if let Some(&v) = slot.versions.last()
                && rng.chance(75)
            {
                (v, true)
            } else {
                (0, false)
            };
            let host_idx = if version != 0 { rng.range(2) } else { slot.owner_host_idx };
            let req = json!({
                "op": "ForkCell",
                "tenant": tenant,
                "cell": cell,
                "version": version,
                "ephemeral": ephemeral,
                "warm": version != 0 && rng.chance(60),
            });
            if let Some(resp) = clients.call(ctx, host_idx, &req, Duration::from_secs(3)).await
                && resp.get("ok").and_then(Value::as_bool) == Some(true)
            {
                let f_tenant = req_u64(&resp, "tenant", 0);
                let f_cell = req_u64(&resp, "cell", 0);
                if f_cell != 0 {
                    if ephemeral {
                        let delete_excess = {
                            let mut m = ctx.model.lock().await;
                            let tok = m.alloc_token();
                            if m.ephemerals.len() < 4 {
                                m.ephemerals.push(EphemeralCell {
                                    tenant: f_tenant,
                                    cell: f_cell,
                                    owner_host_idx: host_idx,
                                    token: tok,
                                    promoted: false,
                                    migrating_to: None,
                                });
                                false
                            } else {
                                true
                            }
                        };
                        if delete_excess {
                            // Delete excess fork to keep disk usage bounded (model lock released).
                            let _ = clients
                                .call(
                                    ctx,
                                    host_idx,
                                    &json!({ "op": "DeleteCell", "tenant": f_tenant, "cell": f_cell, "close_first": true }),
                                    Duration::from_secs(2),
                                )
                                .await;
                        }
                    } else {
                        // Quick write + delete on persistent fork child so Fork+Upload+Delete is exercised.
                        let _ = clients
                            .call(
                                ctx,
                                host_idx,
                                &json!({
                                    "op": "CommitExtents",
                                    "tenant": f_tenant,
                                    "cell": f_cell,
                                    "count": 1,
                                    "blocks": 1,
                                    "seed": rng.next_u64().max(1),
                                    "uploaded": true,
                                    "keep_open": false,
                                }),
                                Duration::from_secs(2),
                            )
                            .await;
                        // Chaos: call records a fatal answer itself; a lost or refused one is the
                        // chaos's.
                        let _ = clients
                            .call(
                                ctx,
                                host_idx,
                                &json!({ "op": "DeleteCell", "tenant": f_tenant, "cell": f_cell, "close_first": true }),
                                Duration::from_secs(2),
                            )
                            .await;
                    }
                }
            }
            return;
        }

        let Some((eph_idx, eph)) = existing_eph else {
            return;
        };
        let action = rng.range(100);
        if eph.promoted || action >= 88 {
            // Delete retired/promoted ephemeral child.
            let _ = clients
                .call(
                    ctx,
                    eph.owner_host_idx,
                    &json!({ "op": "DeleteCell", "tenant": eph.tenant, "cell": eph.cell, "close_first": true }),
                    Duration::from_secs(2),
                )
                .await;
            let mut m = ctx.model.lock().await;
            if let Some(pos) = m.ephemerals.iter().position(|e| e.cell == eph.cell) {
                m.ephemerals.remove(pos);
            }
        } else if action < 48 {
            // Migrate ephemeral cell across hosts (start -> handover + wait, or abort).
            let dst = 1 - eph.owner_host_idx;
            if let Some((mig_dst, mig_id)) = eph.migrating_to {
                if rng.chance(70) {
                    let h_res = clients
                        .call(
                            ctx,
                            eph.owner_host_idx,
                            &json!({ "op": "MigrateCell", "tenant": eph.tenant, "cell": eph.cell, "phase": "handover", "close_first": true }),
                            Duration::from_secs(3),
                        )
                        .await;
                    if h_res.as_ref().and_then(|v| v.get("ok")).and_then(Value::as_bool)
                        == Some(true)
                    {
                        // Chaos: call records a fatal answer itself; a lost or refused one is the
                        // chaos's.
                        let _ = clients
                            .call(
                                ctx,
                                mig_dst,
                                &json!({ "op": "MigrateCell", "tenant": eph.tenant, "cell": eph.cell, "phase": "wait", "migration": mig_id }),
                                Duration::from_secs(2),
                            )
                            .await;
                        ctx.probes.inc_migrations();
                        let mut m = ctx.model.lock().await;
                        if let Some(e) = m.ephemerals.get_mut(eph_idx)
                            && e.cell == eph.cell
                        {
                            e.owner_host_idx = mig_dst;
                            e.migrating_to = None;
                        }
                    }
                } else {
                    // Chaos: call records a fatal answer itself; a lost or refused one is the
                    // chaos's.
                    let _ = clients
                        .call(
                            ctx,
                            eph.owner_host_idx,
                            &json!({ "op": "MigrateCell", "tenant": eph.tenant, "cell": eph.cell, "phase": "abort" }),
                            Duration::from_secs(2),
                        )
                        .await;
                    let mut m = ctx.model.lock().await;
                    if let Some(e) = m.ephemerals.get_mut(eph_idx)
                        && e.cell == eph.cell
                    {
                        e.migrating_to = None;
                    }
                }
            } else {
                let peer = ctx.cfg.peer_addrs[dst].clone();
                if let Some(resp) = clients
                    .call(
                        ctx,
                        eph.owner_host_idx,
                        &json!({ "op": "MigrateCell", "tenant": eph.tenant, "cell": eph.cell, "peer": peer, "phase": "start" }),
                        Duration::from_secs(3),
                    )
                    .await
                    && resp.get("ok").and_then(Value::as_bool) == Some(true)
                {
                    let mig_id = req_u64(&resp, "migration", 0);
                    ctx.probes.inc_migrations();
                    let mut m = ctx.model.lock().await;
                    if let Some(e) = m.ephemerals.get_mut(eph_idx) && e.cell == eph.cell {
                        e.migrating_to = Some((dst, mig_id));
                    }
                }
            }
        } else {
            // Promote ephemeral cell into bucket (prepare / abort / full).
            let phase = match rng.range(3) {
                0 => "prepare",
                1 => "abort",
                _ => "full",
            };
            ctx.probes.inc_place_races();
            if let Some(resp) = clients
                .call(
                    ctx,
                    eph.owner_host_idx,
                    &json!({
                        "op": "PromoteCell",
                        "tenant": eph.tenant,
                        "cell": eph.cell,
                        "token": eph.token,
                        "phase": phase,
                        "close_first": rng.chance(70),
                    }),
                    Duration::from_secs(3),
                )
                .await
                && resp.get("ok").and_then(Value::as_bool) == Some(true)
                && phase == "full"
            {
                let mut m = ctx.model.lock().await;
                if let Some(e) = m.ephemerals.get_mut(eph_idx)
                    && e.cell == eph.cell
                {
                    e.promoted = true;
                }
            }
        }
    }

    async fn do_block_discard_resize(
        ctx: &OrchestrateCtx,
        clients: &mut AgentClients,
        rng: &mut ChaosRng,
        slot_idx: usize,
    ) {
        let fdisk_lock = {
            let m = ctx.model.lock().await;
            Arc::clone(&m.cells[slot_idx].fdisk_lock)
        };
        let _fdisk_guard = fdisk_lock.lock().await;
        let Some(slot) = ensure_slot_created(ctx, clients, rng, slot_idx).await else {
            return;
        };
        if slot.mode != CellMode::Fdisk {
            return;
        }
        let Some((tenant, cell)) = slot.cladefs_id else {
            return;
        };
        let ps = page_size();
        let cur_min = slot.expected_min_size.max(DEFAULT_FDISK_CAPACITY);
        let step = ((1 + (rng.next_u64() % 4)) * 64 * 1024).max(ps);
        let new_size = if rng.chance(75) && cur_min < MAX_FDISK_CAPACITY {
            (cur_min + step).min(MAX_FDISK_CAPACITY).next_multiple_of(ps)
        } else {
            cur_min
        };
        let seed = rng.next_u64().max(1);
        let discard_page = rng.next_u64() % 4;
        // Clear exact shadow page expectation before issuing a multi-step local-commit + UNMAP +
        // upload sequence: if a transient fault interrupts after step 2 (`COMMIT_DIRTY`), the cell
        // legally holds step 2's committed pages rather than the previous completed run's pages.
        // We re-arm `last_fdisk_seed` below once `COMMIT_UPLOADED` succeeds atomically, while
        // `expected_min_size` remains monotonically enforced across all outcomes.
        {
            let mut m = ctx.model.lock().await;
            let c = &mut m.cells[slot_idx];
            if c.cladefs_id == Some((tenant, cell)) {
                c.last_fdisk_seed = 0;
                c.last_fdisk_tail = None;
            }
        }
        let req = json!({
            "op": "BlockDiscardAndResize",
            "tenant": tenant,
            "cell": cell,
            "new_size": new_size,
            "expected_min_size": slot.expected_min_size,
            "strict_min": false,
            "seed": seed,
            "discard_page": discard_page,
            "verify_reopen": true,
            "verify_only": false,
        });
        let Some(resp) = clients.call(ctx, slot.owner_host_idx, &req, Duration::from_secs(5)).await
        else {
            return;
        };
        if resp.get("ok").and_then(Value::as_bool) == Some(true) {
            let final_size = req_u64(&resp, "size", cur_min);
            let dp = req_u64(&resp, "discard_page", discard_page);
            if req_bool(&resp, "resized", false) {
                ctx.probes.inc_resizes();
            }
            ctx.probes.add_commits(1);
            ctx.probes.inc_verifies();

            let mut m = ctx.model.lock().await;
            let c = &mut m.cells[slot_idx];
            if c.cladefs_id == Some((tenant, cell)) && !c.deleted && c.owner_gen == slot.owner_gen {
                if final_size < slot.expected_min_size {
                    drop(m);
                    ctx.record_fatal(
                        "size_regression",
                        format!(
                            "DATA_LOSS fdisk size regression on {} ({tenant}/{cell}): got {final_size} < expected_min {}",
                            slot.logical_id, slot.expected_min_size
                        ),
                    )
                    .await;
                    return;
                }
                c.expected_min_size = c.expected_min_size.max(final_size);
                c.expected_min_commits += 1;
                c.last_fdisk_seed = seed;
                c.last_fdisk_discard_page = dp;
                if let (Some(tp), Some(ts)) =
                    (req_opt_u64(&resp, "tail_page"), req_opt_u64(&resp, "tail_seed"))
                {
                    c.last_fdisk_tail = Some((tp, ts));
                }
            }
        }
    }

    async fn do_cancel_mid_rpc(
        ctx: &OrchestrateCtx,
        clients: &mut AgentClients,
        rng: &mut ChaosRng,
        slot_idx: usize,
        rpcs: &[&str],
    ) {
        let (slot, tok) = {
            let mut m = ctx.model.lock().await;
            let tok = m.alloc_token();
            (m.cells[slot_idx].clone(), tok)
        };
        let Some((tenant, cell)) = slot.cladefs_id else {
            return;
        };
        let target_rpc = rpcs[rng.range(rpcs.len())];
        // Never send raw `vms_write` to an F_DISK cell (which holds a BlockDevice binary root).
        let target_rpc = if target_rpc == "vms_write" && slot.mode != CellMode::Extent {
            "upload"
        } else {
            target_rpc
        };
        let host_idx = rng.range(2);
        let peer = ctx.cfg.peer_addrs[1 - host_idx].clone();
        let delay_ms = rng.next_u64() % 16;
        let close_socket = rng.chance(50);
        let version = slot.versions.last().copied().unwrap_or(1);
        let req = json!({
            "op": "CancelMidRpc",
            "target_rpc": target_rpc,
            "delay_ms": delay_ms,
            "close_socket": close_socket,
            "tenant": tenant,
            "cell": cell,
            "version": version,
            "token": tok,
            "peer": peer,
            "capacity": slot.expected_min_size.max(DEFAULT_CELL_CAPACITY),
            "seed": rng.next_u64().max(1),
        });
        // Chaos: call records a fatal answer itself; a lost or refused one is the chaos's.
        let _ = clients.call(ctx, host_idx, &req, Duration::from_secs(2)).await;
        ctx.probes.inc_cancels();
    }

    async fn do_delete_and_recreate_slot(
        ctx: &OrchestrateCtx,
        clients: &mut AgentClients,
        rng: &mut ChaosRng,
        slot_idx: usize,
    ) {
        // Keep slot 0 alive throughout the entire run so monotonic commits/size are verified end-to-end.
        if slot_idx == 0 {
            return;
        }
        let prev = {
            let mut m = ctx.model.lock().await;
            let c = &mut m.cells[slot_idx];
            if c.deleted {
                return;
            }
            let snap = c.clone();
            c.deleted = true;
            c.owner_gen += 1;
            snap
        };
        if let Some((tenant, cell)) = prev.cladefs_id {
            // Chaos: call records a fatal answer itself; a lost or refused one is the chaos's.
            let _ = clients
                .call(
                    ctx,
                    prev.owner_host_idx,
                    &json!({ "op": "DeleteCell", "tenant": tenant, "cell": cell, "close_first": true }),
                    Duration::from_secs(2),
                )
                .await;
            // Chaos: call records a fatal answer itself; a lost or refused one is the chaos's.
            let _ = clients
                .call(
                    ctx,
                    1 - prev.owner_host_idx,
                    &json!({ "op": "DeleteCell", "tenant": tenant, "cell": cell, "close_first": true, "drop_only": true }),
                    Duration::from_secs(2),
                )
                .await;
        }
        // Created or not: the slot is tried again at its next step.
        let _ = ensure_slot_created(ctx, clients, rng, slot_idx).await;
    }

    // =========================================================================
    // Suite dispatchers
    // =========================================================================

    async fn step_concurrent_control(
        ctx: &OrchestrateCtx,
        clients: &mut AgentClients,
        rng: &mut ChaosRng,
    ) {
        let slot_idx = rng.range(3);
        let roll = rng.range(100);
        if roll < 18 {
            do_commit_extents(ctx, clients, rng, slot_idx, false).await;
        } else if roll < 32 {
            do_make_version_and_warm(ctx, clients, rng, slot_idx).await;
        } else if roll < 45 {
            do_open_close_storm(ctx, clients, rng, slot_idx).await;
        } else if roll < 58 {
            do_place_or_failover(ctx, clients, rng, slot_idx, true).await;
        } else if roll < 73 {
            do_fork_promote_migrate(ctx, clients, rng, slot_idx).await;
        } else if roll < 88 {
            do_cancel_mid_rpc(
                ctx,
                clients,
                rng,
                slot_idx,
                &[
                    "warm_version",
                    "place_cell",
                    "promote",
                    "migrate",
                    "create_cell",
                    "fork",
                    "upload",
                    "shrink_memory",
                    "vms_write",
                ],
            )
            .await;
        } else if roll < 96 {
            do_verify_extents(ctx, clients, rng, slot_idx, false).await;
        } else {
            do_upload_or_sync(ctx, clients, rng, slot_idx).await;
        }
    }

    async fn step_same_path_crash(
        ctx: &OrchestrateCtx,
        clients: &mut AgentClients,
        rng: &mut ChaosRng,
    ) {
        let slot_idx = rng.range(3);
        let roll = rng.range(100);
        if roll < 26 {
            // Uploaded commits so every commit advances durable `expected_min_commits`.
            do_commit_extents(ctx, clients, rng, slot_idx, true).await;
        } else if roll < 52 {
            // Drop + re-attach on exact same `(tenant, cell)` path across both hosts!
            do_place_or_failover(ctx, clients, rng, slot_idx, true).await;
            do_verify_extents(ctx, clients, rng, slot_idx, false).await;
        } else if roll < 68 {
            do_open_close_storm(ctx, clients, rng, slot_idx).await;
        } else if roll < 80 {
            do_verify_extents(ctx, clients, rng, slot_idx, false).await;
        } else if roll < 90 {
            do_cancel_mid_rpc(
                ctx,
                clients,
                rng,
                slot_idx,
                &["create_cell", "place_cell", "fork", "upload", "vms_write"],
            )
            .await;
        } else if roll < 96 {
            do_fork_promote_migrate(ctx, clients, rng, slot_idx).await;
        } else {
            do_delete_and_recreate_slot(ctx, clients, rng, slot_idx).await;
        }
    }

    async fn step_discard_resize(
        ctx: &OrchestrateCtx,
        clients: &mut AgentClients,
        rng: &mut ChaosRng,
    ) {
        let slot_idx = rng.range(3);
        let roll = rng.range(100);
        if roll < 56 {
            do_block_discard_resize(ctx, clients, rng, slot_idx).await;
        } else if roll < 74 {
            do_place_or_failover(ctx, clients, rng, slot_idx, true).await;
        } else if roll < 84 {
            // Standalone gRPC ResizeCell race!
            let slot = {
                let m = ctx.model.lock().await;
                m.cells[slot_idx].clone()
            };
            if !slot.deleted
                && let Some((tenant, cell)) = slot.cladefs_id
            {
                let ps = page_size();
                let next_cap = (slot.expected_min_size.max(DEFAULT_FDISK_CAPACITY) + 64 * 1024)
                    .min(MAX_FDISK_CAPACITY)
                    .next_multiple_of(ps);
                if let Some(resp) = clients
                    .call(
                        ctx,
                        slot.owner_host_idx,
                        &json!({ "op": "ResizeCell", "tenant": tenant, "cell": cell, "capacity": next_cap }),
                        Duration::from_secs(2),
                    )
                    .await
                    && resp.get("ok").and_then(Value::as_bool) == Some(true)
                {
                    ctx.probes.inc_resizes();
                    // `ResizeCell` flushes the capacity commit locally (`LocalCell::set_capacity`
                    // calls `self.flush()`, not bucket upload). Only promote `next_cap` into the
                    // cross-failover durable `expected_min_size` once `UploadCell` confirms it
                    // landed in the bucket under the same owner generation; otherwise a concurrent
                    // takeover on the peer host can legally fence this host before the resize
                    // uploads.
                    if let Some(up) = clients
                        .call(
                            ctx,
                            slot.owner_host_idx,
                            &json!({ "op": "UploadCell", "tenant": tenant, "cell": cell }),
                            Duration::from_secs(2),
                        )
                        .await
                        && up.get("ok").and_then(Value::as_bool) == Some(true)
                    {
                        let mut m = ctx.model.lock().await;
                        let c = &mut m.cells[slot_idx];
                        if c.cladefs_id == Some((tenant, cell))
                            && !c.deleted
                            && c.owner_gen == slot.owner_gen
                        {
                            c.expected_min_size = c.expected_min_size.max(next_cap);
                        }
                    }
                }
            }
        } else if roll < 92 {
            do_cancel_mid_rpc(
                ctx,
                clients,
                rng,
                slot_idx,
                &["resize", "upload", "place_cell", "shrink_memory"],
            )
            .await;
        } else {
            do_upload_or_sync(ctx, clients, rng, slot_idx).await;
        }
    }

    async fn do_multi_vm_density_burst(
        ctx: &OrchestrateCtx,
        clients: &mut AgentClients,
        rng: &mut ChaosRng,
    ) {
        // At most one 6-VM burst per host at a time so peak RAM & FD usage stay bounded while
        // other workers concurrently pile ShrinkMemory(0), ResizeCell, PlaceCell, and CancelMidRpc
        // onto the active burst!
        let preferred = rng.range(2);
        let (host_idx, _burst_guard) =
            if let Ok(g) = ctx.density_burst_locks[preferred].clone().try_lock_owned() {
                (preferred, g)
            } else if let Ok(g) = ctx.density_burst_locks[1 - preferred].clone().try_lock_owned() {
                (1 - preferred, g)
            } else {
                // Chaos: call records a fatal answer itself; a lost or refused one is the chaos's.
                let _ = clients
                    .call(
                        ctx,
                        preferred,
                        &json!({ "op": "ShrinkMemory", "target_bytes": 0 }),
                        Duration::from_secs(2),
                    )
                    .await;
                return;
            };

        let slot_count = ctx.model.lock().await.cells.len();
        for idx in 0..slot_count {
            let needs_create = {
                let m = ctx.model.lock().await;
                m.cells[idx].cladefs_id.is_none() || m.cells[idx].deleted
            };
            if needs_create {
                // Created or not: the slot is tried again at its next step.
                let _ = ensure_slot_created(ctx, clients, rng, idx).await;
            }
        }

        // Gather up to 4 live `CellMode::Fdisk` slots owned by `host_idx` in canonical order.
        let candidates: Vec<(usize, Arc<tokio::sync::Mutex<()>>)> = {
            let m = ctx.model.lock().await;
            m.cells
                .iter()
                .enumerate()
                .filter(|(_, c)| {
                    !c.deleted
                        && c.mode == CellMode::Fdisk
                        && c.cladefs_id.is_some()
                        && c.owner_host_idx == host_idx
                })
                .take(4)
                .map(|(idx, c)| (idx, Arc::clone(&c.fdisk_lock)))
                .collect()
        };

        let mut locked_slots: Vec<(usize, TrackedCell, tokio::sync::OwnedMutexGuard<()>)> =
            Vec::with_capacity(candidates.len());
        for (idx, lock) in candidates {
            if let Ok(guard) = lock.try_lock_owned() {
                let snap = {
                    let m = ctx.model.lock().await;
                    m.cells[idx].clone()
                };
                if !snap.deleted
                    && snap.mode == CellMode::Fdisk
                    && snap.cladefs_id.is_some()
                    && snap.owner_host_idx == host_idx
                {
                    locked_slots.push((idx, snap, guard));
                }
            }
        }

        let ps = page_size();
        let mut cell_reqs: Vec<Value> = Vec::with_capacity(locked_slots.len());
        {
            let mut m = ctx.model.lock().await;
            for (slot_idx, snap, _) in &locked_slots {
                let Some((tenant, cell)) = snap.cladefs_id else {
                    continue;
                };
                let cur_min = snap.expected_min_size.max(DEFAULT_FDISK_CAPACITY);
                let step = ((1 + (rng.next_u64() % 2)) * 256 * 1024).max(ps);
                let new_size = if rng.chance(85) && cur_min < MAX_FDISK_CAPACITY {
                    (cur_min + step).min(MAX_FDISK_CAPACITY).next_multiple_of(ps)
                } else {
                    cur_min
                };
                let discard_page = rng.next_u64() % 4;
                // Clear exact shadow page expectation before issuing multi-step burst; re-armed
                // below when a clean full `COMMIT_UPLOADED` completes.
                let c = &mut m.cells[*slot_idx];
                if c.cladefs_id == Some((tenant, cell)) {
                    c.last_fdisk_seed = 0;
                    c.last_fdisk_tail = None;
                }
                cell_reqs.push(json!({
                    "tenant": tenant,
                    "cell": cell,
                    "new_size": new_size,
                    "expected_min_size": snap.expected_min_size,
                    "strict_min": true,
                    "discard_page": discard_page,
                }));
            }
        }

        let seed = rng.next_u64().max(1);
        let req = json!({
            "op": "MultiVmBurst",
            "seed": seed,
            "shrink_rounds": 3,
            "cells": cell_reqs,
        });
        let Some(resp) = clients.call(ctx, host_idx, &req, Duration::from_secs(8)).await else {
            return;
        };
        if resp.get("ok").and_then(Value::as_bool) != Some(true) {
            return;
        }

        ctx.probes.add_density_vms(req_u64(&resp, "vms_started", 0));
        ctx.probes.add_density_disconnects(req_u64(&resp, "disconnects", 0));
        ctx.probes.add_resizes(req_u64(&resp, "resizes", 0));

        if let Some(arr) = resp.get("cells").and_then(Value::as_array) {
            for item in arr {
                if item.get("ok").and_then(Value::as_bool) != Some(true) {
                    continue;
                }
                let tenant = req_u64(item, "tenant", 0);
                let cell = req_u64(item, "cell", 0);
                let Some((slot_idx, snap, _)) =
                    locked_slots.iter().find(|(_, s, _)| s.cladefs_id == Some((tenant, cell)))
                else {
                    continue;
                };
                let final_size = req_u64(item, "size", snap.expected_min_size);
                let uploaded = req_bool(item, "uploaded", false);
                let disconnected = req_bool(item, "disconnected", false);
                let dp = req_u64(item, "discard_page", 1);
                let cell_seed = req_u64(item, "seed", seed);
                let tail = match (req_opt_u64(item, "tail_page"), req_opt_u64(item, "tail_seed")) {
                    (Some(tp), Some(ts)) => Some((tp, ts)),
                    _ => None,
                };

                if final_size < snap.expected_min_size {
                    ctx.record_fatal(
                        "size_regression",
                        format!(
                            "DATA_LOSS density size regression on {} ({tenant}/{cell}): got {final_size} < expected_min {}",
                            snap.logical_id, snap.expected_min_size
                        ),
                    )
                    .await;
                    return;
                }

                if uploaded {
                    ctx.probes.add_commits(1);
                    ctx.probes.inc_verifies();
                    let mut m = ctx.model.lock().await;
                    let c = &mut m.cells[*slot_idx];
                    if c.cladefs_id == Some((tenant, cell))
                        && !c.deleted
                        && c.owner_gen == snap.owner_gen
                    {
                        c.expected_min_size = c.expected_min_size.max(final_size);
                        c.expected_min_commits += 1;
                        if !disconnected {
                            c.last_fdisk_seed = cell_seed;
                            c.last_fdisk_discard_page = dp;
                            c.last_fdisk_tail = tail;
                        }
                    }
                }
            }
        }
    }

    async fn step_multi_vm_density(
        ctx: &OrchestrateCtx,
        clients: &mut AgentClients,
        rng: &mut ChaosRng,
    ) {
        let slot_count = ctx.model.lock().await.cells.len();
        let slot_idx = rng.range(slot_count);
        let roll = rng.range(100);
        if roll < 55 {
            do_multi_vm_density_burst(ctx, clients, rng).await;
        } else if roll < 72 {
            let fdisk_lock = {
                let m = ctx.model.lock().await;
                Arc::clone(&m.cells[slot_idx].fdisk_lock)
            };
            let _guard = fdisk_lock.lock().await;
            do_place_or_failover(ctx, clients, rng, slot_idx, true).await;
        } else if roll < 82 {
            do_block_discard_resize(ctx, clients, rng, slot_idx).await;
        } else if roll < 90 {
            do_cancel_mid_rpc(
                ctx,
                clients,
                rng,
                slot_idx,
                &["resize", "upload", "place_cell", "shrink_memory"],
            )
            .await;
        } else if roll < 96 {
            let host_idx = rng.range(2);
            // Chaos: call records a fatal answer itself; a lost or refused one is the chaos's.
            let _ = clients
                .call(
                    ctx,
                    host_idx,
                    &json!({ "op": "ShrinkMemory", "target_bytes": 0 }),
                    Duration::from_secs(2),
                )
                .await;
        } else {
            do_upload_or_sync(ctx, clients, rng, slot_idx).await;
        }
    }

    async fn step_full_chaos(ctx: &OrchestrateCtx, clients: &mut AgentClients, rng: &mut ChaosRng) {
        let slot_idx = rng.range(3);
        let mode = {
            let m = ctx.model.lock().await;
            m.cells[slot_idx].mode
        };
        if mode == CellMode::Fdisk {
            let roll = rng.range(100);
            if roll < 62 {
                do_block_discard_resize(ctx, clients, rng, slot_idx).await;
            } else if roll < 82 {
                do_place_or_failover(ctx, clients, rng, slot_idx, true).await;
            } else if roll < 92 {
                do_cancel_mid_rpc(ctx, clients, rng, slot_idx, &["resize", "upload", "place_cell"])
                    .await;
            } else {
                do_upload_or_sync(ctx, clients, rng, slot_idx).await;
            }
            return;
        }

        let roll = rng.range(100);
        if roll < 20 {
            do_commit_extents(ctx, clients, rng, slot_idx, false).await;
        } else if roll < 34 {
            do_place_or_failover(ctx, clients, rng, slot_idx, true).await;
        } else if roll < 46 {
            do_make_version_and_warm(ctx, clients, rng, slot_idx).await;
        } else if roll < 58 {
            do_fork_promote_migrate(ctx, clients, rng, slot_idx).await;
        } else if roll < 70 {
            do_verify_extents(ctx, clients, rng, slot_idx, false).await;
        } else if roll < 76 {
            do_set_disk_governance(ctx, clients, rng).await;
        } else if roll < 82 {
            do_stream_abuse(ctx, clients, rng, slot_idx).await;
        } else if roll < 90 {
            do_cancel_mid_rpc(
                ctx,
                clients,
                rng,
                slot_idx,
                &[
                    "warm_version",
                    "place_cell",
                    "promote",
                    "migrate",
                    "create_cell",
                    "fork",
                    "upload",
                    "vms_write",
                ],
            )
            .await;
        } else if roll < 95 {
            do_open_close_storm(ctx, clients, rng, slot_idx).await;
        } else {
            do_upload_or_sync(ctx, clients, rng, slot_idx).await;
        }
    }

    /// High-churn extent write burst -> forced `ShrinkMemory(0)` reclaim/eviction -> cold readback
    /// verification across up to 32 extents to catch evicted-piece `ENOENT` and stale-cache bugs.
    async fn do_pressure_reclaim_burst(
        ctx: &OrchestrateCtx,
        clients: &mut AgentClients,
        rng: &mut ChaosRng,
        slot_idx: usize,
    ) {
        let write_lock = {
            let m = ctx.model.lock().await;
            Arc::clone(&m.cells[slot_idx].fdisk_lock)
        };
        let _write_guard = write_lock.lock().await;
        let Some(slot) = ensure_slot_created(ctx, clients, rng, slot_idx).await else {
            return;
        };
        if slot.mode != CellMode::Extent {
            return;
        }
        let Some((tenant, cell)) = slot.cladefs_id else {
            return;
        };

        let uploaded = rng.chance(55);
        let count = 4 + (rng.next_u64() % 5);
        let blocks = 2 + (rng.next_u64() % 5);
        let req = json!({
            "op": "CommitExtents",
            "tenant": tenant,
            "cell": cell,
            "count": count,
            "blocks": blocks,
            "seed": rng.next_u64().max(1),
            "uploaded": uploaded,
            "free_old": true,
            "keep_open": false,
        });
        if let Some(resp) =
            clients.call(ctx, slot.owner_host_idx, &req, Duration::from_secs(4)).await
            && resp.get("ok").and_then(Value::as_bool) == Some(true)
        {
            let commits = req_u64(&resp, "commits", 0);
            let committed_now = req_u64(&resp, "committed_now", 0);
            let did_upload = req_bool(&resp, "uploaded", false);
            ctx.probes.add_commits(committed_now);
            bucket_cell::buggify::probe("pressure_reclaim_burst_ok");
            let mut m = ctx.model.lock().await;
            let c = &mut m.cells[slot_idx];
            if c.cladefs_id == Some((tenant, cell)) && !c.deleted {
                if did_upload {
                    c.expected_min_commits = c.expected_min_commits.max(commits);
                    c.pending_ordered_commits = c.pending_ordered_commits.max(commits);
                } else if c.owner_gen == slot.owner_gen {
                    c.pending_ordered_commits = c.pending_ordered_commits.max(commits);
                }
            }
        }

        // Immediately pressure memory governor + part cache on the owner host to force reclaim/evict.
        let _ = clients
            .call(
                ctx,
                slot.owner_host_idx,
                &json!({ "op": "ShrinkMemory", "target_bytes": 0 }),
                Duration::from_secs(2),
            )
            .await;

        // Cold-readback verify across up to 32 extents to fault reclaimed/evicted pieces back in.
        let cur = {
            let m = ctx.model.lock().await;
            m.cells[slot_idx].clone()
        };
        if cur.deleted || cur.cladefs_id != Some((tenant, cell)) {
            return;
        }
        let vreq = json!({
            "op": "VerifyExtents",
            "tenant": tenant,
            "cell": cell,
            "expected_min_commits": cur.expected_min_commits,
            "expected_min_size": cur.expected_min_size,
            "strict_min": false,
            "max_extents": 32,
            "keep_open": false,
        });
        if let Some(resp) =
            clients.call(ctx, cur.owner_host_idx, &vreq, Duration::from_secs(4)).await
            && resp.get("ok").and_then(Value::as_bool) == Some(true)
        {
            ctx.probes.inc_verifies();
            bucket_cell::buggify::probe("pressure_reclaim_verify_ok");
        }
    }

    /// Multi-hop fork chain (`root -> c1 -> c2 -> c3`) mixing `MakeVersion`, writes, uploads,
    /// `ShrinkMemory(0)`, and deleting intermediate ancestors while verifying the deepest leaf
    /// under concurrent `cladefs-gc` sweeps.
    async fn do_deep_fork_chain(
        ctx: &OrchestrateCtx,
        clients: &mut AgentClients,
        rng: &mut ChaosRng,
        slot_idx: usize,
    ) {
        let Some(slot) = ensure_slot_created(ctx, clients, rng, slot_idx).await else {
            return;
        };
        if slot.deleted || slot.mode != CellMode::Extent {
            return;
        }
        let Some((mut cur_t, mut cur_c)) = slot.cladefs_id else {
            return;
        };
        let mut cur_host = slot.owner_host_idx;
        let mut created: Vec<(usize, u64, u64)> = Vec::new();
        let hops = 2 + rng.range(2); // 2 or 3 nested fork hops

        for hop in 0..hops {
            let use_ver = rng.chance(60);
            let mut version = 0u64;
            if use_ver
                && let Some(vresp) = clients
                    .call(
                        ctx,
                        cur_host,
                        &json!({ "op": "MakeVersion", "tenant": cur_t, "cell": cur_c, "keep_last": 4 }),
                        Duration::from_secs(2),
                    )
                    .await
                && vresp.get("ok").and_then(Value::as_bool) == Some(true)
            {
                version = req_u64(&vresp, "version", 0);
            }
            let ephemeral = hop + 1 == hops && version != 0 && rng.chance(50);
            let next_host = if version != 0 && rng.chance(50) { 1 - cur_host } else { cur_host };
            let freq = json!({
                "op": "ForkCell",
                "tenant": cur_t,
                "cell": cur_c,
                "version": version,
                "ephemeral": ephemeral,
                "warm": version != 0 && rng.chance(50),
            });
            let Some(fresp) = clients.call(ctx, next_host, &freq, Duration::from_secs(3)).await
            else {
                break;
            };
            if fresp.get("ok").and_then(Value::as_bool) != Some(true) {
                break;
            }
            let nt = req_u64(&fresp, "tenant", 0);
            let nc = req_u64(&fresp, "cell", 0);
            if nc == 0 {
                break;
            }
            created.push((next_host, nt, nc));
            // Write + upload 2 extents on each generation so every layer owns segments.
            let _ = clients
                .call(
                    ctx,
                    next_host,
                    &json!({
                        "op": "CommitExtents",
                        "tenant": nt,
                        "cell": nc,
                        "count": 2,
                        "blocks": 2,
                        "seed": rng.next_u64().max(1),
                        "uploaded": !ephemeral,
                        "free_old": true,
                        "keep_open": false,
                    }),
                    Duration::from_secs(3),
                )
                .await;
            cur_host = next_host;
            cur_t = nt;
            cur_c = nc;
        }

        if created.len() >= 2 {
            bucket_cell::buggify::probe("pressure_deep_fork_chain");
            // Delete intermediate ancestors first, shrink memory, then verify deepest leaf still reads!
            let (leaf_host, leaf_t, leaf_c) = *created.last().unwrap();
            for &(h, t, c) in &created[..created.len() - 1] {
                // Chaos: call records a fatal answer itself; a lost or refused one is the chaos's.
                let _ = clients
                    .call(
                        ctx,
                        h,
                        &json!({ "op": "DeleteCell", "tenant": t, "cell": c, "close_first": true }),
                        Duration::from_secs(2),
                    )
                    .await;
            }
            // Chaos: call records a fatal answer itself; a lost or refused one is the chaos's.
            let _ = clients
                .call(
                    ctx,
                    leaf_host,
                    &json!({ "op": "ShrinkMemory", "target_bytes": 0 }),
                    Duration::from_secs(2),
                )
                .await;
            if let Some(vresp) = clients
                .call(
                    ctx,
                    leaf_host,
                    &json!({
                        "op": "VerifyExtents",
                        "tenant": leaf_t,
                        "cell": leaf_c,
                        "expected_min_commits": 0,
                        "expected_min_size": 0,
                        "strict_min": false,
                        "max_extents": 24,
                        "keep_open": false,
                    }),
                    Duration::from_secs(3),
                )
                .await
                && vresp.get("ok").and_then(Value::as_bool) == Some(true)
            {
                ctx.probes.inc_verifies();
                bucket_cell::buggify::probe("pressure_deep_fork_leaf_verified");
            }
            // Chaos: call records a fatal answer itself; a lost or refused one is the chaos's.
            let _ = clients
                .call(
                    ctx,
                    leaf_host,
                    &json!({ "op": "DeleteCell", "tenant": leaf_t, "cell": leaf_c, "close_first": true }),
                    Duration::from_secs(2),
                )
                .await;
        } else {
            for (h, t, c) in created {
                // Chaos: call records a fatal answer itself; a lost or refused one is the chaos's.
                let _ = clients
                    .call(
                        ctx,
                        h,
                        &json!({ "op": "DeleteCell", "tenant": t, "cell": c, "close_first": true }),
                        Duration::from_secs(2),
                    )
                    .await;
            }
        }
    }

    async fn do_set_disk_governance(
        ctx: &OrchestrateCtx,
        clients: &mut AgentClients,
        rng: &mut ChaosRng,
    ) {
        let host_idx = rng.range(2);
        let disk_id = if rng.chance(50) { "disk-0" } else { "disk-1" };
        let tight = rng.chance(55);
        let req = if tight {
            json!({
                "op": "SetDiskGovernance",
                "disk_id": disk_id,
                "cap_bytes": if rng.chance(50) { 4 * 1024 * 1024 } else { 8 * 1024 * 1024 },
                "cache_cap_bytes": 256 * 1024,
                "dirty_budget_bytes": 256 * 1024,
                "headroom_percent": 10,
            })
        } else {
            json!({
                "op": "SetDiskGovernance",
                "disk_id": disk_id,
                "cap_bytes": 48 * 1024 * 1024,
                "cache_cap_bytes": 4 * 1024 * 1024,
                "clear_dirty_budget": true,
                "clear_headroom": true,
            })
        };
        // Chaos: call records a fatal answer itself; a lost or refused one is the chaos's.
        let _ = clients.call(ctx, host_idx, &req, Duration::from_secs(2)).await;
    }

    async fn do_stream_abuse(
        ctx: &OrchestrateCtx,
        clients: &mut AgentClients,
        rng: &mut ChaosRng,
        slot_idx: usize,
    ) {
        let Some(snap) = ensure_slot_created(ctx, clients, rng, slot_idx).await else {
            return;
        };
        let Some((tenant, cell)) = snap.cladefs_id else {
            return;
        };
        let seed = rng.next_u64().max(1);
        let req = json!({
            "op": "StreamAbuse",
            "tenant": tenant,
            "cell": cell,
            "seed": seed,
        });
        // Chaos: call records a fatal answer itself; a lost or refused one is the chaos's.
        let _ = clients.call(ctx, snap.owner_host_idx, &req, Duration::from_secs(4)).await;
    }

    async fn step_pressure_reclaim_gc(
        ctx: &OrchestrateCtx,
        clients: &mut AgentClients,
        rng: &mut ChaosRng,
    ) {
        let slot_count = ctx.model.lock().await.cells.len();
        let slot_idx = rng.range(slot_count);
        let mode = {
            let m = ctx.model.lock().await;
            m.cells[slot_idx].mode
        };
        if mode == CellMode::Fdisk {
            let roll = rng.range(100);
            if roll < 42 {
                do_block_discard_resize(ctx, clients, rng, slot_idx).await;
            } else if roll < 58 {
                let host_idx = rng.range(2);
                // Chaos: call records a fatal answer itself; a lost or refused one is the chaos's.
                let _ = clients
                    .call(
                        ctx,
                        host_idx,
                        &json!({ "op": "ShrinkMemory", "target_bytes": 0 }),
                        Duration::from_secs(2),
                    )
                    .await;
            } else if roll < 70 {
                do_set_disk_governance(ctx, clients, rng).await;
            } else if roll < 80 {
                do_stream_abuse(ctx, clients, rng, slot_idx).await;
            } else if roll < 90 {
                let fdisk_lock = {
                    let m = ctx.model.lock().await;
                    Arc::clone(&m.cells[slot_idx].fdisk_lock)
                };
                let _guard = fdisk_lock.lock().await;
                do_place_or_failover(ctx, clients, rng, slot_idx, true).await;
            } else {
                do_cancel_mid_rpc(
                    ctx,
                    clients,
                    rng,
                    slot_idx,
                    &["resize", "upload", "place_cell", "shrink_memory"],
                )
                .await;
            }
            return;
        }

        let roll = rng.range(100);
        if roll < 26 {
            do_pressure_reclaim_burst(ctx, clients, rng, slot_idx).await;
        } else if roll < 42 {
            do_deep_fork_chain(ctx, clients, rng, slot_idx).await;
        } else if roll < 54 {
            do_set_disk_governance(ctx, clients, rng).await;
        } else if roll < 66 {
            do_stream_abuse(ctx, clients, rng, slot_idx).await;
        } else if roll < 76 {
            do_make_version_and_warm(ctx, clients, rng, slot_idx).await;
        } else if roll < 85 {
            do_fork_promote_migrate(ctx, clients, rng, slot_idx).await;
        } else if roll < 92 {
            do_place_or_failover(ctx, clients, rng, slot_idx, true).await;
        } else if roll < 96 {
            do_cancel_mid_rpc(
                ctx,
                clients,
                rng,
                slot_idx,
                &["shrink_memory", "upload", "fork", "migrate", "promote", "warm_version"],
            )
            .await;
        } else {
            do_upload_or_sync(ctx, clients, rng, slot_idx).await;
        }
    }

    // =========================================================================
    // Final quiescent verification pass across all live shared cells
    // =========================================================================

    async fn final_verification_pass(ctx: &OrchestrateCtx, clients: &mut AgentClients) {
        let mut up = [false; 2];
        for _ in 0..15 {
            for h in 0..2 {
                if let Some(resp) = clients
                    .call(ctx, h, &json!({ "op": "Health" }), Duration::from_millis(500))
                    .await
                {
                    up[h] = resp.get("ok").and_then(Value::as_bool) == Some(true);
                }
            }
            if ctx.fatal_flag.load(Ordering::Acquire) {
                return;
            }
            if up[0] && up[1] {
                break;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }

        // Restore relaxed disk governance caps before final verification so a tight cap
        // applied during chaos does not block quiescent reads/attaches.
        for h in 0..2 {
            if !up[h] {
                continue;
            }
            for disk_id in ["disk-0", "disk-1"] {
                // Chaos: call records a fatal answer itself; a lost or refused one is the chaos's.
                let _ = clients
                    .call(
                        ctx,
                        h,
                        &json!({
                            "op": "SetDiskGovernance",
                            "disk_id": disk_id,
                            "clear_cap": true,
                            "cache_cap_bytes": 8 * 1024 * 1024,
                            "clear_dirty_budget": true,
                            "clear_headroom": true,
                        }),
                        Duration::from_secs(1),
                    )
                    .await;
            }
        }

        let slots: Vec<TrackedCell> = {
            let m = ctx.model.lock().await;
            m.cells.clone()
        };
        for (idx, slot) in slots.into_iter().enumerate() {
            if ctx.fatal_flag.load(Ordering::Acquire) {
                return;
            }
            if slot.deleted {
                continue;
            }
            let Some((tenant, cell)) = slot.cladefs_id else {
                continue;
            };
            let mut verify_host = slot.owner_host_idx;
            if !up[verify_host] && up[1 - verify_host] {
                let dst = 1 - verify_host;
                let tok = ctx.model.lock().await.alloc_token() + 100;
                let cap = slot.expected_min_size.max(match slot.mode {
                    CellMode::Extent => DEFAULT_CELL_CAPACITY,
                    CellMode::Fdisk => DEFAULT_FDISK_CAPACITY,
                });
                let attach = clients
                    .call(
                        ctx,
                        dst,
                        &json!({
                            "op": "AttachCell",
                            "tenant": tenant,
                            "cell": cell,
                            "capacity": cap,
                            "token": tok,
                            "kind": "disk",
                            "drop_first": true,
                            "place_after": true,
                        }),
                        Duration::from_secs(3),
                    )
                    .await;
                if attach.as_ref().and_then(|v| v.get("ok")).and_then(Value::as_bool) == Some(true)
                {
                    verify_host = dst;
                    let mut m = ctx.model.lock().await;
                    m.cells[idx].owner_host_idx = dst;
                    m.cells[idx].token = tok;
                } else {
                    continue;
                }
            } else if !up[verify_host] {
                continue;
            }

            match slot.mode {
                CellMode::Extent => {
                    let req = json!({
                        "op": "VerifyExtents",
                        "tenant": tenant,
                        "cell": cell,
                        "expected_min_commits": slot.expected_min_commits,
                        "expected_min_size": slot.expected_min_size,
                        "strict_min": true,
                        "max_extents": 32,
                        "keep_open": false,
                    });
                    if let Some(resp) =
                        clients.call(ctx, verify_host, &req, Duration::from_secs(4)).await
                        && resp.get("ok").and_then(Value::as_bool) == Some(true)
                    {
                        ctx.probes.inc_verifies();
                    }
                }
                CellMode::Fdisk => {
                    let req = json!({
                        "op": "BlockDiscardAndResize",
                        "tenant": tenant,
                        "cell": cell,
                        "expected_min_size": slot.expected_min_size,
                        "strict_min": true,
                        "verify_only": true,
                        "expected_seed": slot.last_fdisk_seed,
                        "expected_discard_page": slot.last_fdisk_discard_page,
                        "expected_tail_page": slot.last_fdisk_tail.map(|(p, _)| p),
                        "expected_tail_seed": slot.last_fdisk_tail.map(|(_, s)| s),
                    });
                    if let Some(resp) =
                        clients.call(ctx, verify_host, &req, Duration::from_secs(4)).await
                        && resp.get("ok").and_then(Value::as_bool) == Some(true)
                    {
                        ctx.probes.inc_verifies();
                    }
                }
            }
        }

        // Release all open `CellClient` connections (and their mapped `/memfd` pages) on both
        // agents before `orchestrate` returns so a subsequent `cladefs-cluster-audit` SIGTERM
        // drain test does not wait on long-lived agent `pidfd`s (TASK-79.100).
        for h in 0..2 {
            if up[h] {
                // Chaos: call records a fatal answer itself; a lost or refused one is the chaos's.
                let _ = clients
                    .call(ctx, h, &json!({ "op": "CloseAllCells" }), Duration::from_secs(2))
                    .await;
            }
        }
    }
}
