// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Lightweight, crash-persisted static S3 server for RewindVM exploration (`board 15733`).
//!
//! Replaces the 512 MiB RustFS VM with a compact, single-binary HTTP/1.1 S3 server that:
//! - Persists every object atomically on `--data-dir` (`.tmp/<seq>.tmp` -> `sync_all()` ->
//!   `rename()` -> parent-dir `sync_all()`), keeping only object metadata in RAM so bucket VMs
//!   run in small memory and survive crashes & RewindVM `DiskFaults` cleanly.
//! - Reloads persisted buckets and objects from `--data-dir` on startup.
//! - Implements the exact path-style S3 subset `cladefs` (`object_store`) and
//!   `cladefs-rewind-driver s3-init` use: `PUT`/`HEAD` bucket, `PUT`/`GET`/`HEAD`/`DELETE`
//!   object (including `If-None-Match`, `If-Match`, `Range`, `x-amz-write-offset-bytes`),
//!   `POST /<bucket>[/<subpath>]?delete` (`DeleteObjects`), and `GET /<bucket>?list-type=2` (with `prefix`,
//!   `delimiter`, `continuation-token`, `start-after`, `max-keys`, `encoding-type=url`).
//! - Serves `GET /_health`, `GET /health/ready`, and `GET /_audit/keys?bucket=<name>`.
//! - Optionally injects RewindVM BUGGIFY S3 protocol faults (`--faults`) via
//!   `bucket_cell::buggify!` and emits `bucket_cell::buggify::probe("s3_fault_...")`.

#![deny(clippy::undocumented_unsafe_blocks)]

#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(not(madsim))]
mod imp {
    use anyhow::{Context, Result, bail, ensure};
    use std::collections::BTreeMap;
    use std::fs::{self, File};
    use std::future::poll_fn;
    use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
    use std::path::{Path, PathBuf};
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::task::Poll;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::RwLock;

    const OBJ_MAGIC: &[u8; 8] = b"CLADS3V1";
    const OBJ_HEADER_LEN: usize = 56;
    const MAX_HEADER_LINE_LEN: usize = 64 * 1024;
    const MAX_HEADERS: usize = 128;
    const MAX_BODY_LEN: usize = 128 * 1024 * 1024;
    const MAX_APPEND_PARTS: u32 = 10_000;

    struct Config {
        listen: String,
        data_dir: PathBuf,
        buckets: Vec<String>,
        faults: bool,
    }

    fn usage() -> &'static str {
        "usage: cladefs-rewind-s3 [--listen ADDR] [--data-dir PATH] [--bucket NAME]... [--faults]"
    }

    fn parse_args() -> Result<Config> {
        let mut listen = "0.0.0.0:9000".to_owned();
        let mut data_dir = PathBuf::from("/data/s3");
        let mut buckets = Vec::new();
        let mut faults = false;

        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "-h" | "--help" => {
                    println!("{}", usage());
                    std::process::exit(0);
                }
                "--listen" => {
                    listen = args.next().context("missing value for --listen")?;
                }
                "--data-dir" => {
                    let val = args.next().context("missing value for --data-dir")?;
                    data_dir = PathBuf::from(val);
                }
                "--bucket" => {
                    let val = args.next().context("missing value for --bucket")?;
                    validate_bucket_name(&val)?;
                    buckets.push(val);
                }
                "--faults" => {
                    faults = true;
                }
                other => {
                    if let Some(val) = other.strip_prefix("--listen=") {
                        listen = val.to_owned();
                    } else if let Some(val) = other.strip_prefix("--data-dir=") {
                        data_dir = PathBuf::from(val);
                    } else if let Some(val) = other.strip_prefix("--bucket=") {
                        validate_bucket_name(val)?;
                        buckets.push(val.to_owned());
                    } else {
                        bail!("unknown argument {other:?}\n{}", usage());
                    }
                }
            }
        }

        Ok(Config { listen, data_dir, buckets, faults })
    }

    fn validate_bucket_name(name: &str) -> Result<()> {
        ensure!(
            !name.is_empty()
                && name != "."
                && name != ".."
                && !name.starts_with('.')
                && !name.contains('/')
                && !name.contains('\\')
                && !name.contains('\0'),
            "invalid bucket name {name:?}"
        );
        Ok(())
    }

    #[derive(Clone)]
    struct ObjectMeta {
        version: u64,
        /// Unquoted lowercase hex ETag; emitted quoted (`"<etag>"`) in HTTP/XML.
        etag: String,
        size: u64,
        mtime: SystemTime,
        appends: u32,
        file_path: PathBuf,
        data_offset: u64,
    }

    struct BucketState {
        dir: PathBuf,
        objects: BTreeMap<String, ObjectMeta>,
    }

    struct Store {
        buckets: BTreeMap<String, BucketState>,
        next_version: u64,
    }

    struct ServerState {
        data_dir: PathBuf,
        tmp_dir: PathBuf,
        faults: bool,
        tmp_seq: AtomicU64,
        store: RwLock<Store>,
    }

    impl ServerState {
        fn open(cfg: &Config) -> Result<Self> {
            let tmp_dir = cfg.data_dir.join(".tmp");
            fs::create_dir_all(&tmp_dir)
                .with_context(|| format!("creating {}", tmp_dir.display()))?;
            // Clean up any temp files left behind by a hard crash.
            let entries =
                fs::read_dir(&tmp_dir).with_context(|| format!("listing {}", tmp_dir.display()))?;
            for entry in entries {
                let entry = entry.with_context(|| format!("listing {}", tmp_dir.display()))?;
                let path = entry.path();
                let kind =
                    entry.file_type().with_context(|| format!("statting {}", path.display()))?;
                if kind.is_file() {
                    fs::remove_file(&path)
                        .with_context(|| format!("removing {}", path.display()))?;
                }
            }
            sync_dir(&tmp_dir).with_context(|| format!("syncing {}", tmp_dir.display()))?;

            // Ensure CLI-requested buckets exist on disk before scanning.
            for bucket in &cfg.buckets {
                let bdir = cfg.data_dir.join(bucket);
                fs::create_dir_all(&bdir)
                    .with_context(|| format!("creating bucket dir {}", bdir.display()))?;
            }
            sync_dir(&cfg.data_dir)?;

            let mut buckets = BTreeMap::new();
            let mut max_version = 0u64;

            for entry in fs::read_dir(&cfg.data_dir)
                .with_context(|| format!("reading {}", cfg.data_dir.display()))?
            {
                let entry = entry?;
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let Some(name) = entry.file_name().to_str().map(ToOwned::to_owned) else {
                    continue;
                };
                if name.starts_with('.') || validate_bucket_name(&name).is_err() {
                    continue;
                }
                let mut objects = BTreeMap::new();
                for obj_entry in fs::read_dir(&path)
                    .with_context(|| format!("reading bucket dir {}", path.display()))?
                {
                    let obj_entry = obj_entry?;
                    let obj_path = obj_entry.path();
                    if !obj_path.is_file() {
                        continue;
                    }
                    let is_obj = obj_path.extension().and_then(|e| e.to_str()) == Some("obj");
                    if !is_obj {
                        continue;
                    }
                    match load_object_meta(&obj_path) {
                        Ok((key, meta)) => {
                            if meta.version > max_version {
                                max_version = meta.version;
                            }
                            objects.insert(key, meta);
                        }
                        Err(err) => {
                            eprintln!(
                                "cladefs-rewind-s3: skipping corrupt object {}: {err:#}",
                                obj_path.display()
                            );
                        }
                    }
                }
                buckets.insert(name, BucketState { dir: path, objects });
            }

            Ok(Self {
                data_dir: cfg.data_dir.clone(),
                tmp_dir,
                faults: cfg.faults,
                tmp_seq: AtomicU64::new(1),
                store: RwLock::new(Store { buckets, next_version: max_version }),
            })
        }

        fn next_tmp_path(&self) -> PathBuf {
            let seq = self.tmp_seq.fetch_add(1, Ordering::Relaxed);
            self.tmp_dir.join(format!("{seq:016x}.tmp"))
        }
    }

    fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
        for &b in bytes {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash
    }

    fn fnv1a64(bytes: &[u8]) -> u64 {
        fnv1a_update(0xcbf2_9ce4_8422_2325, bytes)
    }

    /// Deterministic flat filename for any S3 key (well under ext4's 255-byte limit).
    fn key_filename(key: &str) -> String {
        let bytes = key.as_bytes();
        let h1 = fnv1a64(bytes);
        let mut h2 = 0x8422_2325_cbf2_9ce4u64 ^ (bytes.len() as u64);
        for &b in bytes.iter().rev() {
            h2 ^= u64::from(b);
            h2 = h2.wrapping_mul(0x0000_0100_0000_01b3);
        }
        format!("{h1:016x}{h2:016x}_{}.obj", bytes.len())
    }

    fn compute_etag(version: u64, data: &[u8]) -> String {
        let content_hash = fnv1a64(data);
        format!("{version:016x}{content_hash:016x}")
    }

    fn sync_dir(dir: &Path) -> io::Result<()> {
        let f = File::open(dir)?;
        f.sync_all()
    }

    /// Removes the objects' files `paths`, one gone already counted removed, and syncs `dir`,
    /// their bucket's, so that no crash brings back an object a DELETE answered for.
    fn remove_durably(paths: &[PathBuf], dir: &Path) -> io::Result<()> {
        for path in paths {
            match fs::remove_file(path) {
                Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
                _ => {}
            }
        }
        sync_dir(dir)
    }

    /// The answer to a DELETE whose files `remove_durably` removed, or failed to: an error
    /// (500), the objects kept in the index for a retry to remove, as S3 may keep them after one.
    fn removed_durably(
        removed: std::result::Result<io::Result<()>, tokio::task::JoinError>,
        what: &str,
    ) -> Option<HttpResponse> {
        let err = match removed {
            Ok(Ok(())) => return None,
            Ok(Err(err)) => err.to_string(),
            Err(err) => err.to_string(),
        };
        eprintln!("cladefs-rewind-s3: removing {what}: {err}");
        Some(HttpResponse::xml_error(500, "InternalError", "disk delete failed", false))
    }

    struct ObjectWrite<'a> {
        tmp_path: &'a Path,
        final_path: &'a Path,
        bucket_dir: &'a Path,
        version: u64,
        mtime: SystemTime,
        appends: u32,
        key: &'a str,
        etag: &'a str,
        data: &'a [u8],
    }

    /// Writes a self-describing object envelope atomically:
    /// `.tmp/<seq>.tmp` -> `sync_all()` -> `rename()` -> `sync_dir(bucket_dir)`.
    fn persist_object_atomic(w: &ObjectWrite<'_>) -> io::Result<u64> {
        let since = w.mtime.duration_since(UNIX_EPOCH).unwrap_or_default();
        let mtime_secs = since.as_secs();
        let mtime_nanos = since.subsec_nanos();
        let key_bytes = w.key.as_bytes();
        let etag_bytes = w.etag.as_bytes();
        let key_len = u32::try_from(key_bytes.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "key too long"))?;
        let etag_len = u32::try_from(etag_bytes.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "etag too long"))?;
        let data_len = w.data.len() as u64;

        let mut hdr = [0u8; OBJ_HEADER_LEN];
        hdr[0..8].copy_from_slice(OBJ_MAGIC);
        hdr[8..16].copy_from_slice(&w.version.to_le_bytes());
        hdr[16..24].copy_from_slice(&mtime_secs.to_le_bytes());
        hdr[24..28].copy_from_slice(&mtime_nanos.to_le_bytes());
        hdr[28..32].copy_from_slice(&w.appends.to_le_bytes());
        hdr[32..36].copy_from_slice(&key_len.to_le_bytes());
        hdr[36..40].copy_from_slice(&etag_len.to_le_bytes());
        hdr[40..48].copy_from_slice(&data_len.to_le_bytes());

        let mut csum = fnv1a_update(0xcbf2_9ce4_8422_2325, &hdr[0..48]);
        csum = fnv1a_update(csum, key_bytes);
        csum = fnv1a_update(csum, etag_bytes);
        csum = fnv1a_update(csum, w.data);
        hdr[48..56].copy_from_slice(&csum.to_le_bytes());

        let write_result = (|| -> io::Result<()> {
            let mut f = File::create(w.tmp_path)?;
            f.write_all(&hdr)?;
            f.write_all(key_bytes)?;
            f.write_all(etag_bytes)?;
            f.write_all(w.data)?;
            f.sync_all()?;
            drop(f);
            fs::rename(w.tmp_path, w.final_path)?;
            sync_dir(w.bucket_dir)?;
            Ok(())
        })();

        if let Err(err) = write_result {
            // The write's error is the answer; a temporary file left is swept at the next start.
            let _ = fs::remove_file(w.tmp_path);
            return Err(err);
        }

        let data_offset = (OBJ_HEADER_LEN as u64)
            .checked_add(u64::from(key_len))
            .and_then(|v| v.checked_add(u64::from(etag_len)))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "offset overflow"))?;
        Ok(data_offset)
    }

    struct ParsedHeader {
        version: u64,
        mtime_secs: u64,
        mtime_nanos: u32,
        appends: u32,
        key_len: usize,
        etag_len: usize,
        data_len: u64,
        checksum: u64,
    }

    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    fn parse_header_fields(hdr: &[u8; OBJ_HEADER_LEN]) -> Result<ParsedHeader> {
        if hdr.get(0..8) != Some(OBJ_MAGIC.as_slice()) {
            bail!("bad object magic");
        }
        let read_u64 = |range: std::ops::Range<usize>| -> Result<u64> {
            let slice = hdr.get(range).context("header u64 bounds")?;
            let arr: [u8; 8] = slice.try_into().context("header u64 len")?;
            Ok(u64::from_le_bytes(arr))
        };
        let read_u32 = |range: std::ops::Range<usize>| -> Result<u32> {
            let slice = hdr.get(range).context("header u32 bounds")?;
            let arr: [u8; 4] = slice.try_into().context("header u32 len")?;
            Ok(u32::from_le_bytes(arr))
        };
        let version = read_u64(8..16)?;
        let mtime_secs = read_u64(16..24)?;
        let mtime_nanos = read_u32(24..28)?;
        ensure!(mtime_nanos < 1_000_000_000, "invalid mtime_nanos {mtime_nanos}");
        let appends = read_u32(28..32)?;
        let key_len = usize::try_from(read_u32(32..36)?).context("key_len overflow")?;
        let etag_len = usize::try_from(read_u32(36..40)?).context("etag_len overflow")?;
        let data_len = read_u64(40..48)?;
        let checksum = read_u64(48..56)?;
        ensure!(key_len <= bucket_cell::layout::MAX_KEY, "key_len {key_len} exceeds MAX_KEY");
        ensure!(etag_len <= 256, "etag_len {etag_len} too large");
        ensure!(data_len <= MAX_BODY_LEN as u64, "data_len {data_len} exceeds MAX_BODY_LEN");
        Ok(ParsedHeader {
            version,
            mtime_secs,
            mtime_nanos,
            appends,
            key_len,
            etag_len,
            data_len,
            checksum,
        })
    }

    fn load_object_meta(path: &Path) -> Result<(String, ObjectMeta)> {
        let mut f = File::open(path)?;
        let file_len = f.metadata()?.len();
        let mut hdr = [0u8; OBJ_HEADER_LEN];
        f.read_exact(&mut hdr).context("reading object header")?;
        let parsed = parse_header_fields(&hdr)?;
        let data_offset = (OBJ_HEADER_LEN as u64)
            .checked_add(parsed.key_len as u64)
            .and_then(|v| v.checked_add(parsed.etag_len as u64))
            .context("object offset overflow")?;
        let expected_len =
            data_offset.checked_add(parsed.data_len).context("object size overflow")?;
        ensure!(
            file_len == expected_len,
            "file length mismatch: on disk {file_len}, expected {expected_len}"
        );

        let mut key_buf = vec![0u8; parsed.key_len];
        f.read_exact(&mut key_buf).context("reading object key")?;
        let mut etag_buf = vec![0u8; parsed.etag_len];
        f.read_exact(&mut etag_buf).context("reading object etag")?;

        // Stream-verify checksum so startup reload uses O(1) memory even for large buckets.
        let mut csum = fnv1a_update(0xcbf2_9ce4_8422_2325, &hdr[0..48]);
        csum = fnv1a_update(csum, &key_buf);
        csum = fnv1a_update(csum, &etag_buf);
        let mut remaining = parsed.data_len;
        let mut chunk = vec![0u8; 64 * 1024];
        while remaining > 0 {
            let to_read = (remaining as usize).min(chunk.len());
            f.read_exact(&mut chunk[..to_read]).context("reading object payload")?;
            csum = fnv1a_update(csum, &chunk[..to_read]);
            remaining -= to_read as u64;
        }
        ensure!(
            csum == parsed.checksum,
            "checksum mismatch: got {csum:#x}, want {:#x}",
            parsed.checksum
        );

        let key = String::from_utf8(key_buf).context("non-UTF8 object key")?;
        let etag = String::from_utf8(etag_buf).context("non-UTF8 object etag")?;
        let mtime = UNIX_EPOCH + Duration::new(parsed.mtime_secs, parsed.mtime_nanos);

        Ok((
            key,
            ObjectMeta {
                version: parsed.version,
                etag,
                size: parsed.data_len,
                mtime,
                appends: parsed.appends.max(1),
                file_path: path.to_path_buf(),
                data_offset,
            },
        ))
    }

    fn read_object_slice(
        mut file: File,
        data_offset: u64,
        start: u64,
        len: usize,
    ) -> io::Result<Vec<u8>> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let seek_pos = data_offset
            .checked_add(start)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek offset overflow"))?;
        file.seek(SeekFrom::Start(seek_pos))?;
        let mut buf = vec![0u8; len];
        file.read_exact(&mut buf)?;
        Ok(buf)
    }

    // -------------------------------------------------------------------------
    // Async HTTP/1.1 framing over tokio::net::TcpStream (zero io-util dependency)
    // -------------------------------------------------------------------------

    async fn stream_read(stream: &mut TcpStream, dst: &mut [u8]) -> io::Result<usize> {
        poll_fn(|cx| {
            let mut buf = ReadBuf::new(dst);
            match Pin::new(&mut *stream).poll_read(cx, &mut buf) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(buf.filled().len())),
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                Poll::Pending => Poll::Pending,
            }
        })
        .await
    }

    async fn stream_write_all(stream: &mut TcpStream, mut src: &[u8]) -> io::Result<()> {
        while !src.is_empty() {
            let n = poll_fn(|cx| Pin::new(&mut *stream).poll_write(cx, src)).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole buffer",
                ));
            }
            src = &src[n..];
        }
        Ok(())
    }

    async fn stream_flush(stream: &mut TcpStream) -> io::Result<()> {
        poll_fn(|cx| Pin::new(&mut *stream).poll_flush(cx)).await
    }

    async fn stream_shutdown(stream: &mut TcpStream) -> io::Result<()> {
        poll_fn(|cx| Pin::new(&mut *stream).poll_shutdown(cx)).await
    }

    struct Conn {
        stream: TcpStream,
        buf: Vec<u8>,
        pos: usize,
        scratch: Vec<u8>,
    }

    impl Conn {
        fn new(stream: TcpStream) -> Self {
            Self { stream, buf: Vec::with_capacity(8192), pos: 0, scratch: vec![0u8; 32 * 1024] }
        }

        async fn fill(&mut self) -> io::Result<usize> {
            if self.pos == self.buf.len() {
                self.buf.clear();
                self.pos = 0;
            } else if self.pos >= 8192 {
                self.buf.drain(..self.pos);
                self.pos = 0;
            }
            let n = stream_read(&mut self.stream, &mut self.scratch).await?;
            if n > 0 {
                self.buf.extend_from_slice(&self.scratch[..n]);
            }
            Ok(n)
        }

        async fn read_line(&mut self, max_len: usize) -> io::Result<Option<String>> {
            loop {
                if let Some(rel) = self.buf[self.pos..].iter().position(|&b| b == b'\n') {
                    let end = self.pos + rel;
                    let raw = &self.buf[self.pos..end];
                    let trimmed = raw.strip_suffix(b"\r").unwrap_or(raw);
                    let line = String::from_utf8_lossy(trimmed).into_owned();
                    self.pos = end + 1;
                    return Ok(Some(line));
                }
                if self.buf.len().saturating_sub(self.pos) > max_len {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "HTTP header line too long",
                    ));
                }
                if self.fill().await? == 0 {
                    if self.pos == self.buf.len() {
                        return Ok(None);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "EOF inside HTTP line",
                    ));
                }
            }
        }

        async fn read_exact(&mut self, len: usize) -> io::Result<Vec<u8>> {
            if len > MAX_BODY_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "request body exceeds limit",
                ));
            }
            let mut out = Vec::with_capacity(len.min(64 * 1024));
            let avail = self.buf.len().saturating_sub(self.pos).min(len);
            if avail > 0 {
                out.extend_from_slice(&self.buf[self.pos..self.pos + avail]);
                self.pos += avail;
            }
            if self.pos == self.buf.len() {
                self.buf.clear();
                self.pos = 0;
            }
            while out.len() < len {
                let want = (len - out.len()).min(self.scratch.len());
                let n = stream_read(&mut self.stream, &mut self.scratch[..want]).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "EOF reading request body",
                    ));
                }
                out.extend_from_slice(&self.scratch[..n]);
            }
            Ok(out)
        }

        async fn read_chunked_body(&mut self) -> io::Result<Vec<u8>> {
            let mut body = Vec::new();
            loop {
                let Some(line) = self.read_line(4096).await? else {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "EOF reading chunk size",
                    ));
                };
                let hex = line.split(';').next().unwrap_or("").trim();
                let chunk_len = usize::from_str_radix(hex, 16).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, format!("bad chunk size {line:?}"))
                })?;
                if chunk_len == 0 {
                    // Consume trailing headers until blank line.
                    loop {
                        let Some(trailer) = self.read_line(MAX_HEADER_LINE_LEN).await? else {
                            break;
                        };
                        if trailer.is_empty() {
                            break;
                        }
                    }
                    break;
                }
                let next_total = body
                    .len()
                    .checked_add(chunk_len)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "body overflow"))?;
                if next_total > MAX_BODY_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "chunked body exceeds limit",
                    ));
                }
                let data = self.read_exact(chunk_len).await?;
                body.extend_from_slice(&data);
                // Consume CRLF after chunk payload.
                let crlf = self.read_line(4).await?;
                if crlf.as_deref() != Some("") {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "missing CRLF after chunk",
                    ));
                }
            }
            Ok(body)
        }

        async fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
            stream_write_all(&mut self.stream, data).await
        }

        async fn flush(&mut self) -> io::Result<()> {
            stream_flush(&mut self.stream).await
        }

        async fn shutdown(&mut self) -> io::Result<()> {
            stream_shutdown(&mut self.stream).await
        }
    }

    struct HttpRequest {
        method: String,
        target: String,
        http10: bool,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl HttpRequest {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
        }

        fn should_close(&self) -> bool {
            if let Some(conn) = self.header("connection") {
                if conn.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")) {
                    return true;
                }
                if self.http10
                    && conn.split(',').any(|t| t.trim().eq_ignore_ascii_case("keep-alive"))
                {
                    return false;
                }
            }
            self.http10
        }
    }

    /// Decodes AWS SigV4 streaming chunked-signature framing:
    /// `<hex-size>;chunk-signature=<sig>\r\n<payload>\r\n...0;chunk-signature=<sig>\r\n[trailers]\r\n`.
    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    fn decode_aws_chunked_payload(raw: &[u8]) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < raw.len() {
            let tail = raw.get(pos..).ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "truncated aws chunk")
            })?;
            let line_rel = tail.windows(2).position(|w| w == b"\r\n").ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "missing CRLF in aws chunk header")
            })?;
            let line_bytes = tail.get(..line_rel).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "aws chunk header slice")
            })?;
            let line = std::str::from_utf8(line_bytes).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 aws chunk header")
            })?;
            let hex = line.split(';').next().unwrap_or("").trim();
            let chunk_len = usize::from_str_radix(hex, 16).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, format!("bad aws chunk size {hex:?}"))
            })?;
            let payload_start = pos
                .checked_add(line_rel)
                .and_then(|v| v.checked_add(2))
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "aws chunk overflow"))?;
            if chunk_len == 0 {
                break;
            }
            let payload_end = payload_start.checked_add(chunk_len).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "aws chunk end overflow")
            })?;
            let payload = raw.get(payload_start..payload_end).ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "truncated aws chunk payload")
            })?;
            let next_out_len = out.len().checked_add(payload.len()).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "decoded body overflow")
            })?;
            if next_out_len > MAX_BODY_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "decoded aws payload exceeds limit",
                ));
            }
            out.extend_from_slice(payload);
            let after_crlf = payload_end
                .checked_add(2)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "aws crlf overflow"))?;
            if raw.get(payload_end..after_crlf) != Some(b"\r\n".as_slice()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "missing CRLF after aws chunk payload",
                ));
            }
            pos = after_crlf;
        }
        Ok(out)
    }

    async fn read_http_request(conn: &mut Conn) -> io::Result<Option<HttpRequest>> {
        let request_line = loop {
            match conn.read_line(MAX_HEADER_LINE_LEN).await? {
                None => return Ok(None),
                Some(line) if line.is_empty() => continue,
                Some(line) => break line,
            }
        };
        let mut parts = request_line.split_whitespace();
        let Some(method) = parts.next() else {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "missing HTTP method"));
        };
        let Some(target) = parts.next() else {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "missing HTTP target"));
        };
        let version = parts.next().unwrap_or("HTTP/1.1");
        let http10 = version.eq_ignore_ascii_case("HTTP/1.0");

        let mut headers = Vec::new();
        let mut content_length: Option<usize> = None;
        let mut chunked = false;
        let mut expect_continue = false;

        loop {
            let Some(line) = conn.read_line(MAX_HEADER_LINE_LEN).await? else {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF reading HTTP headers",
                ));
            };
            if line.is_empty() {
                break;
            }
            if headers.len() >= MAX_HEADERS {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "too many HTTP headers"));
            }
            if let Some((k, v)) = line.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let vt = v.trim().to_owned();
                if kl == "content-length" {
                    let parsed = vt.parse::<usize>().map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "invalid Content-Length")
                    })?;
                    content_length = Some(parsed);
                } else if kl == "transfer-encoding" && vt.to_ascii_lowercase().contains("chunked") {
                    chunked = true;
                } else if kl == "expect" && vt.to_ascii_lowercase().contains("100-continue") {
                    expect_continue = true;
                }
                headers.push((kl, vt));
            }
        }

        if expect_continue {
            conn.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
            conn.flush().await?;
        }

        let mut body = if chunked {
            conn.read_chunked_body().await?
        } else if let Some(len) = content_length {
            if len > 0 { conn.read_exact(len).await? } else { Vec::new() }
        } else {
            Vec::new()
        };

        let is_aws_streaming = headers.iter().any(|(k, v)| {
            k == "x-amz-content-sha256" && v.to_ascii_uppercase().starts_with("STREAMING-")
        });
        if is_aws_streaming && !body.is_empty() {
            body = decode_aws_chunked_payload(&body)?;
        }

        Ok(Some(HttpRequest {
            method: method.to_owned(),
            target: target.to_owned(),
            http10,
            headers,
            body,
        }))
    }

    // -------------------------------------------------------------------------
    // HTTP response helpers + RFC 7231 date + URL / XML helpers
    // -------------------------------------------------------------------------

    /// Formats `time` in RFC 7231 / RFC 9110 IMF-fixdate (`Sun, 22 Nov 2026 13:00:00 GMT`).
    fn http_date(time: SystemTime) -> String {
        const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
        const MONTHS: [&str; 12] =
            ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
        let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
        let secs = since.as_secs();
        let days = (secs / 86_400) as i64;
        let sod = secs % 86_400;
        let hour = sod / 3_600;
        let min = (sod % 3_600) / 60;
        let sec = sod % 60;
        // 1970-01-01 was Thursday (index 4).
        let dow = DAYS[(days + 4).rem_euclid(7) as usize];
        // Howard Hinnant's civil_from_days: proleptic Gregorian date from days since 1970-01-01.
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097) as u64;
        let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
        let y = yoe as i64 + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = y + i64::from(month <= 2);
        let mon = MONTHS[(month - 1) as usize];
        format!("{dow}, {day:02} {mon} {year:04} {hour:02}:{min:02}:{sec:02} GMT")
    }

    fn reason_phrase(status: u16) -> &'static str {
        match status {
            200 => "OK",
            204 => "No Content",
            206 => "Partial Content",
            400 => "Bad Request",
            404 => "Not Found",
            405 => "Method Not Allowed",
            412 => "Precondition Failed",
            416 => "Range Not Satisfiable",
            500 => "Internal Server Error",
            503 => "Service Unavailable",
            _ => "Status",
        }
    }

    struct HttpResponse {
        status: u16,
        headers: Vec<(&'static str, String)>,
        body: Vec<u8>,
        /// For HEAD: advertise this Content-Length while sending 0 body bytes.
        content_length_override: Option<u64>,
        head_only: bool,
        /// When set, write only this many bytes of `body`, then close TCP (truncated GET fault).
        truncate_after: Option<usize>,
    }

    impl HttpResponse {
        fn empty(status: u16) -> Self {
            Self {
                status,
                headers: Vec::new(),
                body: Vec::new(),
                content_length_override: None,
                head_only: false,
                truncate_after: None,
            }
        }

        fn xml_error(status: u16, code: &str, message: &str, head_only: bool) -> Self {
            let xml = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                 <Error><Code>{}</Code><Message>{}</Message></Error>",
                xml_escape(code),
                xml_escape(message)
            );
            Self {
                status,
                headers: vec![("Content-Type", "application/xml".to_owned())],
                body: if head_only { Vec::new() } else { xml.into_bytes() },
                content_length_override: if head_only { Some(0) } else { None },
                head_only,
                truncate_after: None,
            }
        }
    }

    enum ConnAction {
        KeepAlive,
        Close,
    }

    async fn write_response(
        conn: &mut Conn,
        resp: &HttpResponse,
        close: bool,
    ) -> io::Result<ConnAction> {
        let mut head = format!(
            "HTTP/1.1 {} {}\r\nDate: {}\r\n",
            resp.status,
            reason_phrase(resp.status),
            http_date(SystemTime::now()),
        );
        // RFC 9110 §8.6: never send Content-Length on 204 No Content.
        if resp.status != 204 {
            let len = resp.content_length_override.unwrap_or(resp.body.len() as u64);
            head.push_str(&format!("Content-Length: {len}\r\n"));
        }
        if close && resp.truncate_after.is_none() {
            head.push_str("Connection: close\r\n");
        }
        for (k, v) in &resp.headers {
            head.push_str(k);
            head.push_str(": ");
            head.push_str(v);
            head.push_str("\r\n");
        }
        head.push_str("\r\n");

        conn.write_all(head.as_bytes()).await?;
        if let Some(partial) = resp.truncate_after {
            let n = partial.min(resp.body.len());
            if n > 0 {
                conn.write_all(&resp.body[..n]).await?;
            }
            conn.flush().await?;
            // Its peer gone already: the connection is closed either way.
            let _ = conn.shutdown().await;
            return Ok(ConnAction::Close);
        }
        if !resp.head_only && resp.status != 204 && !resp.body.is_empty() {
            conn.write_all(&resp.body).await?;
        }
        conn.flush().await?;
        Ok(if close { ConnAction::Close } else { ConnAction::KeepAlive })
    }

    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    fn percent_decode_path(raw: &str) -> Result<String> {
        let bytes = raw.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0usize;
        while let Some(&b) = bytes.get(i) {
            if b == b'%' {
                let hi = bytes.get(i.checked_add(1).context("percent overflow")?).copied();
                let lo = bytes.get(i.checked_add(2).context("percent overflow")?).copied();
                let (Some(hi), Some(lo)) = (hi, lo) else {
                    bail!("truncated percent escape in path");
                };
                let hex = [hi, lo];
                let hex_str = std::str::from_utf8(&hex).context("non-UTF8 percent escape")?;
                let val = u8::from_str_radix(hex_str, 16).context("invalid percent escape")?;
                out.push(val);
                i = i.checked_add(3).context("percent index overflow")?;
            } else {
                out.push(b);
                i = i.checked_add(1).context("path index overflow")?;
            }
        }
        String::from_utf8(out).context("non-UTF8 decoded path")
    }

    fn s3_url_encode(s: &str) -> String {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        let mut out = String::with_capacity(s.len());
        for &b in s.as_bytes() {
            let unreserved =
                b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/');
            if unreserved {
                out.push(b as char);
            } else {
                out.push('%');
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0f) as usize] as char);
            }
        }
        out
    }

    fn xml_escape(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for ch in s.chars() {
            match ch {
                '&' => out.push_str("&amp;"),
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                '"' => out.push_str("&quot;"),
                '\'' => out.push_str("&apos;"),
                other => out.push(other),
            }
        }
        out
    }

    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    fn xml_unescape(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut rest = s;
        while let Some(amp) = rest.find('&') {
            if let Some(prefix) = rest.get(..amp) {
                out.push_str(prefix);
            }
            let after_amp = rest.get(amp..).unwrap_or("");
            if let Some(semi) = after_amp.find(';') {
                let entity = after_amp.get(1..semi).unwrap_or("");
                let decoded = match entity {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    other => {
                        if let Some(hex) =
                            other.strip_prefix("#x").or_else(|| other.strip_prefix("#X"))
                        {
                            // Not a number: no entity, kept as written.
                            u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
                        } else if let Some(dec) = other.strip_prefix('#') {
                            // Not a number: no entity, kept as written.
                            dec.parse::<u32>().ok().and_then(char::from_u32)
                        } else {
                            None
                        }
                    }
                };
                if let Some(ch) = decoded {
                    out.push(ch);
                } else if let Some(raw_ent) = after_amp.get(..=semi) {
                    out.push_str(raw_ent);
                }
                rest = after_amp.get(semi.saturating_add(1)..).unwrap_or("");
            } else {
                out.push_str(after_amp);
                rest = "";
            }
        }
        out.push_str(rest);
        out
    }

    /// Strips optional weak-ETag prefix (`W/`) and surrounding quotes so quoted and unquoted
    /// `If-Match` / `If-None-Match` values compare cleanly against our stored unquoted ETag.
    fn normalize_etag(raw: &str) -> &str {
        let trimmed = raw.trim();
        let without_weak = trimmed.strip_prefix("W/").unwrap_or(trimmed).trim();
        without_weak.trim_matches('"')
    }

    fn etag_header_matches(header_val: &str, stored_unquoted: &str) -> bool {
        let trimmed = header_val.trim();
        if trimmed == "*" {
            return true;
        }
        trimmed.split(',').any(|candidate| normalize_etag(candidate) == stored_unquoted)
    }

    #[derive(Debug)]
    enum RangeParse {
        Valid(u64, u64), // inclusive start, exclusive end
        NotSatisfiable,
        BadRequest,
    }

    #[deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
    fn parse_byte_range(raw: &str, size: u64) -> RangeParse {
        let Some(spec) = raw.trim().strip_prefix("bytes=") else {
            return RangeParse::BadRequest;
        };
        let Some((start_s, end_s)) = spec.split_once('-') else {
            return RangeParse::BadRequest;
        };
        match (start_s.trim(), end_s.trim()) {
            ("", suffix_s) => match suffix_s.parse::<u64>() {
                Ok(0) => RangeParse::NotSatisfiable,
                Ok(n) => {
                    if size == 0 {
                        RangeParse::NotSatisfiable
                    } else {
                        RangeParse::Valid(size.saturating_sub(n), size)
                    }
                }
                // Not a number: refused (400).
                Err(_) => RangeParse::BadRequest,
            },
            (start_s, "") => match start_s.parse::<u64>() {
                Ok(s) if s >= size => RangeParse::NotSatisfiable,
                Ok(s) => RangeParse::Valid(s, size),
                // Not a number: refused (400).
                Err(_) => RangeParse::BadRequest,
            },
            (start_s, end_s) => match (start_s.parse::<u64>(), end_s.parse::<u64>()) {
                (Ok(s), Ok(e)) if s > e || s >= size => RangeParse::NotSatisfiable,
                (Ok(s), Ok(e)) => {
                    let end_excl = e.checked_add(1).map_or(size, |v| v.min(size));
                    if s >= end_excl {
                        RangeParse::NotSatisfiable
                    } else {
                        RangeParse::Valid(s, end_excl)
                    }
                }
                _ => RangeParse::BadRequest,
            },
        }
    }

    fn strip_authority(target: &str) -> &str {
        if let Some(after_scheme) =
            target.strip_prefix("http://").or_else(|| target.strip_prefix("https://"))
        {
            match after_scheme.find('/') {
                Some(idx) => &after_scheme[idx..],
                None => "/",
            }
        } else {
            target
        }
    }

    // -------------------------------------------------------------------------
    // Request dispatch + S3 semantics + BUGGIFY protocol faults
    // -------------------------------------------------------------------------

    async fn handle_request(state: &Arc<ServerState>, req: HttpRequest) -> HttpResponse {
        let target = strip_authority(&req.target);
        let (raw_path, raw_query) = target.split_once('?').unwrap_or((target, ""));
        let head_only = req.method == "HEAD";

        // 1. Health & audit endpoints: NEVER fault-injected.
        if raw_path == "/_health" || raw_path == "/health/ready" {
            let body = if head_only { Vec::new() } else { b"ok".to_vec() };
            return HttpResponse {
                status: 200,
                headers: vec![("Content-Type", "text/plain".to_owned())],
                body,
                content_length_override: if head_only { Some(2) } else { None },
                head_only,
                truncate_after: None,
            };
        }

        if raw_path == "/_audit/keys" {
            return handle_audit_keys(state, raw_query, head_only).await;
        }

        // Parse path-style `/<bucket>` or `/<bucket>/<key...>`.
        let trimmed = raw_path.strip_prefix('/').unwrap_or(raw_path);
        let (raw_bucket, raw_key) = match trimmed.split_once('/') {
            Some((b, k)) => (b, k),
            None => (trimmed, ""),
        };
        let Ok(bucket) = percent_decode_path(raw_bucket) else {
            return HttpResponse::xml_error(400, "InvalidURI", "bad bucket encoding", head_only);
        };
        let Ok(key) = percent_decode_path(raw_key) else {
            return HttpResponse::xml_error(400, "InvalidURI", "bad key encoding", head_only);
        };
        if validate_bucket_name(&bucket).is_err() {
            return HttpResponse::xml_error(404, "NoSuchBucket", "bucket not found", head_only);
        }

        // 2. Bucket management ops (`PUT /<bucket>`, `HEAD /<bucket>`): NEVER fault-injected.
        if key.is_empty() && req.method == "PUT" {
            return handle_create_bucket(state, &bucket).await;
        }
        if key.is_empty() && req.method == "HEAD" {
            let store = state.store.read().await;
            return if store.buckets.contains_key(&bucket) {
                HttpResponse::empty(200)
            } else {
                HttpResponse::xml_error(404, "NoSuchBucket", "bucket not found", true)
            };
        }

        // 3. Object-level requests: check key length & optional BUGGIFY protocol faults.
        if key.len() > bucket_cell::layout::MAX_KEY {
            return HttpResponse::xml_error(
                400,
                "KeyTooLongError",
                "key exceeds 1024 bytes",
                head_only,
            );
        }

        if state.faults {
            if bucket_cell::buggify!(0.06) {
                bucket_cell::buggify::probe("s3_fault_500_internal");
                return HttpResponse::xml_error(
                    500,
                    "InternalError",
                    "We encountered an internal error. Please try again.",
                    head_only,
                );
            }
            if bucket_cell::buggify!(0.06) {
                bucket_cell::buggify::probe("s3_fault_503_slowdown");
                return HttpResponse::xml_error(
                    503,
                    "SlowDown",
                    "Please reduce your request rate.",
                    head_only,
                );
            }
        }

        match (req.method.as_str(), key.as_str()) {
            ("GET", "") => handle_list_objects(state, &bucket, raw_query).await,
            ("POST", _) => {
                let is_delete =
                    url::form_urlencoded::parse(raw_query.as_bytes()).any(|(k, _)| k == "delete");
                if is_delete {
                    handle_delete_objects(state, &bucket, &req.body).await
                } else {
                    HttpResponse::xml_error(405, "MethodNotAllowed", "unsupported POST", false)
                }
            }
            ("PUT", _) => handle_put_object(state, &bucket, &key, &req).await,
            ("GET" | "HEAD", _) => handle_get_object(state, &bucket, &key, &req, head_only).await,
            ("DELETE", _) => handle_delete_object(state, &bucket, &key, &req).await,
            _ => HttpResponse::xml_error(405, "MethodNotAllowed", "method not allowed", head_only),
        }
    }

    async fn handle_audit_keys(
        state: &Arc<ServerState>,
        raw_query: &str,
        head_only: bool,
    ) -> HttpResponse {
        let bucket = url::form_urlencoded::parse(raw_query.as_bytes())
            .find(|(k, _)| k == "bucket")
            .map(|(_, v)| v.into_owned());
        let Some(bucket) = bucket.filter(|b| !b.is_empty()) else {
            let body = serde_json::json!({ "error": "missing bucket query parameter" }).to_string();
            return HttpResponse {
                status: 400,
                headers: vec![("Content-Type", "application/json".to_owned())],
                body: if head_only { Vec::new() } else { body.into_bytes() },
                content_length_override: None,
                head_only,
                truncate_after: None,
            };
        };
        let store = state.store.read().await;
        let Some(bstate) = store.buckets.get(&bucket) else {
            let body =
                serde_json::json!({ "error": "no such bucket", "bucket": bucket }).to_string();
            return HttpResponse {
                status: 404,
                headers: vec![("Content-Type", "application/json".to_owned())],
                body: if head_only { Vec::new() } else { body.into_bytes() },
                content_length_override: None,
                head_only,
                truncate_after: None,
            };
        };
        let keys: Vec<&str> = bstate.objects.keys().map(String::as_str).collect();
        let payload = serde_json::json!({ "bucket": bucket, "keys": keys }).to_string();
        let len = payload.len() as u64;
        HttpResponse {
            status: 200,
            headers: vec![("Content-Type", "application/json".to_owned())],
            body: if head_only { Vec::new() } else { payload.into_bytes() },
            content_length_override: if head_only { Some(len) } else { None },
            head_only,
            truncate_after: None,
        }
    }

    async fn handle_create_bucket(state: &Arc<ServerState>, bucket: &str) -> HttpResponse {
        let mut store = state.store.write().await;
        if store.buckets.contains_key(bucket) {
            return HttpResponse::empty(200);
        }
        let bdir = state.data_dir.join(bucket);
        let data_dir = state.data_dir.clone();
        let bdir_clone = bdir.clone();
        let res = tokio::task::spawn_blocking(move || -> io::Result<()> {
            fs::create_dir_all(&bdir_clone)?;
            sync_dir(&data_dir)?;
            Ok(())
        })
        .await;
        match res {
            Ok(Ok(())) => {
                store
                    .buckets
                    .insert(bucket.to_owned(), BucketState { dir: bdir, objects: BTreeMap::new() });
                HttpResponse::empty(200)
            }
            _ => HttpResponse::xml_error(500, "InternalError", "failed to create bucket", false),
        }
    }

    async fn handle_list_objects(
        state: &Arc<ServerState>,
        bucket: &str,
        raw_query: &str,
    ) -> HttpResponse {
        let params: BTreeMap<String, String> = url::form_urlencoded::parse(raw_query.as_bytes())
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        let prefix = params.get("prefix").map_or("", String::as_str);
        let delimiter = params.get("delimiter").map(String::as_str).filter(|d| !d.is_empty());
        let continuation_token =
            params.get("continuation-token").map(String::as_str).filter(|t| !t.is_empty());
        let start_after = params.get("start-after").map(String::as_str).filter(|s| !s.is_empty());
        // In S3 ListObjectsV2, continuation-token supersedes start-after.
        let after = continuation_token.or(start_after);
        let max_keys: usize = match params.get("max-keys") {
            None => 1000,
            Some(raw) => match raw.parse::<usize>() {
                Ok(n) => n,
                // Not a number: refused (400).
                Err(_) => {
                    return HttpResponse::xml_error(
                        400,
                        "InvalidArgument",
                        "invalid max-keys",
                        false,
                    );
                }
            },
        };
        let url_encode = params.get("encoding-type").is_some_and(|v| v == "url");
        let fmt_key = |s: &str| -> String {
            if url_encode { xml_escape(&s3_url_encode(s)) } else { xml_escape(s) }
        };

        let store = state.store.read().await;
        let Some(bstate) = store.buckets.get(bucket) else {
            return HttpResponse::xml_error(404, "NoSuchBucket", "bucket not found", false);
        };

        let mut contents = String::new();
        let mut prefixes = String::new();
        let mut last: Option<String> = None;
        let mut truncated = false;
        let mut listed = 0usize;

        if max_keys > 0 {
            for (key, meta) in bstate.objects.range(prefix.to_owned()..) {
                if !key.starts_with(prefix) {
                    break;
                }
                let common = delimiter.and_then(|delim| {
                    key[prefix.len()..]
                        .find(delim)
                        .map(|pos| &key[..prefix.len() + pos + delim.len()])
                });
                let entry = common.unwrap_or(key.as_str());
                if last.as_deref() == Some(entry) || after.is_some_and(|a| entry <= a) {
                    continue;
                }
                if listed == max_keys {
                    truncated = true;
                    break;
                }
                listed += 1;
                last = Some(entry.to_owned());
                if let Some(cp) = common {
                    prefixes.push_str("<CommonPrefixes><Prefix>");
                    prefixes.push_str(&fmt_key(cp));
                    prefixes.push_str("</Prefix></CommonPrefixes>");
                } else {
                    let modified = bucket_cell::clock::rfc3339_millis(meta.mtime);
                    contents.push_str(&format!(
                        "<Contents><Key>{}</Key><LastModified>{modified}</LastModified>\
                         <ETag>&quot;{}&quot;</ETag><Size>{}</Size></Contents>",
                        fmt_key(key),
                        xml_escape(&meta.etag),
                        meta.size
                    ));
                }
            }
        }
        drop(store);

        let mut xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
             <Name>{}</Name><Prefix>{}</Prefix>",
            xml_escape(bucket),
            fmt_key(prefix),
        );
        if let Some(delim) = delimiter {
            xml.push_str(&format!("<Delimiter>{}</Delimiter>", fmt_key(delim)));
        }
        xml.push_str(&format!("<KeyCount>{listed}</KeyCount><MaxKeys>{max_keys}</MaxKeys>"));
        if url_encode {
            xml.push_str("<EncodingType>url</EncodingType>");
        }
        xml.push_str(&format!("<IsTruncated>{truncated}</IsTruncated>"));
        if truncated && let Some(ref token) = last {
            xml.push_str(&format!(
                "<NextContinuationToken>{}</NextContinuationToken>",
                xml_escape(token)
            ));
        }
        xml.push_str(&contents);
        xml.push_str(&prefixes);
        xml.push_str("</ListBucketResult>");

        HttpResponse {
            status: 200,
            headers: vec![("Content-Type", "application/xml".to_owned())],
            body: xml.into_bytes(),
            content_length_override: None,
            head_only: false,
            truncate_after: None,
        }
    }

    async fn handle_put_object(
        state: &Arc<ServerState>,
        bucket: &str,
        key: &str,
        req: &HttpRequest,
    ) -> HttpResponse {
        // Delayed / stalled PUT faults run BEFORE acquiring the store write lock so concurrent
        // writers race and unuploaded commit/segment backlogs exercise lag bounds & reclaim.
        if state.faults && bucket_cell::buggify!(0.03) {
            bucket_cell::buggify::probe("s3_fault_stalled_put");
            tokio::time::sleep(Duration::from_millis(250)).await;
        } else if state.faults && bucket_cell::buggify!(0.10) {
            bucket_cell::buggify::probe("s3_fault_delayed_put");
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        let write_offset = match req.header("x-amz-write-offset-bytes") {
            None => None,
            Some(raw) => match raw.trim().parse::<u64>() {
                Ok(off) => Some(off),
                // Not a number: refused (400).
                Err(_) => {
                    return HttpResponse::xml_error(
                        400,
                        "InvalidArgument",
                        "invalid x-amz-write-offset-bytes",
                        false,
                    );
                }
            },
        };
        let if_none_match = req.header("if-none-match").map(str::trim);
        let if_match = req.header("if-match").map(str::trim);

        let mut store = state.store.write().await;
        let Some(bstate) = store.buckets.get(bucket) else {
            return HttpResponse::xml_error(404, "NoSuchBucket", "bucket not found", false);
        };
        let bucket_dir = bstate.dir.clone();
        let existing = bstate.objects.get(key);

        let (payload, appends, is_append) = if let Some(offset) = write_offset {
            if offset == 0 {
                if existing.is_some() {
                    return HttpResponse::xml_error(
                        412,
                        "PreconditionFailed",
                        "object already exists at offset 0",
                        false,
                    );
                }
                (req.body.clone(), 1u32, true)
            } else {
                let Some(prev) = existing else {
                    return HttpResponse::xml_error(
                        412,
                        "PreconditionFailed",
                        "object missing for non-zero append offset",
                        false,
                    );
                };
                if prev.size != offset || prev.appends >= MAX_APPEND_PARTS {
                    return HttpResponse::xml_error(
                        412,
                        "PreconditionFailed",
                        "write offset mismatch or max parts exceeded",
                        false,
                    );
                }
                let Ok(prev_file) = File::open(&prev.file_path) else {
                    return HttpResponse::xml_error(
                        500,
                        "InternalError",
                        "failed to open existing object for append",
                        false,
                    );
                };
                let prev_offset = prev.data_offset;
                let prev_size = prev.size as usize;
                let prev_appends = prev.appends;
                let Ok(Ok(mut combined)) = tokio::task::spawn_blocking(move || {
                    read_object_slice(prev_file, prev_offset, 0, prev_size)
                })
                .await
                else {
                    return HttpResponse::xml_error(
                        500,
                        "InternalError",
                        "failed to read existing object for append",
                        false,
                    );
                };
                if combined.len().checked_add(req.body.len()).is_none_or(|n| n > MAX_BODY_LEN) {
                    return HttpResponse::xml_error(
                        400,
                        "EntityTooLarge",
                        "appended object exceeds limit",
                        false,
                    );
                }
                combined.extend_from_slice(&req.body);
                (combined, prev_appends + 1, true)
            }
        } else {
            let mut precondition_failed = false;
            if let Some(inm) = if_none_match {
                if inm == "*" {
                    precondition_failed = existing.is_some();
                } else {
                    precondition_failed =
                        existing.is_some_and(|prev| etag_header_matches(inm, &prev.etag));
                }
            }
            if !precondition_failed && let Some(im) = if_match {
                precondition_failed =
                    existing.is_none_or(|prev| !etag_header_matches(im, &prev.etag));
            }
            if precondition_failed {
                return HttpResponse::xml_error(
                    412,
                    "PreconditionFailed",
                    "At least one of the pre-conditions you specified did not hold",
                    false,
                );
            }
            (req.body.clone(), 1u32, false)
        };

        let new_version = store.next_version.saturating_add(1);
        let etag = compute_etag(new_version, &payload);
        let mtime = SystemTime::now();
        let size = payload.len() as u64;
        let final_path = bucket_dir.join(key_filename(key));
        let tmp_path = state.next_tmp_path();

        let key_owned = key.to_owned();
        let etag_owned = etag.clone();
        let final_clone = final_path.clone();
        let persist_res = tokio::task::spawn_blocking(move || {
            persist_object_atomic(&ObjectWrite {
                tmp_path: &tmp_path,
                final_path: &final_clone,
                bucket_dir: &bucket_dir,
                version: new_version,
                mtime,
                appends,
                key: &key_owned,
                etag: &etag_owned,
                data: &payload,
            })
        })
        .await;

        let data_offset = match persist_res {
            Ok(Ok(off)) => off,
            Ok(Err(err)) => {
                eprintln!("cladefs-rewind-s3: persist error for {bucket}/{key}: {err}");
                return HttpResponse::xml_error(500, "InternalError", "disk persist failed", false);
            }
            Err(err) => {
                eprintln!("cladefs-rewind-s3: persist task for {bucket}/{key}: {err}");
                return HttpResponse::xml_error(500, "InternalError", "persist task failed", false);
            }
        };

        store.next_version = new_version;
        if let Some(bstate) = store.buckets.get_mut(bucket) {
            bstate.objects.insert(
                key.to_owned(),
                ObjectMeta {
                    version: new_version,
                    etag: etag.clone(),
                    size,
                    mtime,
                    appends,
                    file_path: final_path,
                    data_offset,
                },
            );
        }
        drop(store);

        // Post-write 500 fault: object is ALREADY durably committed on disk & visible in index!
        if state.faults && bucket_cell::buggify!(0.08) {
            bucket_cell::buggify::probe("s3_fault_post_write_500");
            return HttpResponse::xml_error(
                500,
                "InternalError",
                "Ambiguous post-commit failure.",
                false,
            );
        }

        let mut headers = vec![("ETag", format!("\"{etag}\""))];
        if is_append {
            headers.push(("x-amz-object-size", size.to_string()));
        }
        HttpResponse {
            status: 200,
            headers,
            body: Vec::new(),
            content_length_override: None,
            head_only: false,
            truncate_after: None,
        }
    }

    async fn handle_get_object(
        state: &Arc<ServerState>,
        bucket: &str,
        key: &str,
        req: &HttpRequest,
        head_only: bool,
    ) -> HttpResponse {
        // Slow GET fault holds in-flight part-cache fills open while ShrinkMemory/set_limit evicts.
        if state.faults && !head_only && bucket_cell::buggify!(0.04) {
            bucket_cell::buggify::probe("s3_fault_slow_get");
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
        let (meta, open_file) = {
            let store = state.store.read().await;
            let Some(bstate) = store.buckets.get(bucket) else {
                return HttpResponse::xml_error(404, "NoSuchBucket", "bucket not found", head_only);
            };
            let Some(meta) = bstate.objects.get(key) else {
                return HttpResponse::xml_error(404, "NoSuchKey", "key does not exist", head_only);
            };
            // Open the file while holding the read lock so a concurrent PUT/DELETE cannot swap
            // the inode underneath us between metadata lookup and reading payload bytes.
            let file = if head_only {
                None
            } else {
                match File::open(&meta.file_path) {
                    Ok(f) => Some(f),
                    Err(err) => {
                        eprintln!(
                            "cladefs-rewind-s3: open error for {}: {err}",
                            meta.file_path.display()
                        );
                        return HttpResponse::xml_error(
                            500,
                            "InternalError",
                            "failed to open object",
                            false,
                        );
                    }
                }
            };
            (meta.clone(), file)
        };

        let mut headers = vec![
            ("ETag", format!("\"{}\"", meta.etag)),
            ("Last-Modified", http_date(meta.mtime)),
            ("Accept-Ranges", "bytes".to_owned()),
        ];

        let (status, start, len) = match req.header("range") {
            None => (200u16, 0u64, meta.size),
            Some(raw) => match parse_byte_range(raw, meta.size) {
                RangeParse::BadRequest => {
                    return HttpResponse::xml_error(
                        400,
                        "InvalidRange",
                        "malformed Range header",
                        head_only,
                    );
                }
                RangeParse::NotSatisfiable => {
                    headers.push(("Content-Range", format!("bytes */{}", meta.size)));
                    return HttpResponse {
                        status: 416,
                        headers,
                        body: Vec::new(),
                        content_length_override: Some(0),
                        head_only,
                        truncate_after: None,
                    };
                }
                RangeParse::Valid(s, e) => {
                    headers.push((
                        "Content-Range",
                        format!("bytes {s}-{}/{}", e.saturating_sub(1), meta.size),
                    ));
                    (206u16, s, e.saturating_sub(s))
                }
            },
        };

        if head_only {
            return HttpResponse {
                status,
                headers,
                body: Vec::new(),
                content_length_override: Some(len),
                head_only: true,
                truncate_after: None,
            };
        }

        let Ok(len_usize) = usize::try_from(len) else {
            return HttpResponse::xml_error(500, "InternalError", "object too large", false);
        };
        let file = open_file.expect("GET always opens object file");
        let data_offset = meta.data_offset;
        let read_res = tokio::task::spawn_blocking(move || {
            read_object_slice(file, data_offset, start, len_usize)
        })
        .await;

        let body = match read_res {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(err)) => {
                eprintln!("cladefs-rewind-s3: read error for {bucket}/{key}: {err}");
                return HttpResponse::xml_error(500, "InternalError", "disk read failed", false);
            }
            Err(err) => {
                eprintln!("cladefs-rewind-s3: read task for {bucket}/{key}: {err}");
                return HttpResponse::xml_error(500, "InternalError", "read task failed", false);
            }
        };

        let truncate_after = if state.faults && !body.is_empty() && bucket_cell::buggify!(0.08) {
            bucket_cell::buggify::probe("s3_fault_truncated_get");
            Some(body.len() / 2)
        } else {
            None
        };

        HttpResponse {
            status,
            headers,
            body,
            content_length_override: None,
            head_only: false,
            truncate_after,
        }
    }

    async fn handle_delete_object(
        state: &Arc<ServerState>,
        bucket: &str,
        key: &str,
        req: &HttpRequest,
    ) -> HttpResponse {
        let if_match = req.header("if-match").map(str::trim);
        let mut store = state.store.write().await;
        let Some(bstate) = store.buckets.get_mut(bucket) else {
            return HttpResponse::xml_error(404, "NoSuchBucket", "bucket not found", false);
        };

        if let Some(im) = if_match {
            let matched = bstate
                .objects
                .get(key)
                .is_some_and(|existing| etag_header_matches(im, &existing.etag));
            if !matched {
                return HttpResponse::xml_error(
                    412,
                    "PreconditionFailed",
                    "At least one of the pre-conditions you specified did not hold",
                    false,
                );
            }
        }

        // Its file removed whether the index holds it or not (a PUT that failed after its rename
        // left one the index doesn't), and out of the index only once off the disk for good: a
        // DELETE that failed leaves it there, for its retry to remove again.
        let bucket_dir = bstate.dir.clone();
        let paths = [bucket_dir.join(key_filename(key))];
        let removed =
            tokio::task::spawn_blocking(move || remove_durably(&paths, &bucket_dir)).await;
        if let Some(failed) = removed_durably(removed, &format!("{bucket}/{key}")) {
            return failed;
        }
        bstate.objects.remove(key);

        HttpResponse::empty(204)
    }

    async fn handle_delete_objects(
        state: &Arc<ServerState>,
        bucket: &str,
        body: &[u8],
    ) -> HttpResponse {
        let Ok(xml_in) = std::str::from_utf8(body) else {
            return HttpResponse::xml_error(400, "MalformedXML", "non-UTF8 DeleteObjects", false);
        };
        let mut keys_to_delete = Vec::new();
        let mut rest = xml_in;
        while let Some(start) = rest.find("<Key>") {
            rest = &rest[start + 5..];
            let Some(end) = rest.find("</Key>") else {
                return HttpResponse::xml_error(400, "MalformedXML", "unclosed <Key>", false);
            };
            keys_to_delete.push(xml_unescape(&rest[..end]));
            rest = &rest[end + 6..];
        }

        let mut store = state.store.write().await;
        let Some(bstate) = store.buckets.get_mut(bucket) else {
            return HttpResponse::xml_error(404, "NoSuchBucket", "bucket not found", false);
        };
        // Each key's file, whether the index holds it or not (a PUT that failed after its rename
        // left one the index doesn't).
        let mut paths_to_remove = Vec::new();
        let mut deleted_xml = String::new();
        for key in &keys_to_delete {
            paths_to_remove.push(bstate.dir.join(key_filename(key)));
            deleted_xml.push_str("<Deleted><Key>");
            deleted_xml.push_str(&xml_escape(key));
            deleted_xml.push_str("</Key></Deleted>");
        }
        let bucket_dir = bstate.dir.clone();
        // Out of the index only once all are off the disk for good: a failure leaves every one
        // there, for the retry to remove again.
        if !paths_to_remove.is_empty() {
            let removed =
                tokio::task::spawn_blocking(move || remove_durably(&paths_to_remove, &bucket_dir))
                    .await;
            if let Some(failed) = removed_durably(removed, &format!("objects of {bucket}")) {
                return failed;
            }
        }
        for key in &keys_to_delete {
            bstate.objects.remove(key.as_str());
        }
        drop(store);

        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <DeleteResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">{deleted_xml}</DeleteResult>"
        );
        HttpResponse {
            status: 200,
            headers: vec![("Content-Type", "application/xml".to_owned())],
            body: xml.into_bytes(),
            content_length_override: None,
            head_only: false,
            truncate_after: None,
        }
    }

    async fn serve_connection(stream: TcpStream, state: Arc<ServerState>) {
        // Latency only: a connection without it still serves.
        let _ = stream.set_nodelay(true);
        let mut conn = Conn::new(stream);
        loop {
            let req = match read_http_request(&mut conn).await {
                Ok(Some(req)) => req,
                // A broken connection: closed; its client retries on another.
                Ok(None) | Err(_) => break,
            };
            let close = req.should_close();
            let resp = handle_request(&state, req).await;
            match write_response(&mut conn, &resp, close).await {
                Ok(ConnAction::KeepAlive) => continue,
                // A broken connection: closed; its client retries on another.
                Ok(ConnAction::Close) | Err(_) => break,
            }
        }
    }

    pub fn run() -> Result<()> {
        let cfg = parse_args()?;
        let state = Arc::new(ServerState::open(&cfg)?);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .context("building tokio runtime")?;

        runtime.block_on(async move {
            let listener = TcpListener::bind(&cfg.listen)
                .await
                .with_context(|| format!("binding {}", cfg.listen))?;
            let addr = listener.local_addr().context("reading bound address")?;
            let bucket_names: Vec<String> = {
                let store = state.store.read().await;
                store.buckets.keys().cloned().collect()
            };
            let total_objects: usize = {
                let store = state.store.read().await;
                store.buckets.values().map(|b| b.objects.len()).sum()
            };
            eprintln!(
                "cladefs-rewind-s3 ready listen={addr} data_dir={} buckets={bucket_names:?} \
                 reloaded_objects={total_objects} faults={}",
                cfg.data_dir.display(),
                cfg.faults
            );
            loop {
                match listener.accept().await {
                    Ok((stream, _peer)) => {
                        let st = Arc::clone(&state);
                        tokio::spawn(serve_connection(stream, st));
                    }
                    Err(err) => {
                        eprintln!("cladefs-rewind-s3: accept error: {err}");
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
            }
        })
    }
}

#[cfg(not(madsim))]
fn main() -> anyhow::Result<()> {
    imp::run()
}

#[cfg(madsim)]
fn main() {
    eprintln!("cladefs-rewind-s3 does not run under madsim");
    std::process::exit(1);
}
