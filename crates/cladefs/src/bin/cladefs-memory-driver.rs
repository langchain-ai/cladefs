// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Guest driver exercising cladefsd's `ServeMemory` backend (`cladefs_wire::memory_backend`)
//! inside RewindVM deterministic simulation clusters:
//! - `create-ephemeral-memory GRPC_SOCK SIZE_BYTES [--tenant T]`
//! - `serve-memory GRPC_SOCK CELL SOCKET_PATH [--persist-deadline-ms N]`
//! - `vmm-session SOCKET_PATH SIZE_BYTES FIFO_PATH [--eager | --uffd | --auto] [--wp]`
//!
//! Speaks the exact `Mappings` Unix-socket protocol Firecracker and `libmachine-firecracker` use,
//! supporting both real `/dev/userfaultfd` lazy fault handling (with optional `uffd-wp`) and eager
//! mode (`PrivatePages` file over `SCM_RIGHTS`) so live `PromoteEphemeralCell`, multi-hop memory
//! forks, cache evictions, and power-loss crashes can be tested end-to-end on unmodified Linux.

#[cfg(all(target_os = "linux", not(madsim)))]
mod imp {
    use anyhow::{Context, Result, bail};
    use cladefs::cladefsd::control::{self, proto};
    use cladefs_wire::memory_backend::{self as protocol, Entry, FromVmm, GuestRegion, ToVmm};
    use std::collections::BTreeSet;
    use std::fs::{File, OpenOptions};
    use std::io::{BufRead, BufReader, Write};
    use std::ops::Range;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::ptr::NonNull;
    use std::sync::mpsc;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    const PAGE_MAGIC: u64 = 0x434C_4144_4D45_4D31; // "CLADMEM1"

    fn page_size() -> u64 {
        // SAFETY: `sysconf(_SC_PAGESIZE)` is a read-only libc query with no preconditions.
        let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        assert!(ps > 0, "invalid _SC_PAGESIZE: {ps}");
        ps as u64
    }

    fn fnv1a64(bytes: &[u8]) -> u64 {
        let mut h: u64 = 0xcbf29ce484222325;
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x100000001b3);
        }
        h
    }

    fn fill_page(buf: &mut [u8], page_idx: u64, seed: u64, tag_hash: u64) {
        let ps = buf.len();
        assert!(ps >= 32 && ps.is_multiple_of(8));
        buf[0..8].copy_from_slice(&PAGE_MAGIC.to_le_bytes());
        buf[8..16].copy_from_slice(&page_idx.to_le_bytes());
        buf[16..24].copy_from_slice(&seed.to_le_bytes());
        buf[24..32].copy_from_slice(&tag_hash.to_le_bytes());
        let mut state = PAGE_MAGIC ^ page_idx.wrapping_mul(0x9e3779b97f4a7c15) ^ seed ^ tag_hash;
        if state == 0 {
            state = 0xdead_beef_cafe_babe;
        }
        for chunk in buf[32..].chunks_exact_mut(8) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            chunk.copy_from_slice(&state.to_le_bytes());
        }
    }

    fn verify_page(got: &[u8], page_idx: u64, seed: u64, tag_hash: u64) -> Result<()> {
        let mut expected = vec![0u8; got.len()];
        fill_page(&mut expected, page_idx, seed, tag_hash);
        if got != expected.as_slice() {
            let first_diff = got.iter().zip(expected.iter()).position(|(a, b)| a != b).unwrap_or(0);
            bail!(
                "MEMORY CORRUPTION at page {page_idx} byte {first_diff}: got={:#04x} expected={:#04x} (seed={seed})",
                got[first_diff],
                expected[first_diff],
            );
        }
        Ok(())
    }

    fn parse_cell(raw: &str) -> Result<cladefs::CellId> {
        raw.parse::<cladefs::CellId>()
            .map_err(|err| anyhow::anyhow!("invalid cell id {raw:?}: {err}"))
    }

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
        let device = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/userfaultfd")
            .context("opening /dev/userfaultfd")?;
        // SAFETY: `USERFAULTFD_IOC_NEW` creates a new userfaultfd owned exclusively by this process.
        let fd = unsafe {
            libc::ioctl(device.as_raw_fd(), ioc(0, 0, 0) as _, libc::O_CLOEXEC | libc::O_NONBLOCK)
        };
        if fd < 0 {
            bail!("USERFAULTFD_IOC_NEW failed: {}", std::io::Error::last_os_error());
        }
        // SAFETY: `fd` is a freshly created, valid file descriptor owned by this process.
        let uffd = unsafe { File::from_raw_fd(fd) };
        let features = if wp {
            UFFD_FEATURE_EVENT_REMAP | UFFD_FEATURE_WP_HUGETLBFS_SHMEM | UFFD_FEATURE_WP_UNPOPULATED
        } else {
            0
        };
        let mut api = Api { api: 0xaa, features, ioctls: 0 };
        // SAFETY: `UFFDIO_API` ioctl takes a valid mutable `Api` struct on the open uffd.
        let done = unsafe { libc::ioctl(fd, ioc(3, 0x3f, size_of::<Api>()) as _, &mut api) };
        if done != 0 {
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

    struct Vmm {
        base: NonNull<u8>,
        size: u64,
        uffd: Option<File>,
        stream: UnixStream,
        dirty_pages: Mutex<BTreeSet<u64>>,
    }

    // SAFETY: `base` points to process-owned guest RAM mapped for the lifetime of `Vmm`; concurrent
    // accesses coordinate through the `ToVmm::Map` protocol and session command loop.
    unsafe impl Send for Vmm {}
    // SAFETY: As above.
    unsafe impl Sync for Vmm {}

    impl Drop for Vmm {
        fn drop(&mut self) {
            // SAFETY: `self.base` was mapped with `self.size` bytes by `reserve_memory`.
            unsafe {
                let _rc = libc::munmap(self.base.as_ptr().cast(), self.size as usize);
            }
        }
    }

    impl Vmm {
        fn connect(socket: &Path, size: u64, uffd: Option<File>) -> Result<Self> {
            let base = reserve_memory(size)?;
            let stream = UnixStream::connect(socket).with_context(|| {
                format!("connecting to ServeMemory socket {}", socket.display())
            })?;
            let ps = page_size() as usize;
            let regions = vec![GuestRegion {
                base_host_virt_addr: base.as_ptr() as u64,
                size: size as usize,
                offset: 0,
                page_size: ps,
                pmem_id: None,
                guest_phys_addr: None,
            }];
            let handshake = FromVmm::Handshake { regions };
            let fds: Vec<_> = uffd.iter().map(File::as_raw_fd).collect();
            protocol::send(&stream, &handshake, &fds)
                .map_err(|err| anyhow::anyhow!("sending Handshake: {err}"))?;
            let vmm = Self { base, size, uffd, stream, dirty_pages: Mutex::new(BTreeSet::new()) };
            loop {
                let (message, fds) = protocol::recv::<ToVmm>(&vmm.stream)
                    .map_err(|err| anyhow::anyhow!("receiving handshake Map/Ready: {err}"))?;
                match message {
                    ToVmm::Map { id, region, entries } => {
                        vmm.apply(id, region, &entries, &fds)?;
                    }
                    ToVmm::Ready => break,
                    ToVmm::Persisted { .. } => bail!("unexpected ToVmm::Persisted before Ready"),
                    ToVmm::CommitQueueAttached { .. }
                    | ToVmm::CommitQueueRefused { .. }
                    | ToVmm::CommitQueueState { .. } => {}
                }
            }
            Ok(vmm)
        }

        fn apply(&self, id: u64, region: usize, entries: &[Entry], fds: &[File]) -> Result<()> {
            if region != 0 {
                bail!("unexpected region {region}");
            }
            const MISSING: u64 = 1;
            const MINOR: u64 = 4;
            for entry in entries {
                let (offset, len, fd, file_offset, mode, open) = match *entry {
                    Entry::File { fd, file_offset, offset, len } => {
                        (offset, len, fds[fd].as_raw_fd(), file_offset, Some(MISSING | MINOR), true)
                    }
                    Entry::Zeros { offset, len } => (offset, len, -1, 0, None, true),
                    Entry::None { offset, len } => (offset, len, -1, 0, None, false),
                    Entry::Lazy { offset, len } => (offset, len, -1, 0, Some(MISSING), true),
                };
                if offset + len > self.size {
                    bail!("mapping {offset}..{} past size {}", offset + len, self.size);
                }
                let mode = mode.filter(|_| self.uffd.is_some());
                let addr = self.base.as_ptr() as u64 + offset;
                let anonymous = if fd < 0 { libc::MAP_ANONYMOUS } else { 0 };
                let prot = if open && mode.is_none() {
                    libc::PROT_READ | libc::PROT_WRITE
                } else {
                    libc::PROT_NONE
                };
                // SAFETY: Replaces a subrange inside our reserved guest RAM mapping.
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
                    bail!("mmap({entry:?}) failed: {}", std::io::Error::last_os_error());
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
                    let request =
                        (3u64 << 30) | ((size_of::<Register>() as u64) << 16) | (0xaa << 8);
                    let uffd_fd = self.uffd.as_ref().context("missing uffd")?.as_raw_fd();
                    // SAFETY: `UFFDIO_REGISTER` registers the freshly mapped subrange on our uffd.
                    let done = unsafe { libc::ioctl(uffd_fd, request as _, &mut register) };
                    if done != 0 {
                        bail!(
                            "UFFDIO_REGISTER({entry:?}) failed: {}",
                            std::io::Error::last_os_error()
                        );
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
            protocol::send(&self.stream, &FromVmm::Mapped { id }, &[])
                .map_err(|err| anyhow::anyhow!("sending Mapped({id}): {err}"))
        }

        fn store_page(&self, page_idx: u64, seed: u64, tag_hash: u64) -> Result<()> {
            let ps = page_size();
            let offset = page_idx.checked_mul(ps).context("page offset overflow")?;
            if offset + ps > self.size {
                bail!("page {page_idx} out of bounds for size {}", self.size);
            }
            let mut buf = vec![0u8; ps as usize];
            fill_page(&mut buf, page_idx, seed, tag_hash);
            for (i, &byte) in buf.iter().enumerate() {
                // SAFETY: `offset + i < self.size` lies within our reserved guest RAM mapping.
                unsafe { self.base.as_ptr().add(offset as usize + i).write_volatile(byte) };
            }
            self.dirty_pages.lock().unwrap().insert(page_idx);
            Ok(())
        }

        fn read_page(&self, page_idx: u64) -> Result<Vec<u8>> {
            let ps = page_size();
            let offset = page_idx.checked_mul(ps).context("page offset overflow")?;
            if offset + ps > self.size {
                bail!("page {page_idx} out of bounds for size {}", self.size);
            }
            let mut buf = vec![0u8; ps as usize];
            for (i, slot) in buf.iter_mut().enumerate() {
                // SAFETY: `offset + i < self.size` lies within our reserved guest RAM mapping.
                *slot = unsafe { self.base.as_ptr().add(offset as usize + i).read_volatile() };
            }
            Ok(buf)
        }

        fn dirty_runs(&self) -> Vec<Range<u64>> {
            let ps = page_size();
            let pages = self.dirty_pages.lock().unwrap();
            let mut runs: Vec<Range<u64>> = Vec::new();
            for &p in pages.iter() {
                let start = p * ps;
                let end = start + ps;
                if let Some(last) = runs.last_mut()
                    && last.end == start
                {
                    last.end = end;
                } else {
                    runs.push(start..end);
                }
            }
            runs
        }

        fn persist(
            &self,
            results: &mpsc::Receiver<Result<serde_json::Value, String>>,
        ) -> Result<serde_json::Value> {
            if self.uffd.is_some() {
                protocol::send(&self.stream, &FromVmm::Persist { id: None, private: None }, &[])
                    .map_err(|err| anyhow::anyhow!("sending uffd Persist: {err}"))?;
            } else {
                let ps = page_size();
                let runs = self.dirty_runs();
                let tmp_path = format!(
                    "/tmp/cladefs-mem-priv-{}-{}.bin",
                    std::process::id(),
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_nanos()
                );
                let file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(&tmp_path)
                    .with_context(|| format!("creating private pages file {tmp_path}"))?;
                std::fs::remove_file(&tmp_path)
                    .with_context(|| format!("unlinking private pages file {tmp_path}"))?;
                let pages = protocol::write_private(&file, &runs, ps, |run| {
                    // SAFETY: `run` is within `0..self.size`, and the command loop is paused during persist.
                    unsafe {
                        std::slice::from_raw_parts(
                            self.base.as_ptr().add(run.start as usize),
                            (run.end - run.start) as usize,
                        )
                    }
                })
                .context("writing private pages file")?;
                protocol::send(
                    &self.stream,
                    &FromVmm::Persist { id: None, private: Some(pages) },
                    &[file.as_raw_fd()],
                )
                .map_err(|err| anyhow::anyhow!("sending eager Persist: {err}"))?;
            }
            let reply = results
                .recv()
                .context("ServeMemory reader closed before ToVmm::Persisted")?
                .map_err(|err| anyhow::anyhow!("ServeMemory reader error: {err}"))?;
            if reply.get("error").is_none() {
                self.dirty_pages.lock().unwrap().clear();
            }
            Ok(reply)
        }
    }

    async fn cmd_create_ephemeral_memory(args: &[String]) -> Result<()> {
        if args.len() < 2 {
            bail!("usage: create-ephemeral-memory GRPC_SOCK SIZE_BYTES [--tenant T]");
        }
        let sock = PathBuf::from(&args[0]);
        let capacity: u64 = args[1].parse().context("parsing SIZE_BYTES")?;
        let mut tenant = 0u64;
        let mut i = 2;
        while i < args.len() {
            if args[i] == "--tenant" && i + 1 < args.len() {
                tenant = base32_id::parse(&args[i + 1])
                    .with_context(|| format!("invalid tenant {:?}", args[i + 1]))?;
                i += 2;
            } else {
                bail!("unexpected arg {:?}", args[i]);
            }
        }
        let mut daemon = control::connect(&sock)
            .await
            .with_context(|| format!("connecting to control socket {}", sock.display()))?;
        let resp = daemon
            .create_cell(proto::CreateCellRequest {
                capacity,
                tenant,
                kind: proto::CellKind::Memory as i32,
                ephemeral: true,
                ..Default::default()
            })
            .await
            .context("CreateCell(ephemeral memory)")?
            .into_inner();
        let cell = cladefs::CellId { tenant: resp.tenant, id: resp.cell };
        println!("{cell}");
        Ok(())
    }

    async fn cmd_serve_memory(args: &[String]) -> Result<()> {
        if args.len() < 3 {
            bail!(
                "usage: serve-memory GRPC_SOCK CELL SOCKET_PATH [--persist-deadline-ms N] [--diff-file PATH]..."
            );
        }
        let grpc_sock = PathBuf::from(&args[0]);
        let cell = parse_cell(&args[1])?;
        let mem_sock = args[2].clone();
        let mut persist_deadline_ms = 60_000u64;
        let mut diff_files: Vec<String> = Vec::new();
        let mut i = 3;
        while i < args.len() {
            if args[i] == "--persist-deadline-ms" && i + 1 < args.len() {
                persist_deadline_ms = args[i + 1].parse()?;
                i += 2;
            } else if args[i] == "--diff-file" && i + 1 < args.len() {
                diff_files.push(args[i + 1].clone());
                i += 2;
            } else {
                bail!("unexpected arg {:?}", args[i]);
            }
        }
        let mut daemon = control::connect(&grpc_sock)
            .await
            .with_context(|| format!("connecting to control socket {}", grpc_sock.display()))?;
        daemon
            .serve_memory(proto::ServeMemoryRequest {
                tenant: cell.tenant,
                cell: cell.id,
                socket: mem_sock.clone(),
                persist_deadline_ms,
                uid: None,
                gid: None,
                connect_deadline_ms: 60_000,
                diff_files,
            })
            .await
            .with_context(|| format!("ServeMemory({cell} -> {mem_sock})"))?;
        println!("SERVE_MEMORY_OK cell={cell} socket={mem_sock}");
        Ok(())
    }

    fn cmd_vmm_session(args: &[String]) -> Result<()> {
        if args.len() < 3 {
            bail!(
                "usage: vmm-session SOCKET_PATH SIZE_BYTES FIFO_PATH [--eager | --uffd | --auto] [--wp]"
            );
        }
        let sock = PathBuf::from(&args[0]);
        let size: u64 = args[1].parse().context("parsing SIZE_BYTES")?;
        let fifo_path = PathBuf::from(&args[2]);
        let mut mode = "auto";
        let mut wp = false;
        for arg in &args[3..] {
            match arg.as_str() {
                "--eager" => mode = "eager",
                "--uffd" => mode = "uffd",
                "--auto" => mode = "auto",
                "--wp" => wp = true,
                other => bail!("unknown flag {other:?}"),
            }
        }
        let uffd = match mode {
            "eager" => None,
            "uffd" => Some(open_userfaultfd(wp)?),
            "auto" => {
                if Path::new("/dev/userfaultfd").exists() {
                    Some(open_userfaultfd(wp)?)
                } else {
                    None
                }
            }
            _ => unreachable!(),
        };
        let actual_mode = if uffd.is_some() { "uffd" } else { "eager" };
        let vmm = Arc::new(Vmm::connect(&sock, size, uffd)?);
        let (persisted_tx, persisted_rx) = mpsc::channel::<Result<serde_json::Value, String>>();
        let vmm_reader = Arc::clone(&vmm);
        let reader_thread = std::thread::spawn(move || {
            loop {
                match protocol::recv::<ToVmm>(&vmm_reader.stream) {
                    Ok((ToVmm::Map { id, region, entries }, fds)) => {
                        if let Err(err) = vmm_reader.apply(id, region, &entries, &fds) {
                            // Receiver dropped means main thread is already tearing down.
                            let _ = persisted_tx.send(Err(format!("apply map {id}: {err:#}")));
                            break;
                        }
                    }
                    Ok((ToVmm::Persisted { result, .. }, _)) => {
                        if persisted_tx.send(Ok(result)).is_err() {
                            break;
                        }
                    }
                    Ok((ToVmm::Ready, _)) => {
                        // Receiver dropped means main thread is already tearing down.
                        let _ = persisted_tx.send(Err("unexpected duplicate ToVmm::Ready".into()));
                        break;
                    }
                    Ok((
                        ToVmm::CommitQueueAttached { .. }
                        | ToVmm::CommitQueueRefused { .. }
                        | ToVmm::CommitQueueState { .. },
                        _,
                    )) => {}
                    Err(protocol::FrameError::Gone) => break,
                    Err(err) => {
                        // Receiver dropped means main thread is already tearing down.
                        let _ = persisted_tx.send(Err(format!("recv ToVmm: {err}")));
                        break;
                    }
                }
            }
        });

        let fifo = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo_path)
            .with_context(|| format!("opening FIFO {}", fifo_path.display()))?;
        // SAFETY: Clear O_NONBLOCK so reads block cleanly on FIFO input while O_RDWR prevents EOF.
        unsafe {
            let flags = libc::fcntl(fifo.as_raw_fd(), libc::F_GETFL);
            if flags >= 0 {
                let _rc = libc::fcntl(fifo.as_raw_fd(), libc::F_SETFL, flags & !libc::O_NONBLOCK);
            }
        }
        let mut stdout = std::io::stdout().lock();
        writeln!(stdout, "VMM_SESSION_READY mode={actual_mode} size={size}")?;
        stdout.flush()?;

        let reader = BufReader::new(fifo);
        for line_res in reader.lines() {
            let line = line_res.context("reading FIFO line")?;
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.is_empty() {
                continue;
            }
            let op = parts[0];
            let id = parts.get(1).copied().unwrap_or("none");
            let outcome: Result<String> = match op {
                "store" => (|| {
                    if parts.len() < 6 {
                        bail!("store ID START_PAGE COUNT SEED TAG");
                    }
                    let start: u64 = parts[2].parse()?;
                    let count: u64 = parts[3].parse()?;
                    let seed: u64 = parts[4].parse()?;
                    let tag_hash = fnv1a64(parts[5].as_bytes());
                    for p in start..(start + count) {
                        vmm.store_page(p, seed, tag_hash)?;
                    }
                    Ok(format!("stored={count}"))
                })(),
                "verify" => (|| {
                    if parts.len() < 6 {
                        bail!("verify ID START_PAGE COUNT SEED TAG");
                    }
                    let start: u64 = parts[2].parse()?;
                    let count: u64 = parts[3].parse()?;
                    let seed: u64 = parts[4].parse()?;
                    let tag_hash = fnv1a64(parts[5].as_bytes());
                    for p in start..(start + count) {
                        let bytes = vmm.read_page(p)?;
                        verify_page(&bytes, p, seed, tag_hash)?;
                    }
                    Ok(format!("verified={count}"))
                })(),
                "verify-zero" => (|| {
                    if parts.len() < 4 {
                        bail!("verify-zero ID START_PAGE COUNT");
                    }
                    let start: u64 = parts[2].parse()?;
                    let count: u64 = parts[3].parse()?;
                    for p in start..(start + count) {
                        let bytes = vmm.read_page(p)?;
                        if let Some(pos) = bytes.iter().position(|&b| b != 0) {
                            bail!("expected zero at page {p} byte {pos}, got {:#04x}", bytes[pos]);
                        }
                    }
                    Ok(format!("verified_zero={count}"))
                })(),
                "verify-byte" => (|| {
                    if parts.len() < 5 {
                        bail!("verify-byte ID START_PAGE COUNT BYTE_HEX");
                    }
                    let start: u64 = parts[2].parse()?;
                    let count: u64 = parts[3].parse()?;
                    let expected = u8::from_str_radix(parts[4].trim_start_matches("0x"), 16)
                        .context("parsing BYTE_HEX")?;
                    for p in start..(start + count) {
                        let bytes = vmm.read_page(p)?;
                        if let Some(pos) = bytes.iter().position(|&b| b != expected) {
                            bail!(
                                "expected {expected:#04x} at page {p} byte {pos}, got {:#04x}",
                                bytes[pos]
                            );
                        }
                    }
                    Ok(format!("verified_byte={count} val={expected:#04x}"))
                })(),
                "persist" => vmm.persist(&persisted_rx).map(|val| format!("json={val}")),
                "hammer" => (|| {
                    if parts.len() < 7 {
                        bail!("hammer ID START_PAGE COUNT ROUNDS SEED TAG");
                    }
                    let start: u64 = parts[2].parse()?;
                    let count: u64 = parts[3].parse()?;
                    let rounds: u64 = parts[4].parse()?;
                    let seed: u64 = parts[5].parse()?;
                    let tag_hash = fnv1a64(parts[6].as_bytes());
                    for r in 0..rounds {
                        let rseed = seed.wrapping_add(r);
                        for p in start..(start + count) {
                            vmm.store_page(p, rseed, tag_hash)?;
                        }
                        for p in start..(start + count) {
                            let bytes = vmm.read_page(p)?;
                            verify_page(&bytes, p, rseed, tag_hash)?;
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Ok(format!(
                        "rounds={rounds} final_seed={}",
                        seed.wrapping_add(rounds.saturating_sub(1))
                    ))
                })(),
                "close" => {
                    // Best-effort teardown: peer may already have closed on crash/abort.
                    let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
                    writeln!(stdout, "VMM_DONE id={id} rc=0 detail=closed")?;
                    stdout.flush()?;
                    break;
                }
                other => Err(anyhow::anyhow!("unknown op {other:?}")),
            };
            match outcome {
                Ok(detail) => {
                    writeln!(stdout, "VMM_DONE id={id} rc=0 {detail}")?;
                }
                Err(err) => {
                    writeln!(stdout, "VMM_DONE id={id} rc=1 err={err:#}")?;
                }
            }
            stdout.flush()?;
        }
        // Best-effort teardown: peer may already have closed on crash/abort.
        let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
        if reader_thread.join().is_err() {
            bail!("VMM reader thread panicked");
        }
        Ok(())
    }

    fn send_raw_with_fds(stream: &UnixStream, payload: &[u8], fds: &[libc::c_int]) -> Result<()> {
        let mut iov =
            libc::iovec { iov_base: payload.as_ptr() as *mut libc::c_void, iov_len: payload.len() };
        // SAFETY: `CMSG_SPACE` is a pure size calculation for `fds.len()` `c_int` descriptors.
        let cmsg_space = unsafe { libc::CMSG_SPACE((fds.len() * size_of::<libc::c_int>()) as u32) };
        let mut cmsg_buf = vec![0u8; cmsg_space as usize];
        // SAFETY: Zeroed `msghdr` populated with valid `iov` and optional `cmsg_buf` pointers.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        if !fds.is_empty() {
            msg.msg_control = cmsg_buf.as_mut_ptr().cast();
            msg.msg_controllen = cmsg_buf.len() as _;
            // SAFETY: `msg_control` has `CMSG_SPACE` bytes for one `SCM_RIGHTS` control message.
            unsafe {
                let cmsg = libc::CMSG_FIRSTHDR(&msg);
                assert!(!cmsg.is_null(), "CMSG_FIRSTHDR returned null");
                (*cmsg).cmsg_level = libc::SOL_SOCKET;
                (*cmsg).cmsg_type = libc::SCM_RIGHTS;
                (*cmsg).cmsg_len =
                    libc::CMSG_LEN((fds.len() * size_of::<libc::c_int>()) as u32) as _;
                let data = libc::CMSG_DATA(cmsg);
                std::ptr::copy_nonoverlapping(
                    fds.as_ptr().cast::<u8>(),
                    data,
                    fds.len() * size_of::<libc::c_int>(),
                );
            }
        }
        // SAFETY: `stream` is a live connected Unix socket and `msg` points to valid buffers.
        let n = unsafe { libc::sendmsg(stream.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) };
        if n < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    }

    fn make_memfd(size: u64, seal_shrink: bool, touch: bool) -> Result<File> {
        let name = std::ffi::CString::new("hostile-probe")?;
        // SAFETY: `memfd_create` creates a new anonymous memory file descriptor.
        let fd = unsafe {
            libc::memfd_create(name.as_ptr(), libc::MFD_ALLOW_SEALING | libc::MFD_CLOEXEC)
        };
        if fd < 0 {
            bail!("memfd_create failed: {}", std::io::Error::last_os_error());
        }
        // SAFETY: `fd` is a newly created file descriptor owned by this function.
        let mut file = unsafe { File::from_raw_fd(fd) };
        file.set_len(size)?;
        if touch && size > 0 {
            let zeros = vec![0xA5u8; size.min(65536) as usize];
            file.write_all(&zeros)?;
        }
        if seal_shrink {
            // SAFETY: Adds `F_SEAL_SHRINK` to our own sealable memfd.
            let rc =
                unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, libc::F_SEAL_SHRINK) };
            if rc != 0 {
                bail!("F_ADD_SEALS failed: {}", std::io::Error::last_os_error());
            }
        }
        Ok(file)
    }

    fn cmd_hostile_probe(args: &[String]) -> Result<()> {
        if args.len() < 2 {
            bail!("usage: hostile-probe <vms|memory> SOCKET_PATH");
        }
        let target = args[0].as_str();
        let sock = PathBuf::from(&args[1]);
        let ps = page_size();
        match target {
            "vms" => {
                // 1. Immediate EOF
                {
                    let s = UnixStream::connect(&sock)?;
                    drop(s);
                }
                // 2. Truncated 1-3 byte frames
                for n in 1..=3usize {
                    let mut s = UnixStream::connect(&sock)?;
                    // Peer may drop immediately; ignore EPIPE/ECONNRESET on hostile frames.
                    let _ = s.write_all(&vec![0x7au8; n]);
                }
                // 3. Oversized length prefixes (u32::MAX, 256 MiB)
                for bogus_len in [u32::MAX, 256 * 1024 * 1024, 0u32] {
                    let mut s = UnixStream::connect(&sock)?;
                    let mut frame = Vec::from(bogus_len.to_le_bytes());
                    frame.extend_from_slice(&[0xffu8; 32]);
                    // Peer is expected to reject oversized frames and close.
                    let _ = s.write_all(&frame);
                    let mut r = [0u8; 64];
                    // Timeout is best-effort for probing peer closure.
                    let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
                    // Read until EOF/reset so daemon completes handling.
                    let _ = std::io::Read::read(&mut s, &mut r);
                }
                // 4. Garbage payload with plausible frame header + various hostile SCM_RIGHTS fds
                let mut pipe_fds = [-1i32; 2];
                // SAFETY: Valid 2-int array for `pipe2`.
                if unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
                    bail!("pipe2 failed");
                }
                // SAFETY: Newly created pipe fds owned by this function.
                let pipe_r = unsafe { File::from_raw_fd(pipe_fds[0]) };
                // SAFETY: Newly created pipe fds owned by this function.
                let _pipe_w = unsafe { File::from_raw_fd(pipe_fds[1]) };
                let dev_null = File::open("/dev/null")?;
                let unsealed = make_memfd(ps, false, true)?;
                let holey = make_memfd(ps, true, false)?;
                let bad_fd_sets: Vec<Vec<libc::c_int>> = vec![
                    vec![pipe_r.as_raw_fd()],
                    vec![dev_null.as_raw_fd()],
                    vec![unsealed.as_raw_fd()],
                    vec![holey.as_raw_fd()],
                    vec![
                        pipe_r.as_raw_fd(),
                        dev_null.as_raw_fd(),
                        unsealed.as_raw_fd(),
                        holey.as_raw_fd(),
                    ],
                ];
                for fds in &bad_fd_sets {
                    let s = UnixStream::connect(&sock)?;
                    let mut payload = Vec::new();
                    payload.extend_from_slice(&(64u32).to_le_bytes());
                    payload.extend_from_slice(&[0x55u8; 64]);
                    // Peer is expected to refuse malformed frames/fds and close.
                    let _ = send_raw_with_fds(&s, &payload, fds);
                    // Timeout is best-effort for probing peer closure.
                    let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
                    let mut r = [0u8; 64];
                    // Read until EOF/reset so daemon completes handling.
                    let _ = std::io::Read::read(&mut &s, &mut r);
                }
                // 5. Rapid connect + partial garbage + drop storm
                for i in 0..25u8 {
                    let mut s = UnixStream::connect(&sock)?;
                    let buf = [i, 0, 0, 0, 0xff, 0xfe, 0xfd, 0xfc];
                    // Peer may reset during storm.
                    let _ = s.write_all(&buf[..((i as usize % 8) + 1)]);
                }
                println!("HOSTILE_PROBE_OK target=vms cases=35");
                Ok(())
            }
            "memory" => {
                // Connect and probe malformed handshake (zero-size region).
                let mut s = UnixStream::connect(&sock)?;
                s.set_read_timeout(Some(Duration::from_millis(500)))?;
                let bad_regions = vec![GuestRegion {
                    base_host_virt_addr: 0x1000_0000,
                    size: 0,
                    offset: 0,
                    page_size: ps as usize,
                    pmem_id: None,
                    guest_phys_addr: None,
                }];
                // Daemon is expected to refuse invalid regions cleanly.
                let _ = protocol::send(&s, &FromVmm::Handshake { regions: bad_regions }, &[]);
                let mut r = [0u8; 64];
                // Read until EOF/reset so daemon completes handling.
                let _ = std::io::Read::read(&mut s, &mut r);
                println!("HOSTILE_PROBE_OK target=memory");
                Ok(())
            }
            "memory-persist" => {
                // Valid handshake followed by hostile Persist frames (missing fd, pipe fd, huge runs).
                let size = 65536u64;
                let vmm = Vmm::connect(&sock, size, None)?;
                let mut pipe_fds = [-1i32; 2];
                // SAFETY: Valid 2-int array for `pipe2`.
                if unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
                    bail!("pipe2 failed");
                }
                // SAFETY: Newly created pipe fds owned by this function.
                let pipe_r = unsafe { File::from_raw_fd(pipe_fds[0]) };
                // SAFETY: Newly created pipe fds owned by this function.
                let _pipe_w = unsafe { File::from_raw_fd(pipe_fds[1]) };
                // 1. Persist with runs=1 and pipe fd (non-regular)
                let req_pipe = FromVmm::Persist {
                    id: None,
                    private: Some(protocol::PrivatePages { runs: 1 }),
                };
                // Expect recoverable error reply or clean close.
                let _ = protocol::send(&vmm.stream, &req_pipe, &[pipe_r.as_raw_fd()]);
                // Drain error reply or EOF after hostile persist.
                let _ = protocol::recv::<ToVmm>(&vmm.stream);
                // 2. Persist with runs=u64::MAX and tiny regular memfd
                let tiny = make_memfd(ps, false, true)?;
                let req_max = FromVmm::Persist {
                    id: None,
                    private: Some(protocol::PrivatePages { runs: u64::MAX }),
                };
                // Expect recoverable error reply or clean close.
                let _ = protocol::send(&vmm.stream, &req_max, &[tiny.as_raw_fd()]);
                // Drain error reply or EOF after hostile persist.
                let _ = protocol::recv::<ToVmm>(&vmm.stream);
                // 3. Persist with runs=1 and NO fd attached
                let req_nofd = FromVmm::Persist {
                    id: None,
                    private: Some(protocol::PrivatePages { runs: 1 }),
                };
                // Expect clean refusal/close.
                let _ = protocol::send(&vmm.stream, &req_nofd, &[]);
                // Drain error reply or EOF after hostile persist.
                let _ = protocol::recv::<ToVmm>(&vmm.stream);
                println!("HOSTILE_PROBE_OK target=memory-persist");
                Ok(())
            }
            other => bail!("unknown hostile-probe target {other:?}"),
        }
    }

    // -------------------------------------------------------------------------
    // F_DISK pmem-window + GUEST_STREAM(disk=true) + CommitWorker fuzzer
    // -------------------------------------------------------------------------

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
        use std::io::Read as _;
        let mut hdr = [0u8; 16];
        s.read_exact(&mut hdr)?;
        let tag = u64::from_le_bytes(hdr[0..8].try_into().expect("8 bytes"));
        let wlen = u32::from_le_bytes(hdr[8..12].try_into().expect("4 bytes")) as usize;
        let mut body = vec![0u8; wlen];
        s.read_exact(&mut body)?;
        if body.len() < 8 {
            bail!("FDISK_CORRUPT short reply len={wlen}");
        }
        let status =
            u32::from_le_bytes(body[body.len() - 8..body.len() - 4].try_into().expect("4 bytes"));
        body.truncate(body.len() - 8);
        Ok((tag, body, status))
    }

    struct MultiRegionVmm {
        regions: Vec<(NonNull<u8>, u64)>,
        uffd: Mutex<Option<File>>,
        wp: bool,
        stream: UnixStream,
        send_lock: Mutex<()>,
    }

    // SAFETY: `regions` point to process-owned mmaps coordinated over `stream` for the lifetime of
    // `MultiRegionVmm`.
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
        fn has_uffd(&self) -> bool {
            self.uffd.lock().unwrap_or_else(std::sync::PoisonError::into_inner).is_some()
        }

        fn close_uffd(&self) {
            // Its descriptor, closed: the take drops it; no error.
            let _ = self.uffd.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
        }

        fn send_frame(&self, msg: &FromVmm, fds: &[libc::c_int]) -> Result<()> {
            let _guard = self.send_lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            protocol::send(&self.stream, msg, fds)
                .map_err(|err| anyhow::anyhow!("sending {msg:?}: {err}"))
        }

        fn apply(&self, id: u64, region: usize, entries: &[Entry], fds: &[File]) -> Result<()> {
            let (base, size) =
                *self.regions.get(region).with_context(|| format!("unknown region {region}"))?;
            const MISSING: u64 = 1;
            const WP: u64 = 2;
            const MINOR: u64 = 4;
            let tracked = if self.wp && region > 0 { WP } else { 0 };
            for entry in entries {
                let (offset, len, fd, file_offset, mode, open) = match *entry {
                    Entry::File { fd, file_offset, offset, len } => (
                        offset,
                        len,
                        fds[fd].as_raw_fd(),
                        file_offset,
                        Some(MISSING | MINOR | tracked),
                        true,
                    ),
                    Entry::Zeros { offset, len } => (offset, len, -1, 0, None, true),
                    Entry::None { offset, len } => (offset, len, -1, 0, None, false),
                    Entry::Lazy { offset, len } => {
                        (offset, len, -1, 0, Some(MISSING | tracked), true)
                    }
                };
                if offset + len > size {
                    bail!(
                        "FDISK_CORRUPT map {offset}..{} past region {region} size {size}",
                        offset + len
                    );
                }
                let uffd_fd = self
                    .uffd
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .as_ref()
                    .map(File::as_raw_fd);
                let mode = mode.filter(|_| uffd_fd.is_some());
                let addr = base.as_ptr() as u64 + offset;
                let anonymous = if fd < 0 { libc::MAP_ANONYMOUS } else { 0 };
                // Match Firecracker's `apply_atomic_uffd`: stage, register, and swap over `addr`
                // via `mremap(MREMAP_MAYMOVE | MREMAP_FIXED)` with zero `PROT_NONE` window when
                // `UFFD_FEATURE_EVENT_REMAP` (`self.wp`) is enabled so concurrent faulting threads
                // never observe a transient `PROT_NONE` SIGSEGV.
                if self.wp
                    && open
                    && let (Some(mode), Some(uffd_fd)) = (mode, uffd_fd)
                {
                    // SAFETY: Maps a private staging range unreachable by any other thread.
                    let tmp = unsafe {
                        libc::mmap(
                            std::ptr::null_mut(),
                            len as usize,
                            libc::PROT_READ | libc::PROT_WRITE,
                            libc::MAP_PRIVATE | libc::MAP_NORESERVE | anonymous,
                            fd,
                            file_offset as libc::off_t,
                        )
                    };
                    if tmp == libc::MAP_FAILED {
                        bail!(
                            "staging mmap({entry:?}) failed: {}",
                            std::io::Error::last_os_error()
                        );
                    }
                    #[repr(C)]
                    struct Register {
                        start: u64,
                        len: u64,
                        mode: u64,
                        ioctls: u64,
                    }
                    let mut register = Register { start: tmp as u64, len, mode, ioctls: 0 };
                    let request =
                        (3u64 << 30) | ((size_of::<Register>() as u64) << 16) | (0xaa << 8);
                    // SAFETY: Registers the freshly mapped staging subrange on our uffd.
                    let done = unsafe { libc::ioctl(uffd_fd, request as _, &mut register) };
                    if done != 0 {
                        let err = std::io::Error::last_os_error();
                        // SAFETY: Unmaps the temporary staging mapping we just created.
                        unsafe {
                            // Unmapping what it mapped: fails only for a range not mapped; the bail
                            // is the answer.
                            let _ = libc::munmap(tmp, len as usize);
                        }
                        bail!("UFFDIO_REGISTER(staging) failed: {err}");
                    }
                    // SAFETY: Atomically replaces `[addr, addr + len)` inside our reserved region.
                    let moved = unsafe {
                        libc::mremap(
                            tmp,
                            len as usize,
                            len as usize,
                            libc::MREMAP_MAYMOVE | libc::MREMAP_FIXED,
                            addr as *mut libc::c_void,
                        )
                    };
                    if moved == libc::MAP_FAILED {
                        let err = std::io::Error::last_os_error();
                        // SAFETY: Unmaps the staging mapping on failed mremap.
                        unsafe {
                            // Unmapping what it mapped: fails only for a range not mapped; the bail
                            // is the answer.
                            let _ = libc::munmap(tmp, len as usize);
                        }
                        bail!("mremap({entry:?}) failed: {err}");
                    }
                    continue;
                }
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
                    bail!("mmap({entry:?}) failed: {}", std::io::Error::last_os_error());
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
                    let request =
                        (3u64 << 30) | ((size_of::<Register>() as u64) << 16) | (0xaa << 8);
                    let uffd_fd = uffd_fd.context("missing uffd")?;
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
            self.send_frame(&FromVmm::Mapped { id }, &[])
        }

        fn send_uffd_persist(&self) -> Result<()> {
            self.send_frame(&FromVmm::Persist { id: None, private: None }, &[])
        }
    }

    fn cmd_fdisk_fuzz(args: &[String]) -> Result<()> {
        use cladefs::extent_requests::protocol as doc4;
        use std::os::fd::AsFd as _;
        use std::os::unix::net::UnixListener;

        if args.len() < 4 {
            bail!(
                "usage: fdisk-fuzz MEM_SOCK VMS_SOCK DISK_CELL SEED [--window-bytes N] [--mem-bytes N] [--do-resize] [--concurrent-race] [--discard-crash-check]"
            );
        }
        let mem_sock = PathBuf::from(&args[0]);
        let vms_sock = PathBuf::from(&args[1]);
        let disk_cell: cladefs::CellId =
            args[2].parse().map_err(|e: String| anyhow::anyhow!("bad DISK_CELL: {e}"))?;
        let seed: u64 = args[3].parse().context("parsing SEED")?;
        let mut mem_bytes: u64 = 1024 * 1024;
        let mut window_bytes: u64 = 512 * 1024;
        let mut do_resize = false;
        let mut concurrent_race = false;
        let mut discard_crash_check = false;
        let mut i = 4;
        while i < args.len() {
            match args[i].as_str() {
                "--mem-bytes" => {
                    i += 1;
                    mem_bytes = args.get(i).context("--mem-bytes value")?.parse()?;
                }
                "--window-bytes" => {
                    i += 1;
                    window_bytes = args.get(i).context("--window-bytes value")?.parse()?;
                }
                "--do-resize" => do_resize = true,
                "--concurrent-race" => concurrent_race = true,
                "--discard-crash-check" => discard_crash_check = true,
                other => bail!("unknown flag {other:?}"),
            }
            i += 1;
        }

        let ps = page_size();
        let (uffd, wp) = match open_userfaultfd(true) {
            Ok(fd) => (Some(fd), true),
            // No userfaultfd here (its kernel or rights): the eager path, which the driver covers
            // too.
            Err(_) => (None, false),
        };
        let ram_base = reserve_memory(mem_bytes)?;
        let disk_base = reserve_memory(window_bytes)?;
        let stream = UnixStream::connect(&mem_sock)
            .with_context(|| format!("connecting to ServeMemory {}", mem_sock.display()))?;
        let regions = vec![
            GuestRegion {
                base_host_virt_addr: ram_base.as_ptr() as u64,
                size: mem_bytes as usize,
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
        protocol::send(&stream, &FromVmm::Handshake { regions }, &fds)
            .map_err(|err| anyhow::anyhow!("Handshake: {err}"))?;
        let vmm = Arc::new(MultiRegionVmm {
            regions: vec![(ram_base, mem_bytes), (disk_base, window_bytes)],
            uffd: Mutex::new(uffd),
            wp,
            stream,
            send_lock: Mutex::new(()),
        });
        loop {
            let (msg, fds) = protocol::recv::<ToVmm>(&vmm.stream)
                .map_err(|err| anyhow::anyhow!("handshake recv: {err}"))?;
            match msg {
                ToVmm::Map { id, region, entries } => vmm.apply(id, region, &entries, &fds)?,
                ToVmm::Ready => break,
                ToVmm::Persisted { .. } => bail!("unexpected Persisted before Ready"),
                ToVmm::CommitQueueAttached { .. }
                | ToVmm::CommitQueueRefused { .. }
                | ToVmm::CommitQueueState { .. } => {}
            }
        }
        let persisted_acks = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let vmm_reader = Arc::clone(&vmm);
        let persisted_acks_r = Arc::clone(&persisted_acks);
        let reader_thread = std::thread::spawn(move || {
            while let Ok((msg, fds)) = protocol::recv::<ToVmm>(&vmm_reader.stream) {
                match msg {
                    ToVmm::Map { id, region, entries } => {
                        if vmm_reader.apply(id, region, &entries, &fds).is_err() {
                            break;
                        }
                    }
                    ToVmm::Persisted { .. } => {
                        persisted_acks_r.fetch_add(1, std::sync::atomic::Ordering::Release);
                    }
                    ToVmm::Ready
                    | ToVmm::CommitQueueAttached { .. }
                    | ToVmm::CommitQueueRefused { .. }
                    | ToVmm::CommitQueueState { .. } => {}
                }
            }
        });

        // Attach disk_cell to pmem window "disk0" via GUEST_STREAM(disk=true)!
        let cell = cladefs::CellClient::connect_cell(&vms_sock, disk_cell)
            .map_err(|e| anyhow::anyhow!("connect_cell({disk_cell}): {e}"))?;
        let listener_path =
            PathBuf::from(format!("/tmp/fdisk-stream-{}-{seed}.sock", std::process::id()));
        // A stale socket of an earlier run, if any: bind fails loudly if it stays.
        let _ = std::fs::remove_file(&listener_path);
        let listener = UnixListener::bind(&listener_path)?;
        let mut token = [0u8; doc4::STREAM_TOKEN_LEN];
        for (idx, b) in token.iter_mut().enumerate() {
            *b = ((seed.wrapping_add(idx as u64 * 29)) & 0xff) as u8;
        }
        cell.guest_stream(false, false, token, Some("disk0"), true, false, listener.as_fd())
            .map_err(|e| anyhow::anyhow!("guest_stream(F_DISK): {e}"))?;
        drop(listener);

        let mut gs = UnixStream::connect(&listener_path)?;
        gs.set_read_timeout(Some(Duration::from_secs(5)))?;
        gs.set_write_timeout(Some(Duration::from_secs(5)))?;
        gs.write_all(&token)?;

        // 1. INFO -> verify attached disk size.
        let info_req = fdisk_doc4_req(doc4::VIRTIO_EXTENT_T_INFO, 0, 1, &[], &[]);
        fdisk_send(&mut gs, 1, &info_req, 48 + 8)?;
        let (_, body, status) = fdisk_recv(&mut gs)?;
        if status != 0 || body.len() != 48 {
            bail!("FDISK_CORRUPT INFO status={status} len={}", body.len());
        }
        let disk_size = u64::from_le_bytes(body[0..8].try_into().expect("8 bytes"));
        if disk_size == 0 || disk_size > window_bytes {
            bail!("FDISK_CORRUPT attached disk_size={disk_size} window={window_bytes}");
        }

        // Write deterministic pages into the pmem window & maintain shadow bytes for first 64 KiB.
        let check_pages = (disk_size / ps).min(16);
        let mut shadow = vec![0u8; (check_pages * ps) as usize];
        let tag_hash = fnv1a64(b"fdisk");
        let write_window_page = |page: u64, pseed: u64, shadow: &mut [u8]| {
            let mut buf = vec![0u8; ps as usize];
            fill_page(&mut buf, page, pseed, tag_hash);
            let off = (page * ps) as usize;
            for (k, &b) in buf.iter().enumerate() {
                // SAFETY: `off + k < disk_size <= window_bytes` within `disk_base`.
                unsafe { disk_base.as_ptr().add(off + k).write_volatile(b) };
            }
            shadow[off..off + ps as usize].copy_from_slice(&buf);
        };
        let read_window_page = |page: u64| -> Vec<u8> {
            let off = (page * ps) as usize;
            let mut out = vec![0u8; ps as usize];
            for (k, slot) in out.iter_mut().enumerate() {
                // SAFETY: `off + k < disk_size <= window_bytes` within `disk_base`.
                *slot = unsafe { disk_base.as_ptr().add(off + k).read_volatile() };
            }
            out
        };

        // Optional concurrent vCPU threads hammering RAM Persist + F_DISK UFFD faults while
        // COMMIT_DIRTY / UNMAP / full COMMIT run (catches 15170, 15251, 15292, 15538).
        let stop_race = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut race_threads = Vec::new();
        if concurrent_race && disk_size >= 8 * ps && mem_bytes >= 8 * ps {
            let stop_a = Arc::clone(&stop_race);
            let vmm_a = Arc::clone(&vmm);
            let acks_a = Arc::clone(&persisted_acks);
            let ram_addr = ram_base.as_ptr() as usize;
            race_threads.push(std::thread::spawn(move || {
                let mut iter = 0u64;
                while !stop_a.load(std::sync::atomic::Ordering::Acquire) && iter < 16 {
                    let page = (iter % 8) as usize;
                    let off = page * ps as usize;
                    let val = ((seed.wrapping_add(iter)) & 0xff) as u8;
                    // SAFETY: `off < 8 * ps <= mem_bytes` inside `ram_base`.
                    unsafe { (ram_addr as *mut u8).add(off).write_volatile(val) };
                    if vmm_a.has_uffd() {
                        let before = acks_a.load(std::sync::atomic::Ordering::Acquire);
                        if vmm_a.send_uffd_persist().is_err() {
                            break;
                        }
                        // Wait for ToVmm::Persisted before issuing the next Persist (wire forbids
                        // two concurrent Persist frames on one ServeMemory connection).
                        let wait_start = std::time::Instant::now();
                        while acks_a.load(std::sync::atomic::Ordering::Acquire) == before
                            && !stop_a.load(std::sync::atomic::Ordering::Acquire)
                            && wait_start.elapsed() < Duration::from_millis(500)
                        {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                    }
                    iter += 1;
                }
            }));
            let stop_b = Arc::clone(&stop_race);
            let disk_addr = disk_base.as_ptr() as usize;
            race_threads.push(std::thread::spawn(move || {
                let mut iter = 0u64;
                while !stop_b.load(std::sync::atomic::Ordering::Acquire) && iter < 64 {
                    // Touch F_DISK pages 4..8 (disjoint from verified pages 0..4).
                    let page = 4 + (iter % 4) as usize;
                    let off = page * ps as usize;
                    // SAFETY: `off < 8 * ps <= disk_size` inside `disk_base`.
                    let prev = unsafe { (disk_addr as *const u8).add(off).read_volatile() };
                    let next = prev.wrapping_add(1).wrapping_add((iter & 0xff) as u8);
                    // SAFETY: `off < 8 * ps <= disk_size` inside `disk_base`.
                    unsafe { (disk_addr as *mut u8).add(off).write_volatile(next) };
                    iter += 1;
                }
            }));
        }

        // 2. Async ordered COMMIT_DIRTY on pages 0..2.
        write_window_page(0, seed, &mut shadow);
        write_window_page(1, seed + 1, &mut shadow);
        let mut dirty_data = Vec::new();
        dirty_data.extend_from_slice(&0u64.to_le_bytes());
        dirty_data.extend_from_slice(&(2 * ps).to_le_bytes());
        let cargs = [0u8; 8];
        let c_async = fdisk_doc4_req(
            doc4::VIRTIO_EXTENT_T_COMMIT,
            doc4::VIRTIO_EXTENT_COMMIT_DIRTY,
            2,
            &cargs,
            &dirty_data,
        );
        fdisk_send(&mut gs, 2, &c_async, 8)?;
        let (_, _, st) = fdisk_recv(&mut gs)?;
        if st != 0 {
            bail!("FDISK_CORRUPT async COMMIT_DIRTY status={st}");
        }

        // 3. Second COMMIT_DIRTY on pages 2..4 (coalesced/ordered), then verify COMMIT_DIRTY|UPLOADED
        //    is refused with EINVAL as doc-4 requires!
        write_window_page(2, seed + 2, &mut shadow);
        write_window_page(3, seed + 3, &mut shadow);
        let mut dirty2 = Vec::new();
        dirty2.extend_from_slice(&(2 * ps).to_le_bytes());
        dirty2.extend_from_slice(&(2 * ps).to_le_bytes());
        let c_dirty2 = fdisk_doc4_req(
            doc4::VIRTIO_EXTENT_T_COMMIT,
            doc4::VIRTIO_EXTENT_COMMIT_DIRTY,
            3,
            &cargs,
            &dirty2,
        );
        fdisk_send(&mut gs, 3, &c_dirty2, 8)?;
        let (_, _, st) = fdisk_recv(&mut gs)?;
        if st != 0 {
            bail!("FDISK_CORRUPT second COMMIT_DIRTY status={st}");
        }
        let c_bad = fdisk_doc4_req(
            doc4::VIRTIO_EXTENT_T_COMMIT,
            doc4::VIRTIO_EXTENT_COMMIT_DIRTY | doc4::VIRTIO_EXTENT_COMMIT_UPLOADED,
            30,
            &cargs,
            &[],
        );
        fdisk_send(&mut gs, 30, &c_bad, 8)?;
        let (_, _, st) = fdisk_recv(&mut gs)?;
        if st != cladefs::Errno::EINVAL.raw() as u32 {
            bail!("FDISK_CORRUPT COMMIT_DIRTY|UPLOADED returned status={st}, expected EINVAL");
        }

        // 4. UNMAP (discard_disk) on page 1 -> verify page 1 immediately reads all zeros!
        let mut uargs = [0u8; 16];
        uargs[0..8].copy_from_slice(&ps.to_le_bytes());
        uargs[8..16].copy_from_slice(&ps.to_le_bytes());
        let ureq = fdisk_doc4_req(doc4::VIRTIO_EXTENT_T_UNMAP, 0, 4, &uargs, &[]);
        fdisk_send(&mut gs, 4, &ureq, 8)?;
        let (_, _, st) = fdisk_recv(&mut gs)?;
        if st != 0 {
            bail!("FDISK_CORRUPT UNMAP status={st}");
        }
        shadow[ps as usize..(2 * ps) as usize].fill(0);
        let got_discarded = read_window_page(1);
        if got_discarded.iter().any(|&b| b != 0) {
            bail!("FDISK_CORRUPT discarded page 1 did not read as zero");
        }

        // 5. Full sync COMMIT (no DIRTY flag -> scans & flushes discards + dirty pages atomically).
        let c_full = fdisk_doc4_req(
            doc4::VIRTIO_EXTENT_T_COMMIT,
            doc4::VIRTIO_EXTENT_COMMIT_UPLOADED,
            5,
            &cargs,
            &[],
        );
        fdisk_send(&mut gs, 5, &c_full, 8)?;
        let (_, _, st) = fdisk_recv(&mut gs)?;
        if st != 0 {
            // `VIRTIO_EXTENT_COMMIT_UPLOADED` performs bucket I/O, so transient S3/partition
            // errors (`EIO`, `ETIMEDOUT`, `EAGAIN`, `ESTALE`) are expected under fault injection
            // and must not be misclassified as data corruption.
            if matches!(
                st as i32,
                libc::EIO | libc::ETIMEDOUT | libc::EAGAIN | libc::ESTALE | libc::ECONNABORTED
            ) {
                bail!("FDISK_TRANSIENT full COMMIT_UPLOADED status={st}");
            }
            bail!("FDISK_CORRUPT full COMMIT status={st}");
        }

        // Stop concurrent race threads before final post-commit window verification & detach.
        stop_race.store(true, std::sync::atomic::Ordering::Release);
        for t in race_threads {
            t.join().map_err(|_| anyhow::anyhow!("a race thread panicked"))?;
        }

        // Verify all 4 pages in the pmem window match shadow before teardown.
        for p in 0..4u64 {
            let got = read_window_page(p);
            let exp = &shadow[(p * ps) as usize..((p + 1) * ps) as usize];
            if got.as_slice() != exp {
                bail!("FDISK_CORRUPT window page {p} mismatch after commit");
            }
        }
        // Optional uncommitted discard + read-fault + uncommitted write + hard-detach oracle:
        // neither the uncommitted UNMAP on page 2 nor the uncommitted write on page 0 may leak
        // into committed BlockDevice state on read-fault or detach (catches 15071, 15227, 15269).
        if discard_crash_check {
            let mut uargs2 = [0u8; 16];
            uargs2[0..8].copy_from_slice(&(2 * ps).to_le_bytes());
            uargs2[8..16].copy_from_slice(&ps.to_le_bytes());
            let ureq2 = fdisk_doc4_req(doc4::VIRTIO_EXTENT_T_UNMAP, 0, 7, &uargs2, &[]);
            fdisk_send(&mut gs, 7, &ureq2, 8)?;
            let (_, _, st) = fdisk_recv(&mut gs)?;
            if st != 0 {
                bail!("FDISK_CORRUPT uncommitted UNMAP status={st}");
            }
            // Read-fault discarded page 2 -> MUST observe zeros in the live window without
            // flushing the uncommitted discard to BlockDevice!
            let got_p2 = read_window_page(2);
            if got_p2.iter().any(|&b| b != 0) {
                bail!("FDISK_CORRUPT uncommitted UNMAP page 2 did not read zeros");
            }
            // Also dirty page 0 without committing (must NOT overwrite committed page 0!).
            let mut scratch = vec![0u8; (check_pages * ps) as usize];
            write_window_page(0, seed + 7777, &mut scratch);
            // Notice: do NOT update `shadow` and do NOT send COMMIT! Detach immediately so the
            // caller verifies BlockDevice still holds `shadow` (committed pre-discard state).
        }
        // 6. Optional online F_DISK resize (Window::resize_disk) into the grown tail + write + commit!
        let mut final_disk_size = disk_size;
        if do_resize && !discard_crash_check && disk_size < window_bytes {
            let new_size = window_bytes;
            let status = std::process::Command::new("/bin/cladefsctl")
                .args(["--timeout", "2", "resize", &disk_cell.to_string(), &new_size.to_string()])
                .status()
                .context("spawning cladefsctl resize")?;
            if status.success() {
                final_disk_size = new_size;
                // Write the last page of the grown tail and commit it!
                let tail_page = (new_size / ps) - 1;
                let mut tbuf = vec![0u8; ps as usize];
                fill_page(&mut tbuf, tail_page, seed + 99, tag_hash);
                let toff = (tail_page * ps) as usize;
                for (k, &b) in tbuf.iter().enumerate() {
                    // SAFETY: `toff + k < window_bytes` within `disk_base`.
                    unsafe { disk_base.as_ptr().add(toff + k).write_volatile(b) };
                }
                let mut tdirty = Vec::new();
                tdirty.extend_from_slice(&(tail_page * ps).to_le_bytes());
                tdirty.extend_from_slice(&ps.to_le_bytes());
                let c_tail = fdisk_doc4_req(
                    doc4::VIRTIO_EXTENT_T_COMMIT,
                    doc4::VIRTIO_EXTENT_COMMIT_DIRTY,
                    6,
                    &cargs,
                    &tdirty,
                );
                fdisk_send(&mut gs, 6, &c_tail, 8)?;
                let (_, _, st) = fdisk_recv(&mut gs)?;
                if st != 0 {
                    bail!("FDISK_CORRUPT tail COMMIT_DIRTY after resize status={st}");
                }
            }
        }

        // Clean detach: drop stream + cell, then shut down ServeMemory socket.
        drop(gs);
        drop(cell);
        // Cleanup: a socket path gone already, or left in /tmp, harms no later run.
        let _ = std::fs::remove_file(&listener_path);
        // Its peer gone already: shut either way.
        let _ = vmm.stream.shutdown(std::net::Shutdown::Both);
        reader_thread.join().map_err(|_| anyhow::anyhow!("the ServeMemory reader panicked"))?;

        let mut page_hashes = Vec::new();
        for p in 0..4usize {
            let h = fnv1a64(&shadow[p * ps as usize..(p + 1) * ps as usize]);
            page_hashes.push(format!("{h:016x}"));
        }
        println!(
            "FDISK_FUZZ_OK cell={disk_cell} disk_size={final_disk_size} wp={wp} persists={} p0_3={}",
            persisted_acks.load(std::sync::atomic::Ordering::Acquire),
            page_hashes.join(",")
        );
        Ok(())
    }

    async fn cmd_create_fast_wal(args: &[String]) -> Result<()> {
        if args.len() < 2 {
            bail!(
                "usage: create-fast-wal GRPC_SOCK CAPACITY [--take CELL TOKEN] [--fsync fast-wal|ordered]"
            );
        }
        let grpc_sock = PathBuf::from(&args[0]);
        let capacity: u64 = args[1].parse().context("parsing CAPACITY")?;
        let mut take_cell: Option<(cladefs::CellId, u64)> = None;
        let mut use_fast_wal = true;
        let mut i = 2;
        while i < args.len() {
            match args[i].as_str() {
                "--take" => {
                    let c: cladefs::CellId = args
                        .get(i + 1)
                        .context("--take CELL")?
                        .parse()
                        .map_err(|e: String| anyhow::anyhow!("bad CELL: {e}"))?;
                    let tok: u64 = args.get(i + 2).context("--take TOKEN")?.parse()?;
                    take_cell = Some((c, tok));
                    i += 3;
                }
                "--fsync" => {
                    let mode = args.get(i + 1).context("--fsync value")?.as_str();
                    use_fast_wal = mode == "fast-wal";
                    i += 2;
                }
                other => bail!("unknown flag {other:?}"),
            }
        }
        let mut client = control::connect(&grpc_sock)
            .await
            .with_context(|| format!("connecting to {}", grpc_sock.display()))?;
        let (tenant, cell, token) = match take_cell {
            Some((c, tok)) => (c.tenant, c.id, Some(tok)),
            None => (0, 0, None),
        };
        let req = proto::CreateCellRequest {
            capacity,
            tenant,
            cell,
            token,
            kind: proto::CellKind::Disk as i32,
            fast_wal: Some(use_fast_wal),
            fsync: if use_fast_wal {
                proto::FsyncLevel::FastWal as i32
            } else {
                proto::FsyncLevel::Ordered as i32
            },
            ..Default::default()
        };
        let resp = client.create_cell(req).await.context("CreateCell(fast_wal)")?.into_inner();
        let cid = cladefs::CellId { tenant: resp.tenant, id: resp.cell };
        println!("{cid}");
        Ok(())
    }

    fn parse_hex_version(s: &str) -> Result<u64> {
        let hex =
            s.trim().strip_prefix("0x").or_else(|| s.trim().strip_prefix("0X")).unwrap_or(s.trim());
        u64::from_str_radix(hex, 16).with_context(|| format!("bad hex VERSION {s:?}"))
    }

    async fn cmd_warm_version(args: &[String]) -> Result<()> {
        if args.len() < 3 {
            bail!("usage: warm-version GRPC_SOCK CELL VERSION");
        }
        let grpc_sock = PathBuf::from(&args[0]);
        let cid: cladefs::CellId =
            args[1].parse().map_err(|e: String| anyhow::anyhow!("bad CELL: {e}"))?;
        let ver = parse_hex_version(&args[2])?;
        let mut client = control::connect(&grpc_sock)
            .await
            .with_context(|| format!("connecting to {}", grpc_sock.display()))?;
        let resp = client
            .warm_version(proto::WarmVersionRequest {
                tenant: cid.tenant,
                cell: cid.id,
                version: ver,
                target_tenant: None,
            })
            .await
            .context("WarmVersion")?
            .into_inner();
        println!("WARM_VERSION scheduled={}", resp.scheduled);
        Ok(())
    }

    async fn cmd_fork_warm(args: &[String]) -> Result<()> {
        if args.len() < 3 {
            bail!("usage: fork-warm GRPC_SOCK CELL VERSION [--ephemeral]");
        }
        let grpc_sock = PathBuf::from(&args[0]);
        let cid: cladefs::CellId =
            args[1].parse().map_err(|e: String| anyhow::anyhow!("bad CELL: {e}"))?;
        let ver = parse_hex_version(&args[2])?;
        let ephemeral = args[3..].iter().any(|a| a == "--ephemeral");
        let mut client = control::connect(&grpc_sock)
            .await
            .with_context(|| format!("connecting to {}", grpc_sock.display()))?;
        #[allow(deprecated)]
        let resp = client
            .fork_cell(proto::ForkCellRequest {
                version: ver,
                tenant: cid.tenant,
                cell: cid.id,
                ephemeral,
                target_tenant: None,
                persistent: Some(!ephemeral),
                warm: Some(true),
                token: None,
                capacity: None,
                fast_wal: None,
                fsync: 0,
            })
            .await
            .context("ForkCell(warm=true)")?
            .into_inner();
        let forked = cladefs::CellId { tenant: resp.tenant, id: resp.cell };
        println!("{forked}");
        Ok(())
    }

    // -------------------------------------------------------------------------
    // High-contention concurrent UFFD + ServeMemory / F_COMMIT_VQ + governor
    // reclaim + disconnect/drain stress mode (board 15725, 15734).
    // -------------------------------------------------------------------------

    /// Fails the run as `report_uffd_corrupt` does if `status`, `call`'s answer, says data was
    /// lost or corrupt; a refusal under faults it leaves to its caller.
    fn report_if_data_lost(call: &str, status: &tonic::Status) {
        let message = status.message().to_ascii_uppercase();
        // As the chaos client classifies them: corruption by its errno (EBADMSG, EUCLEAN, sent
        // as Internal with the errno in metadata), its code, or its words.
        let corrupt_errno = control::errno(status).is_some_and(|errno| {
            matches!(errno, cladefs::Errno::EBADMSG | cladefs::Errno::EUCLEAN)
        });
        if corrupt_errno
            || status.code() == tonic::Code::DataLoss
            || message.contains("CORRUPT")
            || message.contains("DATA_LOSS")
        {
            report_uffd_corrupt(&format!("{call}: {status}"));
        }
    }

    fn report_uffd_corrupt(msg: &str) -> ! {
        bucket_cell::buggify::always_fail("uffd_vq_corrupt", msg);
        eprintln!("UFFD_CORRUPT {msg}");
        println!("UFFD_CORRUPT {msg}");
        // Exiting: an output gone has no reader to tell.
        let _ = std::io::stdout().flush();
        // Exiting: an output gone has no reader to tell.
        let _ = std::io::stderr().flush();
        std::process::exit(99);
    }

    fn write_mapped_page(
        base: NonNull<u8>,
        size: u64,
        page_idx: u64,
        ps: u64,
        buf: &[u8],
    ) -> Result<()> {
        let offset = page_idx.checked_mul(ps).context("page offset overflow")?;
        if offset.checked_add(ps).is_none_or(|end| end > size) {
            bail!("page {page_idx} out of bounds for size {size}");
        }
        debug_assert_eq!(buf.len(), ps as usize);
        for (i, chunk) in buf.chunks_exact(8).enumerate() {
            let word = u64::from_le_bytes(chunk.try_into().expect("8 bytes"));
            // SAFETY: `base` is page-aligned (`mmap`), `offset + i * 8 + 8 <= size` lies inside
            // our reserved mapping, and `offset + i * 8` is 8-byte aligned.
            unsafe {
                base.as_ptr().add(offset as usize + i * 8).cast::<u64>().write_volatile(word);
            }
        }
        Ok(())
    }

    fn read_mapped_page(base: NonNull<u8>, size: u64, page_idx: u64, ps: u64) -> Result<Vec<u8>> {
        let offset = page_idx.checked_mul(ps).context("page offset overflow")?;
        if offset.checked_add(ps).is_none_or(|end| end > size) {
            bail!("page {page_idx} out of bounds for size {size}");
        }
        let mut buf = vec![0u8; ps as usize];
        for (i, chunk) in buf.chunks_exact_mut(8).enumerate() {
            // SAFETY: `base` is page-aligned (`mmap`), `offset + i * 8 + 8 <= size` lies inside
            // our reserved mapping, and `offset + i * 8` is 8-byte aligned.
            let word =
                unsafe { base.as_ptr().add(offset as usize + i * 8).cast::<u64>().read_volatile() };
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        Ok(buf)
    }

    fn make_eventfd() -> Result<std::os::fd::OwnedFd> {
        // SAFETY: `eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)` creates a new owned descriptor.
        let raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if raw < 0 {
            bail!("eventfd failed: {}", std::io::Error::last_os_error());
        }
        // SAFETY: `raw >= 0` is a freshly created valid eventfd owned exclusively by this process.
        Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) })
    }

    struct VqRing {
        vmm: Arc<MultiRegionVmm>,
        kick_fd: std::os::fd::OwnedFd,
        call_fd: std::os::fd::OwnedFd,
        ps: u64,
        next_avail: u16,
        next_used: u16,
        next_ctrl_id: u64,
        attached: bool,
    }

    impl VqRing {
        const VQ_SIZE: u16 = 64;
        const VQ_SLOTS: usize = 4;
        const DESC_GPA: u64 = 0;
        const AVAIL_GPA: u64 = 1024;
        const USED_GPA: u64 = 2048;

        fn new(vmm: Arc<MultiRegionVmm>, ps: u64) -> Result<Self> {
            Ok(Self {
                vmm,
                kick_fd: make_eventfd()?,
                call_fd: make_eventfd()?,
                ps,
                next_avail: 0,
                next_used: 0,
                next_ctrl_id: 1,
                attached: false,
            })
        }

        fn write_ram(&self, gpa: u64, bytes: &[u8]) {
            let (ram, ram_size) = self.vmm.regions[0];
            assert!(
                gpa.checked_add(bytes.len() as u64).is_some_and(|end| end <= ram_size),
                "vq write_ram {gpa:#x}+{} past ram_size {ram_size:#x}",
                bytes.len()
            );
            for (i, &b) in bytes.iter().enumerate() {
                // SAFETY: Bounds checked above inside guest RAM region 0.
                unsafe { ram.as_ptr().add(gpa as usize + i).write_volatile(b) };
            }
        }

        fn read_u16(&self, gpa: u64) -> u16 {
            let (ram, ram_size) = self.vmm.regions[0];
            assert!(gpa.checked_add(2).is_some_and(|end| end <= ram_size));
            let mut b = [0u8; 2];
            for (i, slot) in b.iter_mut().enumerate() {
                // SAFETY: Bounds checked above inside guest RAM region 0.
                *slot = unsafe { ram.as_ptr().add(gpa as usize + i).read_volatile() };
            }
            u16::from_le_bytes(b)
        }

        fn read_u32(&self, gpa: u64) -> u32 {
            let (ram, ram_size) = self.vmm.regions[0];
            assert!(gpa.checked_add(4).is_some_and(|end| end <= ram_size));
            let mut b = [0u8; 4];
            for (i, slot) in b.iter_mut().enumerate() {
                // SAFETY: Bounds checked above inside guest RAM region 0.
                *slot = unsafe { ram.as_ptr().add(gpa as usize + i).read_volatile() };
            }
            u32::from_le_bytes(b)
        }

        fn put_desc(&self, idx: u16, addr: u64, len: u32, flags: u16, next: u16) {
            let mut b = [0u8; 16];
            b[0..8].copy_from_slice(&addr.to_le_bytes());
            b[8..12].copy_from_slice(&len.to_le_bytes());
            b[12..14].copy_from_slice(&flags.to_le_bytes());
            b[14..16].copy_from_slice(&next.to_le_bytes());
            self.write_ram(Self::DESC_GPA + u64::from(idx) * 16, &b);
        }

        fn kick(&self) -> Result<()> {
            let one = 1u64;
            // SAFETY: Writes 8-byte increment to our owned `kick_fd`.
            let rc =
                unsafe { libc::write(self.kick_fd.as_raw_fd(), (&one as *const u64).cast(), 8) };
            if rc != 8 {
                bail!("kick eventfd write failed: {}", std::io::Error::last_os_error());
            }
            Ok(())
        }

        fn attach(&mut self, cq_rx: &mpsc::Receiver<ToVmm>) -> Result<()> {
            if !self.attached && self.next_avail == 0 && self.next_used == 0 {
                // Fault in and zero ring & request pages (pages 0..2) so `CommitVqWorker`
                // reads deterministic initial indices (0, 0).
                let zeros = vec![0u8; (2 * self.ps) as usize];
                self.write_ram(0, &zeros);
            }
            let id = self.next_ctrl_id;
            self.next_ctrl_id += 1;
            self.vmm.send_frame(
                &FromVmm::AttachCommitQueue {
                    id,
                    device: "disk0".into(),
                    size: Self::VQ_SIZE,
                    desc_table: Self::DESC_GPA,
                    avail_ring: Self::AVAIL_GPA,
                    used_ring: Self::USED_GPA,
                    next_avail: self.next_avail,
                    next_used: self.next_used,
                },
                &[self.kick_fd.as_raw_fd(), self.call_fd.as_raw_fd()],
            )?;
            match cq_rx.recv_timeout(Duration::from_secs(5)) {
                Ok(ToVmm::CommitQueueAttached { id: got }) if got == id => {
                    self.attached = true;
                    Ok(())
                }
                Ok(ToVmm::CommitQueueRefused { error, .. }) => {
                    bail!("AttachCommitQueue refused: {error}")
                }
                Ok(other) => bail!("unexpected CommitQueue reply to attach({id}): {other:?}"),
                Err(err) => bail!("waiting for CommitQueueAttached({id}): {err}"),
            }
        }

        fn sync(&mut self, cq_rx: &mpsc::Receiver<ToVmm>) -> Result<()> {
            if !self.attached {
                return Ok(());
            }
            let id = self.next_ctrl_id;
            self.next_ctrl_id += 1;
            self.vmm.send_frame(&FromVmm::SyncCommitQueue { id, device: "disk0".into() }, &[])?;
            match cq_rx.recv_timeout(Duration::from_secs(5)) {
                Ok(ToVmm::CommitQueueState { id: got, next_avail, next_used, .. }) if got == id => {
                    if next_avail != self.next_avail || next_used != self.next_used {
                        report_uffd_corrupt(&format!(
                            "SyncCommitQueue ring mismatch: got=({next_avail},{next_used}) expected=({},{})",
                            self.next_avail, self.next_used
                        ));
                    }
                    Ok(())
                }
                Ok(ToVmm::CommitQueueRefused { error, .. }) => {
                    bail!("SyncCommitQueue refused: {error}")
                }
                Ok(other) => bail!("unexpected CommitQueue reply to sync({id}): {other:?}"),
                Err(err) => bail!("waiting for CommitQueueState(sync {id}): {err}"),
            }
        }

        fn detach(&mut self, cq_rx: &mpsc::Receiver<ToVmm>) -> Result<()> {
            if !self.attached {
                return Ok(());
            }
            let id = self.next_ctrl_id;
            self.next_ctrl_id += 1;
            self.vmm.send_frame(&FromVmm::DetachCommitQueue { id, device: "disk0".into() }, &[])?;
            match cq_rx.recv_timeout(Duration::from_secs(5)) {
                Ok(ToVmm::CommitQueueState { id: got, next_avail, next_used, .. }) if got == id => {
                    self.attached = false;
                    if next_avail != self.next_avail || next_used != self.next_used {
                        report_uffd_corrupt(&format!(
                            "DetachCommitQueue ring mismatch: got=({next_avail},{next_used}) expected=({},{})",
                            self.next_avail, self.next_used
                        ));
                    }
                    Ok(())
                }
                Ok(ToVmm::CommitQueueRefused { error, .. }) => {
                    self.attached = false;
                    bail!("DetachCommitQueue refused: {error}")
                }
                Ok(other) => {
                    self.attached = false;
                    bail!("unexpected CommitQueue reply to detach({id}): {other:?}")
                }
                Err(err) => {
                    self.attached = false;
                    bail!("waiting for CommitQueueState(detach {id}): {err}")
                }
            }
        }

        fn wait_completions(&mut self, stop: &std::sync::atomic::AtomicBool) -> Result<()> {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            loop {
                let cur_used = self.read_u16(Self::USED_GPA + 2);
                std::sync::atomic::fence(std::sync::atomic::Ordering::Acquire);
                if cur_used == self.next_avail {
                    self.next_used = cur_used;
                    let mut count = 0u64;
                    // SAFETY: Non-blocking 8-byte drain read on our owned `call_fd`.
                    let _ = unsafe {
                        libc::read(self.call_fd.as_raw_fd(), (&mut count as *mut u64).cast(), 8)
                    };
                    return Ok(());
                }
                if stop.load(std::sync::atomic::Ordering::Acquire) {
                    bail!("stopped while waiting for commit-vq completions");
                }
                if std::time::Instant::now() >= deadline {
                    bail!(
                        "timed out waiting for commit-vq completions (used={cur_used} avail={})",
                        self.next_avail
                    );
                }
                let mut pfd =
                    libc::pollfd { fd: self.call_fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
                // SAFETY: Polls our owned `call_fd` with a 50ms timeout.
                let rc = unsafe { libc::poll(&mut pfd, 1, 50) };
                if rc > 0 && (pfd.revents & libc::POLLIN) != 0 {
                    let mut count = 0u64;
                    // SAFETY: Reads 8-byte counter from our owned `call_fd`.
                    let _ = unsafe {
                        libc::read(self.call_fd.as_raw_fd(), (&mut count as *mut u64).cast(), 8)
                    };
                }
            }
        }

        /// Submits up to `VQ_SLOTS` pipelined `F_COMMIT_VQ` `COMMIT_DIRTY` requests (optionally
        /// appending one hostile unknown-flag request to verify `EINVAL` without breaking the VQ).
        fn submit_pipelined(
            &mut self,
            batches: &[Vec<Range<u64>>],
            inject_bad_flag: bool,
            stop: &std::sync::atomic::AtomicBool,
        ) -> Result<Vec<u32>> {
            use cladefs::extent_requests::protocol as doc4;
            if !self.attached || batches.is_empty() {
                return Ok(Vec::new());
            }
            let max_valid = if inject_bad_flag { Self::VQ_SLOTS - 1 } else { Self::VQ_SLOTS };
            let valid_count = batches.len().min(max_valid);
            let mut resp_gpas: Vec<u64> = Vec::with_capacity(valid_count);

            for (slot, runs) in batches.iter().take(valid_count).enumerate() {
                let capped: Vec<&Range<u64>> = runs.iter().take(16).collect();
                if capped.is_empty() {
                    continue;
                }
                let slot_base = self.ps + (slot as u64) * 512;
                let req_gpa = slot_base;
                let runs_gpa = slot_base + 16;
                let resp_gpa = slot_base + 384;

                let mut hdr = [0u8; 8];
                hdr[0..4].copy_from_slice(&doc4::VIRTIO_EXTENT_COMMIT_DIRTY.to_le_bytes());
                hdr[4..8].copy_from_slice(&(capped.len() as u32).to_le_bytes());
                self.write_ram(req_gpa, &hdr);

                let mut runs_raw = Vec::with_capacity(capped.len() * 16);
                for r in &capped {
                    runs_raw.extend_from_slice(&r.start.to_le_bytes());
                    runs_raw.extend_from_slice(&(r.end - r.start).to_le_bytes());
                }
                self.write_ram(runs_gpa, &runs_raw);
                self.write_ram(resp_gpa, &0xFFFF_FFFFu32.to_le_bytes());

                let d0 = (slot * 3) as u16;
                let d1 = d0 + 1;
                let d2 = d0 + 2;
                self.put_desc(d0, req_gpa, 8, 1, d1);
                self.put_desc(d1, runs_gpa, runs_raw.len() as u32, 1, d2);
                self.put_desc(d2, resp_gpa, 4, 2, 0);

                let ring_slot = u64::from(self.next_avail % Self::VQ_SIZE);
                self.write_ram(Self::AVAIL_GPA + 4 + ring_slot * 2, &d0.to_le_bytes());
                std::sync::atomic::fence(std::sync::atomic::Ordering::Release);
                self.next_avail = self.next_avail.wrapping_add(1);
                self.write_ram(Self::AVAIL_GPA + 2, &self.next_avail.to_le_bytes());
                self.kick()?;
                resp_gpas.push(resp_gpa);
            }

            let bad_resp_gpa = if inject_bad_flag {
                let slot = Self::VQ_SLOTS - 1;
                let slot_base = self.ps + (slot as u64) * 512;
                let req_gpa = slot_base;
                let resp_gpa = slot_base + 384;
                let mut bad_hdr = [0u8; 8];
                bad_hdr[0..4].copy_from_slice(&0x80u32.to_le_bytes());
                bad_hdr[4..8].copy_from_slice(&0u32.to_le_bytes());
                self.write_ram(req_gpa, &bad_hdr);
                self.write_ram(resp_gpa, &0xFFFF_FFFFu32.to_le_bytes());
                let d0 = (slot * 3) as u16;
                let d1 = d0 + 1;
                self.put_desc(d0, req_gpa, 8, 1, d1);
                self.put_desc(d1, resp_gpa, 4, 2, 0);
                let ring_slot = u64::from(self.next_avail % Self::VQ_SIZE);
                self.write_ram(Self::AVAIL_GPA + 4 + ring_slot * 2, &d0.to_le_bytes());
                std::sync::atomic::fence(std::sync::atomic::Ordering::Release);
                self.next_avail = self.next_avail.wrapping_add(1);
                self.write_ram(Self::AVAIL_GPA + 2, &self.next_avail.to_le_bytes());
                self.kick()?;
                Some(resp_gpa)
            } else {
                None
            };

            if resp_gpas.is_empty() && bad_resp_gpa.is_none() {
                return Ok(Vec::new());
            }

            self.wait_completions(stop)?;

            if let Some(bgpa) = bad_resp_gpa {
                let st = self.read_u32(bgpa);
                if st == 0xFFFF_FFFF {
                    report_uffd_corrupt(
                        "commit-vq used.idx advanced without writing response for bad-flag slot",
                    );
                }
                if st != cladefs::Errno::EINVAL.raw() as u32 {
                    report_uffd_corrupt(&format!(
                        "commit-vq bad flag 0x80 returned status={st}, expected EINVAL"
                    ));
                }
            }

            let mut statuses = Vec::with_capacity(resp_gpas.len());
            for rgpa in resp_gpas {
                let st = self.read_u32(rgpa);
                if st == 0xFFFF_FFFF {
                    report_uffd_corrupt(
                        "commit-vq used.idx advanced without writing response status",
                    );
                }
                bucket_cell::buggify::probe("uffd_vq_commits");
                statuses.push(st);
            }
            Ok(statuses)
        }

        fn kick_without_wait(&mut self, runs: &[Range<u64>]) -> Result<()> {
            use cladefs::extent_requests::protocol as doc4;
            if !self.attached || runs.is_empty() {
                return Ok(());
            }
            let capped: Vec<&Range<u64>> = runs.iter().take(16).collect();
            let slot_base = self.ps;
            let req_gpa = slot_base;
            let runs_gpa = slot_base + 16;
            let resp_gpa = slot_base + 384;
            let mut hdr = [0u8; 8];
            hdr[0..4].copy_from_slice(&doc4::VIRTIO_EXTENT_COMMIT_DIRTY.to_le_bytes());
            hdr[4..8].copy_from_slice(&(capped.len() as u32).to_le_bytes());
            self.write_ram(req_gpa, &hdr);
            let mut runs_raw = Vec::with_capacity(capped.len() * 16);
            for r in &capped {
                runs_raw.extend_from_slice(&r.start.to_le_bytes());
                runs_raw.extend_from_slice(&(r.end - r.start).to_le_bytes());
            }
            self.write_ram(runs_gpa, &runs_raw);
            self.write_ram(resp_gpa, &0xFFFF_FFFFu32.to_le_bytes());
            self.put_desc(0, req_gpa, 8, 1, 1);
            self.put_desc(1, runs_gpa, runs_raw.len() as u32, 1, 2);
            self.put_desc(2, resp_gpa, 4, 2, 0);
            let ring_slot = u64::from(self.next_avail % Self::VQ_SIZE);
            self.write_ram(Self::AVAIL_GPA + 4 + ring_slot * 2, &0u16.to_le_bytes());
            std::sync::atomic::fence(std::sync::atomic::Ordering::Release);
            self.next_avail = self.next_avail.wrapping_add(1);
            self.write_ram(Self::AVAIL_GPA + 2, &self.next_avail.to_le_bytes());
            self.kick()
        }
    }

    struct StressSession {
        vmm: Arc<MultiRegionVmm>,
        daemon_gone: Arc<std::sync::atomic::AtomicBool>,
        stop: Arc<std::sync::atomic::AtomicBool>,
        reader_thread: Option<std::thread::JoinHandle<()>>,
        disk_client: Option<cladefs::CellClient>,
        disk_stream: Option<UnixStream>,
        disk_size: u64,
        mem_sock: PathBuf,
        listener_path: Option<PathBuf>,
    }

    type PersistedRx = mpsc::Receiver<Result<serde_json::Value, String>>;

    impl StressSession {
        #[allow(clippy::too_many_arguments)]
        fn open(
            rt: &tokio::runtime::Runtime,
            control_sock: &Path,
            vms_sock: &Path,
            mem_cell: cladefs::CellId,
            disk_cell: Option<cladefs::CellId>,
            mem_bytes: u64,
            window_bytes: u64,
            tag: &str,
            seed: u64,
        ) -> Result<(Self, PersistedRx, mpsc::Receiver<ToVmm>)> {
            use cladefs::extent_requests::protocol as doc4;
            use std::os::fd::AsFd as _;
            use std::os::unix::net::UnixListener;

            let ps = page_size();
            let mem_sock = PathBuf::from(format!(
                "/run/cladefsd/vq-stress-{}-{tag}-{seed}.sock",
                std::process::id()
            ));
            // A stale socket of an earlier run, if any: bind fails loudly if it stays.
            let _ = std::fs::remove_file(&mem_sock);

            let mem_sock_str = mem_sock.to_string_lossy().into_owned();
            rt.block_on(async {
                tokio::time::timeout(Duration::from_secs(5), async {
                    let mut daemon = control::connect(control_sock)
                        .await
                        .with_context(|| format!("connecting to {}", control_sock.display()))?;
                    daemon
                        .serve_memory(proto::ServeMemoryRequest {
                            tenant: mem_cell.tenant,
                            cell: mem_cell.id,
                            socket: mem_sock_str,
                            persist_deadline_ms: 30_000,
                            uid: None,
                            gid: None,
                            connect_deadline_ms: 15_000,
                            diff_files: Vec::new(),
                        })
                        .await
                        .with_context(|| format!("ServeMemory({mem_cell})"))?;
                    Ok::<(), anyhow::Error>(())
                })
                .await
                .context("ServeMemory timed out")?
            })?;

            let (uffd, wp) = if Path::new("/dev/userfaultfd").exists() {
                match open_userfaultfd(true) {
                    Ok(fd) => (Some(fd), true),
                    // No userfaultfd here (its kernel or rights): the eager path, which the driver
                    // covers too.
                    Err(_) => match open_userfaultfd(false) {
                        Ok(fd) => (Some(fd), false),
                        // No userfaultfd here (its kernel or rights): the eager path, which the
                        // driver covers too.
                        Err(_) => (None, false),
                    },
                }
            } else {
                (None, false)
            };

            let ram_base = reserve_memory(mem_bytes)?;
            let mut region_ptrs = vec![(ram_base, mem_bytes)];
            let mut regions = vec![GuestRegion {
                base_host_virt_addr: ram_base.as_ptr() as u64,
                size: mem_bytes as usize,
                offset: 0,
                page_size: ps as usize,
                pmem_id: None,
                guest_phys_addr: Some(0),
            }];
            if uffd.is_some() && disk_cell.is_some() {
                let disk_base = reserve_memory(window_bytes)?;
                region_ptrs.push((disk_base, window_bytes));
                regions.push(GuestRegion {
                    base_host_virt_addr: disk_base.as_ptr() as u64,
                    size: window_bytes as usize,
                    offset: 0,
                    page_size: ps as usize,
                    pmem_id: Some("disk0".to_owned()),
                    guest_phys_addr: None,
                });
            }

            let stream = UnixStream::connect(&mem_sock)
                .with_context(|| format!("connecting to {}", mem_sock.display()))?;
            let fds: Vec<_> = uffd.iter().map(File::as_raw_fd).collect();
            protocol::send(&stream, &FromVmm::Handshake { regions }, &fds)
                .map_err(|err| anyhow::anyhow!("Handshake: {err}"))?;

            let vmm = Arc::new(MultiRegionVmm {
                regions: region_ptrs,
                uffd: Mutex::new(uffd),
                wp,
                stream,
                send_lock: Mutex::new(()),
            });

            loop {
                let (msg, fds) = protocol::recv::<ToVmm>(&vmm.stream)
                    .map_err(|err| anyhow::anyhow!("handshake recv: {err}"))?;
                match msg {
                    ToVmm::Map { id, region, entries } => vmm.apply(id, region, &entries, &fds)?,
                    ToVmm::Ready => break,
                    ToVmm::Persisted { .. } => bail!("unexpected Persisted before Ready"),
                    ToVmm::CommitQueueAttached { .. }
                    | ToVmm::CommitQueueRefused { .. }
                    | ToVmm::CommitQueueState { .. } => {}
                }
            }

            let (persisted_tx, persisted_rx) = mpsc::channel::<Result<serde_json::Value, String>>();
            let (cq_tx, cq_rx) = mpsc::channel::<ToVmm>();
            let daemon_gone = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));

            let vmm_reader = Arc::clone(&vmm);
            let gone_r = Arc::clone(&daemon_gone);
            let stop_r = Arc::clone(&stop);
            let reader_thread = std::thread::spawn(move || {
                loop {
                    match protocol::recv::<ToVmm>(&vmm_reader.stream) {
                        Ok((ToVmm::Map { id, region, entries }, fds)) => {
                            if let Err(err) = vmm_reader.apply(id, region, &entries, &fds) {
                                // Its waiter gone: the session is over, the failure set in `gone`
                                // too.
                                let _ = persisted_tx.send(Err(format!("apply map {id}: {err:#}")));
                                gone_r.store(true, std::sync::atomic::Ordering::Release);
                                stop_r.store(true, std::sync::atomic::Ordering::Release);
                                vmm_reader.close_uffd();
                                break;
                            }
                        }
                        Ok((ToVmm::Persisted { result, .. }, _)) => {
                            if persisted_tx.send(Ok(result)).is_err() {
                                break;
                            }
                        }
                        Ok((
                            msg @ (ToVmm::CommitQueueAttached { .. }
                            | ToVmm::CommitQueueRefused { .. }
                            | ToVmm::CommitQueueState { .. }),
                            _,
                        )) => {
                            // Its waiter gone: the commit queue is closed.
                            let _ = cq_tx.send(msg);
                        }
                        Ok((ToVmm::Ready, _)) => {}
                        // A frame this build can't read is the daemon's bug, never a drain.
                        Err(
                            err
                            @ (protocol::FrameError::Size(_) | protocol::FrameError::Message(_)),
                        ) => {
                            report_uffd_corrupt(&format!(
                                "ServeMemory sent an unreadable frame: {err}"
                            ));
                        }
                        // The daemon or its socket gone: `gone` tells the session.
                        Err(protocol::FrameError::Gone | protocol::FrameError::Io(_)) => {
                            gone_r.store(true, std::sync::atomic::Ordering::Release);
                            stop_r.store(true, std::sync::atomic::Ordering::Release);
                            vmm_reader.close_uffd();
                            break;
                        }
                    }
                }
            });

            let mut disk_client = None;
            let mut disk_stream = None;
            let mut disk_size = 0u64;
            let mut listener_path = None;

            if vmm.regions.len() > 1
                && let Some(dcell) = disk_cell
            {
                let client = cladefs::CellClient::connect_cell(vms_sock, dcell)
                    .map_err(|e| anyhow::anyhow!("connect_cell({dcell}): {e}"))?;
                let lpath = PathBuf::from(format!(
                    "/tmp/vq-stress-stream-{}-{tag}-{seed}.sock",
                    std::process::id()
                ));
                // A stale socket of an earlier run, if any: bind fails loudly if it stays.
                let _ = std::fs::remove_file(&lpath);
                let listener = UnixListener::bind(&lpath)?;
                let mut token = [0u8; doc4::STREAM_TOKEN_LEN];
                for (idx, b) in token.iter_mut().enumerate() {
                    *b = ((seed.wrapping_add(idx as u64 * 31)) & 0xff) as u8;
                }
                client
                    .guest_stream(false, false, token, Some("disk0"), true, false, listener.as_fd())
                    .map_err(|e| anyhow::anyhow!("guest_stream(F_DISK): {e}"))?;
                drop(listener);
                let mut gs = UnixStream::connect(&lpath)?;
                // Connected: its path is no longer needed; a stale one is removed before the next
                // bind.
                let _ = std::fs::remove_file(&lpath);
                gs.set_read_timeout(Some(Duration::from_secs(5)))?;
                gs.set_write_timeout(Some(Duration::from_secs(5)))?;
                gs.write_all(&token)?;

                let info_req = fdisk_doc4_req(doc4::VIRTIO_EXTENT_T_INFO, 0, 1, &[], &[]);
                fdisk_send(&mut gs, 1, &info_req, 48 + 8)?;
                let (_, body, status) = fdisk_recv(&mut gs)?;
                if status != 0 || body.len() != 48 {
                    bail!("F_DISK INFO failed status={status} len={}", body.len());
                }
                disk_size = u64::from_le_bytes(body[0..8].try_into().expect("8 bytes"));
                if disk_size == 0 || disk_size > window_bytes {
                    bail!("invalid attached disk_size={disk_size} window={window_bytes}");
                }
                disk_client = Some(client);
                disk_stream = Some(gs);
                listener_path = Some(lpath);
            }

            Ok((
                Self {
                    vmm,
                    daemon_gone,
                    stop,
                    reader_thread: Some(reader_thread),
                    disk_client,
                    disk_stream,
                    disk_size,
                    mem_sock,
                    listener_path,
                },
                persisted_rx,
                cq_rx,
            ))
        }

        fn persist_eager_pages(
            &self,
            pages: &[u64],
            ps: u64,
            persisted_rx: &PersistedRx,
        ) -> Result<serde_json::Value> {
            let mut sorted: Vec<u64> = pages.to_vec();
            sorted.sort_unstable();
            sorted.dedup();
            let mut runs: Vec<Range<u64>> = Vec::new();
            for p in sorted {
                let start = p * ps;
                let end = start + ps;
                if let Some(last) = runs.last_mut()
                    && last.end == start
                {
                    last.end = end;
                } else {
                    runs.push(start..end);
                }
            }
            let tmp_path = format!(
                "/tmp/cladefs-vq-priv-{}-{}.bin",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos()
            );
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp_path)
                .with_context(|| format!("creating private pages file {tmp_path}"))?;
            // Unlinked once open: the file lives on its descriptor; one left is in /tmp.
            let _ = std::fs::remove_file(&tmp_path);
            let (ram_base, _) = self.vmm.regions[0];
            let priv_pages = protocol::write_private(&file, &runs, ps, |run| {
                // SAFETY: `run` lies within guest RAM region 0 and workers are quiesced.
                unsafe {
                    std::slice::from_raw_parts(
                        ram_base.as_ptr().add(run.start as usize),
                        (run.end - run.start) as usize,
                    )
                }
            })
            .context("writing eager private pages")?;
            self.vmm.send_frame(
                &FromVmm::Persist { id: None, private: Some(priv_pages) },
                &[file.as_raw_fd()],
            )?;
            persisted_rx
                .recv_timeout(Duration::from_secs(10))
                .context("waiting for eager ToVmm::Persisted")?
                .map_err(|err| anyhow::anyhow!("ServeMemory reader error: {err}"))
        }

        fn close(mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::Release);
            drop(self.disk_stream.take());
            drop(self.disk_client.take());
            // Its peer gone already: shut either way.
            let _ = self.vmm.stream.shutdown(std::net::Shutdown::Both);
            if let Some(t) = self.reader_thread.take() {
                // Closing: a reader's panic was printed; nothing to give it to here.
                let _ = t.join();
            }
            self.vmm.close_uffd();
            // Cleanup: a socket path gone already, or left in /tmp, harms no later run.
            let _ = std::fs::remove_file(&self.mem_sock);
            if let Some(lp) = self.listener_path.take() {
                // Cleanup: a socket path gone already, or left in /tmp, harms no later run.
                let _ = std::fs::remove_file(&lp);
            }
        }
    }

    fn shrink_memory_once(rt: &tokio::runtime::Runtime, control_sock: &Path) -> Result<u64> {
        rt.block_on(async {
            let res = tokio::time::timeout(Duration::from_secs(3), async {
                let mut daemon = control::connect(control_sock)
                    .await
                    .with_context(|| format!("connecting to {}", control_sock.display()))?;
                let resp = daemon
                    .shrink_memory(proto::ShrinkMemoryRequest { tenant: None, target_bytes: 0 })
                    .await
                    .context("ShrinkMemory(0)")?
                    .into_inner();
                Ok::<u64, anyhow::Error>(resp.bytes)
            })
            .await
            .context("ShrinkMemory(0) timed out")??;
            Ok(res)
        })
    }

    fn next_flag_val<'a>(
        args: &'a [String],
        idx: &mut usize,
        flag: &str,
        inline_val: Option<&'a str>,
    ) -> Result<&'a str> {
        if let Some(v) = inline_val {
            Ok(v)
        } else {
            *idx += 1;
            args.get(*idx).map(String::as_str).with_context(|| format!("missing value for {flag}"))
        }
    }

    struct RetiredPieceCfg<'a> {
        rt: &'a tokio::runtime::Runtime,
        control_sock: &'a Path,
        vms_sock: &'a Path,
        mem_cell: cladefs::CellId,
        disk_cell: cladefs::CellId,
        mem_bytes: u64,
        window_bytes: u64,
        ps: u64,
        pages_per_node: usize,
        seed: u64,
        disk_tag: u64,
        total_faults: &'a std::sync::atomic::AtomicU64,
        total_commits: &'a std::sync::atomic::AtomicU64,
        total_reclaims: &'a std::sync::atomic::AtomicU64,
    }

    /// Drives the exact `BlockDevice` compaction + extent retirement + arena slab eviction
    /// sequence needed to hit `fdisk_retired_piece_recovered` (board 15793) on an unmodified
    /// `F_DISK` sibling page while strictly verifying every page byte-for-byte:
    ///
    /// 1. Seed 20 contiguous pages (`0..20`, > `MAX_JOURNAL_BLOCKS_PER_ENTRY = 16`) in Node 0
    ///    as one tree extent `E1`, while ensuring `guard_page` (page 20) is zeroed in `blocks`.
    /// 2. Open a fresh `ServeMemory` + `F_DISK` session and read page 0 so Node 0 is mapped as
    ///    `Entry::File(E1)` (`nodes.contains_key(&0) == true`) with clean file-backed PTEs for
    ///    pages 0 and 1.
    /// 3. Dirty `guard_page` (page 20, inside Node 0's `Entry::Zeros` tail) without committing it
    ///    so `reclaim_disk_private` classifies Node 0 as modified and keeps Node 0 mapped with
    ///    its stale `region.pieces` entry pointing at `E1`.
    /// 4. Overwrite pages `2..20` (18 pages > 16, leaving 2/20 live: `2 * sparse_denom(8) < 20`)
    ///    across 38 synchronous local `UNMAP` (on an unused lazy page) + `COMMIT_DIRTY` commits,
    ///    bypassing async coalescing and S3 uploads while pushing `E1` past `DYING_KEPT = 64` so
    ///    `OpenCell::free(E1)` sets `CachedExtent::retired = true`.
    /// 5. Evict `E1`'s listed arena slab via `ShrinkMemory(0)` (punching the arena memfd hole and
    ///    zapping clean `MAP_PRIVATE` PTEs for pages 0 and 1).
    /// 6. Fault unmodified sibling pages 1 and 0 on still-mapped Node 0 (triggering
    ///    `admit_or_defer_read_backing_page` / `install_backing_page_sync` ->
    ///    `fdisk_retired_piece_recovered`) and verify all 21 pages byte-for-byte.
    fn run_retired_piece_recovery(cfg: &RetiredPieceCfg<'_>) -> Result<bool> {
        use cladefs::extent_requests::protocol as doc4;
        use std::sync::atomic::Ordering;

        const SEED_PAGES: usize = 20;
        const KEEP_PAGES: usize = 2;
        const GUARD_PAGE: u64 = SEED_PAGES as u64;
        const COMPACT_ITERS: u64 = 38;

        if cfg.pages_per_node <= (GUARD_PAGE as usize) + 1 {
            return Ok(false);
        }

        let ps = cfg.ps;
        let mut page_buf = vec![0u8; ps as usize];
        let mut expected_seeds = [0u64; SEED_PAGES];
        for (p, slot) in expected_seeds.iter_mut().enumerate() {
            *slot = cfg.seed.wrapping_add(600_000).wrapping_add(p as u64);
        }

        // Step 1: Seed pages `0..SEED_PAGES` as a single 20-page tree extent `E1` and ensure
        // `GUARD_PAGE` is discarded (zeros) in `BlockDevice`.
        let Ok((mut seed_sess, _seed_persisted_rx, _seed_cq_rx)) = StressSession::open(
            cfg.rt,
            cfg.control_sock,
            cfg.vms_sock,
            cfg.mem_cell,
            Some(cfg.disk_cell),
            cfg.mem_bytes,
            cfg.window_bytes,
            "rs",
            cfg.seed.wrapping_add(10),
        ) else {
            return Ok(false);
        };
        let disk_total_pages = (seed_sess.disk_size / ps) as usize;
        if !seed_sess.vmm.has_uffd()
            || disk_total_pages <= (GUARD_PAGE as usize) + 1
            || seed_sess.disk_stream.is_none()
        {
            seed_sess.close();
            return Ok(false);
        }
        let Some((seed_disk_ptr, _)) = seed_sess.vmm.regions.get(1).copied() else {
            seed_sess.close();
            return Ok(false);
        };
        for (p, &pseed) in expected_seeds.iter().enumerate() {
            fill_page(&mut page_buf, p as u64, pseed, cfg.disk_tag);
            if write_mapped_page(seed_disk_ptr, seed_sess.disk_size, p as u64, ps, &page_buf)
                .is_err()
            {
                seed_sess.close();
                return Ok(false);
            }
        }
        let mut seed_ok = false;
        if let Some(ref mut gs) = seed_sess.disk_stream {
            let mut guard_unmap = [0u8; 16];
            guard_unmap[0..8].copy_from_slice(&(GUARD_PAGE * ps).to_le_bytes());
            guard_unmap[8..16].copy_from_slice(&ps.to_le_bytes());
            let ureq = fdisk_doc4_req(doc4::VIRTIO_EXTENT_T_UNMAP, 0, 500, &guard_unmap, &[]);
            let creq = fdisk_doc4_req(doc4::VIRTIO_EXTENT_T_COMMIT, 0, 501, &[0u8; 8], &[]);
            if fdisk_send(gs, 500, &ureq, 8).is_ok()
                && matches!(fdisk_recv(gs), Ok((_, _, 0)))
                && fdisk_send(gs, 501, &creq, 8).is_ok()
                && matches!(fdisk_recv(gs), Ok((_, _, 0)))
            {
                cfg.total_commits.fetch_add(1, Ordering::Relaxed);
                seed_ok = true;
            }
        }
        let seed_gone = seed_sess.daemon_gone.load(Ordering::Acquire);
        seed_sess.close();
        if !seed_ok || seed_gone {
            return Ok(false);
        }

        // Step 2: Open a fresh session so Node 0 starts as `Entry::Lazy`, then read page 0 to
        // map Node 0 as `Entry::File(E1)` while leaving pages 0 and 1 clean/unmodified.
        let Ok((mut rec_sess, _rec_persisted_rx, _rec_cq_rx)) = StressSession::open(
            cfg.rt,
            cfg.control_sock,
            cfg.vms_sock,
            cfg.mem_cell,
            Some(cfg.disk_cell),
            cfg.mem_bytes,
            cfg.window_bytes,
            "rr",
            cfg.seed.wrapping_add(11),
        ) else {
            return Ok(false);
        };
        let Some((disk_ptr, _)) = rec_sess.vmm.regions.get(1).copied() else {
            rec_sess.close();
            return Ok(false);
        };
        let disk_size = rec_sess.disk_size;
        let got0 = match read_mapped_page(disk_ptr, disk_size, 0, ps) {
            Ok(b) => b,
            Err(err) => {
                rec_sess.close();
                return Err(err.context("retired-piece recovery: a page past the reopened disk"));
            }
        };
        if let Err(err) = verify_page(&got0, 0, expected_seeds[0], cfg.disk_tag) {
            report_uffd_corrupt(&format!("retired-piece pre-compaction page 0 mismatch: {err}"));
        }
        cfg.total_faults.fetch_add(1, Ordering::Relaxed);

        // Step 3: Write `GUARD_PAGE` (page 20 in Node 0's `Entry::Zeros` tail) without ever
        // including it in `COMMIT_DIRTY` runs, keeping Node 0 pinned against `reclaim_disk_private`.
        let guard_seed = cfg.seed ^ 0x5A5A_A5A5_0000_0020;
        fill_page(&mut page_buf, GUARD_PAGE, guard_seed, cfg.disk_tag);
        if write_mapped_page(disk_ptr, disk_size, GUARD_PAGE, ps, &page_buf).is_err() {
            rec_sess.close();
            return Ok(false);
        }

        // Step 4: Overwrite pages `KEEP_PAGES..SEED_PAGES` (18 pages > 16) across `COMPACT_ITERS`
        // synchronous local commits (`UNMAP` on an unused lazy page + `COMMIT_DIRTY` on `2..20`),
        // driving sparse compaction of `E1` and pushing `E1` past `DYING_KEPT = 64` so
        // `OpenCell::free(E1)` marks `E1.retired = true`.
        let unmap_page = if disk_total_pages > cfg.pages_per_node {
            cfg.pages_per_node as u64
        } else {
            (GUARD_PAGE + 1).min((disk_total_pages - 1) as u64)
        };
        let mut unmap_args = [0u8; 16];
        unmap_args[0..8].copy_from_slice(&(unmap_page * ps).to_le_bytes());
        unmap_args[8..16].copy_from_slice(&ps.to_le_bytes());

        let mut dirty_runs = Vec::with_capacity(16);
        dirty_runs.extend_from_slice(&((KEEP_PAGES as u64) * ps).to_le_bytes());
        dirty_runs.extend_from_slice(&(((SEED_PAGES - KEEP_PAGES) as u64) * ps).to_le_bytes());

        let mut compacted = true;
        for iter in 0..COMPACT_ITERS {
            if rec_sess.daemon_gone.load(Ordering::Acquire) {
                compacted = false;
                break;
            }
            for (p, slot) in expected_seeds.iter_mut().enumerate().skip(KEEP_PAGES) {
                let pseed = cfg
                    .seed
                    .wrapping_add(700_000)
                    .wrapping_add(iter.wrapping_mul(64))
                    .wrapping_add(p as u64);
                fill_page(&mut page_buf, p as u64, pseed, cfg.disk_tag);
                if write_mapped_page(disk_ptr, disk_size, p as u64, ps, &page_buf).is_err() {
                    compacted = false;
                    break;
                }
                *slot = pseed;
            }
            if !compacted {
                break;
            }
            let Some(ref mut gs) = rec_sess.disk_stream else {
                compacted = false;
                break;
            };
            let u_id = 1_000 + iter * 2;
            let c_id = u_id + 1;
            let ureq = fdisk_doc4_req(doc4::VIRTIO_EXTENT_T_UNMAP, 0, u_id, &unmap_args, &[]);
            let creq = fdisk_doc4_req(
                doc4::VIRTIO_EXTENT_T_COMMIT,
                doc4::VIRTIO_EXTENT_COMMIT_DIRTY,
                c_id,
                &[0u8; 8],
                &dirty_runs,
            );
            if fdisk_send(gs, u_id, &ureq, 8).is_err()
                || !matches!(fdisk_recv(gs), Ok((_, _, 0)))
                || fdisk_send(gs, c_id, &creq, 8).is_err()
                || !matches!(fdisk_recv(gs), Ok((_, _, 0)))
            {
                compacted = false;
                break;
            }
            cfg.total_commits.fetch_add(1, Ordering::Relaxed);
        }
        if !compacted || rec_sess.daemon_gone.load(Ordering::Acquire) {
            rec_sess.close();
            return Ok(false);
        }

        // Step 5: Evict `E1`'s listed arena slab via `ShrinkMemory(0)`, punching the arena memfd
        // hole and zapping the clean `MAP_PRIVATE` PTEs of pages 0 and 1 in Node 0.
        if shrink_memory_once(cfg.rt, cfg.control_sock).is_err()
            || rec_sess.daemon_gone.load(Ordering::Acquire)
        {
            rec_sess.close();
            return Ok(false);
        }
        bucket_cell::buggify::probe("uffd_vq_reclaims");
        cfg.total_reclaims.fetch_add(1, Ordering::Relaxed);

        // Step 6: Fault unmodified sibling pages 1 and 0 on still-mapped Node 0 (triggering
        // `fdisk_retired_piece_recovered`) and strictly verify all 21 pages byte-for-byte.
        for &p in &[1usize, 0usize] {
            let got = match read_mapped_page(disk_ptr, disk_size, p as u64, ps) {
                Ok(b) => b,
                Err(err) => {
                    rec_sess.close();
                    return Err(
                        err.context("retired-piece recovery: a page past the reopened disk")
                    );
                }
            };
            if let Err(err) = verify_page(&got, p as u64, expected_seeds[p], cfg.disk_tag) {
                report_uffd_corrupt(&format!(
                    "retired-piece recovery mismatch on unmodified sibling page={p}: {err}"
                ));
            }
            bucket_cell::buggify::probe("uffd_vq_faults");
            cfg.total_faults.fetch_add(1, Ordering::Relaxed);
        }
        for (p, &pseed) in expected_seeds.iter().enumerate().skip(KEEP_PAGES) {
            let got = match read_mapped_page(disk_ptr, disk_size, p as u64, ps) {
                Ok(b) => b,
                Err(err) => {
                    rec_sess.close();
                    return Err(
                        err.context("retired-piece recovery: a page past the reopened disk")
                    );
                }
            };
            if let Err(err) = verify_page(&got, p as u64, pseed, cfg.disk_tag) {
                report_uffd_corrupt(&format!(
                    "retired-piece recovery mismatch on overwritten page={p}: {err}"
                ));
            }
        }
        let got_guard = match read_mapped_page(disk_ptr, disk_size, GUARD_PAGE, ps) {
            Ok(b) => b,
            Err(err) => {
                rec_sess.close();
                return Err(err.context("retired-piece recovery: a page past the reopened disk"));
            }
        };
        if let Err(err) = verify_page(&got_guard, GUARD_PAGE, guard_seed, cfg.disk_tag) {
            report_uffd_corrupt(&format!(
                "retired-piece recovery mismatch on guard page={GUARD_PAGE}: {err}"
            ));
        }

        rec_sess.close();
        Ok(true)
    }

    fn cmd_commit_vq_stress(args: &[String]) -> Result<()> {
        use cladefs::extent_requests::protocol as doc4;
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

        let mut vms_sock = PathBuf::from("/run/cladefsd/vms.sock");
        let mut control_sock = PathBuf::from("/run/cladefsd/control.sock");
        let mut cell_arg: Option<cladefs::CellId> = None;
        let mut disk_cell_arg: Option<cladefs::CellId> = None;
        let mut rounds: u64 = 12;
        let mut threads: usize = 4;
        let mut seed: u64 = 42;
        let mut mem_bytes: u64 = 1024 * 1024;
        let mut window_bytes: u64 = 512 * 1024;
        let mut promote_live = false;
        let mut reclaim_nodes: usize = 0;

        let mut i = 0;
        while i < args.len() {
            let raw = args[i].as_str();
            let (flag, inline_val) = match raw.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (raw, None),
            };
            match flag {
                "--vms" => vms_sock = PathBuf::from(next_flag_val(args, &mut i, flag, inline_val)?),
                "--control" => {
                    control_sock = PathBuf::from(next_flag_val(args, &mut i, flag, inline_val)?);
                }
                "--cell" => {
                    cell_arg = Some(parse_cell(next_flag_val(args, &mut i, flag, inline_val)?)?)
                }
                "--disk-cell" => {
                    disk_cell_arg =
                        Some(parse_cell(next_flag_val(args, &mut i, flag, inline_val)?)?);
                }
                "--rounds" => {
                    rounds = next_flag_val(args, &mut i, flag, inline_val)?
                        .parse()
                        .context("parsing --rounds")?;
                }
                "--threads" => {
                    threads = next_flag_val(args, &mut i, flag, inline_val)?
                        .parse()
                        .context("parsing --threads")?;
                }
                "--seed" => {
                    seed = next_flag_val(args, &mut i, flag, inline_val)?
                        .parse()
                        .context("parsing --seed")?;
                }
                "--mem-bytes" => {
                    mem_bytes = next_flag_val(args, &mut i, flag, inline_val)?
                        .parse()
                        .context("parsing --mem-bytes")?;
                }
                "--window-bytes" => {
                    window_bytes = next_flag_val(args, &mut i, flag, inline_val)?
                        .parse()
                        .context("parsing --window-bytes")?;
                }
                "--promote-live" => {
                    promote_live = true;
                }
                "--reclaim-nodes" => {
                    reclaim_nodes = next_flag_val(args, &mut i, flag, inline_val)?
                        .parse()
                        .context("parsing --reclaim-nodes")?;
                }
                other => bail!(
                    "unknown flag {other:?}; usage: commit-vq-stress [--vms PATH] [--control PATH] [--cell ID] [--disk-cell ID] [--rounds N] [--threads T] [--seed S] [--mem-bytes B] [--window-bytes B] [--promote-live] [--reclaim-nodes N]"
                ),
            }
            i += 1;
        }

        let ps = page_size();
        let threads = threads.clamp(1, 8);
        let rounds = rounds.max(1);
        mem_bytes = mem_bytes.max(32 * ps).next_multiple_of(ps);
        // `BlockDevice::node_bytes()` is `fanout(4096) * 4096 = 170 * 4096 = 696_320` bytes (~680 KiB).
        let node_bytes_approx = (170u64 * 4096).next_multiple_of(ps);
        let pages_per_node = (node_bytes_approx / ps).max(1) as usize;
        let reclaim_disk_bytes = (reclaim_nodes as u64).saturating_mul(node_bytes_approx);
        let disk_init_bytes = ((threads as u64) * 4 * ps)
            .max(256 * 1024)
            .max(reclaim_disk_bytes)
            .next_multiple_of(ps);
        window_bytes = window_bytes.max(disk_init_bytes * 2).next_multiple_of(ps);

        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;

        // Create temporary memory and/or disk cells if not supplied on the CLI.
        let mut created_mem_cell = false;
        let mem_cell = match cell_arg {
            Some(c) => c,
            None => {
                created_mem_cell = true;
                rt.block_on(async {
                    let mut daemon = control::connect(&control_sock)
                        .await
                        .with_context(|| format!("connecting to {}", control_sock.display()))?;
                    let resp = daemon
                        .create_cell(proto::CreateCellRequest {
                            capacity: mem_bytes,
                            tenant: 0,
                            kind: proto::CellKind::Memory as i32,
                            ephemeral: true,
                            ..Default::default()
                        })
                        .await
                        .context("CreateCell(ephemeral memory)")?
                        .into_inner();
                    Ok::<cladefs::CellId, anyhow::Error>(cladefs::CellId {
                        tenant: resp.tenant,
                        id: resp.cell,
                    })
                })?
            }
        };

        let mut created_disk_cell = false;
        let disk_cell = match disk_cell_arg {
            Some(c) => c,
            None => {
                created_disk_cell = true;
                rt.block_on(async {
                    let mut daemon = control::connect(&control_sock)
                        .await
                        .with_context(|| format!("connecting to {}", control_sock.display()))?;
                    let resp = daemon
                        .create_cell(proto::CreateCellRequest {
                            capacity: disk_init_bytes,
                            tenant: mem_cell.tenant,
                            kind: proto::CellKind::Disk as i32,
                            ..Default::default()
                        })
                        .await
                        .context("CreateCell(F_DISK)")?
                        .into_inner();
                    Ok::<cladefs::CellId, anyhow::Error>(cladefs::CellId {
                        tenant: resp.tenant,
                        id: resp.cell,
                    })
                })?
            }
        };

        let cleanup_cells = |rt: &tokio::runtime::Runtime| {
            if created_disk_cell || created_mem_cell {
                // Cleanup, best effort: returns nothing; a cell left is the next run's to sweep.
                let _ = rt.block_on(async {
                    if let Ok(mut daemon) = control::connect(&control_sock).await {
                        if created_disk_cell {
                            // Cleanup, best effort: a cell left is the next run's to sweep.
                            let _ = daemon
                                .delete_cell(proto::DeleteCellRequest {
                                    tenant: disk_cell.tenant,
                                    cell: disk_cell.id,
                                })
                                .await;
                        }
                        if created_mem_cell {
                            // Cleanup, best effort: a cell left is the next run's to sweep.
                            let _ = daemon
                                .delete_cell(proto::DeleteCellRequest {
                                    tenant: mem_cell.tenant,
                                    cell: mem_cell.id,
                                })
                                .await;
                        }
                    }
                });
            }
        };

        let ram_tag = fnv1a64(b"commit-vq-ram");
        let disk_tag = fnv1a64(b"commit-vq-disk");

        // Phase 1: High-contention concurrent UFFD faults + F_COMMIT_VQ + Persist + ShrinkMemory.
        let (mut session, persisted_rx, cq_rx) = StressSession::open(
            &rt,
            &control_sock,
            &vms_sock,
            mem_cell,
            Some(disk_cell),
            mem_bytes,
            window_bytes,
            "p1",
            seed,
        )?;
        let uffd_active = session.vmm.has_uffd();
        let disk_active = session.disk_stream.is_some() && session.disk_size >= ps;

        // Reserve RAM pages 0..4 for VQ rings & slot buffers; partition remaining pages across workers.
        let total_ram_pages = (mem_bytes / ps) as usize;
        let ram_base_page: usize = 4;
        let ram_per_thread = (total_ram_pages.saturating_sub(ram_base_page) / threads).clamp(1, 4);
        let disk_total_pages = if disk_active { (session.disk_size / ps) as usize } else { 0 };
        // Build the mapping of worker disk slots -> actual disk page indices.
        // When `--reclaim-nodes N` is enabled, spread slots across `N` distinct 64 KiB nodes
        // (2 sibling pages per node) so committed clean nodes exceed `CLADEFS_DISK_PRIVATE_BYTES`
        // and trigger `reclaim_disk_private` (`fdisk_reclaim_ran`) plus retired-piece recovery
        // (`fdisk_retired_piece_recovered`) when sibling pages are re-read after compaction.
        let (disk_per_thread, disk_slot_pages): (usize, Arc<Vec<u64>>) =
            if reclaim_nodes > 0 && disk_total_pages >= pages_per_node {
                let avail_nodes = (disk_total_pages / pages_per_node).min(reclaim_nodes).min(32);
                let nodes_per_thread = (avail_nodes / threads).max(1);
                let pages_per_owned_node =
                    if pages_per_node >= 2 && threads * nodes_per_thread * 2 <= 64 {
                        2usize
                    } else {
                        1usize
                    };
                let dpt = (nodes_per_thread * pages_per_owned_node).min(64 / threads);
                let mut map = Vec::with_capacity(threads * dpt);
                for tid in 0..threads {
                    for s in 0..dpt {
                        let node_idx = (tid * nodes_per_thread + s / pages_per_owned_node)
                            % avail_nodes.max(1);
                        let sub = s % pages_per_owned_node;
                        let page = (node_idx * pages_per_node + sub) as u64;
                        map.push(page.min((disk_total_pages - 1) as u64));
                    }
                }
                (dpt, Arc::new(map))
            } else {
                let dpt = if disk_total_pages >= threads {
                    (disk_total_pages / threads).clamp(1, 4)
                } else {
                    0
                };
                let map: Vec<u64> = (0..(threads * dpt)).map(|p| p as u64).collect();
                (dpt, Arc::new(map))
            };

        // Attach direct F_COMMIT_VQ when UFFD + F_DISK are active.
        let mut vq = if uffd_active && disk_active {
            let mut ring = VqRing::new(Arc::clone(&session.vmm), ps)?;
            ring.attach(&cq_rx)?;
            Some(ring)
        } else {
            None
        };

        let total_faults = Arc::new(AtomicU64::new(0));
        let total_commits = Arc::new(AtomicU64::new(0));
        let total_reclaims = Arc::new(AtomicU64::new(0));
        let dirty_disk_mask = Arc::new(AtomicU64::new(0));
        let workers_done = Arc::new(AtomicBool::new(false));
        // `FromVmm::Persist` follows Firecracker's paused-vCPU snapshot contract: guest RAM
        // writers must be quiesced while `cladefsd` scans private pages and remaps persisted
        // nodes to `Entry::File`. Workers hold a read guard per round while `commit_thread`
        // acquires the write guard around mid-run `send_uffd_persist()`.
        let vcpu_pause_lock = Arc::new(std::sync::RwLock::new(()));
        let final_ram_seeds: Arc<Mutex<Vec<Option<u64>>>> =
            Arc::new(Mutex::new(vec![None; total_ram_pages]));
        let final_disk_seeds: Arc<Mutex<Vec<Option<u64>>>> =
            Arc::new(Mutex::new(vec![None; disk_total_pages]));

        // Spawn faulting reader/writer threads.
        let mut worker_handles = Vec::with_capacity(threads);
        for tid in 0..threads {
            let vmm_w = Arc::clone(&session.vmm);
            let stop_w = Arc::clone(&session.stop);
            let faults_w = Arc::clone(&total_faults);
            let dirty_w = Arc::clone(&dirty_disk_mask);
            let pause_w = Arc::clone(&vcpu_pause_lock);
            let final_ram_w = Arc::clone(&final_ram_seeds);
            let final_disk_w = Arc::clone(&final_disk_seeds);
            let disk_slot_pages_w = Arc::clone(&disk_slot_pages);
            let disk_size_w = session.disk_size;
            let reclaim_mode = reclaim_nodes > 0;

            worker_handles.push(std::thread::spawn(move || -> Result<()> {
                let ram_start = ram_base_page + tid * ram_per_thread;
                let mut local_ram: Vec<Option<u64>> = vec![None; ram_per_thread];
                let disk_start = tid * disk_per_thread;
                let mut local_disk: Vec<Option<u64>> = vec![None; disk_per_thread];
                let mut page_buf = vec![0u8; ps as usize];
                let (ram_ptr, ram_len) = vmm_w.regions[0];
                let disk_region = vmm_w.regions.get(1).copied();

                for r in 0..rounds {
                    if stop_w.load(Ordering::Acquire) {
                        break;
                    }
                    let _vcpu_running =
                        pause_w.read().unwrap_or_else(std::sync::PoisonError::into_inner);
                    // 1. Write & immediately verify owned RAM pages (triggers missing/minor faults).
                    for step in 0..ram_per_thread.min(2) {
                        let slot = ((r as usize) + step) % ram_per_thread;
                        let page = (ram_start + slot) as u64;
                        let pseed = seed
                            .wrapping_add(r.wrapping_mul(1024))
                            .wrapping_add((tid as u64).wrapping_mul(64))
                            .wrapping_add(page);
                        fill_page(&mut page_buf, page, pseed, ram_tag);
                        write_mapped_page(ram_ptr, ram_len, page, ps, &page_buf)?;
                        local_ram[slot] = Some(pseed);

                        let got = read_mapped_page(ram_ptr, ram_len, page, ps)?;
                        if let Err(err) = verify_page(&got, page, pseed, ram_tag) {
                            report_uffd_corrupt(&format!(
                                "live RAM mismatch tid={tid} round={r} page={page}: {err}"
                            ));
                        }
                        bucket_cell::buggify::probe("uffd_vq_faults");
                        faults_w.fetch_add(1, Ordering::Relaxed);
                    }
                    // Re-verify all previously written owned RAM pages against concurrent Persist/Shrink.
                    for (slot, expected) in local_ram.iter().enumerate() {
                        if stop_w.load(Ordering::Acquire) {
                            break;
                        }
                        if let Some(pseed) = *expected {
                            let page = (ram_start + slot) as u64;
                            let got = read_mapped_page(ram_ptr, ram_len, page, ps)?;
                            if let Err(err) = verify_page(&got, page, pseed, ram_tag) {
                                report_uffd_corrupt(&format!(
                                    "live RAM re-read mismatch tid={tid} round={r} page={page}: {err}"
                                ));
                            }
                        }
                    }

                    // 2. Write & verify owned F_DISK window pages (triggers missing/WP faults +
                    //    races with concurrent F_COMMIT_VQ commits & governor reclaim).
                    if disk_per_thread > 0
                        && let Some((disk_ptr, _)) = disk_region
                    {
                        let writes_this_round = if reclaim_mode && r >= 2 {
                            // After seeding both sibling pages per node in early rounds, overwrite
                            // only even slots (sub_page 0) so odd sibling pages stay untouched on
                            // compacted/retired extents and cold nodes stay clean for reclaim.
                            1usize
                        } else {
                            disk_per_thread.min(2)
                        };
                        for step in 0..writes_this_round {
                            if stop_w.load(Ordering::Acquire) {
                                break;
                            }
                            let slot = if reclaim_mode && r >= 2 {
                                (((r as usize) * 2) % disk_per_thread) & !1usize
                            } else {
                                ((r as usize) * 2 + step) % disk_per_thread
                            };
                            let global_slot = disk_start + slot;
                            let page = disk_slot_pages_w[global_slot];
                            let pseed = seed
                                .wrapping_add(500_000)
                                .wrapping_add(r.wrapping_mul(1024))
                                .wrapping_add((tid as u64).wrapping_mul(64))
                                .wrapping_add(page);
                            fill_page(&mut page_buf, page, pseed, disk_tag);
                            write_mapped_page(disk_ptr, disk_size_w, page, ps, &page_buf)?;
                            local_disk[slot] = Some(pseed);
                            if global_slot < 64 {
                                dirty_w.fetch_or(1u64 << global_slot, Ordering::Release);
                            }

                            let got = read_mapped_page(disk_ptr, disk_size_w, page, ps)?;
                            if let Err(err) = verify_page(&got, page, pseed, disk_tag) {
                                report_uffd_corrupt(&format!(
                                    "live F_DISK mismatch tid={tid} round={r} page={page}: {err}"
                                ));
                            }
                            bucket_cell::buggify::probe("uffd_vq_faults");
                            faults_w.fetch_add(1, Ordering::Relaxed);
                        }
                        // In reclaim mode, skip re-reading cold nodes on most rounds so they stay
                        // clean across `CLADEFS_RSS_SCAN_MS` and get reclaimed back to `Entry::Lazy`;
                        // then re-read and strictly verify them every 4th round and on the last round
                        // to exercise retired-piece recovery (`fdisk_retired_piece_recovered`).
                        let verify_cold = !reclaim_mode || r.is_multiple_of(4) || r + 1 == rounds;
                        if verify_cold {
                            for (slot, expected) in local_disk.iter().enumerate() {
                                if stop_w.load(Ordering::Acquire) {
                                    break;
                                }
                                if let Some(pseed) = *expected {
                                    let page = disk_slot_pages_w[disk_start + slot];
                                    let got = read_mapped_page(disk_ptr, disk_size_w, page, ps)?;
                                    if let Err(err) = verify_page(&got, page, pseed, disk_tag) {
                                        report_uffd_corrupt(&format!(
                                            "live F_DISK re-read mismatch tid={tid} round={r} page={page}: {err}"
                                        ));
                                    }
                                }
                            }
                        }
                    }
                    drop(_vcpu_running);
                    if reclaim_mode && r.is_multiple_of(3) {
                        std::thread::sleep(Duration::from_millis(20));
                    } else {
                        std::thread::yield_now();
                    }
                }

                {
                    let mut out = final_ram_w.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    for (slot, val) in local_ram.into_iter().enumerate() {
                        if let Some(dst) = out.get_mut(ram_start + slot) {
                            *dst = val;
                        }
                    }
                }
                if disk_per_thread > 0 {
                    let mut out =
                        final_disk_w.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    for (slot, val) in local_disk.into_iter().enumerate() {
                        let page = disk_slot_pages_w[disk_start + slot] as usize;
                        if let Some(dst) = out.get_mut(page) {
                            *dst = val;
                        }
                    }
                }
                Ok(())
            }));
        }

        // Spawn concurrent commit + persist + governor reclaim + optional live promote thread.
        let vmm_c = Arc::clone(&session.vmm);
        let stop_c = Arc::clone(&session.stop);
        let workers_done_c = Arc::clone(&workers_done);
        let dirty_c = Arc::clone(&dirty_disk_mask);
        let pause_c = Arc::clone(&vcpu_pause_lock);
        let commits_c = Arc::clone(&total_commits);
        let reclaims_c = Arc::clone(&total_reclaims);
        let control_sock_c = control_sock.clone();
        let disk_slot_pages_c = Arc::clone(&disk_slot_pages);
        let owned_disk_slots = (threads * disk_per_thread).min(64);
        let reclaim_mode_c = reclaim_nodes > 0;
        let mut disk_stream_c = session.disk_stream.take();

        let commit_thread = std::thread::spawn(move || {
            // Without it no promotion nor reclaim would run: the thread panics, which its join
            // reports.
            let crt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("building the commit thread's runtime");
            let mut iter = 0u64;
            let mut promoted = false;
            while !workers_done_c.load(Ordering::Acquire) && !stop_c.load(Ordering::Acquire) {
                if let Some(ring) = vq.as_mut() {
                    let mut mask = dirty_c.swap(0, Ordering::AcqRel);
                    if mask == 0 && owned_disk_slots > 0 {
                        let s = (iter as usize) % owned_disk_slots;
                        mask = 1u64 << s;
                    }
                    // Split dirty pages into up to 3 overlapping pipelined VQ batches.
                    let mut batches: Vec<Vec<Range<u64>>> =
                        vec![Vec::new(), Vec::new(), Vec::new()];
                    let mut bidx = 0usize;
                    for s in 0..owned_disk_slots {
                        if (mask & (1u64 << s)) != 0 {
                            let page = disk_slot_pages_c[s];
                            let off = page * ps;
                            batches[bidx % 3].push(off..off + ps);
                            bidx += 1;
                        }
                    }
                    batches.retain(|b| !b.is_empty());
                    if !batches.is_empty() {
                        let inject_bad = iter.is_multiple_of(6);
                        match ring.submit_pipelined(&batches, inject_bad, &stop_c) {
                            Ok(statuses) => {
                                let ok_cnt = statuses.iter().filter(|&&s| s == 0).count() as u64;
                                commits_c.fetch_add(ok_cnt, Ordering::Relaxed);
                            }
                            // The daemon draining or under a nemesis fault: the commit loop ends.
                            Err(_) => {
                                break;
                            }
                        }
                    }

                    // Periodically exercise SyncCommitQueue + paused-vCPU UFFD Persist, and in
                    // reclaim mode also issue a `VIRTIO_EXTENT_T_COMMIT` over `disk_stream_c`
                    // (which invokes `reclaim_disk_private` -> `fdisk_reclaim_ran` mid-session
                    // while workers are still alive to re-read reclaimed/retired sibling pages).
                    if iter.is_multiple_of(3) && !stop_c.load(Ordering::Acquire) {
                        let _vcpus_paused =
                            pause_c.write().unwrap_or_else(std::sync::PoisonError::into_inner);
                        if ring.sync(&cq_rx).is_err() {
                            break;
                        }
                        if reclaim_mode_c
                            && iter > 0
                            && let Some(ref mut gs) = disk_stream_c
                        {
                            let c_mid = fdisk_doc4_req(
                                doc4::VIRTIO_EXTENT_T_COMMIT,
                                doc4::VIRTIO_EXTENT_COMMIT_UPLOADED,
                                100 + iter,
                                &[0u8; 8],
                                &[],
                            );
                            if fdisk_send(gs, 100 + iter, &c_mid, 8).is_ok()
                                && let Ok((_, _, 0)) = fdisk_recv(gs)
                            {
                                commits_c.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        if iter.is_multiple_of(6) && vmm_c.has_uffd() {
                            if vmm_c.send_uffd_persist().is_err() {
                                break;
                            }
                            match persisted_rx.recv_timeout(Duration::from_secs(5)) {
                                Ok(Ok(_)) => {
                                    commits_c.fetch_add(1, Ordering::Relaxed);
                                }
                                _ => break,
                            }
                        }
                    }

                    // Periodically cycle Detach+Attach or direct replacement AttachCommitQueue to
                    // stress `revoke_commit_queue` and `quiesce_commit_queue_publish` under load.
                    if iter > 0 && iter.is_multiple_of(5) && !stop_c.load(Ordering::Acquire) {
                        if iter.is_multiple_of(10) {
                            if ring.detach(&cq_rx).is_err() || ring.attach(&cq_rx).is_err() {
                                break;
                            }
                        } else if ring.attach(&cq_rx).is_err() {
                            break;
                        }
                    }
                }

                // Live ephemeral->bucket promotion while `ServeMemory` + UFFD workers are actively
                // faulting and committing (`memory_backend::handle_swap` / `mem_handle_swap`).
                if promote_live
                    && !promoted
                    && (iter == 1 || iter == 5)
                    && !stop_c.load(Ordering::Acquire)
                {
                    let ok = crt.block_on(async {
                        let Ok(mut daemon) = control::connect(&control_sock_c).await else {
                            return false;
                        };
                        let prepared = tokio::time::timeout(
                            Duration::from_secs(2),
                            daemon.prepare_ephemeral_promotion(
                                proto::PrepareEphemeralPromotionRequest {
                                    tenant: mem_cell.tenant,
                                    cell: mem_cell.id,
                                    token: 0,
                                },
                            ),
                        )
                        .await;
                        // Data lost fails the run; any other refusal the promotion after answers
                        // for, preparing what it must itself.
                        if let Ok(Err(status)) = &prepared {
                            report_if_data_lost("PrepareEphemeralPromotion", status);
                        }
                        let promoted = tokio::time::timeout(
                            Duration::from_secs(3),
                            daemon.promote_ephemeral_cell(proto::PromoteEphemeralCellRequest {
                                tenant: mem_cell.tenant,
                                cell: mem_cell.id,
                                token: 0,
                            }),
                        )
                        .await;
                        if let Ok(Err(status)) = &promoted {
                            report_if_data_lost("PromoteEphemeralCell", status);
                        }
                        matches!(promoted, Ok(Ok(_)))
                    });
                    if ok {
                        promoted = true;
                    }
                }

                // Periodically trigger governor eviction/reclaim concurrently with faults & commits.
                if iter.is_multiple_of(3)
                    && !stop_c.load(Ordering::Acquire)
                    && shrink_memory_once(&crt, &control_sock_c).is_ok()
                {
                    bucket_cell::buggify::probe("uffd_vq_reclaims");
                    reclaims_c.fetch_add(1, Ordering::Relaxed);
                }

                iter += 1;
                if reclaim_mode_c && iter.is_multiple_of(3) {
                    std::thread::sleep(Duration::from_millis(18));
                } else {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
            (vq, disk_stream_c, persisted_rx, cq_rx)
        });

        for h in worker_handles {
            match h.join() {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    if !session.daemon_gone.load(Ordering::Acquire) {
                        workers_done.store(true, Ordering::Release);
                        session.stop.store(true, Ordering::Release);
                        // Failing already: the error returned is the run's answer.
                        let _ = commit_thread.join();
                        session.close();
                        cleanup_cells(&rt);
                        return Err(err);
                    }
                }
                // A worker panicked: the run fails (below), whatever the commit thread's end.
                Err(_) => {
                    workers_done.store(true, Ordering::Release);
                    session.stop.store(true, Ordering::Release);
                    // Failing already: the error returned is the run's answer.
                    let _ = commit_thread.join();
                    session.close();
                    cleanup_cells(&rt);
                    bail!("faulting worker thread panicked");
                }
            }
        }
        workers_done.store(true, Ordering::Release);
        let (mut vq, disk_stream_back, persisted_rx, cq_rx) =
            commit_thread.join().map_err(|_| anyhow::anyhow!("commit thread panicked"))?;
        session.disk_stream = disk_stream_back;

        if session.daemon_gone.load(Ordering::Acquire) {
            session.close();
            cleanup_cells(&rt);
            println!(
                "COMMIT_VQ_STRESS_DRAINED cell={mem_cell} disk={disk_cell} faults={} commits={} reclaims={}",
                total_faults.load(Ordering::Relaxed),
                total_commits.load(Ordering::Relaxed),
                total_reclaims.load(Ordering::Relaxed),
            );
            return Ok(());
        }

        // Quiescent final commit of every written disk page and RAM page before disconnect/reopen.
        let ram_snapshot =
            final_ram_seeds.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        let disk_snapshot =
            final_disk_seeds.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();

        let mut disk_final_committed = false;
        if let Some(ref mut ring) = vq {
            let all_disk_runs: Vec<Range<u64>> = disk_snapshot
                .iter()
                .enumerate()
                .filter_map(|(p, s)| s.map(|_| (p as u64) * ps..(p as u64 + 1) * ps))
                .collect();
            let mut vq_ok = true;
            for chunk in all_disk_runs.chunks(16) {
                match ring.submit_pipelined(&[chunk.to_vec()], false, &session.stop) {
                    Ok(sts) if sts.iter().all(|&s| s == 0) => {
                        total_commits.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {
                        vq_ok = false;
                        break;
                    }
                }
            }
            if vq_ok
                && ring.sync(&cq_rx).is_ok()
                && ring.detach(&cq_rx).is_ok()
                && let Some(ref mut gs) = session.disk_stream
            {
                let c_full = fdisk_doc4_req(
                    doc4::VIRTIO_EXTENT_T_COMMIT,
                    doc4::VIRTIO_EXTENT_COMMIT_UPLOADED,
                    200,
                    &[0u8; 8],
                    &[],
                );
                if fdisk_send(gs, 200, &c_full, 8).is_ok()
                    && let Ok((_, _, 0)) = fdisk_recv(gs)
                {
                    disk_final_committed = true;
                }
            }
        }
        drop(vq);

        let written_ram_pages: Vec<u64> =
            ram_snapshot.iter().enumerate().filter_map(|(p, s)| s.map(|_| p as u64)).collect();
        let ram_final_committed = if session.vmm.has_uffd() {
            if session.vmm.send_uffd_persist().is_ok() {
                matches!(
                    persisted_rx.recv_timeout(Duration::from_secs(10)),
                    Ok(Ok(ref val)) if val.get("error").is_none()
                )
            } else {
                false
            }
        } else {
            matches!(
                session.persist_eager_pages(&written_ram_pages, ps, &persisted_rx),
                Ok(ref val) if val.get("error").is_none()
            )
        };

        // Clean disconnect of Phase 1 session.
        session.close();

        // Force governor cache eviction before Phase 2 cold reopen.
        if shrink_memory_once(&rt, &control_sock).is_ok() {
            bucket_cell::buggify::probe("uffd_vq_reclaims");
            total_reclaims.fetch_add(1, Ordering::Relaxed);
        }

        // Phase 2: Reopen fresh ServeMemory + F_DISK session and verify byte-exact persisted state.
        let mut reopened_verified = false;
        if ram_final_committed || disk_final_committed {
            let (reopen, _reopen_persisted_rx, _reopen_cq_rx) = StressSession::open(
                &rt,
                &control_sock,
                &vms_sock,
                mem_cell,
                if disk_final_committed { Some(disk_cell) } else { None },
                mem_bytes,
                window_bytes,
                "p2",
                seed.wrapping_add(1),
            )?;
            let (ram_ptr, ram_len) = reopen.vmm.regions[0];
            if ram_final_committed {
                for (p, expected) in ram_snapshot.iter().enumerate() {
                    if let Some(pseed) = *expected {
                        let got = read_mapped_page(ram_ptr, ram_len, p as u64, ps)?;
                        if let Err(err) = verify_page(&got, p as u64, pseed, ram_tag) {
                            report_uffd_corrupt(&format!(
                                "post-reopen RAM mismatch page={p} seed={pseed}: {err}"
                            ));
                        }
                        bucket_cell::buggify::probe("uffd_vq_faults");
                        total_faults.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            if disk_final_committed && let Some((disk_ptr, _)) = reopen.vmm.regions.get(1).copied()
            {
                for (p, expected) in disk_snapshot.iter().enumerate() {
                    if let Some(pseed) = *expected {
                        let got = read_mapped_page(disk_ptr, reopen.disk_size, p as u64, ps)?;
                        if let Err(err) = verify_page(&got, p as u64, pseed, disk_tag) {
                            report_uffd_corrupt(&format!(
                                "post-reopen F_DISK mismatch page={p} seed={pseed}: {err}"
                            ));
                        }
                        bucket_cell::buggify::probe("uffd_vq_faults");
                        total_faults.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            reopen.close();
            reopened_verified = true;
        }

        // Phase 2b: In `--reclaim-nodes` mode, deterministically drive `BlockDevice` sparse
        // compaction + `DYING_KEPT` extent retirement + arena slab eviction + clean sibling page
        // fault recovery (`fdisk_retired_piece_recovered`, board 15793) with byte-exact checks.
        let retired_piece_verified = if reclaim_nodes > 0 && uffd_active && disk_active {
            run_retired_piece_recovery(&RetiredPieceCfg {
                rt: &rt,
                control_sock: &control_sock,
                vms_sock: &vms_sock,
                mem_cell,
                disk_cell,
                mem_bytes,
                window_bytes,
                ps,
                pages_per_node,
                seed,
                disk_tag,
                total_faults: &total_faults,
                total_commits: &total_commits,
                total_reclaims: &total_reclaims,
            })?
        } else {
            false
        };

        // Phase 3: Mid-flight abrupt disconnect with an active F_COMMIT_VQ kick to exercise
        // `Vm::drop` -> `revoke_commit_queue` -> `quiesce_commit_queue_publish` without deadlock.
        if uffd_active
            && disk_final_committed
            && let Ok((abrupt, _abrupt_persisted_rx, abrupt_cq_rx)) = StressSession::open(
                &rt,
                &control_sock,
                &vms_sock,
                mem_cell,
                Some(disk_cell),
                mem_bytes,
                window_bytes,
                "p3",
                seed.wrapping_add(2),
            )
        {
            if let Ok(mut ring) = VqRing::new(Arc::clone(&abrupt.vmm), ps)
                && ring.attach(&abrupt_cq_rx).is_ok()
            {
                // Abrupt disconnect: the kick may fail; the drop that follows is the test.
                let _ = ring.kick_without_wait(std::slice::from_ref(&(0..ps)));
            }
            // Drop session immediately without SyncCommitQueue/DetachCommitQueue.
            abrupt.close();
            std::thread::sleep(Duration::from_millis(50));
            // Verify cladefsd did not deadlock after abrupt VQ disconnect.
            let _ = shrink_memory_once(&rt, &control_sock)?;
            bucket_cell::buggify::probe("uffd_vq_reclaims");
            total_reclaims.fetch_add(1, Ordering::Relaxed);
        }

        cleanup_cells(&rt);

        let f_cnt = total_faults.load(Ordering::Relaxed);
        let c_cnt = total_commits.load(Ordering::Relaxed);
        let r_cnt = total_reclaims.load(Ordering::Relaxed);
        bucket_cell::buggify::probe_max("uffd_vq_faults_max", f_cnt);
        bucket_cell::buggify::probe_max("uffd_vq_commits_max", c_cnt);
        bucket_cell::buggify::probe_max("uffd_vq_reclaims_max", r_cnt);

        println!(
            "COMMIT_VQ_STRESS_OK cell={mem_cell} disk={disk_cell} uffd={uffd_active} rounds={rounds} threads={threads} faults={f_cnt} commits={c_cnt} reclaims={r_cnt} reopened_verified={} retired_piece_verified={}",
            u8::from(reopened_verified),
            u8::from(retired_piece_verified),
        );
        Ok(())
    }

    pub fn run() -> Result<()> {
        let args: Vec<String> = std::env::args().collect();
        if args.len() < 2 {
            bail!(
                "usage: cladefs-memory-driver <create-ephemeral-memory|serve-memory|vmm-session|hostile-probe|fdisk-fuzz|commit-vq-stress|create-fast-wal|warm-version|fork-warm> ..."
            );
        }
        match args[1].as_str() {
            "create-ephemeral-memory" => {
                let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
                rt.block_on(cmd_create_ephemeral_memory(&args[2..]))
            }
            "serve-memory" => {
                let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
                rt.block_on(cmd_serve_memory(&args[2..]))
            }
            "vmm-session" => cmd_vmm_session(&args[2..]),
            "hostile-probe" => cmd_hostile_probe(&args[2..]),
            "fdisk-fuzz" => cmd_fdisk_fuzz(&args[2..]),
            "commit-vq-stress" => cmd_commit_vq_stress(&args[2..]),
            "create-fast-wal" => {
                let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
                rt.block_on(cmd_create_fast_wal(&args[2..]))
            }
            "warm-version" => {
                let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
                rt.block_on(cmd_warm_version(&args[2..]))
            }
            "fork-warm" => {
                let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
                rt.block_on(cmd_fork_warm(&args[2..]))
            }
            other => bail!("unknown subcommand {other:?}"),
        }
    }
}

#[cfg(all(target_os = "linux", not(madsim)))]
fn main() {
    if let Err(err) = imp::run() {
        eprintln!("MEM_DRIVER_FATAL: {err:#}");
        std::process::exit(1);
    }
}

#[cfg(not(all(target_os = "linux", not(madsim))))]
fn main() {
    eprintln!("cladefs-memory-driver runs on Linux outside madsim only");
    std::process::exit(2);
}
