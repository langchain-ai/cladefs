// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! What the tests of extent daemons' memory share: extents' bytes, windows, and finding bytes in
//! a daemon's memory.

#![allow(dead_code)]

#[cfg(not(madsim))]
pub mod daemon;

/// The directory of `cell` on the disk at `root`, which the daemon owning it keeps it in: a
/// daemon owning disks opens cells by their IDs alone, not by paths (board 14305).
pub fn cell_dir(root: &std::path::Path, cell: cladefs::CellId) -> std::path::PathBuf {
    root.join("cells")
        .join(base32_id::Padded(cell.tenant).to_string())
        .join(base32_id::Padded(cell.id).to_string())
}

/// The cell `client` has open.
#[cfg(not(madsim))]
pub fn cell_of(client: &cladefs::CellClient) -> cladefs::CellId {
    cladefs::CellId { tenant: client.tenant(), id: client.cell() }
}

/// Resolves a host binary across `PATH` plus standard sbin directories, since Bazel's Linux test
/// sandbox omits `/usr/sbin` and `/sbin` where `e2fsprogs` and `xfsprogs` install tools (board
/// 15907, review 503 #3191).
pub fn host_tool(name: &str) -> std::path::PathBuf {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt as _;
    std::env::var_os("PATH")
        .into_iter()
        .flat_map(|paths| std::env::split_paths(&paths).collect::<Vec<_>>())
        .chain(["/usr/sbin", "/sbin", "/usr/bin", "/bin"].into_iter().map(std::path::PathBuf::from))
        .map(|dir| dir.join(name))
        .find(|path| {
            std::fs::metadata(path).is_ok_and(|meta| {
                #[cfg(unix)]
                {
                    meta.is_file() && (meta.permissions().mode() & 0o111 != 0)
                }
                #[cfg(not(unix))]
                {
                    meta.is_file()
                }
            })
        })
        .unwrap_or_else(|| std::path::PathBuf::from(name))
}

/// Resolves `debugfs` across `PATH` plus standard sbin directories.
pub fn debugfs() -> std::path::PathBuf {
    host_tool("debugfs")
}

/// Builds a minimal single-disk `cladefs::config::Config` for tests spawning `cladefsd --config`.
pub fn test_daemon_config(
    vm_socket: &std::path::Path,
    disk_root: &std::path::Path,
    bucket_url: &str,
    token: u64,
) -> cladefs::config::Config {
    let mut cfg = cladefs::config::Config::default();
    cfg.daemon.vm_socket = Some(vm_socket.to_path_buf());
    cfg.daemon.token = Some(token);
    cfg.bucket.url = Some(bucket_url.to_owned());
    cfg.disks.push(cladefs::config::DiskEntryConfig {
        id: Some("disk0".to_owned()),
        path: disk_root.to_path_buf(),
        cap: None,
        headroom: None,
        cache_cap: None,
        dirty_budget: None,
        placement: cladefs::config::PlacementSpec::ReadWrite,
        durable: false,
        wal_dir: None,
    });
    cfg
}

/// Returns the test mutual-TLS credentials directory for peer tests (`CLADEFSD_PEER_TLS` from
/// `.cargo/config.toml` / Bazel env, or `CARGO_MANIFEST_DIR/tests/peer-tls`).
pub fn peer_tls_dir() -> std::path::PathBuf {
    std::env::var_os("CLADEFSD_PEER_TLS")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/peer-tls"))
}

/// Writes `cfg` as TOML to `path` and returns `path`.
pub fn write_config(path: &std::path::Path, cfg: &cladefs::config::Config) -> std::path::PathBuf {
    std::fs::write(path, cfg.to_toml_string().unwrap()).unwrap();
    path.to_path_buf()
}

/// Makes this process a host of the multi-node system, as an extent daemon's must be: its cells'
/// cells in a bucket in its memory, as of placement 1, unless the test named others.
pub fn host() {
    // The daemon's log, and the VM processes', on standard error, which a test that fails shows.
    let _ = cladefs::cladefsd::logging::to_stderr();
    for (name, value) in [("CLADEFSD_BUCKET", "memory:///cells"), ("CLADEFSD_TOKEN", "1")] {
        if std::env::var_os(name).is_none() {
            // SAFETY: nextest runs each test in a process of its own, whose other threads don't
            // read the environment yet.
            unsafe { std::env::set_var(name, value) };
        }
    }
}

#[cfg(target_os = "linux")]
use cladefs::{CellClient, ExtentId, VolatileSlice};
use std::os::fd::{AsRawFd, BorrowedFd};

/// An extent's bytes: 64 KiB unlike any other `seed`'s.
pub fn pattern(seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..64 << 10)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

/// `pages` pages of anonymous memory, which a cell's window takes.
pub fn memory(pages: usize) -> std::ptr::NonNull<u8> {
    let len = pages * cladefs::pages::page_size() as usize;
    // SAFETY: A new anonymous mapping, which nothing else uses.
    let memory = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
            -1,
            0,
        )
    };
    assert_ne!(memory, libc::MAP_FAILED);
    std::ptr::NonNull::new(memory.cast()).unwrap()
}

/// Reads `len` bytes of a window's memory at `at` as a vCPU's access does: one the window's second
/// stage is changing the memory under fails, with `EFAULT`, rather than resolving wrongly, and is
/// tried again, as cladefs's Firecracker runs the vCPU again (`cladefs::dax`'s uffd docs), where a
/// load of this process's would take `SIGSEGV`. The kernel copies the bytes into a pipe, its fault
/// on them resolved as the guest's would be.
#[cfg(target_os = "linux")]
pub fn read_window(at: *const u8, len: usize) -> Vec<u8> {
    let page = cladefs::pages::page_size() as usize;
    let mut fds = [0; 2];
    // SAFETY: A new pipe, whose descriptors this function closes.
    assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    let mut bytes = vec![0; len];
    for offset in (0..len).step_by(page) {
        let n = page.min(len - offset);
        loop {
            // SAFETY: The kernel reads the window's memory, failing rather than faulting.
            let written = unsafe { libc::write(fds[1], at.add(offset).cast(), n) };
            if written == n as isize {
                break;
            }
            let error = std::io::Error::last_os_error();
            assert_eq!(error.raw_os_error(), Some(libc::EFAULT), "copying the window: {error}");
            std::thread::yield_now();
        }
        // SAFETY: Reads back what was just written, into `bytes`.
        let read = unsafe { libc::read(fds[0], bytes[offset..].as_mut_ptr().cast(), n) };
        assert_eq!(read, n as isize);
    }
    // SAFETY: The pipe's descriptors, which nothing else uses.
    unsafe {
        libc::close(fds[0]);
        libc::close(fds[1]);
    }
    bytes
}

/// Writes `bytes` as an extent of `client`, commits, and reads it through a window, which caches
/// its pages in the daemon's memory.
#[cfg(target_os = "linux")]
pub fn cache(client: &CellClient, bytes: &[u8]) {
    let extent = ExtentId { cell: client.cell(), sequence: 1 };
    client.write(extent, 0, &[VolatileSlice::from(bytes)]).unwrap();
    client.commit(None).unwrap();
    let window = memory(bytes.len() / cladefs::pages::page_size() as usize);
    // SAFETY: The memory is this function's, which it leaks: the window maps it while the
    // process lives.
    unsafe { client.create_dax_window_in_host_memory(window, bytes.len() as u64, None, 1) }
        .unwrap();
    client.map(extent, 0, bytes.len() as u64, 0).unwrap();
    // SAFETY: The window's memory, whose faults its cell serves.
    let mapped = unsafe { std::slice::from_raw_parts(window.as_ptr(), bytes.len()) };
    assert!(mapped == bytes, "the window maps other bytes");
}

/// Whether `memory`, a shared memory object, holds `bytes` at a page's start: in the parts of it
/// that hold data.
pub fn holds(memory: BorrowedFd<'_>, bytes: &[u8]) -> bool {
    let page = cladefs::pages::page_size() as usize;
    let fd = memory.as_raw_fd();
    let mut offset = 0;
    let mut buf = vec![0u8; 1 << 20];
    loop {
        // SAFETY: Plain system calls on the object's descriptor.
        let data = unsafe { libc::lseek(fd, offset, libc::SEEK_DATA) };
        if data < 0 {
            return false;
        }
        // SAFETY: As above.
        let hole = unsafe { libc::lseek(fd, data, libc::SEEK_HOLE) };
        let mut at = data;
        while at < hole {
            let len = (hole - at).min(buf.len() as i64) as usize;
            // SAFETY: Reads into `buf`, of at least `len` bytes.
            let read = unsafe { libc::pread(fd, buf.as_mut_ptr().cast(), len, at) };
            assert!(read > 0, "reading the memory: {}", std::io::Error::last_os_error());
            let read = read as usize;
            if buf[..read].chunks(page).any(|chunk| chunk.starts_with(&bytes[..page])) {
                return true;
            }
            at += read as i64;
        }
        offset = hole;
    }
}

/// How many pages of `memory`, a shared memory object, start as `bytes` does: copies of it.
pub fn copies(memory: BorrowedFd<'_>, bytes: &[u8]) -> usize {
    let page = cladefs::pages::page_size() as usize;
    let fd = memory.as_raw_fd();
    let mut offset = 0;
    let mut count = 0;
    let mut buf = vec![0u8; 1 << 20];
    loop {
        // SAFETY: Plain system calls on the object's descriptor.
        let data = unsafe { libc::lseek(fd, offset, libc::SEEK_DATA) };
        if data < 0 {
            return count;
        }
        // SAFETY: As above.
        let hole = unsafe { libc::lseek(fd, data, libc::SEEK_HOLE) };
        let mut at = data;
        while at < hole {
            let len = (hole - at).min(buf.len() as i64) as usize;
            // SAFETY: Reads into `buf`, of at least `len` bytes.
            let read = unsafe { libc::pread(fd, buf.as_mut_ptr().cast(), len, at) };
            assert!(read > 0, "reading the memory: {}", std::io::Error::last_os_error());
            let read = read as usize;
            count +=
                buf[..read].chunks(page).filter(|chunk| chunk.starts_with(&bytes[..page])).count();
            at += read as i64;
        }
        offset = hole;
    }
}
