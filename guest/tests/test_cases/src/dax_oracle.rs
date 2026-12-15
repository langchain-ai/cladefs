// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Host-side "Untracked DAX Mutation" differential oracle harness for KVM E2E tests.
//!
//! Coordinates with the guest over an AF_VSOCK control stream (`guest_dax::DaxOracleClient`):
//! when the guest finishes a `fsync` + `sync` + clean `umount` (or deliberate negative self-test),
//! the host pauses all vCPUs (`PATCH /vm { "state": "Paused" }`), invokes `cladefsd`'s
//! `VerifyDiskDax` RPC against each attached `F_DISK` cell to compare every live private page in
//! guest DAX RAM (`PAGEMAP_SCAN` + `process_vm_readv`) against committed `BlockDevice` state,
//! resumes vCPUs, and fails immediately and loudly with exact disk offsets and byte diffs on any
//! untracked DAX mutation.

use crate::common::control;
use crate::vm::Firecracker;
use anyhow::{Context, bail, ensure};
use cladefs::cladefsd::control::proto::{
    DaxMismatchSample, VerifyDiskDaxRequest, VerifyDiskDaxResponse,
};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::time::Duration;

const MAX_ORACLE_LINE_BYTES: usize = 4096;
const ORACLE_BARRIER_READ_TIMEOUT: Duration = Duration::from_secs(600);
const ORACLE_BARRIER_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// Default AF_VSOCK port used for host-guest DAX oracle barriers.
pub const ORACLE_PORT: u32 = 5081;

fn hex_bytes(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn format_sample(sample: &DaxMismatchSample) -> String {
    format!(
        "disk_offset={:#x} (page={:#x}, differing_bytes={}): live={} committed={}",
        sample.disk_offset,
        sample.page_offset,
        sample.differing_bytes,
        hex_bytes(&sample.live_sample),
        hex_bytes(&sample.committed_sample),
    )
}

/// Formats a non-zero mismatch report loudly with exact disk offsets and byte diffs.
pub fn format_mismatch_error(
    label: &str,
    cell: cladefs::CellId,
    resp: &VerifyDiskDaxResponse,
) -> String {
    let mut msg = format!(
        "UNTRACKED DAX MUTATION at barrier {label:?} on cell {cell}: {} mismatched pages \
         ({} bytes) out of {} scanned private pages (disk_size={:#x})",
        resp.mismatched_pages, resp.mismatched_bytes, resp.scanned_private_pages, resp.disk_size,
    );
    for (idx, sample) in resp.samples.iter().enumerate() {
        msg.push_str(&format!("\n  sample[{idx}]: {}", format_sample(sample)));
    }
    msg
}

/// Calls `Cladefsd.VerifyDiskDax` for `cell`, failing hard if the daemon does not support it or
/// returns an error (never silently passing an unverified barrier).
pub fn query_disk_dax(
    cladefsd: &Path,
    cell: cladefs::CellId,
    allow_mismatch: bool,
) -> anyhow::Result<VerifyDiskDaxResponse> {
    ensure!(
        cfg!(target_os = "linux"),
        "VerifyDiskDax oracle requires a Linux host (PAGEMAP_SCAN + process_vm_readv)"
    );
    let daemon = control(cladefsd)?;
    daemon
        .call(async |client| {
            client
                .verify_disk_dax(VerifyDiskDaxRequest {
                    tenant: cell.tenant,
                    cell: cell.id,
                    allow_mismatch,
                })
                .await
        })
        .map_err(Into::into)
}

/// Verifies that every live private page in `cell`'s `F_DISK` DAX window matches committed
/// `BlockDevice` state, failing immediately with exact disk offsets and byte diffs otherwise.
pub fn assert_clean_disk_dax(
    cladefsd: &Path,
    cell: cladefs::CellId,
    label: &str,
) -> anyhow::Result<()> {
    let resp = query_disk_dax(cladefsd, cell, false)?;
    if resp.mismatched_pages > 0 {
        bail!("{}", format_mismatch_error(label, cell, &resp));
    }
    eprintln!(
        "dax-oracle [{label}]: clean cell={cell} scanned_private_pages={} disk_size={:#x}",
        resp.scanned_private_pages, resp.disk_size
    );
    Ok(())
}

/// The barrier of a live migration's hand-over: the source VM paused, its `for_migration` snapshot
/// taken, and its disk's cell not yet released. Every private page of `cell`'s window then matches
/// what the cell committed, which is what the destination will serve. The window is the source
/// VM's still, and held there (paused; releasing a pmem window's cell unmaps none of it), so it is
/// sound to check, where a detach's is not (board 17613). Only where the oracle runs (Linux).
pub fn assert_handed_over(
    cladefsd: &Path,
    cell: cladefs::CellId,
    label: &str,
) -> anyhow::Result<()> {
    if !cfg!(target_os = "linux") {
        return Ok(());
    }
    assert_clean_disk_dax(cladefsd, cell, label)
}

/// Binds a host-side vsock listener path `<uds>_<port>` for DAX oracle barriers.
pub fn bind_oracle_listener(
    tag: &str,
    role: &str,
    port: u32,
) -> anyhow::Result<(PathBuf, UnixListener)> {
    let uds = std::env::temp_dir()
        .join(format!("cladefs-dax-oracle-{tag}-{}-{role}.vsock", std::process::id()));
    let sock_path = format!("{}_{port}", uds.display());
    let _ = std::fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path)
        .with_context(|| format!("binding DAX oracle listener at {sock_path}"))?;
    Ok((uds, listener))
}

/// Removes the bound vsock listener socket file created by [`bind_oracle_listener`].
pub fn cleanup_oracle_listener(uds: &Path, port: u32) {
    let _ = std::fs::remove_file(format!("{}_{port}", uds.display()));
}

/// Runs a live Firecracker VM while serving guest DAX oracle barriers on `listener`, checking every
/// cell in `cells` at each barrier while vCPUs are paused.
///
/// Protocol lines sent by the guest (one per line):
/// - `verify <label>` — pause VM, assert 0 untracked DAX mutations on every cell in `cells`,
///   resume VM, reply `ok`.
/// - `expect-dirty <label> <disk_offset_hex> <live_byte_hex> <committed_byte_hex>` — negative
///   self-test: pause VM, assert the oracle detects the exact byte mismatch on `cells[0]`,
///   resume VM, reply `ok`.
/// - `done` — reply `ok` and wait for the VM to exit cleanly.
pub fn drive_vm_with_oracle(
    firecracker: &mut Firecracker,
    listener: &UnixListener,
    cladefsd: &Path,
    cells: &[cladefs::CellId],
    accept_timeout: Duration,
) -> anyhow::Result<usize> {
    let mut stream = firecracker.accept_within(listener, Some(accept_timeout))?;
    stream.set_read_timeout(Some(ORACLE_BARRIER_READ_TIMEOUT))?;
    stream.set_write_timeout(Some(ORACLE_BARRIER_WRITE_TIMEOUT))?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut verified_barriers = 0usize;
    let mut saw_done = false;
    let mut line = String::new();
    loop {
        line.clear();
        let n = (&mut reader)
            .take((MAX_ORACLE_LINE_BYTES + 1) as u64)
            .read_line(&mut line)
            .context("reading DAX oracle barrier line from guest")?;
        if n == 0 {
            break;
        }
        ensure!(
            n <= MAX_ORACLE_LINE_BYTES && line.ends_with('\n'),
            "DAX oracle barrier line exceeded {MAX_ORACLE_LINE_BYTES} bytes or missed newline"
        );
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "done" {
            saw_done = true;
            let _ = writeln!(stream, "ok");
            let _ = stream.flush();
            break;
        }
        if let Some(label) = trimmed.strip_prefix("verify ") {
            let res = with_vm_paused(firecracker, || {
                for &cell in cells {
                    assert_clean_disk_dax(cladefsd, cell, label)?;
                }
                Ok(())
            });
            match res {
                Ok(()) => {
                    verified_barriers += 1;
                    writeln!(stream, "ok")?;
                    stream.flush()?;
                }
                Err(err) => {
                    let single_line = format!("{err:#}").replace('\n', " | ");
                    let _ = writeln!(stream, "err {single_line}");
                    let _ = stream.flush();
                    return Err(err);
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("expect-dirty ") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            ensure!(
                parts.len() == 4,
                "malformed expect-dirty barrier {trimmed:?}: expected `<label> <disk_offset_hex> <live_hex> <committed_hex>`"
            );
            let label = parts[0];
            let want_off = u64::from_str_radix(parts[1].trim_start_matches("0x"), 16)
                .with_context(|| format!("parsing disk offset {:?}", parts[1]))?;
            let want_live = u8::from_str_radix(parts[2].trim_start_matches("0x"), 16)
                .with_context(|| format!("parsing live byte {:?}", parts[2]))?;
            let want_committed = u8::from_str_radix(parts[3].trim_start_matches("0x"), 16)
                .with_context(|| format!("parsing committed byte {:?}", parts[3]))?;
            let cell = *cells.first().context("expect-dirty requires at least one disk cell")?;
            let res = with_vm_paused(firecracker, || {
                let resp = query_disk_dax(cladefsd, cell, true)?;
                ensure!(
                    resp.mismatched_pages > 0,
                    "dax-oracle self-test [{label}] FAILED: oracle missed deliberate untracked \
                     DAX mutation at disk_offset={want_off:#x} (live={want_live:#04x}, \
                     committed={want_committed:#04x}); scanned_private_pages={}",
                    resp.scanned_private_pages
                );
                let matched = resp.samples.iter().any(|s| {
                    s.disk_offset == want_off
                        && s.live_sample.first() == Some(&want_live)
                        && s.committed_sample.first() == Some(&want_committed)
                });
                ensure!(
                    matched,
                    "dax-oracle self-test [{label}] FAILED: expected sample at \
                     disk_offset={want_off:#x} (live={want_live:#04x}, committed={want_committed:#04x}), \
                     got: {}",
                    format_mismatch_error(label, cell, &resp)
                );
                eprintln!(
                    "dax-oracle self-test [{label}]: confirmed oracle caught untracked mutation at \
                     disk_offset={want_off:#x} (live={want_live:#04x}, committed={want_committed:#04x})"
                );
                Ok(())
            });
            match res {
                Ok(()) => {
                    writeln!(stream, "ok")?;
                    stream.flush()?;
                }
                Err(err) => {
                    let single_line = format!("{err:#}").replace('\n', " | ");
                    let _ = writeln!(stream, "err {single_line}");
                    let _ = stream.flush();
                    return Err(err);
                }
            }
        } else {
            bail!("unexpected DAX oracle barrier command from guest: {trimmed:?}");
        }
    }
    ensure!(
        saw_done,
        "guest closed DAX oracle connection without sending `done` (verified_barriers={verified_barriers})"
    );
    Ok(verified_barriers)
}

/// Spawns and drives a VM with DAX oracle barriers, always dumping guest console output on both
/// success and failure, and ensuring at least `min_barriers` clean barriers were verified.
pub fn wait_vm_with_oracle(
    mut firecracker: Firecracker,
    uds: &Path,
    port: u32,
    listener: &UnixListener,
    cladefsd: &Path,
    cells: &[cladefs::CellId],
    role: &str,
    accept_timeout: Duration,
    min_barriers: usize,
) -> anyhow::Result<usize> {
    let oracle_res =
        drive_vm_with_oracle(&mut firecracker, listener, cladefsd, cells, accept_timeout);
    cleanup_oracle_listener(uds, port);
    match oracle_res {
        Ok(verified) => {
            let (status, console) = firecracker.wait()?;
            crate::vm::split_console(std::fs::File::open(&console)?)?;
            ensure!(status.success(), "the {role} VM exited {status}");
            ensure!(
                verified >= min_barriers,
                "the {role} VM completed only {verified} DAX oracle barriers (expected at least \
                 {min_barriers})"
            );
            Ok(verified)
        }
        Err(err) => {
            if let Ok(console) = firecracker.kill()
                && let Ok(file) = std::fs::File::open(&console)
            {
                let _ = crate::vm::split_console(file);
            }
            Err(err)
        }
    }
}

fn with_vm_paused<T>(
    firecracker: &mut Firecracker,
    f: impl FnOnce() -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    #[cfg(target_os = "linux")]
    firecracker.request("PATCH", "/vm", &serde_json::json!({ "state": "Paused" }))?;
    let outcome = f();
    #[cfg(target_os = "linux")]
    if outcome.is_ok() {
        firecracker.request("PATCH", "/vm", &serde_json::json!({ "state": "Resumed" }))?;
    }
    outcome
}
