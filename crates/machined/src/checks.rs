// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Every request's checks, once, where it enters (AGENTS.md, trust boundaries): what a request
//! asks for, decoded into values that mean something, or refused with INVALID_ARGUMENT (NOT_FOUND
//! for a kernel not there, UNIMPLEMENTED for what this build can't do yet). Past here, machined
//! relies on them.

use std::collections::{BTreeSet, HashMap};
use std::path::{Component, Path, PathBuf};

use machine_net::{Action, EgressPolicy, HostPattern, NetworkConfig, Ports, Rule};
use tonic::Status;

use crate::proto;

/// The longest name of a machine.
const MAX_NAME: usize = 63;
/// The longest path in the images directory.
const MAX_PATH: usize = 4096;
/// The longest kernel command line a request gives.
const MAX_CMDLINE: usize = 2048;
const MAX_LABELS: usize = 32;
const MAX_LABEL_KEY: usize = 63;
const MAX_LABEL_VALUE: usize = 256;
const MAX_VSOCK_PORTS: usize = 16;
const MAX_EGRESS_RULES: usize = 256;
/// Maximum number of secondary `Kind::Disk` cells attached alongside `root` per machine.
pub(crate) const MAX_EXTRA_DISKS: usize = 8;
/// Maximum length of a virtio-extent device tag (`virtio_extent::protocol::MAX_TAG_LEN`).
const MAX_DISK_TAG: usize = 36;
/// Guest RAM unless a spec says otherwise.
const DEFAULT_MEMORY: u64 = 256 << 20;
/// The guest's page size, which RAM is a multiple of.
const PAGE: u64 = 4096;
/// Base vsock stream port reserved for cladefs extent-store devices (`0x4658_0000`, "FX\0\0"):
/// `root` uses `CLADEFS_STREAM_PORT_BASE`, and `extra_disks[i]` uses
/// `CLADEFS_STREAM_PORT_BASE + 1 + i`.
pub(crate) const CLADEFS_STREAM_PORT_BASE: u32 = 0x4658_0000;
/// Firecracker's maximum KVM vCPU count (`MAX_SUPPORTED_KVM_VCPUS`).
#[cfg(target_os = "linux")]
const MAX_FIRECRACKER_VCPUS: u32 = 64;

/// The extent store device's tag a machine's root is mounted from (`root=`).
pub(crate) const ROOT_TAG: &str = "root";
/// A DAX window's size is a multiple of this (2 MiB).
pub(crate) const DAX_ALIGN: u64 = 2 << 20;
/// Maximum root DAX window size on Linux Firecracker: matches Firecracker's
/// `PAST_64BITS_MMIO_SIZE` (`512 GiB`, `[512 GiB, 1 TiB)` on both x86_64 and aarch64), where
/// backend-served `pmem` windows are placed (board 15798). Linux `F_DISK` attaches directly to
/// `cladefsd`'s memory backend pmem region and never sends the legacy `Request::Window` wire
/// message (`cladefs_core::protocol::MAX_WINDOW`).
#[cfg(target_os = "linux")]
const MAX_ROOT_DAX_WINDOW: u64 = 512 << 30;
/// Maximum DAX window size exported for the Linux Firecracker backend's inferred window check.
#[cfg(target_os = "linux")]
pub(crate) const MAX_ROOT_DAX_WINDOW_BYTES: u64 = MAX_ROOT_DAX_WINDOW;
/// Maximum DAX window size on macOS (`libmachine`/HVF): bounded by the `Request::Window` wire
/// protocol (`cladefs_core::protocol::MAX_WINDOW`, 64 GiB) and fits inside arm64's 256 GiB
/// 64-bit PCI BAR aperture (`ExtentStore::MAX_DAX_WINDOW_SIZE`).
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const MAX_ROOT_DAX_WINDOW: u64 = 64 << 30;
/// Default DAX window size for `F_DISK` root cells on macOS when `root_dax_window_bytes` is unset
/// (0): sparse 64 GiB PCI BAR reservation covering any disk up to `MAX_ROOT_DAX_WINDOW` without
/// preallocating host RAM (hotbed review 292 finding 1690).
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const DEFAULT_ROOT_DAX_WINDOW: u64 = MAX_ROOT_DAX_WINDOW;

fn invalid(message: impl Into<String>) -> Status {
    Status::invalid_argument(message)
}

/// A machine's name: 1 to 63 bytes of a-z, 0-9, '.', '_' and '-', starting with a
/// letter or digit.
pub(crate) fn name(what: &str, name: &str) -> Result<(), Status> {
    let bytes = name.as_bytes();
    let first = bytes.first().is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    let rest =
        bytes.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(c));
    if first && rest && bytes.len() <= MAX_NAME {
        Ok(())
    } else {
        Err(invalid(format!(
            "{what} {name:?}: 1 to {MAX_NAME} bytes of a-z, 0-9, '.', '_' and '-', starting with a \
             letter or digit"
        )))
    }
}

/// A secondary disk's tag / device ID: 1 to 36 bytes of a-z, 0-9, '.', '_' and '-', starting
/// with a letter or digit, and never `"root"`.
pub(crate) fn disk_tag(tag: &str) -> Result<(), Status> {
    let bytes = tag.as_bytes();
    let first = bytes.first().is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    let rest =
        bytes.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"._-".contains(c));
    if !first || !rest || bytes.len() > MAX_DISK_TAG {
        return Err(invalid(format!(
            "extra_disks tag {tag:?}: 1 to {MAX_DISK_TAG} bytes of a-z, 0-9, '.', '_' and '-', \
             starting with a letter or digit"
        )));
    }
    if tag == ROOT_TAG {
        return Err(invalid(format!("extra_disks tag {tag:?}: {ROOT_TAG:?} is reserved for root")));
    }
    Ok(())
}

/// Kernel command-line parameter (`virtio_extent.ro=...`) listing every read-only extra disk tag,
/// or `None` if no extra disk is read-only.
pub(crate) fn ro_kernel_param(extra_disks: &[proto::ExtraDisk]) -> Option<String> {
    let tags: Vec<&str> =
        extra_disks.iter().filter(|d| d.read_only).map(|d| d.tag.as_str()).collect();
    if tags.is_empty() { None } else { Some(format!("virtio_extent.ro={}", tags.join(","))) }
}

/// Rejects caller kernel arguments before an unquoted `--` separator that try to override
/// `virtio_extent.ro` (or `virtio-extent.ro`, since Linux matches `-` and `_` identically in
/// module names). Tracks double quotes as Linux `lib/cmdline.c: next_arg()` does so a `--` inside
/// a quoted value cannot terminate validation early, while preserving arbitrary init arguments
/// after a real unquoted `--` separator (review 601 #3811, review 607 #3843).
fn reject_reserved_kernel_args(cmdline: &str) -> Result<(), Status> {
    let bytes = cmdline.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        let mut in_quote = false;
        while i < bytes.len() {
            let b = bytes[i];
            if b == b'"' {
                in_quote = !in_quote;
            } else if b.is_ascii_whitespace() && !in_quote {
                break;
            }
            i += 1;
        }
        let token = &cmdline[start..i];
        if token == "--" {
            break;
        }
        let unquoted = token.trim_matches('"');
        let name = unquoted.split_once('=').map_or(unquoted, |(k, _)| k);
        if name == "virtio_extent.ro" || name == "virtio-extent.ro" {
            return Err(invalid(
                "command_line: virtio_extent.ro is reserved and managed by machined via \
                 extra_disks[].read_only",
            ));
        }
    }
    Ok(())
}

/// Validates `RestoreMachineRequest.extra_disks` at the RPC boundary: count, tag format and
/// uniqueness, non-zero cell IDs, same tenant (when `root` is provided), no duplicate cells, and
/// aligned optional `dax_window_bytes`.
pub(crate) fn validate_restore_extra_disks(
    root: Option<&proto::Cell>,
    extra_disks: &[proto::ExtraDisk],
) -> Result<(), Status> {
    if extra_disks.len() > MAX_EXTRA_DISKS {
        return Err(invalid(format!(
            "extra_disks: at most {MAX_EXTRA_DISKS}; got {}",
            extra_disks.len()
        )));
    }
    let mut tags = BTreeSet::new();
    let mut cells = BTreeSet::new();
    if let Some(root) = root {
        cells.insert((root.tenant, root.cell));
    }
    for disk in extra_disks {
        disk_tag(&disk.tag)?;
        if !tags.insert(disk.tag.as_str()) {
            return Err(invalid(format!("extra_disks: duplicate tag {:?}", disk.tag)));
        }
        let cell = disk
            .cell
            .as_ref()
            .ok_or_else(|| invalid(format!("extra_disks {:?}: missing cell", disk.tag)))?;
        if cell.cell == 0 {
            return Err(invalid(format!("extra_disks {:?}: cell 0 names no cell", disk.tag)));
        }
        if let Some(root) = root
            && cell.tenant != root.tenant
        {
            return Err(invalid(format!(
                "extra_disks {:?}: cell tenant {} does not match root tenant {}",
                disk.tag, cell.tenant, root.tenant
            )));
        }
        if !cells.insert((cell.tenant, cell.cell)) {
            return Err(invalid(format!(
                "extra_disks {:?}: duplicate cell {}/{}",
                disk.tag, cell.tenant, cell.cell
            )));
        }
        if disk.dax_window_bytes != 0
            && (!disk.dax_window_bytes.is_multiple_of(DAX_ALIGN)
                || disk.dax_window_bytes > MAX_ROOT_DAX_WINDOW)
        {
            return Err(invalid(format!(
                "extra_disks {:?}: dax_window_bytes {} must be 0 or a multiple of {DAX_ALIGN} up \
                 to {MAX_ROOT_DAX_WINDOW}",
                disk.tag, disk.dax_window_bytes
            )));
        }
    }
    Ok(())
}

/// A file in `images`, named relative to it, which it does not leave, symbolic links followed
/// included: its canonical path.
fn image(images: &Path, what: &str, name: &str) -> Result<PathBuf, Status> {
    let relative = Path::new(name);
    let plain = relative.components().all(|c| matches!(c, Component::Normal(_)));
    if name.is_empty() || name.len() > MAX_PATH || name.contains('\0') || !plain {
        return Err(invalid(format!(
            "{what} {name:?}: a path relative to the images directory, with no '..' and at most \
             {MAX_PATH} bytes"
        )));
    }
    let not_there = |e: std::io::Error| match e.kind() {
        std::io::ErrorKind::NotFound => Status::not_found(format!("{what} {name:?}: not there")),
        _ => Status::invalid_argument(format!("{what} {name:?}: {e}")),
    };
    let root = std::fs::canonicalize(images)
        .map_err(|e| Status::internal(format!("the images directory {}: {e}", images.display())))?;
    let path = std::fs::canonicalize(root.join(relative)).map_err(not_there)?;
    if !path.starts_with(&root) {
        return Err(invalid(format!("{what} {name:?}: leaves the images directory")));
    }
    if !path.is_file() {
        return Err(invalid(format!("{what} {name:?}: not a file")));
    }
    Ok(path)
}

/// A host file or socket path: non-empty, at most [`MAX_PATH`] bytes, no NUL byte.
pub(crate) fn host_path(what: &str, path: &str) -> Result<PathBuf, Status> {
    if path.is_empty() || path.len() > MAX_PATH || path.contains('\0') {
        return Err(invalid(format!(
            "{what} {path:?}: a non-empty path of at most {MAX_PATH} bytes with no NUL"
        )));
    }
    Ok(PathBuf::from(path))
}

/// An optional host path: empty means none.
pub(crate) fn optional_host_path(what: &str, path: &str) -> Result<Option<PathBuf>, Status> {
    if path.is_empty() { Ok(None) } else { Ok(Some(host_path(what, path)?)) }
}

/// A machine's labels.
pub(crate) fn labels(labels: &HashMap<String, String>) -> Result<(), Status> {
    if labels.len() > MAX_LABELS {
        return Err(invalid(format!("{} labels: at most {MAX_LABELS}", labels.len())));
    }
    for (key, value) in labels {
        if key.is_empty() || key.len() > MAX_LABEL_KEY || value.len() > MAX_LABEL_VALUE {
            return Err(invalid(format!(
                "label {key:?}: its key 1 to {MAX_LABEL_KEY} bytes, its value at most \
                 {MAX_LABEL_VALUE}"
            )));
        }
    }
    Ok(())
}

/// A machine's vsock listen ports: at most [`MAX_VSOCK_PORTS`], none twice, and never
/// `VMADDR_PORT_ANY` (`u32::MAX`, board 15120, review 282 finding 1631).
pub(crate) fn vsock_ports(ports: &[u32]) -> Result<(), Status> {
    if ports.len() > MAX_VSOCK_PORTS {
        return Err(invalid(format!(
            "vsock_listen_ports: at most {MAX_VSOCK_PORTS}; got {}",
            ports.len()
        )));
    }
    if ports.contains(&u32::MAX) {
        return Err(invalid("vsock_listen_ports: u32::MAX (VMADDR_PORT_ANY) is reserved"));
    }
    let reserved_end = CLADEFS_STREAM_PORT_BASE + MAX_EXTRA_DISKS as u32;
    if let Some(&port) =
        ports.iter().find(|&&p| (CLADEFS_STREAM_PORT_BASE..=reserved_end).contains(&p))
    {
        return Err(invalid(format!(
            "vsock_listen_ports: port {port} is reserved for cladefs extent streams \
             ({CLADEFS_STREAM_PORT_BASE}..={reserved_end})"
        )));
    }
    let distinct: BTreeSet<_> = ports.iter().collect();
    if distinct.len() != ports.len() {
        return Err(invalid(format!("vsock_listen_ports: duplicate port in {ports:?}")));
    }
    Ok(())
}

/// A machine's network: its egress rules, as [`NetworkConfig`].
pub(crate) fn network(network: &proto::Network) -> Result<NetworkConfig, Status> {
    if !network.port_forwards.is_empty() {
        return Err(Status::unimplemented(
            "port forwards wait on the userspace network stack taking inbound connections (board 13486)",
        ));
    }
    if network.egress.len() > MAX_EGRESS_RULES {
        return Err(invalid(format!(
            "{} egress rules: at most {MAX_EGRESS_RULES}",
            network.egress.len()
        )));
    }
    let mut policy = EgressPolicy::deny_all();
    for rule in &network.egress {
        let action = match proto::EgressAction::try_from(rule.action) {
            Ok(proto::EgressAction::Allow) => Action::Allow,
            Ok(proto::EgressAction::Deny) => Action::Deny,
            Ok(proto::EgressAction::Unspecified) | Err(_) => {
                return Err(invalid(format!("egress rule {:?}: no action", rule.host)));
            }
        };
        let host: HostPattern = rule
            .host
            .parse()
            .map_err(|e| invalid(format!("egress rule host {:?}: {e}", rule.host)))?;
        let ports = match (rule.first_port, rule.last_port) {
            (0, 0) => Ports::ANY,
            (first, last) => {
                let port = |p: u32| {
                    u16::try_from(p).ok().filter(|&p| p != 0).ok_or_else(|| {
                        invalid(format!("egress rule port {p}: from 1 to 65535, or 0 and 0"))
                    })
                };
                Ports::range(port(first)?, port(last)?).map_err(|e| invalid(e.to_string()))?
            }
        };
        policy.push(Rule { action, host, ports });
    }
    let config = NetworkConfig::new(policy);
    config.validate().map_err(|e| invalid(e.to_string()))?;
    Ok(config)
}

// ---------------------------------------------------------------------------
// macOS Hypervisor.framework (libmachine) Plan
// ---------------------------------------------------------------------------

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod platform {
    use super::*;
    use libmachine::{CellId, ExtentCache, ExtentCell, ExtentStore, LinuxBoot, MachineConfig};

    /// What a spec makes on macOS: the libmachine config and Linux boot descriptor.
    #[derive(Debug, Clone)]
    pub(crate) struct Plan {
        pub(crate) config: MachineConfig,
        pub(crate) boot: LinuxBoot,
    }

    /// Simulates `libmachine`'s 64-bit PCI `BarAllocator` over `windows` (each rounded up to its
    /// next power of two and naturally aligned), returning `true` iff every BAR fits inside
    /// `ExtentStore::MAX_DAX_WINDOW_SIZE` (256 GiB).
    fn macos_bars_fit(windows: &[u64]) -> bool {
        let mut next: u64 = 0;
        for &w in windows {
            let Some(bar) = w.checked_next_power_of_two() else {
                return false;
            };
            if bar == 0 || bar > ExtentStore::MAX_DAX_WINDOW_SIZE {
                return false;
            }
            let Some(aligned) = next.checked_next_multiple_of(bar) else {
                return false;
            };
            let Some(end) = aligned.checked_add(bar) else {
                return false;
            };
            if end > ExtentStore::MAX_DAX_WINDOW_SIZE {
                return false;
            }
            next = end;
        }
        true
    }

    fn validate_macos_dax_size(what: &str, size: u64) -> Result<(), Status> {
        if size > 0
            && size <= MAX_ROOT_DAX_WINDOW
            && size.is_multiple_of(DAX_ALIGN)
            && size
                .checked_next_power_of_two()
                .is_some_and(|bar| bar <= ExtentStore::MAX_DAX_WINDOW_SIZE)
        {
            Ok(())
        } else {
            Err(invalid(format!(
                "{what} {size}: a multiple of {DAX_ALIGN} up to {MAX_ROOT_DAX_WINDOW} whose BAR \
                 fits in {} bytes, or 0 for default",
                ExtentStore::MAX_DAX_WINDOW_SIZE
            )))
        }
    }

    /// Resolves `[root, extra_0, ...]` DAX window sizes on macOS so every BAR fits inside arm64's
    /// 256 GiB 64-bit PCI BAR aperture. Unset (`0`) sizes pick the largest power-of-two default
    /// (up to 64 GiB) that fits with natural BAR alignment, preferring to keep `root` at 64 GiB
    /// when possible.
    fn resolve_macos_dax_windows(root_req: u64, extra_reqs: &[u64]) -> Result<Vec<u64>, Status> {
        if root_req != 0 {
            validate_macos_dax_size("root_dax_window_bytes", root_req)?;
        }
        for (i, &req) in extra_reqs.iter().enumerate() {
            if req != 0 {
                validate_macos_dax_size(&format!("extra_disks[{i}].dax_window_bytes"), req)?;
            }
        }
        let mut reqs = Vec::with_capacity(1 + extra_reqs.len());
        reqs.push(root_req);
        reqs.extend_from_slice(extra_reqs);
        if reqs.iter().all(|&r| r != 0) {
            if !macos_bars_fit(&reqs) {
                return Err(invalid(format!(
                    "combined root and extra_disks DAX windows do not fit in arm64's {} byte \
                     64-bit PCI BAR aperture (with natural power-of-two BAR alignment)",
                    ExtentStore::MAX_DAX_WINDOW_SIZE
                )));
            }
            return Ok(reqs);
        }

        // First try keeping an unset root at DEFAULT_ROOT_DAX_WINDOW (64 GiB) and picking the
        // largest power-of-two default for unset extras.
        let mut cand = DEFAULT_ROOT_DAX_WINDOW;
        while cand >= DAX_ALIGN {
            let trial: Vec<u64> = reqs
                .iter()
                .enumerate()
                .map(|(i, &r)| {
                    if r != 0 {
                        r
                    } else if i == 0 {
                        DEFAULT_ROOT_DAX_WINDOW
                    } else {
                        cand
                    }
                })
                .collect();
            if macos_bars_fit(&trial) {
                return Ok(trial);
            }
            cand >>= 1;
        }
        // If explicit extra windows leave less than 64 GiB for an unset root, shrink all unset
        // windows uniformly to the largest power-of-two size that fits.
        let mut cand = DEFAULT_ROOT_DAX_WINDOW >> 1;
        while cand >= DAX_ALIGN {
            let trial: Vec<u64> = reqs.iter().map(|&r| if r != 0 { r } else { cand }).collect();
            if macos_bars_fit(&trial) {
                return Ok(trial);
            }
            cand >>= 1;
        }
        Err(invalid(format!(
            "combined root and extra_disks DAX windows do not fit in arm64's {} byte 64-bit PCI \
             BAR aperture (with natural power-of-two BAR alignment)",
            ExtentStore::MAX_DAX_WINDOW_SIZE
        )))
    }

    /// Validates a [`MachineConfig`] imported from a snapshot on macOS before opening any host
    /// devices (review 541 #3506): refuses raw host block disks and host pmems, enforces machined's
    /// root + optional extra `F_DISK` cell topology and DAX/vCPU/memory limits, and requires every
    /// attached cell to come from the trusted `RestoreMachineRequest`.
    pub(crate) fn validate_restored_config(
        config: &mut MachineConfig,
        restore_root: Option<&proto::Cell>,
        restore_extra_disks: &[proto::ExtraDisk],
        snapshot_ro_tags: &[String],
    ) -> Result<(Option<proto::Cell>, u64, Vec<proto::ExtraDisk>), Status> {
        if config.vcpus == 0 || config.vcpus > MachineConfig::MAX_VCPUS {
            return Err(invalid(format!(
                "snapshot has {} vCPUs: must be 1..={}",
                config.vcpus,
                MachineConfig::MAX_VCPUS
            )));
        }
        let mem = config.mem_size as u64;
        if mem == 0 || !mem.is_multiple_of(PAGE) || mem > MachineConfig::MAX_RAM {
            return Err(invalid(format!(
                "snapshot memory_bytes {mem}: must be a non-zero multiple of {PAGE} and at most {}",
                MachineConfig::MAX_RAM
            )));
        }
        if !config.disks.is_empty() {
            return Err(invalid(format!(
                "snapshot contains {} host file-backed disk(s): machined does not authorize host \
                 disk paths from snapshots",
                config.disks.len()
            )));
        }
        if !config.pmems.is_empty() {
            return Err(invalid(format!(
                "snapshot contains {} host pmem device(s): machined does not authorize host pmem \
                 paths from snapshots",
                config.pmems.len()
            )));
        }
        if config.extent_stores.len() > 1 + MAX_EXTRA_DISKS {
            return Err(invalid(format!(
                "snapshot contains {} extent store devices: machined authorizes at most {} \
                 (root + {MAX_EXTRA_DISKS} extra disks)",
                config.extent_stores.len(),
                1 + MAX_EXTRA_DISKS
            )));
        }
        validate_restore_extra_disks(restore_root, restore_extra_disks)?;
        if config.extent_stores.is_empty() {
            if restore_root.is_some() || !restore_extra_disks.is_empty() {
                return Err(Status::failed_precondition(
                    "the snapshot has no extent store devices",
                ));
            }
            return Ok((None, 0, Vec::new()));
        }

        let Some(root) = restore_root else {
            return Err(invalid(
                "RestoreMachine must specify root when restoring a snapshot with a root extent \
                 store",
            ));
        };
        if root.cell == 0 {
            return Err(invalid("root: cell 0 names no cell"));
        }

        let extra_by_tag: HashMap<&str, &proto::ExtraDisk> =
            restore_extra_disks.iter().map(|d| (d.tag.as_str(), d)).collect();
        let ro_set: BTreeSet<&str> = snapshot_ro_tags.iter().map(String::as_str).collect();
        let mut seen_tags = BTreeSet::new();
        let mut all_windows = Vec::with_capacity(config.extent_stores.len());
        let mut root_dax_window_bytes = 0u64;
        let mut restored_extras = Vec::with_capacity(config.extent_stores.len().saturating_sub(1));

        for (idx, store) in config.extent_stores.iter_mut().enumerate() {
            // Cold boot only authorizes managed `disk=true` devices with `Writeback` sync
            // durability; reject snapshot-selected overrides that weaken sync durability or switch
            // device mode (review 550 #3561).
            if !store.disk {
                return Err(invalid(format!(
                    "snapshot extent store {:?} must be a managed disk device (disk=true)",
                    store.tag
                )));
            }
            if store.cache != ExtentCache::Writeback {
                return Err(invalid(format!(
                    "snapshot extent store {:?} cache {:?}: machined requires Writeback",
                    store.tag, store.cache
                )));
            }
            // Validate extent stream port stays strictly in machined's reserved sequential range
            // (`CLADEFS_STREAM_PORT_BASE + idx`) so an imported snapshot cannot collide with
            // allowed caller `vsock_listen_ports` (review 593 #3789).
            let expected_port = CLADEFS_STREAM_PORT_BASE + idx as u32;
            if let Some(port) = store.stream_port
                && port != expected_port
            {
                return Err(invalid(format!(
                    "snapshot extent store {:?} stream_port {port}: expected reserved port \
                     {expected_port}",
                    store.tag
                )));
            }
            let dax = match store.dax_window_size {
                Some(w)
                    if w > 0
                        && w <= MAX_ROOT_DAX_WINDOW
                        && w.is_multiple_of(DAX_ALIGN)
                        && w.checked_next_power_of_two()
                            .is_some_and(|bar| bar <= ExtentStore::MAX_DAX_WINDOW_SIZE) =>
                {
                    w
                }
                None => {
                    return Err(invalid(format!(
                        "snapshot managed disk extent store {:?} must specify a DAX window",
                        store.tag
                    )));
                }
                Some(w) => {
                    return Err(invalid(format!(
                        "snapshot extent store {:?} DAX window {w}: must be a non-zero multiple \
                         of {DAX_ALIGN} and at most {MAX_ROOT_DAX_WINDOW} whose BAR fits in {} \
                         bytes",
                        store.tag,
                        ExtentStore::MAX_DAX_WINDOW_SIZE
                    )));
                }
            };
            if let Some(priv_max) = store.dax_private_max_bytes
                && (priv_max == 0 || !priv_max.is_multiple_of(PAGE) || priv_max > dax)
            {
                return Err(invalid(format!(
                    "snapshot extent store {:?} dax_private_max_bytes {priv_max}: must be a \
                     non-zero multiple of {PAGE} and at most {dax}",
                    store.tag
                )));
            }
            all_windows.push(dax);

            if idx == 0 {
                if store.tag != ROOT_TAG || store.id != ROOT_TAG {
                    return Err(invalid(format!(
                        "snapshot root extent store id={:?} tag={:?}: expected {:?}",
                        store.id, store.tag, ROOT_TAG
                    )));
                }
                store.cell = ExtentCell::Existing(CellId { tenant: root.tenant, id: root.cell });
                root_dax_window_bytes = dax;
            } else {
                disk_tag(&store.tag)?;
                if store.id != store.tag {
                    return Err(invalid(format!(
                        "snapshot extra extent store id={:?} does not match tag={:?}",
                        store.id, store.tag
                    )));
                }
                if !seen_tags.insert(store.tag.clone()) {
                    return Err(invalid(format!(
                        "snapshot contains duplicate extra extent store tag {:?}",
                        store.tag
                    )));
                }
                let req_disk = extra_by_tag.get(store.tag.as_str()).ok_or_else(|| {
                    invalid(format!(
                        "RestoreMachine must specify extra_disks entry for snapshot disk {:?}",
                        store.tag
                    ))
                })?;
                if req_disk.dax_window_bytes != 0 && req_disk.dax_window_bytes != dax {
                    return Err(invalid(format!(
                        "RestoreMachine extra_disks {:?}: dax_window_bytes {} does not match \
                         snapshot window {dax}",
                        store.tag, req_disk.dax_window_bytes
                    )));
                }
                let snap_ro = ro_set.contains(store.tag.as_str());
                if req_disk.read_only != snap_ro {
                    return Err(invalid(format!(
                        "RestoreMachine extra_disks {:?}: read_only={} does not match snapshot \
                         read_only={snap_ro}",
                        store.tag, req_disk.read_only
                    )));
                }
                let cell = req_disk.cell.expect("validated above");
                store.cell = ExtentCell::Existing(CellId { tenant: cell.tenant, id: cell.cell });
                restored_extras.push(proto::ExtraDisk {
                    cell: Some(cell),
                    tag: store.tag.clone(),
                    read_only: req_disk.read_only,
                    dax_window_bytes: dax,
                });
            }
        }
        if let Some(orphan_ro) = ro_set.iter().find(|&&tag| !seen_tags.contains(tag)) {
            return Err(Status::failed_precondition(format!(
                "snapshot metadata read_only_tags names {orphan_ro:?}, which is not an extra disk \
                 in the snapshot"
            )));
        }
        if seen_tags.len() != extra_by_tag.len() {
            let unknown = restore_extra_disks
                .iter()
                .find(|d| !seen_tags.contains(&d.tag))
                .map(|d| d.tag.as_str())
                .unwrap_or("");
            return Err(invalid(format!(
                "RestoreMachine extra_disks names unknown tag {unknown:?} not present in snapshot"
            )));
        }
        if !macos_bars_fit(&all_windows) {
            return Err(invalid(format!(
                "snapshot DAX windows do not fit in arm64's {} byte 64-bit PCI BAR aperture",
                ExtentStore::MAX_DAX_WINDOW_SIZE
            )));
        }
        Ok((Some(*root), root_dax_window_bytes, restored_extras))
    }

    pub(crate) fn plan(images: &Path, spec: &proto::MachineSpec) -> Result<Plan, Status> {
        let vcpus = match spec.vcpus {
            0 => 1,
            n if n <= MachineConfig::MAX_VCPUS => n,
            n => return Err(invalid(format!("{n} vCPUs: at most {}", MachineConfig::MAX_VCPUS))),
        };
        let memory = match spec.memory_bytes {
            0 => DEFAULT_MEMORY,
            n if n.is_multiple_of(PAGE) => n,
            n => return Err(invalid(format!("memory_bytes {n}: a multiple of {PAGE}"))),
        };
        let mem_size = usize::try_from(memory).map_err(|_| {
            invalid(format!("memory_bytes {memory}: more than this host can address"))
        })?;
        let boot = spec.boot.as_ref().ok_or_else(|| invalid("a spec boots something: boot"))?;
        if boot.command_line.len() > MAX_CMDLINE || boot.command_line.contains(['\0', '\n']) {
            return Err(invalid(format!(
                "command_line: at most {MAX_CMDLINE} bytes, no NUL or newline"
            )));
        }
        reject_reserved_kernel_args(&boot.command_line)?;
        let kernel = image(images, "kernel", &boot.kernel)?;
        let initrd = match boot.initramfs.as_str() {
            "" => None,
            initramfs => Some(image(images, "initramfs", initramfs)?),
        };
        let network = spec.network.as_ref().map(network).transpose()?;
        let extent_stores = extent_stores(spec)?;
        vsock_ports(&spec.vsock_listen_ports)?;
        labels(&spec.labels)?;
        nested_virtualization(spec.nested_virtualization)?;
        optional_host_path("memory_backend_socket", &spec.memory_backend_socket)?;
        if !spec.cpu_template.is_empty() {
            return Err(Status::unimplemented(
                "cpu_template is only supported on Linux Firecracker; leave cpu_template empty on \
                 macOS HVF",
            ));
        }
        let mut cmdline =
            String::from("root=/dev/vext0 rootfstype=xfs rootflags=dax=always rw rootwait");
        if let Some(ro_param) = ro_kernel_param(&spec.extra_disks) {
            cmdline.push(' ');
            cmdline.push_str(&ro_param);
        }
        if !boot.command_line.is_empty() {
            cmdline.push(' ');
            cmdline.push_str(&boot.command_line);
        }
        Ok(Plan {
            config: MachineConfig {
                mem_size,
                vcpus,
                network,
                serial_capture_limit: 0,
                extent_stores,
                balloon: spec.balloon,
                nested_virtualization: spec.nested_virtualization,
                ..MachineConfig::default()
            },
            boot: LinuxBoot { kernel, initrd, cmdline },
        })
    }

    fn nested_virtualization(asked: bool) -> Result<(), Status> {
        if !asked {
            return Ok(());
        }
        match MachineConfig::nested_virtualization_supported() {
            Ok(true) => Ok(()),
            Ok(false) => Err(Status::failed_precondition(
                "nested_virtualization: this host's Hypervisor.framework gives VMs no EL2 (Apple M3 \
                 and later, macOS 15 and later)",
            )),
            Err(e) => Err(crate::errors::status(e)),
        }
    }

    fn extent_stores(spec: &proto::MachineSpec) -> Result<Vec<ExtentStore>, Status> {
        let root = spec.root.as_ref().ok_or_else(|| {
            invalid("a machine boots from a cell: its spec names its root (CreateCell, ImportImage or ForkCell of the Cladefsd service make one)")
        })?;
        if root.cell == 0 {
            return Err(invalid("root: cell 0 names no cell"));
        }
        if spec.extra_disks.len() > MAX_EXTRA_DISKS {
            return Err(invalid(format!(
                "extra_disks: at most {MAX_EXTRA_DISKS}; got {}",
                spec.extra_disks.len()
            )));
        }
        let mut seen_tags = BTreeSet::new();
        let mut seen_cells = BTreeSet::from([(root.tenant, root.cell)]);
        let mut extra_dax_reqs = Vec::with_capacity(spec.extra_disks.len());
        for disk in &spec.extra_disks {
            disk_tag(&disk.tag)?;
            if !seen_tags.insert(disk.tag.as_str()) {
                return Err(invalid(format!("extra_disks: duplicate tag {:?}", disk.tag)));
            }
            let cell = disk
                .cell
                .as_ref()
                .ok_or_else(|| invalid(format!("extra_disks {:?}: missing cell", disk.tag)))?;
            if cell.cell == 0 {
                return Err(invalid(format!("extra_disks {:?}: cell 0 names no cell", disk.tag)));
            }
            if cell.tenant != root.tenant {
                return Err(invalid(format!(
                    "extra_disks {:?}: cell tenant {} does not match root tenant {}",
                    disk.tag, cell.tenant, root.tenant
                )));
            }
            if !seen_cells.insert((cell.tenant, cell.cell)) {
                return Err(invalid(format!(
                    "extra_disks {:?}: duplicate cell {}/{}",
                    disk.tag, cell.tenant, cell.cell
                )));
            }
            extra_dax_reqs.push(disk.dax_window_bytes);
        }
        let windows = resolve_macos_dax_windows(spec.root_dax_window_bytes, &extra_dax_reqs)?;
        let mut stores = Vec::with_capacity(1 + spec.extra_disks.len());
        let root_cell = ExtentCell::Existing(CellId { tenant: root.tenant, id: root.cell });
        stores.push(ExtentStore {
            dax_window_size: Some(windows[0]),
            disk: true,
            ..ExtentStore::new(ROOT_TAG, root_cell, 0)
        });
        for (disk, &win) in spec.extra_disks.iter().zip(&windows[1..]) {
            let cell = disk.cell.expect("validated above");
            let ext_cell = ExtentCell::Existing(CellId { tenant: cell.tenant, id: cell.cell });
            stores.push(ExtentStore {
                dax_window_size: Some(win),
                disk: true,
                ..ExtentStore::new(disk.tag.clone(), ext_cell, 0)
            });
        }
        Ok(stores)
    }
}

// ---------------------------------------------------------------------------
// Linux Firecracker Plan
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use libcladefs::CellId;

    /// One validated secondary `Kind::Disk` cell planned for Firecracker attachment.
    #[derive(Debug, Clone)]
    pub(crate) struct PlannedExtraDisk {
        pub(crate) cell: CellId,
        pub(crate) tag: String,
        pub(crate) read_only: bool,
        /// Explicit `pmem` DAX window size in bytes, or `None` to infer from cell capacity.
        pub(crate) dax_window_bytes: Option<u64>,
    }

    /// What a spec makes on Linux: a validated Firecracker launch plan.
    #[derive(Debug, Clone)]
    pub(crate) struct Plan {
        pub(crate) vcpus: u32,
        pub(crate) mem_size_mib: u32,
        pub(crate) kernel: PathBuf,
        pub(crate) initrd: Option<PathBuf>,
        pub(crate) boot_args: String,
        pub(crate) root: CellId,
        /// Explicit `pmem` DAX window size in bytes, or `None` to size from the root cell's
        /// capacity at boot.
        pub(crate) root_dax_window_bytes: Option<u64>,
        pub(crate) extra_disks: Vec<PlannedExtraDisk>,
        pub(crate) network: Option<NetworkConfig>,
        pub(crate) balloon: bool,
        pub(crate) memory_backend_socket: Option<PathBuf>,
        pub(crate) cpu_template: crate::vmm::cpu_template::CpuTemplate,
    }

    pub(crate) fn plan(images: &Path, spec: &proto::MachineSpec) -> Result<Plan, Status> {
        let vcpus = match spec.vcpus {
            0 => 1,
            n if n <= MAX_FIRECRACKER_VCPUS => n,
            n => return Err(invalid(format!("{n} vCPUs: at most {MAX_FIRECRACKER_VCPUS}"))),
        };
        let memory = match spec.memory_bytes {
            0 => DEFAULT_MEMORY,
            n if n.is_multiple_of(1 << 20) => n,
            n if n.is_multiple_of(PAGE) => {
                return Err(invalid(format!(
                    "memory_bytes {n}: Firecracker requires a multiple of 1 MiB"
                )));
            }
            n => return Err(invalid(format!("memory_bytes {n}: a multiple of {PAGE}"))),
        };
        let mem_size_mib =
            u32::try_from(memory >> 20).ok().filter(|&mib| mib > 0).ok_or_else(|| {
                invalid(format!("memory_bytes {memory}: out of range for Firecracker"))
            })?;
        let boot = spec.boot.as_ref().ok_or_else(|| invalid("a spec boots something: boot"))?;
        if boot.command_line.len() > MAX_CMDLINE || boot.command_line.contains(['\0', '\n']) {
            return Err(invalid(format!(
                "command_line: at most {MAX_CMDLINE} bytes, no NUL or newline"
            )));
        }
        reject_reserved_kernel_args(&boot.command_line)?;
        let kernel = image(images, "kernel", &boot.kernel)?;
        let initrd = match boot.initramfs.as_str() {
            "" => None,
            initramfs => Some(image(images, "initramfs", initramfs)?),
        };
        let network = spec.network.as_ref().map(network).transpose()?;
        let root_proto = spec.root.as_ref().ok_or_else(|| {
            invalid("a machine boots from a cell: its spec names its root (CreateCell, ImportImage or ForkCell of the Cladefsd service make one)")
        })?;
        if root_proto.cell == 0 {
            return Err(invalid("root: cell 0 names no cell"));
        }
        let root = CellId { tenant: root_proto.tenant, id: root_proto.cell };
        let root_dax_window_bytes = match spec.root_dax_window_bytes {
            0 => None,
            n if n <= MAX_ROOT_DAX_WINDOW && n.is_multiple_of(DAX_ALIGN) => Some(n),
            n => {
                return Err(invalid(format!(
                    "root_dax_window_bytes {n}: a multiple of {DAX_ALIGN} up to \
                     {MAX_ROOT_DAX_WINDOW}, or 0 for default"
                )));
            }
        };
        if spec.extra_disks.len() > MAX_EXTRA_DISKS {
            return Err(invalid(format!(
                "extra_disks: at most {MAX_EXTRA_DISKS}; got {}",
                spec.extra_disks.len()
            )));
        }
        let mut seen_tags = BTreeSet::new();
        let mut seen_cells = BTreeSet::from([(root.tenant, root.id)]);
        let mut explicit_dax_total = root_dax_window_bytes.unwrap_or(0);
        let mut extra_disks = Vec::with_capacity(spec.extra_disks.len());
        for disk in &spec.extra_disks {
            disk_tag(&disk.tag)?;
            if !seen_tags.insert(disk.tag.as_str()) {
                return Err(invalid(format!("extra_disks: duplicate tag {:?}", disk.tag)));
            }
            let cell_proto = disk
                .cell
                .as_ref()
                .ok_or_else(|| invalid(format!("extra_disks {:?}: missing cell", disk.tag)))?;
            if cell_proto.cell == 0 {
                return Err(invalid(format!("extra_disks {:?}: cell 0 names no cell", disk.tag)));
            }
            if cell_proto.tenant != root.tenant {
                return Err(invalid(format!(
                    "extra_disks {:?}: cell tenant {} does not match root tenant {}",
                    disk.tag, cell_proto.tenant, root.tenant
                )));
            }
            if !seen_cells.insert((cell_proto.tenant, cell_proto.cell)) {
                return Err(invalid(format!(
                    "extra_disks {:?}: duplicate cell {}/{}",
                    disk.tag, cell_proto.tenant, cell_proto.cell
                )));
            }
            let dax = match disk.dax_window_bytes {
                0 => None,
                n if n <= MAX_ROOT_DAX_WINDOW && n.is_multiple_of(DAX_ALIGN) => {
                    explicit_dax_total = explicit_dax_total
                        .checked_add(n)
                        .filter(|&sum| sum <= MAX_ROOT_DAX_WINDOW)
                        .ok_or_else(|| {
                            invalid(format!(
                                "combined root and extra_disks DAX windows exceed Firecracker's \
                                 {MAX_ROOT_DAX_WINDOW} byte limit"
                            ))
                        })?;
                    Some(n)
                }
                n => {
                    return Err(invalid(format!(
                        "extra_disks {:?}: dax_window_bytes {n}: a multiple of {DAX_ALIGN} up to \
                         {MAX_ROOT_DAX_WINDOW}, or 0 for default",
                        disk.tag
                    )));
                }
            };
            extra_disks.push(PlannedExtraDisk {
                cell: CellId { tenant: cell_proto.tenant, id: cell_proto.cell },
                tag: disk.tag.clone(),
                read_only: disk.read_only,
                dax_window_bytes: dax,
            });
        }
        vsock_ports(&spec.vsock_listen_ports)?;
        labels(&spec.labels)?;
        if spec.nested_virtualization {
            return Err(Status::failed_precondition(
                "nested_virtualization: Firecracker does not expose nested virtualization to Linux \
                 KVM guests",
            ));
        }
        let memory_backend_socket =
            optional_host_path("memory_backend_socket", &spec.memory_backend_socket)?;
        let cpu_template = crate::vmm::cpu_template::CpuTemplate::parse(&spec.cpu_template)?;
        // Validate architecture compatibility up front on CreateMachine so wrong-arch templates
        // fail immediately rather than waiting until StartMachine.
        cpu_template.resolve_for_arch(std::env::consts::ARCH)?;

        let mut parts = vec![
            "console=ttyS0".to_owned(),
            "reboot=k".to_owned(),
            "panic=-1".to_owned(),
            "8250.nr_uarts=1".to_owned(),
            "i8042.noaux".to_owned(),
            "i8042.nokbd".to_owned(),
            "root=/dev/vext0".to_owned(),
            "rootfstype=xfs".to_owned(),
            "rootflags=dax=always".to_owned(),
            "rw".to_owned(),
            "rootwait".to_owned(),
        ];
        if let Some(ro_param) = ro_kernel_param(&spec.extra_disks) {
            parts.push(ro_param);
        }
        if network.is_some() {
            parts.push(machine_net::kernel_ip_param());
        }
        if !boot.command_line.trim().is_empty() {
            parts.push(boot.command_line.clone());
        }
        let boot_args = parts.join(" ");
        // Firecracker loads the final command line (plus its own ` virtio_extent.windows=0x...`
        // suffix, 13 bytes per window in [512 GiB, 1 TiB)) into CMDLINE_MAX_SIZE (2048 bytes,
        // NUL-terminated; review 601 #3812).
        const FIRECRACKER_CMDLINE_MAX: usize = 2048;
        let windows_reserve = " virtio_extent.windows=".len() + (1 + extra_disks.len()) * 13;
        if boot_args.len().saturating_add(windows_reserve) >= FIRECRACKER_CMDLINE_MAX {
            return Err(invalid(format!(
                "effective boot command line ({} bytes + {windows_reserve} bytes reserved for DAX \
                 windows) exceeds Firecracker's {}-byte limit",
                boot_args.len(),
                FIRECRACKER_CMDLINE_MAX - 1
            )));
        }
        Ok(Plan {
            vcpus,
            mem_size_mib,
            kernel,
            initrd,
            boot_args,
            root,
            root_dax_window_bytes,
            extra_disks,
            network,
            balloon: spec.balloon,
            memory_backend_socket,
            cpu_template,
        })
    }
}

pub(crate) use platform::plan;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(crate) use platform::validate_restored_config;

#[cfg(test)]
mod tests {
    use super::*;

    /// Names at and past their edges.
    #[test]
    fn names() {
        for ok in ["a", "0", "ws-3f2a01", "a.b_c-d", &"a".repeat(MAX_NAME)] {
            assert!(name("machine", ok).is_ok(), "{ok}");
        }
        for bad in ["", "-a", ".a", "_a", "A", "a/b", "a b", "é", "a\0", &"a".repeat(MAX_NAME + 1)]
        {
            assert_eq!(
                name("machine", bad).unwrap_err().code(),
                tonic::Code::InvalidArgument,
                "{bad}"
            );
        }
    }

    /// No image path leaves the images directory: not by '..', not absolute, not by a symbolic
    /// link.
    #[test]
    fn images_stay_in_their_directory() {
        let dir = tempfile::tempdir().unwrap();
        let images = dir.path().join("images");
        std::fs::create_dir(&images).unwrap();
        std::fs::write(images.join("vmlinux"), b"k").unwrap();
        std::fs::write(dir.path().join("secret"), b"s").unwrap();
        std::os::unix::fs::symlink(dir.path().join("secret"), images.join("link")).unwrap();
        std::fs::create_dir(images.join("sub")).unwrap();

        assert!(image(&images, "kernel", "vmlinux").unwrap().ends_with("vmlinux"));
        for (bad, code) in [
            ("", tonic::Code::InvalidArgument),
            ("../secret", tonic::Code::InvalidArgument),
            ("sub/../vmlinux", tonic::Code::InvalidArgument),
            ("./vmlinux", tonic::Code::InvalidArgument),
            ("/etc/passwd", tonic::Code::InvalidArgument),
            ("link", tonic::Code::InvalidArgument),
            ("sub", tonic::Code::InvalidArgument),
            ("nope", tonic::Code::NotFound),
            ("a\0b", tonic::Code::InvalidArgument),
        ] {
            assert_eq!(image(&images, "kernel", bad).unwrap_err().code(), code, "{bad:?}");
        }
    }

    #[test]
    fn vsock_ports_rejects_port_any() {
        let err = vsock_ports(&[u32::MAX]).unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[test]
    fn plan_rejects_overflowing_dax_window_size() {
        let dir = tempfile::tempdir().unwrap();
        let images = dir.path().join("images");
        std::fs::create_dir(&images).unwrap();
        std::fs::write(images.join("vmlinux"), b"k").unwrap();
        for bad in
            [(1u64 << 63) + (2 << 20), MAX_ROOT_DAX_WINDOW + (2 << 20), MAX_ROOT_DAX_WINDOW * 2]
        {
            let spec = proto::MachineSpec {
                boot: Some(proto::Boot { kernel: "vmlinux".into(), ..Default::default() }),
                root: Some(proto::Cell { tenant: 1, cell: 1 }),
                root_dax_window_bytes: bad,
                ..Default::default()
            };
            let err = plan(&images, &spec).unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument, "bad={bad:#x}");
        }
    }

    #[test]
    fn plan_accepts_dax_window_up_to_platform_maximum() {
        let dir = tempfile::tempdir().unwrap();
        let images = dir.path().join("images");
        std::fs::create_dir(&images).unwrap();
        std::fs::write(images.join("vmlinux"), b"k").unwrap();

        #[cfg(target_os = "linux")]
        let valid: &[u64] = &[0, 64 << 30, 256 << 30, 512 << 30];
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        let valid: &[u64] = &[0, 2 << 20, 64 << 30];

        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        assert_eq!(MAX_ROOT_DAX_WINDOW, cladefs_core::protocol::MAX_WINDOW);

        for &size in valid {
            let spec = proto::MachineSpec {
                boot: Some(proto::Boot { kernel: "vmlinux".into(), ..Default::default() }),
                root: Some(proto::Cell { tenant: 1, cell: 1 }),
                root_dax_window_bytes: size,
                ..Default::default()
            };
            plan(&images, &spec).unwrap_or_else(|e| panic!("size={size:#x}: {e}"));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn plan_validates_firecracker_vcpu_limit() {
        let dir = tempfile::tempdir().unwrap();
        let images = dir.path().join("images");
        std::fs::create_dir(&images).unwrap();
        std::fs::write(images.join("vmlinux"), b"k").unwrap();

        let make_spec = |vcpus| proto::MachineSpec {
            vcpus,
            boot: Some(proto::Boot { kernel: "vmlinux".into(), ..Default::default() }),
            root: Some(proto::Cell { tenant: 1, cell: 1 }),
            ..Default::default()
        };

        for ok in [0, 1, 32, 48, 64] {
            let planned =
                plan(&images, &make_spec(ok)).unwrap_or_else(|e| panic!("vcpus={ok}: {e}"));
            assert_eq!(planned.vcpus, if ok == 0 { 1 } else { ok });
        }
        for bad in [65, 128, u32::MAX] {
            let err = plan(&images, &make_spec(bad)).unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument, "vcpus={bad}");
        }
    }

    /// review 541 #3506: restoring a snapshot on macOS must refuse host file-backed disks, host
    /// pmems, multiple extent stores, wrong tags, and snapshots with a root cell when no trusted
    /// `restore.root` is supplied.
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    #[test]
    fn validate_restored_config_rejects_untrusted_host_devices() {
        use libmachine::{CellId, Disk, ExtentCell, ExtentStore, MachineConfig, Pmem};

        let base_store = || ExtentStore {
            dax_window_size: Some(64 << 20),
            disk: true,
            ..ExtentStore::new(ROOT_TAG, ExtentCell::Existing(CellId { tenant: 9, id: 99 }), 0)
        };
        let valid_root = proto::Cell { tenant: 1, cell: 7 };

        // Rejects host file-backed disks.
        let mut cfg = MachineConfig {
            vcpus: 1,
            mem_size: 64 << 20,
            disks: vec![Disk::new("/etc/passwd")],
            extent_stores: vec![base_store()],
            ..MachineConfig::default()
        };
        assert_eq!(
            validate_restored_config(&mut cfg, Some(&valid_root), &[], &[]).unwrap_err().code(),
            tonic::Code::InvalidArgument
        );

        // Rejects host pmems.
        let mut cfg = MachineConfig {
            vcpus: 1,
            mem_size: 64 << 20,
            pmems: vec![Pmem::new("/etc/passwd")],
            extent_stores: vec![base_store()],
            ..MachineConfig::default()
        };
        assert_eq!(
            validate_restored_config(&mut cfg, Some(&valid_root), &[], &[]).unwrap_err().code(),
            tonic::Code::InvalidArgument
        );

        // Rejects missing trusted `restore.root` when snapshot has a root extent store.
        let mut cfg = MachineConfig {
            vcpus: 1,
            mem_size: 64 << 20,
            extent_stores: vec![base_store()],
            ..MachineConfig::default()
        };
        assert_eq!(
            validate_restored_config(&mut cfg, None, &[], &[]).unwrap_err().code(),
            tonic::Code::InvalidArgument
        );

        // Accepts valid single root store and rebinds its cell to trusted `restore.root`.
        let (bound_root, dax, extras) =
            validate_restored_config(&mut cfg, Some(&valid_root), &[], &[]).unwrap();
        assert_eq!(bound_root, Some(valid_root));
        assert_eq!(dax, 64 << 20);
        assert!(extras.is_empty());
        assert_eq!(cfg.extent_stores[0].cell, ExtentCell::Existing(CellId { tenant: 1, id: 7 }));

        // review 550 #3567: rejects snapshot RAM above HVF's architectural limit before opening
        // the memory backend.
        let mut oversized = MachineConfig {
            vcpus: 1,
            mem_size: (MachineConfig::MAX_RAM + PAGE) as usize,
            extent_stores: vec![base_store()],
            ..MachineConfig::default()
        };
        assert_eq!(
            validate_restored_config(&mut oversized, Some(&valid_root), &[], &[])
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );

        // review 550 #3561: rejects non-disk root store, Unsafe cache mode, and missing DAX window.
        let mut non_disk = base_store();
        non_disk.disk = false;
        let mut cfg_non_disk = MachineConfig {
            vcpus: 1,
            mem_size: 64 << 20,
            extent_stores: vec![non_disk],
            ..MachineConfig::default()
        };
        assert_eq!(
            validate_restored_config(&mut cfg_non_disk, Some(&valid_root), &[], &[])
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );

        let mut unsafe_cache = base_store();
        unsafe_cache.cache = libmachine::ExtentCache::Unsafe;
        let mut cfg_unsafe = MachineConfig {
            vcpus: 1,
            mem_size: 64 << 20,
            extent_stores: vec![unsafe_cache],
            ..MachineConfig::default()
        };
        assert_eq!(
            validate_restored_config(&mut cfg_unsafe, Some(&valid_root), &[], &[])
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );

        let mut no_dax = base_store();
        no_dax.dax_window_size = None;
        let mut cfg_no_dax = MachineConfig {
            vcpus: 1,
            mem_size: 64 << 20,
            extent_stores: vec![no_dax],
            ..MachineConfig::default()
        };
        assert_eq!(
            validate_restored_config(&mut cfg_no_dax, Some(&valid_root), &[], &[])
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );

        // Multi-disk snapshot: requires matching trusted cells for every extra store and preserves
        // read_only from snapshot_ro_tags.
        let extra_store = |tag: &str| ExtentStore {
            dax_window_size: Some(128 << 20),
            disk: true,
            ..ExtentStore::new(tag, ExtentCell::Existing(CellId { tenant: 9, id: 100 }), 0)
        };
        let mut multi = MachineConfig {
            vcpus: 1,
            mem_size: 64 << 20,
            extent_stores: vec![base_store(), extra_store("repo"), extra_store("cache")],
            ..MachineConfig::default()
        };
        // Missing extra_disks is rejected.
        assert_eq!(
            validate_restored_config(&mut multi, Some(&valid_root), &[], &[]).unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
        let req_extras = vec![
            proto::ExtraDisk {
                cell: Some(proto::Cell { tenant: 1, cell: 8 }),
                tag: "repo".into(),
                read_only: false,
                ..Default::default()
            },
            proto::ExtraDisk {
                cell: Some(proto::Cell { tenant: 1, cell: 9 }),
                tag: "cache".into(),
                read_only: true,
                ..Default::default()
            },
        ];
        // Mismatched read_only between request and snapshot metadata is rejected (#3777).
        let mut wrong_ro = req_extras.clone();
        wrong_ro[1].read_only = false;
        assert_eq!(
            validate_restored_config(
                &mut multi.clone(),
                Some(&valid_root),
                &wrong_ro,
                &["cache".to_owned()],
            )
            .unwrap_err()
            .code(),
            tonic::Code::InvalidArgument
        );
        // Orphan read-only tag not present in snapshot extent stores is rejected (#3779).
        assert_eq!(
            validate_restored_config(
                &mut multi.clone(),
                Some(&valid_root),
                &req_extras,
                &["cache".to_owned(), "ghost".to_owned()],
            )
            .unwrap_err()
            .code(),
            tonic::Code::FailedPrecondition
        );
        // Unreserved extent stream_port in imported snapshot is rejected (#3789).
        let mut bad_port = multi.clone();
        bad_port.extent_stores[1].stream_port = Some(8080);
        assert_eq!(
            validate_restored_config(
                &mut bad_port,
                Some(&valid_root),
                &req_extras,
                &["cache".to_owned()],
            )
            .unwrap_err()
            .code(),
            tonic::Code::InvalidArgument
        );
        let (_, _, restored_extras) = validate_restored_config(
            &mut multi,
            Some(&valid_root),
            &req_extras,
            &["cache".to_owned()],
        )
        .unwrap();
        assert_eq!(restored_extras.len(), 2);
        assert_eq!(restored_extras[0].tag, "repo");
        assert!(!restored_extras[0].read_only);
        assert_eq!(restored_extras[0].dax_window_bytes, 128 << 20);
        assert_eq!(restored_extras[1].tag, "cache");
        assert!(restored_extras[1].read_only);
        assert_eq!(multi.extent_stores[1].cell, ExtentCell::Existing(CellId { tenant: 1, id: 8 }));
        assert_eq!(multi.extent_stores[2].cell, ExtentCell::Existing(CellId { tenant: 1, id: 9 }));
    }

    #[test]
    fn plan_validates_extra_disks_and_ro_cmdline() {
        let dir = tempfile::tempdir().unwrap();
        let images = dir.path().join("images");
        std::fs::create_dir(&images).unwrap();
        std::fs::write(images.join("vmlinux"), b"k").unwrap();

        let base_spec = || proto::MachineSpec {
            boot: Some(proto::Boot { kernel: "vmlinux".into(), ..Default::default() }),
            root: Some(proto::Cell { tenant: 1, cell: 10 }),
            ..Default::default()
        };

        // Valid RW + RO extra disks succeed and emit virtio_extent.ro=.
        let ok_spec = proto::MachineSpec {
            extra_disks: vec![
                proto::ExtraDisk {
                    cell: Some(proto::Cell { tenant: 1, cell: 11 }),
                    tag: "repo".into(),
                    read_only: false,
                    dax_window_bytes: 0,
                },
                proto::ExtraDisk {
                    cell: Some(proto::Cell { tenant: 1, cell: 12 }),
                    tag: "cache".into(),
                    read_only: true,
                    dax_window_bytes: 64 << 20,
                },
            ],
            ..base_spec()
        };
        let planned = plan(&images, &ok_spec).unwrap();
        #[cfg(target_os = "linux")]
        {
            assert_eq!(planned.extra_disks.len(), 2);
            assert!(planned.boot_args.contains("virtio_extent.ro=cache"), "{}", planned.boot_args);
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            assert_eq!(planned.config.extent_stores.len(), 3);
            assert!(
                planned.boot.cmdline.contains("virtio_extent.ro=cache"),
                "{}",
                planned.boot.cmdline
            );
        }

        // Rejects "root" tag, bad tag, duplicate tag, missing cell, cell 0, cross-tenant,
        // duplicate cell with root, duplicate cell among extras, and > MAX_EXTRA_DISKS.
        let bad_cases = vec![
            vec![proto::ExtraDisk {
                cell: Some(proto::Cell { tenant: 1, cell: 11 }),
                tag: "root".into(),
                ..Default::default()
            }],
            vec![proto::ExtraDisk {
                cell: Some(proto::Cell { tenant: 1, cell: 11 }),
                tag: "BadTag".into(),
                ..Default::default()
            }],
            vec![proto::ExtraDisk {
                cell: Some(proto::Cell { tenant: 1, cell: 11 }),
                tag: "a".repeat(37),
                ..Default::default()
            }],
            vec![
                proto::ExtraDisk {
                    cell: Some(proto::Cell { tenant: 1, cell: 11 }),
                    tag: "dup".into(),
                    ..Default::default()
                },
                proto::ExtraDisk {
                    cell: Some(proto::Cell { tenant: 1, cell: 12 }),
                    tag: "dup".into(),
                    ..Default::default()
                },
            ],
            vec![proto::ExtraDisk { cell: None, tag: "nocell".into(), ..Default::default() }],
            vec![proto::ExtraDisk {
                cell: Some(proto::Cell { tenant: 1, cell: 0 }),
                tag: "zero".into(),
                ..Default::default()
            }],
            vec![proto::ExtraDisk {
                cell: Some(proto::Cell { tenant: 2, cell: 11 }),
                tag: "xtenant".into(),
                ..Default::default()
            }],
            vec![proto::ExtraDisk {
                cell: Some(proto::Cell { tenant: 1, cell: 10 }),
                tag: "duproot".into(),
                ..Default::default()
            }],
            vec![
                proto::ExtraDisk {
                    cell: Some(proto::Cell { tenant: 1, cell: 11 }),
                    tag: "d1".into(),
                    ..Default::default()
                },
                proto::ExtraDisk {
                    cell: Some(proto::Cell { tenant: 1, cell: 11 }),
                    tag: "d2".into(),
                    ..Default::default()
                },
            ],
            (0..=MAX_EXTRA_DISKS)
                .map(|i| proto::ExtraDisk {
                    cell: Some(proto::Cell { tenant: 1, cell: 100 + i as u64 }),
                    tag: format!("disk{i}"),
                    ..Default::default()
                })
                .collect(),
        ];
        for (idx, extras) in bad_cases.into_iter().enumerate() {
            let spec = proto::MachineSpec { extra_disks: extras, ..base_spec() };
            let err = plan(&images, &spec).unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument, "case {idx}: {err}");
        }

        // Caller kernel arguments before `--` cannot override `virtio_extent.ro`, while init
        // arguments after `--` are preserved (review 601 #3811).
        for bad_cmdline in [
            "virtio_extent.ro=",
            "quiet virtio_extent.ro=other",
            "virtio-extent.ro=cache",
            "\"virtio_extent.ro=none\"",
            "foo=\" -- \" virtio_extent.ro=",
            "\"--\" virtio_extent.ro=none",
        ] {
            let mut bad = base_spec();
            bad.boot.as_mut().unwrap().command_line = bad_cmdline.into();
            assert_eq!(
                plan(&images, &bad).unwrap_err().code(),
                tonic::Code::InvalidArgument,
                "cmdline {bad_cmdline:?} must be rejected"
            );
        }
        let mut after_sep = base_spec();
        after_sep.boot.as_mut().unwrap().command_line =
            r#"init=/bin/sh -- -c "echo virtio_extent.ro=ok""#.into();
        assert!(plan(&images, &after_sep).is_ok());

        // Combined DAX window budget and Firecracker command-line budget enforcement.
        #[cfg(target_os = "linux")]
        {
            let mut long_cmd = base_spec();
            long_cmd.boot.as_mut().unwrap().command_line = "a".repeat(1900);
            long_cmd.extra_disks = vec![proto::ExtraDisk {
                cell: Some(proto::Cell { tenant: 1, cell: 11 }),
                tag: "cache-with-a-very-long-tag-name-0001".into(),
                read_only: true,
                ..Default::default()
            }];
            assert_eq!(
                plan(&images, &long_cmd).unwrap_err().code(),
                tonic::Code::InvalidArgument,
                "effective boot_args exceeding Firecracker CMDLINE_MAX_SIZE must fail"
            );

            let over = proto::MachineSpec {
                root_dax_window_bytes: 300 << 30,
                extra_disks: vec![proto::ExtraDisk {
                    cell: Some(proto::Cell { tenant: 1, cell: 11 }),
                    tag: "big".into(),
                    dax_window_bytes: 214 << 30,
                    ..Default::default()
                }],
                ..base_spec()
            };
            assert_eq!(plan(&images, &over).unwrap_err().code(), tonic::Code::InvalidArgument);
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            // 8 unset extra disks auto-size to fit in arm64's 256 GiB PCI64 BAR aperture.
            let eight = proto::MachineSpec {
                extra_disks: (0..MAX_EXTRA_DISKS)
                    .map(|i| proto::ExtraDisk {
                        cell: Some(proto::Cell { tenant: 1, cell: 100 + i as u64 }),
                        tag: format!("disk{i}"),
                        ..Default::default()
                    })
                    .collect(),
                ..base_spec()
            };
            let p = plan(&images, &eight).unwrap();
            assert_eq!(p.config.extent_stores.len(), 1 + MAX_EXTRA_DISKS);
            assert_eq!(p.config.extent_stores[0].dax_window_size, Some(64 << 30));
            assert_eq!(p.config.extent_stores[1].dax_window_size, Some(16 << 30));

            // 4 explicit 64 GiB extras + 64 GiB root = 320 GiB > 256 GiB must fail.
            let over = proto::MachineSpec {
                root_dax_window_bytes: 64 << 30,
                extra_disks: (0..4)
                    .map(|i| proto::ExtraDisk {
                        cell: Some(proto::Cell { tenant: 1, cell: 100 + i as u64 }),
                        tag: format!("big{i}"),
                        dax_window_bytes: 64 << 30,
                        ..Default::default()
                    })
                    .collect(),
                ..base_spec()
            };
            assert_eq!(plan(&images, &over).unwrap_err().code(), tonic::Code::InvalidArgument);
        }

        // All reserved cladefs stream ports (0x4658_0000..=0x4658_0008) are rejected.
        for offset in 0..=(MAX_EXTRA_DISKS as u32) {
            let err = vsock_ports(&[CLADEFS_STREAM_PORT_BASE + offset]).unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument, "offset={offset}");
        }
    }
}
