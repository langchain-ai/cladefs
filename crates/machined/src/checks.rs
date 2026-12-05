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
/// Guest RAM unless a spec says otherwise.
const DEFAULT_MEMORY: u64 = 256 << 20;
/// The guest's page size, which RAM is a multiple of.
const PAGE: u64 = 4096;
/// Firecracker's vsock stream port for the root extent-store device (`0x4658_0000`, "FX\0\0").
#[cfg(target_os = "linux")]
pub(crate) const CLADEFS_STREAM_PORT: u32 = 0x4658_0000;
/// Firecracker's maximum KVM vCPU count (`MAX_SUPPORTED_KVM_VCPUS`).
#[cfg(target_os = "linux")]
const MAX_FIRECRACKER_VCPUS: u32 = 32;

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
    #[cfg(target_os = "linux")]
    if ports.contains(&CLADEFS_STREAM_PORT) {
        return Err(invalid(format!(
            "vsock_listen_ports: port {CLADEFS_STREAM_PORT} is reserved for cladefs extent streams"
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

    /// Validates a [`MachineConfig`] imported from a snapshot on macOS before opening any host
    /// devices (review 541 #3506): refuses raw host block disks and host pmems, enforces machined's
    /// single-root-cell topology and DAX/vCPU/memory limits, and requires `restore_root` to come
    /// from the trusted `RestoreMachineRequest` whenever the snapshot has a root extent store.
    pub(crate) fn validate_restored_config(
        config: &mut MachineConfig,
        restore_root: Option<&proto::Cell>,
    ) -> Result<(Option<proto::Cell>, u64), Status> {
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
        if config.extent_stores.len() > 1 {
            return Err(invalid(format!(
                "snapshot contains {} extent store devices: machined authorizes at most one root \
                 cell",
                config.extent_stores.len()
            )));
        }
        let Some(store) = config.extent_stores.first_mut() else {
            if restore_root.is_some() {
                return Err(Status::failed_precondition(
                    "the snapshot has no root extent store device",
                ));
            }
            return Ok((None, 0));
        };
        if store.tag != ROOT_TAG {
            return Err(invalid(format!(
                "snapshot extent store tag {:?}: expected {:?}",
                store.tag, ROOT_TAG
            )));
        }
        // Cold boot only authorizes managed `disk=true` root devices with `Writeback` sync
        // durability; reject snapshot-selected overrides that weaken sync durability or switch
        // device mode (review 550 #3561).
        if !store.disk {
            return Err(invalid(
                "snapshot root extent store must be a managed disk device (disk=true)",
            ));
        }
        if store.cache != ExtentCache::Writeback {
            return Err(invalid(format!(
                "snapshot root extent store cache {:?}: machined requires Writeback",
                store.cache
            )));
        }
        let root_dax_window_bytes = match store.dax_window_size {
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
                return Err(invalid(
                    "snapshot managed root disk extent store must specify a DAX window",
                ));
            }
            Some(w) => {
                return Err(invalid(format!(
                    "snapshot root DAX window {w}: must be a non-zero multiple of {DAX_ALIGN} and \
                     at most {MAX_ROOT_DAX_WINDOW} whose BAR fits in {} bytes",
                    ExtentStore::MAX_DAX_WINDOW_SIZE
                )));
            }
        };
        if let Some(priv_max) = store.dax_private_max_bytes
            && (priv_max == 0 || !priv_max.is_multiple_of(PAGE) || priv_max > root_dax_window_bytes)
        {
            return Err(invalid(format!(
                "snapshot root dax_private_max_bytes {priv_max}: must be a non-zero multiple of \
                 {PAGE} and at most {root_dax_window_bytes}"
            )));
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
        store.cell = ExtentCell::Existing(CellId { tenant: root.tenant, id: root.cell });
        Ok((Some(*root), root_dax_window_bytes))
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
        let kernel = image(images, "kernel", &boot.kernel)?;
        let initrd = match boot.initramfs.as_str() {
            "" => None,
            initramfs => Some(image(images, "initramfs", initramfs)?),
        };
        let network = spec.network.as_ref().map(network).transpose()?;
        let root = root(spec)?;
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
        Ok(Plan {
            config: MachineConfig {
                mem_size,
                vcpus,
                network,
                serial_capture_limit: 0,
                extent_stores: vec![root],
                balloon: spec.balloon,
                nested_virtualization: spec.nested_virtualization,
                ..MachineConfig::default()
            },
            boot: LinuxBoot {
                kernel,
                initrd,
                cmdline: format!(
                    "root=/dev/vext0 rootfstype=xfs rootflags=dax=always rw rootwait {}",
                    boot.command_line
                ),
            },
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

    fn root(spec: &proto::MachineSpec) -> Result<ExtentStore, Status> {
        let root = spec.root.as_ref().ok_or_else(|| {
            invalid("a machine boots from a cell: its spec names its root (CreateCell, ImportImage or ForkCell of the Cladefsd service make one)")
        })?;
        if root.cell == 0 {
            return Err(invalid("root: cell 0 names no cell"));
        }
        let dax_window_size = match spec.root_dax_window_bytes {
            0 => Some(DEFAULT_ROOT_DAX_WINDOW),
            n if n <= MAX_ROOT_DAX_WINDOW
                && n.is_multiple_of(DAX_ALIGN)
                && n.checked_next_power_of_two()
                    .is_some_and(|bar| bar <= ExtentStore::MAX_DAX_WINDOW_SIZE) =>
            {
                Some(n)
            }
            n => {
                return Err(invalid(format!(
                    "root_dax_window_bytes {n}: a multiple of {DAX_ALIGN} up to \
                     {MAX_ROOT_DAX_WINDOW} whose BAR fits in {} bytes, or 0 for default",
                    ExtentStore::MAX_DAX_WINDOW_SIZE
                )));
            }
        };
        let cell = ExtentCell::Existing(CellId { tenant: root.tenant, id: root.cell });
        Ok(ExtentStore { dax_window_size, disk: true, ..ExtentStore::new(ROOT_TAG, cell, 0) })
    }
}

// ---------------------------------------------------------------------------
// Linux Firecracker Plan
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use libcladefs::CellId;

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
        if network.is_some() {
            parts.push(machine_net::kernel_ip_param());
        }
        if !boot.command_line.trim().is_empty() {
            parts.push(boot.command_line.clone());
        }
        Ok(Plan {
            vcpus,
            mem_size_mib,
            kernel,
            initrd,
            boot_args: parts.join(" "),
            root,
            root_dax_window_bytes,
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
            validate_restored_config(&mut cfg, Some(&valid_root)).unwrap_err().code(),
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
            validate_restored_config(&mut cfg, Some(&valid_root)).unwrap_err().code(),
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
            validate_restored_config(&mut cfg, None).unwrap_err().code(),
            tonic::Code::InvalidArgument
        );

        // Accepts valid single root store and rebinds its cell to trusted `restore.root`.
        let (bound_root, dax) = validate_restored_config(&mut cfg, Some(&valid_root)).unwrap();
        assert_eq!(bound_root, Some(valid_root));
        assert_eq!(dax, 64 << 20);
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
            validate_restored_config(&mut oversized, Some(&valid_root)).unwrap_err().code(),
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
            validate_restored_config(&mut cfg_non_disk, Some(&valid_root)).unwrap_err().code(),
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
            validate_restored_config(&mut cfg_unsafe, Some(&valid_root)).unwrap_err().code(),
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
            validate_restored_config(&mut cfg_no_dax, Some(&valid_root)).unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
    }
}
