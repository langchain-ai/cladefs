// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Restore a verified snapshot and validate the loaded VM before resuming.

use std::io::Write;
use std::path::PathBuf;

use serde_json::{Value, json};
use tonic::Status;

use super::fc_process::{initial_put, wait_for_socket};
use super::fc_resources::VmCleanup;
use super::fc_snapshot::{
    SnapshotExtraDisk, SnapshotMeta, copy_and_sha256_bounded, read_snapshot_meta,
};
use super::{
    API_TIMEOUT, AttachedExtraDisk, CLADEFS_VSOCK_PORT, DAX_ALIGN, MAX_SNAPSHOT_STATE_BYTES,
    SNAPSHOT_TIMEOUT, SOCKET_WAIT, Vm, extra_fc_id, or_cancelled, valid_fc_id,
};
use crate::vmm::cpu_template::{self, HostCpu};
use crate::vmm::{RestoreSpec, StartContext, fc_http, jail, kvm_mmu};
use crate::{checks, proto};

impl Vm {
    /// Restores a Firecracker VM from a snapshot (`PUT /snapshot/load`), returning
    /// `(Vm, restored_spec)`.
    pub(crate) async fn restore(
        mut ctx: StartContext,
        restore: RestoreSpec,
        console: impl Write + Send + 'static,
    ) -> Result<(Self, proto::MachineSpec), Status> {
        // Linux Firecracker snapshots with backend-served pmem DAX require a ServeMemory
        // `Mappings` socket; flat `memory_path` files cannot be loaded by Firecracker.
        if !restore.memory_path.is_empty() {
            return Err(Status::unimplemented(
                "Linux Firecracker snapshots with backend-served pmem DAX require \
                 memory_backend_socket (ServeMemory); flat memory_path split files are not \
                 supported",
            ));
        }
        if restore.memory_backend_socket.is_empty() {
            return Err(Status::invalid_argument(
                "RestoreMachine on Linux requires memory_backend_socket",
            ));
        }

        let snapshot_path = PathBuf::from(&restore.snapshot_path);
        let has_network = restore.network.is_some();
        let mut cleanup = VmCleanup::create(&ctx, has_network)?;
        let api_sock = cleanup.jail.host_api_sock();
        let fc_log = cleanup.jail.host_fc_log();
        let jail_run_dir = cleanup.jail.host_run_dir();
        let verified_snap = cleanup.jail.host_snap_load_path();
        // Stream the snapshot into the jail's read-only `/boot/snap` while computing its SHA-256
        // digest and verifying the metadata sidecar (with O_NOFOLLOW | O_NONBLOCK + regular-file +
        // byte-limit checks) BEFORE spawning Firecracker. Passing `/boot/snap` to Firecracker
        // guarantees it loads the exact bytes hashed, eliminating any pathname swap TOCTOU.
        let verify_src = snapshot_path.clone();
        let verify_dst = verified_snap.clone();
        let meta = match tokio::task::spawn_blocking(move || -> Result<SnapshotMeta, Status> {
            let actual_sha256 =
                copy_and_sha256_bounded(&verify_src, &verify_dst, MAX_SNAPSHOT_STATE_BYTES)?;
            let meta = match read_snapshot_meta(&verify_src) {
                Ok(m) => m,
                Err(err) => {
                    // Cleanup only. The path may already be gone.
                    let _ = std::fs::remove_file(&verify_dst);
                    return Err(err);
                }
            };
            if actual_sha256 != meta.state_sha256 {
                // Cleanup only. The path may already be gone.
                let _ = std::fs::remove_file(&verify_dst);
                return Err(Status::failed_precondition(format!(
                    "snapshot file {} digest does not match its metadata sidecar (mismatched or \
                     modified snapshot)",
                    verify_src.display()
                )));
            }
            Ok(meta)
        })
        .await
        {
            Ok(Ok(meta)) => meta,
            Ok(Err(err)) => {
                return cleanup.fail(err).await;
            }
            Err(e) => {
                return cleanup
                    .fail(Status::internal(format!("verifying snapshot metadata task failed: {e}")))
                    .await;
            }
        };

        if let Err(err) = cleanup.jail.finalize_snap_load_permissions() {
            return cleanup.fail(err).await;
        }

        let host_cpu_res = if kvm_mmu::Exposure::snapshot_nested(meta.kvm) {
            HostCpu::probe_nested()
        } else if cpu_template::is_template_snapshot(
            &meta.cpu_fingerprint,
            meta.cpu_template.as_deref(),
        ) {
            HostCpu::probe_with_kvm()
        } else {
            HostCpu::probe_cpuinfo_only()
        };
        let host_cpu = match host_cpu_res {
            Ok(h) => h,
            Err(err) => {
                return cleanup.fail(err).await;
            }
        };
        let restored_cpu_template = match cpu_template::validate_restore(
            &host_cpu,
            &meta.cpu_fingerprint,
            meta.cpu_template.as_deref(),
        ) {
            Ok(tpl) => tpl,
            Err(err) => {
                return cleanup.fail(err).await;
            }
        };
        // Before Firecracker registers the windows' memslots, which can cost here (board 17371).
        let recorded_kvm = meta.kvm;
        if let Err(err) = kvm_mmu::host().check_snapshot(recorded_kvm) {
            return cleanup.fail(err).await;
        }
        if meta.has_network != has_network {
            return cleanup
                .fail(Status::invalid_argument(if meta.has_network {
                    "snapshot has a network interface; RestoreMachine must supply a network policy"
                } else {
                    "snapshot has no network interface; RestoreMachine must omit network"
                }))
                .await;
        }

        // Require explicit caller-authorized `root` on multi-disk snapshots (legacy root-only
        // snapshots keep backward-compatible implicit root from metadata; review 601 #3808).
        let root_cell = match &restore.root {
            Some(c) => libcladefs::CellId { tenant: c.tenant, id: c.cell },
            None if meta.extra_disks.is_empty() => {
                libcladefs::CellId { tenant: meta.root_tenant, id: meta.root_cell }
            }
            None => {
                return cleanup
                    .fail(Status::invalid_argument(
                        "RestoreMachine must specify root when restoring a multi-disk snapshot",
                    ))
                    .await;
            }
        };

        let (resolved_extras, req_extra_dax) =
            match resolve_restore_extra_disks(root_cell, &meta.extra_disks, &restore.extra_disks) {
                Ok(res) => res,
                Err(err) => {
                    return cleanup.fail(err).await;
                }
            };

        let net_cfg = match restore.network.as_ref().map(checks::network).transpose() {
            Ok(cfg) => cfg,
            Err(err) => {
                return cleanup.fail(err).await;
            }
        };
        let mem_sock = PathBuf::from(&restore.memory_backend_socket);

        if let Err(err) = cleanup.jail.stage_binary(&ctx.helper) {
            return cleanup.fail(err).await;
        }
        match cleanup.jail.stage_caller_mem_socket(&mem_sock) {
            Ok(grant) => cleanup.caller_mem_grant = Some(grant),
            Err(err) => {
                return cleanup.fail(err).await;
            }
        }

        // Scope the restored VM's cladefsd socket exclusively to its authorized cells (root +
        // extra_disks, preserving read_only enforcement from snapshot metadata).
        if let Err(e) = cleanup
            .serve(&mut ctx, root_cell, resolved_extras.iter(), &restore.vsock_listen_ports)
            .await
        {
            return cleanup.fail(e).await;
        }

        let (mut cleanup, mut child) =
            cleanup.launch(&ctx, net_cfg, "restore of ", console).await?;
        let pid = child.as_ref().id();
        let tap_name = cleanup.network.as_ref().map(|net| net.tap_name().to_owned());
        let load = async {
            let api = wait_for_socket(&api_sock, child.as_mut(), SOCKET_WAIT).await?;

            let stream_listener = format!("{}_{}", jail::JAIL_VSOCK_PATH, CLADEFS_VSOCK_PORT);
            let mut cladefs_overrides = Vec::with_capacity(1 + resolved_extras.len());
            let mut root_override = json!({
                "id": checks::ROOT_TAG,
                "cladefsd_socket": jail::JAIL_CLADEFS_SOCK,
                "stream": {
                    "port": CLADEFS_VSOCK_PORT,
                    "listener": stream_listener,
                },
            });
            if let Some(root) = &restore.root {
                let override_cell = libcladefs::CellId { tenant: root.tenant, id: root.cell };
                root_override["path_on_host"] = json!(override_cell.to_string());
            }
            cladefs_overrides.push(root_override);
            for (idx, disk) in resolved_extras.iter().enumerate() {
                let port = CLADEFS_VSOCK_PORT + 1 + idx as u32;
                let listener = format!("{}_{}", jail::JAIL_VSOCK_PATH, port);
                cladefs_overrides.push(json!({
                    "id": disk.fc_id,
                    "cladefsd_socket": jail::JAIL_CLADEFS_SOCK,
                    "path_on_host": disk.cell.to_string(),
                    "stream": {
                        "port": port,
                        "listener": listener,
                    },
                }));
            }
            let network_overrides = match &tap_name {
                Some(name) => json!([{
                    "iface_id": "eth0",
                    "host_dev_name": name,
                }]),
                None => json!([]),
            };
            // Always load paused (`resume_vm: false`) from our private read-only copy inside the
            // jail so we load the exact hashed bytes and validate `/vm/config` (network, storage
            // topology, root + extra cells, hardware config) before any vCPU runs.
            let mut body = json!({
                "snapshot_path": jail::JAIL_SNAP_LOAD_PATH,
                "mem_backend": {
                    "backend_type": "Mappings",
                    "backend_path": jail::JAIL_MEM_SOCK,
                },
                "resume_vm": false,
                "vsock_override": {
                    "uds_path": jail::JAIL_VSOCK_PATH,
                },
                "network_overrides": network_overrides,
                "cladefs_overrides": cladefs_overrides,
            });
            if cfg!(target_arch = "x86_64") {
                // Advance kvmclock by elapsed wall-clock time when present in the snapshot state;
                // Firecracker populates `KVM_CLOCK_REALTIME` on save even if `KVM_GET_CLOCK` omits
                // it and falls back to `flags = 0` on restore for older snapshots lacking it
                // (board 16081).
                body["clock_realtime"] = json!(true);
            }
            let load_call = initial_put(api, "/snapshot/load", &body, SNAPSHOT_TIMEOUT).await;
            // Cleanup only. The path may already be gone.
            let _ = std::fs::remove_file(&verified_snap);
            load_call?;

            // Require live `/vm/config` so we report the actual restored hardware and cells
            // (never invented defaults) and verify exact network + storage topology before
            // resuming any vCPU.
            let vm_cfg = fc_http::request::<()>(&api_sock, "GET", "/vm/config", None, API_TIMEOUT)
                .await?
                .ok_or_else(|| {
                    Status::internal("Firecracker GET /vm/config returned an empty response")
                })?;

            let restored_cfg = validate_restored_vm_config(
                &vm_cfg,
                root_cell,
                &resolved_extras,
                &req_extra_dax,
                jail::JAIL_CLADEFS_SOCK,
                has_network,
                tap_name.as_deref(),
            )?;
            // Checked against the sidecar before loading where it said; now against what was
            // loaded, before any vCPU runs (board 17371).
            let restored_kvm = kvm_mmu::host().check_loaded(
                recorded_kvm,
                restored_cfg
                    .extra_disks
                    .iter()
                    .map(|d| d.dax_window_bytes)
                    .fold(0_u64, u64::saturating_add)
                    .saturating_add(restored_cfg.root_dax_window_bytes),
            )?;

            if restore.resume {
                fc_http::request(
                    &api_sock,
                    "PATCH",
                    "/vm",
                    Some(&json!({ "state": "Resumed" })),
                    API_TIMEOUT,
                )
                .await?;
            }

            let spec = proto::MachineSpec {
                vcpus: restored_cfg.vcpus,
                memory_bytes: restored_cfg.mem_mib.saturating_mul(1 << 20),
                boot: None,
                network: restore.network,
                root: Some(restored_cfg.root),
                vsock_listen_ports: restore.vsock_listen_ports,
                labels: Default::default(),
                root_dax_window_bytes: restored_cfg.root_dax_window_bytes,
                balloon: restored_cfg.balloon,
                nested_virtualization: restored_kvm.nested(),
                memory_backend_socket: restore.memory_backend_socket,
                cpu_template: restored_cpu_template.clone().unwrap_or_default(),
                extra_disks: restored_cfg.extra_disks,
            };
            Ok((spec, restored_kvm))
        };
        let (restored_spec, restored_kvm) =
            match or_cancelled(&mut ctx.cancel, load).await.and_then(|r| r) {
                Ok(loaded) => loaded,
                Err(err) => {
                    child.kill_and_wait().await;
                    return cleanup.fail(err).await;
                }
            };
        if let Some(grant) = cleanup.caller_mem_grant.as_mut() {
            grant.disarm();
        }

        let vm = Self::finish_spawn(
            pid,
            api_sock,
            fc_log,
            jail_run_dir,
            ctx.vsock_socket,
            meta.cpu_fingerprint,
            restored_cpu_template,
            root_cell,
            restored_kvm,
            resolved_extras,
            has_network,
            true,
            child.into_inner(),
            cleanup,
        );
        Ok((vm, restored_spec))
    }
}

/// Resolves restored extra disk cells by merging snapshot metadata with optional per-tag overrides
/// from `RestoreMachineRequest.extra_disks`. Enforces tag validity, same tenant as `root_cell`,
/// and no duplicate cells across `root_cell` and all extra disks.
fn resolve_restore_extra_disks(
    root_cell: libcladefs::CellId,
    meta_extras: &[SnapshotExtraDisk],
    req_extras: &[proto::ExtraDisk],
) -> Result<(Vec<AttachedExtraDisk>, std::collections::HashMap<String, u64>), Status> {
    use std::collections::{BTreeSet, HashMap};

    if meta_extras.len() > checks::MAX_EXTRA_DISKS {
        return Err(Status::failed_precondition(format!(
            "snapshot metadata lists {} extra disks, exceeding maximum {}",
            meta_extras.len(),
            checks::MAX_EXTRA_DISKS
        )));
    }
    let mut overrides: HashMap<&str, &proto::ExtraDisk> = HashMap::with_capacity(req_extras.len());
    for req in req_extras {
        overrides.insert(req.tag.as_str(), req);
    }

    let mut seen_tags = BTreeSet::new();
    let mut seen_ids = BTreeSet::new();
    let mut seen_cells = BTreeSet::from([(root_cell.tenant, root_cell.id)]);
    let mut resolved = Vec::with_capacity(meta_extras.len());
    let mut req_dax: HashMap<String, u64> = HashMap::new();

    for (idx, meta_disk) in meta_extras.iter().enumerate() {
        checks::disk_tag(&meta_disk.tag).map_err(|e| {
            Status::failed_precondition(format!("snapshot metadata invalid extra disk tag: {e}"))
        })?;
        let fc_id =
            if meta_disk.id.is_empty() { meta_disk.tag.clone() } else { meta_disk.id.clone() };
        if !valid_fc_id(&fc_id) {
            return Err(Status::failed_precondition(format!(
                "snapshot metadata extra disk {:?} has invalid Firecracker device id {fc_id:?}",
                meta_disk.tag
            )));
        }
        if fc_id.starts_with("extra_") && fc_id != extra_fc_id(idx) {
            return Err(Status::failed_precondition(format!(
                "snapshot metadata extra disk {:?} ordinal id {fc_id:?} does not match position \
                 {idx} (expected {:?})",
                meta_disk.tag,
                extra_fc_id(idx)
            )));
        }
        if !seen_tags.insert(meta_disk.tag.as_str()) {
            return Err(Status::failed_precondition(format!(
                "snapshot metadata contains duplicate extra disk tag {:?}",
                meta_disk.tag
            )));
        }
        if !seen_ids.insert(fc_id.clone()) {
            return Err(Status::failed_precondition(format!(
                "snapshot metadata contains duplicate Firecracker device id {fc_id:?}"
            )));
        }
        // Require explicit caller authorization in `RestoreMachineRequest.extra_disks` for every
        // extra disk in the snapshot (never trusting untrusted sidecar cell IDs or allowing
        // metadata to widen a caller's read-only grant; review 593 #3777).
        let req = overrides.remove(meta_disk.tag.as_str()).ok_or_else(|| {
            Status::invalid_argument(format!(
                "RestoreMachine must specify extra_disks entry for snapshot disk {:?}",
                meta_disk.tag
            ))
        })?;
        let c = req.cell.ok_or_else(|| {
            Status::invalid_argument(format!("extra_disks {:?}: missing cell", req.tag))
        })?;
        if c.cell == 0 {
            return Err(Status::invalid_argument(format!(
                "extra_disks {:?}: cell 0 names no cell",
                req.tag
            )));
        }
        if req.read_only != meta_disk.read_only {
            return Err(Status::invalid_argument(format!(
                "RestoreMachine extra_disks {:?}: read_only={} does not match snapshot \
                 read_only={}",
                meta_disk.tag, req.read_only, meta_disk.read_only
            )));
        }
        if req.dax_window_bytes != 0 {
            req_dax.insert(meta_disk.tag.clone(), req.dax_window_bytes);
        }
        let cell = libcladefs::CellId { tenant: c.tenant, id: c.cell };
        if cell.tenant != root_cell.tenant {
            return Err(Status::invalid_argument(format!(
                "extra_disks {:?}: cell tenant {} does not match root tenant {}",
                meta_disk.tag, cell.tenant, root_cell.tenant
            )));
        }
        if !seen_cells.insert((cell.tenant, cell.id)) {
            return Err(Status::invalid_argument(format!(
                "extra_disks {:?}: duplicate cell {cell}",
                meta_disk.tag
            )));
        }
        resolved.push(AttachedExtraDisk {
            fc_id,
            tag: meta_disk.tag.clone(),
            cell,
            read_only: req.read_only,
        });
    }
    if let Some((unknown, _)) = overrides.into_iter().next() {
        return Err(Status::invalid_argument(format!(
            "RestoreMachine extra_disks names unknown tag {unknown:?} not present in snapshot"
        )));
    }
    Ok((resolved, req_dax))
}

#[derive(Debug, PartialEq, Eq)]
struct RestoredConfig {
    vcpus: u32,
    mem_mib: u64,
    balloon: bool,
    root_dax_window_bytes: u64,
    root: proto::Cell,
    extra_disks: Vec<proto::ExtraDisk>,
}

fn validate_restored_vm_config(
    vm_cfg: &Value,
    expected_root: libcladefs::CellId,
    expected_extras: &[AttachedExtraDisk],
    req_extra_dax: &std::collections::HashMap<String, u64>,
    expected_cladefs_sock: &str,
    has_network: bool,
    expected_tap: Option<&str>,
) -> Result<RestoredConfig, Status> {
    let net_ifaces =
        vm_cfg.get("network-interfaces").and_then(Value::as_array).ok_or_else(|| {
            Status::internal("Firecracker /vm/config missing network-interfaces array")
        })?;
    if has_network {
        if net_ifaces.is_empty() {
            return Err(Status::invalid_argument(
                "restored snapshot has no network interface, but a network policy was supplied",
            ));
        }
        if net_ifaces.len() != 1 {
            return Err(Status::failed_precondition(format!(
                "restored snapshot has {} network interfaces; expected exactly 1 (eth0)",
                net_ifaces.len()
            )));
        }
        let iface = &net_ifaces[0];
        let iface_id = iface.get("iface_id").and_then(Value::as_str);
        let host_dev = iface.get("host_dev_name").and_then(Value::as_str);
        if iface_id != Some("eth0") || host_dev != expected_tap {
            return Err(Status::failed_precondition(format!(
                "restored network interface ({iface_id:?} -> {host_dev:?}) does not match expected \
                 (eth0 -> {expected_tap:?})"
            )));
        }
    } else if !net_ifaces.is_empty() {
        return Err(Status::invalid_argument(
            "restored snapshot contains a network interface, but no network policy was supplied",
        ));
    }

    // Reject any block drives (virtio-block host file backings are never authorized by machined).
    if let Some(drives_val) = vm_cfg.get("drives")
        && !drives_val.is_null()
    {
        let drives = drives_val.as_array().ok_or_else(|| {
            Status::failed_precondition("Firecracker /vm/config drives field is not an array")
        })?;
        if !drives.is_empty() {
            return Err(Status::failed_precondition(format!(
                "restored snapshot contains {} unauthorized block drive(s)",
                drives.len()
            )));
        }
    }

    let expected_ids: Vec<&str> = std::iter::once(checks::ROOT_TAG)
        .chain(expected_extras.iter().map(|d| d.fc_id.as_str()))
        .collect();

    // Require pmem to contain only backend-served DAX windows for authorized devices (no host
    // backing file `path_on_host`, no extra pmem devices, and combined size within the pmem aperture).
    let mut pmem_sizes: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    let mut total_pmem_bytes: u64 = 0;
    if let Some(pmem_val) = vm_cfg.get("pmem")
        && !pmem_val.is_null()
    {
        let pmem = pmem_val.as_array().ok_or_else(|| {
            Status::failed_precondition("Firecracker /vm/config pmem field is not an array")
        })?;
        if pmem.len() > expected_ids.len() {
            return Err(Status::failed_precondition(format!(
                "restored snapshot contains {} pmem devices; expected at most {}",
                pmem.len(),
                expected_ids.len()
            )));
        }
        for dev in pmem {
            let id = dev.get("id").and_then(Value::as_str).ok_or_else(|| {
                Status::failed_precondition("restored snapshot pmem device missing string id")
            })?;
            if !expected_ids.contains(&id) {
                return Err(Status::failed_precondition(format!(
                    "restored snapshot contains unauthorized pmem device {id:?}"
                )));
            }
            if dev.get("path_on_host").is_some_and(|v| !v.is_null() && v.as_str() != Some("")) {
                return Err(Status::failed_precondition(
                    "restored snapshot pmem device specifies an unauthorized host backing file",
                ));
            }
            let size_mib =
                dev.get("size_mib").and_then(Value::as_u64).filter(|&m| m > 0).ok_or_else(
                    || {
                        Status::failed_precondition(
                            "restored snapshot pmem device missing positive size_mib",
                        )
                    },
                )?;
            let size_bytes = size_mib.checked_mul(1 << 20).ok_or_else(|| {
                Status::failed_precondition("restored snapshot pmem size_mib overflows")
            })?;
            if !size_bytes.is_multiple_of(DAX_ALIGN) || size_bytes > checks::MAX_DAX_WINDOW {
                return Err(Status::failed_precondition(format!(
                    "restored snapshot pmem {id:?} size {size_bytes} bytes is unaligned or \
                     exceeds maximum {} bytes",
                    checks::MAX_DAX_WINDOW
                )));
            }
            total_pmem_bytes = total_pmem_bytes
                .checked_add(size_bytes)
                .filter(|&sum| sum <= checks::MAX_DAX_WINDOW)
                .ok_or_else(|| {
                    Status::failed_precondition(format!(
                        "restored snapshot combined pmem DAX windows exceed maximum {} bytes",
                        checks::MAX_DAX_WINDOW
                    ))
                })?;
            if pmem_sizes.insert(id.to_owned(), size_bytes).is_some() {
                return Err(Status::failed_precondition(format!(
                    "restored snapshot contains duplicate pmem device {id:?}"
                )));
            }
        }
    }
    let root_dax_window_bytes = pmem_sizes.get(checks::ROOT_TAG).copied().ok_or_else(|| {
        Status::failed_precondition(format!(
            "restored snapshot missing required pmem DAX window for {:?}",
            checks::ROOT_TAG
        ))
    })?;

    // Require `cladefs` to match the exact expected set `[root, ...extra_disks]` in managed
    // `F_DISK` mode with `Writeback` flush durability, matching guest-visible tags, and pointing
    // at this VM's cell-scoped `cladefsd` socket (never raw extent devices, `Unsafe` cache mode,
    // or unscoped sockets; review 593 #3786, review 601 #3810). Match by device ID because
    // Firecracker's `GET /vm/config` iterates `PciDevices` via a randomized `HashMap` (review 607
    // #3842), while ordinal IDs (`extra_0`, `extra_1`, ...) and sequential stream ports preserve
    // canonical attachment order.
    let cladefs_devs = vm_cfg
        .get("cladefs")
        .and_then(Value::as_array)
        .ok_or_else(|| Status::internal("Firecracker /vm/config missing cladefs device array"))?;
    if cladefs_devs.len() != expected_ids.len() {
        return Err(Status::failed_precondition(format!(
            "restored snapshot has {} cladefs devices; expected exactly {}",
            cladefs_devs.len(),
            expected_ids.len()
        )));
    }
    let mut live_by_id: std::collections::HashMap<&str, (proto::Cell, &str, Option<u64>)> =
        std::collections::HashMap::with_capacity(cladefs_devs.len());
    for dev in cladefs_devs {
        let id = dev.get("id").and_then(Value::as_str).ok_or_else(|| {
            Status::failed_precondition("restored snapshot cladefs device missing string id")
        })?;
        if dev.get("disk").and_then(Value::as_bool) != Some(true) {
            return Err(Status::failed_precondition(format!(
                "restored cladefs device {id:?} is not a managed F_DISK device (disk=true required)"
            )));
        }
        match dev.get("cache_type") {
            None | Some(Value::Null) => {}
            Some(Value::String(s)) if s == "Writeback" => {}
            Some(other) => {
                return Err(Status::failed_precondition(format!(
                    "restored cladefs device {id:?} cache_type {other}: machined requires Writeback"
                )));
            }
        }
        let tag = dev.get("tag").and_then(Value::as_str).ok_or_else(|| {
            Status::failed_precondition(format!(
                "restored cladefs device {id:?} missing guest-visible tag"
            ))
        })?;
        let live_sock = dev.get("cladefsd_socket").and_then(Value::as_str);
        if live_sock != Some(expected_cladefs_sock) {
            return Err(Status::failed_precondition(format!(
                "restored cladefs device {id:?} socket {live_sock:?} does not match cell-scoped \
                 socket {expected_cladefs_sock:?}"
            )));
        }
        let cell_path = dev.get("path_on_host").and_then(Value::as_str).ok_or_else(|| {
            Status::internal(format!("Firecracker /vm/config cladefs {id:?} missing path_on_host"))
        })?;
        let parsed: libcladefs::CellId = cell_path.parse().map_err(|e| {
            Status::internal(format!(
                "unexpected Firecracker cladefs {id:?} path_on_host {cell_path:?}: {e}"
            ))
        })?;
        let stream_port = dev.get("stream").and_then(|s| s.get("port")).and_then(Value::as_u64);
        if live_by_id
            .insert(id, (proto::Cell { tenant: parsed.tenant, cell: parsed.id }, tag, stream_port))
            .is_some()
        {
            return Err(Status::failed_precondition(format!(
                "restored snapshot contains duplicate cladefs device {id:?}"
            )));
        }
    }

    let (live_root, live_root_tag, live_root_port) =
        live_by_id.remove(checks::ROOT_TAG).ok_or_else(|| {
            Status::failed_precondition(format!(
                "restored snapshot missing cladefs device {:?}",
                checks::ROOT_TAG
            ))
        })?;
    if live_root_tag != checks::ROOT_TAG {
        return Err(Status::failed_precondition(format!(
            "restored cladefs root device tag {live_root_tag:?} does not match {:?}",
            checks::ROOT_TAG
        )));
    }
    if let Some(port) = live_root_port
        && port != u64::from(CLADEFS_VSOCK_PORT)
    {
        return Err(Status::failed_precondition(format!(
            "restored cladefs root stream port {port} does not match expected {CLADEFS_VSOCK_PORT}"
        )));
    }
    if live_root.tenant != expected_root.tenant || live_root.cell != expected_root.id {
        return Err(Status::failed_precondition(format!(
            "restored cladefs root cell {}/{} does not match expected {expected_root}",
            live_root.tenant, live_root.cell
        )));
    }

    let mut restored_extras = Vec::with_capacity(expected_extras.len());
    for (idx, expected) in expected_extras.iter().enumerate() {
        let (live, live_tag, live_port) =
            live_by_id.remove(expected.fc_id.as_str()).ok_or_else(|| {
                Status::failed_precondition(format!(
                    "restored snapshot missing cladefs device {:?} (tag {:?})",
                    expected.fc_id, expected.tag
                ))
            })?;
        if live_tag != expected.tag {
            return Err(Status::failed_precondition(format!(
                "restored cladefs device {:?} tag {live_tag:?} does not match expected {:?}",
                expected.fc_id, expected.tag
            )));
        }
        let expected_port = u64::from(CLADEFS_VSOCK_PORT + 1 + idx as u32);
        if let Some(port) = live_port
            && port != expected_port
        {
            return Err(Status::failed_precondition(format!(
                "restored cladefs device {:?} stream port {port} does not match expected \
                 {expected_port}",
                expected.fc_id
            )));
        }
        if live.tenant != expected.cell.tenant || live.cell != expected.cell.id {
            return Err(Status::failed_precondition(format!(
                "restored cladefs device {:?} cell {}/{} does not match expected {}",
                expected.tag, live.tenant, live.cell, expected.cell
            )));
        }
        let dax_bytes = pmem_sizes.get(&expected.fc_id).copied().ok_or_else(|| {
            Status::failed_precondition(format!(
                "restored snapshot missing required pmem DAX window for extra disk {:?} ({:?})",
                expected.tag, expected.fc_id
            ))
        })?;
        if let Some(&asked_dax) = req_extra_dax.get(&expected.tag)
            && asked_dax != dax_bytes
        {
            return Err(Status::invalid_argument(format!(
                "RestoreMachine extra_disks {:?}: dax_window_bytes {asked_dax} does not match \
                 snapshot window {dax_bytes}",
                expected.tag
            )));
        }
        restored_extras.push(proto::ExtraDisk {
            cell: Some(live),
            tag: expected.tag.clone(),
            read_only: expected.read_only,
            dax_window_bytes: dax_bytes,
        });
    }
    if let Some((unexpected, _)) = live_by_id.into_iter().next() {
        return Err(Status::failed_precondition(format!(
            "restored snapshot contains unauthorized cladefs device {unexpected:?}"
        )));
    }

    let vcpus = vm_cfg
        .pointer("/machine-config/vcpu_count")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .filter(|&v| v > 0)
        .ok_or_else(|| Status::internal("Firecracker /vm/config missing valid vcpu_count"))?;
    let mem_mib = vm_cfg
        .pointer("/machine-config/mem_size_mib")
        .and_then(Value::as_u64)
        .filter(|&m| m > 0)
        .ok_or_else(|| Status::internal("Firecracker /vm/config missing valid mem_size_mib"))?;
    let balloon = vm_cfg.get("balloon").is_some_and(|v| !v.is_null());

    Ok(RestoredConfig {
        vcpus,
        mem_mib,
        balloon,
        root_dax_window_bytes,
        root: live_root,
        extra_disks: restored_extras,
    })
}
