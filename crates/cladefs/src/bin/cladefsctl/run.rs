// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Run commands through the extent daemon or locally.

use super::exports::{mount_9p, mount_nfs};
use super::parse::{Command, HeadroomArg, Protocol};
use super::render::{
    Stat, buckets_lines, counters_json, disk_json, ephemeral_hosts_lines, forgotten_lines,
    formats_lines, migrate_lines, print_exports, print_value, print_versions, reloaded_lines,
    stat_json, stats_json,
};
use anyhow::{Context as _, bail};
use std::path::Path;

async fn connect_within<T>(
    timeout: Option<std::time::Duration>,
    socket: &Path,
    call: impl std::future::Future<Output = Result<T, tonic::transport::Error>>,
) -> anyhow::Result<T> {
    let what = format!("connecting to the extent daemon's control socket at {}", socket.display());
    within(timeout, &what, call).await?.context(what)
}

async fn within<T>(
    timeout: Option<std::time::Duration>,
    what: &str,
    call: impl std::future::Future<Output = T>,
) -> anyhow::Result<T> {
    match timeout {
    Some(timeout) => tokio::time::timeout(timeout, call).await.map_err(|_| {
        let said = format!(
            "no answer within {timeout:?}: the extent daemon may still complete the call, as it \
             completes every call whether or not its caller waits"
        );
        anyhow::Error::new(cladefs::Errno::ETIMEDOUT).context(said).context(what.to_owned())
    }),
    None => Ok(call.await),
}
}

async fn rpc<T>(
    timeout: Option<std::time::Duration>,
    what: impl Into<String>,
    call: impl std::future::Future<Output = Result<tonic::Response<T>, tonic::Status>>,
) -> anyhow::Result<T> {
    let what = what.into();
    // Keep the daemon's errno and the explanation it sent.
    let answered = within(timeout, &what, call).await?;
    Ok(answered.map_err(|status| cladefs::cladefsd::control::failed(what, status))?.into_inner())
}

fn name(path: &Path) -> Result<String, cladefs::Error> {
    path.to_str().map(str::to_owned).ok_or_else(|| cladefs::Errno::EINVAL.into())
}

fn whom(tenant: Option<u64>, none: &str) -> String {
    tenant.map_or_else(|| none.to_owned(), |tenant| format!("tenant {}", base32_id::Short(tenant)))
}

impl Command {
    /// Does it through the control API of the daemon whose control socket is at `socket`, within
    /// `timeout` if given (board 8585).
    pub(super) async fn through(
        self,
        socket: &Path,
        timeout: Option<std::time::Duration>,
    ) -> anyhow::Result<()> {
        use cladefs::cladefsd::control::{self, proto::*};

        let mut daemon = connect_within(timeout, socket, control::connect(socket)).await?;
        macro_rules! call {
            ($what:expr, $method:ident, $request:expr) => {
                rpc(timeout, $what, daemon.$method($request)).await?
            };
        }
        match self {
            Self::Create { tenant, capacity, kind, fsync } => {
                let request = CreateCellRequest {
                    capacity,
                    tenant,
                    kind: kind.into(),
                    fsync: fsync.into(),
                    ..Default::default()
                };
                let made = call!("making a cell", create_cell, request);
                println!("{}", cladefs::CellId { tenant: made.tenant, id: made.cell });
            }
            Self::Take { capacity, cell, token, kind, fsync, force_drop_wal } => {
                let request = CreateCellRequest {
                    capacity,
                    tenant: cell.tenant,
                    cell: cell.id,
                    token,
                    kind: kind.into(),
                    fsync: fsync.into(),
                    force_drop_wal,
                    ..Default::default()
                };
                call!(format!("taking cell {cell}"), create_cell, request);
            }
            Self::Place { target, token } => {
                let cell = target;
                let request = PlaceCellRequest { tenant: cell.tenant, cell: cell.id, token };
                call!(format!("placing cell {cell}"), place_cell, request);
            }
            Self::Sync { target } => {
                let cell = target;
                let request = SyncCellRequest { tenant: cell.tenant, cell: cell.id };
                call!(format!("waiting for cell {cell} to be uploaded"), sync_cell, request);
            }
            Self::Import {
                tenant,
                capacity,
                image,
                reference,
                filesystem,
                make_version,
                ephemeral,
            } => {
                let request = ImportImageRequest {
                    capacity,
                    image: name(&image)?,
                    reference: reference.unwrap_or_default(),
                    tenant,
                    filesystem: filesystem.into(),
                    make_version,
                    ephemeral,
                };
                let made = call!(format!("importing {}", image.display()), import_image, request);
                let cell = cladefs::CellId { tenant: made.tenant, id: made.cell };
                if made.version != 0 {
                    println!("{cell} {:x}", made.version);
                } else {
                    println!("{cell}");
                }
            }
            Self::ImportMemory { tenant, file, make_version, .. } => {
                let request = ImportMemoryRequest {
                    file: name(&file)?,
                    tenant,
                    make_version,
                    ephemeral: false,
                };
                let imported =
                    call!(format!("importing memory {}", file.display()), import_memory, request);
                let cell = cladefs::CellId { tenant: imported.tenant, id: imported.cell };
                if imported.version != 0 {
                    println!("{cell} {:x}", imported.version);
                } else {
                    println!("{cell}");
                }
            }
            Self::Fork { src, target_tenant, .. } => {
                let cell = src;
                let request = ForkCellRequest {
                    tenant: cell.tenant,
                    cell: cell.id,
                    target_tenant,
                    ..Default::default()
                };
                let made = call!(format!("forking cell {cell}"), fork_cell, request);
                println!("{}", cladefs::CellId { tenant: made.tenant, id: made.cell });
            }
            Self::Version { target } => {
                let cell = target;
                let request =
                    MakeVersionRequest { tenant: cell.tenant, cell: cell.id, keep_last: 0 };
                let made = call!(format!("making a version of cell {cell}"), make_version, request);
                println!("{:x}", made.version);
            }
            Self::Versions { target } => {
                let cell = target;
                let request = ListVersionsRequest { tenant: cell.tenant, cell: cell.id };
                let listed =
                    call!(format!("listing the versions of cell {cell}"), list_versions, request);
                let versions: Vec<_> = listed
                    .versions
                    .into_iter()
                    .map(|Version { id, uploaded, shared }| cladefs::VersionInfo {
                        id,
                        uploaded,
                        shared,
                    })
                    .collect();
                print_versions(&versions);
            }
            Self::DropVersions { target, versions } => {
                let cell = target;
                let request = DropVersionsRequest { tenant: cell.tenant, cell: cell.id, versions };
                call!(format!("dropping versions of cell {cell}"), drop_versions, request);
            }
            Self::Share { target, version, shared } => {
                let cell = target;
                let request =
                    ShareVersionRequest { tenant: cell.tenant, cell: cell.id, version, shared };
                call!(format!("sharing version {version} of cell {cell}"), share_version, request);
            }
            Self::ForkVersion { from, ephemeral, target_tenant } => {
                let cladefs::CellVersion { tenant, cell, version } = from;
                let request = ForkCellRequest {
                    version,
                    tenant,
                    cell,
                    target_tenant,
                    persistent: Some(!ephemeral),
                    ..Default::default()
                };
                let made = call!(
                    format!("forking version {version:x} of cell {cell:x}"),
                    fork_cell,
                    request
                );
                println!("{}", cladefs::CellId { tenant: made.tenant, id: made.cell });
            }
            Self::Delete { target } => {
                let cell = target;
                let request = DeleteCellRequest { tenant: cell.tenant, cell: cell.id };
                call!(format!("deleting cell {cell}"), delete_cell, request);
            }
            Self::Drop { target } => {
                let cell = target;
                let request = DropCellRequest { tenant: cell.tenant, cell: cell.id };
                call!(format!("dropping cell {cell}"), drop_cell, request);
            }
            Self::Resize { target, capacity } => {
                let cell = target;
                let request = ResizeCellRequest { tenant: cell.tenant, cell: cell.id, capacity };
                call!(format!("resizing cell {cell} to {capacity} bytes"), resize_cell, request);
            }
            Self::Public { target } => {
                let cell = target;
                let request = MakePublicRequest { tenant: cell.tenant, cell: cell.id };
                call!(format!("making cell {cell} public"), make_public, request);
            }
            Self::Stat { target, json } => {
                let cell = target;
                let request = StatCellRequest { tenant: cell.tenant, cell: cell.id };
                let stat = call!(format!("asking what cell {cell} holds"), stat_cell, request);
                if json {
                    print_value(&stat_json(&stat), true)?;
                    return Ok(());
                }
                let cell = cladefs::CellId { tenant: stat.tenant, id: stat.cell };
                let whose = |own, inherited| cladefs::Whose { own, inherited };
                print!(
                    "{}",
                    Stat {
                        cell,
                        capacity: stat.capacity,
                        used: stat.used,
                        available: stat.available,
                        holding: cladefs::CellHolding {
                            bytes: whose(stat.own, stat.inherited),
                            extents: whose(stat.own_extents, stat.inherited_extents),
                        },
                        public: stat.public,
                        open: Some(stat.open),
                    }
                );
            }
            Self::Stats { json, wait, leave_out } => {
                // At least a millisecond: 0 asks for the daemon's default (hotbed review 67).
                let wait_ms = wait.map_or(Ok(0), |wait| u32::try_from(wait.as_millis().max(1)));
                let [leave_out_histograms, leave_out_guests, leave_out_vms] = leave_out;
                let request = GetStatsRequest {
                    wait_ms: wait_ms.context("--wait: past what the daemon waits")?,
                    leave_out_histograms,
                    leave_out_guests,
                    leave_out_vms,
                };
                let stats = call!("asking the extent daemon for its stats", get_stats, request);
                print_value(&stats_json(&stats), json)?;
            }
            Self::Cells { json } => {
                let mut cells =
                    call!("listing the daemon's cells", list_cells, ListCellsRequest {}).stores;
                cells.sort_by_key(|c| (c.tenant, c.cell));
                let cells = cells.iter().map(|cell| {
                    let mut listed = serde_json::json!({
                        "tenant": base32_id::Short(cell.tenant).to_string(),
                        "cell": base32_id::Short(cell.cell).to_string(),
                        "disk_id": cell.disk_id,
                    });
                    if let Some(stat) = &cell.stat {
                        listed["stat"] = stat_json(stat);
                    }
                    listed
                });
                print_value(&serde_json::json!({ "cells": cells.collect::<Vec<_>>() }), json)?;
            }
            Self::Counters { json } => {
                let counters = call!(
                    "asking the extent daemon for its counters",
                    get_counters,
                    GetCountersRequest {}
                );
                print_value(&counters_json(&counters), json)?;
            }
            Self::Disks { json } => {
                let listed = call!("listing managed disks", list_disks, ListDisksRequest {});
                let disks: Vec<_> = listed.disks.iter().map(disk_json).collect();
                print_value(&serde_json::json!({ "disks": disks }), json)?;
            }
            Self::SetDisk { id, cap, cache_cap, headroom, dirty_budget, placement } => {
                let placement = placement.map(|p| match p.as_str() {
                    "drain" => DiskPlacementMode::DiskPlacementDrain as i32,
                    "read_only" => DiskPlacementMode::DiskPlacementReadOnly as i32,
                    _ => DiskPlacementMode::DiskPlacementReadWrite as i32,
                });
                let (headroom_bytes, headroom_percent, clear_headroom) = match headroom {
                    None => (None, None, false),
                    Some(HeadroomArg::Clear) => (None, None, true),
                    Some(HeadroomArg::Bytes(b)) => (Some(b), None, false),
                    Some(HeadroomArg::Percent(p)) => (None, Some(p), false),
                };
                let request = SetDiskGovernanceRequest {
                    id: id.clone(),
                    cap_bytes: cap.flatten(),
                    clear_cap: matches!(cap, Some(None)),
                    cache_cap_bytes: cache_cap.flatten(),
                    clear_cache_cap: matches!(cache_cap, Some(None)),
                    headroom_bytes,
                    headroom_percent,
                    clear_headroom,
                    dirty_budget_bytes: dirty_budget.flatten(),
                    clear_dirty_budget: matches!(dirty_budget, Some(None)),
                    placement,
                };
                call!(format!("updating governance of disk {id}"), set_disk_governance, request);
                let listed = call!("listing managed disks", list_disks, ListDisksRequest {});
                if let Some(disk) = listed.disks.iter().find(|d| d.id == id) {
                    print_value(&disk_json(disk), false)?;
                }
            }
            Self::SetPeers { addresses, bucket: None } => {
                call!(
                    "setting the daemon's peers",
                    set_peers,
                    SetPeersRequest { addresses, ..SetPeersRequest::default() }
                );
            }
            Self::SetPeers { bucket: Some(_), .. } => unreachable!("served above"),
            Self::Migrate { cell, peer } => {
                let what = format!("migrating cell {cell} to {peer}");
                let request =
                    MigrateEphemeralCellRequest { peer, tenant: cell.tenant, cell: cell.id };
                println!("migration {}", call!(what, migrate_ephemeral_cell, request).migration);
            }
            Self::HandOver { cell } => {
                let request = HandOverEphemeralCellRequest { tenant: cell.tenant, cell: cell.id };
                call!(format!("handing cell {cell} over"), hand_over_ephemeral_cell, request);
            }
            Self::WaitHandOver { cell, migration } => {
                let request =
                    WaitEphemeralHandOverRequest { tenant: cell.tenant, cell: cell.id, migration };
                let ready = call!(
                    format!("waiting for a hand-over of cell {cell}"),
                    wait_ephemeral_hand_over,
                    request
                );
                println!("migration {}", ready.migration);
                println!("{}", cladefs::CellId { tenant: ready.tenant, id: ready.cell });
            }
            Self::AbortMigration { cell } => {
                let request = AbortEphemeralMigrationRequest { tenant: cell.tenant, cell: cell.id };
                call!(
                    format!("aborting the migration of cell {cell}"),
                    abort_ephemeral_migration,
                    request
                );
            }
            Self::PreparePromote { cell, token } => {
                let request =
                    PrepareEphemeralPromotionRequest { tenant: cell.tenant, cell: cell.id, token };
                let prepared = call!(
                    format!("preparing promotion of ephemeral cell {cell}"),
                    prepare_ephemeral_promotion,
                    request
                );
                println!("{}", cladefs::CellId { tenant: prepared.tenant, id: prepared.cell });
            }
            Self::Promote { cell, token } => {
                let request =
                    PromoteEphemeralCellRequest { tenant: cell.tenant, cell: cell.id, token };
                let promoted = call!(
                    format!("promoting ephemeral cell {cell} into bucket"),
                    promote_ephemeral_cell,
                    request
                );
                println!(
                    "{} segments={} extents={} bytes={}",
                    cladefs::CellId { tenant: promoted.tenant, id: promoted.cell },
                    promoted.segments_uploaded,
                    promoted.extents_uploaded,
                    promoted.bytes_uploaded
                );
            }
            Self::AbortPromote { cell } => {
                let request = AbortEphemeralPromotionRequest { tenant: cell.tenant, cell: cell.id };
                call!(
                    format!("aborting promotion of ephemeral cell {cell}"),
                    abort_ephemeral_promotion,
                    request
                );
            }
            Self::MemoryLimit { tenant, bytes } => {
                call!(
                    format!("limiting the memory of {}", whom(tenant, "every tenant")),
                    set_memory_limit,
                    SetMemoryLimitRequest { tenant, bytes }
                );
            }
            Self::MemoryWeight { tenant, weight } => {
                call!(
                    format!("weighing the memory of {}", whom(Some(tenant), "")),
                    set_memory_weight,
                    SetMemoryWeightRequest { tenant, weight }
                );
            }
            Self::InFlight { tenant, bytes } => {
                call!(
                    format!("setting the bytes in flight of {}", whom(tenant, "every tenant")),
                    set_tenant_in_flight,
                    SetTenantInFlightRequest { tenant, bytes }
                );
            }
            Self::ShrinkMemory { tenant, target } => {
                let request = ShrinkMemoryRequest { tenant, target_bytes: target };
                let shrunk = call!(
                    format!("shrinking the memory of {}", whom(tenant, "the daemon")),
                    shrink_memory,
                    request
                );
                println!("bytes {}", shrunk.bytes);
            }
            Self::DiskLimit { tenant, bytes } => {
                call!(
                    format!("limiting the disk of {}", whom(tenant, "every tenant")),
                    set_disk_limit,
                    SetDiskLimitRequest { tenant, bytes }
                );
            }
            Self::DiskWeight { tenant, weight } => {
                call!(
                    format!("weighing the disk of {}", whom(Some(tenant), "")),
                    set_disk_weight,
                    SetDiskWeightRequest { tenant, weight }
                );
            }
            Self::TenantDisk { tenant, json } => {
                let disk = call!(
                    format!("counting the disk of {}", whom(tenant, "every tenant")),
                    get_tenant_disk,
                    GetTenantDiskRequest { tenant }
                );
                let disk = serde_json::json!({
                    "bytes": disk.bytes,
                    "limit_bytes": disk.limit_bytes,
                    "reserved_bytes": disk.reserved_bytes,
                });
                print_value(&disk, json)?;
            }
            Self::Grant { tenant, uid, gid } => {
                let request = GrantRequest { tenant, uid, gid };
                let grant = call!(format!("granting {}", whom(Some(tenant), "")), grant, request);
                println!("{}", grant.socket);
            }
            Self::Revoke { tenant } => {
                call!(
                    format!("revoking {}", whom(Some(tenant), "")),
                    revoke,
                    RevokeRequest { tenant }
                );
            }
            Self::ShredCell { cell, bucket: None } => {
                let request = ShredCellRequest { tenant: cell.tenant, cell: cell.id };
                let answer = call!(format!("shredding cell {cell}"), shred_cell, request);
                let removed = answer.keks_removed;
                let forgotten = answer.forgotten.unwrap_or_default();
                print!("keks_removed {removed}\n{}", forgotten_lines(&forgotten));
            }
            Self::ShredCell { bucket: Some(_), .. } => unreachable!("served above"),
            Self::ForgetTenantKeys { tenant } => {
                let why =
                    format!("tenant {tenant}: its KEK is revoked or destroyed, cladefsctl says");
                let request = ForgetTenantKeysRequest { tenant, why };
                let answer = call!(
                    format!("having the daemon forget tenant {tenant}'s keys"),
                    forget_tenant_keys,
                    request
                );
                print!("{}", forgotten_lines(&answer.forgotten.unwrap_or_default()));
            }
            Self::ShredTenant { tenant, bucket: None } => {
                let answer = call!(
                    format!("shredding tenant {tenant}"),
                    shred_tenant,
                    ShredTenantRequest { tenant }
                );
                let now = answer.shredded_now;
                let forgotten = answer.forgotten.unwrap_or_default();
                print!("shredded_now {}\n{}", u8::from(now), forgotten_lines(&forgotten));
            }
            Self::ShredTenant { bucket: Some(_), .. } => unreachable!("served above"),
            Self::KmsReload => {
                let reloaded = call!("reloading the daemon's KMS", reload_kms, ReloadKmsRequest {});
                print!("{}", reloaded_lines(&reloaded));
            }
            Self::DecommissionHost { incarnation, none_ok } => {
                // Called again while the daemon left some, each call retiring its most (board
                // 8523); one that retired none, of a listing it says is not empty, would never end.
                let mut retired = 0;
                loop {
                    let request = DecommissionHostRequest { incarnation, most: 0 };
                    let done = call!(
                        format!("decommissioning incarnation {}", base32_id::Short(incarnation)),
                        decommission_host,
                        request
                    );
                    retired += done.retired;
                    if done.left == 0 || done.retired == 0 {
                        break;
                    }
                    eprintln!("retired {retired}, {} left", done.left);
                }
                match retired {
                    0 => {
                        println!("retired 0: no references of that incarnation");
                        if !none_ok {
                            bail!(
                                "incarnation {}: nothing retired, a wrong INCARNATION the likely \
                             cause (cladefsctl ephemeral-hosts lists them; --none-ok takes it)",
                                base32_id::Short(incarnation)
                            );
                        }
                    }
                    retired => println!("retired {retired}"),
                }
            }
            Self::EphemeralHosts => {
                let listed = call!(
                    "listing the ephemeral cells' hosts",
                    list_ephemeral_hosts,
                    ListEphemeralHostsRequest {}
                );
                print!("{}", ephemeral_hosts_lines(&listed.hosts));
            }
            Self::MountDisk { target: cell, version } => {
                let request = MountDiskRequest { tenant: cell.tenant, cell: cell.id, version };
                let mounted = call!(
                    format!("mounting version {version:x} of cell {cell}"),
                    mount_disk,
                    request
                );
                println!("{} {}", mounted.device, mounted.size);
            }
            Self::UnmountDisk { target: cell, version, force } => {
                let request =
                    UnmountDiskRequest { tenant: cell.tenant, cell: cell.id, version, force };
                call!(
                    format!("unmounting version {version:x} of cell {cell}"),
                    unmount_disk,
                    request
                );
            }
            Self::MountedDisks => {
                let listed = call!(
                    "listing the mounted disks",
                    list_mounted_disks,
                    ListMountedDisksRequest {}
                );
                for disk in listed.disks {
                    let cell = cladefs::CellId { tenant: disk.tenant, id: disk.cell };
                    println!(
                        "{cell} {:x} {} {} reads={} bytes_read={} errors={}",
                        disk.version,
                        disk.device,
                        disk.size,
                        disk.reads,
                        disk.bytes_read,
                        disk.errors
                    );
                }
            }
            Self::Serve { protocol, target: cell, version, read_only, listen_addr } => {
                macro_rules! serve {
                    ($label:literal, $method:ident, $request:ident) => {{
                        let request = $request {
                            tenant: cell.tenant,
                            cell: cell.id,
                            version,
                            read_only,
                            listen_addr,
                        };
                        let label = $label;
                        let exported = call!(
                            format!("exporting cell {cell} (version {version:x}) over {label}"),
                            $method,
                            request
                        );
                        (exported.address, exported.read_only, exported.tls)
                    }};
                }
                let (address, read_only, tls) = match protocol {
                    Protocol::NineP => serve!("9P", serve9p, Serve9pRequest),
                    Protocol::Nfs => serve!("NFSv4", serve_nfs, ServeNfsRequest),
                };
                let mode = if read_only { "ro" } else { "rw" };
                let transport = if tls { "mtls" } else { "tcp" };
                println!("{address} {mode} {transport}");
            }
            Self::Stop { protocol, target: cell, version, force } => {
                let what = |label: &str| {
                    format!("stopping {label} export of cell {cell} (version {version:x})")
                };
                match protocol {
                    Protocol::NineP => {
                        call!(
                            what("9P"),
                            stop9p,
                            Stop9pRequest { tenant: cell.tenant, cell: cell.id, version, force }
                        );
                    }
                    Protocol::Nfs => {
                        call!(
                            what("NFSv4"),
                            stop_nfs,
                            StopNfsRequest { tenant: cell.tenant, cell: cell.id, version, force }
                        );
                    }
                }
            }
            Self::List { protocol, json } => match protocol {
                Protocol::NineP => {
                    let listed =
                        call!("listing active 9P exports", list9p_exports, List9pExportsRequest {});
                    print_exports(listed.exports, json)?;
                }
                Protocol::Nfs => {
                    let listed = call!(
                        "listing active NFSv4 exports",
                        list_nfs_exports,
                        ListNfsExportsRequest {}
                    );
                    print_exports(listed.exports, json)?;
                }
            },
            Self::Mount { .. } => unreachable!("handled above"),
            Self::FormatBucket { .. }
            | Self::AddBucket { .. }
            | Self::Buckets { .. }
            | Self::DeclareWalLost { .. }
            | Self::Formats { .. }
            | Self::Ratchet { .. }
            | Self::MigrateToStates { .. } => unreachable!("served above"),
        }
        Ok(())
    }

    /// cladefs: whether it acts on buckets themselves, with or without the daemon (TASK-633.9).
    pub(super) fn is_on_buckets(&self) -> bool {
        matches!(
            self,
            Self::FormatBucket { .. }
                | Self::AddBucket { .. }
                | Self::Buckets { .. }
                | Self::DeclareWalLost { .. }
                | Self::Formats { .. }
                | Self::Ratchet { .. }
                | Self::MigrateToStates { .. }
                | Self::ShredTenant { bucket: Some(_), .. }
                | Self::ShredCell { bucket: Some(_), .. }
                | Self::SetPeers { bucket: Some(_), .. }
                | Self::Mount { .. }
        )
    }

    /// cladefs: does what it does to buckets, and prints what it says (TASK-633.9).
    pub(super) fn on_buckets(self, _cfg: &cladefs_config::Config) -> anyhow::Result<()> {
        let printable = |err: cladefs::Error| anyhow::anyhow!("{err:#}");
        match self {
            Self::FormatBucket { url, details } => {
                let identity = cladefs::bucket::format_bucket_on(
                    cladefs::Host::process(),
                    &url,
                    details,
                    true,
                )
                .map_err(printable);
                println!("{}", identity.with_context(|| format!("formatting {url}"))?.number);
            }
            Self::AddBucket { root, url, details } => {
                let identity = cladefs::bucket::add_bucket_on(
                    cladefs::Host::process(),
                    &root,
                    &url,
                    details,
                    true,
                )
                .map_err(printable);
                let added =
                    identity.with_context(|| format!("adding {url} to {root}'s buckets"))?;
                println!("{}", added.number);
            }
            Self::Buckets { url } => {
                let registry = cladefs::bucket::bucket_registry(&url).map_err(printable);
                let registry = registry.with_context(|| format!("reading {url}'s buckets"))?;
                let registry = registry.with_context(|| format!("{url} records no buckets"))?;
                print!("{}", buckets_lines(&registry));
            }
            Self::DeclareWalLost { url, id, reason } => {
                cladefs::bucket::declare_wal_lost(&url, id, &reason).map_err(printable)?;
                eprintln!(
                    "WARNING: WAL volume {} permanently declared lost. All cells referencing it may lose unuploaded commits.",
                    bucket_cell::layout::format_wal_uuid(id)
                );
            }
            Self::Formats { url } => {
                let metadata = cladefs::bucket::bucket_formats(&url).map_err(printable);
                let metadata = metadata.with_context(|| format!("reading {url}'s format gates"))?;
                let metadata =
                    metadata.with_context(|| format!("{url} records no format gates"))?;
                print!("{}", formats_lines(metadata.gates()));
                let versions: Vec<String> =
                    metadata.storage_versions.iter().map(u32::to_string).collect();
                println!("storage_versions {}", versions.join(" "));
            }
            Self::Ratchet { url, storage, removed_fxfs } => {
                let (storage, removed_fxfs) = match (storage, removed_fxfs) {
                    (None, None) => (
                        Some(formats::gates::CURRENT_STORAGE),
                        Some(formats::gates::CURRENT_REMOVED_FXFS),
                    ),
                    explicit => explicit,
                };
                let (gates, changed) = cladefs::bucket::ratchet_bucket(&url, storage, removed_fxfs)
                    .map_err(printable)
                    .with_context(|| format!("ratcheting {url}'s format gates"))?;
                print!("{}", formats_lines(gates));
                println!("changed {}", u8::from(changed));
            }
            Self::MigrateToStates { url, options } => {
                let report = cladefs::bucket::migrate_bucket_to_states(&url, options)
                    .map_err(printable)
                    .with_context(|| format!("migrating {url} to layout 39+"))?;
                print!("{}", migrate_lines(&report));
            }
            Self::ShredTenant { bucket: Some(url), tenant } => {
                let destroyed =
                    cladefs::bucket::shred_tenant_bucket(&url, tenant).map_err(printable)?;
                let now = destroyed == bucket_cell::bucket_kms::Destroyed::Now;
                println!("shredded_now {}", u8::from(now));
            }
            Self::ShredCell { bucket: Some(url), cell } => {
                let removed = cladefs::bucket::shred_cell_bucket(&url, cell).map_err(printable)?;
                println!("keks_removed {removed}");
            }
            Self::SetPeers { bucket: Some(url), addresses } => {
                let generation =
                    cladefs::bucket::set_peers_bucket(&url, addresses).map_err(printable)?;
                println!("generation {generation}");
            }
            Self::Mount { protocol, addr, mountpoint, read_only, vers, tls_dir, server_name } => {
                let tls_dir = tls_dir.as_deref();
                let server_name = server_name.as_deref();
                match protocol {
                    Protocol::NineP => {
                        mount_9p(&addr, &mountpoint, read_only, tls_dir, server_name)?
                    }
                    Protocol::Nfs => mount_nfs(
                        &addr,
                        &mountpoint,
                        read_only,
                        vers.as_deref(),
                        tls_dir,
                        server_name,
                    )?,
                }
            }
            _ => unreachable!("acts on no bucket"),
        }
        Ok(())
    }

    /// Commands when no control socket is configured (board 11705, hotbed question 542): bucket
    /// administration alone.
    pub(super) fn locally(self, cfg: &cladefs_config::Config) -> anyhow::Result<()> {
        if self.is_on_buckets() {
            return self.on_buckets(cfg);
        }
        // Standalone keyless fallback when no control socket is configured and `[bucket].url`
        // is set.
        if let Some(url) = cfg.bucket.url.clone().filter(|v| !v.is_empty()) {
            match self {
                Self::ShredTenant { bucket: None, tenant } => {
                    return Self::ShredTenant { bucket: Some(url), tenant }.on_buckets(cfg);
                }
                Self::ShredCell { bucket: None, cell } => {
                    return Self::ShredCell { bucket: Some(url), cell }.on_buckets(cfg);
                }
                _ => {}
            }
        }
        let what = match self {
            Self::Stats { .. } => "stats are",
            Self::Grant { .. } | Self::Revoke { .. } => "tenants' grants are",
            Self::ShredCell { .. } | Self::ForgetTenantKeys { .. } | Self::ShredTenant { .. } => {
                "shredding and forgetting keys are"
            }
            Self::KmsReload => "reloading the KMS is",
            Self::DecommissionHost { .. } | Self::EphemeralHosts => {
                "decommissioning hosts, and listing them, are"
            }
            Self::MountDisk { .. } | Self::UnmountDisk { .. } | Self::MountedDisks => {
                "mounted disks are"
            }
            Self::Serve { protocol, .. }
            | Self::Stop { protocol, .. }
            | Self::List { protocol, .. } => match protocol {
                Protocol::NineP => "9P exports are",
                Protocol::Nfs => "NFS exports are",
            },
            Self::Mount { .. } => unreachable!("handled above"),
            Self::Cells { .. } => "the cells VM processes have open are",
            Self::Counters { .. } => "its counters are",
            Self::SetPeers { .. } => "its peers are",
            Self::Migrate { .. }
            | Self::HandOver { .. }
            | Self::WaitHandOver { .. }
            | Self::AbortMigration { .. } => "migrations are",
            Self::PreparePromote { .. } | Self::Promote { .. } | Self::AbortPromote { .. } => {
                "ephemeral promotions are"
            }
            Self::MemoryLimit { .. }
            | Self::MemoryWeight { .. }
            | Self::InFlight { .. }
            | Self::ShrinkMemory { .. } => "its memory is",
            Self::DiskLimit { .. }
            | Self::DiskWeight { .. }
            | Self::TenantDisk { .. }
            | Self::Disks { .. }
            | Self::SetDisk { .. } => "its disks are",
            Self::Create { .. }
            | Self::Take { .. }
            | Self::Place { .. }
            | Self::Sync { .. }
            | Self::Fork { .. }
            | Self::Version { .. }
            | Self::Versions { .. }
            | Self::DropVersions { .. }
            | Self::Share { .. }
            | Self::ForkVersion { .. }
            | Self::Delete { .. }
            | Self::Drop { .. }
            | Self::Resize { .. }
            | Self::Public { .. } => "live cell commands are",
            Self::Import { .. } | Self::ImportMemory { .. } => "its imports are",
            Self::Stat { .. } => "its cells' stats are",
            Self::FormatBucket { .. }
            | Self::AddBucket { .. }
            | Self::Buckets { .. }
            | Self::DeclareWalLost { .. }
            | Self::Formats { .. }
            | Self::Ratchet { .. }
            | Self::MigrateToStates { .. } => unreachable!("handled above"),
        };
        bail!("{what} the extent daemon's: pass --socket PATH or --config PATH");
    }
}
