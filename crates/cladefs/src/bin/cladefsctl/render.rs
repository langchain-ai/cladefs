// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Text and JSON output for the control API and bucket administration.

/// cladefs: what `ephemeral-hosts` prints of `hosts`: a line each, `INCARNATION REFERENCES`, in
/// base 32 and decimal, then `decommissioned` after one that was (board 8521).
pub(super) fn ephemeral_hosts_lines(
    hosts: &[cladefs::cladefsd::control::proto::EphemeralHost],
) -> String {
    let line = |host: &cladefs::cladefsd::control::proto::EphemeralHost| {
        let decommissioned = if host.decommissioned { " decommissioned" } else { "" };
        let incarnation = base32_id::Short(host.incarnation);
        format!("{incarnation} {}{decommissioned}\n", host.references)
    };
    hosts.iter().map(line).collect()
}

/// Prints `versions`, one a line: its ID, in hexadecimal, and whether it is uploaded and shared.
pub(super) fn print_versions(versions: &[cladefs::VersionInfo]) {
    for cladefs::VersionInfo { id, uploaded, shared } in versions {
        let uploaded = if *uploaded { "uploaded" } else { "local" };
        let shared = if *shared { " shared" } else { "" };
        println!("{id:x} {uploaded}{shared}");
    }
}

/// cladefs: what a daemon forgot of a tenant's or a cell's keys, one `name value` a line
/// (TASK-411.7).
pub(super) fn forgotten_lines(forgotten: &cladefs::cladefsd::control::proto::Forgotten) -> String {
    let cladefs::cladefsd::control::proto::Forgotten { stores, rings, kept, extents, bytes } =
        forgotten;
    format!(
        "stores_halted {stores}\nrings_forgotten {rings}\nkept_dropped {kept}\n\
     extents_evicted {extents}\nbytes_evicted {bytes}\n"
    )
}

/// cladefs: what a reload of the daemon's KMS changed, one `name values` a line, tenants in base 32
/// (board 8487).
pub(super) fn reloaded_lines(
    reloaded: &cladefs::cladefsd::control::proto::ReloadKmsResponse,
) -> String {
    let renamed =
        (reloaded.renamed.iter()).map(|&tenant| format!("renamed {}\n", base32_id::Short(tenant)));
    let keys = reloaded.master_keys.iter().flat_map(|keys| {
        let added = keys.added.iter().map(|id| format!("master_key_added {} {id}\n", keys.bucket));
        let removed =
            keys.removed.iter().map(|id| format!("master_key_removed {} {id}\n", keys.bucket));
        added.chain(removed)
    });
    renamed.chain(keys).collect()
}

/// cladefs: what `formats` and `ratchet` print of a bucket's ratchet gates (doc-28).
pub(super) fn formats_lines(gates: formats::Gates) -> String {
    format!(
        "storage {} (build reads {}..={}, writes {}..={})\nfxfs {} (build {}..={})\n",
        gates.storage,
        formats::gates::OLDEST_STORAGE,
        formats::gates::CURRENT_STORAGE,
        formats::gates::OLDEST_WRITABLE_STORAGE,
        formats::gates::CURRENT_STORAGE,
        gates.removed_fxfs,
        formats::gates::OLDEST_REMOVED_FXFS,
        formats::gates::CURRENT_REMOVED_FXFS,
    )
}

/// cladefs: what `buckets` prints of `registry`: `version VERSION`, then each bucket, a line each,
/// its number and the details recorded, `name=value` (TASK-633.9).
pub(super) fn buckets_lines(registry: &bucket_cell::identity::Registry) -> String {
    let mut lines = format!("version {}\n", registry.version);
    for entry in &registry.buckets {
        let bucket_cell::identity::Details { provider, region, url, endpoint, kms, master_key_id } =
            &entry.details;
        let named = [
            ("provider", provider),
            ("region", region),
            ("url", url),
            ("endpoint", endpoint),
            ("kms", kms),
            ("master_key_id", master_key_id),
        ];
        lines += &entry.number.to_string();
        for (name, value) in named {
            if let Some(value) = value {
                lines += &format!(" {name}={value}");
            }
        }
        lines += "\n";
    }
    lines
}

/// What `stat` says of a cell, which it prints one `name value` a line.
pub(super) struct Stat {
    pub(super) cell: cladefs::CellId,
    pub(super) capacity: u64,
    pub(super) used: u64,
    pub(super) available: u64,
    pub(super) holding: cladefs::CellHolding,
    pub(super) public: bool,
    /// Whether the cell is open, if known.
    pub(super) open: Option<bool>,
}

impl std::fmt::Display for Stat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self { cell, capacity, used, available, holding, public, open } = self;
        let cladefs::CellHolding { bytes, extents } = holding;
        writeln!(f, "cell {cell}\ncapacity {capacity}\nused {used}\navailable {available}")?;
        writeln!(f, "own {}\ninherited {}", bytes.own, bytes.inherited)?;
        writeln!(f, "own_extents {}\ninherited_extents {}", extents.own, extents.inherited)?;
        writeln!(f, "public {public}")?;
        if let Some(open) = open {
            writeln!(f, "open {open}")?;
        }
        Ok(())
    }
}

/// cladefs: `stats` as `stats --json` prints it (TASK-111.4): see the crate docs. Maps' keys in
/// order.
pub(super) fn stats_json(
    stats: &cladefs::cladefsd::control::proto::GetStatsResponse,
) -> serde_json::Value {
    use serde_json::{Value, json};
    let named = |map: &std::collections::HashMap<String, u64>| -> Value {
        map.iter().map(|(name, value)| (name.clone(), Value::from(*value))).collect()
    };
    let nonempty = |text: &str| (!text.is_empty()).then(|| text.to_owned());
    let vms = stats.vms.iter().map(|vm| {
        let guest = vm.guest.as_ref().map(|guest| {
            let histograms: serde_json::Map<String, Value> = (guest.histograms.iter())
                .map(|(name, histogram)| (name.clone(), json!(histogram.buckets)))
                .collect();
            json!({
                "build": nonempty(&guest.build),
                "counters": named(&guest.counters),
                "histograms": histograms,
            })
        });
        json!({
            "connection": vm.connection,
            "tenant": base32_id::Short(vm.tenant).to_string(),
            "cell": base32_id::Short(vm.cell).to_string(),
            "vmm": {
                "build": nonempty(&vm.build),
                "counters": named(&vm.counters),
                "gauges": named(&vm.gauges),
            },
            "window": (!vm.window.is_empty()).then(|| named(&vm.window)),
            "answered": vm.answered,
            "answer_ns": vm.answered.then_some(vm.answer_ns),
            "guest": guest,
        })
    });
    json!({
        "taken_unix_ns": stats.taken_unix_ns,
        "cladefsd": {
            "build": stats.build,
            "counters": named(&stats.counters),
            "gauges": named(&stats.gauges),
            // cladefs: in base 32, as `decommission-host` takes it (board 8521).
            "incarnation": (stats.incarnation != 0)
                .then(|| base32_id::Short(stats.incarnation).to_string()),
            "wal_id": nonempty(&stats.wal_id),
            "wal_ids": (!stats.wal_ids.is_empty()).then_some(&stats.wal_ids),
        },
        "vms": vms.collect::<Vec<_>>(),
    })
}

/// cladefs: prints `value`, as one JSON object if `json`, otherwise as its lines ([`flattened`]):
/// as `stats` and the API's other answers print (board 8585).
pub(super) fn print_value(value: &serde_json::Value, json: bool) -> anyhow::Result<()> {
    match json {
        true => println!("{}", serde_json::to_string_pretty(value)?),
        false => print!("{}", flattened(value)),
    }
    Ok(())
}

/// cladefs: what `StatCell` says of a cell, `stat`, every field by its name, as `cells` prints it
/// (board 8585): its tenant and cell in base 32, its fsync level by name.
pub(super) fn stat_json(
    stat: &cladefs::cladefsd::control::proto::StatCellResponse,
) -> serde_json::Value {
    let cladefs::cladefsd::control::proto::StatCellResponse {
        tenant,
        cell,
        capacity,
        used,
        available,
        public,
        open,
        own,
        inherited,
        own_extents,
        inherited_extents,
        committed,
        uploading,
        taken_token,
        taken_epoch,
        taken_unix_ms,
        uploaded,
        pending_upload_bytes,
        oldest_pending_ms,
        fsync: _,
        ephemeral,
        placement_token,
        disk_bytes,
        disk_charged_bytes,
        disk_granted_bytes,
        wal_id,
        logical_capacity,
    } = stat;
    serde_json::json!({
        "tenant": base32_id::Short(*tenant).to_string(),
        "cell": base32_id::Short(*cell).to_string(),
        "capacity": capacity,
        "logical_capacity": logical_capacity,
        "used": used,
        "available": available,
        "public": public,
        "open": open,
        "own": own,
        "inherited": inherited,
        "own_extents": own_extents,
        "inherited_extents": inherited_extents,
        "committed": committed,
        "uploading": uploading,
        "placement_token": placement_token,
        "taken_token": taken_token,
        "taken_epoch": taken_epoch,
        "taken_unix_ms": taken_unix_ms,
        "uploaded": uploaded,
        "pending_upload_bytes": pending_upload_bytes,
        "oldest_pending_ms": oldest_pending_ms,
        "fsync": stat.fsync().as_str_name(),
        "ephemeral": ephemeral,
        "disk_bytes": disk_bytes,
        "disk_charged_bytes": disk_charged_bytes,
        "disk_granted_bytes": disk_granted_bytes,
        "wal_id": (!wal_id.is_empty()).then_some(wal_id),
    })
}

/// cladefs: what `GetCounters` answers, `counters`, every field by its name, its bucket's under
/// `object_storage`, as `counters` prints it (board 8585).
pub(super) fn counters_json(
    counters: &cladefs::cladefsd::control::proto::GetCountersResponse,
) -> serde_json::Value {
    let cladefs::cladefsd::control::proto::GetCountersResponse {
        maps,
        map_ns,
        faults,
        fault_ns,
        page_ins,
        page_in_bytes,
        fetched_bytes,
        reads,
        read_bytes,
        read_stored_bytes,
        prefetches,
        unpacks,
        object_storage,
        commits,
        commit_ns,
        commit_store_ns,
        commit_wait_ns,
        segment_closes,
        segment_close_ns,
    } = counters;
    fn ordered(
        map: &std::collections::HashMap<String, u64>,
    ) -> std::collections::BTreeMap<&str, u64> {
        map.iter().map(|(name, value)| (name.as_str(), *value)).collect()
    }
    let object_storage = object_storage.as_ref().map(|storage| {
        serde_json::json!({
            "requests": ordered(&storage.requests),
            "uploaded_bytes": ordered(&storage.uploaded_bytes),
            "downloaded_bytes": storage.downloaded_bytes,
            "failures": ordered(&storage.failures),
        })
    });
    serde_json::json!({
        "maps": maps,
        "map_ns": map_ns,
        "faults": faults,
        "fault_ns": fault_ns,
        "page_ins": page_ins,
        "page_in_bytes": page_in_bytes,
        "fetched_bytes": fetched_bytes,
        "reads": reads,
        "read_bytes": read_bytes,
        "read_stored_bytes": read_stored_bytes,
        "prefetches": prefetches,
        "unpacks": unpacks,
        "object_storage": object_storage,
        "commits": commits,
        "commit_ns": commit_ns,
        "commit_store_ns": commit_store_ns,
        "commit_wait_ns": commit_wait_ns,
        "segment_closes": segment_closes,
        "segment_close_ns": segment_close_ns,
    })
}

/// cladefs: `value`, as lines of a path through it, its keys and indices joined by dots, and a
/// value there that holds no other: what `stats` prints without `--json`.
fn flattened(value: &serde_json::Value) -> String {
    use serde_json::Value;
    fn lines(at: &str, value: &Value, out: &mut String) {
        let within =
            |name: &str| if at.is_empty() { name.to_owned() } else { format!("{at}.{name}") };
        match value {
            Value::Object(map) => {
                map.iter().for_each(|(name, value)| lines(&within(name), value, out))
            }
            Value::Array(values) => (values.iter().enumerate())
                .for_each(|(index, value)| lines(&within(&index.to_string()), value, out)),
            Value::String(text) => *out += &format!("{at} {text}\n"),
            value => *out += &format!("{at} {value}\n"),
        }
    }
    let mut out = String::new();
    lines("", value, &mut out);
    out
}

/// Formats a `DiskInfo` for `cladefsctl disks [--json]`.
pub(super) fn disk_json(disk: &cladefs::cladefsd::control::proto::DiskInfo) -> serde_json::Value {
    use cladefs::cladefsd::control::proto::{DiskHealthMode, DiskPlacementMode};
    let health = match disk.state() {
        DiskHealthMode::DiskHealthOnline => "online",
        DiskHealthMode::DiskHealthSuspect => "suspect",
        DiskHealthMode::DiskHealthOffline => "offline",
        DiskHealthMode::DiskHealthReturning => "returning",
    };
    let placement = match disk.placement() {
        DiskPlacementMode::DiskPlacementReadWrite => "read_write",
        DiskPlacementMode::DiskPlacementDrain => "drain",
        DiskPlacementMode::DiskPlacementReadOnly => "read_only",
    };
    let opt = |v: u64| (v != 0).then_some(v);
    serde_json::json!({
        "id": disk.id,
        "device": disk.device,
        "health": health,
        "placement": placement,
        "size_bytes": disk.size_bytes,
        "free_bytes": disk.free_bytes,
        "cap_bytes": opt(disk.cap_bytes),
        "headroom_bytes": disk.headroom_bytes,
        "allowance_bytes": disk.allowance_bytes,
        "cells_bytes": disk.cells_bytes,
        "reserved_bytes": disk.reserved_bytes,
        "cache_bytes": disk.cache_bytes,
        "cache_cap_bytes": opt(disk.cache_cap_bytes),
        "spare_bytes": disk.spare_bytes,
        "under_pressure": disk.under_pressure,
        "dirty_budget_bytes": opt(disk.dirty_budget_bytes),
        "wal_id": (!disk.wal_id.is_empty()).then_some(&disk.wal_id),
        "wal_used_bytes": disk.wal_used_bytes,
        "wal_max_bytes": opt(disk.wal_max_bytes),
    })
}

/// The two control RPCs return distinct messages with the same columns.
pub(super) struct Export {
    tenant: u64,
    cell: u64,
    version: u64,
    address: String,
    read_only: bool,
    tls: bool,
    connections: u64,
    bytes_sent: u64,
    bytes_received: u64,
    errors: u64,
}

macro_rules! export_row {
    ($message:ty) => {
        impl From<$message> for Export {
            fn from(e: $message) -> Self {
                Self {
                    tenant: e.tenant,
                    cell: e.cell,
                    version: e.version,
                    address: e.address,
                    read_only: e.read_only,
                    tls: e.tls,
                    connections: e.connections,
                    bytes_sent: e.bytes_sent,
                    bytes_received: e.bytes_received,
                    errors: e.errors,
                }
            }
        }
    };
}

export_row!(cladefs::cladefsd::control::proto::Export9p);
export_row!(cladefs::cladefsd::control::proto::ExportNfs);

pub(super) fn print_exports(exports: Vec<impl Into<Export>>, json: bool) -> anyhow::Result<()> {
    let exports = exports.into_iter().map(Into::<Export>::into);
    if json {
        let rows: Vec<_> = exports
            .map(|e| {
                serde_json::json!({
                    "tenant": e.tenant,
                    "cell": e.cell,
                    "version": e.version,
                    "address": e.address,
                    "read_only": e.read_only,
                    "tls": e.tls,
                    "connections": e.connections,
                    "bytes_sent": e.bytes_sent,
                    "bytes_received": e.bytes_received,
                    "errors": e.errors,
                })
            })
            .collect();
        println!("{}", serde_json::to_string(&rows)?);
    } else {
        for e in exports {
            let cell = cladefs::CellId { tenant: e.tenant, id: e.cell };
            let mode = if e.read_only { "ro" } else { "rw" };
            let transport = if e.tls { "mtls" } else { "tcp" };
            println!(
                "{cell} {:x} {} {mode} {transport} conns={} tx={} rx={} errors={}",
                e.version, e.address, e.connections, e.bytes_sent, e.bytes_received, e.errors
            );
        }
    }
    Ok(())
}

/// Formats a [`bucket_cell::upgrade::Report`] for human and script consumption.
pub(super) fn sweep_storage_lines(report: &bucket_cell::upgrade::Report) -> String {
    use std::fmt::Write as _;
    let join_versions = |vs: &std::collections::BTreeSet<u32>| -> String {
        vs.iter().map(u32::to_string).collect::<Vec<_>>().join(" ")
    };
    let mut out = String::new();
    let _ = writeln!(out, "dry_run {}", u8::from(report.dry_run));
    let _ = writeln!(out, "storage_from {}", report.storage_from);
    let _ = writeln!(out, "storage_to {}", report.storage_to);
    let _ = writeln!(out, "target_format {}", report.target_format);
    let _ =
        writeln!(out, "storage_versions_before {}", join_versions(&report.storage_versions_before));
    let _ =
        writeln!(out, "storage_versions_after {}", join_versions(&report.storage_versions_after));
    let _ = writeln!(out, "storage_versions_shrunk {}", u8::from(report.storage_versions_shrunk));
    let _ = writeln!(out, "objects_scanned {}", report.objects_scanned);
    let _ = writeln!(out, "objects_current {}", report.objects_current);
    let _ = writeln!(out, "objects_rewritten {}", report.objects_rewritten);
    let _ = writeln!(out, "failed {}", report.failed.len());
    let _ = writeln!(out, "unknown {}", report.unknown_keys.len());
    for (&sv, summary) in &report.by_storage_version {
        let kinds: Vec<String> = summary.by_kind.iter().map(|(k, n)| format!("{k}={n}")).collect();
        let _ = writeln!(
            out,
            "storage_version {sv} objects={} {}",
            summary.objects.len(),
            kinds.join(" ")
        );
        if report.dry_run {
            for obj in &summary.objects {
                let _ = writeln!(
                    out,
                    "  storage_version={sv} format={} kind={} key={}",
                    obj.format, obj.kind, obj.key
                );
            }
        }
    }
    for f in &report.failed {
        let _ = writeln!(
            out,
            "failed_object kind={} format={} storage_version={} key={} reason={}",
            f.kind,
            f.format.map_or_else(|| "-".to_owned(), |v| v.to_string()),
            f.storage_version.map_or_else(|| "-".to_owned(), |v| v.to_string()),
            f.key,
            f.reason
        );
    }
    for key in &report.unknown_keys {
        let _ = writeln!(out, "unknown_key {key}");
    }
    out
}
