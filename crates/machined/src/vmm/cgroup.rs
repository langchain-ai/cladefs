// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Per-VM cgroup v2 leaf placement on Linux so `machined`'s embedded `cladefsd` TMO+zram governor
//! can observe each Firecracker VM's PSI (`memory.pressure`) and proactively compress cold pages
//! into zram via `memory.reclaim`.
//!
//! Each VM is placed in a leaf directory outside `machined`'s own cgroup (because `cladefsd`'s
//! governor intentionally skips its own cgroup and ancestors) with `+memory` enabled and
//! `memory.swap.max` left unrestricted. Placement fails hard by default unless the operator
//! explicitly opted into `allow_ungoverned_cgroup` (`--allow-ungoverned-cgroup`). On VM teardown
//! the empty leaf directory is removed, and stale empty leaves from a previous crash are swept on
//! `machined` startup.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const DEFAULT_BASE_NAME: &str = "machined-vms";
/// Prefix on every leaf cgroup directory created by `machined`, so startup cleanup never touches
/// unrelated sibling directories in a shared cgroup parent.
const LEAF_PREFIX: &str = "machined-vm-";

static NEXT_LEAF: AtomicU64 = AtomicU64::new(1);

/// A per-VM cgroup v2 leaf directory. Dropping removes the leaf directory once the Firecracker
/// process has exited.
#[derive(Debug)]
pub(crate) struct VmCgroup {
    path: PathBuf,
}

impl VmCgroup {
    /// Sweeps stale empty `machined`-owned leaf directories (`machined-vm-*`) left under
    /// `base_override` (or `/sys/fs/cgroup/machined-vms`) by an earlier crashed `machined`
    /// instance. Validates that `base` is a verified subdirectory inside unified cgroup v2 before
    /// traversing it, and ignores any non-owned or occupied directory.
    pub(crate) fn sweep_stale_leaves(base_override: Option<&Path>) {
        let root = Path::new(CGROUP_ROOT);
        if !root.join("cgroup.controllers").exists() {
            return;
        }
        let base = match base_override {
            Some(p) => p.to_path_buf(),
            None => root.join(DEFAULT_BASE_NAME),
        };
        let Ok(canon_root) = fs::canonicalize(root) else {
            return;
        };
        let Ok(canon_base) = fs::canonicalize(&base) else {
            return;
        };
        let Ok(rel) = canon_base.strip_prefix(&canon_root) else {
            return;
        };
        if rel.as_os_str().is_empty() {
            return;
        }
        let Ok(entries) = fs::read_dir(&canon_base) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            if !name.to_string_lossy().starts_with(LEAF_PREFIX) {
                continue;
            }
            let path = entry.path();
            if path.is_dir() {
                // Cleanup only. The path may already be gone.
                let _ = fs::remove_dir(&path);
            }
        }
    }

    /// Places `pid` into its own cgroup v2 leaf under `base_override` (or
    /// `/sys/fs/cgroup/machined-vms` by default).
    ///
    /// Fails hard whenever placement or `+memory` / PSI verification fails, unless
    /// `allow_ungoverned` is explicitly `true` (and no explicit `base_override` was requested), in
    /// which case it logs a warning and returns `Ok(None)`.
    pub(crate) fn attach(
        base_override: Option<&Path>,
        allow_ungoverned: bool,
        machine_name: &str,
        pid: u32,
    ) -> Result<Option<Self>, String> {
        let explicit = base_override.is_some();
        let base = match base_override {
            Some(p) => p.to_path_buf(),
            None => Path::new(CGROUP_ROOT).join(DEFAULT_BASE_NAME),
        };
        match attach_inner(&base, machine_name, pid) {
            Ok(cg) => Ok(Some(cg)),
            Err(err) if allow_ungoverned && !explicit => {
                log::warn!(
                    "machined: could not place VM {machine_name:?} (pid {pid}) into per-VM cgroup \
                     v2 leaf under {} (running ungoverned per --allow-ungoverned-cgroup): {err}",
                    base.display()
                );
                Ok(None)
            }
            Err(err) => Err(format!(
                "placing VM {machine_name:?} (pid {pid}) into cgroup {}: {err} \
                 (pass --allow-ungoverned-cgroup to run without TMO+zram per-VM reclaim)",
                base.display()
            )),
        }
    }

    /// Removes the leaf cgroup directory (best effort; retries briefly while the kernel reaps the
    /// exiting task from `cgroup.procs`).
    pub(crate) fn cleanup(&self) {
        for _ in 0..20 {
            match fs::remove_dir(&self.path) {
                Ok(()) => return,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return,
                // Retry removal after the kernel releases the cgroup.
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(10)),
            }
        }
        // Cleanup only. The path may already be gone.
        let _ = fs::remove_dir(&self.path);
    }
}

impl Drop for VmCgroup {
    fn drop(&mut self) {
        self.cleanup();
    }
}

fn attach_inner(base: &Path, machine_name: &str, pid: u32) -> io::Result<VmCgroup> {
    let root = Path::new(CGROUP_ROOT);
    if !root.join("cgroup.controllers").exists() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "/sys/fs/cgroup is not a unified cgroup v2 hierarchy",
        ));
    }
    let rel_base = base.strip_prefix(root).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("cgroup base {} must be under {CGROUP_ROOT}", base.display()),
        )
    })?;
    if rel_base.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cgroup base must be a subdirectory under /sys/fs/cgroup",
        ));
    }

    // Ensure our own cgroup is not an ancestor or equal to the leaf we create (cladefsd's governor
    // skips its own cgroup and ancestors).
    let own_rel = read_self_cgroup_rel();

    // Walk from `/sys/fs/cgroup` down to `base`, creating directories and enabling `+memory` on
    // each parent's `cgroup.subtree_control`.
    let mut cur = root.to_path_buf();
    enable_memory_subtree(&cur);
    for comp in rel_base.components() {
        cur.push(comp);
        match fs::create_dir(&cur) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        enable_memory_subtree(&cur);
    }

    let seq = NEXT_LEAF.fetch_add(1, Ordering::Relaxed);
    let safe_name: String = machine_name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') { c } else { '_' })
        .take(48)
        .collect();
    let leaf_name = format!("{LEAF_PREFIX}{safe_name}-{}-{seq}", std::process::id());
    let leaf = base.join(&leaf_name);
    if let Some(own) = &own_rel {
        let leaf_rel = leaf.strip_prefix(root).unwrap_or(&leaf).to_string_lossy();
        if own == leaf_rel.as_ref() || own.starts_with(&format!("{leaf_rel}/")) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("VM cgroup {leaf_rel} overlaps machined's own cgroup {own}"),
            ));
        }
    }
    fs::create_dir_all(&leaf)?;
    // Verify the memory controller and PSI are active BEFORE migrating `pid` into the leaf, so on
    // failure the empty leaf can be removed immediately without stranding an occupied directory.
    if !leaf.join("memory.current").exists() || !leaf.join("memory.pressure").exists() {
        // Cleanup only. The path may already be gone.
        let _ = fs::remove_dir(&leaf);
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "cgroup {} is missing memory.current or memory.pressure (+memory not delegated)",
                leaf.display()
            ),
        ));
    }
    // Move Firecracker into the verified leaf cgroup.
    if let Err(e) = fs::write(leaf.join("cgroup.procs"), format!("{pid}\n")) {
        // Cleanup only. The path may already be gone.
        let _ = fs::remove_dir(&leaf);
        return Err(e);
    }
    Ok(VmCgroup { path: leaf })
}

fn enable_memory_subtree(dir: &Path) {
    let sc = dir.join("cgroup.subtree_control");
    if let Ok(cur) = fs::read_to_string(&sc)
        && !cur.split_whitespace().any(|c| c == "memory")
    {
        // The subsequent controller file check determines availability.
        let _ = fs::write(&sc, "+memory\n");
    }
}

fn read_self_cgroup_rel() -> Option<String> {
    // No readable cgroup location means no usable delegation.
    let raw = fs::read_to_string("/proc/self/cgroup").ok()?;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            let trimmed = rest.trim().trim_matches('/');
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}
