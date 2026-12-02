// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Per-VM cgroup v2 leaf placement on Linux so `machined`'s embedded `cladefsd` TMO+zram governor
//! can observe each Firecracker VM's PSI (`memory.pressure`) and proactively compress cold pages
//! into zram via `memory.reclaim`.
//!
//! Each VM is placed in a leaf directory outside `machined`'s own cgroup (because `cladefsd`'s
//! governor intentionally skips its own cgroup and ancestors) with `+memory` enabled and
//! `memory.swap.max` left unrestricted. On VM teardown the empty leaf directory is removed.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const DEFAULT_BASE_NAME: &str = "machined-vms";

static NEXT_LEAF: AtomicU64 = AtomicU64::new(1);

/// A per-VM cgroup v2 leaf directory. Dropping removes the leaf directory once the Firecracker
/// process has exited.
#[derive(Debug)]
pub(crate) struct VmCgroup {
    path: PathBuf,
}

impl VmCgroup {
    /// Places `pid` into its own cgroup v2 leaf under `base_override` (or
    /// `/sys/fs/cgroup/machined-vms` by default).
    ///
    /// Returns `Ok(Some(VmCgroup))` when placement succeeded with an active memory controller,
    /// `Ok(None)` when the host environment does not permit cgroup v2 creation (e.g. unprivileged
    /// unit tests) after logging a warning, and `Err` only if an explicit `base_override` was
    /// configured and failed.
    pub(crate) fn attach(
        base_override: Option<&Path>,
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
            Err(err) if explicit => Err(format!(
                "placing VM {machine_name:?} (pid {pid}) into cgroup {}: {err}",
                base.display()
            )),
            Err(err) => {
                log::warn!(
                    "machined: could not place VM {machine_name:?} (pid {pid}) into per-VM cgroup \
                     v2 leaf under {} (TMO+zram proactive reclaim inactive for this VM): {err}",
                    base.display()
                );
                Ok(None)
            }
        }
    }

    /// Removes the leaf cgroup directory (best effort; retries briefly while the kernel reaps the
    /// exiting task from `cgroup.procs`).
    pub(crate) fn cleanup(&self) {
        for _ in 0..10 {
            match fs::remove_dir(&self.path) {
                Ok(()) => return,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return,
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(10)),
            }
        }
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
    let leaf_name = format!("{safe_name}-{}-{seq}", std::process::id());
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
    // Move Firecracker into the leaf cgroup.
    if let Err(e) = fs::write(leaf.join("cgroup.procs"), format!("{pid}\n")) {
        let _ = fs::remove_dir(&leaf);
        return Err(e);
    }
    // Verify the memory controller and PSI are active on this leaf.
    if !leaf.join("memory.current").exists() || !leaf.join("memory.pressure").exists() {
        let _ = fs::remove_dir(&leaf);
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "cgroup {} is missing memory.current or memory.pressure (+memory not delegated)",
                leaf.display()
            ),
        ));
    }
    Ok(VmCgroup { path: leaf })
}

fn enable_memory_subtree(dir: &Path) {
    let sc = dir.join("cgroup.subtree_control");
    if let Ok(cur) = fs::read_to_string(&sc)
        && !cur.split_whitespace().any(|c| c == "memory")
    {
        let _ = fs::write(&sc, "+memory\n");
    }
}

fn read_self_cgroup_rel() -> Option<String> {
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
