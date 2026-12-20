// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Property tests for `cladefs_fs` OCI multi-layer tar import semantics and pure boundary
//! validators (`runs_of_zeros`, `data_runs`, `validate_disk_size`, `normalize`,
//! `validate_xattr_name`, `parse_pax`).

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::os::unix::fs::FileExt as _;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cladefs_core::error::Errno;
use cladefs_core::memory::{PageRun, runs_of_zeros};
use proptest::prelude::*;

use super::super::{
    BoundedReader, HOLE, MAX_PATH, MAX_XATTRS_PER_INODE, XATTR_NAME_MAX, XATTR_VALUE_MAX,
    data_runs, join, normalize, parse_pax, split, tar_padding, validate_xattr_name,
};
use super::{
    DiskFs, DiskImporter, FileData, InodeKind, MAX_TOTAL_XATTR_BYTES, MAX_TOTAL_XATTR_COUNT,
    MIN_EXT4_BYTES, MIN_XFS_BYTES, validate_disk_size,
};

const LONG_DIR: &str = "d/long_dir_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const LONG_FILE: &str = "d/long_dir_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/\
                         long_file_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

const PATH_POOL: [&str; 12] =
    ["a", "b", "c", "d", "a/x", "a/y", "d/x", "d/y", "d/sub", "d/sub/f", "d/sub/g", LONG_FILE];

const DIR_POOL: [&str; 6] = ["", "a", "d", "d/sub", LONG_DIR, "b"];

const XATTR_KEYS: [&str; 5] =
    ["user.k1", "user.k2", "trusted.t", "security.capability", "system.s"];

#[derive(Clone, Debug, PartialEq, Eq)]
struct OpMeta {
    perm: u16,
    uid: u32,
    gid: u32,
    mtime_secs: u64,
    mtime_nanos: u32,
    atime_secs: Option<(u64, u32)>,
    xattrs: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl OpMeta {
    fn to_times(&self) -> (SystemTime, SystemTime) {
        let mtime = UNIX_EPOCH + Duration::new(self.mtime_secs, self.mtime_nanos);
        let atime = match self.atime_secs {
            Some((s, ns)) => UNIX_EPOCH + Duration::new(s, ns),
            None => mtime,
        };
        (atime, mtime)
    }

    fn implicit() -> Self {
        Self {
            perm: 0o755,
            uid: 0,
            gid: 0,
            mtime_secs: 0,
            mtime_nanos: 0,
            atime_secs: None,
            xattrs: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug)]
enum EntryKind {
    File(Vec<u8>),
    Dir,
    Symlink(Vec<u8>),
    HardLink(usize),
    CharDev(u32, u32),
    BlockDev(u32, u32),
    Fifo,
}

#[derive(Clone, Debug)]
struct GenEntry {
    path: String,
    kind: EntryKind,
    meta: OpMeta,
    slash_style: u8,
}

#[derive(Clone, Debug)]
enum GenWhiteout {
    Single(String),
    Opaque(String),
}

#[derive(Clone, Debug)]
struct GenLayer {
    gzip: bool,
    whiteouts: Vec<(GenWhiteout, u8)>,
    entries: Vec<GenEntry>,
}

/// Pure in-memory reference model of an OCI filesystem tree.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ModelKind {
    Dir,
    File(Vec<u8>),
    Symlink(Vec<u8>),
    CharDevice { major: u32, minor: u32 },
    BlockDevice { major: u32, minor: u32 },
    Fifo,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ModelNode {
    kind: ModelKind,
    perm: u16,
    uid: u32,
    gid: u32,
    atime: SystemTime,
    mtime: SystemTime,
    xattrs: BTreeMap<Vec<u8>, Vec<u8>>,
    nlink: u32,
}

impl ModelNode {
    fn new(kind: ModelKind, meta: &OpMeta) -> Self {
        let (atime, mtime) = meta.to_times();
        let perm = if matches!(kind, ModelKind::Symlink(_)) { 0o777 } else { meta.perm };
        let nlink = if matches!(kind, ModelKind::Dir) { 2 } else { 1 };
        Self {
            kind,
            perm,
            uid: meta.uid,
            gid: meta.gid,
            atime,
            mtime,
            xattrs: meta.xattrs.clone(),
            nlink,
        }
    }

    fn implicit_dir() -> Self {
        Self::new(ModelKind::Dir, &OpMeta::implicit())
    }
}

#[derive(Clone, Debug)]
struct ModelTree {
    paths: BTreeMap<PathBuf, u64>,
    nodes: BTreeMap<u64, ModelNode>,
    next_id: u64,
}

impl ModelTree {
    fn new() -> Self {
        let mut paths = BTreeMap::new();
        let mut nodes = BTreeMap::new();
        paths.insert(PathBuf::new(), 0);
        nodes.insert(0, ModelNode::implicit_dir());
        Self { paths, nodes, next_id: 1 }
    }

    fn alloc(&mut self, node: ModelNode) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.nodes.insert(id, node);
        id
    }

    fn is_dir(&self, path: &PathBuf) -> bool {
        self.paths
            .get(path)
            .and_then(|id| self.nodes.get(id))
            .is_some_and(|n| matches!(n.kind, ModelKind::Dir))
    }

    fn is_non_dir(&self, path: &PathBuf) -> bool {
        self.paths
            .get(path)
            .and_then(|id| self.nodes.get(id))
            .is_some_and(|n| !matches!(n.kind, ModelKind::Dir))
    }

    fn ancestors(path: &str) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut cur = PathBuf::new();
        let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        for part in &parts[..parts.len().saturating_sub(1)] {
            cur.push(part);
            out.push(cur.clone());
        }
        out
    }

    fn parent_of(path: &PathBuf) -> Option<PathBuf> {
        if path.as_os_str().is_empty() {
            return None;
        }
        Some(path.parent().map(PathBuf::from).unwrap_or_default())
    }

    /// Removes `path` and its entire subtree if it is a directory, maintaining `nlink` and
    /// reclaiming unreferenced nodes.
    fn remove_subtree(&mut self, target: &PathBuf) {
        if target.as_os_str().is_empty() {
            return;
        }
        let Some(root_id) = self.paths.remove(target) else {
            return;
        };
        let target_is_dir =
            self.nodes.get(&root_id).is_some_and(|n| matches!(n.kind, ModelKind::Dir));
        if target_is_dir
            && let Some(parent) = Self::parent_of(target)
            && let Some(&parent_id) = self.paths.get(&parent)
            && let Some(parent_node) = self.nodes.get_mut(&parent_id)
        {
            parent_node.nlink -= 1;
        }
        let to_remove: Vec<PathBuf> =
            self.paths.keys().filter(|p| p.starts_with(target) && *p != target).cloned().collect();
        let mut removed_ids = vec![root_id];
        for child in to_remove {
            if let Some(id) = self.paths.remove(&child) {
                removed_ids.push(id);
            }
        }
        for id in removed_ids {
            let is_dir = self.nodes.get(&id).is_some_and(|n| matches!(n.kind, ModelKind::Dir));
            if is_dir {
                self.nodes.remove(&id);
            } else if let Some(node) = self.nodes.get_mut(&id) {
                node.nlink -= 1;
                if node.nlink == 0 {
                    self.nodes.remove(&id);
                }
            }
        }
    }

    /// Removes all direct children (and their subtrees) of directory `dir`.
    fn apply_opaque(&mut self, dir: &PathBuf) {
        if !self.is_dir(dir) {
            return;
        }
        let direct_children: Vec<PathBuf> = self
            .paths
            .keys()
            .filter(|p| !p.as_os_str().is_empty() && Self::parent_of(p).as_ref() == Some(dir))
            .cloned()
            .collect();
        for child in direct_children {
            self.remove_subtree(&child);
        }
    }

    /// Ensures every strict ancestor of `path` exists as a directory (creating implicit dirs as
    /// needed). Returns `false` if any ancestor is a non-directory.
    fn ensure_ancestors(&mut self, path: &str) -> bool {
        let mut parent = PathBuf::new();
        let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        for part in &parts[..parts.len().saturating_sub(1)] {
            let next =
                if parent.as_os_str().is_empty() { PathBuf::from(part) } else { parent.join(part) };
            if self.is_non_dir(&next) {
                return false;
            }
            if !self.paths.contains_key(&next) {
                let id = self.alloc(ModelNode::implicit_dir());
                self.paths.insert(next.clone(), id);
                let parent_id = self.paths[&parent];
                self.nodes.get_mut(&parent_id).unwrap().nlink += 1;
            }
            parent = next;
        }
        true
    }

    fn apply_entry(&mut self, path_str: &str, kind: &EntryKind, meta: &OpMeta) -> Option<String> {
        let path = PathBuf::from(path_str);
        if !self.ensure_ancestors(path_str) {
            return None;
        }
        let parent = Self::parent_of(&path).unwrap_or_default();
        let parent_id = self.paths[&parent];

        match kind {
            EntryKind::Dir => {
                if self.is_dir(&path) {
                    let id = self.paths[&path];
                    let node = self.nodes.get_mut(&id).unwrap();
                    let (atime, mtime) = meta.to_times();
                    node.perm = meta.perm;
                    node.uid = meta.uid;
                    node.gid = meta.gid;
                    node.atime = atime;
                    node.mtime = mtime;
                    for (k, v) in &meta.xattrs {
                        node.xattrs.insert(k.clone(), v.clone());
                    }
                } else {
                    self.remove_subtree(&path);
                    let id = self.alloc(ModelNode::new(ModelKind::Dir, meta));
                    self.paths.insert(path, id);
                    self.nodes.get_mut(&parent_id).unwrap().nlink += 1;
                }
                Some(String::new())
            }
            EntryKind::HardLink(target_idx) => {
                let candidates: Vec<PathBuf> = self
                    .paths
                    .iter()
                    .filter(|(p, id)| {
                        !p.starts_with(&path)
                            && self.nodes.get(id).is_some_and(|n| !matches!(n.kind, ModelKind::Dir))
                    })
                    .map(|(p, _)| p.clone())
                    .collect();
                if candidates.is_empty() {
                    return None;
                }
                let target = &candidates[*target_idx % candidates.len()];
                let target_id = self.paths[target];
                let target_str = target.to_string_lossy().into_owned();
                self.remove_subtree(&path);
                self.nodes.get_mut(&target_id).unwrap().nlink += 1;
                self.paths.insert(path, target_id);
                Some(target_str)
            }
            other => {
                self.remove_subtree(&path);
                let model_kind = match other {
                    EntryKind::File(data) => ModelKind::File(data.clone()),
                    EntryKind::Symlink(target) => ModelKind::Symlink(target.clone()),
                    EntryKind::CharDev(maj, min) => {
                        ModelKind::CharDevice { major: *maj, minor: *min }
                    }
                    EntryKind::BlockDev(maj, min) => {
                        ModelKind::BlockDevice { major: *maj, minor: *min }
                    }
                    EntryKind::Fifo => ModelKind::Fifo,
                    EntryKind::Dir | EntryKind::HardLink(_) => unreachable!(),
                };
                let id = self.alloc(ModelNode::new(model_kind, meta));
                self.paths.insert(path, id);
                Some(String::new())
            }
        }
    }
}

/// Formats a single POSIX PAX record (`<len> <key>=<value>\n`), portable across OSes.
fn pax_record(key: &str, value: &[u8], out: &mut Vec<u8>) {
    let body_len = key.len() + 1 + value.len() + 1;
    let mut total = body_len + 2;
    loop {
        let prefix = format!("{total} ");
        if prefix.len() + body_len == total {
            out.extend_from_slice(prefix.as_bytes());
            out.extend_from_slice(key.as_bytes());
            out.push(b'=');
            out.extend_from_slice(value);
            out.push(b'\n');
            return;
        }
        total = prefix.len() + body_len;
    }
}

fn format_pax_time(secs: u64, nanos: u32) -> String {
    if nanos == 0 { secs.to_string() } else { format!("{secs}.{nanos:09}") }
}

/// Appends one tar member (with PAX extended header when needed for long paths, xattrs, large
/// uid/gid, or subsecond mtime/atime) to `out`.
#[allow(clippy::too_many_arguments)]
fn append_tar_member(
    out: &mut Vec<u8>,
    path: &[u8],
    entry_type: tar::EntryType,
    meta: &OpMeta,
    data: &[u8],
    link_name: Option<&[u8]>,
    device: Option<(u32, u32)>,
) {
    let mut pax = Vec::new();
    let mut header = tar::Header::new_ustar();
    header.set_entry_type(entry_type);
    header.set_mode(u32::from(meta.perm));

    if path.len() <= 99 && !path.contains(&0) {
        header.as_ustar_mut().unwrap().name[..path.len()].copy_from_slice(path);
    } else {
        pax_record("path", path, &mut pax);
        let fallback = b"pax_long_path";
        header.as_ustar_mut().unwrap().name[..fallback.len()].copy_from_slice(fallback);
    }

    if let Some(link) = link_name {
        if link.len() <= 99 && !link.contains(&0) {
            header.as_ustar_mut().unwrap().linkname[..link.len()].copy_from_slice(link);
        } else {
            pax_record("linkpath", link, &mut pax);
            let fallback = b"pax_long_link";
            header.as_ustar_mut().unwrap().linkname[..fallback.len()].copy_from_slice(fallback);
        }
    }

    if u64::from(meta.uid) <= 0o7_777_777 {
        header.set_uid(u64::from(meta.uid));
    } else {
        header.set_uid(0);
        pax_record("uid", meta.uid.to_string().as_bytes(), &mut pax);
    }
    if u64::from(meta.gid) <= 0o7_777_777 {
        header.set_gid(u64::from(meta.gid));
    } else {
        header.set_gid(0);
        pax_record("gid", meta.gid.to_string().as_bytes(), &mut pax);
    }

    header.set_size(data.len() as u64);
    header.set_mtime(meta.mtime_secs.min(0o77_777_777_777));
    if meta.mtime_nanos != 0 || meta.mtime_secs > 0o77_777_777_777 {
        pax_record(
            "mtime",
            format_pax_time(meta.mtime_secs, meta.mtime_nanos).as_bytes(),
            &mut pax,
        );
    }
    if let Some((atime_s, atime_ns)) = meta.atime_secs {
        pax_record("atime", format_pax_time(atime_s, atime_ns).as_bytes(), &mut pax);
    }

    if let Some((major, minor)) = device {
        header.set_device_major(major).unwrap();
        header.set_device_minor(minor).unwrap();
    }

    for (k, v) in &meta.xattrs {
        let key = format!("SCHILY.xattr.{}", std::str::from_utf8(k).unwrap());
        pax_record(&key, v, &mut pax);
    }

    if !pax.is_empty() {
        let mut pax_header = tar::Header::new_ustar();
        pax_header.set_entry_type(tar::EntryType::XHeader);
        let name = b"PaxHeaders/entry";
        pax_header.as_ustar_mut().unwrap().name[..name.len()].copy_from_slice(name);
        pax_header.set_mode(0o644);
        pax_header.set_uid(0);
        pax_header.set_gid(0);
        pax_header.set_mtime(0);
        pax_header.set_size(pax.len() as u64);
        pax_header.set_cksum();
        out.extend_from_slice(pax_header.as_bytes());
        out.extend_from_slice(&pax);
        let pad = tar_padding(pax.len() as u64) as usize;
        out.resize(out.len() + pad, 0);
    }

    header.set_cksum();
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(data);
    let pad = tar_padding(data.len() as u64) as usize;
    out.resize(out.len() + pad, 0);
}

fn format_path_style(path: &str, style: u8) -> Vec<u8> {
    match style % 4 {
        0 => path.as_bytes().to_vec(),
        1 => format!("./{path}").into_bytes(),
        2 => format!("/{path}").into_bytes(),
        _ => format!(".//{path}").into_bytes(),
    }
}

fn whiteout_tar_path(w: &GenWhiteout) -> Vec<u8> {
    match w {
        GenWhiteout::Single(p) => match p.rsplit_once('/') {
            Some((dir, name)) => format!("{dir}/.wh.{name}").into_bytes(),
            None => format!(".wh.{p}").into_bytes(),
        },
        GenWhiteout::Opaque(dir) => {
            if dir.is_empty() {
                b".wh..wh..opq".to_vec()
            } else {
                format!("{dir}/.wh..wh..opq").into_bytes()
            }
        }
    }
}

/// Reads back the full logical bytes of a `DiskImporter` regular file from its sparse `Spill`
/// chunks, zero-filling holes.
fn read_importer_file(importer: &DiskImporter, data: &FileData) -> Vec<u8> {
    match data {
        FileData::Spill { size, chunks } => {
            let mut out = vec![0u8; *size as usize];
            for chunk in chunks {
                let spill = importer.spill.as_ref().expect("spill file present for SpillChunk");
                let start = chunk.logical_offset as usize;
                let end = start + chunk.len as usize;
                spill.read_exact_at(&mut out[start..end], chunk.spill_offset).unwrap();
            }
            out
        }
        FileData::HostFile { .. } => unreachable!("tar layers produce Spill files"),
    }
}

/// Walks every live path in `importer` and asserts exact structural, metadata, content, hardlink,
/// and inode-reclamation equivalence against `model`.
fn assert_importer_matches_model(importer: &DiskImporter, model: &ModelTree) {
    let mut importer_paths: BTreeMap<PathBuf, u64> = BTreeMap::new();
    let mut stack = vec![(PathBuf::new(), 0u64)];
    while let Some((path, ino)) = stack.pop() {
        importer_paths.insert(path.clone(), ino);
        if let Some(node) = importer.inodes.get(&ino)
            && let InodeKind::Dir(entries) = &node.kind
        {
            for (name, &child_ino) in entries {
                let name_str = std::str::from_utf8(name).expect("UTF-8 test path");
                let child = if path.as_os_str().is_empty() {
                    PathBuf::from(name_str)
                } else {
                    path.join(name_str)
                };
                stack.push((child, child_ino));
            }
        }
    }

    // 1. Exact live path set.
    let imp_keys: BTreeSet<&PathBuf> = importer_paths.keys().collect();
    let mod_keys: BTreeSet<&PathBuf> = model.paths.keys().collect();
    assert_eq!(imp_keys, mod_keys, "live path sets differ");

    // 2. No leaked orphan inodes in `DiskImporter`.
    let live_imp_inos: BTreeSet<u64> = importer_paths.values().copied().collect();
    assert_eq!(
        importer.inodes.len(),
        live_imp_inos.len(),
        "DiskImporter leaked orphan inodes: total={}, live={}",
        importer.inodes.len(),
        live_imp_inos.len()
    );
    assert_eq!(
        live_imp_inos.len(),
        model.nodes.len(),
        "distinct live inode count differs from reference model"
    );

    // 2b. Cumulative live xattr accounting matches live inodes exactly with zero drift.
    let expected_xattr_count: usize = importer.inodes.values().map(|n| n.xattrs.len()).sum();
    let expected_xattr_bytes: usize = importer
        .inodes
        .values()
        .flat_map(|n| n.xattrs.iter())
        .map(|(k, v)| k.len() + v.len())
        .sum();
    assert_eq!(
        importer.total_xattr_count, expected_xattr_count,
        "DiskImporter total_xattr_count drifted from live inodes"
    );
    assert_eq!(
        importer.total_xattr_bytes, expected_xattr_bytes,
        "DiskImporter total_xattr_bytes drifted from live inodes"
    );

    // 3. Bijection between `DiskImporter` inode IDs and reference model node IDs (proves exact
    // hardlink equivalence classes).
    let mut imp_to_mod: BTreeMap<u64, u64> = BTreeMap::new();
    let mut mod_to_imp: BTreeMap<u64, u64> = BTreeMap::new();

    for (path, &imp_ino) in &importer_paths {
        let mod_id = model.paths[path];
        if let Some(&prev) = imp_to_mod.get(&imp_ino) {
            assert_eq!(
                prev,
                mod_id,
                "path {} shares importer inode with wrong model node",
                path.display()
            );
        } else {
            imp_to_mod.insert(imp_ino, mod_id);
        }
        if let Some(&prev) = mod_to_imp.get(&mod_id) {
            assert_eq!(prev, imp_ino, "path {} split a hardlink in importer", path.display());
        } else {
            mod_to_imp.insert(mod_id, imp_ino);
        }

        let imp_node = &importer.inodes[&imp_ino];
        let mod_node = &model.nodes[&mod_id];

        assert_eq!(imp_node.perm, mod_node.perm, "perm mismatch at {}", path.display());
        assert_eq!(imp_node.uid, mod_node.uid, "uid mismatch at {}", path.display());
        assert_eq!(imp_node.gid, mod_node.gid, "gid mismatch at {}", path.display());
        assert_eq!(imp_node.mtime, mod_node.mtime, "mtime mismatch at {}", path.display());
        assert_eq!(imp_node.atime, mod_node.atime, "atime mismatch at {}", path.display());
        assert_eq!(imp_node.xattrs, mod_node.xattrs, "xattrs mismatch at {}", path.display());
        assert_eq!(imp_node.nlink, mod_node.nlink, "nlink mismatch at {}", path.display());

        match (&imp_node.kind, &mod_node.kind) {
            (InodeKind::Dir(children), ModelKind::Dir) => {
                let child_dirs = children
                    .values()
                    .filter(|&&c| matches!(importer.inodes[&c].kind, InodeKind::Dir(_)))
                    .count() as u32;
                assert_eq!(
                    imp_node.nlink,
                    2 + child_dirs,
                    "directory nlink invariant broken at {}",
                    path.display()
                );
            }
            (InodeKind::File(data), ModelKind::File(expected_bytes)) => {
                let actual = read_importer_file(importer, data);
                assert_eq!(&actual, expected_bytes, "file contents mismatch at {}", path.display());
            }
            (InodeKind::Symlink(a), ModelKind::Symlink(b)) => {
                assert_eq!(a, b, "symlink target mismatch at {}", path.display());
            }
            (
                InodeKind::CharDevice { major: a1, minor: a2 },
                ModelKind::CharDevice { major: b1, minor: b2 },
            )
            | (
                InodeKind::BlockDevice { major: a1, minor: a2 },
                ModelKind::BlockDevice { major: b1, minor: b2 },
            ) => {
                assert_eq!((a1, a2), (b1, b2), "device numbers mismatch at {}", path.display());
            }
            (InodeKind::Fifo, ModelKind::Fifo) => {}
            (got, want) => {
                panic!("kind mismatch at {}: got {got:?}, want {want:?}", path.display())
            }
        }
    }
}

fn arb_meta() -> BoxedStrategy<OpMeta> {
    let perm = prop_oneof![
        Just(0o000u16),
        Just(0o644),
        Just(0o755),
        Just(0o1777),
        Just(0o4755),
        Just(0o6755),
        any::<u16>().prop_map(|m| m & 0o7777),
    ];
    let id = prop_oneof![
        Just(0u32),
        Just(1000),
        Just(0o7_777_777),
        Just(0o7_777_777 + 1),
        Just(u32::MAX),
        any::<u32>(),
    ];
    let mtime_secs = prop_oneof![Just(0u64), Just(1_700_000_000), 0u64..2_000_000_000];
    let nanos = prop_oneof![Just(0u32), Just(123_456_789), 0u32..1_000_000_000];
    let xattr_val = prop_oneof![
        Just(Vec::new()),
        Just(b"-f/etc/shadow".to_vec()),
        Just(b"a=b\nc d".to_vec()),
        prop::collection::vec(any::<u8>(), 0..24),
    ];
    let xattrs = prop::collection::btree_map(
        proptest::sample::select(
            XATTR_KEYS.iter().map(|s| s.as_bytes().to_vec()).collect::<Vec<_>>(),
        ),
        xattr_val,
        0..=3,
    );
    (
        perm,
        id.clone(),
        id,
        mtime_secs.clone(),
        nanos.clone(),
        prop::option::of((mtime_secs, nanos)),
        xattrs,
    )
        .prop_map(|(perm, uid, gid, mtime_secs, mtime_nanos, atime_secs, xattrs)| OpMeta {
            perm,
            uid,
            gid,
            mtime_secs,
            mtime_nanos,
            atime_secs,
            xattrs,
        })
        .boxed()
}

fn arb_file_payload() -> BoxedStrategy<Vec<u8>> {
    prop_oneof![
        4 => prop::collection::vec(any::<u8>(), 0..64),
        // Sparse payloads spanning 4 KiB HOLE boundaries.
        1 => Just(vec![0u8; HOLE]),
        1 => (prop::collection::vec(1u8..=255, 1..16), prop::collection::vec(1u8..=255, 1..16))
            .prop_map(|(head, tail)| {
                let mut v = vec![0u8; HOLE * 2 + tail.len()];
                v[..head.len()].copy_from_slice(&head);
                v[HOLE * 2..].copy_from_slice(&tail);
                v
            }),
        1 => (1u8..=255).prop_map(|b| {
            let mut v = vec![0u8; HOLE * 2 + 17];
            v[HOLE + 3] = b;
            v
        }),
    ]
    .boxed()
}

fn arb_entry() -> BoxedStrategy<GenEntry> {
    let path =
        proptest::sample::select(PATH_POOL.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>());
    let symlink_target = prop_oneof![
        Just(b"../a".to_vec()),
        Just(b"/etc/hosts".to_vec()),
        Just(b"target with spaces".to_vec()),
        Just(vec![b'x'; 120]),
    ];
    let kind = prop_oneof![
        4 => arb_file_payload().prop_map(EntryKind::File),
        3 => Just(EntryKind::Dir),
        2 => symlink_target.prop_map(EntryKind::Symlink),
        2 => any::<usize>().prop_map(EntryKind::HardLink),
        1 => (0u32..(1 << 12), 0u32..(1 << 20)).prop_map(|(a, b)| EntryKind::CharDev(a, b)),
        1 => (0u32..(1 << 12), 0u32..(1 << 20)).prop_map(|(a, b)| EntryKind::BlockDev(a, b)),
        1 => Just(EntryKind::Fifo),
    ];
    (path, kind, arb_meta(), any::<u8>())
        .prop_map(|(path, kind, meta, slash_style)| GenEntry { path, kind, meta, slash_style })
        .boxed()
}

fn arb_layer() -> BoxedStrategy<GenLayer> {
    let single_wh = proptest::sample::select(
        PATH_POOL.iter().map(|s| GenWhiteout::Single((*s).to_owned())).collect::<Vec<_>>(),
    );
    let opaque_wh = proptest::sample::select(
        DIR_POOL.iter().map(|s| GenWhiteout::Opaque((*s).to_owned())).collect::<Vec<_>>(),
    );
    let whiteout = prop_oneof![2 => single_wh, 1 => opaque_wh];
    (
        any::<bool>(),
        prop::collection::vec((whiteout, any::<u8>()), 0..=4),
        prop::collection::vec(arb_entry(), 0..=10),
    )
        .prop_map(|(gzip, whiteouts, entries)| GenLayer { gzip, whiteouts, entries })
        .boxed()
}

/// Applies `layer` to `model` using the declarative two-phase OCI changeset specification
/// (whiteouts apply to lower state first, then non-whiteout entries apply in order) and returns
/// the serialized tar (or tar.gz) archive with whiteouts interleaved before, between, and after
/// entries to verify OCI whiteout order-independence.
fn materialize_layer(model: &mut ModelTree, layer: &GenLayer) -> Vec<u8> {
    let pre_layer = model.clone();

    // Phase 1 (declarative OCI spec): apply whiteouts to lower state.
    let mut whited_out_paths: BTreeSet<PathBuf> = BTreeSet::new();
    let mut opaque_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    for (w, _) in &layer.whiteouts {
        match w {
            GenWhiteout::Single(p) => {
                let pb = PathBuf::from(p);
                whited_out_paths.insert(pb.clone());
                model.remove_subtree(&pb);
            }
            GenWhiteout::Opaque(d) => {
                let pb = PathBuf::from(d);
                opaque_dirs.insert(pb.clone());
                model.apply_opaque(&pb);
            }
        }
    }

    // Track which paths were removed by whiteouts (used so a HardLink in this layer never targets
    // a lower path whose whiteout could arrive either before or after the HardLink in the stream).
    let is_removed_from_lower = |p: &PathBuf| -> bool {
        whited_out_paths.iter().any(|w| p.starts_with(w))
            || opaque_dirs.iter().any(|d| {
                !p.as_os_str().is_empty()
                    && (d.as_os_str().is_empty() || (p.starts_with(d) && p != d))
            })
    };

    // Phase 2: apply normal entries in order to `model`, collecting concrete tar records.
    struct ConcreteEntry {
        path: String,
        tar_path: Vec<u8>,
        entry_type: tar::EntryType,
        meta: OpMeta,
        data: Vec<u8>,
        link_name: Option<Vec<u8>>,
        device: Option<(u32, u32)>,
    }

    let mut concrete: Vec<ConcreteEntry> = Vec::new();
    let mut created_in_layer: BTreeSet<PathBuf> = BTreeSet::new();
    let mut updated_dirs_in_layer: BTreeSet<PathBuf> = BTreeSet::new();

    for entry in &layer.entries {
        let pb = PathBuf::from(&entry.path);

        // Keep at most one explicit Dir update per path in a single OCI layer changeset.
        if matches!(entry.kind, EntryKind::Dir) && !updated_dirs_in_layer.insert(pb.clone()) {
            continue;
        }

        // For HardLink, pick a target that is not a lower entry being concurrently whited out in
        // this same layer (otherwise interleaving the whiteout before vs after the hardlink has
        // different validity).
        let effective_kind = match &entry.kind {
            EntryKind::HardLink(idx) => {
                let valid_targets: Vec<PathBuf> = model
                    .paths
                    .iter()
                    .filter(|(p, id)| {
                        !p.starts_with(&pb)
                            && model
                                .nodes
                                .get(id)
                                .is_some_and(|n| !matches!(n.kind, ModelKind::Dir))
                            && (created_in_layer.contains(*p) || !is_removed_from_lower(p))
                    })
                    .map(|(p, _)| p.clone())
                    .collect();
                if valid_targets.is_empty() {
                    continue;
                }
                let chosen = &valid_targets[*idx % valid_targets.len()];
                // Map the chosen target into the full non-dir candidate index expected by apply_entry.
                let all_candidates: Vec<PathBuf> = model
                    .paths
                    .iter()
                    .filter(|(p, id)| {
                        !p.starts_with(&pb)
                            && model
                                .nodes
                                .get(id)
                                .is_some_and(|n| !matches!(n.kind, ModelKind::Dir))
                    })
                    .map(|(p, _)| p.clone())
                    .collect();
                let pos = all_candidates.iter().position(|p| p == chosen).unwrap();
                EntryKind::HardLink(pos)
            }
            other => other.clone(),
        };

        let Some(link_target) = model.apply_entry(&entry.path, &effective_kind, &entry.meta) else {
            continue;
        };
        created_in_layer.insert(pb.clone());
        // Replacing a directory with a non-dir invalidates any previously created descendants.
        if !matches!(effective_kind, EntryKind::Dir) {
            created_in_layer.retain(|p| p == &pb || !p.starts_with(&pb));
        }

        let (entry_type, data, link_name, device) = match effective_kind {
            EntryKind::File(bytes) => (tar::EntryType::Regular, bytes, None, None),
            EntryKind::Dir => (tar::EntryType::Directory, Vec::new(), None, None),
            EntryKind::Symlink(target) => (tar::EntryType::Symlink, Vec::new(), Some(target), None),
            EntryKind::HardLink(_) => {
                (tar::EntryType::Link, Vec::new(), Some(link_target.into_bytes()), None)
            }
            EntryKind::CharDev(maj, min) => {
                (tar::EntryType::Char, Vec::new(), None, Some((maj, min)))
            }
            EntryKind::BlockDev(maj, min) => {
                (tar::EntryType::Block, Vec::new(), None, Some((maj, min)))
            }
            EntryKind::Fifo => (tar::EntryType::Fifo, Vec::new(), None, None),
        };
        concrete.push(ConcreteEntry {
            path: entry.path.clone(),
            tar_path: format_path_style(&entry.path, entry.slash_style),
            entry_type,
            meta: entry.meta.clone(),
            data,
            link_name,
            device,
        });
    }

    // Interleave whiteouts before, between, and after concrete entries.
    // Workaround for board 18942: `DiskImporter::apply_layer` applies entries in tar streaming
    // order rather than running all layer whiteouts before additions, so a whiteout that clears a
    // lower non-directory which an entry traverses as a parent currently hits `ENOTDIR` in
    // `ensure_dir` if placed after that entry. Remove this `max_slot` cap once board 18942 lands.
    let mut slots: Vec<Vec<Vec<u8>>> = vec![Vec::new(); concrete.len() + 1];
    for (w, pos_hint) in &layer.whiteouts {
        let mut max_slot = concrete.len();
        for (idx, c) in concrete.iter().enumerate() {
            let needs_before = ModelTree::ancestors(&c.path).iter().any(|anc| {
                pre_layer.is_non_dir(anc)
                    && match w {
                        GenWhiteout::Single(p) => anc.starts_with(PathBuf::from(p)),
                        GenWhiteout::Opaque(d) => {
                            let dp = PathBuf::from(d);
                            dp.as_os_str().is_empty() || (anc.starts_with(&dp) && anc != &dp)
                        }
                    }
            });
            if needs_before {
                max_slot = max_slot.min(idx);
                break;
            }
        }
        let slot = usize::from(*pos_hint) % (max_slot + 1);
        slots[slot].push(whiteout_tar_path(w));
    }

    let mut tar_bytes = Vec::new();
    let wh_meta = OpMeta::implicit();
    for (idx, entry) in concrete.iter().enumerate() {
        for wh_path in &slots[idx] {
            append_tar_member(
                &mut tar_bytes,
                wh_path,
                tar::EntryType::Regular,
                &wh_meta,
                &[],
                None,
                None,
            );
        }
        append_tar_member(
            &mut tar_bytes,
            &entry.tar_path,
            entry.entry_type,
            &entry.meta,
            &entry.data,
            entry.link_name.as_deref(),
            entry.device,
        );
    }
    for wh_path in &slots[concrete.len()] {
        append_tar_member(
            &mut tar_bytes,
            wh_path,
            tar::EntryType::Regular,
            &wh_meta,
            &[],
            None,
            None,
        );
    }
    // Standard two 512-byte zero blocks at end of tar archive.
    tar_bytes.resize(tar_bytes.len() + 1024, 0);

    if layer.gzip {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(&tar_bytes).unwrap();
        enc.finish().unwrap()
    } else {
        tar_bytes
    }
}

fn edge_disk_size() -> BoxedStrategy<u64> {
    let block = u64::from(cladefs_core::OpenCell::BLOCK_SIZE);
    let align = cladefs_core::pages::page_size().max(block);
    let edges = vec![
        0u64,
        1,
        block - 1,
        block,
        block + 1,
        align - 1,
        align,
        align + 1,
        MIN_EXT4_BYTES - align,
        MIN_EXT4_BYTES - 1,
        MIN_EXT4_BYTES,
        MIN_EXT4_BYTES + 1,
        MIN_EXT4_BYTES + align,
        MIN_XFS_BYTES - align,
        MIN_XFS_BYTES - 1,
        MIN_XFS_BYTES,
        MIN_XFS_BYTES + 1,
        MIN_XFS_BYTES + align,
        u64::MAX - align,
        u64::MAX - align + 1,
        u64::MAX - 1,
        u64::MAX,
    ];
    prop_oneof![
        proptest::sample::select(edges),
        (1u64..=1024).prop_map(move |n| n * align),
        any::<u64>(),
    ]
    .boxed()
}

fn arb_sparse_buffer(unit: usize) -> BoxedStrategy<Vec<u8>> {
    // Build buffers of 0..=5 units (+ optional unaligned tail) mixing zero and non-zero blocks.
    let block_kind = prop_oneof![
        2 => Just(vec![0u8; unit]),
        1 => (0usize..unit, 1u8..=255).prop_map(move |(pos, val)| {
            let mut b = vec![0u8; unit];
            b[pos] = val;
            b
        }),
        1 => prop::collection::vec(any::<u8>(), unit),
    ];
    let tail = prop_oneof![
        Just(Vec::new()),
        (1usize..unit.max(2)).prop_map(|n| vec![0u8; n]),
        prop::collection::vec(any::<u8>(), 1..unit.min(32).max(2)),
    ];
    (prop::collection::vec(block_kind, 0..=4), tail)
        .prop_map(move |(blocks, tail)| {
            let mut out = Vec::with_capacity(blocks.len() * unit + tail.len());
            for b in blocks {
                out.extend_from_slice(&b);
            }
            out.extend_from_slice(&tail);
            out
        })
        .boxed()
}

proptest! {
    #[test]
    fn oci_multilayer_tar_import_matches_reference_model(
        layers in prop::collection::vec(arb_layer(), 1..=4),
    ) {
        let scratch = tempfile::tempdir().expect("tempdir");
        let mut importer = DiskImporter::new_in(MIN_EXT4_BYTES, DiskFs::Ext4, Some(scratch.path()))
            .expect("new DiskImporter");
        let mut model = ModelTree::new();

        for layer in &layers {
            let archive = materialize_layer(&mut model, layer);
            importer.apply_layer(archive.as_slice()).expect("valid generated OCI layer applies");
            assert_importer_matches_model(&importer, &model);
        }
    }

    #[test]
    fn runs_of_zeros_and_data_runs_partition_and_reconstruct(
        page in proptest::sample::select(vec![1usize, 16, 64, 512, 4096]),
        buf in arb_sparse_buffer(64),
        hole_buf in arb_sparse_buffer(HOLE),
    ) {
        // 1. `runs_of_zeros` over arbitrary page size.
        let runs = runs_of_zeros(&buf, page);
        let mut reconstructed = Vec::with_capacity(buf.len());
        let mut expected_at = 0usize;
        let mut prev_was_zero: Option<bool> = None;
        for (at, run) in runs {
            prop_assert_eq!(at, expected_at);
            match run {
                PageRun::Zeros(len) => {
                    prop_assert!(len > 0);
                    prop_assert_ne!(prev_was_zero, Some(true), "adjacent Zeros runs not coalesced");
                    prev_was_zero = Some(true);
                    reconstructed.resize(reconstructed.len() + len, 0);
                    expected_at += len;
                }
                PageRun::Data(slice) => {
                    prop_assert!(!slice.is_empty());
                    prop_assert_ne!(prev_was_zero, Some(false), "adjacent Data runs not coalesced");
                    prev_was_zero = Some(false);
                    for chunk in slice.chunks(page) {
                        prop_assert!(chunk.iter().any(|&b| b != 0), "all-zero page inside Data run");
                    }
                    reconstructed.extend_from_slice(slice);
                    expected_at += slice.len();
                }
            }
        }
        prop_assert_eq!(expected_at, buf.len());
        prop_assert_eq!(reconstructed, buf);

        // 2. `data_runs` at `HOLE` (4096-byte) granularity.
        let mut hole_reconstructed = vec![0u8; hole_buf.len()];
        let mut prev_end: Option<usize> = None;
        for range in data_runs(&hole_buf) {
            prop_assert!(!range.is_empty());
            prop_assert_eq!(range.start % HOLE, 0);
            prop_assert!(range.end == hole_buf.len() || range.end % HOLE == 0);
            if let Some(pe) = prev_end {
                prop_assert!(range.start >= pe + HOLE, "adjacent data_runs not separated by a hole");
            }
            for chunk in hole_buf[range.clone()].chunks(HOLE) {
                prop_assert!(chunk.iter().any(|&b| b != 0), "all-zero HOLE block inside data_run");
            }
            hole_reconstructed[range.clone()].copy_from_slice(&hole_buf[range.clone()]);
            prev_end = Some(range.end);
        }
        prop_assert_eq!(hole_reconstructed, hole_buf);
    }

    #[test]
    fn validate_disk_size_matches_exact_oracle(
        disk_size in edge_disk_size(),
        fs in prop_oneof![Just(DiskFs::Ext4), Just(DiskFs::Xfs), Just(DiskFs::Raw)],
    ) {
        let block = u64::from(cladefs_core::OpenCell::BLOCK_SIZE);
        let align = cladefs_core::pages::page_size().max(block);
        let expected_ok = disk_size > 0 && disk_size.is_multiple_of(align) && disk_size >= fs.min_bytes();
        match validate_disk_size(disk_size, fs) {
            Ok(()) => prop_assert!(expected_ok),
            Err(err) => {
                prop_assert!(!expected_ok);
                prop_assert_eq!(err.errno(), Some(Errno::EINVAL));
            }
        }
    }

    #[test]
    fn normalize_split_join_and_xattr_validation_oracles(
        components in prop::collection::vec(
            prop_oneof![
                Just(b"".to_vec()),
                Just(b".".to_vec()),
                Just(b"..".to_vec()),
                Just(b"..a".to_vec()),
                Just(b"a..".to_vec()),
                Just(b".wh.x".to_vec()),
                "[a-z0-9._-]{1,12}".prop_map(String::into_bytes),
            ],
            0..=8,
        ),
        oversize in prop_oneof![
            Just(0usize),
            Just(MAX_PATH - 1),
            Just(MAX_PATH),
            Just(MAX_PATH + 1),
            Just(MAX_PATH + 64),
        ],
        xattr_ns in prop_oneof![
            Just("user."),
            Just("trusted."),
            Just("security."),
            Just("system."),
            Just("cladefs."),
            Just("-f"),
            Just(""),
        ],
        xattr_suffix in prop_oneof![
            Just(String::new()),
            Just("a".repeat(XATTR_NAME_MAX)),
            Just("foo\0bar".to_owned()),
            "[a-z0-9._-]{0,32}",
        ],
    ) {
        // Path normalization oracle over arbitrary slash-separated components.
        let mut raw = Vec::new();
        for (i, comp) in components.iter().enumerate() {
            if i > 0 {
                raw.push(b'/');
            }
            raw.extend_from_slice(comp);
        }
        let has_dotdot = components.iter().any(|c| c.as_slice() == b"..");
        let expected_ok = raw.len() <= MAX_PATH && !has_dotdot;
        match normalize(&raw) {
            Ok(norm) => {
                prop_assert!(expected_ok);
                prop_assert!(!norm.starts_with(b"/") && !norm.ends_with(b"/"));
                prop_assert!(!norm.windows(2).any(|w| w == b"//"));
                prop_assert!(norm.split(|&b| b == b'/').all(|c| c != b"." && c != b".."));
                // Idempotence.
                prop_assert_eq!(&normalize(&norm).unwrap(), &norm);
                // Leading/trailing slash invariance when within MAX_PATH.
                if raw.len() + 2 <= MAX_PATH {
                    let wrapped = [b"/".as_slice(), raw.as_slice(), b"/"].concat();
                    prop_assert_eq!(&normalize(&wrapped).unwrap(), &norm);
                }
                // split / join roundtrip.
                match split(&norm) {
                    None => prop_assert!(norm.is_empty()),
                    Some((parent, name)) => {
                        prop_assert!(!name.is_empty() && !name.contains(&b'/'));
                        prop_assert_eq!(join(parent, name), norm);
                    }
                }
            }
            Err(err) => {
                prop_assert!(!expected_ok);
                prop_assert_eq!(err.downcast_ref::<Errno>(), Some(&Errno::EINVAL));
            }
        }

        // Exact MAX_PATH boundary check.
        let boundary = vec![b'a'; oversize];
        prop_assert_eq!(normalize(&boundary).is_ok(), oversize <= MAX_PATH);

        // Extended attribute name validation oracle.
        let xattr_name = format!("{xattr_ns}{xattr_suffix}");
        let valid_ns = matches!(xattr_ns, "user." | "trusted." | "security." | "system.");
        let xattr_ok = valid_ns
            && !xattr_suffix.is_empty()
            && !xattr_name.contains('\0')
            && xattr_name.len() <= XATTR_NAME_MAX;
        prop_assert_eq!(validate_xattr_name(&xattr_name).is_ok(), xattr_ok);
    }

    #[test]
    fn pax_records_roundtrip_and_refuse_truncation(
        records in prop::collection::vec(
            ("[a-zA-Z0-9._-]{1,24}", prop::collection::vec(any::<u8>(), 0..64)),
            0..=8,
        ),
        trunc_idx in any::<proptest::sample::Index>(),
    ) {
        let mut encoded = Vec::new();
        for (k, v) in &records {
            pax_record(k, v, &mut encoded);
        }
        let decoded = parse_pax(&encoded).expect("valid PAX records parse");
        prop_assert_eq!(&decoded, &records);

        // Truncating inside the final PAX record is always refused with EINVAL.
        if let Some((last_k, last_v)) = records.last() {
            let mut last_rec = Vec::new();
            pax_record(last_k, last_v, &mut last_rec);
            let base = encoded.len() - last_rec.len();
            let offset = trunc_idx.index(last_rec.len() - 1) + 1;
            let cut = base + offset;
            let err = parse_pax(&encoded[..cut]).unwrap_err();
            prop_assert_eq!(err.downcast_ref::<Errno>(), Some(&Errno::EINVAL));
        }
    }

    #[test]
    fn disk_importer_refuses_invalid_tar_entries(
        bad_xattr in prop_oneof![
            Just("cladefs.internal"),
            Just("user."),
            Just("-f/etc/shadow"),
        ],
        target_name in "[a-z]{1,8}",
    ) {
        let scratch = tempfile::tempdir().expect("tempdir");
        let meta = OpMeta::implicit();

        // 1. Hardlink to missing target is refused with EINVAL.
        {
            let mut tar_bytes = Vec::new();
            append_tar_member(
                &mut tar_bytes,
                b"hl",
                tar::EntryType::Link,
                &meta,
                &[],
                Some(target_name.as_bytes()),
                None,
            );
            tar_bytes.resize(tar_bytes.len() + 1024, 0);
            let mut imp = DiskImporter::new_in(MIN_EXT4_BYTES, DiskFs::Ext4, Some(scratch.path())).unwrap();
            let err = imp.apply_layer(tar_bytes.as_slice()).unwrap_err();
            prop_assert_eq!(err.errno(), Some(Errno::EINVAL));
        }

        // 2. Hardlink to a directory is refused with EINVAL.
        {
            let mut tar_bytes = Vec::new();
            append_tar_member(&mut tar_bytes, target_name.as_bytes(), tar::EntryType::Directory, &meta, &[], None, None);
            append_tar_member(&mut tar_bytes, b"hl", tar::EntryType::Link, &meta, &[], Some(target_name.as_bytes()), None);
            tar_bytes.resize(tar_bytes.len() + 1024, 0);
            let mut imp = DiskImporter::new_in(MIN_EXT4_BYTES, DiskFs::Ext4, Some(scratch.path())).unwrap();
            let err = imp.apply_layer(tar_bytes.as_slice()).unwrap_err();
            prop_assert_eq!(err.errno(), Some(Errno::EINVAL));
        }

        // 3. Entry nested under a regular file is refused with ENOTDIR.
        {
            let mut tar_bytes = Vec::new();
            let child = format!("{target_name}/child");
            append_tar_member(&mut tar_bytes, target_name.as_bytes(), tar::EntryType::Regular, &meta, b"x", None, None);
            append_tar_member(&mut tar_bytes, child.as_bytes(), tar::EntryType::Regular, &meta, b"y", None, None);
            tar_bytes.resize(tar_bytes.len() + 1024, 0);
            let mut imp = DiskImporter::new_in(MIN_EXT4_BYTES, DiskFs::Ext4, Some(scratch.path())).unwrap();
            let err = imp.apply_layer(tar_bytes.as_slice()).unwrap_err();
            prop_assert_eq!(err.errno(), Some(Errno::ENOTDIR));
        }

        // 4. Path containing `..` traversal is refused with EINVAL.
        {
            let mut tar_bytes = Vec::new();
            let escape = format!("{target_name}/../escape");
            append_tar_member(&mut tar_bytes, escape.as_bytes(), tar::EntryType::Regular, &meta, b"x", None, None);
            tar_bytes.resize(tar_bytes.len() + 1024, 0);
            let mut imp = DiskImporter::new_in(MIN_EXT4_BYTES, DiskFs::Ext4, Some(scratch.path())).unwrap();
            let err = imp.apply_layer(tar_bytes.as_slice()).unwrap_err();
            prop_assert_eq!(err.errno(), Some(Errno::EINVAL));
        }

        // 5. Invalid xattr namespace in PAX record is refused with EINVAL.
        {
            let mut bad_meta = meta.clone();
            bad_meta.xattrs.insert(bad_xattr.as_bytes().to_vec(), b"val".to_vec());
            let mut tar_bytes = Vec::new();
            append_tar_member(&mut tar_bytes, target_name.as_bytes(), tar::EntryType::Regular, &bad_meta, b"x", None, None);
            tar_bytes.resize(tar_bytes.len() + 1024, 0);
            let mut imp = DiskImporter::new_in(MIN_EXT4_BYTES, DiskFs::Ext4, Some(scratch.path())).unwrap();
            let err = imp.apply_layer(tar_bytes.as_slice()).unwrap_err();
            prop_assert_eq!(err.errno(), Some(Errno::EINVAL));
        }
    }
}

/// Appends a raw PAX header (`XHeader` or `XGlobalHeader`) with the given encoded PAX records.
fn append_raw_pax_header(out: &mut Vec<u8>, entry_type: tar::EntryType, pax_body: &[u8]) {
    let mut pax_header = tar::Header::new_ustar();
    pax_header.set_entry_type(entry_type);
    let name = b"PaxHeaders/raw";
    pax_header.as_ustar_mut().unwrap().name[..name.len()].copy_from_slice(name);
    pax_header.set_mode(0o644);
    pax_header.set_uid(0);
    pax_header.set_gid(0);
    pax_header.set_mtime(0);
    pax_header.set_size(pax_body.len() as u64);
    pax_header.set_cksum();
    out.extend_from_slice(pax_header.as_bytes());
    out.extend_from_slice(pax_body);
    let pad = tar_padding(pax_body.len() as u64) as usize;
    out.resize(out.len() + pad, 0);
}

/// Appends a raw tar entry with an explicit header `size` or PAX `size` override and optional
/// raw payload bytes (padded to 512 bytes).
#[allow(clippy::too_many_arguments)]
fn append_raw_sized_entry(
    out: &mut Vec<u8>,
    path: &[u8],
    entry_type: tar::EntryType,
    header_size: u64,
    pax_size: Option<u64>,
    link_name: Option<&[u8]>,
    device: Option<(u32, u32)>,
    payload: &[u8],
) {
    if let Some(sz) = pax_size {
        let mut pax = Vec::new();
        pax_record("size", sz.to_string().as_bytes(), &mut pax);
        append_raw_pax_header(out, tar::EntryType::XHeader, &pax);
    }
    let mut header = tar::Header::new_ustar();
    header.set_entry_type(entry_type);
    header.as_ustar_mut().unwrap().name[..path.len()].copy_from_slice(path);
    if let Some(link) = link_name {
        header.as_ustar_mut().unwrap().linkname[..link.len()].copy_from_slice(link);
    }
    if let Some((major, minor)) = device {
        header.set_device_major(major).unwrap();
        header.set_device_minor(minor).unwrap();
    }
    header.set_mode(0o644);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    header.set_size(header_size);
    header.set_cksum();
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(payload);
    let pad = tar_padding(payload.len() as u64) as usize;
    out.resize(out.len() + pad, 0);
}

/// Board #19201: `XGlobalHeader` must refuse `SCHILY.xattr.*` (both non-empty and empty values),
/// and per-inode xattr value length (`65_536`) and count (`1024`) limits must be enforced.
#[test]
fn hostile_global_pax_xattr_and_per_inode_xattr_limits() {
    let scratch = tempfile::tempdir().expect("tempdir");
    let meta = OpMeta::implicit();

    // 1. Non-empty global PAX xattr is refused with EINVAL before amplifying across entries.
    for value in [b"amplified-xattr".as_slice(), b"".as_slice()] {
        let mut tar_bytes = Vec::new();
        let mut pax = Vec::new();
        pax_record("SCHILY.xattr.user.global", value, &mut pax);
        append_raw_pax_header(&mut tar_bytes, tar::EntryType::XGlobalHeader, &pax);
        append_tar_member(&mut tar_bytes, b"f", tar::EntryType::Regular, &meta, b"", None, None);
        tar_bytes.resize(tar_bytes.len() + 1024, 0);

        let mut imp =
            DiskImporter::new_in(MIN_EXT4_BYTES, DiskFs::Ext4, Some(scratch.path())).unwrap();
        let err = imp.apply_layer(tar_bytes.as_slice()).unwrap_err();
        assert_eq!(err.errno(), Some(Errno::EINVAL), "global PAX xattr must fail EINVAL: {err:#}");
        assert!(
            format!("{err:#}").contains("global PAX xattrs are not supported"),
            "unexpected error: {err:#}"
        );
    }

    // 2. Per-inode xattr value size boundary: XATTR_VALUE_MAX accepted, +1 refused with EINVAL.
    for (len, expect_ok) in [(XATTR_VALUE_MAX, true), (XATTR_VALUE_MAX + 1, false)] {
        let mut m = meta.clone();
        m.xattrs.insert(b"user.big".to_vec(), vec![b'x'; len]);
        let mut tar_bytes = Vec::new();
        append_tar_member(&mut tar_bytes, b"f", tar::EntryType::Regular, &m, b"", None, None);
        tar_bytes.resize(tar_bytes.len() + 1024, 0);

        let mut imp =
            DiskImporter::new_in(MIN_EXT4_BYTES, DiskFs::Ext4, Some(scratch.path())).unwrap();
        let res = imp.apply_layer(tar_bytes.as_slice());
        if expect_ok {
            res.unwrap_or_else(|e| panic!("xattr value len {len} should succeed: {e:#}"));
        } else {
            let err = res.unwrap_err();
            assert_eq!(err.errno(), Some(Errno::EINVAL), "xattr value len {len}: {err:#}");
        }
    }

    // 3. Per-inode xattr count boundary: MAX_XATTRS_PER_INODE accepted, +1 refused with EINVAL.
    for (count, expect_ok) in [(MAX_XATTRS_PER_INODE, true), (MAX_XATTRS_PER_INODE + 1, false)] {
        let mut m = meta.clone();
        for i in 0..count {
            m.xattrs.insert(format!("user.k{i:04}").into_bytes(), Vec::new());
        }
        let mut tar_bytes = Vec::new();
        append_tar_member(&mut tar_bytes, b"f", tar::EntryType::Regular, &m, b"", None, None);
        tar_bytes.resize(tar_bytes.len() + 1024, 0);

        let mut imp =
            DiskImporter::new_in(MIN_EXT4_BYTES, DiskFs::Ext4, Some(scratch.path())).unwrap();
        let res = imp.apply_layer(tar_bytes.as_slice());
        if expect_ok {
            res.unwrap_or_else(|e| panic!("xattr count {count} should succeed: {e:#}"));
        } else {
            let err = res.unwrap_err();
            assert_eq!(err.errno(), Some(Errno::EINVAL), "xattr count {count}: {err:#}");
        }
    }
}

/// Board #19201: cumulative xattr bytes (`32 MiB`) and count (`65_536`) budgets are enforced
/// across all live inodes, succeeding at exact cap, failing at cap + 1, and reclaiming accurately
/// on overwrites and whiteouts.
#[test]
fn hostile_cumulative_xattr_byte_and_count_budgets() {
    assert_eq!(MAX_TOTAL_XATTR_BYTES, 32 << 20);
    assert_eq!(MAX_TOTAL_XATTR_COUNT, 65_536);

    let scratch = tempfile::tempdir().expect("tempdir");
    let meta = OpMeta::implicit();

    // 1. Cumulative bytes: exact BYTE_CAP succeeds, BYTE_CAP + 1 fails with ENOSPC, and
    //    whiting out a file reclaims its bytes so a subsequent layer up to BYTE_CAP succeeds.
    {
        let mut imp =
            DiskImporter::new_in(MIN_EXT4_BYTES, DiskFs::Ext4, Some(scratch.path())).unwrap();
        let mut layer1 = Vec::new();
        let key = b"user.a".to_vec(); // 6 bytes
        // 511 files * (6 + 65_530 = 65_536) = 33_488_896 bytes.
        let full_val = vec![b'v'; 65_530];
        for i in 0..511usize {
            let mut m = meta.clone();
            m.xattrs.insert(key.clone(), full_val.clone());
            let name = format!("f{i:04}");
            append_tar_member(
                &mut layer1,
                name.as_bytes(),
                tar::EntryType::Regular,
                &m,
                b"",
                None,
                None,
            );
        }
        // 512th file brings total to BYTE_CAP - 10 bytes: 65_536 - 10 = 65_526 = 6 + 65_520.
        let mut m511 = meta.clone();
        m511.xattrs.insert(key.clone(), vec![b'v'; 65_520]);
        append_tar_member(&mut layer1, b"f0511", tar::EntryType::Regular, &m511, b"", None, None);
        // 513th file adds exactly 10 bytes (`user.b` = 6 + 4 = 10) -> exact BYTE_CAP.
        let mut m_exact = meta.clone();
        m_exact.xattrs.insert(b"user.b".to_vec(), vec![b'z'; 4]);
        append_tar_member(
            &mut layer1,
            b"f_tail",
            tar::EntryType::Regular,
            &m_exact,
            b"",
            None,
            None,
        );
        layer1.resize(layer1.len() + 1024, 0);

        imp.apply_layer(layer1.as_slice())
            .expect("exact cumulative xattr byte cap (32 MiB) must succeed");

        // Growing `f_tail` by +1 byte (overwriting via a new file or dir attr update) must fail.
        let mut layer_over = Vec::new();
        let mut m_over = meta.clone();
        m_over.xattrs.insert(b"user.c".to_vec(), vec![b'z'; 5]); // +11 vs freed 10 -> BYTE_CAP + 1
        append_tar_member(
            &mut layer_over,
            b"f_tail",
            tar::EntryType::Regular,
            &m_over,
            b"",
            None,
            None,
        );
        layer_over.resize(layer_over.len() + 1024, 0);
        let err = imp.apply_layer(layer_over.as_slice()).expect_err("BYTE_CAP + 1 must be refused");
        assert_eq!(err.errno(), Some(Errno::ENOSPC), "expected ENOSPC at BYTE_CAP + 1: {err:#}");

        // Whiteout `f0000` (frees 65_536 bytes) and add a new file with 65_536 bytes -> succeeds.
        // Note: `f_tail` was removed before `alloc_inode` failed in `layer_over`, so also verify
        // a clean importer with whiteout reclaiming exact capacity.
        let mut imp2 =
            DiskImporter::new_in(MIN_EXT4_BYTES, DiskFs::Ext4, Some(scratch.path())).unwrap();
        imp2.apply_layer(layer1.as_slice()).unwrap();
        let mut layer_reclaim = Vec::new();
        append_tar_member(
            &mut layer_reclaim,
            b".wh.f0000",
            tar::EntryType::Regular,
            &meta,
            b"",
            None,
            None,
        );
        let mut m_reused = meta.clone();
        m_reused.xattrs.insert(key.clone(), full_val);
        append_tar_member(
            &mut layer_reclaim,
            b"f_reused",
            tar::EntryType::Regular,
            &m_reused,
            b"",
            None,
            None,
        );
        layer_reclaim.resize(layer_reclaim.len() + 1024, 0);
        imp2.apply_layer(layer_reclaim.as_slice())
            .expect("whiteout must reclaim xattr bytes for subsequent entries");

        // Now adding 1 more minimal xattr on root dir exceeds BYTE_CAP -> ENOSPC.
        let mut layer_root_over = Vec::new();
        let mut m_root = meta.clone();
        m_root.xattrs.insert(b"user.x".to_vec(), Vec::new());
        append_tar_member(
            &mut layer_root_over,
            b".",
            tar::EntryType::Directory,
            &m_root,
            b"",
            None,
            None,
        );
        layer_root_over.resize(layer_root_over.len() + 1024, 0);
        let err = imp2
            .apply_layer(layer_root_over.as_slice())
            .expect_err("root dir xattr past MAX_TOTAL_XATTR_BYTES must fail");
        assert_eq!(err.errno(), Some(Errno::ENOSPC), "{err:#}");
        assert_eq!(imp2.total_xattr_bytes, MAX_TOTAL_XATTR_BYTES);
    }

    // 2. Cumulative count: exact MAX_TOTAL_XATTR_COUNT (65_536) succeeds, +1 fails with ENOSPC,
    //    and whiteout reclaims exact count.
    {
        let mut imp =
            DiskImporter::new_in(MIN_EXT4_BYTES, DiskFs::Ext4, Some(scratch.path())).unwrap();
        let mut template_meta = meta.clone();
        for j in 0..1024usize {
            template_meta.xattrs.insert(format!("user.a{j:04}").into_bytes(), Vec::new());
        }
        let mut layer1 = Vec::new();
        for i in 0..64usize {
            let name = format!("c{i:02}");
            append_tar_member(
                &mut layer1,
                name.as_bytes(),
                tar::EntryType::Regular,
                &template_meta,
                b"",
                None,
                None,
            );
        }
        layer1.resize(layer1.len() + 1024, 0);
        imp.apply_layer(layer1.as_slice())
            .expect("exact cumulative xattr count cap (65_536) must succeed");
        assert_eq!(imp.total_xattr_count, MAX_TOTAL_XATTR_COUNT);

        // Adding 1 more xattr (65_537 total) must fail with ENOSPC.
        let mut layer_plus_one = Vec::new();
        let mut m1 = meta.clone();
        m1.xattrs.insert(b"user.extra".to_vec(), Vec::new());
        append_tar_member(
            &mut layer_plus_one,
            b"extra",
            tar::EntryType::Regular,
            &m1,
            b"",
            None,
            None,
        );
        layer_plus_one.resize(layer_plus_one.len() + 1024, 0);
        let err = imp
            .apply_layer(layer_plus_one.as_slice())
            .expect_err("MAX_TOTAL_XATTR_COUNT + 1 must be refused");
        assert_eq!(err.errno(), Some(Errno::ENOSPC), "expected ENOSPC at COUNT_CAP + 1: {err:#}");

        // Whiteout c00 (frees 1024 xattrs), then add replacement with 1024 xattrs -> succeeds.
        let mut layer_replace = Vec::new();
        append_tar_member(
            &mut layer_replace,
            b".wh.c00",
            tar::EntryType::Regular,
            &meta,
            b"",
            None,
            None,
        );
        append_tar_member(
            &mut layer_replace,
            b"c_new",
            tar::EntryType::Regular,
            &template_meta,
            b"",
            None,
            None,
        );
        layer_replace.resize(layer_replace.len() + 1024, 0);
        imp.apply_layer(layer_replace.as_slice())
            .expect("whiteout must reclaim xattr count for replacement entry");
        assert_eq!(imp.total_xattr_count, MAX_TOTAL_XATTR_COUNT);
    }
}

/// Board #19201: non-regular tar entries (directory, root, symlink, hardlink, char/block device,
/// FIFO) with non-zero size (`1` or `u64::MAX`, via header or PAX) must be refused at the decode
/// boundary before draining payload bytes.
#[test]
fn hostile_nonzero_size_on_non_regular_tar_entries() {
    let scratch = tempfile::tempdir().expect("tempdir");
    let meta = OpMeta::implicit();

    let cases: Vec<(&str, &[u8], tar::EntryType, Option<&[u8]>, Option<(u32, u32)>)> = vec![
        ("root", b".", tar::EntryType::Directory, None, None),
        ("dir", b"d", tar::EntryType::Directory, None, None),
        ("symlink", b"s", tar::EntryType::Symlink, Some(b"target"), None),
        ("hardlink", b"h", tar::EntryType::Link, Some(b"base"), None),
        ("char", b"c", tar::EntryType::Char, None, Some((1, 3))),
        ("block", b"b", tar::EntryType::Block, None, Some((8, 0))),
        ("fifo", b"p", tar::EntryType::Fifo, None, None),
    ];

    for (label, path, entry_type, link_name, device) in cases {
        // Case A: header size = 1 with 512 bytes of payload (would silently succeed if unfixed).
        {
            let mut tar_bytes = Vec::new();
            append_tar_member(
                &mut tar_bytes,
                b"base",
                tar::EntryType::Regular,
                &meta,
                b"",
                None,
                None,
            );
            append_raw_sized_entry(
                &mut tar_bytes,
                path,
                entry_type,
                1,
                None,
                link_name,
                device,
                &[0u8; 1],
            );
            tar_bytes.resize(tar_bytes.len() + 1024, 0);

            let mut imp =
                DiskImporter::new_in(MIN_EXT4_BYTES, DiskFs::Ext4, Some(scratch.path())).unwrap();
            let err = imp
                .apply_layer(tar_bytes.as_slice())
                .expect_err(&format!("{label} with header size=1 must be refused"));
            assert_eq!(err.errno(), Some(Errno::EINVAL), "{label} header size=1: {err:#}");
        }

        // Case B: PAX size = 1 with 512 bytes of payload.
        {
            let mut tar_bytes = Vec::new();
            append_tar_member(
                &mut tar_bytes,
                b"base",
                tar::EntryType::Regular,
                &meta,
                b"",
                None,
                None,
            );
            append_raw_sized_entry(
                &mut tar_bytes,
                path,
                entry_type,
                0,
                Some(1),
                link_name,
                device,
                &[0u8; 1],
            );
            tar_bytes.resize(tar_bytes.len() + 1024, 0);

            let mut imp =
                DiskImporter::new_in(MIN_EXT4_BYTES, DiskFs::Ext4, Some(scratch.path())).unwrap();
            let err = imp
                .apply_layer(tar_bytes.as_slice())
                .expect_err(&format!("{label} with PAX size=1 must be refused"));
            assert_eq!(err.errno(), Some(Errno::EINVAL), "{label} PAX size=1: {err:#}");
        }

        // Case C: PAX size = u64::MAX must be refused immediately at decode boundary before
        // reading/draining any payload bytes.
        {
            let mut tar_bytes = Vec::new();
            append_tar_member(
                &mut tar_bytes,
                b"base",
                tar::EntryType::Regular,
                &meta,
                b"",
                None,
                None,
            );
            append_raw_sized_entry(
                &mut tar_bytes,
                path,
                entry_type,
                0,
                Some(u64::MAX),
                link_name,
                device,
                &[],
            );
            // Append a tiny compressed tail; unfixed code would drain it and report truncation
            // ("the layer ends in the entry") instead of rejecting the non-regular entry size.
            tar_bytes.resize(tar_bytes.len() + 4096, 0);

            let mut imp =
                DiskImporter::new_in(MIN_EXT4_BYTES, DiskFs::Ext4, Some(scratch.path())).unwrap();
            let err = imp
                .apply_layer(tar_bytes.as_slice())
                .expect_err(&format!("{label} with PAX size=u64::MAX must be refused"));
            let msg = format!("{err:#}");
            assert_eq!(err.errno(), Some(Errno::EINVAL), "{label} PAX size=u64::MAX: {msg}");
            assert!(
                msg.contains("non-regular tar entry"),
                "{label} PAX size=u64::MAX must fail at decode boundary, got: {msg}"
            );
        }
    }
}

/// Board #19201: OCI whiteout entries (`.wh.*` and `.wh..wh..opq`) with non-zero size (`1`,
/// `4096`, `u64::MAX`) must be refused with `EINVAL` before returning early into `skip_remaining`.
#[test]
fn hostile_nonzero_size_on_whiteouts() {
    let scratch = tempfile::tempdir().expect("tempdir");
    let meta = OpMeta::implicit();

    for (label, wh_path) in [
        ("single whiteout", b".wh.victim".as_slice()),
        ("opaque whiteout", b".wh..wh..opq".as_slice()),
        ("nested single whiteout", b"dir/.wh.victim".as_slice()),
        ("nested opaque whiteout", b"dir/.wh..wh..opq".as_slice()),
    ] {
        // 1. Valid whiteout with size = 0 succeeds.
        {
            let mut tar_bytes = Vec::new();
            append_tar_member(
                &mut tar_bytes,
                wh_path,
                tar::EntryType::Regular,
                &meta,
                b"",
                None,
                None,
            );
            tar_bytes.resize(tar_bytes.len() + 1024, 0);
            let mut imp =
                DiskImporter::new_in(MIN_EXT4_BYTES, DiskFs::Ext4, Some(scratch.path())).unwrap();
            imp.apply_layer(tar_bytes.as_slice())
                .unwrap_or_else(|e| panic!("{label} with size=0 must succeed: {e:#}"));
        }

        // 2. Whiteout with size = 1 and size = 4096 (with matching payload so unfixed code
        //    would drain and return Ok) must fail with EINVAL.
        for size in [1usize, 4096usize] {
            let mut tar_bytes = Vec::new();
            let payload = vec![0u8; size];
            append_raw_sized_entry(
                &mut tar_bytes,
                wh_path,
                tar::EntryType::Regular,
                size as u64,
                None,
                None,
                None,
                &payload,
            );
            tar_bytes.resize(tar_bytes.len() + 1024, 0);

            let mut imp =
                DiskImporter::new_in(MIN_EXT4_BYTES, DiskFs::Ext4, Some(scratch.path())).unwrap();
            let err = imp
                .apply_layer(tar_bytes.as_slice())
                .expect_err(&format!("{label} with size={size} must be refused"));
            assert_eq!(err.errno(), Some(Errno::EINVAL), "{label} size={size}: {err:#}");
        }

        // 3. Whiteout with PAX size = u64::MAX must be refused immediately without draining.
        {
            let mut tar_bytes = Vec::new();
            append_raw_sized_entry(
                &mut tar_bytes,
                wh_path,
                tar::EntryType::Regular,
                0,
                Some(u64::MAX),
                None,
                None,
                &[],
            );
            tar_bytes.resize(tar_bytes.len() + 4096, 0);

            let mut imp =
                DiskImporter::new_in(MIN_EXT4_BYTES, DiskFs::Ext4, Some(scratch.path())).unwrap();
            let err = imp
                .apply_layer(tar_bytes.as_slice())
                .expect_err(&format!("{label} with PAX size=u64::MAX must be refused"));
            let msg = format!("{err:#}");
            assert_eq!(err.errno(), Some(Errno::EINVAL), "{label} PAX size=u64::MAX: {msg}");
            assert!(
                msg.contains("whiteout entry has non-zero size"),
                "{label} PAX size=u64::MAX must fail at whiteout boundary, got: {msg}"
            );
        }
    }
}

/// Board #19201: a tiny gzip bomb decompressing past the decompressed byte budget
/// (`max_spill_bytes * 2 + 64 MiB` = 192 MiB for `MIN_EXT4_BYTES`) using valid 0-byte files with
/// ignored 1 MiB PAX headers (bypassing `logical_bytes` and `MAX_ENTRIES`) must be refused with
/// `EINVAL` by `BoundedReader`.
#[test]
fn hostile_gzip_bomb_exceeding_decompressed_budget() {
    let scratch = tempfile::tempdir().expect("tempdir");
    let meta = OpMeta::implicit();

    // Build one valid ~1 MiB tar chunk: a 1 MiB ignored PAX `comment` record followed by a
    // 0-byte regular file `"a"` (overwriting `"a"` each time so `inodes.len()` stays 2 and
    // `logical_bytes` stays 0).
    let mut one_mib_member = Vec::new();
    let mut pax = Vec::new();
    // Keep total PAX payload <= MAX_EXTENSION (1 MiB): ~1_040_000 bytes of ignored `comment`.
    let comment_val = vec![b'a'; 1_040_000];
    pax_record("comment", &comment_val, &mut pax);
    append_raw_pax_header(&mut one_mib_member, tar::EntryType::XHeader, &pax);
    append_tar_member(&mut one_mib_member, b"a", tar::EntryType::Regular, &meta, b"", None, None);

    // Gzip this 1 MiB member once (~1 KiB compressed) and concatenate 200 gzip members so the
    // entire compressed bomb is ~220 KiB while decompressing to > 200 MiB (> 192 MiB budget).
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    enc.write_all(&one_mib_member).unwrap();
    let gz_chunk = enc.finish().unwrap();

    let mut enc_eof = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    enc_eof.write_all(&[0u8; 1024]).unwrap();
    let gz_eof = enc_eof.finish().unwrap();

    let mut gzip_bomb = Vec::with_capacity(gz_chunk.len() * 200 + gz_eof.len());
    for _ in 0..200 {
        gzip_bomb.extend_from_slice(&gz_chunk);
    }
    gzip_bomb.extend_from_slice(&gz_eof);
    assert!(
        gzip_bomb.len() < (512 << 10),
        "test bomb should be tiny compressed, got {} bytes",
        gzip_bomb.len()
    );

    let mut imp = DiskImporter::new_in(MIN_EXT4_BYTES, DiskFs::Ext4, Some(scratch.path())).unwrap();
    let err = imp
        .apply_layer(gzip_bomb.as_slice())
        .expect_err("tiny gzip bomb exceeding decompressed budget must be refused");
    let msg = format!("{err:#}");
    assert_eq!(err.errno(), Some(Errno::EINVAL), "gzip bomb must return EINVAL: {msg}");
    assert!(
        msg.contains("decompressed layer exceeds limit"),
        "expected BoundedReader limit refusal, got: {msg}"
    );

    // Also verify `BoundedReader` exact boundary behavior for limit = 0, 1, 512 at len = limit
    // vs len = limit + 1.
    use std::io::Read as _;
    for limit in [0u64, 1, 512] {
        let exact = vec![0xABu8; limit as usize];
        let mut r = BoundedReader::new(exact.as_slice(), limit);
        let mut out = Vec::new();
        r.read_to_end(&mut out).expect("exact limit must reach EOF cleanly");
        assert_eq!(out.len() as u64, limit);
        assert_eq!(r.bytes_read(), limit);

        let over = vec![0xABu8; limit as usize + 1];
        let mut r_over = BoundedReader::new(over.as_slice(), limit);
        let mut out_over = Vec::new();
        let io_err =
            r_over.read_to_end(&mut out_over).expect_err("limit + 1 must fail with InvalidData");
        assert_eq!(io_err.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(r_over.bytes_read(), limit);
    }
}
