// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The host's `mke2fs`, checked before each ext4 disk import uses it (board 16112).
//!
//! An ext4 import streams a tar into `mke2fs -d -`. `mke2fs` reads a tar there only from
//! e2fsprogs 1.47.1 on, and only when it can load libarchive as it runs (it `dlopen`s
//! `libarchive.so.13`; Debian's and Ubuntu's e2fsprogs only suggest the package). An older
//! `mke2fs` takes `-` for a directory's path and fails on its xattrs ("set_inode_xattr: No such
//! file or directory while listing attributes of "-""); a newer one without libarchive says
//! "you need libarchive". [`checked`] refuses either before an import starts, naming what the
//! host lacks, with `ENOTSUP`. Each import checks again, a few milliseconds of an import's seconds:
//! what passed once may not later, the package downgraded or libarchive removed with the
//! executable unchanged (review 632).

use super::{MIN_EXT4_BYTES, ScratchDir, find_tool};
use anyhow::{Context as _, bail};
use cladefs_core::error::Errno;
use std::fmt;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The oldest e2fsprogs whose `mke2fs -d` reads a tar archive (its release notes: "Mke2fs -d
/// can now support an input tar file if the libarchive library is available").
const MIN_E2FSPROGS: Version = Version(1, 47, 1);

/// What an ext4 import runs `mke2fs` with, its image's path after them: a tar on standard input
/// (`-d -`) populates it. [`checked`] runs it so too, on an empty tar.
pub(super) const ARGS: &[&str] = &[
    "-q",
    "-F",
    "-t",
    "ext4",
    "-b",
    "4096",
    "-O",
    "^inline_data",
    "-E",
    "lazy_itable_init=0,lazy_journal_init=0,nodiscard",
    "-d",
    "-",
];

/// An e2fsprogs release's number: major, minor, patch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Version(u32, u32, u32);

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

/// The path of the host's `mke2fs`, once it has shown that it builds an ext4 image from a tar on
/// its standard input. The probe's image goes in a scratch directory under `scratch_parent` (the
/// system's temporary directory if `None`).
pub(super) fn checked(scratch_parent: Option<&Path>) -> anyhow::Result<PathBuf> {
    let mke2fs = find_tool("mke2fs")?;
    check(&mke2fs, scratch_parent)?;
    Ok(mke2fs)
}

/// Whether `mke2fs` is e2fsprogs [`MIN_E2FSPROGS`] or later and builds an image from an empty tar
/// on its standard input, as [`ARGS`] has it.
fn check(mke2fs: &Path, scratch_parent: Option<&Path>) -> anyhow::Result<()> {
    let out = Command::new(mke2fs)
        .arg("-V")
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("running {} -V", mke2fs.display()))?;
    // `mke2fs -V` says its version on standard error.
    let banner =
        [String::from_utf8_lossy(&out.stderr), String::from_utf8_lossy(&out.stdout)].concat();
    let Some(version) = parse_version(&banner) else {
        return Err(anyhow::Error::new(Errno::ENOTSUP).context(format!(
            "{} -V names no e2fsprogs version ({}): ext4 disk imports need e2fsprogs \
             {MIN_E2FSPROGS} or later",
            mke2fs.display(),
            banner.trim()
        )));
    };
    if version < MIN_E2FSPROGS {
        return Err(anyhow::Error::new(Errno::ENOTSUP).context(format!(
            "{} is e2fsprogs {version}: ext4 disk imports need e2fsprogs {MIN_E2FSPROGS} or \
             later, whose `mke2fs -d -` reads a tar (with libarchive)",
            mke2fs.display()
        )));
    }

    let scratch = ScratchDir::new(scratch_parent)?;
    let image = scratch.path().join("mke2fs-probe.img");
    File::create(&image)
        .and_then(|file| file.set_len(MIN_EXT4_BYTES))
        .with_context(|| format!("creating {}", image.display()))?;
    // An empty standard input is an empty archive to libarchive.
    let out = Command::new(mke2fs)
        .args(ARGS)
        .arg(&image)
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("running {}", mke2fs.display()))?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    // e2fsprogs's `--without-libarchive` build says so: "you need to compile e2fsprogs without
    // --without-libarchive".
    if stderr.contains("--without-libarchive") {
        return Err(anyhow::Error::new(Errno::ENOTSUP).context(format!(
            "{} (e2fsprogs {version}) was built without libarchive and can't read a tar ({}): \
             ext4 disk imports need an e2fsprogs built with it",
            mke2fs.display(),
            stderr.trim()
        )));
    }
    if stderr.contains("libarchive") {
        return Err(anyhow::Error::new(Errno::ENOTSUP).context(format!(
            "{} (e2fsprogs {version}) can't read a tar without libarchive ({}): install \
             libarchive (Debian's and Ubuntu's libarchive13t64) for ext4 disk imports",
            mke2fs.display(),
            stderr.trim()
        )));
    }
    bail!(
        "{} (e2fsprogs {version}) failed ({}) to build an ext4 image from an empty tar: {}",
        mke2fs.display(),
        out.status,
        stderr.trim()
    )
}

/// The version `mke2fs -V`'s `banner` names: its line `mke2fs 1.47.0 (5-Feb-2023)`. A missing
/// patch number is 0 (`1.42`), and what follows a number's digits is left out (`1.47.2-rc1`).
fn parse_version(banner: &str) -> Option<Version> {
    let word = banner.lines().find_map(|line| line.trim().strip_prefix("mke2fs "))?;
    let mut parts = word.split_whitespace().next()?.split('.');
    let mut number = || -> Option<Option<u32>> {
        let Some(part) = parts.next() else { return Some(None) };
        let digits = part.find(|c: char| !c.is_ascii_digit()).map_or(part, |end| &part[..end]);
        // None rejects an invalid or out-of-range field.
        digits.parse().ok().map(Some)
    };
    let major = number()??;
    let minor = number()??;
    let patch = number()?.unwrap_or(0);
    Some(Version(major, minor, patch))
}
