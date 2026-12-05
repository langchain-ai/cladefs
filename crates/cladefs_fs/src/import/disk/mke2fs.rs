// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! The host's `mke2fs`, checked before an ext4 disk import first uses it (board 16112).
//!
//! An ext4 import streams a tar into `mke2fs -d -`. `mke2fs` reads a tar there only from
//! e2fsprogs 1.47.1 on, and only when it can load libarchive as it runs (it `dlopen`s
//! `libarchive.so.13`; Debian's and Ubuntu's e2fsprogs only suggest the package). An older
//! `mke2fs` takes `-` for a directory's path and fails on its xattrs ("set_inode_xattr: No such
//! file or directory while listing attributes of "-""); a newer one without libarchive says
//! "you need libarchive". [`checked`] refuses either before an import starts, naming what the
//! host lacks, with `ENOTSUP`.

use super::{MIN_EXT4_BYTES, ScratchDir, find_tool};
use anyhow::{Context as _, bail};
use cladefs_core::error::Errno;
use std::collections::BTreeSet;
use std::fmt;
use std::fs::File;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock, PoisonError};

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

/// Which executable a path named when it was checked: its path, and the file's device, inode,
/// modification time and size, which a package manager's upgrade or downgrade of it changes.
type Identity = (PathBuf, u64, u64, i64, i64, u64);

/// The path of the host's `mke2fs`, once it has shown that it builds an ext4 image from a tar on
/// its standard input. The probe's image goes in a scratch directory under `scratch_parent` (the
/// system's temporary directory if `None`).
pub(super) fn checked(scratch_parent: Option<&Path>) -> anyhow::Result<PathBuf> {
    // The `mke2fs`es that passed: a fact of the host's, the process's, so that each is checked
    // once. One replaced since (e2fsprogs downgraded in place) is another file, checked again; one
    // that failed is checked again at the next import, which an upgrade then serves without a
    // restart.
    static PASSED: OnceLock<Mutex<BTreeSet<Identity>>> = OnceLock::new();
    let passed = PASSED.get_or_init(|| Mutex::new(BTreeSet::new()));
    let mke2fs = find_tool("mke2fs")?;
    let meta = std::fs::metadata(&mke2fs).with_context(|| format!("{}", mke2fs.display()))?;
    let identity =
        (mke2fs.clone(), meta.dev(), meta.ino(), meta.mtime(), meta.mtime_nsec(), meta.size());
    if passed.lock().unwrap_or_else(PoisonError::into_inner).contains(&identity) {
        return Ok(mke2fs);
    }
    check(&mke2fs, scratch_parent)?;
    passed.lock().unwrap_or_else(PoisonError::into_inner).insert(identity);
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
        digits.parse().ok().map(Some)
    };
    let major = number()??;
    let minor = number()??;
    let patch = number()?.unwrap_or(0);
    Some(Version(major, minor, patch))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `mke2fs -V` prints, of the releases around the minimum and of shapes others take.
    #[test]
    fn versions_from_banners() {
        let cases = [
            (
                "mke2fs 1.47.0 (5-Feb-2023)\n\tUsing EXT2FS Library version 1.47.0\n",
                Some((1, 47, 0)),
            ),
            ("mke2fs 1.47.1 (20-May-2024)\n", Some((1, 47, 1))),
            ("mke2fs 1.47.4 (6-Mar-2026)\n", Some((1, 47, 4))),
            ("mke2fs 1.42 (29-Nov-2011)\n", Some((1, 42, 0))),
            ("mke2fs 1.47.2-rc1 (1-Dec-2024)\n", Some((1, 47, 2))),
            ("mke2fs 1.48-WIP (1-Jan-2026)\n", Some((1, 48, 0))),
            ("mke2fs 2.0.0\n", Some((2, 0, 0))),
            ("noise\nmke2fs 1.46.5 (30-Dec-2021)\n", Some((1, 46, 5))),
            ("", None),
            ("mke2fs\n", None),
            ("mke2fs (5-Feb-2023)\n", None),
            ("mke2fs 1\n", None),
            ("mke2fs x.47.1\n", None),
            ("mke2fs 1.x.1\n", None),
            ("mke2fs 1.47.x\n", None),
            ("mke2fs 4294967296.0.0\n", None),
            ("mkfs.xfs version 6.6.0\n", None),
        ];
        for (banner, want) in cases {
            assert_eq!(
                parse_version(banner),
                want.map(|(a, b, c)| Version(a, b, c)),
                "banner {banner:?}"
            );
        }
        assert!(Version(1, 47, 0) < MIN_E2FSPROGS);
        assert!(Version(1, 46, 9) < MIN_E2FSPROGS);
        assert!(Version(1, 47, 1) >= MIN_E2FSPROGS);
        assert!(Version(2, 0, 0) > MIN_E2FSPROGS);
    }

    /// A stand-in `mke2fs` in a directory of its own: a script printing `banner` for `-V`, and
    /// otherwise `stderr`, exiting `status`.
    fn fake(dir: &Path, banner: &str, stderr: &str, status: u8) -> PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        let path = dir.join("mke2fs");
        std::fs::write(
            &path,
            format!(
                "#!/bin/sh\nif [ \"$1\" = -V ]; then printf '%s\\n' '{banner}' >&2; exit 0; fi\n\
                 printf '%s\\n' '{stderr}' >&2\nexit {status}\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn refusal(mke2fs: &Path) -> anyhow::Error {
        check(mke2fs, None).expect_err("an mke2fs that can't read a tar is refused")
    }

    /// Ubuntu 24.04's e2fsprogs 1.47.0, and a later one without libarchive, are refused up front
    /// with `ENOTSUP` and what to install, not with the xattr error of the import itself.
    #[test]
    fn mke2fs_without_tar_input_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let old = fake(
            dir.path(),
            "mke2fs 1.47.0 (5-Feb-2023)",
            "set_inode_xattr: No such file or directory while listing attributes of \"-\"",
            1,
        );
        let err = refusal(&old);
        assert_eq!(err.downcast_ref::<Errno>(), Some(&Errno::ENOTSUP));
        assert_eq!(
            err.to_string(),
            format!(
                "{} is e2fsprogs 1.47.0: ext4 disk imports need e2fsprogs 1.47.1 or later, \
                 whose `mke2fs -d -` reads a tar (with libarchive)",
                old.display()
            )
        );

        let dir = tempfile::tempdir().unwrap();
        let no_libarchive = fake(
            dir.path(),
            "mke2fs 1.47.4 (6-Mar-2026)",
            "__populate_fs_from_tar: you need libarchive to be able to process tarballs",
            1,
        );
        let err = refusal(&no_libarchive);
        assert_eq!(err.downcast_ref::<Errno>(), Some(&Errno::ENOTSUP));
        assert_eq!(
            err.to_string(),
            format!(
                "{} (e2fsprogs 1.47.4) can't read a tar without libarchive (__populate_fs_from_tar: \
                 you need libarchive to be able to process tarballs): install libarchive \
                 (Debian's and Ubuntu's libarchive13t64) for ext4 disk imports",
                no_libarchive.display()
            )
        );

        let dir = tempfile::tempdir().unwrap();
        let built_without = fake(
            dir.path(),
            "mke2fs 1.47.4 (6-Mar-2026)",
            "__populate_fs_from_tar: you need to compile e2fsprogs without --without-libarchivebe \
             able to process tarballs",
            1,
        );
        let err = refusal(&built_without);
        assert_eq!(err.downcast_ref::<Errno>(), Some(&Errno::ENOTSUP));
        assert_eq!(
            err.to_string(),
            format!(
                "{} (e2fsprogs 1.47.4) was built without libarchive and can't read a tar \
                 (__populate_fs_from_tar: you need to compile e2fsprogs without \
                 --without-libarchivebe able to process tarballs): ext4 disk imports need an \
                 e2fsprogs built with it",
                built_without.display()
            )
        );

        let dir = tempfile::tempdir().unwrap();
        let no_version = fake(dir.path(), "mke2fs: invalid option -- V", "", 1);
        let err = refusal(&no_version);
        assert_eq!(err.downcast_ref::<Errno>(), Some(&Errno::ENOTSUP));
    }
}
