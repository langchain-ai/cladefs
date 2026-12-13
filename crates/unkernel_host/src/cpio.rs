// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Minimal Linux `initramfs` (`newc` / SVR4 CPIO) archive builder (board 16974).
//!
//! Builds deterministic, uncompressed `070701` (`newc`) CPIO archives in memory so `unkernel`
//! consumers such as `cladefs-gofer` can boot directly into a static guest binary as PID 1
//! (`rdinit=/init`) without needing `base.cpio`, busybox, or uploading binaries over `hvc0`.

#![deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use anyhow::{Result, bail, ensure};
use std::fmt::Write as _;

const CPIO_NEWC_MAGIC: &str = "070701";
const CPIO_HEADER_LEN: usize = 110;
const CPIO_TRAILER: &str = "TRAILER!!!";

const S_IFDIR: u32 = 0o040_000;
const S_IFREG: u32 = 0o100_000;

/// Incremental builder for a Linux `initramfs` `newc` (`070701`) CPIO archive.
#[derive(Debug, Default)]
pub struct CpioBuilder {
    buf: Vec<u8>,
    next_ino: u32,
}

impl CpioBuilder {
    pub fn new() -> Self {
        Self { buf: Vec::new(), next_ino: 1 }
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self { buf: Vec::with_capacity(capacity), next_ino: 1 }
    }

    /// Adds a directory entry (e.g. `"dev"`, `"mnt/cell"`) with permission bits `mode & 0o7777`.
    pub fn add_dir(&mut self, path: &str, mode: u32) -> Result<&mut Self> {
        let name = normalize_entry_path(path)?;
        let ino = self.alloc_ino()?;
        self.write_entry(ino, S_IFDIR | (mode & 0o7777), 2, name, &[])?;
        Ok(self)
    }

    /// Adds a regular file entry (e.g. `"init"`) with permission bits `mode & 0o7777` and `data`.
    pub fn add_file(&mut self, path: &str, mode: u32, data: &[u8]) -> Result<&mut Self> {
        let name = normalize_entry_path(path)?;
        let ino = self.alloc_ino()?;
        self.write_entry(ino, S_IFREG | (mode & 0o7777), 1, name, data)?;
        Ok(self)
    }

    /// Appends the `TRAILER!!!` record and returns the finished 4-byte-aligned CPIO archive.
    pub fn finish(mut self) -> Vec<u8> {
        // `TRAILER!!!` fits easily in u32 and has zero payload, so `write_entry` cannot fail.
        let _ = self.write_entry(0, 0, 1, CPIO_TRAILER, &[]);
        self.buf
    }

    fn alloc_ino(&mut self) -> Result<u32> {
        let ino = self.next_ino;
        self.next_ino = self
            .next_ino
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("cpio inode counter overflow"))?;
        Ok(ino)
    }

    fn write_entry(
        &mut self,
        ino: u32,
        mode: u32,
        nlink: u32,
        name: &str,
        data: &[u8],
    ) -> Result<()> {
        let namesize = u32::try_from(
            name.len()
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("cpio name length overflow"))?,
        )
        .map_err(|_| anyhow::anyhow!("cpio name exceeds u32::MAX"))?;
        let filesize =
            u32::try_from(data.len()).map_err(|_| anyhow::anyhow!("cpio file exceeds 4 GiB"))?;

        let mut hdr = String::with_capacity(CPIO_HEADER_LEN);
        // Header layout: magic(6) + 13 * 8-hex-digit fields = 110 ASCII bytes.
        let _ = write!(
            hdr,
            "{CPIO_NEWC_MAGIC}{ino:08X}{mode:08X}{uid:08X}{gid:08X}{nlink:08X}{mtime:08X}{filesize:08X}{devmajor:08X}{devminor:08X}{rdevmajor:08X}{rdevminor:08X}{namesize:08X}{check:08X}",
            uid = 0u32,
            gid = 0u32,
            mtime = 0u32,
            devmajor = 0u32,
            devminor = 0u32,
            rdevmajor = 0u32,
            rdevminor = 0u32,
            check = 0u32,
        );
        debug_assert_eq!(hdr.len(), CPIO_HEADER_LEN);

        self.buf.extend_from_slice(hdr.as_bytes());
        self.buf.extend_from_slice(name.as_bytes());
        self.buf.push(0);
        pad_to_4(&mut self.buf);

        self.buf.extend_from_slice(data);
        pad_to_4(&mut self.buf);
        Ok(())
    }
}

/// Concatenates a second `initramfs` CPIO archive onto `base` with the 4-byte NUL alignment
/// required by Linux's `init/initramfs.c`.
pub fn concat_initrd(base: &[u8], overlay: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(base.len().saturating_add(3).saturating_add(overlay.len()));
    out.extend_from_slice(base);
    pad_to_4(&mut out);
    out.extend_from_slice(overlay);
    out
}

fn pad_to_4(buf: &mut Vec<u8>) {
    let rem = buf.len() & 3;
    if rem != 0 {
        buf.resize(buf.len().next_multiple_of(4), 0);
    }
}

fn normalize_entry_path(raw: &str) -> Result<&str> {
    let trimmed = raw.trim_start_matches('/');
    ensure!(!trimmed.is_empty(), "cpio entry path must not be empty");
    ensure!(!trimmed.contains('\0'), "cpio entry path must not contain NUL");
    ensure!(trimmed != CPIO_TRAILER, "cpio entry path must not be TRAILER!!!");
    for comp in trimmed.split('/') {
        if comp.is_empty() || comp == "." || comp == ".." {
            bail!("invalid cpio entry path {raw:?}");
        }
    }
    Ok(trimmed)
}

#[cfg(test)]
mod bounds {
    use super::*;
    use proptest::prelude::*;
    proptest! {
        #[test]
        fn archive_components_and_padding(
            component in prop_oneof![Just(String::new()), Just(".".into()), Just("..".into()), Just("a\0b".into()), "[a-z.]{1,40}"],
            data in prop::collection::vec(any::<u8>(), 0..65),
        ) {
            let mut archive = CpioBuilder::new();
            let ok = archive.add_file(&format!("dir/{component}"), 0o644, &data).is_ok();
            prop_assert_eq!(ok, !matches!(component.as_str(), "" | "." | "..") && !component.contains('\0'));
            if ok {
                let bytes = archive.finish();
                prop_assert!(bytes.len().is_multiple_of(4));
                let start = (CPIO_HEADER_LEN.saturating_add(5).saturating_add(component.len())).next_multiple_of(4);
                prop_assert_eq!(bytes.get(start..start.saturating_add(data.len())), Some(data.as_slice()));
            }
        }
    }
}
