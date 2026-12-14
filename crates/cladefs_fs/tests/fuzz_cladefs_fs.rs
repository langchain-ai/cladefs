// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Coverage-guided fuzz tests for `cladefs_fs` disk/image import trust boundaries:
//! - Tar/gzip/PAX/GNU-extension archive streaming & OCI whiteout tree application
//!   (`DiskImporter::apply_layer`, `TarReader`, `verify_tar_checksum`)
//! - PAX extended header parsing (`parse_pax`), PAX timestamps (`pax_time`), xattr namespace
//!   validation (`validate_xattr_name`), and entry path normalization (`normalize`)
//! - OCI image manifest/index JSON parsing (`Blob`, `blob_hex`, `platform`) and disk-size
//!   validation (`validate_disk_size`, `runs_of_zeros`, `memory_capacity`)

use std::io::Write as _;
use std::time::Duration;

use cladefs_fs::import::disk::{DiskFs, DiskImporter, MIN_EXT4_BYTES, validate_disk_size};
use cladefs_fs::import::fuzz_hooks;
use cladefs_fs::import::{memory_capacity, runs_of_zeros};
use fuzz_engine::{FuzzConfig, InputCursor};

#[global_allocator]
static ALLOCATOR: fuzz_engine::BoundedAlloc = fuzz_engine::BoundedAlloc;

/// Repairs the octal tar header checksum at offset `base` (when a 512-byte block is non-zero)
/// so coverage-guided mutations can penetrate past `verify_tar_checksum` into PAX, metadata,
/// whiteout, hardlink, symlink, and device-node parsing.
fn fixup_tar_headers(buf: &mut Vec<u8>, rng: &mut fuzz_engine::mutator::Rng) {
    // Only repair checksums on ~60% of mutated inputs so corrupted checksum paths stay exercised.
    if rng.below(5) >= 3 || buf.len() < 512 || buf.starts_with(&[0x1f, 0x8b]) {
        return;
    }
    let blocks = (buf.len() / 512).min(8);
    for b in 0..blocks {
        let start = b * 512;
        let block = &mut buf[start..start + 512];
        if block.iter().all(|&byte| byte == 0) {
            continue;
        }
        let mut sum: u32 = 0;
        for (idx, &byte) in block.iter().enumerate() {
            let eff = if (148..156).contains(&idx) { b' ' } else { byte };
            sum = sum.wrapping_add(u32::from(eff));
        }
        let cksum = format!("{sum:06o}\0 ");
        block[148..156].copy_from_slice(cksum.as_bytes());
    }
}

fn build_rich_tar_seed() -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());

    // 1. Directory entry
    let mut dir_hdr = tar::Header::new_gnu();
    dir_hdr.set_entry_type(tar::EntryType::Directory);
    dir_hdr.set_mode(0o755);
    dir_hdr.set_size(0);
    dir_hdr.set_cksum();
    builder.append_data(&mut dir_hdr, "etc", &[][..]).expect("append dir");

    // 2. PAX extended header with xattr, mtime, atime, uid, gid + regular file
    let pax_body =
        b"25 SCHILY.xattr.user.k=v\n24 mtime=1700000000.1234\n10 uid=1000\n10 gid=1000\n";
    let mut pax_hdr = tar::Header::new_ustar();
    pax_hdr.set_entry_type(tar::EntryType::XHeader);
    pax_hdr.set_size(pax_body.len() as u64);
    pax_hdr.set_cksum();
    builder.append_data(&mut pax_hdr, "PaxHeaders/etc/conf", &pax_body[..]).expect("append pax");

    let mut file_hdr = tar::Header::new_gnu();
    file_hdr.set_entry_type(tar::EntryType::Regular);
    file_hdr.set_mode(0o644);
    file_hdr.set_size(12);
    file_hdr.set_cksum();
    builder.append_data(&mut file_hdr, "etc/conf", &b"hello-world\n"[..]).expect("append file");

    // 3. Symlink + hardlink + whiteout + opaque whiteout
    let mut sym_hdr = tar::Header::new_gnu();
    sym_hdr.set_entry_type(tar::EntryType::Symlink);
    sym_hdr.set_mode(0o777);
    sym_hdr.set_size(0);
    builder.append_link(&mut sym_hdr, "etc/link", "conf").expect("append symlink");

    let mut hl_hdr = tar::Header::new_gnu();
    hl_hdr.set_entry_type(tar::EntryType::Link);
    hl_hdr.set_size(0);
    builder.append_link(&mut hl_hdr, "etc/hard", "etc/conf").expect("append hardlink");

    let mut wh_hdr = tar::Header::new_gnu();
    wh_hdr.set_entry_type(tar::EntryType::Regular);
    wh_hdr.set_size(0);
    wh_hdr.set_cksum();
    builder.append_data(&mut wh_hdr, "etc/.wh.old", &[][..]).expect("append whiteout");

    let mut opq_hdr = tar::Header::new_gnu();
    opq_hdr.set_entry_type(tar::EntryType::Regular);
    opq_hdr.set_size(0);
    opq_hdr.set_cksum();
    builder.append_data(&mut opq_hdr, "etc/.wh..wh..opq", &[][..]).expect("append opaque");

    builder.into_inner().expect("finish tar")
}

fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    enc.write_all(raw).expect("gzip write");
    enc.finish().expect("gzip finish")
}

#[test]
fn fuzz_tar_stream_and_pax_metadata() {
    let tar_seed = build_rich_tar_seed();
    let gz_seed = gzip_bytes(&tar_seed);

    let cfg = FuzzConfig::new("cladefs_fs::tar_stream_metadata")
        .max_len(16 * 1024)
        .max_duration(Duration::from_secs(2))
        .seed_bytes(tar_seed)
        .seed_bytes(gz_seed)
        .seed_bytes(vec![0x28, 0xb5, 0x2f, 0xfd, 0, 0, 0, 0])
        .dictionary(vec![
            b"ustar\0".to_vec(),
            b"SCHILY.xattr.user.".to_vec(),
            b"SCHILY.xattr.security.".to_vec(),
            b"GNU.sparse.".to_vec(),
            b".wh..wh..opq".to_vec(),
            b".wh.".to_vec(),
            b"mtime=".to_vec(),
            b"atime=".to_vec(),
            b"linkpath=".to_vec(),
        ]);

    let stats = fuzz_engine::run_with_fixup(
        cfg,
        |input| {
            let _ = fuzz_hooks::parse_tar_stream_metadata(input);
            if let Some(hdr) = input.first_chunk::<512>() {
                let _ = fuzz_hooks::verify_tar_header_checksum(hdr);
            }
            let _ = fuzz_hooks::data_runs_check(input);
            let _ = runs_of_zeros(input, 4096).len();
        },
        fixup_tar_headers,
    );

    assert!(stats.executions > 0);
}

#[test]
fn fuzz_disk_importer_apply_layer() {
    let tar_seed = build_rich_tar_seed();
    let gz_seed = gzip_bytes(&tar_seed);
    let scratch_parent = tempfile::tempdir().expect("tempdir for disk importer fuzz");

    let cfg = FuzzConfig::new("cladefs_fs::disk_importer_apply_layer")
        .max_len(12 * 1024)
        .max_duration(Duration::from_secs(2))
        .seed_bytes(tar_seed)
        .seed_bytes(gz_seed)
        .dictionary(vec![
            b".wh..wh..opq".to_vec(),
            b".wh.".to_vec(),
            b"SCHILY.xattr.user.".to_vec(),
            b"../".to_vec(),
        ]);

    let stats = fuzz_engine::run_with_fixup(
        cfg,
        |input| {
            if let Ok(mut importer) =
                DiskImporter::new_in(MIN_EXT4_BYTES, DiskFs::Ext4, Some(scratch_parent.path()))
            {
                let _ = importer.apply_layer(input);
            }
        },
        fixup_tar_headers,
    );

    assert!(stats.executions > 0);
}

#[test]
fn fuzz_pax_xattr_oci_and_disk_size() {
    let oci_index_seed = br#"{"manifests":[{"digest":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","annotations":{"org.opencontainers.image.ref.name":"latest"},"platform":{"architecture":"amd64","os":"linux"}}]}"#;
    let oci_manifest_seed = br#"{"layers":[{"digest":"sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"}]}"#;
    let pax_seed = b"25 SCHILY.xattr.user.k=v\n24 mtime=1700000000.1234\n10 uid=1000\n";

    let cfg = FuzzConfig::new("cladefs_fs::pax_xattr_oci_size")
        .max_len(8192)
        .max_duration(Duration::from_secs(2))
        .seed_bytes(oci_index_seed.to_vec())
        .seed_bytes(oci_manifest_seed.to_vec())
        .seed_bytes(pax_seed.to_vec())
        .dictionary(vec![
            b"user.".to_vec(),
            b"trusted.".to_vec(),
            b"security.".to_vec(),
            b"system.".to_vec(),
            b"cladefs.".to_vec(),
            b"sha256:".to_vec(),
            b"manifests".to_vec(),
            b"layers".to_vec(),
            b"linux".to_vec(),
            b"amd64".to_vec(),
            b"arm64".to_vec(),
        ]);

    let stats = fuzz_engine::run(cfg, |input| {
        let _ = fuzz_hooks::parse_pax_records(input);
        let _ = fuzz_hooks::normalize_entry_path(input);
        let _ = fuzz_hooks::parse_oci_blob_json(input);
        if let Ok(text) = std::str::from_utf8(input) {
            let _ = fuzz_hooks::validate_xattr(text);
            let _ = fuzz_hooks::parse_pax_time(text);
        }

        let mut c = InputCursor::new(input);
        let disk_size = c.u64();
        let fs = match c.u8() % 3 {
            0 => DiskFs::Ext4,
            1 => DiskFs::Xfs,
            _ => DiskFs::Raw,
        };
        let _ = validate_disk_size(disk_size, fs);
        let _ = memory_capacity(disk_size);
    });

    assert!(stats.executions > 0);
}
