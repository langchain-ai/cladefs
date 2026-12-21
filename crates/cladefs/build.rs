// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Refuses release builds without frame pointers and compresses debug sections in Linux release
//! binaries (`cladefsd`, `cladefsctl`), matching `crates/bucket_cell/build.rs` (`cladefs-gc`,
//! board 10269, board 12766).

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=build.rs");
    require_frame_pointers()?;
    compress_debug_sections()
}

/// Refuses a release build whose rustflags drop frame pointers (needed by `perf` and `/z/pprof`).
fn require_frame_pointers() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::var("PROFILE")? != "release" {
        return Ok(());
    }
    let flags = std::env::var("CARGO_ENCODED_RUSTFLAGS")?;
    if frame_pointers_kept(flags.split('\x1f')) {
        return Ok(());
    }
    Err("a release build without frame pointers, which perf and /z/pprof unwind by: a RUSTFLAGS \
         in the environment replaces .cargo/config.toml's -Cforce-frame-pointers=yes. Add it to \
         RUSTFLAGS, or unset RUSTFLAGS (docs/operating.md, Building and installing release binaries)"
        .into())
}

fn frame_pointers_kept<'a>(flags: impl Iterator<Item = &'a str>) -> bool {
    let mut kept = false;
    let mut option_next = false;
    for flag in flags {
        let option = if option_next {
            option_next = false;
            Some(flag)
        } else if flag == "-C" || flag == "--codegen" {
            option_next = true;
            None
        } else {
            flag.strip_prefix("-C").or_else(|| flag.strip_prefix("--codegen="))
        };
        if let Some(("force-frame-pointers", value)) =
            option.map(|option| option.split_once('=').unwrap_or((option, "yes")))
        {
            kept = matches!(value, "yes" | "y" | "on" | "true");
        }
    }
    kept
}

/// Compresses `.debug_*` sections with zlib (`SHF_COMPRESSED`) on Linux release binaries so line
/// tables stay readable by `backtrace`/`addr2line` while shrinking binaries ~3x (board 10269).
fn compress_debug_sections() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::var("PROFILE")? == "release" && std::env::var("CARGO_CFG_TARGET_OS")? == "linux" {
        println!("cargo:rustc-link-arg-bins=-Wl,--compress-debug-sections=zlib");
    }
    Ok(())
}
