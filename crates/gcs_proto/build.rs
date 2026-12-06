// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Compiles googleapis' `google/storage/v2/storage.proto` (`proto/`, vendored) with `protox` +
//! `madsim-tonic-build`, as `cladefs_proto` compiles cladefs's own: its client runs on madsim's
//! simulated network under `--cfg madsim`, on tonic's outside (doc-34).

use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?).join("proto");
    let storage = root.join("google/storage/v2/storage.proto");
    println!("cargo:rerun-if-changed={}", root.display());
    let mut compiler = protox::Compiler::new([&root])?;
    compiler.include_imports(true).include_source_info(true).open_files([&storage])?;
    let set = PathBuf::from(std::env::var("OUT_DIR")?).join("protos.bin");
    std::fs::write(&set, compiler.encode_file_descriptor_set())?;
    madsim_tonic_build::configure()
        .file_descriptor_set_path(&set)
        .skip_protoc_run()
        // An object's bytes, read and written, without a copy into a `Vec`.
        .bytes([".google.storage.v2.ChecksummedData.content"])
        .compile_protos(&[&storage], &[&root])?;
    Ok(())
}
