// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#![cfg(target_os = "linux")]

use std::process::Command;

fn refuses(bin: &str, args: &[&str], code: i32, reason: &str) {
    let output = Command::new(bin).args(args).output().unwrap();
    assert_eq!(output.status.code(), Some(code), "{bin}: {output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains(reason), "{bin}: {output:?}");
}

#[test]
fn malformed_arguments_are_rejected_before_startup() {
    for server in [
        env!("CARGO_BIN_EXE_cladefs-9pd"),
        env!("CARGO_BIN_EXE_cladefs-lisafsd"),
        env!("CARGO_BIN_EXE_cladefs-nfsd"),
        env!("CARGO_BIN_EXE_cladefs-gofer"),
    ] {
        refuses(server, &["--invalid"], 2, "unknown argument: --invalid");
    }
    // The gofer runs confined but for an explicit opt-out (board 17799): serving a host directory,
    // which it can't confine itself to, needs it; its removed code cache is refused by name.
    let gofer = env!("CARGO_BIN_EXE_cladefs-gofer");
    refuses(gofer, &["--root", "/", "--io-fd", "3"], 2, "--root serves a host directory");
    refuses(gofer, &["--wasm-cache", "/tmp/cache"], 2, "--wasm-cache was removed");
    refuses(env!("CARGO_BIN_EXE_machined"), &["--invalid"], 2, "unexpected argument");
    refuses(env!("CARGO_BIN_EXE_libmachine-agent"), &["--port", "4294967296"], 2, "usage:");
    refuses(env!("CARGO_BIN_EXE_cladefs-setup"), &["format"], 1, "expected probe|format DIR");
    refuses(env!("CARGO_BIN_EXE_cladefs-gets"), &["unused", "-1"], 1, "usage:");
    refuses(env!("CARGO_BIN_EXE_cladefs-gc-fill"), &["unused", "1", "0", "1"], 1, "usage:");
    // RewindVM exploration's harness (tools/rewind): its guests start these by hand, so a renamed
    // subcommand or flag must fail here, not as a night of branches that never start. Each call
    // tools/rewind/guest/*.sh makes is made here with the flags it passes, then a bad one: the
    // refusal must name the bad one, which it would not if an earlier flag had been renamed.
    // chaos-oracle (the rewind driver's one-at-a-time suites, not the nightly's) reads its flags
    // by name and ignores others, so only its subcommand is held.
    let driver = env!("CARGO_BIN_EXE_cladefs-rewind-driver");
    let chaos = env!("CARGO_BIN_EXE_cladefs-chaos-client");
    let memory = env!("CARGO_BIN_EXE_cladefs-memory-driver");
    let audit = env!("CARGO_BIN_EXE_cladefs-cluster-audit");
    let s3 = env!("CARGO_BIN_EXE_cladefs-rewind-s3");
    for harness in [driver, chaos, memory, audit] {
        refuses(harness, &["--invalid"], 1, "unknown subcommand \"--invalid\"");
    }
    // The driver's unknown-subcommand error prints its usage too: this is missing arguments'.
    for subcommand in ["s3-init", "chaos-agent", "chaos-oracle"] {
        refuses(driver, &[subcommand], 1, "DRIVER_FATAL: usage:");
    }
    #[rustfmt::skip]
    let agent = ["agent", "--listen", "0.0.0.0:9101", "--control", "/run/cladefsd/control.sock",
        "--vms", "/run/cladefsd/vms.sock", "--data-root", "/data", "--invalid"];
    refuses(chaos, &agent, 1, "unexpected agent argument \"--invalid\"");
    #[rustfmt::skip]
    let orchestrate = ["orchestrate", "10.0.0.2:9101", "10.0.0.3:9101", "--suite", "full_chaos",
        "--workers", "6", "--budget-ms", "4000", "--model-out", "/tmp/chaos-model.json",
        "--invalid"];
    refuses(chaos, &orchestrate, 1, "unknown orchestrate flag \"--invalid\"");
    refuses(memory, &["create-ephemeral-memory"], 1, "usage: create-ephemeral-memory");
    #[rustfmt::skip]
    let stress = ["commit-vq-stress", "--vms", "/run/cladefsd/vms.sock", "--control",
        "/run/cladefsd/control.sock", "--rounds", "10", "--threads", "4", "--seed", "99",
        "--promote-live", "--reclaim-nodes", "4", "--invalid"];
    refuses(memory, &stress, 1, "unknown flag \"--invalid\"; usage: commit-vq-stress");
    // --cell takes a cell's ID, which a test can't make up: its own error is a missing value.
    refuses(memory, &["commit-vq-stress", "--cell"], 1, "missing value for --cell");
    #[rustfmt::skip]
    let cluster = ["cluster", "--s3", "http://10.0.0.1:9000", "--bucket", "cladefs", "--model",
        "/tmp/chaos-model.json", "--hosts", "10.0.0.2:9100,10.0.0.3:9100", "--check-drain-ms",
        "3000", "--invalid"];
    refuses(audit, &cluster, 1, "unknown cluster flag \"--invalid\"");
    #[rustfmt::skip]
    let bucket = ["--listen", "0.0.0.0:9000", "--data-dir", "/data/s3", "--bucket", "cladefs",
        "--faults", "--invalid"];
    refuses(s3, &bucket, 1, "unknown argument \"--invalid\"");
}
