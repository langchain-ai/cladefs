// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Real-world `MAP_SHARED` database crash-consistency suite (LMDB) on `F_DISK` XFS `dax=always`.
//!
//! Exercises LMDB in `MDB_WRITEMAP` (`writemap=True`, `sync=True`, `metasync=True`,
//! `map_async=False`) mode — pure `mmap(MAP_SHARED)` writes + `ftruncate` / `posix_fallocate`
//! mapsize growth (`16 MiB -> 48 MiB -> 96 MiB -> 160 MiB`, crossing 2 MiB DAX PMD and 4 MiB
//! `BlockDevice::stage()` boundaries) + `msync(MS_SYNC)` + concurrent `MAP_SHARED` reader —
//! across 3 repeated Firecracker `SIGKILL` crashes and full `cladefsd` cold restores (empty disk
//! root, empty part cache, tight `disk_private_bytes`, 25 ms bucket latency).
//!
//! Every committed transaction is acknowledged to the host over `AF_VSOCK` only after
//! `mdb_txn_commit` returns. After each `SIGKILL` + cold restore, a fresh Firecracker VM replays
//! the XFS journal, runs `xfs_repair -n /dev/vext0`, remounts `-o dax=always`, verifies
//! `STATX_ATTR_DAX` on `data.mdb`, scans every key/value in the B+tree, and asserts exact
//! deterministic consistency for every committed transaction up to `recovered_tx >= acked_tx` with
//! zero lost acknowledged transactions and zero torn transactions.

use macros::{guest, host};

pub struct TestDaxDiskLmdbCrash;

const MIB: u64 = 1 << 20;
const DISK_BYTES: u64 = 512 * MIB;
const VSOCK_PORT: u32 = 5082;
const ROUND_ENV: &str = "CLADEFS_LMDB_ROUND";
const ACKED_TX_ENV: &str = "CLADEFS_LMDB_ACKED_TX";
#[cfg(feature = "host")]
const CRASH_ROUNDS: usize = 3;
#[cfg(feature = "host")]
const TXNS_PER_ROUND: u64 = 24;

#[host]
mod host {
    use super::*;
    use crate::common::{cladefs_guest_should_run, setup_rootfs};
    use crate::crash_harness::host::{ColdDaemon, boot_disk_vm, vsock_listen, vsock_uds, wait_vm};
    use crate::rootfs::{ContextFile, Image};
    use crate::{ShouldRun, Test, TestOutcome, TestSetup};
    use anyhow::{Context, ensure};
    use std::io::{BufRead, BufReader};
    use std::time::Duration;

    const CONTAINERFILE: &str = "\
FROM alpine:3.22
RUN apk add --no-cache python3 py3-lmdb xfsprogs util-linux
COPY lmdb_crash_workload.py /usr/local/bin/lmdb_crash_workload.py
RUN chmod +x /usr/local/bin/lmdb_crash_workload.py
";

    const WORKLOAD_SCRIPT: &str = r#"#!/usr/bin/env python3
import argparse
import hashlib
import os
import struct
import sys
import threading
import time
import lmdb


def make_value(tx: int, kind: str, size: int) -> bytes:
    header = struct.pack("<Q16sI", tx, kind.encode("ascii").ljust(16, b"\0"), size)
    seed = hashlib.sha256(header).digest()
    body_len = size - len(header) - 32
    assert body_len >= 0
    # Deterministic non-trivial payload so every 4 KiB page carries unique bytes.
    chunks = []
    block_idx = 0
    rem = body_len
    while rem > 0:
        blk = hashlib.blake2b(seed + struct.pack("<I", block_idx), digest_size=64).digest()
        take = min(rem, len(blk))
        chunks.append(blk[:take])
        rem -= take
        block_idx += 1
    body = b"".join(chunks)
    digest = hashlib.sha256(header + body).digest()
    return header + body + digest


def value_digest(tx: int, kind: str, size: int) -> bytes:
    header = struct.pack("<Q16sI", tx, kind.encode("ascii").ljust(16, b"\0"), size)
    seed = hashlib.sha256(header).digest()
    body_len = size - len(header) - 32
    h = hashlib.sha256(header)
    block_idx = 0
    rem = body_len
    while rem > 0:
        blk = hashlib.blake2b(seed + struct.pack("<I", block_idx), digest_size=64).digest()
        take = min(rem, len(blk))
        h.update(blk[:take])
        rem -= take
        block_idx += 1
    return h.digest()


def big_size_for(tx: int) -> int:
    # Once map_size has grown past 16 MiB (tx > 4), every 4th tx writes a 2.5 MiB value to cross
    # 2 MiB DAX PMD boundaries inside LMDB's MAP_SHARED mapping.
    if tx > 4 and tx % 4 == 0:
        return (2 << 20) + (512 << 10)
    return 256 << 10


def expected_specs(up_to_tx: int):
    specs = {b"meta:tx_id": ("meta", up_to_tx, 0)}
    for t in range(1, up_to_tx + 1):
        specs[f"k:small:{t % 256:04d}".encode()] = ("small", t, 512)
        specs[f"k:med:{t % 64:04d}".encode()] = ("med", t, 16 << 10)
        specs[f"k:big:{t % 8:04d}".encode()] = ("big", t, big_size_for(t))
        specs[f"k:eph:{t:06d}".encode()] = ("eph", t, 4096)
        if t > 24:
            specs.pop(f"k:eph:{t - 24:06d}".encode(), None)
    return specs


def fsync_dir(path: str) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def grow_mapsize_with_fallocate(env: lmdb.Environment, db_dir: str, new_size: int) -> None:
    cur = env.info()["map_size"]
    if new_size <= cur:
        return
    env.set_mapsize(new_size)
    data_path = os.path.join(db_dir, "data.mdb")
    fd = os.open(data_path, os.O_RDWR)
    try:
        st_size = os.fstat(fd).st_size
        if st_size < new_size:
            os.ftruncate(fd, new_size)
        os.posix_fallocate(fd, 0, new_size)
        os.fsync(fd)
    finally:
        os.close(fd)
    fsync_dir(db_dir)


def verify_db(env: lmdb.Environment, acked_tx: int) -> int:
    with env.begin(write=False) as txn:
        raw_tx = txn.get(b"meta:tx_id")
        if acked_tx == 0 and raw_tx is None:
            return 0
        assert raw_tx is not None, f"missing meta:tx_id (acked_tx={acked_tx})"
        recovered_tx = int(raw_tx.decode("ascii"))
        assert recovered_tx >= acked_tx, (
            f"LOST ACKNOWLEDGED TRANSACTION: recovered_tx={recovered_tx} < acked_tx={acked_tx}"
        )

        specs = expected_specs(recovered_tx)
        seen = 0
        cursor = txn.cursor()
        for key, val in cursor:
            seen += 1
            assert key in specs, f"unexpected/unreaped key {key!r} at recovered_tx={recovered_tx}"
            kind, tx, size = specs[key]
            if kind == "meta":
                assert val == str(tx).encode("ascii"), f"meta mismatch: {val!r} != {tx}"
            else:
                assert len(val) == size, f"key {key!r}: len {len(val)} != {size}"
                stored_tx, stored_kind, stored_size = struct.unpack("<Q16sI", val[:28])
                assert stored_tx == tx, f"key {key!r}: header tx {stored_tx} != {tx}"
                assert stored_kind.rstrip(b"\0").decode("ascii") == kind
                assert stored_size == size
                stored_digest = val[-32:]
                computed_digest = hashlib.sha256(val[:-32]).digest()
                assert stored_digest == computed_digest, f"key {key!r}: SHA-256 corruption"
                expected_dig = value_digest(tx, kind, size)
                assert stored_digest == expected_dig, (
                    f"key {key!r}: deterministic payload mismatch for tx={tx}"
                )

        assert seen == len(specs), f"entry count mismatch: scanned {seen} != expected {len(specs)}"
        stat_entries = env.stat()["entries"]
        assert stat_entries == len(specs), (
            f"env.stat().entries={stat_entries} != expected {len(specs)}"
        )
        return recovered_tx


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--db-dir", required=True)
    parser.add_argument("--acked-tx", type=int, required=True)
    parser.add_argument("--round", type=int, default=0)
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()

    os.makedirs(args.db_dir, exist_ok=True)
    data_path = os.path.join(args.db_dir, "data.mdb")
    existing_size = os.path.getsize(data_path) if os.path.exists(data_path) else 0
    initial_map = max(existing_size, 16 << 20)

    env = lmdb.open(
        args.db_dir,
        map_size=initial_map,
        writemap=True,
        sync=True,
        metasync=True,
        map_async=False,
        max_readers=32,
        lock=True,
    )
    if existing_size == 0:
        fsync_dir(args.db_dir)
        fsync_dir(os.path.dirname(args.db_dir))

    recovered_tx = verify_db(env, args.acked_tx)
    print(f"VERIFIED {recovered_tx}", flush=True)
    if args.verify_only:
        env.sync(True)
        env.close()
        return

    # Target mapsize per crash round, forcing ftruncate + posix_fallocate + MAP_SHARED remaps.
    round_targets = {0: 48 << 20, 1: 96 << 20, 2: 160 << 20}
    target_map = round_targets.get(args.round, 160 << 20)
    if args.round > 0:
        grow_mapsize_with_fallocate(env, args.db_dir, target_map)

    stop_reader = threading.Event()
    reader_lock = threading.Lock()
    reader_error = None

    def reader_loop() -> None:
        nonlocal reader_error
        while not stop_reader.is_set():
            with reader_lock:
                if stop_reader.is_set():
                    break
                try:
                    with env.begin(write=False) as rtxn:
                        raw = rtxn.get(b"meta:tx_id")
                        if raw is not None:
                            cur_tx = int(raw.decode("ascii"))
                            v = rtxn.get(f"k:small:{cur_tx % 256:04d}".encode())
                            if v != make_value(cur_tx, "small", 512):
                                raise AssertionError(f"inconsistent reader snapshot at {cur_tx}")
                except BaseException as error:
                    reader_error = error
                    return
            time.sleep(0.005)

    reader = threading.Thread(target=reader_loop, daemon=True)
    reader.start()

    tx = recovered_tx
    while True:
        tx += 1
        # Mid-round inline grow on round 0 once tx reaches 5 (16 MiB -> 48 MiB).
        if tx == 5 and env.info()["map_size"] < target_map:
            with reader_lock:
                grow_mapsize_with_fallocate(env, args.db_dir, target_map)

        big_sz = big_size_for(tx)
        with env.begin(write=True) as wtxn:
            wtxn.put(b"meta:tx_id", str(tx).encode("ascii"))
            wtxn.put(f"k:small:{tx % 256:04d}".encode(), make_value(tx, "small", 512))
            wtxn.put(f"k:med:{tx % 64:04d}".encode(), make_value(tx, "med", 16 << 10))
            wtxn.put(f"k:big:{tx % 8:04d}".encode(), make_value(tx, "big", big_sz))
            wtxn.put(f"k:eph:{tx:06d}".encode(), make_value(tx, "eph", 4096))
            if tx > 24:
                wtxn.delete(f"k:eph:{tx - 24:06d}".encode())
        # `with env.begin(write=True)` committed with sync=True + metasync=True + writemap=True
        # (msync(MS_SYNC) on MAP_SHARED). Report durable commit to host.
        with reader_lock:
            if reader_error is not None:
                raise RuntimeError("concurrent LMDB reader failed") from reader_error
            print(f"COMMIT {tx}", flush=True)


if __name__ == "__main__":
    main()
"#;

    const IMAGE: Image = Image {
        containerfile: CONTAINERFILE,
        downloads: &[],
        files: &[ContextFile { name: "lmdb_crash_workload.py", contents: WORKLOAD_SCRIPT }],
    };

    impl TestDaxDiskLmdbCrash {
        fn run(&self, test_setup: &TestSetup) -> anyhow::Result<()> {
            let root = setup_rootfs(test_setup)?;
            let mut daemon = ColdDaemon::start(test_setup, "lmdb-crash", None, None)?;
            let cell = daemon.create_disk_cell(DISK_BYTES)?;
            let mut acked_tx: u64 = 0;

            for round in 0..CRASH_ROUNDS {
                let name = format!("round-{round}");
                let uds = vsock_uds("lmdb", &name);
                let listener = vsock_listen(&uds, VSOCK_PORT)?;
                let round_s = round.to_string();
                let acked_s = acked_tx.to_string();
                let mut vm = boot_disk_vm(
                    test_setup,
                    &root,
                    &name,
                    daemon.socket(),
                    cell,
                    DISK_BYTES,
                    DISK_BYTES,
                    2,
                    1024,
                    &uds,
                    &[(ROUND_ENV, &round_s), (ACKED_TX_ENV, &acked_s)],
                )?;
                let stream = vm.accept_within(&listener, Some(Duration::from_secs(180)))?;
                let mut reader = BufReader::new(stream);

                let mut line = String::new();
                reader.read_line(&mut line).context("reading VERIFIED line")?;
                let verified_tx: u64 = line
                    .trim()
                    .strip_prefix("VERIFIED ")
                    .with_context(|| format!("round {round}: expected VERIFIED, got {line:?}"))?
                    .parse()
                    .context("parsing VERIFIED tx")?;
                ensure!(
                    verified_tx >= acked_tx,
                    "round {round}: lost acknowledged tx: verified_tx={verified_tx} < acked_tx={acked_tx}"
                );
                acked_tx = verified_tx;

                let target_tx = acked_tx + TXNS_PER_ROUND;
                while acked_tx < target_tx {
                    line.clear();
                    let n = reader.read_line(&mut line).context("reading COMMIT line")?;
                    ensure!(
                        n > 0,
                        "round {round}: guest disconnected before target_tx={target_tx}"
                    );
                    let tx: u64 = line
                        .trim()
                        .strip_prefix("COMMIT ")
                        .with_context(|| format!("round {round}: expected COMMIT, got {line:?}"))?
                        .parse()
                        .context("parsing COMMIT tx")?;
                    ensure!(
                        tx == acked_tx + 1,
                        "round {round}: non-monotonic COMMIT {tx} (expected {})",
                        acked_tx + 1
                    );
                    acked_tx = tx;
                }
                eprintln!(
                    "lmdb-crash: round {round} verified={verified_tx}, acked={acked_tx}; sending SIGKILL"
                );
                drop(reader);
                vm.kill()?;
                daemon.cold_restore(cell, DISK_BYTES)?;
            }

            // Final verification VM on cold-restored disk.
            let uds = vsock_uds("lmdb", "verify");
            let acked_s = acked_tx.to_string();
            let verify_vm = boot_disk_vm(
                test_setup,
                &root,
                "verify",
                daemon.socket(),
                cell,
                DISK_BYTES,
                DISK_BYTES,
                2,
                1024,
                &uds,
                &[(ROUND_ENV, "verify"), (ACKED_TX_ENV, &acked_s)],
            )?;
            wait_vm(verify_vm, "verify")?;
            daemon.shutdown()?;
            Ok(())
        }
    }

    impl Test for TestDaxDiskLmdbCrash {
        fn should_run(&self) -> ShouldRun {
            cladefs_guest_should_run()
        }

        fn rootfs_image(&self) -> Option<Image> {
            Some(IMAGE)
        }

        fn timeout_secs(&self) -> u64 {
            420
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            self.run(&test_setup)
        }

        fn check(self: Box<Self>, stdout: Vec<u8>, _test_setup: TestSetup) -> TestOutcome {
            let output = String::from_utf8_lossy(&stdout);
            if output == "OK\n" {
                TestOutcome::Pass
            } else {
                TestOutcome::Fail(format!("expected \"OK\\n\", got {output:?}"))
            }
        }
    }
}

#[guest]
mod guest {
    use super::*;
    use crate::Test;
    use crate::crash_harness::FsKind;
    use crate::crash_harness::guest::{mkfs, mount_dax, replay_and_fsck, umount, wait_for_disk};
    use crate::guest_dax::{is_dax, try_vsock_connect};
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    const DB_DIR: &str = "/mnt/disk/lmdb";

    fn connect_host() -> std::fs::File {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match try_vsock_connect(VSOCK_PORT) {
                Ok(f) => return f,
                Err(err) => {
                    assert!(Instant::now() < deadline, "vsock connect port {VSOCK_PORT}: {err}");
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }
    }

    impl Test for TestDaxDiskLmdbCrash {
        fn in_guest(self: Box<Self>) {
            wait_for_disk(DISK_BYTES);
            let round = std::env::var(ROUND_ENV).expect("CLADEFS_LMDB_ROUND");
            let acked_tx = std::env::var(ACKED_TX_ENV).expect("CLADEFS_LMDB_ACKED_TX");

            if round == "verify" {
                replay_and_fsck(FsKind::Xfs);
                mount_dax(FsKind::Xfs);
                assert!(is_dax(&format!("{DB_DIR}/data.mdb")), "data.mdb is not DAX after restore");
                let status = Command::new("python3")
                    .args([
                        "/usr/local/bin/lmdb_crash_workload.py",
                        "--db-dir",
                        DB_DIR,
                        "--acked-tx",
                        &acked_tx,
                        "--verify-only",
                    ])
                    .stdout(Stdio::from(std::io::stderr()))
                    .status()
                    .expect("run lmdb verify-only");
                assert!(status.success(), "lmdb final verification failed: {status}");
                umount();
                println!("OK");
                return;
            }

            let round_num: usize = round.parse().expect("parse round");
            if round_num == 0 {
                mkfs(FsKind::Xfs);
                mount_dax(FsKind::Xfs);
            } else {
                replay_and_fsck(FsKind::Xfs);
                mount_dax(FsKind::Xfs);
                assert!(
                    is_dax(&format!("{DB_DIR}/data.mdb")),
                    "data.mdb is not DAX on round {round_num}"
                );
            }

            let mut host = connect_host();
            let mut child = Command::new("python3")
                .args([
                    "/usr/local/bin/lmdb_crash_workload.py",
                    "--db-dir",
                    DB_DIR,
                    "--acked-tx",
                    &acked_tx,
                    "--round",
                    &round,
                ])
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("spawn lmdb workload");

            let stdout = child.stdout.take().expect("child stdout");
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                let line = line.expect("read line from lmdb workload");
                writeln!(host, "{line}").expect("forward line to host");
                host.flush().expect("flush line to host");
            }
            let status = child.wait().expect("wait lmdb workload");
            panic!("lmdb workload exited unexpectedly before host SIGKILL: {status}");
        }
    }
}
