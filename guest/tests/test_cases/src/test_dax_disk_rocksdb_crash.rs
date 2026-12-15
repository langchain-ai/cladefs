// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Real-world RocksDB blackbox crash-consistency suite on `F_DISK` XFS `dax=always`.
//!
//! Compiles a self-contained C++ blackbox crash driver against Alpine's real `librocksdb` 10.x
//! (`rocksdb-dev`) inside the guest rootfs and runs 3 repeated Firecracker `SIGKILL` + cold
//! `cladefsd` restore cycles (empty disk root, empty part cache, tight `disk_private_bytes`, 25 ms
//! bucket latency).
//!
//! Across crash rounds the driver cycles RocksDB I/O modes to exercise every kernel/DAX path:
//! - Round 0 (`mmap`): `allow_mmap_reads = true`, `allow_mmap_writes = true`, `allow_fallocate = true`
//! - Round 1 (`direct`): `use_direct_reads = true`, `use_direct_io_for_flush_and_compaction = true`,
//!   `allow_fallocate = true`
//! - Round 2 (`mixed`): `allow_mmap_reads = true`, `use_direct_io_for_flush_and_compaction = true`,
//!   `allow_fallocate = true`
//!
//! All committed batches write with `WriteOptions::sync = true` (`fdatasync`) across keys spanning
//! 512 B to 256 KiB while small memtable/L0 budgets and a concurrent background thread force
//! continuous SST flushes (`fallocate`), L0->L1 compactions, MANIFEST updates, obsolete SST/WAL
//! unlinks, and unsynced writes to a separate `uncommitted` column family. After every `SIGKILL`
//! and cold restore, a fresh VM runs `xfs_repair -n /dev/vext0`, verifies `STATX_ATTR_DAX`,
//! replays RocksDB WAL + MANIFEST, runs `db->VerifyChecksum()`, and verifies every committed key
//! against the host-tracked committed-sequence oracle.

use macros::{guest, host};

pub struct TestDaxDiskRocksdbCrash;

const MIB: u64 = 1 << 20;
const DISK_BYTES: u64 = 768 * MIB;
const VSOCK_PORT: u32 = 5083;
const ROUND_ENV: &str = "CLADEFS_ROCKSDB_ROUND";
const ACKED_SEQ_ENV: &str = "CLADEFS_ROCKSDB_ACKED_SEQ";
#[cfg(feature = "host")]
const CRASH_ROUNDS: usize = 3;
#[cfg(feature = "host")]
const BATCHES_PER_ROUND: u64 = 40;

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
RUN apk add --no-cache rocksdb rocksdb-dev g++ xfsprogs util-linux
COPY rocksdb_crash_driver.cc /tmp/rocksdb_crash_driver.cc
RUN g++ -O2 -std=c++17 /tmp/rocksdb_crash_driver.cc -lrocksdb -lpthread -o /usr/local/bin/rocksdb-crash-driver \
    && rm -f /tmp/rocksdb_crash_driver.cc \
    && apk del --no-cache g++ rocksdb-dev
";

    const DRIVER_CC: &str = r#"// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <map>
#include <memory>
#include <sstream>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

#include <rocksdb/db.h>
#include <rocksdb/iterator.h>
#include <rocksdb/options.h>
#include <rocksdb/write_batch.h>

namespace {

uint64_t splitmix64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

uint64_t fnv1a64(const char* data, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; ++i) {
        h ^= static_cast<uint8_t>(data[i]);
        h *= 1099511628211ULL;
    }
    return h;
}

std::string make_value(uint64_t seq, uint32_t tag, size_t len) {
    std::string out(len, '\0');
    uint64_t hdr[2] = {seq, (static_cast<uint64_t>(tag) << 32) | static_cast<uint64_t>(len)};
    std::memcpy(out.data(), hdr, sizeof(hdr));
    uint64_t state = splitmix64(seq ^ (static_cast<uint64_t>(tag) * 0x517cc1b727220a95ULL));
    size_t pos = sizeof(hdr);
    size_t payload_end = len - sizeof(uint64_t);
    while (pos < payload_end) {
        state = splitmix64(state + pos);
        size_t take = std::min(sizeof(state), payload_end - pos);
        std::memcpy(out.data() + pos, &state, take);
        pos += take;
    }
    uint64_t csum = fnv1a64(out.data(), payload_end);
    std::memcpy(out.data() + payload_end, &csum, sizeof(csum));
    return out;
}

struct ExpectedSpec {
    uint64_t seq;
    uint32_t tag;
    size_t len;
};

std::string key_small(uint64_t slot) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "k:small:%04llu", static_cast<unsigned long long>(slot));
    return buf;
}

std::string key_med(uint64_t slot) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "k:med:%04llu", static_cast<unsigned long long>(slot));
    return buf;
}

std::string key_big(uint64_t slot) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "k:big:%04llu", static_cast<unsigned long long>(slot));
    return buf;
}

std::string key_eph(uint64_t seq) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "k:eph:%06llu", static_cast<unsigned long long>(seq));
    return buf;
}

void fsync_dir(const std::string& path) {
    int fd = ::open(path.c_str(), O_RDONLY | O_DIRECTORY);
    if (fd < 0) {
        std::perror(("open dir " + path).c_str());
        std::exit(1);
    }
    if (::fsync(fd) != 0) {
        std::perror(("fsync dir " + path).c_str());
        ::close(fd);
        std::exit(1);
    }
    ::close(fd);
}

void die(const std::string& msg) {
    std::cerr << "rocksdb-crash-driver FATAL: " << msg << "\n";
    std::cerr.flush();
    std::exit(1);
}

void configure_options(rocksdb::Options& opts, const std::string& mode) {
    opts.create_if_missing = true;
    opts.create_missing_column_families = true;
    opts.paranoid_checks = true;
    opts.compression = rocksdb::kNoCompression;
    opts.allow_fallocate = true;
    opts.wal_recovery_mode = rocksdb::WALRecoveryMode::kTolerateCorruptedTailRecords;
    // Small buffers & L0 trigger so flushes, L0->L1 compactions, and SST/WAL unlinks happen
    // continuously within every crash window.
    opts.write_buffer_size = 2ULL << 20;
    opts.max_write_buffer_number = 3;
    opts.level0_file_num_compaction_trigger = 2;
    opts.target_file_size_base = 4ULL << 20;
    opts.max_bytes_for_level_base = 8ULL << 20;
    opts.max_background_jobs = 4;

    if (mode == "mmap") {
        opts.allow_mmap_reads = true;
        opts.allow_mmap_writes = true;
        opts.use_direct_reads = false;
        opts.use_direct_io_for_flush_and_compaction = false;
    } else if (mode == "direct") {
        opts.allow_mmap_reads = false;
        opts.allow_mmap_writes = false;
        opts.use_direct_reads = true;
        opts.use_direct_io_for_flush_and_compaction = true;
    } else if (mode == "mixed") {
        opts.allow_mmap_reads = true;
        opts.allow_mmap_writes = false;
        opts.use_direct_reads = false;
        opts.use_direct_io_for_flush_and_compaction = true;
    } else if (mode == "verify") {
        opts.allow_mmap_reads = true;
        opts.allow_mmap_writes = false;
        opts.use_direct_reads = false;
        opts.use_direct_io_for_flush_and_compaction = false;
    } else {
        die("unknown mode: " + mode);
    }
}

uint64_t verify_committed(
    rocksdb::DB* db,
    rocksdb::ColumnFamilyHandle* default_cf,
    uint64_t acked_seq
) {
    rocksdb::Status s = db->VerifyChecksum();
    if (!s.ok()) {
        die("VerifyChecksum failed: " + s.ToString());
    }

    std::string raw_seq;
    s = db->Get(rocksdb::ReadOptions(), default_cf, "meta:seq", &raw_seq);
    if (s.IsNotFound() && acked_seq == 0) {
        return 0;
    }
    if (!s.ok()) {
        die("reading meta:seq failed (acked_seq=" + std::to_string(acked_seq) + "): " +
            s.ToString());
    }
    uint64_t recovered_seq = std::stoull(raw_seq);
    if (recovered_seq < acked_seq) {
        die("LOST ACKNOWLEDGED WRITE: recovered_seq=" + std::to_string(recovered_seq) +
            " < acked_seq=" + std::to_string(acked_seq));
    }

    std::map<std::string, ExpectedSpec> expected;
    for (uint64_t t = 1; t <= recovered_seq; ++t) {
        expected[key_small(t % 512)] = {t, 1, 512};
        expected[key_med(t % 128)] = {t, 2, 16384};
        expected[key_big(t % 32)] = {t, 3, (t % 5 == 0) ? (256ULL << 10) : (64ULL << 10)};
        expected[key_eph(t)] = {t, 4, 4096};
        if (t > 32) {
            expected.erase(key_eph(t - 32));
        }
    }

    size_t seen = 0;
    std::unique_ptr<rocksdb::Iterator> it(db->NewIterator(rocksdb::ReadOptions(), default_cf));
    for (it->SeekToFirst(); it->Valid(); it->Next()) {
        std::string k = it->key().ToString();
        std::string v = it->value().ToString();
        if (k == "meta:seq") {
            if (v != std::to_string(recovered_seq)) {
                die("meta:seq mismatch during scan");
            }
            continue;
        }
        auto found = expected.find(k);
        if (found == expected.end()) {
            die("unexpected/unreaped key " + k + " at recovered_seq=" +
                std::to_string(recovered_seq));
        }
        const ExpectedSpec& spec = found->second;
        std::string want = make_value(spec.seq, spec.tag, spec.len);
        if (v != want) {
            die("value corruption on key " + k + " (expected seq=" + std::to_string(spec.seq) +
                ", len=" + std::to_string(spec.len) + ", got len=" + std::to_string(v.size()) + ")");
        }
        ++seen;
    }
    if (!it->status().ok()) {
        die("iterator error: " + it->status().ToString());
    }
    if (seen != expected.size()) {
        die("key count mismatch: seen=" + std::to_string(seen) +
            " != expected=" + std::to_string(expected.size()));
    }
    return recovered_seq;
}

}  // namespace

int main(int argc, char** argv) {
    std::string db_dir;
    std::string mode = "mmap";
    uint64_t acked_seq = 0;
    bool verify_only = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--db-dir" && i + 1 < argc) {
            db_dir = argv[++i];
        } else if (arg == "--mode" && i + 1 < argc) {
            mode = argv[++i];
        } else if (arg == "--acked-seq" && i + 1 < argc) {
            acked_seq = std::stoull(argv[++i]);
        } else if (arg == "--verify-only") {
            verify_only = true;
        } else {
            die("unknown argument: " + arg);
        }
    }
    if (db_dir.empty()) {
        die("--db-dir is required");
    }

    rocksdb::Options opts;
    configure_options(opts, mode);
    rocksdb::ColumnFamilyOptions cf_opts(opts);

    std::vector<rocksdb::ColumnFamilyDescriptor> cf_descs = {
        {rocksdb::kDefaultColumnFamilyName, cf_opts},
        {"uncommitted", cf_opts},
    };
    std::vector<rocksdb::ColumnFamilyHandle*> handles;
    rocksdb::DB* raw_db = nullptr;
    rocksdb::Status s = rocksdb::DB::Open(opts, db_dir, cf_descs, &handles, &raw_db);
    if (!s.ok()) {
        die("DB::Open failed: " + s.ToString());
    }
    std::unique_ptr<rocksdb::DB> db(raw_db);
    rocksdb::ColumnFamilyHandle* default_cf = handles[0];
    rocksdb::ColumnFamilyHandle* uncommitted_cf = handles[1];

    if (acked_seq == 0) {
        fsync_dir(db_dir);
        size_t slash = db_dir.find_last_of('/');
        if (slash != std::string::npos && slash > 0) {
            fsync_dir(db_dir.substr(0, slash));
        }
    }

    uint64_t recovered_seq = verify_committed(db.get(), default_cf, acked_seq);
    std::cout << "VERIFIED " << recovered_seq << "\n" << std::flush;

    if (verify_only) {
        for (auto* h : handles) {
            db->DestroyColumnFamilyHandle(h);
        }
        s = db->Close();
        if (!s.ok()) {
            die("DB::Close failed: " + s.ToString());
        }
        return 0;
    }

    // Background thread: hammers the `uncommitted` CF with unsynced writes and forces flushes &
    // compactions so SST fallocate, background compaction, MANIFEST updates, and obsolete file
    // unlinks are actively running when the host SIGKILLs the VM.
    std::atomic<bool> stop_bg{false};
    std::thread bg([&]() {
        uint64_t n = 0;
        rocksdb::WriteOptions unsync_opts;
        unsync_opts.sync = false;
        while (!stop_bg.load(std::memory_order_relaxed)) {
            ++n;
            std::string k = "u:" + std::to_string(n % 256);
            std::string v = make_value(n, 99, 65536);
            (void)db->Put(unsync_opts, uncommitted_cf, k, v);
            if (n % 32 == 0) {
                rocksdb::FlushOptions fopts;
                fopts.wait = false;
                (void)db->Flush(fopts, uncommitted_cf);
            }
            if (n % 96 == 0) {
                (void)db->CompactRange(rocksdb::CompactRangeOptions(), uncommitted_cf, nullptr, nullptr);
            }
        }
    });

    rocksdb::WriteOptions sync_opts;
    sync_opts.sync = true;
    uint64_t seq = recovered_seq;
    while (true) {
        ++seq;
        rocksdb::WriteBatch batch;
        batch.Put(default_cf, "meta:seq", std::to_string(seq));
        batch.Put(default_cf, key_small(seq % 512), make_value(seq, 1, 512));
        batch.Put(default_cf, key_med(seq % 128), make_value(seq, 2, 16384));
        size_t big_len = (seq % 5 == 0) ? (256ULL << 10) : (64ULL << 10);
        batch.Put(default_cf, key_big(seq % 32), make_value(seq, 3, big_len));
        batch.Put(default_cf, key_eph(seq), make_value(seq, 4, 4096));
        if (seq > 32) {
            batch.Delete(default_cf, key_eph(seq - 32));
        }

        s = db->Write(sync_opts, &batch);
        if (!s.ok()) {
            die("sync Write failed at seq=" + std::to_string(seq) + ": " + s.ToString());
        }
        // Periodically force a committed-CF flush + compaction to create new SSTs and unlink old
        // SSTs/WALs on XFS DAX.
        if (seq % 12 == 0) {
            rocksdb::FlushOptions fopts;
            fopts.wait = true;
            s = db->Flush(fopts, default_cf);
            if (!s.ok()) {
                die("Flush failed at seq=" + std::to_string(seq) + ": " + s.ToString());
            }
        }
        if (seq % 24 == 0) {
            s = db->CompactRange(rocksdb::CompactRangeOptions(), default_cf, nullptr, nullptr);
            if (!s.ok()) {
                die("CompactRange failed at seq=" + std::to_string(seq) + ": " + s.ToString());
            }
        }
        std::cout << "COMMIT " << seq << "\n" << std::flush;
    }

    stop_bg.store(true);
    bg.join();
    return 0;
}
"#;

    const IMAGE: Image = Image {
        containerfile: CONTAINERFILE,
        downloads: &[],
        files: &[ContextFile { name: "rocksdb_crash_driver.cc", contents: DRIVER_CC }],
    };

    impl TestDaxDiskRocksdbCrash {
        fn run(&self, test_setup: &TestSetup) -> anyhow::Result<()> {
            let root = setup_rootfs(test_setup)?;
            let mut daemon = ColdDaemon::start(test_setup, "rocksdb-crash", None, None)?;
            let cell = daemon.create_disk_cell(DISK_BYTES)?;
            let mut acked_seq: u64 = 0;

            for round in 0..CRASH_ROUNDS {
                let name = format!("round-{round}");
                let uds = vsock_uds("rocksdb", &name);
                let listener = vsock_listen(&uds, VSOCK_PORT)?;
                let round_s = round.to_string();
                let acked_s = acked_seq.to_string();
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
                    &[(ROUND_ENV, &round_s), (ACKED_SEQ_ENV, &acked_s)],
                )?;
                let stream = vm.accept_within(&listener, Some(Duration::from_secs(180)))?;
                let mut reader = BufReader::new(stream);

                let mut line = String::new();
                reader.read_line(&mut line).context("reading VERIFIED line")?;
                let verified_seq: u64 = line
                    .trim()
                    .strip_prefix("VERIFIED ")
                    .with_context(|| format!("round {round}: expected VERIFIED, got {line:?}"))?
                    .parse()
                    .context("parsing VERIFIED seq")?;
                ensure!(
                    verified_seq >= acked_seq,
                    "round {round}: lost acknowledged write: verified_seq={verified_seq} < acked_seq={acked_seq}"
                );
                acked_seq = verified_seq;

                let target_seq = acked_seq + BATCHES_PER_ROUND;
                while acked_seq < target_seq {
                    line.clear();
                    let n = reader.read_line(&mut line).context("reading COMMIT line")?;
                    ensure!(
                        n > 0,
                        "round {round}: guest disconnected before target_seq={target_seq}"
                    );
                    let seq: u64 = line
                        .trim()
                        .strip_prefix("COMMIT ")
                        .with_context(|| format!("round {round}: expected COMMIT, got {line:?}"))?
                        .parse()
                        .context("parsing COMMIT seq")?;
                    ensure!(
                        seq == acked_seq + 1,
                        "round {round}: non-monotonic COMMIT {seq} (expected {})",
                        acked_seq + 1
                    );
                    acked_seq = seq;
                }
                eprintln!(
                    "rocksdb-crash: round {round} verified={verified_seq}, acked={acked_seq}; sending SIGKILL"
                );
                drop(reader);
                vm.kill()?;
                daemon.cold_restore(cell, DISK_BYTES)?;
            }

            // Final verification VM on cold-restored disk.
            let uds = vsock_uds("rocksdb", "verify");
            let acked_s = acked_seq.to_string();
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
                &[(ROUND_ENV, "verify"), (ACKED_SEQ_ENV, &acked_s)],
            )?;
            wait_vm(verify_vm, "verify")?;
            daemon.shutdown()?;
            Ok(())
        }
    }

    impl Test for TestDaxDiskRocksdbCrash {
        fn should_run(&self) -> ShouldRun {
            cladefs_guest_should_run()
        }

        fn rootfs_image(&self) -> Option<Image> {
            Some(IMAGE)
        }

        fn timeout_secs(&self) -> u64 {
            480
        }

        fn start_vm(self: Box<Self>, test_setup: TestSetup) -> anyhow::Result<()> {
            if let Err(err) = self.run(&test_setup) {
                eprintln!("{err:#}");
                std::process::exit(1);
            }
            std::process::exit(0);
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

    const DB_DIR: &str = "/mnt/disk/rocksdb";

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

    fn assert_db_dax() {
        let current = format!("{DB_DIR}/CURRENT");
        assert!(is_dax(&current), "{current} is not DAX");
    }

    fn mode_for_round(round: usize) -> &'static str {
        match round % 3 {
            0 => "mmap",
            1 => "direct",
            _ => "mixed",
        }
    }

    impl Test for TestDaxDiskRocksdbCrash {
        fn in_guest(self: Box<Self>) {
            wait_for_disk(DISK_BYTES);
            let round = std::env::var(ROUND_ENV).expect("CLADEFS_ROCKSDB_ROUND");
            let acked_seq = std::env::var(ACKED_SEQ_ENV).expect("CLADEFS_ROCKSDB_ACKED_SEQ");

            if round == "verify" {
                replay_and_fsck(FsKind::Xfs);
                mount_dax(FsKind::Xfs);
                assert_db_dax();
                let status = Command::new("/usr/local/bin/rocksdb-crash-driver")
                    .args([
                        "--db-dir",
                        DB_DIR,
                        "--mode",
                        "verify",
                        "--acked-seq",
                        &acked_seq,
                        "--verify-only",
                    ])
                    .stdout(Stdio::from(std::io::stderr()))
                    .status()
                    .expect("run rocksdb verify-only");
                assert!(status.success(), "rocksdb final verification failed: {status}");
                umount();
                println!("OK");
                return;
            }

            let round_num: usize = round.parse().expect("parse round");
            if round_num == 0 {
                mkfs(FsKind::Xfs);
                mount_dax(FsKind::Xfs);
                std::fs::create_dir_all(DB_DIR).expect("create rocksdb dir");
            } else {
                replay_and_fsck(FsKind::Xfs);
                mount_dax(FsKind::Xfs);
                assert_db_dax();
            }

            let mode = mode_for_round(round_num);
            eprintln!("rocksdb-crash: round {round_num} starting in mode={mode} acked={acked_seq}");
            let mut host = connect_host();
            let mut child = Command::new("/usr/local/bin/rocksdb-crash-driver")
                .args(["--db-dir", DB_DIR, "--mode", mode, "--acked-seq", &acked_seq])
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("spawn rocksdb-crash-driver");

            let stdout = child.stdout.take().expect("child stdout");
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                let line = line.expect("read line from rocksdb-crash-driver");
                writeln!(host, "{line}").expect("forward line to host");
                host.flush().expect("flush line to host");
            }
            let status = child.wait().expect("wait rocksdb-crash-driver");
            panic!("rocksdb-crash-driver exited unexpectedly before host SIGKILL: {status}");
        }
    }
}
