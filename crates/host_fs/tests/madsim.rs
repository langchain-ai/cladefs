// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! TASK-685.4: under madsim, each simulated host's disk is its own, in memory; a host killed and
//! started again finds what was durable on it, and of what was not, what a crash kept, as the seed
//! says; and its locks gone. Built with `RUSTFLAGS="--cfg madsim"`.

#![cfg(madsim)]

use host_fs::FileExt as _;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// What a host's boot found on its disk: each boot's.
type Found = Arc<Mutex<Vec<Boot>>>;

#[derive(Debug, PartialEq, Eq)]
struct Boot {
    host: u8,
    /// The synced file, as read.
    synced: Option<Vec<u8>>,
    /// Whether the directory made and synced in its parent is there.
    dir: bool,
    /// Whether its lock of the synced file was refused.
    lock_refused: bool,
}

/// The first boot writes: a file synced, its directory's entry synced, in a directory made and
/// synced; and a file written but synced never, its entry neither. Every boot reads them back and
/// locks the synced file, held for as long as the host runs.
async fn boot(host: u8, found: Found) {
    let lock = host_fs::may_block(|| {
        let root = std::path::PathBuf::from(format!("/disk{host}"));
        let first = !host_fs::exists(&root).unwrap();
        if first {
            host_fs::create_dir_all(root.join("kept")).unwrap();
            host_fs::sync_dir(&root).unwrap();
            host_fs::sync_dir("/").unwrap();
            let synced = host_fs::File::create(root.join("kept/synced")).unwrap();
            synced.write_all_at(b"durable", 0).unwrap();
            synced.sync_all().unwrap();
            host_fs::sync_dir(root.join("kept")).unwrap();
            host_fs::write(root.join("kept/unsynced"), vec![7u8; 8192]).unwrap();
        }
        let synced = host_fs::read(root.join("kept/synced")).ok();
        let dir = host_fs::is_dir(root.join("kept")).unwrap();
        let lock = host_fs::File::open(root.join("kept/synced")).and_then(host_fs::Flock::try_lock);
        let lock_refused = lock.as_ref().is_err();
        found.lock().unwrap().push(Boot { host, synced, dir, lock_refused });
        lock
    });
    std::future::pending::<()>().await;
    drop(lock);
}

#[test]
fn a_hosts_disk_keeps_what_was_durable_through_its_kill() {
    let runtime = madsim::runtime::Runtime::new();
    runtime.block_on(async {
        let handle = madsim::runtime::Handle::current();
        let found: Found = Arc::default();
        let mut nodes = Vec::new();
        for host in 1..=2u8 {
            let found = found.clone();
            let node = handle
                .create_node()
                .name(format!("host{host}"))
                .ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, host)))
                .init(move || boot(host, found.clone()))
                .build();
            nodes.push(node);
        }
        madsim::time::sleep(Duration::from_secs(1)).await;
        node_local::restart(nodes[0].id()).await;
        madsim::time::sleep(Duration::from_secs(1)).await;
        let boot =
            |host| Boot { host, synced: Some(b"durable".to_vec()), dir: true, lock_refused: false };
        // Each host's disk its own; host 1's, crashed, what was durable kept, its lock gone.
        assert_eq!(*found.lock().unwrap(), [boot(1), boot(2), boot(1)]);
    });
}

/// What a crash keeps of what was never synced is the seed's: of many, some keep the unsynced
/// file's entry and some lose it, and each seed keeps the same twice.
#[test]
fn what_a_crash_keeps_is_the_seeds() {
    let kept = |seed: u64| {
        std::thread::spawn(move || {
            let runtime = madsim::runtime::Runtime::with_seed_and_config(seed, Default::default());
            runtime.block_on(async {
                let handle = madsim::runtime::Handle::current();
                let found: Found = Arc::default();
                let seen = Arc::new(Mutex::new(Vec::new()));
                let (found2, seen2) = (found.clone(), seen.clone());
                let node = handle
                    .create_node()
                    .name("host")
                    .ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
                    .init(move || {
                        let (found, seen) = (found2.clone(), seen2.clone());
                        async move {
                            seen.lock().unwrap().push(host_fs::may_block(|| {
                                host_fs::exists("/disk1/kept/unsynced").unwrap()
                            }));
                            boot(1, found).await
                        }
                    })
                    .build();
                madsim::time::sleep(Duration::from_secs(1)).await;
                node_local::restart(node.id()).await;
                madsim::time::sleep(Duration::from_secs(1)).await;
                let seen = seen.lock().unwrap().clone();
                seen[1]
            })
        })
        .join()
        .unwrap()
    };
    let runs: Vec<bool> = (1..=16).map(kept).collect();
    assert!(runs.contains(&true) && runs.contains(&false), "every seed kept the same: {runs:?}");
    assert_eq!(runs, (1..=16).map(kept).collect::<Vec<_>>());
}

/// Board 5654: calls changing a host's disk fail as the faults say, before they change anything,
/// with EIO, or, those adding data, ENOSPC; calls that read never; and once healed, none.
#[test]
fn calls_changing_a_disk_fail_as_its_faults_say() {
    let runtime = madsim::runtime::Runtime::new();
    let handle = runtime.create_node().name("host").ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
    let node = handle.build();
    runtime
        .block_on(node.spawn(async {
            host_fs::may_block(|| {
                let errno =
                    |result: std::io::Result<()>| result.unwrap_err().raw_os_error().unwrap();
                host_fs::create_dir_all("/disk/d").unwrap();
                let file = host_fs::File::create("/disk/d/f").unwrap();
                file.write_all_at(b"kept", 0).unwrap();

                host_fs::faults::set(host_fs::faults::Odds {
                    fail: 1.0,
                    ..host_fs::faults::Odds::NONE
                });
                assert!([libc::EIO, libc::ENOSPC].contains(&errno(file.write_all_at(b"gone", 0))));
                assert_eq!(errno(file.sync_all()), libc::EIO);
                assert_eq!(errno(host_fs::rename("/disk/d/f", "/disk/d/g")), libc::EIO);
                assert_eq!(errno(host_fs::remove_file("/disk/d/f")), libc::EIO);
                assert!([libc::EIO, libc::ENOSPC].contains(&errno(host_fs::create_dir("/disk/e"))));
                let created = host_fs::File::create_new("/disk/d/new").map(drop);
                assert!([libc::EIO, libc::ENOSPC].contains(&errno(created)));
                // Nothing changed; and what reads reads.
                assert_eq!(host_fs::read("/disk/d/f").unwrap(), b"kept");
                let names: Vec<_> = host_fs::read_dir("/disk/d")
                    .unwrap()
                    .map(|entry| entry.unwrap().file_name())
                    .collect();
                assert_eq!(names, ["f"]);

                host_fs::faults::set(host_fs::faults::Odds::NONE);
                file.write_all_at(b"made", 0).unwrap();
                file.sync_all().unwrap();
                host_fs::rename("/disk/d/f", "/disk/d/g").unwrap();
                assert_eq!(host_fs::read("/disk/d/g").unwrap(), b"made");
            });
        }))
        .unwrap();
}

/// Board 5654: which calls fail is the seed's: the same twice, other seeds otherwise.
#[test]
fn which_calls_fail_is_the_seeds() {
    let failed = |seed: u64| {
        std::thread::spawn(move || {
            let runtime = madsim::runtime::Runtime::with_seed_and_config(seed, Default::default());
            let node =
                runtime.create_node().name("host").ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
            let node = node.build();
            runtime
                .block_on(node.spawn(async {
                    host_fs::may_block(|| {
                        host_fs::create_dir_all("/disk").unwrap();
                        let file = host_fs::File::create("/disk/f").unwrap();
                        host_fs::faults::set(host_fs::faults::Odds {
                            fail: 0.5,
                            ..host_fs::faults::Odds::NONE
                        });
                        (0..32u64)
                            .map(|at| file.write_all_at(b"x", at).is_err())
                            .collect::<Vec<_>>()
                    })
                }))
                .unwrap()
        })
        .join()
        .unwrap()
    };
    let (one, again, other) = (failed(1), failed(1), failed(2));
    assert_eq!(one, again);
    assert!(one.contains(&true) && one.contains(&false), "{one:?}");
    assert_ne!(one, other);
}

/// Board 5890: a crash damages no byte a write leaves as it was, the sector's others included
/// (powersafe overwrite, decision-3). A log's append writes back whole pages, writing again the
/// bytes of the record synced before it, which a crash must keep, whatever it makes of the rest:
/// over many seeds, the bytes written again are always kept, and the new ones are now and then
/// garbage.
#[test]
fn a_crash_damages_no_byte_a_write_leaves_as_it_was() {
    const SYNCED: usize = 700;
    let crashed = |seed: u64| {
        std::thread::spawn(move || {
            let runtime = madsim::runtime::Runtime::with_seed_and_config(seed, Default::default());
            runtime.block_on(async {
                let handle = madsim::runtime::Handle::current();
                let read = Arc::new(Mutex::new(Vec::new()));
                let read2 = read.clone();
                let node = handle
                    .create_node()
                    .name("host")
                    .ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
                    .init(move || {
                        let read = read2.clone();
                        async move {
                            host_fs::may_block(|| {
                                if host_fs::exists("/log").unwrap() {
                                    read.lock().unwrap().push(host_fs::read("/log").unwrap());
                                } else {
                                    let log = host_fs::File::create("/log").unwrap();
                                    log.write_all_at(&[b'a'; SYNCED], 0).unwrap();
                                    log.sync_all().unwrap();
                                    host_fs::sync_dir("/").unwrap();
                                    // The record synced, written again, and the next after it.
                                    let mut page = vec![b'a'; SYNCED];
                                    page.resize(1024, b'b');
                                    log.write_all_at(&page, 0).unwrap();
                                }
                            });
                            std::future::pending::<()>().await
                        }
                    })
                    .build();
                madsim::time::sleep(Duration::from_secs(1)).await;
                node_local::restart(node.id()).await;
                madsim::time::sleep(Duration::from_secs(1)).await;
                let read = read.lock().unwrap().clone();
                read.into_iter().next().expect("the boot after the crash read the log")
            })
        })
        .join()
        .unwrap()
    };
    let logs: Vec<Vec<u8>> = (1..=64).map(crashed).collect();
    for (seed, log) in (1..=64).zip(&logs) {
        assert_eq!(&log[..SYNCED], &[b'a'; SYNCED][..], "seed {seed} damaged what was synced");
    }
    let garbage = |log: &Vec<u8>| log.len() == 1024 && log[SYNCED..].iter().any(|&b| b != b'b');
    assert!(logs.iter().any(garbage), "no seed's crash made garbage of the new bytes");
}

/// Board 10824: calling `host_fs` directly inside a simulated host's async task without
/// `may_block` panics in debug/test builds, so the full-stack simulation catches unmarked blocking
/// disk calls too.
#[cfg(debug_assertions)]
#[test]
fn slow_calls_panic_in_madsim_tasks_without_may_block() {
    let runtime = madsim::runtime::Runtime::new();
    let node =
        runtime.create_node().name("host").ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))).build();
    let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = runtime.block_on(node.spawn(async {
            let _ = host_fs::exists("/disk");
        }));
    }));
    assert!(failed.is_err(), "host_fs::exists in a madsim task without may_block must panic");
}

/// Board 16703: enabling `set_direct_io(4096)` on a simulated `File` enforces Linux `O_DIRECT`
/// alignment (offset, length, and buffer pointer) on `read_at` and `write_at`, returning `EINVAL`
/// on any misaligned call even at or past EOF so simulations catch bugs like `direct::read_fully`.
#[test]
fn direct_io_enforces_alignment() {
    #[repr(C, align(4096))]
    struct AlignedPage([u8; 4096]);

    let runtime = madsim::runtime::Runtime::new();
    let node =
        runtime.create_node().name("host").ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))).build();
    runtime
        .block_on(node.spawn(async {
            host_fs::may_block(|| {
                let file = host_fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .open("/direct")
                    .unwrap();
                let mut page = AlignedPage([0x5a; 4096]);
                file.write_all_at(&page.0, 0).unwrap();
                file.set_len(3607).unwrap();
                file.set_direct_io(4096);

                // Aligned read across unaligned EOF returns the short read without error.
                let mut read_page = AlignedPage([0; 4096]);
                assert_eq!(file.read_at(&mut read_page.0, 0).unwrap(), 3607);
                assert_eq!(&read_page.0[..3607], &[0x5a; 3607]);

                // Any misaligned offset, length, or buffer pointer fails with EINVAL on read or write.
                let err = file.read_at(&mut read_page.0[3607..], 3607).unwrap_err();
                assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
                let err = file.read_at(&mut read_page.0[..512], 0).unwrap_err();
                assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
                let err = file.read_at(&mut read_page.0, 512).unwrap_err();
                assert_eq!(err.raw_os_error(), Some(libc::EINVAL));

                let err = file.write_at(&page.0[..512], 0).unwrap_err();
                assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
                let err = file.write_at(&page.0, 512).unwrap_err();
                assert_eq!(err.raw_os_error(), Some(libc::EINVAL));

                // Aligned write still succeeds.
                page.0.fill(0xa5);
                assert_eq!(file.write_at(&page.0, 0).unwrap(), 4096);
            });
        }))
        .unwrap();
}

/// `op_counts()` counts every simulated primitive including `try_clone`, `data_ranges`, and
/// `Flock`, and `clear_thread_state()` drops the current thread's simulated disks so a later
/// runtime on the same thread starts with an empty filesystem.
#[test]
fn op_counts_and_clear_thread_state() {
    let runtime = madsim::runtime::Runtime::new();
    let node =
        runtime.create_node().name("host").ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))).build();
    let before = host_fs::op_counts();
    runtime
        .block_on(node.spawn(async {
            host_fs::may_block(|| {
                let file = host_fs::File::create("/counted").unwrap();
                file.write_all_at(&[1u8; 4096], 0).unwrap();
                let cloned = file.try_clone().unwrap();
                let mut buf = [0u8; 4096];
                cloned.read_exact_at(&mut buf, 0).unwrap();
                assert_eq!(host_fs::data_ranges(&cloned, 4096).unwrap(), vec![0..4096]);
                let lock = host_fs::Flock::try_lock(cloned).unwrap();
                drop(lock);
                host_fs::punch_hole(&file, 0, 4096).unwrap();
                file.sync_all().unwrap();
            });
        }))
        .unwrap();
    let delta = host_fs::op_counts().since(before);
    // reads: 1 (read_exact_at)
    // writes: 2 (write_all_at + punch_hole)
    // syncs: 1 (sync_all)
    // meta: 5 (create + try_clone + data_ranges + flock lock + flock unlock)
    assert!(delta.reads >= 1, "expected >=1 read: {delta:?}");
    assert!(delta.writes >= 2, "expected >=2 writes: {delta:?}");
    assert!(delta.syncs >= 1, "expected >=1 sync: {delta:?}");
    assert!(delta.meta >= 5, "expected >=5 meta ops: {delta:?}");

    drop(runtime);
    host_fs::clear_thread_state();

    // A second runtime on the same thread starts with a fresh empty disk.
    let runtime2 = madsim::runtime::Runtime::new();
    let node2 =
        runtime2.create_node().name("host").ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))).build();
    runtime2
        .block_on(node2.spawn(async {
            host_fs::may_block(|| {
                assert!(!host_fs::exists("/counted").unwrap());
            });
        }))
        .unwrap();
    drop(runtime2);
    host_fs::clear_thread_state();
}

/// Stage 1: `host_fs::blocking_async` simulates configured per-op latency and per-mount
/// `slow_disk` delays on the MadSim virtual clock, while `Latency::NONE` adds zero delay and
/// draws nothing from `madsim::rand`.
#[test]
fn blocking_async_simulates_latency_and_slow_disk() {
    use host_fs::faults::Latency;
    use std::time::Duration;

    let runtime = madsim::runtime::Runtime::with_seed_and_config(42, Default::default());
    let node =
        runtime.create_node().name("host").ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))).build();
    let node_id = node.id();

    runtime
        .block_on(node.spawn(async move {
            // Latency::NONE advances virtual time by zero.
            let t0 = madsim::time::Instant::now();
            host_fs::blocking_async(|| {
                host_fs::create_dir("/fast").unwrap();
                host_fs::create_dir("/slow").unwrap();
            })
            .await;
            assert_eq!(t0.elapsed(), Duration::ZERO);

            // Fixed latency profile advances virtual clock by exact sum of op categories.
            host_fs::faults::set_latency(Latency {
                pre_us: (100, 100),
                pre_yield: false,
                read_us: (500, 500),
                write_us: (1000, 1000),
                sync_us: (2000, 2000),
                meta_us: (50, 50),
            });
            let t1 = madsim::time::Instant::now();
            host_fs::blocking_async(|| {
                let f = host_fs::File::create("/fast/a").unwrap(); // 1 meta (50 us)
                f.write_all_at(b"hello", 0).unwrap(); // 1 write (1000 us)
                f.sync_all().unwrap(); // 1 sync (2000 us)
            })
            .await;
            let create_elapsed = t1.elapsed();
            // MadSim's timer wheel can add up to ~1 ms of scheduling granularity per sleep.
            let expected_min = Duration::from_micros(100 + 50 + 1000 + 2000);
            assert!(
                create_elapsed >= expected_min
                    && create_elapsed < expected_min + Duration::from_millis(3),
                "expected ~{expected_min:?}, got {create_elapsed:?}"
            );

            // Slow-disk injection adds extra latency only to scopes touching `/slow`.
            host_fs::faults::slow_disk(node_id, Path::new("/slow"), Duration::from_millis(50));

            let t_fast = madsim::time::Instant::now();
            host_fs::blocking_async(|| host_fs::read("/fast/a").unwrap()).await;
            let fast_elapsed = t_fast.elapsed();
            assert!(
                fast_elapsed >= Duration::from_micros(100 + 500)
                    && fast_elapsed < Duration::from_millis(5),
                "fast disk read should stay near baseline latency, got {fast_elapsed:?}"
            );

            let t_slow = madsim::time::Instant::now();
            host_fs::blocking_async(|| host_fs::File::create("/slow/b").unwrap()).await;
            let slow_elapsed = t_slow.elapsed();
            let slow_min = Duration::from_micros(100 + 50) + Duration::from_millis(50);
            assert!(
                slow_elapsed >= slow_min && slow_elapsed < slow_min + Duration::from_millis(5),
                "slow disk create should include 50ms extra latency, got {slow_elapsed:?}"
            );

            // Healing restores `/slow` to baseline latency.
            host_fs::faults::heal_slow_disk(node_id, Path::new("/slow"));
            let t_healed = madsim::time::Instant::now();
            host_fs::blocking_async(|| host_fs::exists("/slow/b").unwrap()).await;
            let healed_elapsed = t_healed.elapsed();
            assert!(
                healed_elapsed >= Duration::from_micros(100 + 50)
                    && healed_elapsed < Duration::from_millis(5),
                "healed disk stat should return to baseline latency, got {healed_elapsed:?}"
            );
        }))
        .unwrap();

    drop(runtime);
    host_fs::clear_thread_state();
}

/// Stage 1: `faults::stall_disk` hangs async disk scopes touching the stalled mount while healthy
/// mounts on the same host continue serving; `unstall_disk` wakes every stalled scope cleanly.
#[test]
fn stall_disk_blocks_only_stalled_mount_until_unstalled() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    let runtime = madsim::runtime::Runtime::with_seed_and_config(7, Default::default());
    let node =
        runtime.create_node().name("host").ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))).build();
    let node_id = node.id();

    runtime
        .block_on(node.spawn(async move {
            host_fs::blocking_async(|| {
                host_fs::create_dir("/shard0").unwrap();
                host_fs::create_dir("/shard1").unwrap();
            })
            .await;

            host_fs::faults::stall_disk(node_id, Path::new("/shard1"));

            let shard1_done = Arc::new(AtomicBool::new(false));
            let shard1_done_bg = Arc::clone(&shard1_done);
            let stalled_task = madsim::task::spawn(async move {
                host_fs::blocking_async(|| host_fs::write("/shard1/part", b"stalled").unwrap())
                    .await;
                shard1_done_bg.store(true, Ordering::SeqCst);
            });

            // Healthy mount `/shard0` completes immediately despite `/shard1` being stalled.
            let t0 = madsim::time::Instant::now();
            host_fs::blocking_async(|| host_fs::write("/shard0/part", b"healthy").unwrap()).await;
            assert_eq!(t0.elapsed(), Duration::ZERO);

            // Even after 500 ms of virtual time, `/shard1` remains stalled.
            madsim::time::sleep(Duration::from_millis(500)).await;
            assert!(!shard1_done.load(Ordering::SeqCst), "stalled shard finished prematurely");

            // Unstalling wakes the task immediately.
            host_fs::faults::unstall_disk(node_id, Path::new("/shard1"));
            stalled_task.await.unwrap();
            assert!(shard1_done.load(Ordering::SeqCst));
        }))
        .unwrap();

    drop(runtime);
    host_fs::clear_thread_state();
}

/// Stage 1: concurrent `blocking_async` tasks under `Latency::NVME` replay bit-for-bit identically
/// across repeated runs of the same MadSim seed (same virtual timestamps and final disk bytes).
#[test]
fn blocking_async_nvme_latency_is_deterministic() {
    fn run_once(seed: u64) -> (Vec<Duration>, Vec<u8>) {
        let runtime = madsim::runtime::Runtime::with_seed_and_config(seed, Default::default());
        let node =
            runtime.create_node().name("host").ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))).build();
        let out = runtime
            .block_on(node.spawn(async move {
                host_fs::faults::set_latency(host_fs::faults::Latency::NVME);
                host_fs::blocking_async(|| host_fs::create_dir("/work").unwrap()).await;
                let start = madsim::time::Instant::now();
                let mut handles = Vec::new();
                for i in 0u8..4 {
                    handles.push(madsim::task::spawn(async move {
                        let path = format!("/work/f{i}");
                        host_fs::blocking_async(|| {
                            let f = host_fs::File::create(&path).unwrap();
                            f.write_all_at(&[i; 64], 0).unwrap();
                            f.sync_all().unwrap();
                        })
                        .await;
                        let bytes = host_fs::blocking_async(|| host_fs::read(&path).unwrap()).await;
                        (start.elapsed(), bytes)
                    }));
                }
                let mut times = Vec::new();
                let mut all_bytes = Vec::new();
                for h in handles {
                    let (t, b) = h.await.unwrap();
                    times.push(t);
                    all_bytes.extend_from_slice(&b);
                }
                (times, all_bytes)
            }))
            .unwrap();
        drop(runtime);
        host_fs::clear_thread_state();
        out
    }

    let first = run_once(77);
    let second = run_once(77);
    assert_eq!(first, second, "same seed under NVMe latency must replay identically");
    assert!(first.0.iter().all(|t| *t > Duration::ZERO));
}

/// Stage 2: per-syscall `host_fs::aio` allows concurrent tasks to interleave between syscalls of
/// a durable write protocol (`create -> write_all -> sync_all -> rename -> sync_dir`) and allows
/// node kills mid-protocol while preserving atomic durable state.
#[test]
fn aio_protocol_interleaves_and_crashes_between_syscalls() {
    use host_fs::aio;
    use std::sync::atomic::{AtomicBool, Ordering};

    let runtime = madsim::runtime::Runtime::with_seed_and_config(91, Default::default());
    let node =
        runtime.create_node().name("host").ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))).build();
    let node_id = node.id();

    runtime
        .block_on(node.spawn(async move {
            // Seed durable v1 record.
            aio::create_dir_all_durably("/j/cells").await.unwrap();
            let mut v1 = aio::File::create("/j/cells/rec.tmp").await.unwrap();
            v1.write_all(b"version-1").await.unwrap();
            v1.sync_all().await.unwrap();
            drop(v1);
            aio::rename("/j/cells/rec.tmp", "/j/cells/rec").await.unwrap();
            aio::sync_dir("/j/cells").await.unwrap();

            // Enable NVMe latency so each `aio` syscall yields independently.
            host_fs::faults::set_latency(host_fs::faults::Latency::NVME);
            let saw_staging_with_v1 = Arc::new(AtomicBool::new(false));
            let saw_bg = Arc::clone(&saw_staging_with_v1);
            let writer_done = Arc::new(AtomicBool::new(false));
            let done_bg = Arc::clone(&writer_done);

            // Concurrent observer watches mid-protocol state between `create(tmp)` and `rename`.
            let observer = madsim::task::spawn(async move {
                while !done_bg.load(Ordering::SeqCst) {
                    if aio::exists("/j/cells/rec.tmp").await.unwrap()
                        && aio::read("/j/cells/rec").await.unwrap() == b"version-1"
                    {
                        saw_bg.store(true, Ordering::SeqCst);
                    }
                    madsim::time::sleep(Duration::from_micros(20)).await;
                }
            });

            let mut v2 = aio::File::create("/j/cells/rec.tmp").await.unwrap();
            v2.write_all(b"version-2").await.unwrap();
            v2.sync_all().await.unwrap();
            drop(v2);
            aio::rename("/j/cells/rec.tmp", "/j/cells/rec").await.unwrap();
            aio::sync_dir("/j/cells").await.unwrap();
            writer_done.store(true, Ordering::SeqCst);
            observer.await.unwrap();

            assert!(
                saw_staging_with_v1.load(Ordering::SeqCst),
                "concurrent observer must interleave between aio syscalls and see staging + v1"
            );
            assert_eq!(aio::read("/j/cells/rec").await.unwrap(), b"version-2");

            // Now stall mid-protocol during `write_all` of v3, leaving v2 intact.
            let mut v3 = aio::File::create("/j/cells/rec.v3.tmp").await.unwrap();
            host_fs::faults::stall_disk(node_id, Path::new("/j/cells"));
            let stalled = madsim::task::spawn(async move {
                v3.write_all(b"version-3").await.unwrap();
                v3.sync_all().await.unwrap();
                aio::rename("/j/cells/rec.v3.tmp", "/j/cells/rec").await.unwrap();
                aio::sync_dir("/j/cells").await.unwrap();
            });
            madsim::time::sleep(Duration::from_millis(20)).await;
            assert!(!stalled.is_finished(), "v3 write must stall before rename");
            // Abort mid-flight (modeling a crash before sync/rename).
            stalled.abort();
            host_fs::faults::unstall_disk(node_id, Path::new("/j/cells"));
            assert_eq!(
                aio::read("/j/cells/rec").await.unwrap(),
                b"version-2",
                "aborted mid-protocol write must leave prior durable v2 intact"
            );
        }))
        .unwrap();

    // Kill and restart node: durable v2 survives crash recovery cleanly.
    runtime.handle().kill(node_id);
    runtime.handle().restart(node_id);
    let recovered = runtime
        .block_on(runtime.handle().get_node(node_id).unwrap().spawn(async move {
            let mut entries = aio::read_dir("/j/cells").await.unwrap();
            assert!(entries.next_entry().await.unwrap().is_some());
            aio::read("/j/cells/rec").await.unwrap()
        }))
        .unwrap();
    assert_eq!(recovered, b"version-2");

    drop(runtime);
    host_fs::clear_thread_state();
}

/// Regression for review #950 finding #5467: if a prior `create_dir_all_durably` created a
/// directory (either the leaf or a partial ancestor) and was cancelled/failed before syncing its
/// parent, retrying `create_dir_all_durably` must still sync the parent so a crash keeps it.
#[test]
fn aio_create_dir_all_durably_retry_syncs_parent_after_cancel() {
    use host_fs::aio;
    let runtime = madsim::runtime::Runtime::with_seed_and_config(42, Default::default());
    let node =
        runtime.create_node().name("dir-retry").ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))).build();
    let node_id = node.id();

    runtime
        .block_on(node.spawn(async move {
            host_fs::faults::set_latency(host_fs::faults::Latency::NVME);
            // Establish durable `/root`.
            aio::create_dir_all_durably("/root").await.unwrap();
            // Case 1: partial ancestor `/root/a` exists without `/root` synced.
            aio::create_dir("/root/a").await.unwrap();
            // Retry must sync `/root` before creating `/root/a/b` and syncing `/root/a`.
            aio::create_dir_all_durably("/root/a/b").await.unwrap();
            // Case 2: leaf `/root/a/b/c` exists without `/root/a/b` synced.
            aio::create_dir("/root/a/b/c").await.unwrap();
            // Retry sees `is_dir("/root/a/b/c") == true`, yet must still sync `/root/a/b`.
            aio::create_dir_all_durably("/root/a/b/c").await.unwrap();
        }))
        .unwrap();

    runtime.handle().kill(node_id);
    runtime.handle().restart(node_id);

    let survived = runtime
        .block_on(
            runtime
                .handle()
                .get_node(node_id)
                .unwrap()
                .spawn(async move { aio::is_dir("/root/a/b/c").await.unwrap() }),
        )
        .unwrap();
    assert!(survived, "retried create_dir_all_durably must survive crash recovery");

    drop(runtime);
    host_fs::clear_thread_state();
}

/// Regression for `MADSIM_TEST_CHECK_DETERMINISM=1`: two sequential madsim `Runtime`s driven on
/// the same OS thread without calling `clear_thread_state()` in between must not share simulated
/// disks or latency/fault settings across runtimes.
#[test]
fn two_runtimes_on_same_thread_isolate_disks_and_faults() {
    use host_fs::aio;

    let run = |write_file: bool| {
        let runtime = madsim::runtime::Runtime::with_seed_and_config(7, Default::default());
        let node =
            runtime.create_node().name("host").ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))).build();
        let node_id = node.id();
        let existed = runtime
            .block_on(node.spawn(async move {
                let existed = aio::exists("/state/file").await.unwrap();
                if write_file {
                    host_fs::faults::set_latency(host_fs::faults::Latency::NVME);
                    aio::create_dir_all_durably("/state").await.unwrap();
                    let mut f = aio::File::create("/state/file").await.unwrap();
                    f.write_all(b"run1").await.unwrap();
                    f.sync_all().await.unwrap();
                    aio::sync_dir("/state").await.unwrap();
                }
                existed
            }))
            .unwrap();
        // Bump generation inside run 1 via kill+restart so any leak into run 2 would also
        // observe a generation mismatch and trigger a spurious crash RNG draw.
        if write_file {
            runtime.handle().kill(node_id);
            runtime.handle().restart(node_id);
            runtime
                .block_on(runtime.handle().get_node(node_id).unwrap().spawn(async move {
                    assert!(aio::exists("/state/file").await.unwrap());
                }))
                .unwrap();
        }
        drop(runtime);
        existed
    };

    assert!(!run(true), "first runtime starts with an empty disk");
    assert!(
        !run(false),
        "second runtime on the same thread must start with a fresh empty disk, not run 1's"
    );
    host_fs::clear_thread_state();
}

/// `host_fs::aio::Flock::try_lock` enforces mutual exclusion across handles, participates in
/// MadSim `Latency::NVME` virtual-clock timing and `stall_disk`, and releases the lock on drop so
/// a subsequent acquisition succeeds.
#[test]
fn aio_flock_mutual_exclusion_and_release_on_drop() {
    use host_fs::aio;

    let runtime = madsim::runtime::Runtime::with_seed_and_config(19, Default::default());
    let node =
        runtime.create_node().name("host").ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))).build();
    let node_id = node.id();
    runtime
        .block_on(node.spawn(async move {
            aio::create_dir_all_durably("/wal").await.unwrap();
            let first = aio::File::create("/wal/LOCK").await.unwrap();
            let second = aio::File::open("/wal/LOCK").await.unwrap();

            host_fs::faults::set_latency(host_fs::faults::Latency::NVME);
            let t0 = madsim::time::Instant::now();
            let guard = aio::Flock::try_lock(first).await.unwrap();
            assert!(
                t0.elapsed() > Duration::ZERO,
                "aio::Flock::try_lock must advance virtual time under Latency::NVME"
            );
            let err = aio::Flock::try_lock(second).await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);

            drop(guard);
            let third = aio::File::open("/wal/LOCK").await.unwrap();
            host_fs::faults::stall_disk(node_id, Path::new("/wal"));
            let stalled_lock =
                madsim::task::spawn(async move { aio::Flock::try_lock(third).await.unwrap() });
            madsim::time::sleep(Duration::from_millis(50)).await;
            assert!(
                !stalled_lock.is_finished(),
                "aio::Flock::try_lock must stay blocked while /wal is stalled"
            );
            host_fs::faults::unstall_disk(node_id, Path::new("/wal"));
            let _guard2 = stalled_lock.await.unwrap();
        }))
        .unwrap();

    drop(runtime);
    host_fs::clear_thread_state();
}

/// Board 17174: `host_fs::faults::CrashCut` deterministically yields and kills allowlisted nodes
/// between individual mutating `host_fs::aio` syscalls (`create -> write_all -> sync_all -> rename
/// -> sync_dir`), leaving prior durable records intact after automatic reboot.
#[test]
fn crash_cut_kills_node_mid_aio_protocol_deterministically() {
    use host_fs::aio;
    use host_fs::faults::CrashCut;

    fn run_once(seed: u64) -> (Vec<Vec<u8>>, usize, usize) {
        let runtime = madsim::runtime::Runtime::with_seed_and_config(seed, Default::default());
        let observed: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
        let observed_bg = Arc::clone(&observed);
        let result = runtime.block_on(async move {
            let worker = node_local::build_node(
                |b| b.name("worker").ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
                move || {
                    let observed = Arc::clone(&observed_bg);
                    async move {
                        node_local::starting();
                        aio::create_dir_all_durably("/rec").await.unwrap();
                        if aio::exists("/rec/state").await.unwrap() {
                            let bytes = aio::read("/rec/state").await.unwrap();
                            observed.lock().unwrap().push(bytes);
                        } else {
                            let mut f = aio::File::create("/rec/state.tmp").await.unwrap();
                            f.write_all(b"v1-durable").await.unwrap();
                            f.sync_all().await.unwrap();
                            drop(f);
                            aio::rename("/rec/state.tmp", "/rec/state").await.unwrap();
                            aio::sync_dir("/rec").await.unwrap();
                            observed.lock().unwrap().push(b"v1-durable".to_vec());
                        }
                        // Repeatedly run an atomic multi-syscall update; crash_cut may kill us
                        // between create, write_all, sync_all, rename, and sync_dir.
                        for round in 2u32..=6 {
                            let payload = format!("v{round}-durable").into_bytes();
                            let mut f = aio::File::create("/rec/state.tmp").await.unwrap();
                            f.write_all(&payload).await.unwrap();
                            f.sync_all().await.unwrap();
                            drop(f);
                            aio::rename("/rec/state.tmp", "/rec/state").await.unwrap();
                            aio::sync_dir("/rec").await.unwrap();
                            madsim::time::sleep(Duration::from_millis(50)).await;
                        }
                        std::future::pending::<()>().await;
                    }
                },
            );
            // Let v1 establish before arming mid-syscall crash cuts.
            madsim::time::sleep(Duration::from_millis(10)).await;
            host_fs::faults::set_crash_cut(CrashCut {
                nodes: vec![worker.id()],
                yield_odds: 0.5,
                crash_odds: 0.35,
                max_crashes: 2,
                cooldown: Duration::from_millis(200),
            });
            madsim::time::sleep(Duration::from_secs(25)).await;
            host_fs::faults::set_crash_cut(CrashCut::NONE);
            let crashes = host_fs::faults::crash_cut_hits();
            let yields = host_fs::faults::yield_cut_hits();
            // Ensure node is back up and reads a whole valid record.
            madsim::time::sleep(Duration::from_secs(12)).await;
            let final_bytes = madsim::runtime::Handle::current()
                .get_node(worker.id())
                .unwrap()
                .spawn(async move { aio::read("/rec/state").await.unwrap() })
                .await
                .unwrap();
            let mut seen = observed.lock().unwrap().clone();
            seen.push(final_bytes);
            (seen, crashes, yields)
        });
        drop(runtime);
        host_fs::clear_thread_state();
        result
    }

    let first = run_once(1337);
    let second = run_once(1337);
    assert_eq!(first, second, "crash_cut must replay deterministically for the same seed");
    assert!(first.1 > 0, "expected mid-syscall crash cuts to fire: {first:?}");
    assert!(first.2 > 0, "expected mid-syscall yields to fire: {first:?}");
    for record in &first.0 {
        let s = std::str::from_utf8(record).expect("durable state must never be torn");
        assert!(
            s.starts_with('v') && s.ends_with("-durable"),
            "unexpected torn record after mid-syscall crash: {s:?}"
        );
    }
}
