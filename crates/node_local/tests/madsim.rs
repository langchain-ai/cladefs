// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! TASK-685.9 / board 10962: under madsim, each simulated node reads its own environment, tracks
//! its own boot generation, and has all of its tasks dropped (seeing `dying()`) before its restart
//! runs. Built with `RUSTFLAGS="--cfg madsim"`.

#![cfg(madsim)]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// TASK-685.9: each node reads the environment it was given, and, killed and started again,
/// what its restart gives it; the test's own code, the process's.
#[test]
fn nodes_read_the_environments_they_are_given() {
    let runtime = madsim::runtime::Runtime::new();
    runtime.block_on(async {
        let handle = madsim::runtime::Handle::current();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let boots = Arc::new(AtomicU64::new(0));
        let mut nodes = Vec::new();
        for host in 1..=2u8 {
            let (seen, boots) = (seen.clone(), boots.clone());
            let node = handle
                .create_node()
                .name(format!("host{host}"))
                .ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, host)))
                .init(move || {
                    let (seen, boot) = (seen.clone(), boots.fetch_add(1, Ordering::Relaxed));
                    async move {
                        // Before it is given one, the process's.
                        let before = node_local::env::var("NODE_LOCAL_HOST").ok();
                        node_local::env::set_vars([("NODE_LOCAL_HOST", format!("{host}.{boot}"))]);
                        let after = node_local::env::var("NODE_LOCAL_HOST").ok();
                        seen.lock().unwrap().push((before, after));
                    }
                })
                .build();
            nodes.push(node);
        }
        madsim::time::sleep(Duration::from_secs(1)).await;
        // host 2 killed and started again: it reads nothing given before its restart gives it.
        node_local::restart(nodes[1].id()).await;
        madsim::time::sleep(Duration::from_secs(1)).await;
        let given = |value: &str| (None, Some(value.to_owned()));
        assert_eq!(*seen.lock().unwrap(), [given("1.0"), given("2.1"), given("2.2")]);
        assert_eq!(node_local::env::var_os("NODE_LOCAL_HOST"), None);
    });
}

/// Says, as it is dropped, whether its node was dying then.
struct Dropped(Arc<Mutex<Vec<bool>>>);

impl Drop for Dropped {
    fn drop(&mut self) {
        self.0.lock().unwrap().push(node_local::dying());
    }
}

/// Board 5908: a node killed and started again is so as a host's process is: its tasks all
/// dropped, each seeing its node dying, before any task of its start runs; and none of these sees
/// the previous boot's environment or generation. Its tasks many, as madsim moves its clock as it
/// drops each.
#[test]
fn a_node_starts_again_once_what_its_kill_left_is_gone() {
    const TASKS: usize = 50_000;
    let runtime = madsim::runtime::Runtime::new();
    runtime.block_on(async {
        let handle = madsim::runtime::Handle::current();
        let dropped = Arc::new(Mutex::new(Vec::new()));
        let held = dropped.clone();
        let node = handle
            .create_node()
            .name("host")
            .ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
            .init(move || {
                let held = held.clone();
                async move {
                    for _ in 0..TASKS {
                        let dropped = Dropped(held.clone());
                        drop(madsim::task::spawn(async move {
                            std::future::pending::<()>().await;
                            drop(dropped);
                        }));
                    }
                    madsim::time::sleep(Duration::from_millis(100)).await;
                    node_local::env::set_vars([("UP", "1")]);
                    // A node whose first task ends has exited, its tasks dropped.
                    std::future::pending::<()>().await
                }
            })
            .build();
        madsim::time::sleep(Duration::from_secs(1)).await;
        let before = handle
            .get_node(node.id())
            .unwrap()
            .spawn(async { node_local::generation() })
            .await
            .unwrap();
        node_local::restart(node.id()).await;
        // Spawned on its start, as a guest's task is, before its boot runs.
        let started = handle.get_node(node.id()).unwrap();
        let (up, after) = started
            .spawn(async { (node_local::env::var_os("UP"), node_local::generation()) })
            .await
            .unwrap();
        let dropped = dropped.lock().unwrap();
        let dying = dropped.iter().filter(|dying| **dying).count();
        assert_eq!((up, dropped.len(), dying), (None, TASKS, TASKS));
        assert!(after > before, "generation must advance across restart: {before} -> {after}");
    });
}

/// Board 16323: `Incarnation` tracks the node it was captured on, so `is_gone` stays `false`
/// while that node is alive (even when checked from another node) and flips to `true` once the
/// node is killed or restarted (even when checked from the test runner or a peer node).
#[test]
fn incarnation_tracks_its_origin_node_across_kill_and_restart() {
    let runtime = madsim::runtime::Runtime::new();
    runtime.block_on(async {
        let handle = madsim::runtime::Handle::current();
        let node = handle
            .create_node()
            .name("host")
            .ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
            .init(|| async {
                node_local::starting();
                std::future::pending::<()>().await;
            })
            .build();
        let peer = handle
            .create_node()
            .name("peer")
            .ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
            .init(|| async {
                node_local::starting();
                std::future::pending::<()>().await;
            })
            .build();
        madsim::time::sleep(Duration::from_millis(10)).await;

        let inc = handle
            .get_node(node.id())
            .unwrap()
            .spawn(async { node_local::Incarnation::now() })
            .await
            .unwrap();
        assert!(!inc.is_gone(), "live node incarnation checked from runner must not be gone");
        let on_peer =
            handle.get_node(peer.id()).unwrap().spawn(async move { inc.is_gone() }).await.unwrap();
        assert!(!on_peer, "live node incarnation checked from peer must not be gone");

        assert!(node_local::kill(node.id()).await);
        assert!(inc.is_gone(), "killed node incarnation checked from runner must be gone");
        let on_peer =
            handle.get_node(peer.id()).unwrap().spawn(async move { inc.is_gone() }).await.unwrap();
        assert!(on_peer, "killed node incarnation checked from peer must be gone");

        node_local::start(node.id());
        madsim::time::sleep(Duration::from_millis(10)).await;
        let on_restarted =
            handle.get_node(node.id()).unwrap().spawn(async move { inc.is_gone() }).await.unwrap();
        assert!(on_restarted, "pre-restart incarnation must stay gone on restarted node");

        // Runner-owned incarnations (node 0, absent from madsim's `nodes` map) must never panic
        // on `is_gone()` or `dying()` (review 696 #4331).
        let runner_inc = node_local::Incarnation::now();
        assert!(!runner_inc.is_gone(), "runner incarnation must not be gone");
        assert!(!node_local::dying(), "runner must not report dying");
    });
}

/// Records `inc.is_gone()` and whether the replacement `init` future had been polled yet when a
/// task of the replaced incarnation is dropped (review 697 #4337).
struct RestartDropGuard {
    inc: node_local::Incarnation,
    new_init_polled: Arc<AtomicBool>,
    observed: Arc<Mutex<Vec<(bool, bool)>>>,
}

impl Drop for RestartDropGuard {
    fn drop(&mut self) {
        self.observed
            .lock()
            .unwrap()
            .push((self.inc.is_gone(), self.new_init_polled.load(Ordering::SeqCst)));
    }
}

/// Review 697 #4337: a direct `Handle::restart` (as madsim's `restart_on_panic_matching` timer
/// executes) replaces `node.info` before old tasks drop and before the replacement `init` future
/// is first polled. `node_local::build_node` must invalidate the replaced incarnation synchronously
/// inside `TaskHandle::restart` so every dropped old task sees `is_gone() == true` even before the
/// replacement `init` polls `starting()`, and `starting()` must not double-bump generation on an
/// incarnation captured on the replacement before `init` ran.
#[test]
fn supervised_restart_invalidates_incarnation_before_new_init_polls() {
    const OLD_TASKS: usize = 64;
    let runtime = madsim::runtime::Runtime::new();
    runtime.block_on(async {
        let handle = madsim::runtime::Handle::current();
        let boot = Arc::new(AtomicU64::new(0));
        let new_init_polled = Arc::new(AtomicBool::new(false));
        let observed = Arc::new(Mutex::new(Vec::new()));
        let first_inc = Arc::new(Mutex::new(None));

        let (boot_init, new_init_polled_init, observed_init, first_inc_init) =
            (boot.clone(), new_init_polled.clone(), observed.clone(), first_inc.clone());
        let node = node_local::build_node(
            |b| b.name("host").ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            move || {
                let (boot, new_init_polled, observed, first_inc) = (
                    boot_init.clone(),
                    new_init_polled_init.clone(),
                    observed_init.clone(),
                    first_inc_init.clone(),
                );
                async move {
                    let n = boot.fetch_add(1, Ordering::SeqCst);
                    if n > 0 {
                        new_init_polled.store(true, Ordering::SeqCst);
                    }
                    node_local::starting();
                    if n == 0 {
                        let inc = node_local::Incarnation::now();
                        *first_inc.lock().unwrap() = Some(inc);
                        for _ in 0..OLD_TASKS {
                            let guard = RestartDropGuard {
                                inc,
                                new_init_polled: new_init_polled.clone(),
                                observed: observed.clone(),
                            };
                            drop(madsim::task::spawn(async move {
                                std::future::pending::<()>().await;
                                drop(guard);
                            }));
                        }
                    }
                    std::future::pending::<()>().await
                }
            },
        );
        madsim::time::sleep(Duration::from_millis(10)).await;
        let old_inc = first_inc.lock().unwrap().expect("first incarnation recorded");
        assert!(!old_inc.is_gone(), "live incarnation must not be gone before restart");

        // Trigger madsim's raw `Handle::restart` directly (same path as `restart_on_panic*`).
        handle.restart(node.id());
        // Synchronously after `restart`, BEFORE the replacement `init` future has been polled:
        assert!(
            !new_init_polled.load(Ordering::SeqCst),
            "replacement init must not have been polled synchronously during restart"
        );
        assert!(
            old_inc.is_gone(),
            "old incarnation must already report gone before the replacement init's first poll"
        );

        // Capture an incarnation on the replacement node before its `init` calls `starting()`.
        let replacement_inc = handle
            .get_node(node.id())
            .unwrap()
            .spawn(async { node_local::Incarnation::now() })
            .await
            .unwrap();
        madsim::time::sleep(Duration::from_millis(10)).await;

        assert!(new_init_polled.load(Ordering::SeqCst), "replacement init must have run");
        assert!(
            !replacement_inc.is_gone(),
            "replacement init's starting() must not double-bump and invalidate its own incarnation"
        );
        let drops = observed.lock().unwrap();
        assert_eq!(drops.len(), OLD_TASKS, "every replaced task must have been dropped");
        assert!(
            drops.iter().all(|(gone, _)| *gone),
            "every dropped task of the replaced incarnation must observe is_gone() == true"
        );
        assert!(
            drops.iter().any(|(_, init_polled)| !*init_polled),
            "test must cover teardown occurring before the replacement init's first poll"
        );
    });
}

/// Review 697 #4338: two live madsim runtimes driven on the same thread both allocate `NodeId(1)`.
/// Starting, killing, or restarting host 1 in runtime B must never perturb runtime A's live host 1
/// incarnation, generation, or environment.
#[test]
fn two_runtimes_on_one_thread_isolate_incarnations() {
    let rt_a = madsim::runtime::Runtime::new();
    let rt_b = madsim::runtime::Runtime::new();

    let (node_a, inc_a) = rt_a.block_on(async {
        let handle = madsim::runtime::Handle::current();
        let node = node_local::build_node(
            |b| b.name("host-a").ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            || async {
                node_local::starting();
                node_local::env::set_vars([("RT", "A")]);
                std::future::pending::<()>().await;
            },
        );
        madsim::time::sleep(Duration::from_millis(10)).await;
        let inc = handle
            .get_node(node.id())
            .unwrap()
            .spawn(async { node_local::Incarnation::now() })
            .await
            .unwrap();
        assert!(!inc.is_gone());
        (node.id(), inc)
    });

    rt_b.block_on(async {
        let handle = madsim::runtime::Handle::current();
        let node_b = node_local::build_node(
            |b| b.name("host-b").ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            || async {
                node_local::starting();
                node_local::env::set_vars([("RT", "B")]);
                std::future::pending::<()>().await;
            },
        );
        assert_eq!(node_b.id(), node_a, "both runtimes allocate the same NodeId");
        madsim::time::sleep(Duration::from_millis(10)).await;
        let inc_b = handle
            .get_node(node_b.id())
            .unwrap()
            .spawn(async { node_local::Incarnation::now() })
            .await
            .unwrap();
        assert!(!inc_b.is_gone());
        assert!(!inc_a.is_gone(), "starting node 1 in runtime B must not invalidate runtime A");

        assert!(node_local::kill(node_b.id()).await);
        assert!(inc_b.is_gone());
        assert!(!inc_a.is_gone(), "killing node 1 in runtime B must not invalidate runtime A");

        node_local::start(node_b.id());
        madsim::time::sleep(Duration::from_millis(10)).await;
        assert!(!inc_a.is_gone(), "restarting node 1 in runtime B must not invalidate runtime A");
    });

    rt_a.block_on(async {
        let handle = madsim::runtime::Handle::current();
        let (gone_on_a, env_a) = handle
            .get_node(node_a)
            .unwrap()
            .spawn(async move { (inc_a.is_gone(), node_local::env::var("RT").ok()) })
            .await
            .unwrap();
        assert!(!gone_on_a, "runtime A's live incarnation must still be alive back in runtime A");
        assert_eq!(env_a.as_deref(), Some("A"), "runtime B must not clear runtime A's env");

        assert!(node_local::kill(node_a).await);
        assert!(inc_a.is_gone(), "killing node 1 in runtime A must invalidate inc_a");
    });
}

/// Drop guard verifying `inc.is_gone()` when a queued paused task is disposed by `kill`, `start`,
/// or `kill_now` without deadlocking on `TaskHandle.nodes` (review 698 #4339).
struct PausedDropGuard {
    inc: node_local::Incarnation,
    observed: Arc<Mutex<Vec<bool>>>,
}

impl Drop for PausedDropGuard {
    fn drop(&mut self) {
        self.observed.lock().unwrap().push(self.inc.is_gone());
    }
}

/// Review 698 #4339 & board 16201: killing or starting a paused host with queued runnables in
/// `node.paused` must not deadlock on `TaskHandle.nodes` and must report `is_gone() == true` to
/// every disposed task; `exit_and_restart` must reboot via `node_local::restart` unless a newer
/// incarnation or explicit kill already superseded it.
#[test]
fn paused_host_kill_start_and_exit_restart_do_not_deadlock() {
    let runtime = madsim::runtime::Runtime::new();
    runtime.block_on(async {
        let handle = madsim::runtime::Handle::current();
        let boots = Arc::new(AtomicU64::new(0));
        let fail_first = Arc::new(AtomicBool::new(false));
        let (boots_init, fail_init) = (boots.clone(), fail_first.clone());
        let node = node_local::build_node(
            |b| b.name("paused-host").ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            move || {
                let (boots, fail_first) = (boots_init.clone(), fail_init.clone());
                async move {
                    node_local::starting();
                    boots.fetch_add(1, Ordering::Relaxed);
                    if fail_first.swap(false, Ordering::SeqCst) {
                        node_local::exit_and_restart();
                    }
                    std::future::pending::<()>().await
                }
            },
        );
        madsim::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(boots.load(Ordering::Relaxed), 1);

        // 1. Queue a paused runnable holding an `Incarnation` drop guard, then `kill` while paused.
        let observed = Arc::new(Mutex::new(Vec::new()));
        let inc1 = handle
            .get_node(node.id())
            .unwrap()
            .spawn({
                let observed = observed.clone();
                async move {
                    let inc = node_local::Incarnation::now();
                    let guard = PausedDropGuard { inc, observed };
                    drop(madsim::task::spawn(async move {
                        madsim::time::sleep(Duration::from_millis(5)).await;
                        std::future::pending::<()>().await;
                        drop(guard);
                    }));
                    inc
                }
            })
            .await
            .unwrap();
        node_local::pause(node.id());
        // Advance past the 5 ms sleep so madsim moves the awakened task into `node.paused`.
        madsim::time::sleep(Duration::from_millis(20)).await;
        assert!(!inc1.is_gone(), "live paused host must not report gone before kill");
        assert!(node_local::kill(node.id()).await);
        assert_eq!(*observed.lock().unwrap(), vec![true]);

        // 2. Restart, queue another paused runnable, and `start` directly while paused.
        node_local::start(node.id());
        madsim::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(boots.load(Ordering::Relaxed), 2);
        observed.lock().unwrap().clear();
        let _inc2 = handle
            .get_node(node.id())
            .unwrap()
            .spawn({
                let observed = observed.clone();
                async move {
                    let inc = node_local::Incarnation::now();
                    let guard = PausedDropGuard { inc, observed };
                    drop(madsim::task::spawn(async move {
                        madsim::time::sleep(Duration::from_millis(5)).await;
                        std::future::pending::<()>().await;
                        drop(guard);
                    }));
                    inc
                }
            })
            .await
            .unwrap();
        node_local::pause(node.id());
        madsim::time::sleep(Duration::from_millis(20)).await;
        node_local::start(node.id());
        madsim::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(*observed.lock().unwrap(), vec![true]);
        assert_eq!(boots.load(Ordering::Relaxed), 3);

        // 3. `exit_and_restart` schedules a supervisor `node_local::restart` after 1..10 s.
        fail_first.store(true, Ordering::SeqCst);
        node_local::restart(node.id()).await;
        madsim::time::sleep(Duration::from_secs(12)).await;
        assert_eq!(
            boots.load(Ordering::Relaxed),
            5,
            "failed boot 4 must be rebooted by supervisor to boot 5"
        );

        // 4. If a replacement starts during `exit_and_restart`'s backoff, the stale timer must not
        // clobber the replacement (even if the replacement is paused).
        fail_first.store(true, Ordering::SeqCst);
        node_local::restart(node.id()).await;
        madsim::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(boots.load(Ordering::Relaxed), 6);
        node_local::start(node.id());
        madsim::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(boots.load(Ordering::Relaxed), 7);
        node_local::pause(node.id());
        madsim::time::sleep(Duration::from_secs(12)).await;
        assert_eq!(
            boots.load(Ordering::Relaxed),
            7,
            "stale exit_and_restart timer must not clobber a superseded paused replacement"
        );
        node_local::resume(node.id());
    });

    // 5. Replacement starting mid-way through `exit_and_restart`'s 1 s drain window must NOT be
    // killed or rebooted when `kill(id).await` returns `false` (review 699). Measure the exact
    // deterministic backoff on seed 0, then replay seed 0 and start the replacement 500 ms into
    // `kill`'s 1 s drain.
    let measure = || {
        let rt = madsim::runtime::Runtime::new();
        rt.block_on(async {
            let boots = Arc::new(AtomicU64::new(0));
            let boots_init = boots.clone();
            let _node = node_local::build_node(
                |b| b.name("mid-drain").ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
                move || {
                    let boots = boots_init.clone();
                    async move {
                        node_local::starting();
                        if boots.fetch_add(1, Ordering::Relaxed) == 0 {
                            node_local::exit_and_restart();
                        }
                        std::future::pending::<()>().await
                    }
                },
            );
            let start = madsim::time::Instant::now();
            while boots.load(Ordering::Relaxed) < 2 {
                madsim::time::sleep(Duration::from_millis(10)).await;
            }
            start.elapsed()
        })
    };
    let total = measure();
    assert!(total >= Duration::from_secs(2), "delay (1..10s) + DRAINED (1s): {total:?}");
    let mid_drain = total - Duration::from_millis(500);

    let rt = madsim::runtime::Runtime::new();
    rt.block_on(async {
        let handle = madsim::runtime::Handle::current();
        let boots = Arc::new(AtomicU64::new(0));
        let boots_init = boots.clone();
        let node = node_local::build_node(
            |b| b.name("mid-drain").ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            move || {
                let boots = boots_init.clone();
                async move {
                    node_local::starting();
                    if boots.fetch_add(1, Ordering::Relaxed) == 0 {
                        node_local::exit_and_restart();
                    }
                    std::future::pending::<()>().await
                }
            },
        );
        // Sleep into the exact middle of the supervisor's 1 s `kill` drain window.
        madsim::time::sleep(mid_drain).await;
        assert_eq!(boots.load(Ordering::Relaxed), 1, "supervisor must still be draining");
        node_local::start(node.id());
        madsim::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(boots.load(Ordering::Relaxed), 2);
        let live_inc = handle
            .get_node(node.id())
            .unwrap()
            .spawn(async { node_local::Incarnation::now() })
            .await
            .unwrap();
        // Wait well past the end of the supervisor's drain window.
        madsim::time::sleep(Duration::from_secs(2)).await;
        assert!(
            !live_inc.is_gone(),
            "supervisor must not kill a replacement started during its drain window"
        );
        assert_eq!(
            boots.load(Ordering::Relaxed),
            2,
            "supervisor must not double-boot a replacement started during its drain window"
        );
    });

    // 6. An explicit `kill` whose 1 s drain overlaps `exit_and_restart`'s supervisor firing must
    // win `true` and leave the node down; the supervisor's racing `kill` observes the bumped
    // generation, returns `false`, and must NOT revive the killed node (board 17030).
    let before_supervisor_fires = total - Duration::from_millis(1500);
    let rt = madsim::runtime::Runtime::new();
    rt.block_on(async {
        let handle = madsim::runtime::Handle::current();
        let boots = Arc::new(AtomicU64::new(0));
        let boots_init = boots.clone();
        let node = node_local::build_node(
            |b| b.name("explicit-kill").ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            move || {
                let boots = boots_init.clone();
                async move {
                    node_local::starting();
                    if boots.fetch_add(1, Ordering::Relaxed) == 0 {
                        node_local::exit_and_restart();
                    }
                    std::future::pending::<()>().await
                }
            },
        );
        // Sleep until 500 ms before the supervisor's timer wakes up so the supervisor wakes mid-way
        // through our explicit `kill`'s 1 s drain window.
        madsim::time::sleep(before_supervisor_fires).await;
        assert_eq!(boots.load(Ordering::Relaxed), 1);
        assert!(
            node_local::kill(node.id()).await,
            "explicit kill finishing first must observe the node down and win"
        );
        // Wait well past the supervisor's racing `kill` drain window: the node must stay dead.
        madsim::time::sleep(Duration::from_secs(3)).await;
        assert!(
            handle.is_exit(node.id()),
            "supervisor whose kill raced an explicit kill must not revive the dead node"
        );
        assert_eq!(
            boots.load(Ordering::Relaxed),
            1,
            "supervisor must not reboot a node after an explicit kill won"
        );
    });

    // 7. Conversely, when `exit_and_restart`'s supervisor wins and calls `start` during an
    // explicit `kill`'s drain window, the explicit `kill` returns `false`, and retrying until
    // `true` leaves the node permanently down (board 17030).
    let rt = madsim::runtime::Runtime::new();
    rt.block_on(async {
        let handle = madsim::runtime::Handle::current();
        let boots = Arc::new(AtomicU64::new(0));
        let boots_init = boots.clone();
        let node = node_local::build_node(
            |b| b.name("retry-kill").ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            move || {
                let boots = boots_init.clone();
                async move {
                    node_local::starting();
                    if boots.fetch_add(1, Ordering::Relaxed) == 0 {
                        node_local::exit_and_restart();
                    }
                    std::future::pending::<()>().await
                }
            },
        );
        madsim::time::sleep(mid_drain).await;
        assert!(
            !node_local::kill(node.id()).await,
            "kill must return false when the supervisor restarted the node mid-drain"
        );
        assert!(!handle.is_exit(node.id()), "restarted node is running after lost kill");
        while !node_local::kill(node.id()).await {}
        assert!(handle.is_exit(node.id()), "retried kill must leave the node down");
    });
}
