# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Tests of scripts/rust-rules.py, the rules from the host crates' past bugs (TASK-444.6): the
crates pass them, each finds the mutants it names, every mutant has a rule or a why, and what each
rule takes for its shape."""

import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

import script

rules = script.load("rust-rules")


def matches(rule, source):
    """`rule`'s matches in Rust `source`: (line, rule) each."""
    return [(match.line, match.rule) for match in rule(Path("x.rs"), textwrap.dedent(source))]


class SplitCrates(unittest.TestCase):
    # scripts/test.sh runs the whole-tree and --mutants commands in the checkout.
    # These probes also run in the Bazel sandbox, which has no ambient workspace.
    def test_real_dependency_graph_and_default_on_error_checks(self):
        simulated = rules.simulated_crates()
        source = """static NEXT: AtomicU64 = AtomicU64::new(0);
read().ok();
let x = rand::random::<u64>();
let t = SystemTime::now();
let dir = tempfile::tempdir().unwrap();
slot.load(Ordering::Acquire);
slot.load(Ordering::Relaxed);
Bytes::copy_from_slice(buf);
Semaphore::MAX_PERMITS;
std::fs::read(path)?;
host_fs::read(path)?;
std::thread::spawn(f);
bucket::list(bucket, &layout::origin(parent, at));
Command::new("mke2fs").spawn();
tokio::select! { _ = a => {} _ = b => {} }
"""
        seen = set()
        for crate in ("cladefsd", "cladefs_core", "cladefs_wire", "unkernel_host", "cladefs_gofer"):
            with self.subTest(crate=crate), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "crates" / crate / "src/ephemeral_host.rs"
                path.parent.mkdir(parents=True)
                path.write_text(source)
                if crate != "cladefs_gofer":
                    self.assertIn(crate, simulated)
                expected = {"mixed-orderings", "bytes-copied", "unbounded-semaphore",
                            "silent-fallback", "process-wide-static", "unseeded-rand",
                            "madsim-tempfile", "unbiased-select", "flat-refs-list",
                            "unconfined-spawn"}
                expected.add("off-host-fs")
                expected.add("async-host-fs")
                if crate == "cladefsd":
                    expected.add("outside-the-seam")
                # Exercise the real walker, also modeling the standalone gofer joining the graph.
                with mock.patch.object(rules, "simulated_crates", return_value=simulated | {crate}):
                    hits = rules.check([tmp])
                self.assertEqual({m.rule for m in hits}, expected)
                self.assertEqual([m.line for m in hits if m.rule == "unseeded-rand"], [3, 4])
                self.assertEqual([m.line for m in hits if m.rule == "madsim-tempfile"], [5])
                seen.update(expected)
        with tempfile.TemporaryDirectory() as tmp:
            sim_file = Path(tmp) / "crates/cladefs/tests/sim/rpc.rs"
            sim_file.parent.mkdir(parents=True)
            sim_file.write_text("let _ = CreateCellRequest { id: 1, ..Default::default() };\n")
            hits = rules.check([tmp])
            self.assertEqual({m.rule for m in hits}, {"sim-no-default-request"})
            seen.add("sim-no-default-request")
        self.assertEqual(seen, {fn.__name__.replace("_", "-") for fn, _ in rules.RULES})

    def test_madsim_tempfile_flags_madsim_tests_and_allows_non_madsim_tests(self):
        source = "let dir = tempfile::tempdir().unwrap();\n"
        self.assertEqual(
            [m.line for m in rules.madsim_tempfile(Path("crates/cladefs/tests/madsim/gates.rs"), source)],
            [1],
        )
        self.assertEqual(
            [m.line for m in rules.madsim_tempfile(Path("crates/cladefs/tests/madsim.rs"), source)],
            [1],
        )
        self.assertEqual(
            [m.line for m in rules.madsim_tempfile(Path("crates/cladefs/tests/common/budgets.rs"), source)],
            [1],
        )
        self.assertEqual(
            [m.line for m in rules.madsim_tempfile(Path("crates/cladefs/tests/cells.rs"), source)],
            [],
        )
        madsim_cfg_src = textwrap.dedent("""\
            #[cfg(madsim)]
            fn sim_only() {
                let _ = tempfile::tempdir().unwrap();
            }
        """)
        with mock.patch.object(rules, "simulated_crates", return_value={"cladefsd"}):
            self.assertEqual(
                [m.line for m in rules.madsim_tempfile(Path("crates/cladefsd/src/x.rs"), madsim_cfg_src)],
                [3],
            )
        multiline_cfg_test = textwrap.dedent("""\
            #[cfg(test)]
            #[allow(
                clippy::single_range_in_vec_init,
                reason = "see https://example.org/details (not a comment)"
            )]
            mod tests {
                fn f() { let _ = tempfile::tempfile().unwrap(); }
            }
            fn production() { let _ = tempfile::tempdir().unwrap(); }
        """)
        with mock.patch.object(rules, "simulated_crates", return_value={"cladefsd"}):
            self.assertEqual(
                [m.line for m in rules.madsim_tempfile(Path("crates/cladefsd/src/x.rs"), multiline_cfg_test)],
                [9],
            )
        quoted_url_attr = textwrap.dedent("""\
            #[cfg(test)]
            #[doc = "See https://example.org/details"]
            fn helper() {}
            fn production() { read().ok(); }
        """)
        self.assertEqual(
            [m.line for m in rules.silent_fallback(Path("crates/cladefsd/src/x.rs"), quoted_url_attr)],
            [4],
        )
        multiline_and_raw_attr = textwrap.dedent("""\
            #[cfg(test)]
            #[doc = "See
            more"]
            fn helper1() {}
            #[cfg(test)]
            #[doc = r"foo\\"]
            fn helper2() {}
            fn production() { read().ok(); }
        """)
        self.assertEqual(
            [m.line for m in rules.silent_fallback(Path("crates/cladefsd/src/x.rs"), multiline_and_raw_attr)],
            [8],
        )
        testing_feature_src = textwrap.dedent("""\
            #[cfg(feature = "testing")]
            fn helper() {
                let _ = tempfile::tempdir().unwrap();
            }
        """)
        with mock.patch.object(rules, "simulated_crates", return_value={"bucket_cell"}):
            self.assertEqual(
                [m.line for m in rules.madsim_tempfile(Path("crates/bucket_cell/src/testing.rs"), testing_feature_src)],
                [3],
            )
            self.assertEqual(
                [m.line for m in rules.madsim_tempfile(Path("crates/bucket_cell/src/gcs_server.rs"), testing_feature_src)],
                [3],
            )

    def test_new_dependency_and_seeded_draw_next_to_unseeded_draw(self):
        path = Path("crates/next_split/src/lib.rs")
        with mock.patch.object(rules, "simulated_crates", return_value={"next_split"}):
            source = ("node_local::sim_random_u64().unwrap_or_else(rand::random);\n"
                      "node_local::sim_random_u64().unwrap_or_else(rand::random); rand::rng();")
            self.assertEqual([m.line for m in rules.unseeded_rand(path, source)], [2])


class OutsideTheSeam(unittest.TestCase):
    """cladefs: the daemon's threads, runtimes and blocking waits go through its seam (TASK-685.3)."""

    def matches(self, source, path="crates/cladefsd/src/x.rs"):
        return [(match.line, match.rule)
                for match in rules.outside_the_seam(Path(path), textwrap.dedent(source))]

    def test_a_thread_of_the_daemons_is_flagged(self):
        self.assertEqual(self.matches("""\
            fn start() {
                std::thread::Builder::new().name("x".into()).spawn(work).unwrap();
                futures::executor::block_on(waiting);
            }
            """), [(2, "outside-the-seam"), (3, "outside-the-seam")])

    def test_one_saying_why_it_is_outside_the_simulation_passes(self):
        self.assertEqual(self.matches("""\
            fn start() {
                // cladefs: outside the simulation: the VM socket.
                std::thread::Builder::new().name("x".into()).spawn(work).unwrap();
            }
            """), [])

    def test_the_seam_its_tests_and_other_crates_pass(self):
        source = "fn f() { tokio::task::spawn_blocking(work); }\n"
        self.assertEqual(self.matches(source, "crates/cladefsd/src/run.rs"), [])
        self.assertEqual(self.matches(source, "crates/cladefsd/src/tests.rs"), [])
        self.assertEqual(self.matches(source, "crates/cladefs_fuse/src/x.rs"), [])
        self.assertEqual(self.matches("""\
            fn f() {}
            #[cfg(test)]
            mod tests {
                fn t() { std::thread::spawn(work); }
            }
            """), [])


class OffHostFs(unittest.TestCase):
    """cladefs: the daemon's disk goes through host_fs, each simulated host's disk under madsim
    (TASK-685.4)."""

    def matches(self, source, path="crates/local_cell/src/x.rs"):
        return [(match.line, match.rule)
                for match in rules.off_host_fs(Path(path), textwrap.dedent(source))]

    def test_std_fs_its_traits_and_paths_asking_the_disk_are_flagged(self):
        self.assertEqual(self.matches("""\
            use std::os::unix::fs::FileExt as _;
            fn f(path: &Path) -> bool {
                let _ = std::fs::read(path);
                let _ = tokio::fs::read(path);
                let _ = path.symlink_metadata();
                let _ = path.read_link();
                path.exists() && path.canonicalize().is_ok()
            }
            """), [
                (1, "off-host-fs"),
                (3, "off-host-fs"),
                (4, "off-host-fs"),
                (5, "off-host-fs"),
                (6, "off-host-fs"),
                (7, "off-host-fs"),
            ])

    def test_host_fs_and_one_saying_why_it_is_outside_the_simulation_pass(self):
        self.assertEqual(self.matches("""\
            fn f(path: &Path) -> bool {
                let _ = host_fs::read(path);
                // cladefs: outside the simulation: procfs.
                let _ = std::fs::read("/proc/self/status");
                host_fs::exists(path)
            }
            """), [])

    def test_files_outside_the_simulation_tests_and_other_crates_pass(self):
        source = "fn f() { let _ = std::fs::read(\"x\"); }\n"
        self.assertEqual(self.matches(source, "crates/cladefs_fuse/src/x.rs"), [])
        self.assertEqual(self.matches(source, "crates/cladefs/src/cladefsd/tests.rs"), [])
        self.assertEqual(self.matches(source, "crates/virtio_extent/src/x.rs"), [])
        self.assertEqual(self.matches("""\
            fn f() {}
            #[cfg(test)]
            mod tests {
                fn t() { let _ = std::fs::read("x"); }
            }
            """), [])
        self.assertEqual(self.matches("""\
            fn f() {}
            #[cfg(test)]
            pub(crate) mod tests {
                fn t() { let _ = std::fs::read("x"); }
            }
            """), [])

    def test_a_module_compiled_only_in_tests_passes_and_one_compiled_beside_them_is_flagged(self):
        """Board 6490: timings.rs's tests are `all(test, target_os = "linux")`."""
        def module(cfg):
            return self.matches(f"""\
                #[cfg({cfg})]
                mod tests {{
                    fn t() {{ let _ = std::fs::read("x"); }}
                }}
                """)

        self.assertEqual(module('all(test, target_os = "linux")'), [])
        self.assertEqual(module("any(test, all(test, madsim))"), [])
        self.assertEqual(module("any(test, madsim)"), [(3, "off-host-fs")])
        self.assertEqual(module("not(test)"), [(3, "off-host-fs")])
        self.assertEqual(module('target_os = "linux"'), [(3, "off-host-fs")])

    def test_a_test_module_in_a_file_of_its_own_leaves_the_lines_after_it(self):
        """Board 6908: `#[cfg(test)] mod sim;` is sim.rs's alone."""
        self.assertEqual(self.matches("""\
            #[cfg(test)]
            mod sim;
            fn g() { let _ = std::fs::read("y"); }
            """), [(3, "off-host-fs")])

    def test_a_test_module_within_a_module_passes_to_its_end_alone(self):
        """Board 6105: migration.rs's tests are a module within one of the file's."""
        self.assertEqual(self.matches("""\
            mod target {
                fn f() {}
                #[cfg(test)]
                mod tests {
                    fn t() {
                        let _ = std::fs::read("x");
                    }
                }
                fn g() { let _ = std::fs::read("y"); }
            }
            """), [(9, "off-host-fs")])


class AsyncHostFs(unittest.TestCase):
    """Simulated crates must use `host_fs::aio` by default (deny-by-default ratchet)."""

    def matches(self, source, path="crates/cladefs_core/src/ephemeral_host.rs"):
        return [(match.line, match.rule)
                for match in rules.async_host_fs(Path(path), textwrap.dedent(source))]

    def test_sync_host_fs_calls_are_flagged_in_migrated_and_new_files(self):
        source = """\
            async fn f(p: &Path) {
                let _ = host_fs::read(p);
                let _ = host_fs::File::create(p);
                let _ = host_fs::rename(p, p);
                let _ = host_fs::blocking(|| 1);
                let _ = host_fs::may_block(|| 1);
                let _ = host_fs::sync_with(f, &[]);
            }
            """
        expected = [
            (2, "async-host-fs"),
            (3, "async-host-fs"),
            (4, "async-host-fs"),
            (5, "async-host-fs"),
            (6, "async-host-fs"),
            (7, "async-host-fs"),
        ]
        self.assertEqual(self.matches(source), expected)
        # Deny-by-default: any brand-new file in a simulated crate is also flagged.
        self.assertEqual(self.matches(source, path="crates/cladefs_core/src/brand_new.rs"), expected)

    def test_aio_blocking_async_justified_legacy_and_non_simulated_files_pass(self):
        self.assertEqual(self.matches("""\
            use host_fs::aio;
            async fn f(p: &Path) {
                let _ = aio::read(p).await;
                let _ = host_fs::aio::rename(p, p).await;
                let _ = host_fs::blocking_async(|| 1).await;
                // sync host_fs: unavoidable synchronous Drop fallback.
                let _ = host_fs::remove_file(p);
            }
            #[cfg(test)]
            mod tests {
                fn t(p: &Path) { let _ = host_fs::read(p); }
            }
            """), [])
        # Legacy files in SYNC_HOST_FS_LEGACY_FILES, host_fs itself, and non-simulated crates pass.
        sync_code = "fn f(p: &Path) { let _ = host_fs::read(p); }\n"
        self.assertEqual(self.matches(sync_code, path="crates/local_cell/src/host.rs"), [])
        self.assertEqual(self.matches(sync_code, path="crates/host_fs/src/aio.rs"), [])
        self.assertEqual(self.matches(sync_code, path="crates/cladefs_fuse/src/x.rs"), [])
        self.assertEqual(self.matches(sync_code, path="crates/cladefsd/src/tests.rs"), [])

    def test_grouped_aliased_and_glob_host_fs_imports_are_flagged(self):
        self.assertEqual(self.matches("""\
            use host_fs::{File, read};
            use host_fs::{
                aio,
                write,
            };
            use host_fs::*;
            use host_fs as hfs;
            use host_fs::{self, aio};
            use {host_fs::{read as read_sync}, std::path::Path};
            use {
                std::io,
                host_fs::aio,
            };
            use ::{
                std::io,
                host_fs::File,
            };
            // sync host_fs: justified legacy import.
            use host_fs::File as SyncFile;
            use host_fs::{aio::{self, File as AioFile}, Metadata};
            """), [
                (1, "async-host-fs"),
                (2, "async-host-fs"),
                (6, "async-host-fs"),
                (7, "async-host-fs"),
                (8, "async-host-fs"),
                (9, "async-host-fs"),
                (14, "async-host-fs"),
            ])


class SilentFallback(unittest.TestCase):
    """cladefs: an error dropped says why, or fails (board 6908)."""

    def matches(self, source, path="/nowhere/crates/cladefs/src/x.rs"):
        return [(match.line, match.rule)
                for match in rules.silent_fallback(Path(path), textwrap.dedent(source))]

    def test_each_shape_of_an_error_dropped_is_flagged(self):
        self.assertEqual(self.matches("""\
            fn f() -> u64 {
                match slots() {
                    Ok(n) => n,
                    Err(_) => 1,
                }
                let n = count().ok();
                let n = count().unwrap_or_else(|_| 0);
                let n = listed.await.unwrap_or_default();
                let n = listed
                    .await
                    .unwrap_or_default();
                let _ = flushed(epoch);
                let _ = task.await;
                let _ = opened()?.close();
                let _ = flushed(epoch?);
                let n = count().ok().ok_or(E::Uncounted).unwrap_or(1);
                let n = count()
                    .ok()
                    .ok_or_else(|| E::Uncounted)
                    .unwrap_or_default();
                let n = count().ok().ok_or(E::Uncounted)?.checked_add(1).ok().unwrap_or(0);
                let _ = task.await?;
                let _ = flush(); update()?;
                let n = load().ok().or(Some(0)).ok_or(E::Missing)?;
                save(load().ok().unwrap_or_default(), id.ok_or(E::NoId)?)?;
                let n = id.map(|n| usize::try_from(n).ok()).ok_or(E::Missing)?;
                let n = save(load().ok()).ok_or(E::Missing)?;
                let v = load().ok().map(|v| format!("({v}")).or(Some(String::from("?)"))).ok_or(E)?;
            }
            """), [(4, "silent-fallback"), (6, "silent-fallback"), (7, "silent-fallback"),
                   (8, "silent-fallback"), (11, "silent-fallback"), (12, "silent-fallback"),
                   (13, "silent-fallback"), (14, "silent-fallback"), (15, "silent-fallback"),
                   (16, "silent-fallback"), (18, "silent-fallback"), (21, "silent-fallback"),
                   (22, "silent-fallback"), (23, "silent-fallback"), (24, "silent-fallback"),
                   (25, "silent-fallback"), (26, "silent-fallback"), (27, "silent-fallback"),
                   (28, "silent-fallback")])

    def test_one_saying_why_passes_on_its_line_or_over_its_statement(self):
        self.assertEqual(self.matches("""\
            fn f() -> u64 {
                match slots() {
                    Ok(n) => n,
                    // Unformatted: the default.
                    Err(_) => 1,
                }
                let n = count().ok(); // Not a number: none.
                // Its waiter gone: nothing to tell.
                let _ = done.send(());
                // A clock gone back: none waited.
                let waited = seen
                    .elapsed()
                    .ok();
                let more = check()
                    && let Some(len) = bytes.u64().and_then(|len| usize::try_from(len).ok());
            }
            """), [(15, "silent-fallback")])

    def test_an_error_given_on_or_a_panic_is_no_fallback(self):
        self.assertEqual(self.matches("""\
            fn f() -> Result<u64, E> {
                match slots() {
                    Ok(n) => Ok(n),
                    Err(_) => return Err(E::Slots),
                    Err(..) => panic!("no slots"),
                }
                let n = within.unwrap_or_else(|_| Err(out_of_reach()));
                let n = task.await.unwrap_or_else(|err| {
                    Err(E::Joined(err))
                });
                match asked {
                    Err(_) => {
                        return Err(E::TimedOut);
                    }
                }
                assert!(matches!(found, Err(_)));
                let len = end
                    .checked_sub(start)
                    .and_then(|n| usize::try_from(n).ok())
                    .ok_or_else(|| E::Corrupt(format!("span of {key}")))?;
                let len = usize::try_from(n).ok().ok_or(E::Corrupt)?;
                let part = usize::try_from(start)
                    .ok()
                    .zip(usize::try_from(end).ok())
                    .and_then(|(s, e)| bytes.get(s..e))
                    .ok_or_else(|| E::Corrupt)?;
                let len = usize::try_from(n).ok().ok_or_else(|| E::Corrupt(format!("{n})")))?;
            }
            """), [])

    def test_bindings_and_writes_dropped_are_no_errors(self):
        self.assertEqual(self.matches("""\
            fn rename(&self, from: &str, to: &str) -> io::Result<()> {
                let _ = (from, to);
                let _ = &self.handle;
                let _ = cell;
                let _ = writeln!(out, "{name} {value}");
                let _ =
                    writeln!(out, "{name}");
                Err(io::Error::from(io::ErrorKind::Unsupported))
            }
            """), [])

    def test_only_test_sources_are_excluded(self):
        source = "fn f() { let n = count().ok(); }\n"
        self.assertEqual(self.matches(source), [(1, "silent-fallback")])
        self.assertEqual(self.matches(source, "/nowhere/crates/new_split/src/x.rs"),
                         [(1, "silent-fallback")])
        self.assertEqual(self.matches(source, "/nowhere/crates/cladefs/src/cladefsd/tests.rs"), [])
        self.assertEqual(self.matches(source, "/nowhere/crates/cladefs/tests/x.rs"), [])
        self.assertEqual(self.matches(source, "/nowhere/crates/cladefs/src/x_tests.rs"), [])
        self.assertEqual(self.matches("""\
            fn f() {}
            #[cfg(test)]
            fn quickened() -> Option<Pace> {
                PACE.try_with(|pace| *pace).ok()
            }
            #[cfg(madsim)]
            {
                let _ = (most, work);
            }
            #[cfg(any(test, feature = "testing"))]
            pub mod testing {
                fn t() { let n = count().ok(); }
            }
            fn g() { let n = count().ok(); }
            """), [(14, "silent-fallback")])

    def test_an_item_of_tests_ends_where_its_brackets_close(self):
        """Board 6908: local_cell's `compile_error!(..)` under `all(feature = "testing", ..)` hid
        every module declared after it until a closing brace at the file's top."""
        self.assertEqual(self.matches("""\
            #[cfg(all(feature = "testing", not(debug_assertions)))]
            compile_error!(
                "testing in a release build"
            );
            fn f() { let n = count().ok(); }
            #[cfg(test)]
            fn g() {
                let n = count().ok();
            }
            fn h() { let n = count().ok(); }
            """), [(5, "silent-fallback"), (10, "silent-fallback")])

    def test_a_file_declared_only_in_tests_passes(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        src = Path(scratch.name) / "crates/local_cell/src"
        (src / "sim").mkdir(parents=True)
        (src / "lib.rs").write_text("#[cfg(test)]\nmod sim;\nmod live;\n")
        (src / "sim/mod.rs").write_text("mod world;\n")
        source = "fn f() { let n = count().ok(); }\n"
        for name in ["sim/mod.rs", "sim/world.rs", "live.rs"]:
            (src / name).write_text(source) if name != "sim/mod.rs" else None
        self.assertEqual(self.matches(source, src / "sim/world.rs"), [])
        self.assertEqual(self.matches(source, src / "live.rs"), [(1, "silent-fallback")])


class ProcessWideStatic(unittest.TestCase):
    """cladefs: a daemon's static is per node, or says why it is the process's (board 7583)."""

    def matches(self, source, path="/nowhere/crates/local_cell/src/x.rs"):
        return [(match.line, match.rule)
                for match in rules.process_wide_static(Path(path), textwrap.dedent(source))]

    def test_statics_every_simulated_host_would_share_are_flagged(self):
        self.assertEqual(self.matches("""\
            /// The parts unpacked lately.
            static UNPACKED: Unpacked = Unpacked::new();
            fn f() {
                static NEXT: AtomicU64 = AtomicU64::new(0);
            }
            thread_local! {
                static SPARE: Cell<Option<Buffer>> = const { Cell::new(None) };
            }
            """), [(2, "process-wide-static"), (4, "process-wide-static"),
                   (7, "process-wide-static")])

    def test_task_local_plain_and_explained_statics_pass(self):
        self.assertEqual(self.matches("""\
            tokio::task_local! {
                static GONE: Shared<Receiver<()>>;
            }
            static NAME: &str = "cladefsd";
            static SIZES: [u64; 3] = [1, 2, 3];
            /// The process's count, every simulated host's together.
            static SERVED: AtomicU64 = AtomicU64::new(0);
            #[cfg(not(madsim))]
            static MOUNT: Mutex<Option<Mount>> = Mutex::new(None);
            thread_local! {
                // Per thread, set and cleared within one call.
                static CURRENT: Cell<Option<u64>> = const { Cell::new(None) };
            }
            """), [])

    def test_tests_and_crates_the_simulation_runs_not_pass(self):
        source = "static NEXT: AtomicU64 = AtomicU64::new(0);\n"
        self.assertEqual(self.matches(source), [(1, "process-wide-static")])
        self.assertEqual(self.matches(source, "/nowhere/crates/virtio_extent/src/x.rs"), [])
        self.assertEqual(self.matches(source, "/nowhere/crates/cladefs/src/bin/cladefsctl/main.rs"), [])
        self.assertEqual(self.matches(source, "/nowhere/crates/cladefs/src/cladefsd/tests.rs"), [])
        self.assertEqual(self.matches("""\
            #[cfg(feature = "shuttle")]
            static RULES: Mutex<Rules> = Mutex::new(Rules::ALL);
            """), [])


class MixedOrderings(unittest.TestCase):
    def test_a_counter_all_relaxed_passes(self):
        self.assertEqual(matches(rules.mixed_orderings, """\
            fn count(&self) { self.hits.fetch_add(1, Ordering::Relaxed); }
            fn hits(&self) -> u64 { self.hits.load(Ordering::Relaxed) }
            """), [])

    def test_a_synchronizers_relaxed_operation_is_flagged(self):
        self.assertEqual(matches(rules.mixed_orderings, """\
            fn publish(&self) { self.ready.store(true, Ordering::Release); }
            fn ready(&self) -> bool { self.ready.load(Ordering::Acquire) }
            fn peek(&self) -> bool {
                self.ready.load(Ordering::Relaxed)
            }
            """), [(4, "mixed-orderings")])

    def test_a_comment_saying_why_lets_it_be(self):
        self.assertEqual(matches(rules.mixed_orderings, """\
            fn publish(&self) { self.ready.store(true, Ordering::Release); }
            /// Whether it is ready. Relaxed, as it publishes nothing beside itself.
            fn peek(&self) -> bool {
                self.ready.load(Ordering::Relaxed)
            }
            """), [])

    def test_an_operation_over_lines_is_read_whole(self):
        self.assertEqual(matches(rules.mixed_orderings, """\
            fn publish(&self) { self.ready.store(true, Ordering::Release); }
            fn take(&self) -> bool {
                self.ready
                    .compare_exchange(true, false, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
            }
            """), [(3, "mixed-orderings")])


class Patterns(unittest.TestCase):
    def test_an_unbounded_semaphore_is_flagged_and_a_comment_naming_it_is_not(self):
        rule = next(rule for rule, _ in rules.RULES if rule.__name__ == "unbounded-semaphore")
        self.assertEqual(matches(rule, """\
            // Semaphore::MAX_PERMITS is no bound.
            let page_ins = Semaphore::new(Semaphore::MAX_PERMITS);
            """), [(2, "unbounded-semaphore")])


class UnconfinedSpawn(unittest.TestCase):
    """unconfined-spawn: a child of the daemon's, the gofer's or a helper's host's, started with
    `Command` alone (board 17799)."""

    SPAWN = """\
        fn import(mke2fs: &Path) {
            let child = Command::new(mke2fs).spawn();
            let probe = std::process::Command::new("mkfs.xfs").output();
        }
        """

    def spawns(self, path, source=SPAWN):
        with mock.patch.object(rules, "simulated_crates", return_value={"cladefs_fs", "confine"}):
            return [m.line for m in rules.unconfined_spawn(Path(path), textwrap.dedent(source))]

    def test_a_childs_command_in_the_daemons_gofers_or_helpers_crates_is_flagged(self):
        for path in ["crates/cladefs_fs/src/import/disk.rs", "crates/cladefs_gofer/src/main.rs",
                     "crates/unkernel_host/src/w2c.rs"]:
            self.assertEqual(self.spawns(path), [2, 3], path)

    def test_confine_tests_binaries_and_other_crates_pass(self):
        for path in ["crates/confine/src/spawn.rs", "crates/cladefs_fs/tests/import.rs",
                     "crates/cladefs_fs/src/tests.rs", "crates/cladefs/src/bin/cladefsctl.rs",
                     "crates/machined/src/vmm/firecracker.rs"]:
            self.assertEqual(self.spawns(path), [], path)
        self.assertEqual(self.spawns("crates/cladefs_fs/src/x.rs", """\
            fn f() {}

            #[cfg(test)]
            mod tests {
                fn child() { Command::new("/bin/true").status(); }
            }
            """), [])


class Mutants(unittest.TestCase):
    """--mutants, in a tree of its own: one crate's file, its mutants, the unruled list."""

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        (self.root / "crates/c/src").mkdir(parents=True)
        (self.root / "crates/c/mutants").mkdir()
        (self.root / "crates/c/src/lib.rs").write_text(
            "fn f(&self) {\n    self.ready.store(true, Ordering::Release);\n}\n"
            "fn g(&self) -> bool {\n    self.ready.load(Ordering::Acquire)\n}\n")
        (self.root / "unruled").write_text("")
        for name, value in [("ROOT", self.root), ("UNRULED", self.root / "unruled")]:
            patcher = mock.patch.object(rules, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def mutant(self, name, old, new):
        (self.root / f"crates/c/mutants/{name}.patch").write_text(
            "--- a/crates/c/src/lib.rs\n+++ b/crates/c/src/lib.rs\n@@ -4,3 +4,3 @@\n"
            f" fn g(&self) -> bool {{\n-{old}\n+{new}\n }}\n")

    def test_a_rule_must_match_with_its_mutant_in(self):
        self.mutant("relaxed", "    self.ready.load(Ordering::Acquire)",
                    "    self.ready.load(Ordering::Relaxed)")
        self.mutant("same", "    self.ready.load(Ordering::Acquire)",
                    "    self.ready.load(Ordering::SeqCst)")
        with mock.patch.object(rules, "RULES", [(rules.mixed_orderings, ["relaxed", "same"])]):
            self.assertEqual(rules.check_mutants(),
                             ["mixed_orderings: matches nothing with same in"])

    def test_a_mutant_needs_a_rule_or_a_why(self):
        self.mutant("explained", "x", "y")
        self.mutant("unexplained", "x", "y")
        (self.root / "unruled").write_text("# comment\nexplained: a value\ngone: none such\n")
        with mock.patch.object(rules, "RULES", []):
            self.assertEqual(rules.check_mutants(), [
                "unexplained: no rule names it, nor scripts/rust-rules/unruled",
                "scripts/rust-rules/unruled: no mutant gone",
            ])


class FlatRefsList(unittest.TestCase):
    """boards 18881, 18894: flat listings under refs/ must fail lint without justification."""

    def matches(self, source, path="/nowhere/crates/bucket_cell/src/x.rs"):
        return [(match.line, match.rule)
                for match in rules.flat_refs_list(Path(path), textwrap.dedent(source))]

    def test_flags_bucket_list_method_calls_and_wrapped_bindings(self):
        self.assertEqual(self.matches("""\
            async fn f(bucket: &impl Bucket, parent: CellId, at: u64) {
                let _ = bucket::list(bucket, &layout::origin(parent, at)).await;
                let _ = bucket.list(&layout::origin(parent, at)).await;
                let _ = bucket
                    .list(&layout::references(parent))
                    .await;
                let _ = bucket.list_any(&layout::references(parent), &|_| true).await;
                let prefix =
                    layout::origin(parent, at);
                let _ = bucket::list(bucket, &prefix).await;
                // flat-refs-list: justified read-only call.
                let _ = bucket.list(&layout::origin(parent, at)).await;
            }
            """), [
                (2, "flat-refs-list"),
                (3, "flat-refs-list"),
                (5, "flat-refs-list"),
                (7, "flat-refs-list"),
                (10, "flat-refs-list"),
            ])


class UnbiasedSelect(unittest.TestCase):
    """board 16572: unbiased tokio::select! / futures::select! breaks madsim determinism."""

    def hits(self, path, source):
        with mock.patch.object(rules, "simulated_crates", return_value={"bucket_cell", "cladefsd"}):
            return [m.line for m in rules.unbiased_select(Path(path), textwrap.dedent(source))]

    def test_flags_unbiased_and_allows_biased_or_justified(self):
        self.assertEqual(self.hits("crates/bucket_cell/src/gcs/write.rs", """\
            async fn f() {
                tokio::select! {
                    a = one() => a,
                    b = two() => b,
                }
                tokio::select! {
                    biased;
                    a = one() => a,
                    b = two() => b,
                }
                tokio::select! {
                    // comment before biased
                    biased;
                    a = one() => a,
                }
                tokio::select! { biased; a = one() => a, }
                futures::select! {
                    a = one() => a,
                }
                futures_util::select! {
                    a = one() => a,
                }
                tokio::select!
                {
                    a = one() => a,
                }
                futures::select_biased! {
                    a = one() => a,
                }
                // outside the simulation: host CLI only.
                tokio::select! {
                    a = one() => a,
                }
            }
            """), [2, 17, 20, 23])

    def test_scope_checks_madsim_tests_and_skips_unit_tests_and_bins(self):
        src = "tokio::select! { _ = a => {} _ = b => {} }\n"
        self.assertEqual(self.hits("crates/cladefs/tests/madsim.rs", src), [1])
        self.assertEqual(self.hits("crates/cladefs/tests/cells.rs", src), [])
        self.assertEqual(self.hits("crates/bucket_cell/src/bin/cladefs-gc.rs", src), [])
        self.assertEqual(self.hits("crates/machined/src/main.rs", src), [])
        self.assertEqual(self.hits("crates/cladefsd/src/x.rs", """\
            #[cfg(test)]
            mod tests {
                async fn f() { tokio::select! { _ = a => {} _ = b => {} } }
            }
            """), [])


class SimNoDefaultRequest(unittest.TestCase):
    """Unified simulator files under tests/sim/ must construct proto request fields explicitly."""

    def test_flags_default_struct_update_only_under_tests_sim(self):
        src = textwrap.dedent("""\
            let a = CreateCellRequest { cell_id: 1, ..Default::default() };
            let b = TakeCellRequest { cell_id: 1, ..TakeCellRequest::default() };
            let c = CreateCellRequest { cell_id: 1, fsync: 0 }; // explicit
            // ..Default::default() in a comment is fine
        """)
        self.assertEqual(
            [m.line for m in rules.sim_no_default_request(
                Path("crates/cladefs/tests/sim/rpc.rs"), src)],
            [1, 2],
        )
        self.assertEqual(
            [m.line for m in rules.sim_no_default_request(
                Path("crates/cladefs/tests/madsim/wal.rs"), src)],
            [],
        )


if __name__ == "__main__":
    unittest.main()
