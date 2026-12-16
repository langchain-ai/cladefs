# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Tests of scripts/fuzz-digest.py, what the Hunt's fuzz step says went wrong (board 17465): the
target that failed among thousands of lines, with its crashes' replay commands, and nothing of
the panics of targets that passed."""

import subprocess
import tempfile
import unittest
from pathlib import Path

import script

fuzz_digest = script.load("fuzz-digest")

# A `bazel test --test_output=all` log's parts, as run 49451674409's (shortened).
PASSED_OUTPUT = """\
==================== Test output for //crates/formats:formats_fuzz_test:

running 1 test
test expects_a_panic ...
thread 'expects_a_panic' (7) panicked at crates/formats/src/x.rs:1:1:
an expected panic
ok
================================================================================
"""
CRASH_OUTPUT = """\
==================== Test output for //crates/machine_net:machine_net_fuzz_test:

running 2 tests
test fuzz_dns_query ...
thread 'fuzz_dns_query' (20997) panicked at crates/machine_net/src/fuzz.rs:748:13:
assertion `left == right` failed
  left: None
 right: Some("l---l")

=== FUZZ CRASH in `machine_net_dns_query` ===
panic: assertion `left == right` failed
  left: None
 right: Some("l---l")
original_len=457 minimized_len=272
hex: 00ff
replay: CLADEFS_FUZZ_REPLAY_HEX=00ff bazel test //...


thread 'fuzz_dns_query' (20997) panicked at crates/fuzz_engine/src/engine.rs:430:5:
fuzz target `machine_net_dns_query` crashed on 272 bytes (hex: 00ff): assertion
FAILED
test fuzz_guest_frames ... ok

failures:
    fuzz_dns_query
================================================================================
"""
PANIC_OUTPUT = """\
==================== Test output for //crates/cladefsd:cladefsd_fuzz_test:
test fuzz_wire ...
""" + "".join(f"""\
thread 'fuzz_wire' (3) panicked at crates/cladefsd/tests/fuzz.rs:{n}:5:
assertion failed: stats.covered_edges > 0
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
""" for n in (9, 9, 10, 11, 12)) + """\
FAILED
================================================================================
"""
STATUSES = """\
//crates/formats:formats_fuzz_test                                       PASSED in 30.1s
//crates/machine_net:machine_net_fuzz_test                               FAILED in 43.8s
//crates/cladefsd:cladefsd_fuzz_test                                     FAILED in 120.1s
//crates/virtio_extent:virtio_extent_fuzz_test                          NO STATUS
"""


class DigestTest(unittest.TestCase):
    def test_hunt_summary_keeps_statistics_with_or_without_libtest_prefix(self):
        # Run the workflow's summary block on a short --nocapture log (board 17994).
        workflow = (script.SCRIPTS.parent / ".github/workflows/hunt.yml").read_text()
        start = workflow.index('echo "### Coverage-guided fuzzing')
        end = workflow.index('} >> "$GITHUB_STEP_SUMMARY"', start)
        checkpoint = "fuzz[bucket_cell_checkpoint]: mode=sancov+cmplog execs=123"
        wire = "fuzz[wire]: mode=sancov execs=456"
        with tempfile.TemporaryDirectory() as tmp:
            hunt = Path(tmp) / "hunt"
            hunt.mkdir()
            (Path(tmp) / "fuzz-corpus").mkdir()
            (hunt / "fuzz.log").write_text(
                f"running 2 tests\ntest fuzz_checkpoint ... {checkpoint}\nok\n"
                f"fuzz[wire]: replaying 8 bytes from CLADEFS_FUZZ_REPLAY_*\n{wire}\nok\n")
            (hunt / "fuzz-digest.txt").write_text("nothing failed\n")
            summary = subprocess.run(["bash", "-ec", workflow[start:end]], cwd=tmp,
                                     check=True, capture_output=True, text=True).stdout
        self.assertEqual([line for line in summary.splitlines() if "fuzz[" in line], [
            checkpoint, wire,
        ])

    def test_names_failed_targets_and_their_crashes(self):
        log = "[2,036 / 2,060] Testing...\n" + PASSED_OUTPUT + CRASH_OUTPUT + PANIC_OUTPUT + STATUSES
        self.assertEqual(fuzz_digest.digest(log), [
            "FAILED: //crates/machine_net:machine_net_fuzz_test",
            "  crash in `machine_net_dns_query`:",
            "    panic: assertion `left == right` failed",
            "      left: None",
            '     right: Some("l---l")',
            "    original_len=457 minimized_len=272",
            "    replay: CLADEFS_FUZZ_REPLAY_HEX=00ff bazel test //...",
            "FAILED: //crates/cladefsd:cladefsd_fuzz_test",
            "  panic in fuzz_wire at crates/cladefsd/tests/fuzz.rs:9:5:",
            "    assertion failed: stats.covered_edges > 0",
            "  panic in fuzz_wire at crates/cladefsd/tests/fuzz.rs:10:5:",
            "    assertion failed: stats.covered_edges > 0",
            "  panic in fuzz_wire at crates/cladefsd/tests/fuzz.rs:11:5:",
            "    assertion failed: stats.covered_edges > 0",
            "NO STATUS: //crates/virtio_extent:virtio_extent_fuzz_test",
        ])

    def test_runner_errors_before_any_test_starts(self):
        target = "//crates/cladefs:madsim_fuzz_test"
        for error in ("error: Option 'nocapture' given more than once",
                      "error: Unrecognized option: 'bad-option'"):
            log = (f"==================== Test output for {target}:\n{error}\n"
                   f"====================\n{target}   FAILED in 0.3s\n")
            self.assertEqual(fuzz_digest.digest(log), [f"FAILED: {target}", f"  {error}"])

    def test_a_passing_run_says_nothing(self):
        self.assertEqual(fuzz_digest.digest(PASSED_OUTPUT + STATUSES.splitlines()[0]), [])

    def test_a_failed_build_says_why(self):
        log = "INFO: Analyzed 18 targets\nERROR: crates/x/BUILD.bazel:3:1: Compiling x failed\n"
        self.assertEqual(fuzz_digest.digest(log),
                         ["ERROR: crates/x/BUILD.bazel:3:1: Compiling x failed"])
        self.assertEqual(fuzz_digest.digest("INFO: nothing\n"), ["no test ran"])


if __name__ == "__main__":
    unittest.main()
