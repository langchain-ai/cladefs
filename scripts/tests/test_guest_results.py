# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Tests of scripts/guest_results.py, the guest tests' results as data (TASK-160.31): a run's
summary as its repeats end, and what it says of them."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import script

guest_results = script.load("guest_results")

# The knobs a run is given, and what says where it writes, which aren't knobs.
GIVEN = {
    "CLADEFS_E2E_REPEATS": "3",
    "CLADEFS_GUEST_CMDLINE": "cladefs.dax_delay_us=200",
    "CLADEFS_GUEST_KERNEL_BUILD": "release",
    "PJDFSTEST_COMMIT": "85a8aea",
    "CLADEFS_GUEST_KERNEL": "/var/lib/fxdax-test/guest-kernel-release/out/x86_64/vmlinux",
    "CLADEFS_E2E_RESULTS": "/home/x/run-1/results/e2e",
    "HOME": "/home/x",
}
KNOBS = {
    "CLADEFS_E2E_REPEATS": "3",
    "CLADEFS_GUEST_CMDLINE": "cladefs.dax_delay_us=200",
    "CLADEFS_GUEST_KERNEL_BUILD": "release",
    "PJDFSTEST_COMMIT": "85a8aea",
}


# A VM's kernel's first report, as the runner records it (`runner test --outcome`).
KASAN = {"console": "console.txt",
         "title": "BUG: KASAN: slab-use-after-free in cladefs_dax_seal+0x1/0x2",
         "report": "[ 5.1] BUG: KASAN: slab-use-after-free in cladefs_dax_seal+0x1/0x2\n"
                   "[ 5.1] Read of size 8 at addr ffff888004a1e2c8 by task kworker/0:1/7\n"}


def outcome(case, repeat, outcome_, failed_checks=(), reason=None, kernel_reports=()):
    """A repeat's outcome, as the runner writes it (`runner test --outcome`)."""
    return {"case": case, "repeat": repeat, "repeats": 3, "outcome": outcome_, "reason": reason,
            "failed_checks": list(failed_checks), "kernel_reports": list(kernel_reports),
            "took_secs": 1.5, "limit_secs": 15, "commit": "abc123",
            "replay": f"CLADEFS_E2E_TEST={case} scripts/test-host.sh", "knobs": KNOBS}


class GuestResults(unittest.TestCase):
    def setUp(self):
        self.results = Path(tempfile.mkdtemp()) / "e2e"
        # The run's environment alone, none of this one's CLADEFS_* (CLADEFS_TEST_PARTS, as CI's).
        self.environment = mock.patch.dict(
            os.environ, {**GIVEN, "CLADEFS_BUILD_COMMIT": "abc123", "PATH": os.environ["PATH"]},
            clear=True)
        self.environment.start()
        self.addCleanup(self.environment.stop)

    def ended(self, case, *repeats):
        """`case`'s repeats, each ended as test-e2e.sh ends one."""
        (self.results / case).mkdir(exist_ok=True)
        for each in repeats:
            path = self.results / case / f"repeat-{each['repeat']}.json"
            path.write_text(json.dumps(each))
            guest_results.ended(self.results, case)

    def test_the_knobs_are_how_a_run_runs(self):
        self.assertEqual(guest_results.knobs({**GIVEN, "CLADEFS_BUILD_COMMIT": "abc123"}),
                         {**KNOBS, "CLADEFS_BUILD_COMMIT": "abc123"})
        # A kernel named, not built, is one.
        given = {name: value for name, value in GIVEN.items() if name != "CLADEFS_GUEST_KERNEL_BUILD"}
        self.assertEqual(guest_results.knobs(given)["CLADEFS_GUEST_KERNEL"], GIVEN["CLADEFS_GUEST_KERNEL"])

    def test_a_summary_of_each_case_as_its_repeats_end(self):
        cases = ["fxfs-guest-dax", "fxfs-guest-checks-dax", "fxfs-guest-crash-dax", "extent-guest"]
        guest_results.start(self.results, 3, cases)
        self.assertEqual(json.loads((self.results / "run.json").read_text()),
                         {"commit": "abc123", "knobs": {**KNOBS, "CLADEFS_BUILD_COMMIT": "abc123"},
                          "repeats": 3, "cases": cases})
        self.assertEqual([each["outcome"] for each in guest_results.load(self.results)["cases"]],
                         ["unrun"] * 4)
        self.ended("fxfs-guest-dax", *(outcome("fxfs-guest-dax", k, "pass") for k in [1, 2, 3]))
        self.ended("fxfs-guest-checks-dax", outcome("fxfs-guest-checks-dax", 1, "pass"),
                   outcome("fxfs-guest-checks-dax", 2, "fail", ["sparse", "acls"], "seed 7: …",
                           [KASAN]))
        self.ended("fxfs-guest-crash-dax", outcome("fxfs-guest-crash-dax", 1, "pass"))
        summary = guest_results.load(self.results)
        self.assertEqual((summary["status"], summary["failed"]), (None, ["fxfs-guest-checks-dax"]))
        self.assertEqual(summary["cases"][1], {
            "case": "fxfs-guest-checks-dax", "outcome": "fail", "repeat": 2, "repeats_passed": 1,
            "failed_checks": ["sparse", "acls"], "reason": "seed 7: …",
            "replay": "CLADEFS_E2E_TEST=fxfs-guest-checks-dax scripts/test-host.sh",
            "kernel_reports": [KASAN], "daemons": []})
        self.assertEqual(guest_results.report(summary), [
            "fxfs-guest-dax: passed 3 repeats",
            "fxfs-guest-checks-dax: failed in repeat 2 of 3, checks sparse, acls",
            "  replay: CLADEFS_E2E_TEST=fxfs-guest-checks-dax scripts/test-host.sh",
            "  console.txt: BUG: KASAN: slab-use-after-free in cladefs_dax_seal+0x1/0x2",
            "fxfs-guest-crash-dax: stopped after repeat 1 of 3, which passed",
            "extent-guest: not run",
            "the run did not finish",
        ])
        guest_results.finish(self.results, 1)
        self.assertEqual(guest_results.load(self.results)["status"], 1)
        with mock.patch("sys.stdout"):
            self.assertEqual(guest_results.main(["report", str(self.results)]), 1)

    def test_a_job_summary_names_each_kernel_report(self):
        """Board 17469: a KASAN kernel's run names what its kernels reported, each the first
        report of a VM's console in a case that failed, in its job's summary."""
        guest_results.start(self.results, 1, ["dax-disk", "dax-disk-resize"])
        self.ended("dax-disk", outcome("dax-disk", 1, "pass"))
        self.assertEqual(guest_results.kernel_reports(guest_results.load(self.results)),
                         ["### Kernel reports: 0", "", "No kernel complained."])
        self.ended("dax-disk-resize",
                   outcome("dax-disk-resize", 1, "fail", reason="a kernel complained",
                           kernel_reports=[KASAN]))
        # A runner's before titles names a report by its first line.
        self.assertEqual(guest_results.title({"console": "console.txt", "report": "[ 1.0] a\nb\n"}),
                         "[ 1.0] a")
        self.assertEqual(guest_results.kernel_reports(guest_results.load(self.results)), [
            "### Kernel reports: 1",
            "",
            "- dax-disk-resize, console.txt: "
            "`BUG: KASAN: slab-use-after-free in cladefs_dax_seal+0x1/0x2`",
            "",
            "<details><summary>dax-disk-resize, console.txt</summary>",
            "",
            "```",
            "[ 5.1] BUG: KASAN: slab-use-after-free in cladefs_dax_seal+0x1/0x2\n"
            "[ 5.1] Read of size 8 at addr ffff888004a1e2c8 by task kworker/0:1/7",
            "```",
            "</details>",
        ])

    def test_each_daemon_says_what_it_downloaded_against_what_it_read(self):
        """TASK-165.12: each extent daemon's last counts (its stats file, CLADEFSD_STATS, the
        run's and each case's own, `NAME-stats.txt`): the bytes it downloaded from its bucket
        against those its page-ins read of the bucket's data, through its part cache, and of its
        cell's. A case's daemon with no part cache downloaded the same parts four times over (GCE
        r741: 2.3 GB)."""
        guest_results.start(self.results, 1, ["fxfs-guest-pgbench-dax-forked"])
        logs = self.results / "fxfs-guest-pgbench-dax-forked" / "fxfs-guest-pgbench-dax-forked"
        logs.mkdir(parents=True)
        (logs / "cladefsd-stats.txt").write_text(
            "object-store: get=541 get-range=16 head=0 down=1000\n"
            "daemon: maps=1 page-ins=9 page-in-bytes=2000 fetched-bytes=3000 reads=1\n"
            "object-store: get=541 get-range=16 head=0 down=774037\n"
            "daemon: maps=2 page-ins=123904 page-in-bytes=202076160 fetched-bytes=4728643584 "
            "reads=5523 read-bytes=226099200\n"
            "requests: open=2\n")
        (logs / "samples.txt").write_text("t=2 pending_upload_bytes=0\n")
        (self.results / "cladefsd-stats.txt").write_text(
            "object-store: get=3 down=2500000000\ndaemon: page-in-bytes=0 fetched-bytes=500000000\n")
        self.ended("fxfs-guest-pgbench-dax-forked",
                   outcome("fxfs-guest-pgbench-dax-forked", 1, "pass"))
        guest_results.finish(self.results, 0)
        summary = guest_results.load(self.results)
        self.assertEqual(summary["cases"][0]["daemons"], [
            {"daemon": "cladefsd", "downloaded": 774037, "bucket_read": 4728643584,
             "store_read": 202076160}])
        self.assertEqual(summary["daemon"], {"daemon": "cladefsd", "downloaded": 2500000000,
                                             "bucket_read": 500000000, "store_read": 0})
        self.assertEqual(guest_results.report(summary), [
            "fxfs-guest-pgbench-dax-forked: passed",
            "  cladefsd: downloaded 774.0 kB for 4.7 GB read of its bucket's, 202.1 MB of its "
            "cell's",
            "the run's cladefsd: downloaded 2.5 GB for 500.0 MB read of its bucket's, 0 B of its "
            "cell's",
            "the run ended with 0",
        ])

    def test_a_run_never_started_has_no_summary(self):
        self.assertIsNone(guest_results.load(self.results))
        with mock.patch("sys.stdout"):
            self.assertEqual(guest_results.main(["report", str(self.results)]), 1)
            self.assertEqual(guest_results.main(["kernel-reports", str(self.results)]), 1)


if __name__ == "__main__":
    unittest.main()
