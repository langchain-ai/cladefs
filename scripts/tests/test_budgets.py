# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Tests of scripts/budgets.py (TASK-330.2): each extent daemon of a run held to its budgets, its
anonymous memory, its uploads' and its disk's writes, from its stats file."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import script

budgets = script.load("budgets")

MIB = 1 << 20


def stats(*, over=0, held=100 * MIB, io_written=300 * MIB, uploaded=0, cache="cache: none",
          kinds=""):
    """A daemon's stats file's lines, of a run whose guests wrote 100 MiB."""
    return "\n".join([
        f"object-store: get=1 create=2 up-segments={uploaded} up-extents=0 down=0 failed-create=0",
        "daemon: fetched-bytes=4096 written_raw_bytes=104857600 written_copied_bytes=0 "
        "written_framed_bytes=52428800 written_own_bytes=0 written_log_bytes=4096 "
        f"{kinds}written_writes=400 stats_written_bytes=8192 io_write_bytes={io_written} "
        "io_cancelled_write_bytes=0",
        "requests: write=400 write-ns=1000 commit=10 commit-ns=1000",
        f"uploads: held=0 max-held={held} budget={512 * MIB}",
        cache,
        f"process: cpu-ns=2000000000 anon={200 * MIB} max-anon={300 * MIB} shmem=0 max-shmem=0 "
        f"anon-budget={1200 * MIB} over-budget={over} max-over-budget={over * MIB}",
    ]) + "\n"


class Budgets(unittest.TestCase):
    def setUp(self):
        self.results = Path(tempfile.mkdtemp())

    def run_budgets(self, *args):
        said = io.StringIO()
        with contextlib.redirect_stderr(said):
            status = budgets.main([*map(str, args), str(self.results)])
        return status, said.getvalue(), json.loads((self.results / "budgets.json").read_text())

    def test_daemons_within_their_budgets_pass(self):
        """A daemon whose memory, uploads and disk are within their budgets passes, and what it
        wrote for each guest byte is said."""
        (self.results / "cladefsd-stats.txt").write_text(stats(io_written=151 * MIB))
        (self.results / "cladefsd.log").write_text("x" * 1000)
        status, said, report = self.run_budgets()
        self.assertEqual(status, 0, said)
        self.assertEqual([check["budget"] for check in report[0]["checks"]],
                         ["memory", "uploads", "disk"])
        self.assertIn("cladefsd-stats.txt: written for each guest byte: raw 1.0 copied 0.0 "
                      "framed 0.5 own 0.0 log 0.0 io 1.51", said)
        self.assertEqual(report[0]["figures"]["cpu_ns_per_request"], 2000000000 // 410)

    def test_a_sample_past_the_memory_budget_fails(self):
        """TASK-317's growth: a sample past the daemon's anonymous memory budget fails the run."""
        (self.results / "cladefsd-stats.txt").write_text(stats(over=3, io_written=151 * MIB))
        status, said, _ = self.run_budgets()
        self.assertEqual(status, 1)
        self.assertIn("cladefsd-stats.txt: memory: PAST ITS BUDGET: anonymous memory 300.0 MiB at "
                      "most, budget 1200.0 MiB; 3 samples past it, by 3.0 MiB at most", said)

    def test_uploads_past_their_budget_fail(self):
        (self.results / "cladefsd-stats.txt").write_text(stats(held=600 * MIB, io_written=0))
        status, said, _ = self.run_budgets()
        self.assertEqual(status, 1)
        self.assertIn("uploads: PAST ITS BUDGET: uploads held 600.0 MiB at most", said)

    def test_writes_the_daemon_does_not_count_fail(self):
        """A daemon whose kernel wrote more than it says it did, its log, stats file, cache and
        pages allowed, wrote something twice, uncounted: its bucket's objects allowed too, those
        uploaded and its upload memory's worth in flight, unless its bucket is in memory."""
        case = self.results / "fxfs-guest-x"
        case.mkdir()
        (case / "cladefsd-stats.txt").write_text(stats(io_written=800 * MIB, uploaded=150 * MIB))
        status, said, _ = self.run_budgets()
        self.assertEqual(status, 0, said)
        self.assertIn("bucket 662.0 MiB", said)
        status, said, _ = self.run_budgets("--bucket-in-memory", case / "cladefsd-stats.txt")
        self.assertEqual(status, 1)
        self.assertIn("fxfs-guest-x/cladefsd-stats.txt: disk: PAST ITS BUDGET: the kernel wrote "
                      "800.0 MiB for it, it says 151.6 MiB at most: cells 150.0 MiB, pages 1.6 "
                      "MiB, stats 0.0 MiB, log 0.0 MiB, bucket 0.0 MiB, cache 0.0 MiB", said)

    def test_what_its_part_cache_wrote_is_allowed_and_nothing_more(self):
        """Board 17485: since board 17308 the part cache keeps every uploaded object, seeded from
        memory, a second write of each byte the daemon uploads, which it allowed only the bytes
        fetches read (`fetched-bytes`): 760-860 MiB past the budget on the nightly's hostile fsx
        case. The cache's own count of what it wrote (`cache:`'s `written`) is allowed; a cache
        that wrote without saying so is past it."""
        stats_file = self.results / "cladefsd-stats.txt"
        cached = 300 * MIB
        stats_file.write_text(stats(
            io_written=151 * MIB + cached,
            cache=f"cache: bytes={cached} capacity={4096 * MIB} written={cached}"))
        status, said, _ = self.run_budgets("--bucket-in-memory", stats_file)
        self.assertEqual(status, 0, said)
        self.assertIn("cache 300.0 MiB", said)
        stats_file.write_text(stats(
            io_written=151 * MIB + cached,
            cache=f"cache: bytes={cached} capacity={4096 * MIB} written=0"))
        status, said, _ = self.run_budgets("--bucket-in-memory", stats_file)
        self.assertEqual(status, 1, said)
        self.assertIn("disk: PAST ITS BUDGET", said)

    def test_every_kind_of_write_the_daemon_reports_is_allowed(self):
        """Board 17485: the kinds were a list here, which left out `relocated` (doc-27) when the
        daemon began to report it: whatever `written_KIND_bytes` it reports is its cells'."""
        stats_file = self.results / "cladefsd-stats.txt"
        stats_file.write_text(stats(io_written=201 * MIB,
                                    kinds=f"written_relocated_bytes={50 * MIB} "))
        status, said, report = self.run_budgets("--bucket-in-memory", stats_file)
        self.assertEqual(status, 0, said)
        self.assertIn("cells 200.0 MiB", said)
        self.assertEqual(report[0]["figures"]["written"]["relocated"], 50 * MIB)

    def test_an_idle_daemon_passes_with_its_stats_files_last_write(self):
        """Board 14557: a run's daemon that served nothing rewrote its stats file 27 times, a page
        each, which the kernel counted, 110,592 bytes; the file said 26 of them, as it was written
        before its own write was counted, and the run failed."""
        lines = [
            "daemon: fetched-bytes=0 written_raw_bytes=0 written_copied_bytes=0 "
            "written_framed_bytes=0 written_own_bytes=0 written_log_bytes=0 written_writes=0 "
            "stats_written_bytes=106496 io_write_bytes=110592 io_cancelled_write_bytes=0",
            f"uploads: held=0 max-held=0 budget={512 * MIB}",
            f"process: cpu-ns=54590000 anon=14315520 max-anon=14315520 shmem=0 max-shmem=0 "
            "anon-budget=817889280 over-budget=0 max-over-budget=0",
        ]
        (self.results / "cladefsd-stats.txt").write_text("\n".join(lines) + "\n")
        (self.results / "cladefsd.log").write_text("x" * 1396)
        status, said, _ = self.run_budgets("--bucket-in-memory",
                                           self.results / "cladefsd-stats.txt")
        self.assertEqual(status, 0, said)
        self.assertIn("cladefsd-stats.txt: disk: ok: the kernel wrote 0.1 MiB for it, it says "
                      "0.1 MiB at most: cells 0.0 MiB, pages 0.0 MiB, stats 0.1 MiB, log 0.0 MiB, "
                      "bucket 0.0 MiB, cache 0.0 MiB", said)


if __name__ == "__main__":
    unittest.main()
