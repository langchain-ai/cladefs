# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Tests for scripts/profiles.py and live validation of the repo's profiles/ store."""

import copy
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

from script import SCRIPTS

ROOT = SCRIPTS.parent

spec = importlib.util.spec_from_file_location("profiles_mod", SCRIPTS / "profiles.py")
profiles = importlib.util.module_from_spec(spec)
spec.loader.exec_module(profiles)


def sample_record(run_id="2026-12-08-sample", baseline_id=None, p50=100.0, ops=10000.0):
    return {
        "schema_version": profiles.CURRENT_SCHEMA_VERSION,
        "id": run_id,
        "recorded_at": "2026-12-08T20:00:00Z",
        "kind": "benchmark",
        "title": "Sample benchmark run",
        "tags": ["wal", "fsync"],
        "source": {
            "commit": "ea30c6d4e31234567890",
            "branch": "main",
            "dirty": False,
            "pr": 28,
            "board_task": 16921,
            "baseline_id": baseline_id,
        },
        "environment": {
            "host": "vultr-cdg-c174",
            "arch": "amd64",
            "os": "linux",
            "kernel": "6.18.62+",
            "cpu_model": "AMD EPYC",
            "cpus": 32,
            "filesystem": "xfs (/dev/vext0)",
            "isolated_bench": False,
            "build_config": "bazel --config=release",
        },
        "command": "bazel-out/k8-opt/bin/crates/cladefs_examples/wal-bench",
        "cases": [
            {
                "suite": "wal-bench",
                "name": "single-cell-4k",
                "parameters": {"extent_bytes": 4096, "ops": 500},
                "metrics": [
                    {
                        "name": "latency_p50",
                        "value": p50,
                        "unit": "us",
                        "direction": "lower_is_better",
                    },
                    {
                        "name": "throughput",
                        "value": ops,
                        "unit": "ops/s",
                        "direction": "higher_is_better",
                    },
                ],
                "breakdown": [
                    {"phase": "local_commit", "mean_us": 5.0, "share_pct": 5.0},
                    {"phase": "wal_sync", "mean_us": 95.0, "share_pct": 95.0},
                ],
            }
        ],
        "notes": "Synthetic sample.",
    }


class ProfilesTest(unittest.TestCase):
    def test_repo_profiles_store_is_valid(self):
        errors, _ = profiles.validate_store(ROOT / "profiles")
        self.assertEqual(errors, [], f"Repo profiles/ store has validation errors: {errors}")

    def test_validate_rejects_old_schema_version_and_unknown_fields(self):
        rec = sample_record()
        self.assertEqual(profiles.validate_record(rec, expected_id=rec["id"]), [])

        stale = copy.deepcopy(rec)
        stale["schema_version"] = profiles.CURRENT_SCHEMA_VERSION - 1
        errs = profiles.validate_record(stale, expected_id=stale["id"])
        self.assertTrue(any("schema_version" in e for e in errs), errs)

        extra = copy.deepcopy(rec)
        extra["unexpected_top_field"] = 123
        errs = profiles.validate_record(extra, expected_id=extra["id"])
        self.assertTrue(any("unknown field" in e for e in errs), errs)

        bad_unit = copy.deepcopy(rec)
        bad_unit["cases"][0]["metrics"][0]["unit"] = "furlongs"
        errs = profiles.validate_record(bad_unit, expected_id=bad_unit["id"])
        self.assertTrue(any("unit" in e for e in errs), errs)

        mismatch = profiles.validate_record(rec, expected_id="different-filename")
        self.assertTrue(any("filename stem" in e for e in mismatch), mismatch)

    def test_validate_store_checks_baseline_links_and_schema_const(self):
        with tempfile.TemporaryDirectory() as tmp:
            pdir = Path(tmp)
            (pdir / "runs").mkdir()
            schema = json.loads((ROOT / "profiles" / "schema.json").read_text(encoding="utf-8"))
            (pdir / "schema.json").write_text(json.dumps(schema), encoding="utf-8")

            base = sample_record("base-run")
            cand = sample_record("cand-run", baseline_id="missing-run")
            (pdir / "runs" / "base-run.json").write_text(json.dumps(base), encoding="utf-8")
            (pdir / "runs" / "cand-run.json").write_text(json.dumps(cand), encoding="utf-8")

            errs, _ = profiles.validate_store(pdir)
            self.assertTrue(any("missing-run" in e for e in errs), errs)

            cand["source"]["baseline_id"] = "base-run"
            (pdir / "runs" / "cand-run.json").write_text(json.dumps(cand), encoding="utf-8")
            errs, recs = profiles.validate_store(pdir)
            self.assertEqual(errs, [])
            self.assertEqual(sorted(recs.keys()), ["base-run", "cand-run"])

    def test_samples_are_finite_and_hold_their_value(self):
        rec = sample_record()
        metric = rec["cases"][0]["metrics"][0]
        metric["samples"] = [90.0, 100.0, 130.0]
        self.assertEqual(profiles.validate_record(rec, expected_id=rec["id"]), [])
        for samples, value, says in (
            ([], 100.0, "samples"),
            ([100.0, float("nan")], 100.0, "samples"),
            ([100.0, True], 100.0, "samples"),
            ("100", 100.0, "samples"),
            ([90.0, 99.0], 100.0, "outside its samples"),
        ):
            bad = copy.deepcopy(rec)
            bad["cases"][0]["metrics"][0].update(samples=samples, value=value)
            errs = profiles.validate_record(bad, expected_id=bad["id"])
            self.assertTrue(any(says in e for e in errs), (samples, errs))

    def test_compare_shows_each_sides_spread(self):
        left = sample_record("base", p50=100.0)
        right = sample_record("cand", p50=100.0)
        left["cases"][0]["metrics"][0]["samples"] = [95.0, 100.0, 105.0]
        rows = {r["metric"]: r for r in profiles.compare_runs(left, right)["rows"]}
        self.assertAlmostEqual(rows["latency_p50"]["left_spread_pct"], 10.0)
        self.assertIsNone(rows["latency_p50"]["right_spread_pct"])
        self.assertIsNone(rows["throughput"]["left_spread_pct"])
        md = profiles.format_comparison_md(profiles.compare_runs(left, right))
        self.assertIn("Spread (base / cand)", md)
        self.assertIn("10.0% / –", md)

    def test_compare_computes_direction_aware_speedup_and_env_warnings(self):
        left = sample_record("base", p50=100.0, ops=10000.0)
        right = sample_record("opt", p50=50.0, ops=20000.0)
        right["environment"]["host"] = "other-host"

        cmp = profiles.compare_runs(left, right)
        self.assertEqual(len(cmp["warnings"]), 1)
        self.assertIn("environment.host", cmp["warnings"][0])
        by_metric = {r["metric"]: r for r in cmp["rows"]}
        self.assertAlmostEqual(by_metric["latency_p50"]["speedup"], 2.0)
        self.assertAlmostEqual(by_metric["latency_p50"]["delta_pct"], -50.0)
        self.assertAlmostEqual(by_metric["throughput"]["speedup"], 2.0)
        self.assertAlmostEqual(by_metric["throughput"]["delta_pct"], 100.0)


if __name__ == "__main__":
    unittest.main()
