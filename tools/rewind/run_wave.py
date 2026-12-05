#!/usr/bin/env python3
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
"""Unattended multi-suite RewindVM exploration wave runner.

Invokes `tools/rewind/tier9_guided_explore.py` as a subprocess across a
configurable suite matrix, cleans up temporary clusters from passing runs
(while always preserving failing cluster IDs and emitting exact reproduction
commands), and writes an aggregated Markdown + JSON wave report.

Examples:
  # Preview planned commands without launching VMs:
  python3 tools/rewind/run_wave.py --dry-run

  # Run the default wave locally on Apple Silicon HVF (3-VM colocated mode):
  python3 tools/rewind/run_wave.py --colocate-driver --time-budget-per-suite 90 --jobs 4

  # Run a custom subset of suites and diff against a previous wave summary:
  python3 tools/rewind/run_wave.py \
      --suites full_chaos,uffd_commit_vq,pressure_reclaim_gc \
      --baseline-json target/rewind-artifacts/waves/prev/wave-summary.json \
      --json-out target/rewind-artifacts/wave-latest.json
"""

from __future__ import annotations

import argparse
import ast
import datetime as dt
import json
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
TIER9_SCRIPT = REPO_ROOT / "tools" / "rewind" / "tier9_guided_explore.py"
DEFAULT_REWIND_WORKTREE = Path(
    "/Users/ramon/.t3/worktrees/rewindvm/t3-20624bcf-e9d25a5933b75efa"
)

# Directories scanned for daemon/core `bucket_cell::buggify::probe(...)` sites.
DAEMON_PROBE_DIRS: tuple[Path, ...] = (
    REPO_ROOT / "crates" / "cladefsd" / "src",
    REPO_ROOT / "crates" / "local_cell" / "src",
    REPO_ROOT / "crates" / "bucket_cell" / "src",
    REPO_ROOT / "crates" / "cladefs_core" / "src",
    REPO_ROOT / "crates" / "cladefs_fs" / "src",
)


@dataclass(frozen=True)
class SuiteSpec:
    name: str
    extra_args: tuple[str, ...] = ()
    optional: bool = False


# Core multi-suite wave matrix. Suites marked `optional=True` (or any suite not
# yet registered in `tier9_guided_explore.py`'s `--suite` choices) are skipped
# cleanly when absent and picked up automatically once added.
DEFAULT_SUITE_SPECS: tuple[SuiteSpec, ...] = (
    SuiteSpec("full_chaos"),
    SuiteSpec("multi_vm_density", ("--fast-wal", "--pressure")),
    SuiteSpec("pressure_reclaim_gc"),
    SuiteSpec("uffd_commit_vq"),
    SuiteSpec("fdisk_migration", optional=True),
    SuiteSpec("cas_chaos", optional=True),
)

SUITE_PRESET_ARGS: dict[str, tuple[str, ...]] = {
    spec.name: spec.extra_args for spec in DEFAULT_SUITE_SPECS if spec.extra_args
}


@dataclass
class SuiteRunResult:
    suite: str
    extra_args: list[str]
    command: list[str]
    report_path: str
    status: str  # "passed" | "failed" | "error" | "dry_run"
    returncode: int
    wall_s: float
    total_branches: int = 0
    passed: int = 0
    failed: int = 0
    real_failures_count: int = 0
    timeout_failures_count: int = 0
    branches_per_sec: float = 0.0
    max_depth: int = 0
    elapsed_ms: int = 0
    features: int = 0
    syscall_features: int = 0
    syscalls_dropped: int = 0
    corpus_size: int = 0
    probes_hit: list[str] = field(default_factory=list)
    probe_counts: dict[str, int] = field(default_factory=dict)
    max_probes: dict[str, Any] = field(default_factory=dict)
    recorded_run_id: str | None = None
    first_failure: Any = None
    real_failures: list[Any] = field(default_factory=list)
    preserved_clusters: list[str] = field(default_factory=list)
    cleaned_clusters: list[str] = field(default_factory=list)
    repro_commands: list[str] = field(default_factory=list)
    error_message: str | None = None


def resolve_rewind_repo(override: str | None = None) -> Path:
    if override:
        return Path(override).expanduser()
    env_repo = os.environ.get("REWIND_REPO")
    if env_repo:
        return Path(env_repo).expanduser()
    for candidate in (DEFAULT_REWIND_WORKTREE, Path.home() / "rewindvm"):
        if candidate.exists():
            return candidate
    return Path.home() / "rewindvm"


def select_rewind_bin(override: str | None, rewind_repo: Path) -> Path:
    if override:
        return Path(override).expanduser()
    env_bin = os.environ.get("REWIND_BIN")
    if env_bin:
        return Path(env_bin).expanduser()
    for cand in (
        rewind_repo / "target" / "release" / "rewind",
        rewind_repo / "target" / "debug" / "rewind",
    ):
        if cand.exists():
            return cand
    which_bin = shutil.which("rewind")
    if which_bin:
        return Path(which_bin)
    return rewind_repo / "target" / "release" / "rewind"


def detect_supported_suites(tier9_path: Path = TIER9_SCRIPT) -> list[str]:
    """Introspect `--suite` choices from `tier9_guided_explore.py` without importing it."""
    source = tier9_path.read_text(encoding="utf-8")
    try:
        tree = ast.parse(source, filename=str(tier9_path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            if not (
                isinstance(node.func, ast.Attribute) and node.func.attr == "add_argument"
            ):
                continue
            has_suite_flag = any(
                isinstance(arg, ast.Constant) and arg.value == "--suite"
                for arg in node.args
            )
            if not has_suite_flag:
                continue
            for kw in node.keywords:
                if kw.arg == "choices" and isinstance(kw.value, (ast.List, ast.Tuple)):
                    choices = [
                        elt.value
                        for elt in kw.value.elts
                        if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
                    ]
                    if choices:
                        return choices
    except SyntaxError:
        pass

    match = re.search(
        r'"--suite"\s*,\s*choices\s*=\s*\[(.*?)\]', source, flags=re.DOTALL
    )
    if not match:
        return []
    return re.findall(r'"([a-zA-Z0-9_-]+)"', match.group(1))


def scan_daemon_probes(dirs: tuple[Path, ...] = DAEMON_PROBE_DIRS) -> list[str]:
    """Scan cladefs daemon/core Rust sources for named `buggify::probe(...)` calls."""
    simple_re = re.compile(r'buggify::probe\(\s*"([a-zA-Z0-9_.-]+)"\s*\)')
    cond_re = re.compile(
        r'buggify::probe\(\s*if\b[^{]*\{\s*"([a-zA-Z0-9_.-]+)"\s*\}\s*else\s*\{\s*"([a-zA-Z0-9_.-]+)"\s*\}\s*\)'
    )
    probes: set[str] = set()
    for base in dirs:
        if not base.exists():
            continue
        for rs_file in base.rglob("*.rs"):
            try:
                text = rs_file.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for m in simple_re.finditer(text):
                probes.add(m.group(1))
            for m in cond_re.finditer(text):
                probes.add(m.group(1))
                probes.add(m.group(2))
    return sorted(probes)


def extract_probes_from_report(report: dict[str, Any]) -> tuple[list[str], dict[str, int]]:
    """Normalize `probes` from a Tier 9 report (supports list[str] or dict[str, int])."""
    raw = report.get("probes", [])
    counts: dict[str, int] = {}
    names: set[str] = set()
    if isinstance(raw, dict):
        for k, v in raw.items():
            if isinstance(k, str):
                n = int(v) if isinstance(v, (int, float)) else 1
                if n > 0:
                    names.add(k)
                    counts[k] = n
    elif isinstance(raw, list):
        for item in raw:
            if isinstance(item, str):
                names.add(item)
                counts[item] = counts.get(item, 0) + 1
            elif isinstance(item, dict):
                name = item.get("name")
                cnt = item.get("count", item.get("hits", 1))
                if isinstance(name, str) and int(cnt) > 0:
                    names.add(name)
                    counts[name] = counts.get(name, 0) + int(cnt)
    return sorted(names), counts


def load_baseline_probes(path: Path) -> set[str]:
    """Load previously-hit probes from a prior wave-summary.json or explore report."""
    data = json.loads(path.read_text(encoding="utf-8"))
    probes: set[str] = set()
    if isinstance(data, dict):
        for key in ("unique_probes_hit", "probes"):
            val = data.get(key)
            if isinstance(val, list):
                probes.update(x for x in val if isinstance(x, str))
            elif isinstance(val, dict):
                probes.update(k for k, v in val.items() if isinstance(k, str) and v)
        agg = data.get("aggregate")
        if isinstance(agg, dict):
            val = agg.get("unique_probes_hit")
            if isinstance(val, list):
                probes.update(x for x in val if isinstance(x, str))
    return probes


def list_cluster_ids(rewind_bin: Path) -> set[str] | None:
    """Return all recorded cluster IDs via `rewind cluster ls --json`, or None on error."""
    if not rewind_bin.exists():
        return None
    try:
        proc = subprocess.run(
            [str(rewind_bin), "cluster", "ls", "--json"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    text = proc.stdout.strip()
    if not text:
        return set()
    ids: set[str] = set()
    if text.startswith("["):
        try:
            items = json.loads(text)
            for item in items:
                if isinstance(item, dict) and isinstance(item.get("id"), str):
                    ids.add(item["id"])
        except json.JSONDecodeError:
            return None
        return ids
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict) and isinstance(item.get("id"), str):
            ids.add(item["id"])
    return ids


def remove_clusters(rewind_bin: Path, cluster_ids: list[str]) -> list[str]:
    """Delete recorded cluster IDs via `rewind cluster remove`. Returns IDs removed."""
    if not cluster_ids or not rewind_bin.exists():
        return []
    try:
        proc = subprocess.run(
            [str(rewind_bin), "cluster", "remove", *cluster_ids],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    except OSError as exc:
        print(f"WARN: failed to invoke rewind cluster remove: {exc}", file=sys.stderr)
        return []
    if proc.returncode != 0:
        print(
            f"WARN: rewind cluster remove exited {proc.returncode}: {proc.stderr.strip()}",
            file=sys.stderr,
        )
        return []
    return list(cluster_ids)


def build_repro_commands(
    rewind_bin: Path,
    cluster_id: str,
    colocate_driver: bool,
) -> list[str]:
    bin_str = str(rewind_bin)
    nodes = ["driver", "host-a", "host-b"]
    if not colocate_driver:
        nodes.append("bucket")
    cmds = [f"{shlex.quote(bin_str)} cluster show {shlex.quote(cluster_id)}"]
    for node in nodes:
        cmds.append(
            f"{shlex.quote(bin_str)} log {shlex.quote(cluster_id)} --node {shlex.quote(node)}"
        )
    cmds.append(f"{shlex.quote(bin_str)} cluster net {shlex.quote(cluster_id)} --faults")
    return cmds


def build_tier9_command(
    *,
    suite: str,
    suite_extra_args: list[str],
    report_path: Path,
    args: argparse.Namespace,
    rewind_repo: Path,
    rewind_bin: Path,
) -> tuple[list[str], dict[str, str]]:
    sdk_dir = rewind_repo / "sdk" / "python"
    use_uv = shutil.which("uv") is not None and (sdk_dir / "pyproject.toml").exists()

    if use_uv:
        prefix = [
            "uv",
            "run",
            "--directory",
            str(sdk_dir),
            "python",
            "-u",
            str(TIER9_SCRIPT),
        ]
    else:
        prefix = [sys.executable, "-u", str(TIER9_SCRIPT)]

    cmd = [
        *prefix,
        "--suite",
        suite,
        "--mode",
        args.mode,
        "--time-budget-s",
        str(args.time_budget_per_suite),
        "--branches",
        str(args.branches),
        "--jobs",
        str(args.jobs),
        "--seed",
        str(args.seed),
        "--report-out",
        str(report_path),
    ]
    if args.rewind_bin:
        cmd.extend(["--rewind-bin", str(rewind_bin)])
    if args.rootfs:
        cmd.extend(["--rootfs", str(Path(args.rootfs).expanduser())])
    if args.colocate_driver:
        cmd.append("--colocate-driver")
        if "--no-fast-s3" not in (args.extra_arg or []):
            cmd.append("--fast-s3")
    if args.fail_on_timeout:
        cmd.append("--fail-on-timeout")
    if args.wall_timeout_s is not None:
        cmd.extend(["--wall-timeout-s", str(args.wall_timeout_s)])
    cmd.extend(suite_extra_args)
    if args.extra_arg:
        cmd.extend(args.extra_arg)

    env = os.environ.copy()
    env["REWIND_REPO"] = str(rewind_repo)
    if args.rewind_bin:
        env["REWIND_BIN"] = str(rewind_bin)
    py_paths = [str(sdk_dir), str(sdk_dir / "src")]
    existing_pp = env.get("PYTHONPATH")
    if existing_pp:
        py_paths.append(existing_pp)
    env["PYTHONPATH"] = os.pathsep.join(py_paths)
    return cmd, env


def resolve_suite_matrix(
    raw_suites: list[str] | None,
    supported_suites: list[str],
    use_presets: bool,
) -> tuple[list[SuiteSpec], list[str]]:
    """Resolve requested or default suites against `tier9_guided_explore.py`'s choices."""
    supported_set = set(supported_suites)
    skipped_optional: list[str] = []

    if not raw_suites:
        selected: list[SuiteSpec] = []
        for spec in DEFAULT_SUITE_SPECS:
            if not supported_set or spec.name in supported_set:
                extra = spec.extra_args if use_presets else ()
                selected.append(SuiteSpec(spec.name, extra, spec.optional))
            else:
                skipped_optional.append(spec.name)
        return selected, skipped_optional

    requested_names: list[str] = []
    for entry in raw_suites:
        for part in re.split(r"[\s,]+", entry.strip()):
            if part:
                requested_names.append(part)

    selected = []
    unknown: list[str] = []
    for name in requested_names:
        if supported_set and name not in supported_set:
            unknown.append(name)
            continue
        extra = SUITE_PRESET_ARGS.get(name, ()) if use_presets else ()
        selected.append(SuiteSpec(name, extra, optional=False))

    if unknown:
        avail = ", ".join(sorted(supported_set))
        raise ValueError(
            f"unsupported suite(s) for tier9_guided_explore.py: {', '.join(unknown)}\n"
            f"available suites: {avail}"
        )
    return selected, skipped_optional


def parse_suite_report(
    *,
    suite: str,
    extra_args: list[str],
    cmd: list[str],
    report_path: Path,
    returncode: int,
    wall_s: float,
    fail_on_timeout: bool,
) -> SuiteRunResult:
    if not report_path.exists():
        return SuiteRunResult(
            suite=suite,
            extra_args=extra_args,
            command=cmd,
            report_path=str(report_path),
            status="error",
            returncode=returncode,
            wall_s=round(wall_s, 2),
            error_message=f"tier9_guided_explore.py exited {returncode} without writing {report_path}",
        )

    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return SuiteRunResult(
            suite=suite,
            extra_args=extra_args,
            command=cmd,
            report_path=str(report_path),
            status="error",
            returncode=returncode,
            wall_s=round(wall_s, 2),
            error_message=f"failed to parse {report_path}: {exc}",
        )

    outcomes = report.get("outcomes", [])
    if not isinstance(outcomes, list):
        outcomes = []
    real_failures = [
        o
        for o in outcomes
        if isinstance(o, dict)
        and not o.get("passed", True)
        and o.get("stop") != "max_virtual_time"
    ]
    timeout_failures = [
        o
        for o in outcomes
        if isinstance(o, dict)
        and not o.get("passed", True)
        and o.get("stop") == "max_virtual_time"
    ]
    real_failures_count = report.get("real_failures_count")
    if real_failures_count is None:
        real_failures_count = len(real_failures)
    timeout_failures_count = report.get("timeout_failures_count")
    if timeout_failures_count is None:
        timeout_failures_count = len(timeout_failures)

    max_depth = report.get("max_depth")
    if max_depth is None:
        max_depth = max(
            (int(o.get("depth", 0)) for o in outcomes if isinstance(o, dict)),
            default=0,
        )

    probes_hit, probe_counts = extract_probes_from_report(report)
    recorded_run_id = report.get("recorded_run_id")
    if not isinstance(recorded_run_id, str) or not recorded_run_id:
        recorded_run_id = None

    has_failure = (
        returncode != 0
        or int(real_failures_count) > 0
        or (fail_on_timeout and int(timeout_failures_count) > 0)
    )
    status = "failed" if has_failure else "passed"

    return SuiteRunResult(
        suite=suite,
        extra_args=extra_args,
        command=cmd,
        report_path=str(report_path),
        status=status,
        returncode=returncode,
        wall_s=round(wall_s, 2),
        total_branches=int(report.get("total_branches", 0) or 0),
        passed=int(report.get("passed", 0) or 0),
        failed=int(report.get("failed", 0) or 0),
        real_failures_count=int(real_failures_count),
        timeout_failures_count=int(timeout_failures_count),
        branches_per_sec=round(float(report.get("branches_per_sec", 0.0) or 0.0), 2),
        max_depth=int(max_depth),
        elapsed_ms=int(report.get("elapsed_ms", 0) or 0),
        features=int(report.get("features", 0) or 0),
        syscall_features=int(report.get("syscall_features", 0) or 0),
        syscalls_dropped=int(report.get("syscalls_dropped", 0) or 0),
        corpus_size=int(report.get("corpus_size", 0) or 0),
        probes_hit=probes_hit,
        probe_counts=probe_counts,
        max_probes=report.get("max_probes", {}) if isinstance(report.get("max_probes"), dict) else {},
        recorded_run_id=recorded_run_id,
        first_failure=report.get("first_failure"),
        real_failures=real_failures[:10],
    )


def aggregate_wave(
    *,
    results: list[SuiteRunResult],
    skipped_optional: list[str],
    known_daemon_probes: list[str],
    baseline_probes: set[str] | None,
    total_wall_s: float,
    dry_run: bool,
) -> dict[str, Any]:
    total_branches = sum(r.total_branches for r in results)
    total_passed = sum(r.passed for r in results)
    total_failed = sum(r.failed for r in results)
    total_real_failures = sum(r.real_failures_count for r in results)
    total_timeout_failures = sum(r.timeout_failures_count for r in results)
    max_depth = max((r.max_depth for r in results), default=0)
    total_elapsed_ms = sum(r.elapsed_ms for r in results)

    aggregate_bps = (
        round(total_branches / (total_elapsed_ms / 1000.0), 2)
        if total_elapsed_ms > 0
        else (round(total_branches / total_wall_s, 2) if total_wall_s > 0 else 0.0)
    )

    unique_probes: set[str] = set()
    probe_totals: dict[str, int] = {}
    probe_suites: dict[str, list[str]] = {}
    for r in results:
        for p in r.probes_hit:
            unique_probes.add(p)
            probe_totals[p] = probe_totals.get(p, 0) + r.probe_counts.get(p, 1)
            probe_suites.setdefault(p, []).append(r.suite)

    known_set = set(known_daemon_probes)
    daemon_probes_hit = sorted(unique_probes & known_set)
    zero_hit_daemon_probes = sorted(known_set - unique_probes)
    newly_hit_probes = (
        sorted(unique_probes - baseline_probes)
        if baseline_probes is not None
        else sorted(unique_probes)
    )
    regressed_probes = (
        sorted(baseline_probes - unique_probes)
        if baseline_probes is not None
        else []
    )

    failing_suites = [r for r in results if r.status in ("failed", "error")]
    preserved_all: list[str] = []
    cleaned_all: list[str] = []
    for r in results:
        preserved_all.extend(r.preserved_clusters)
        cleaned_all.extend(r.cleaned_clusters)

    return {
        "dry_run": dry_run,
        "suites_planned": len(results),
        "suites_passed": sum(1 for r in results if r.status == "passed"),
        "suites_failed": len(failing_suites),
        "skipped_optional_suites": skipped_optional,
        "total_branches": total_branches,
        "total_passed": total_passed,
        "total_failed": total_failed,
        "total_real_failures": total_real_failures,
        "total_timeout_failures": total_timeout_failures,
        "total_elapsed_ms": total_elapsed_ms,
        "total_wall_s": round(total_wall_s, 2),
        "branches_per_sec": aggregate_bps,
        "max_depth": max_depth,
        "unique_probes_count": len(unique_probes),
        "unique_probes_hit": sorted(unique_probes),
        "daemon_probes_known_count": len(known_daemon_probes),
        "daemon_probes_hit_count": len(daemon_probes_hit),
        "daemon_probes_hit": daemon_probes_hit,
        "zero_hit_daemon_probes": zero_hit_daemon_probes,
        "baseline_provided": baseline_probes is not None,
        "newly_hit_probes": newly_hit_probes,
        "regressed_probes": regressed_probes,
        "probe_totals": dict(sorted(probe_totals.items())),
        "probe_suites": dict(sorted(probe_suites.items())),
        "preserved_clusters": sorted(set(preserved_all)),
        "cleaned_clusters": sorted(set(cleaned_all)),
        "failures": [
            {
                "suite": r.suite,
                "status": r.status,
                "returncode": r.returncode,
                "real_failures_count": r.real_failures_count,
                "timeout_failures_count": r.timeout_failures_count,
                "recorded_run_id": r.recorded_run_id,
                "preserved_clusters": r.preserved_clusters,
                "repro_commands": r.repro_commands,
                "error_message": r.error_message,
                "first_failure": r.first_failure,
            }
            for r in failing_suites
        ],
    }


def render_markdown(wave_doc: dict[str, Any]) -> str:
    meta = wave_doc["meta"]
    agg = wave_doc["aggregate"]
    suites = wave_doc["suites"]

    lines: list[str] = []
    title_suffix = " (DRY RUN)" if agg["dry_run"] else ""
    lines.append(f"# RewindVM Exploration Wave Summary{title_suffix}")
    lines.append("")
    lines.append(
        f"- **Timestamp (UTC)**: `{meta['started_utc']}`"
    )
    lines.append(
        f"- **Host**: `{meta['platform']}` | **Mode**: `{meta['mode']}` | "
        f"**Budget/suite**: `{meta['time_budget_per_suite']}s` | "
        f"**Jobs**: `{meta['jobs']}` | **Colocated driver**: `{meta['colocate_driver']}`"
    )
    lines.append(
        f"- **Totals**: `{agg['total_branches']}` branches (`{agg['branches_per_sec']:.2f}` br/s), "
        f"max depth `{agg['max_depth']}`, wall `{agg['total_wall_s']:.2f}s`, "
        f"real failures `{agg['total_real_failures']}`, timeouts `{agg['total_timeout_failures']}`"
    )
    lines.append(
        f"- **Probes**: `{agg['unique_probes_count']}` unique hit total "
        f"(`{agg['daemon_probes_hit_count']}/{agg['daemon_probes_known_count']}` daemon/core probes)"
    )
    if agg["skipped_optional_suites"]:
        lines.append(
            "- **Skipped optional suites (not in `tier9_guided_explore.py`)**: "
            + ", ".join(f"`{s}`" for s in agg["skipped_optional_suites"])
        )
    if agg["cleaned_clusters"]:
        lines.append(
            f"- **Cleaned passing clusters**: `{len(agg['cleaned_clusters'])}`"
        )
    if agg["preserved_clusters"]:
        lines.append(
            "- **Preserved clusters**: "
            + ", ".join(f"`{c}`" for c in agg["preserved_clusters"])
        )

    lines.append("")
    lines.append("## Per-Suite Results")
    lines.append("")
    lines.append(
        "| Suite | Status | Branches | Br/s | Max Depth | Real Fails | Timeouts | Probes | Wall (s) | Extra Args |"
    )
    lines.append("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |")
    for s in suites:
        extra = " ".join(s["extra_args"]) if s["extra_args"] else "-"
        lines.append(
            f"| `{s['suite']}` | `{s['status']}` | {s['total_branches']} | "
            f"{s['branches_per_sec']:.2f} | {s['max_depth']} | "
            f"{s['real_failures_count']} | {s['timeout_failures_count']} | "
            f"{len(s['probes_hit'])} | {s['wall_s']:.2f} | `{extra}` |"
        )

    lines.append("")
    lines.append("## Probe Coverage Summary")
    lines.append("")
    if agg["baseline_provided"]:
        newly = agg["newly_hit_probes"]
        lines.append(
            f"- **Newly hit vs baseline ({len(newly)})**: "
            + (", ".join(f"`{p}`" for p in newly) if newly else "_none_")
        )
        regressed = agg["regressed_probes"]
        if regressed:
            lines.append(
                f"- **Present in baseline but 0-hit now ({len(regressed)})**: "
                + ", ".join(f"`{p}`" for p in regressed)
            )
    else:
        lines.append(
            f"- **Unique probes hit ({agg['unique_probes_count']})**: "
            + (
                ", ".join(f"`{p}`" for p in agg["unique_probes_hit"])
                if agg["unique_probes_hit"]
                else "_none_"
            )
        )

    zero_hit = agg["zero_hit_daemon_probes"]
    lines.append(
        f"- **0-hit daemon/core probes ({len(zero_hit)}/{agg['daemon_probes_known_count']})**: "
        + (", ".join(f"`{p}`" for p in zero_hit) if zero_hit else "_all hit!_")
    )

    if agg["failures"]:
        lines.append("")
        lines.append("## Failures & Reproduction Commands")
        lines.append("")
        for fail in agg["failures"]:
            lines.append(
                f"### `{fail['suite']}` (`status={fail['status']}`, `rc={fail['returncode']}`, "
                f"`real_failures={fail['real_failures_count']}`, `timeouts={fail['timeout_failures_count']}`)"
            )
            if fail.get("error_message"):
                lines.append(f"- Error: `{fail['error_message']}`")
            if fail.get("recorded_run_id"):
                lines.append(f"- Recorded cluster ID: `{fail['recorded_run_id']}`")
            elif fail.get("preserved_clusters"):
                lines.append(
                    "- Preserved cluster ID(s): "
                    + ", ".join(f"`{c}`" for c in fail["preserved_clusters"])
                )
            if fail.get("repro_commands"):
                lines.append("")
                lines.append("```sh")
                lines.extend(fail["repro_commands"])
                lines.append("```")
            lines.append("")

    if agg["dry_run"]:
        lines.append("")
        lines.append("## Planned Commands")
        lines.append("")
        lines.append("```sh")
        for s in suites:
            lines.append(f"# suite: {s['suite']}")
            lines.append(" ".join(shlex.quote(tok) for tok in s["command"]))
        lines.append("```")

    lines.append("")
    return "\n".join(lines)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Unattended multi-suite RewindVM exploration wave runner.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument(
        "--suites",
        action="append",
        default=None,
        help=(
            "Comma- or space-separated list of suites to run (repeatable). "
            "Defaults to core matrix: full_chaos, multi_vm_density (--fast-wal --pressure), "
            "pressure_reclaim_gc, uffd_commit_vq, plus fdisk_migration and cas_chaos when present."
        ),
    )
    p.add_argument(
        "--no-suite-presets",
        action="store_true",
        help="Do not automatically add per-suite preset flags (e.g. --fast-wal --pressure for multi_vm_density).",
    )
    p.add_argument(
        "--time-budget-per-suite",
        type=int,
        default=90,
        help="Per-suite --time-budget-s passed to tier9_guided_explore.py (default: 90).",
    )
    p.add_argument(
        "--branches",
        type=int,
        default=500,
        help="Per-suite --branches cap passed to tier9_guided_explore.py (default: 500).",
    )
    p.add_argument(
        "--jobs",
        type=int,
        default=4,
        help="Parallel VM workers per suite (--jobs, default: 4).",
    )
    p.add_argument(
        "--rootfs",
        default=None,
        help="Path to guest EROFS rootfs image (forwarded to tier9_guided_explore.py --rootfs).",
    )
    p.add_argument(
        "--rewind-bin",
        default=None,
        help="Path to rewind CLI binary (overrides REWIND_BIN and auto-detection).",
    )
    p.add_argument(
        "--rewind-repo",
        default=None,
        help="Path to rewindvm checkout containing sdk/python (overrides REWIND_REPO).",
    )
    p.add_argument(
        "--colocate-driver",
        action="store_true",
        help="Forward --colocate-driver (3 VMs instead of 4; faster on Apple Silicon HVF).",
    )
    p.add_argument(
        "--mode",
        choices=["guided", "flat"],
        default="guided",
        help="Exploration mode forwarded to tier9_guided_explore.py (default: guided).",
    )
    p.add_argument(
        "--seed",
        type=int,
        default=1,
        help="Base RNG seed forwarded to tier9_guided_explore.py (default: 1).",
    )
    p.add_argument(
        "--wall-timeout-s",
        type=int,
        default=None,
        help="Optional per-branch --wall-timeout-s forwarded to tier9_guided_explore.py.",
    )
    p.add_argument(
        "--fail-on-timeout",
        action="store_true",
        help="Forward --fail-on-timeout (treat max_virtual_time branches as suite failures).",
    )
    p.add_argument(
        "--extra-arg",
        action="append",
        default=[],
        help="Additional raw argument forwarded to tier9_guided_explore.py (repeatable).",
    )
    p.add_argument(
        "--out-dir",
        default=None,
        help="Directory for per-suite JSON reports and wave summaries (default: target/rewind-artifacts/waves/<utc-ts>).",
    )
    p.add_argument(
        "--json-out",
        default=None,
        help="Path to write aggregated JSON wave report (default: <out-dir>/wave-summary.json).",
    )
    p.add_argument(
        "--md-out",
        default=None,
        help="Path to write aggregated Markdown wave report (default: <out-dir>/wave-summary.md).",
    )
    p.add_argument(
        "--baseline-json",
        default=None,
        help="Optional prior wave-summary.json or explore report to compute newly-hit / regressed probes.",
    )
    p.add_argument(
        "--keep-passing-clusters",
        action="store_true",
        help=(
            "Keep temporary Rewind clusters created during passing suites. "
            "By default, passing clusters are removed via `rewind cluster remove`, while "
            "failing clusters are ALWAYS preserved."
        ),
    )
    p.add_argument(
        "--dry-run",
        action="store_true",
        help="Print planned suite matrix, commands, and report paths without launching VMs.",
    )
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    started_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    ts_slug = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")

    rewind_repo = resolve_rewind_repo(args.rewind_repo)
    rewind_bin = select_rewind_bin(args.rewind_bin, rewind_repo)
    supported_suites = detect_supported_suites(TIER9_SCRIPT)
    suite_specs, skipped_optional = resolve_suite_matrix(
        args.suites, supported_suites, use_presets=not args.no_suite_presets
    )
    if not suite_specs:
        print("error: no suites selected to run", file=sys.stderr)
        return 2

    out_dir = (
        Path(args.out_dir).expanduser()
        if args.out_dir
        else REPO_ROOT / "target" / "rewind-artifacts" / "waves" / ts_slug
    )
    json_out = (
        Path(args.json_out).expanduser()
        if args.json_out
        else out_dir / "wave-summary.json"
    )
    md_out = (
        Path(args.md_out).expanduser()
        if args.md_out
        else out_dir / "wave-summary.md"
    )

    known_daemon_probes = scan_daemon_probes()
    baseline_probes: set[str] | None = None
    if args.baseline_json:
        baseline_probes = load_baseline_probes(Path(args.baseline_json).expanduser())

    if not args.dry_run:
        out_dir.mkdir(parents=True, exist_ok=True)

    results: list[SuiteRunResult] = []
    wave_t0 = time.monotonic()

    print(
        f"=== RewindVM Wave Runner ({'DRY RUN' if args.dry_run else 'LIVE'}): "
        f"{len(suite_specs)} suite(s), budget={args.time_budget_per_suite}s/suite, "
        f"jobs={args.jobs}, colocate_driver={args.colocate_driver} ==="
    )
    if skipped_optional:
        print(
            f"Note: skipping optional suite(s) not registered in tier9_guided_explore.py: "
            f"{', '.join(skipped_optional)}"
        )

    for idx, spec in enumerate(suite_specs, start=1):
        report_path = out_dir / f"explore-{spec.name}-report.json"
        cmd, env = build_tier9_command(
            suite=spec.name,
            suite_extra_args=list(spec.extra_args),
            report_path=report_path,
            args=args,
            rewind_repo=rewind_repo,
            rewind_bin=rewind_bin,
        )
        cmd_str = " ".join(shlex.quote(tok) for tok in cmd)
        print(f"\n[{idx}/{len(suite_specs)}] Suite: {spec.name}")
        print(f"  cmd: {cmd_str}")

        if args.dry_run:
            results.append(
                SuiteRunResult(
                    suite=spec.name,
                    extra_args=list(spec.extra_args),
                    command=cmd,
                    report_path=str(report_path),
                    status="dry_run",
                    returncode=0,
                    wall_s=0.0,
                )
            )
            continue

        if report_path.exists():
            report_path.unlink()

        before_clusters = list_cluster_ids(rewind_bin)
        suite_t0 = time.monotonic()
        proc = subprocess.run(cmd, env=env, check=False)
        wall_s = time.monotonic() - suite_t0
        after_clusters = list_cluster_ids(rewind_bin)

        res = parse_suite_report(
            suite=spec.name,
            extra_args=list(spec.extra_args),
            cmd=cmd,
            report_path=report_path,
            returncode=proc.returncode,
            wall_s=wall_s,
            fail_on_timeout=args.fail_on_timeout,
        )

        new_clusters: list[str] = []
        if before_clusters is not None and after_clusters is not None:
            new_clusters = sorted(after_clusters - before_clusters)
        if res.recorded_run_id and res.recorded_run_id not in new_clusters:
            new_clusters.append(res.recorded_run_id)

        if res.status == "passed":
            if args.keep_passing_clusters:
                res.preserved_clusters = new_clusters
            elif new_clusters:
                res.cleaned_clusters = remove_clusters(rewind_bin, new_clusters)
                leftover = [c for c in new_clusters if c not in res.cleaned_clusters]
                res.preserved_clusters = leftover
        else:
            # ALWAYS preserve failing cluster IDs and print exact repro commands.
            res.preserved_clusters = new_clusters
            primary_id = res.recorded_run_id or (new_clusters[0] if new_clusters else None)
            if primary_id:
                res.repro_commands = build_repro_commands(
                    rewind_bin, primary_id, args.colocate_driver
                )
                print(f"  FAILURE preserved cluster: {primary_id}")
                for repro in res.repro_commands:
                    print(f"    repro: {repro}")

        results.append(res)

    total_wall_s = time.monotonic() - wave_t0
    aggregate = aggregate_wave(
        results=results,
        skipped_optional=skipped_optional,
        known_daemon_probes=known_daemon_probes,
        baseline_probes=baseline_probes,
        total_wall_s=total_wall_s,
        dry_run=args.dry_run,
    )

    wave_doc: dict[str, Any] = {
        "meta": {
            "started_utc": started_utc,
            "platform": f"{platform.system()}-{platform.machine()}",
            "repo_root": str(REPO_ROOT),
            "tier9_script": str(TIER9_SCRIPT),
            "rewind_repo": str(rewind_repo),
            "rewind_bin": str(rewind_bin),
            "rootfs": str(Path(args.rootfs).expanduser()) if args.rootfs else None,
            "mode": args.mode,
            "time_budget_per_suite": args.time_budget_per_suite,
            "branches": args.branches,
            "jobs": args.jobs,
            "seed": args.seed,
            "colocate_driver": args.colocate_driver,
            "fail_on_timeout": args.fail_on_timeout,
            "keep_passing_clusters": args.keep_passing_clusters,
            "out_dir": str(out_dir),
            "json_out": str(json_out),
            "md_out": str(md_out),
        },
        "aggregate": aggregate,
        "suites": [
            {
                "suite": r.suite,
                "extra_args": r.extra_args,
                "command": r.command,
                "report_path": r.report_path,
                "status": r.status,
                "returncode": r.returncode,
                "wall_s": r.wall_s,
                "total_branches": r.total_branches,
                "passed": r.passed,
                "failed": r.failed,
                "real_failures_count": r.real_failures_count,
                "timeout_failures_count": r.timeout_failures_count,
                "branches_per_sec": r.branches_per_sec,
                "max_depth": r.max_depth,
                "elapsed_ms": r.elapsed_ms,
                "features": r.features,
                "syscall_features": r.syscall_features,
                "syscalls_dropped": r.syscalls_dropped,
                "corpus_size": r.corpus_size,
                "probes_hit": r.probes_hit,
                "probe_counts": r.probe_counts,
                "max_probes": r.max_probes,
                "recorded_run_id": r.recorded_run_id,
                "preserved_clusters": r.preserved_clusters,
                "cleaned_clusters": r.cleaned_clusters,
                "repro_commands": r.repro_commands,
                "error_message": r.error_message,
                "first_failure": r.first_failure,
                "real_failures": r.real_failures,
            }
            for r in results
        ],
    }

    markdown = render_markdown(wave_doc)

    if not args.dry_run:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(json.dumps(wave_doc, indent=2) + "\n", encoding="utf-8")
        md_out.parent.mkdir(parents=True, exist_ok=True)
        md_out.write_text(markdown, encoding="utf-8")
        print(f"\n=== Wave JSON saved to {json_out} ===")
        print(f"=== Wave Markdown saved to {md_out} ===")
    elif args.json_out:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(json.dumps(wave_doc, indent=2) + "\n", encoding="utf-8")
        print(f"\n=== Dry-run JSON plan saved to {json_out} ===")

    print("")
    print(markdown)

    if args.dry_run:
        return 0
    return 1 if aggregate["suites_failed"] > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
