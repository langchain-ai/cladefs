#!/usr/bin/env python3
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""The perf nightly (board 17470): main's DAX paths measured each night on the bench host, each
night a profiles record (profiles/SCHEMA.md) compared with the night before's, and a regression
past its measured noise filed as a task. profiles/NIGHTLY.md says what it measures, where its
records live and why, and how its gates were set.

    perf_nightly.py run [--noise N] [--force]    the scheduled command (hotbed schedule perf-nightly)
    perf_nightly.py record RESULTS... --commit SHA ...   a record of test-e2e.sh results directories
    perf_nightly.py compare BASE CAND            the regressions of CAND past BASE, by the gates
    perf_nightly.py gates [RECORD...]            gates from noise records: one build's
    perf_nightly.py list [--prefix runs/]        the nights in the bucket
    perf_nightly.py fetch ID...                  nights from the bucket into profiles/runs

`run` measures what CI's nightly (.github/workflows/nightly.yml) built for main, its guest-build
job's artifacts and guest kernel, downloaded, not built: a measurement builds nothing
(scripts/lib/measurement.sh, TASK-368), and a scheduled command is one command, which can't build as
work before it measures. It runs scripts/test-e2e.sh's cases from a worktree of that commit, with
its results (the cells' directories, the part cache) on a RAM-backed loop XFS, not the workspace's
disk, whose writes stall for seconds (board 16619) and drift run to run.
"""

import argparse
import json
import math
import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import profiles  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
CONFIG = ROOT / "profiles" / "nightly.json"
BOARD_TASK = 17470

# What every night measures, as its record's environment.build_config says: one string, as
# comparable() holds two nights to theirs being one (the CI run that built it is in the notes).
BUILD_CONFIG = "CI nightly guest-build artifacts and vmlinux"

# Exit statuses of `run` beyond 0 and 1: a regression past its gate that couldn't be filed as a
# task (no `hotbed` here: board 17503), so that the schedule's run fails, showing it.
UNFILED = 3

# The fewest noise records (of one build) gates are set from: fewer say too little of a metric's spread.
MIN_NOISE_RECORDS = 3
# A gate is twice the spread its noise records showed (the range of their values, as a share of
# their median), and never under this: a change no night-to-night comparison can tell from noise.
NOISE_FACTOR = 2.0
FLOOR_PCT = 3.0
# A gate past this catches nothing worth filing: its metric is left ungated (compared and shown
# each night, its noise said in nightly.json's `ungated`) until its noise is brought down.
MAX_GATE_PCT = 50.0
# The least an absolute gate allows, by unit, for metrics that move by more than their probe: a
# guest-wide MemFree delta moves by pages for reasons of the guest's own (seen up to 4.7 MiB).
ABS_FLOOR = {"KiB": 1024}


# --- Records of results ------------------------------------------------------------------------

# What the dax-disk-profile cases' guests say (guest/tests/test_cases/src/test_dax_disk/sparse.rs's
# `profile`): one line a VM, its fields `key=value`, integers.
PROFILE_LINE = re.compile(r"dax-profile((?: [a-z_]+=\S+)+)")
# A guest kernel console line's timestamp. The last before a VM's dax-profile line is the kernel's
# hand-off to init (`check access for rdinit=/init failed: -2, ignoring`, at loglevel 5 its last
# line): how long the kernel took to boot, the VM's boot alone (the earlier records' boot_kernel_ns).
KERNEL_LINE = re.compile(r"^\[\s*(\d+)\.(\d{6})\] ")

# The profile's fields, as metrics: its unit and direction. free_drop_kib is derived (below).
PROFILE_METRICS = {
    "free_before_kib": ("KiB", "informational"),
    "free_after_kib": ("KiB", "informational"),
    "made_before": ("B", "lower_is_better"),
    "made_after": ("B", "lower_is_better"),
    "make_ns": ("ns", "lower_is_better"),
    "elapsed_ns": ("ns", "lower_is_better"),
    "flushes": ("count", "informational"),
    "flush_ns": ("ns", "lower_is_better"),
}

# A Measured case's units (guest/tests/test_cases/src/common.rs), as the schema's.
BENCH_UNITS = {"tps": "ops/s", "GiB": "GiB", "MiB": "MiB", "s": "s"}


def case_logs(case_dir):
    """The logs of a case's passing repeats in a test-e2e.sh results directory, in order: each
    repeat's log (repeat-K.log) when it ran several, else its one run's (CASE/log.txt)."""
    numbered = []
    for path in case_dir.glob("repeat-*.log"):
        numbered.append((int(path.stem.split("-")[1]), path))
    if numbered:
        return [path for _, path in sorted(numbered)]
    return sorted(case_dir.glob("*/log.txt"))


def parse_profile_line(line):
    """The fields of a `dax-profile` line, or None if `line` isn't one. A field that isn't an
    integer (but `role`) fails: the case and this parser disagree."""
    match = PROFILE_LINE.search(line)
    if not match:
        return None
    fields = dict(field.split("=", 1) for field in match.group(1).split())
    parsed = {}
    for key, value in fields.items():
        if key == "role":
            if value not in ("write", "read"):
                raise ValueError(f"dax-profile role {value!r}: neither write nor read")
            parsed[key] = value
        else:
            if not re.fullmatch(r"\d+", value):
                raise ValueError(f"dax-profile {key}={value!r}: not a count")
            parsed[key] = int(value)
    missing = ({"window", "role"} | set(PROFILE_METRICS)) - set(parsed)
    if missing:
        raise ValueError(f"dax-profile line lacks {', '.join(sorted(missing))}: {line.strip()!r}")
    return parsed


def boot_ns(lines):
    """The timestamp, in ns, of the last kernel console line of one VM's `lines` before its
    dax-profile line: its boot's end as its kernel saw it. None if they have no kernel line."""
    last = None
    for line in lines:
        match = KERNEL_LINE.match(line)
        if match:
            last = int(match.group(1)) * 1_000_000_000 + int(match.group(2)) * 1_000
        elif last is not None and line.startswith("dax-profile"):
            break
    return last


def profile_samples(log_text):
    """Each VM's samples in one repeat's log: {role: {metric: value}} for its write and read VMs."""
    by_role = {}
    lines = log_text.splitlines()
    vm_lines = []
    for line in lines:
        vm_lines.append(line)
        parsed = parse_profile_line(line)
        if parsed is None:
            continue
        role = parsed["role"]
        if role in by_role:
            raise ValueError(f"two dax-profile lines of role {role} in one repeat")
        sample = {key: parsed[key] for key in PROFILE_METRICS}
        sample["free_drop_kib"] = parsed["free_before_kib"] - parsed["free_after_kib"]
        booted = boot_ns(vm_lines)
        if booted is not None:
            sample["boot_kernel_ns"] = booted
        sample["window"] = parsed["window"]
        by_role[role] = sample
        vm_lines = []
    return by_role


def metric(name, samples, unit, direction):
    """A metric of `samples`, one a repeat: their median, and the samples themselves."""
    return {
        "name": name,
        "value": statistics.median(samples),
        "unit": unit,
        "direction": direction,
        "samples": list(samples),
    }


def profile_cases(case_dir):
    """A dax-disk-profile case's results as the dax-disk-sparse suite's cases, a write and a read
    each, every metric the median of the repeats' samples."""
    repeats = [profile_samples(path.read_text(errors="replace")) for path in case_logs(case_dir)]
    if not repeats:
        raise ValueError(f"{case_dir}: no passing repeat's log")
    cases = []
    for role in ("write", "read"):
        samples = [repeat[role] for repeat in repeats if role in repeat]
        if len(samples) != len(repeats):
            raise ValueError(f"{case_dir}: {len(repeats) - len(samples)} repeat(s) lack a {role} line")
        windows = {sample["window"] for sample in samples}
        if len(windows) != 1:
            raise ValueError(f"{case_dir}: repeats of {role} disagree on the window: {sorted(windows)}")
        window = windows.pop()
        if not all("boot_kernel_ns" in sample for sample in samples):
            raise ValueError(f"{case_dir}: a repeat's {role} VM has no kernel console line before its profile")
        units = dict(PROFILE_METRICS, free_drop_kib=("KiB", "lower_is_better"),
                     boot_kernel_ns=("ns", "lower_is_better"))
        metrics = [
            metric(name, [sample[name] for sample in samples], unit, direction)
            for name, (unit, direction) in sorted(units.items())
        ]
        cases.append({
            "suite": "dax-disk-sparse",
            "name": f"{window >> 30}g-{role}",
            "parameters": {"window_gib": window >> 30, "samples": len(samples)},
            "metrics": metrics,
        })
    return cases


def bench_cases(bench_dir):
    """The cases a run's Measured cases saved (bench-CASE.json, CLADEFS_BENCH_RESULTS), each
    workload a metric, the median of its values."""
    cases = []
    for path in sorted(bench_dir.glob("bench-*.json")):
        measured = json.loads(path.read_text())
        if measured.get("failed"):
            raise ValueError(f"{path}: its checks failed: {measured['failed']}")
        metrics = []
        for result in measured["results"]:
            unit = BENCH_UNITS.get(result["unit"])
            if unit is None:
                raise ValueError(f"{path}: unit {result['unit']!r} has no schema unit")
            if not result["values"]:
                raise ValueError(f"{path}: {result['workload']} has no values")
            direction = "higher_is_better" if result["higher_is_better"] else "lower_is_better"
            metrics.append(metric(result["workload"], result["values"], unit, direction))
        cases.append({
            "suite": "guest-bench",
            "name": measured["case"],
            "parameters": {"iterations": measured["iterations"]},
            "metrics": metrics,
        })
    return cases


def results_cases(results_dirs):
    """Every measured case of test-e2e.sh's results directories, each of whose repeats passed (its
    summary.json): a case short of a passing repeat fails the night, as nothing it measured is
    whole."""
    cases = []
    for results in results_dirs:
        summary = json.loads((results / "summary.json").read_text())
        for case in summary["cases"]:
            if case["outcome"] not in ("pass", "report") or case["repeats_passed"] != summary["repeats"]:
                raise ValueError(
                    f"{results}: {case['case']} passed {case['repeats_passed']} of "
                    f"{summary['repeats']} repeats ({case['outcome']}): {case.get('reason')}"
                )
            if case["case"].startswith("dax-disk-profile-"):
                cases.extend(profile_cases(results / case["case"]))
        bench = results / "bench"
        if bench.is_dir():
            cases.extend(bench_cases(bench))
    if not cases:
        raise ValueError("the results hold no measured case")
    return cases


def environment(host, build_config):
    """The bench VM's environment, as the record says it: its host, the hardware it sees."""
    cpu_model = "unknown"
    for line in Path("/proc/cpuinfo").read_text().splitlines():
        if line.startswith("model name"):
            cpu_model = line.split(":", 1)[1].strip()
            break
    uname = os.uname()
    return {
        "host": host,
        "arch": uname.machine,
        "os": uname.sysname,
        "kernel": uname.release,
        "cpu_model": cpu_model,
        "cpus": os.cpu_count() or 1,
        "filesystem": "xfs on a RAM-backed loop device (results, cells, part cache); file bucket on tmpfs",
        # The schedule's --bench, which PERF_NIGHTLY_BENCH_HOST declares (cmd_run).
        "isolated_bench": True,
        "build_config": build_config,
    }


def make_record(run_id, commit, cases, env, command, recorded_at, notes):
    return {
        "schema_version": profiles.CURRENT_SCHEMA_VERSION,
        "id": run_id,
        "recorded_at": recorded_at,
        "kind": "benchmark",
        "title": "Perf nightly: main's DAX paths on the bench host",
        "tags": ["nightly", "dax", "firecracker", "sparse", "pgbench"],
        "source": {
            "commit": commit,
            "branch": "main",
            "dirty": False,
            "board_task": BOARD_TASK,
            "baseline_id": None,
        },
        "environment": env,
        "command": command,
        "cases": cases,
        "notes": notes,
    }


def expected_cases(groups):
    """The (suite, case) pairs a night of `groups` measures: a dax-disk-profile case's write and
    read, a Measured case's own."""
    expected = set()
    for group in groups:
        for case in group["cases"]:
            if case.startswith("dax-disk-profile-"):
                size = case.removeprefix("dax-disk-profile-")
                expected |= {("dax-disk-sparse", f"{size}-write"), ("dax-disk-sparse", f"{size}-read")}
            else:
                expected.add(("guest-bench", case))
    return expected


def check_complete(record, groups, gates):
    """Fails unless `record` has every case `groups` measure and every metric `gates` gate of
    them: one missing would pass every comparison unseen."""
    have = {(c["suite"], c["name"]): {m["name"] for m in c["metrics"]} for c in record["cases"]}
    missing = sorted(f"{suite}/{case}" for suite, case in expected_cases(groups) - set(have))
    for key in gates:
        suite, case, name = key.split("/", 2)
        if (suite, case) in expected_cases(groups) and name not in have.get((suite, case), ()):
            missing.append(key)
    if missing:
        raise ValueError(f"{record['id']} lacks what the night measures: {', '.join(sorted(set(missing)))}")


def check_record(record):
    errors = profiles.validate_record(record, expected_id=record["id"], ctx=record["id"])
    if errors:
        raise ValueError("the record isn't schema-valid:\n" + "\n".join(errors))


# --- Gates ----------------------------------------------------------------------------------

def gate_key(suite, case, name):
    return f"{suite}/{case}/{name}"


def gates_of(records):
    """Gates from `records`, noise records of one commit on one host: for each metric that has a
    better direction, NOISE_FACTOR times the spread its values showed, in its unit (`abs`) and as
    a share of their median, FLOOR_PCT at least (`pct`; none for a median of 0). A night is worse
    past a gate when it is past both, or, the night before at 0, past `abs` (0 if the metric never
    moved: any worsening is one; ABS_FLOOR's at least). A metric whose gate would pass
    MAX_GATE_PCT goes into the second dict returned, ungated, with its noise."""
    if len(records) < MIN_NOISE_RECORDS:
        raise ValueError(f"gates need {MIN_NOISE_RECORDS} noise records at least, not {len(records)}")
    commits = {record["source"]["commit"] for record in records}
    hosts = {(record["environment"]["host"], record["environment"]["cpu_model"]) for record in records}
    if len(commits) != 1 or len(hosts) != 1:
        raise ValueError(f"noise records are of one commit on one host: {sorted(commits)}, {sorted(hosts)}")
    values, units = {}, {}
    for record in records:
        for case in record["cases"]:
            for m in case["metrics"]:
                if m["direction"] == "informational":
                    continue
                key = gate_key(case["suite"], case["name"], m["name"])
                values.setdefault(key, []).append(m["value"])
                units[key] = m["unit"]
    gates, ungated = {}, {}
    for key, vs in sorted(values.items()):
        if len(vs) != len(records):
            raise ValueError(f"{key}: in {len(vs)} of {len(records)} noise records")
        median = statistics.median(vs)
        spread = max(vs) - min(vs)
        # The absolute gate holds where a percentage can't: a night before whose value was 0.
        tolerance = max(NOISE_FACTOR * spread, ABS_FLOOR.get(units[key], 0))
        if median == 0:
            gates[key] = {"pct": None, "abs": tolerance, "noise_pct": None}
            continue
        noise_pct = spread / abs(median) * 100
        pct = max(FLOOR_PCT, math.ceil(NOISE_FACTOR * noise_pct * 10) / 10)
        if pct > MAX_GATE_PCT:
            ungated[key] = {"noise_pct": round(noise_pct, 2)}
        else:
            gates[key] = {"pct": pct, "abs": tolerance, "noise_pct": round(noise_pct, 2)}
    return gates, ungated


def comparable(base, cand):
    """Why `base` and `cand` can't be compared, or None: one host, one CPU, one build's way."""
    for key in ("host", "cpu_model", "arch", "build_config", "isolated_bench"):
        if base["environment"].get(key) != cand["environment"].get(key):
            return f"environment.{key} differs: {base['environment'].get(key)!r} vs {cand['environment'].get(key)!r}"
    return None


def regressions(base, cand, gates):
    """The metrics of `cand` worse than `base`'s past their gates (gates_of), each with its
    numbers."""
    found = []
    for row in profiles.compare_runs(base, cand)["rows"]:
        gate = gates.get(gate_key(row["suite"], row["case"], row["metric"]))
        if gate is None or row["direction"] == "informational":
            continue
        left, right = row["left"], row["right"]
        worse = right - left if row["direction"] == "lower_is_better" else left - right
        if worse <= gate["abs"]:
            continue
        worse_pct = worse / abs(left) * 100 if left != 0 else None
        if worse_pct is not None and gate["pct"] is not None and worse_pct <= gate["pct"]:
            continue
        found.append(dict(row, worse_pct=worse_pct, gate=gate))
    return found


def regressions_md(base, cand, found):
    lines = [
        f"Perf nightly regression: {len(found)} metric(s) of main's DAX paths worse past their noise",
        "",
        f"- Before: `{base['id']}`, commit {base['source']['commit']}",
        f"- After: `{cand['id']}`, commit {cand['source']['commit']}",
        f"- Commits between: https://github.com/{config()['repo']}/compare/"
        f"{base['source']['commit']}...{cand['source']['commit']}",
        f"- Host: {cand['environment']['host']} ({cand['environment']['cpu_model']}), hotbed --bench",
        "",
        "| Suite | Case | Metric | Before | After | Worse | Gate |",
        "|---|---|---|---:|---:|---:|---:|",
    ]
    for r in found:
        worse = f"{r['worse_pct']:+.1f}%" if r["worse_pct"] is not None else f"+{r['right'] - r['left']:g} {r['unit']}"
        gate = f"{r['gate']['abs']:g} {r['unit']}"
        if r["gate"]["pct"] is not None:
            gate = f"{r['gate']['pct']}% and {gate}"
        lines.append(
            f"| {r['suite']} | {r['case']} | {r['metric']} | {r['left']:g} {r['unit']} "
            f"| {r['right']:g} {r['unit']} | {worse} | {gate} |"
        )
    lines += [
        "",
        f"Both nights' records: `scripts/perf_nightly.py fetch {base['id']} {cand['id']}` puts them in "
        "profiles/runs, linked, for the fix's PR; `scripts/profiles.py compare` shows every metric.",
    ]
    return "\n".join(lines) + "\n"


# --- The bucket ------------------------------------------------------------------------------

class Bucket:
    """The nightly's R2 bucket, through the Cloudflare API: in a hotbed workspace, its proxy
    (CLOUDFLARE_API_BASE_URL, which adds the credential); elsewhere, `hotbed auth cf api`."""

    def __init__(self, name):
        self.name = name
        self.base = os.environ.get("CLOUDFLARE_API_BASE_URL")
        self.account = os.environ.get("CLOUDFLARE_ACCOUNT_ID")
        if not (self.base and self.account):
            self.base = None
            out = subprocess.run(
                ["hotbed", "auth", "cf", "ls", "--json"], check=True, capture_output=True, text=True
            ).stdout
            credentials = json.loads(out)["data"]["credentials"]
            if not credentials:
                raise SystemExit("no Cloudflare credential in hotbed (hotbed auth cf ls)")
            self.account = credentials[0]["accountId"]

    def _path(self, key=""):
        path = f"/accounts/{self.account}/r2/buckets/{self.name}/objects"
        return f"{path}/{urllib.parse.quote(key)}" if key else path

    def _request(self, method, path, body=None):
        if self.base is None:
            if method != "GET":
                raise SystemExit("writing the bucket is the nightly's, in a hotbed workspace")
            return subprocess.run(
                ["hotbed", "auth", "cf", "api", path], check=True, capture_output=True
            ).stdout
        request = urllib.request.Request(
            self.base.rstrip("/") + path,
            data=body,
            method=method,
            headers={
                "Authorization": f"Bearer {os.environ.get('CLOUDFLARE_API_TOKEN', '')}",
                "Content-Type": "application/json",
                # Cloudflare refuses urllib's own (error 1010, a client it takes for a bot).
                "User-Agent": "perf-nightly",
            },
        )
        for attempt in range(5):
            try:
                with urllib.request.urlopen(request, timeout=60) as response:
                    return response.read()
            except urllib.error.HTTPError as error:
                if error.code < 500 or attempt == 4:
                    raise
            except urllib.error.URLError:
                if attempt == 4:
                    raise
            time.sleep(2 ** attempt)
        raise AssertionError("unreachable")

    def put(self, key, text):
        self._request("PUT", self._path(key), text.encode())

    def get(self, key):
        return self._request("GET", self._path(key)).decode()

    def keys(self, prefix):
        keys, cursor = [], None
        while True:
            query = {"prefix": prefix, "per_page": "1000"}
            if cursor:
                query["cursor"] = cursor
            reply = json.loads(self._request("GET", self._path() + "?" + urllib.parse.urlencode(query)))
            if not reply.get("success"):
                raise SystemExit(f"listing {self.name}/{prefix}: {reply.get('errors')}")
            keys += [obj["key"] for obj in reply["result"]]
            cursor = (reply.get("result_info") or {}).get("cursor")
            if not cursor or not (reply.get("result_info") or {}).get("is_truncated"):
                return sorted(keys)

    def latest(self, prefix="runs/"):
        """The newest record under `prefix`, or None: ids sort by the time they were made."""
        keys = [key for key in self.keys(prefix) if key.endswith(".json")]
        return json.loads(self.get(keys[-1])) if keys else None


# --- The nightly -----------------------------------------------------------------------------

def config():
    return json.loads(CONFIG.read_text())


def measuring():
    """Whether hotbed says this process runs in a measurement: its bench slice on a host
    (scripts/lib/measurement.sh), or HOTBED_BENCH, which a workspace VM, whose cgroup is its own,
    needs (hotbed board 17533, which sets none yet)."""
    if os.environ.get("HOTBED_BENCH") == "1":
        return True
    try:
        return "_bench.slice/" in Path("/proc/self/cgroup").read_text()
    except OSError:
        return False


def progress(status, percent):
    """Says how far the run is, in hotbed's cockpit (HOTBED_PROGRESS_URL), if it listens."""
    url = os.environ.get("HOTBED_PROGRESS_URL")
    print(f"perf-nightly: {status}", file=sys.stderr, flush=True)
    if not url:
        return
    body = json.dumps({"status": status, "percent": percent}).encode()
    try:
        urllib.request.urlopen(urllib.request.Request(url, data=body, method="POST"), timeout=2).close()
    except OSError:
        pass  # Progress is the cockpit's view alone; the run goes on without it.


class GitHub:
    """GitHub's API as the workspace's git credential reaches it (hotbed's git-auth helper, which
    `git credential fill` asks): JSON, and an artifact's archive, which redirects to storage the
    token mustn't go to."""

    API = "https://api.github.com"

    def __init__(self, repo):
        self.repo = repo
        # With the repository's path: hotbed's helper answers per repository (useHttpPath).
        asked = subprocess.run(
            ["git", "credential", "fill"],
            input=f"protocol=https\nhost=github.com\npath={repo}.git\n\n",
            check=True, capture_output=True, text=True,
        ).stdout
        fields = dict(line.split("=", 1) for line in asked.splitlines() if "=" in line)
        if not fields.get("password"):
            raise SystemExit("git credential fill gave no token for github.com")
        self.token = fields["password"]

    def _open(self, path):
        request = urllib.request.Request(f"{self.API}/repos/{self.repo}/{path}")
        request.add_unredirected_header("Authorization", f"Bearer {self.token}")
        request.add_header("Accept", "application/vnd.github+json")
        return urllib.request.urlopen(request, timeout=300)

    def json(self, path):
        with self._open(path) as response:
            return json.load(response)

    def download(self, path, into):
        with self._open(path) as response, open(into, "wb") as out:
            shutil.copyfileobj(response, out, 1 << 20)


def nightly_build(github, run_id=None):
    """CI's newest nightly on main whose guest-build passed with its artifacts still kept: (run
    id, commit, guest-artifacts' id). With `run_id`, that run's."""
    if run_id is not None:
        runs = [github.json(f"actions/runs/{run_id}")]
    else:
        runs = github.json(
            "actions/workflows/nightly.yml/runs?branch=main&event=schedule&per_page=10"
        )["workflow_runs"]
    for run in runs:
        jobs = github.json(f"actions/runs/{run['id']}/jobs?per_page=100")["jobs"]
        if not any(job["name"] == "guest-build" and job["conclusion"] == "success" for job in jobs):
            continue
        artifacts = github.json(f"actions/runs/{run['id']}/artifacts")["artifacts"]
        for artifact in artifacts:
            if artifact["name"] == "guest-artifacts" and not artifact["expired"]:
                return run["id"], run["head_sha"], artifact["id"]
    raise SystemExit(f"no nightly run of {github.repo}'s main has guest-build's artifacts kept")


def fetch_guest(github, artifact_id, guest):
    """CI's guest artifacts (artifacts/, vmlinux) into `guest`: a zip of one tarball, which keeps
    the files' modes."""
    archive = guest / "guest-artifacts.zip"
    github.download(f"actions/artifacts/{artifact_id}/zip", archive)
    with zipfile.ZipFile(archive) as zipped:
        zipped.extract("guest.tar", guest)
    archive.unlink()
    sh("tar", "-C", guest, "-xf", guest / "guest.tar")
    (guest / "guest.tar").unlink()


def sh(*args, check=True, **kwargs):
    print("+ " + " ".join(str(a) for a in args), file=sys.stderr, flush=True)
    return subprocess.run([str(a) for a in args], check=check, **kwargs)


class RamDisk:
    """An XFS on a loop device whose file is in a tmpfs of its own: a disk that bypasses the page
    cache (O_DIRECT, as cladefs's cells need) with nothing under it but memory. XFS, as the
    workspace's disk and the earlier ubu1 records' were. Each step made puts its undoing on
    `undo` (Scratch's), so that a step that fails leaves nothing behind."""

    def __init__(self, work, gib, undo):
        backing = work / "ram-backing"
        self.mount = work / "ram"
        backing.mkdir(parents=True, exist_ok=True)
        self.mount.mkdir(parents=True, exist_ok=True)
        sh("sudo", "mount", "-t", "tmpfs", "-o", f"size={gib + 1}g", "tmpfs", backing)
        # Lazily: the loop device lets go of its file some time after detach returns (its release
        # is deferred), the tmpfs busy until then; its memory is freed once it has.
        undo.append(("unmounting the RAM disk's tmpfs", lambda: sh("sudo", "umount", "--lazy", backing)))
        image = backing / "xfs.img"
        sh("truncate", "-s", f"{gib}G", image)
        sh("mkfs.xfs", "-q", "-K", image)
        device = sh("sudo", "losetup", "--find", "--show", image,
                    capture_output=True, text=True).stdout.strip()
        undo.append(("detaching " + device, lambda: sh("sudo", "losetup", "--detach", device)))
        sh("sudo", "mount", device, self.mount)
        undo.append(("unmounting the RAM disk", lambda: sh("sudo", "umount", self.mount)))
        sh("sudo", "chown", f"{os.getuid()}:{os.getgid()}", self.mount)
        os.chmod(self.mount, 0o755)


def run_groups(src, guest, ram, groups, name):
    """Runs every group's cases with test-e2e.sh from `src`, on `guest`'s artifacts and kernel,
    results on `ram`: the results directories, one a group, and the exit statuses of those that
    failed (their cases may still have passed: a check of the run's own, such as its daemon's
    budgets, fails it too)."""
    results, failed = [], []
    for index, group in enumerate(groups):
        out = ram / f"{name}-g{index}"
        bench = out / "bench"
        bench.mkdir(parents=True)
        tmp = ram / "tmp"
        tmp.mkdir(exist_ok=True)
        env = dict(
            os.environ,
            CLADEFS_E2E_PREBUILT=str(guest / "artifacts"),
            CLADEFS_GUEST_KERNEL=str(guest / "vmlinux"),
            CLADEFS_E2E_RESULTS=str(out),
            CLADEFS_E2E_REPEATS=str(group["repeats"]),
            CLADEFS_BENCH_RESULTS=str(bench),
            TMPDIR=str(tmp),
            **group["env"],
        )
        command = [src / "scripts" / "test-e2e.sh", *group["cases"]]
        status = sh(*command, env=env, cwd=src, check=False).returncode
        if status:
            failed.append(f"test-e2e.sh {' '.join(group['cases'])} exited {status} (its log above)")
        results.append(out)
    return results, failed


def keep_logs(results, into):
    """Copies a results directory's logs and data (no images, no cells) into `into`."""
    for path in results.rglob("*"):
        if path.is_file() and path.suffix in (".log", ".txt", ".json"):
            target = into / path.relative_to(results)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, target)


def file_task(text, record_id):
    """Files the regression as a board task; False if there is no `hotbed` here to (board 17503)."""
    if shutil.which("hotbed") is None:
        return False
    sh(
        "hotbed", "board", "task", "create", "-p", "cladefs",
        "-l", "type=perf", "-l", "tag.nightly=yes",
        "--idempotency-key", f"perf-nightly-{record_id}", "-f", "-",
        input=text.encode(),
    )
    return True


class Scratch:
    """What a run makes and must undo whatever happens: its worktree, its RAM disk, its work
    directory. Each undone in turn, a failure said and passed over to undo the rest; one raised
    only if the run itself didn't raise (the run's error is the one that matters)."""

    def __init__(self, work):
        self.work = work
        self.undo = [("removing " + str(work), lambda: shutil.rmtree(work))]

    def worktree(self, commit):
        src = self.work / "src"
        if subprocess.run(["git", "-C", str(ROOT), "cat-file", "-e", f"{commit}^{{commit}}"]).returncode:
            sh("git", "-C", ROOT, "fetch", "origin", commit)
        sh("git", "-C", ROOT, "worktree", "add", "--detach", src, commit)
        self.undo.append(("removing the worktree",
                          lambda: sh("git", "-C", ROOT, "worktree", "remove", "--force", src)))
        return src

    def ram_disk(self, gib):
        ram = RamDisk(self.work, gib, self.undo)
        return ram

    def __enter__(self):
        return self

    def __exit__(self, kind, error, traceback):
        failed = []
        for what, step in reversed(self.undo):
            try:
                step()
            except Exception as failure:  # noqa: BLE001 -- said, and the rest still undone
                print(f"perf-nightly: {what} failed: {failure}", file=sys.stderr)
                failed.append(what)
        if failed and error is None:
            raise RuntimeError(f"cleaning up failed: {', '.join(failed)}")
        return False


def cmd_run(args):
    cfg = config()
    # A workspace VM can't yet tell it runs under --bench (hotbed board 17533): the schedule says
    # so, naming the bench host, and nothing else sets it.
    host = os.environ.get("PERF_NIGHTLY_BENCH_HOST")
    if not host:
        raise SystemExit(
            "perf_nightly.py run measures: run it under hotbed --bench (its schedule, perf-nightly), "
            "with PERF_NIGHTLY_BENCH_HOST naming the bench host"
        )
    if not measuring():
        print("perf-nightly: hotbed doesn't say this is a measurement (board 17533): taking "
              f"PERF_NIGHTLY_BENCH_HOST={host}'s word", file=sys.stderr)
    groups = cfg["groups"]
    if args.only:
        if not args.dry_run:
            raise SystemExit("--only measures part of a night: with --dry-run alone")
        groups = [dict(g, cases=[c for c in g["cases"] if c in args.only]) for g in groups]
        groups = [g for g in groups if g["cases"]]
    bucket = Bucket(cfg["bucket"])
    previous = bucket.latest("runs/")
    if not args.noise and not args.dry_run:
        previous, status = resume_report(cfg, bucket, previous)
        if status:
            return status
    progress("finding CI's nightly build of main", 1)
    github = GitHub(cfg["repo"])
    ci_run, commit, artifact_id = nightly_build(github, args.ci_run)
    if not args.noise and previous and previous["source"]["commit"] == commit and not args.force:
        print(f"perf-nightly: main's nightly build is still {commit}, which {previous['id']} measured")
        return 0
    work = Path(tempfile.mkdtemp(prefix="perf-nightly.", dir=args.work))
    records = []
    # What failed in test-e2e.sh beyond the cases, whose measurements stand: the night is
    # recorded and compared, then its run fails, saying so.
    run_failures = []
    with Scratch(work) as scratch:
        guest = work / "guest"
        guest.mkdir()
        progress(f"downloading CI run {ci_run}'s guest artifacts ({commit[:9]})", 3)
        fetch_guest(github, artifact_id, guest)
        src = scratch.worktree(commit)
        ram = scratch.ram_disk(cfg["ram_disk_gib"])
        count = args.noise or 1
        for index in range(count):
            stamp = datetime.now(timezone.utc)
            kind = "noise" if args.noise else "nightly"
            run_id = f"{stamp:%Y-%m-%d-%H%M}-{kind}-{commit[:9]}"
            progress(f"{kind} record {index + 1} of {count}: measuring", 5 + 90 * index // count)
            results, failed = run_groups(src, guest, ram.mount, groups, f"m{index + 1}")
            run_failures += failed
            try:
                cases = results_cases(results)
            finally:
                for path in results:
                    if args.keep:
                        keep_logs(path, Path(args.keep) / path.name)
                    shutil.rmtree(path)
            record = make_record(
                run_id,
                commit,
                cases,
                environment(host, BUILD_CONFIG),
                "hotbed schedule perf-nightly: scripts/perf_nightly.py run"
                if not args.noise
                else f"hotbed run --bench: scripts/perf_nightly.py run --noise {args.noise} --ci-run {ci_run}",
                datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                f"CI's nightly run {ci_run} built it. Each metric is the median of its samples, one a repeat "
                "(dax-disk-sparse: a write VM and a read VM each; guest-bench: pgbench's runs). Cases "
                "as profiles/nightly.json has them, run by scripts/test-e2e.sh from a worktree of the "
                "commit, on CI's artifacts, unjailed, results on a RAM-backed loop XFS, under hotbed "
                "--bench.",
            )
            check_record(record)
            check_complete(record, groups, cfg["gates"])
            records.append(record)
    status = report_night(args, cfg, bucket, previous, records)
    for failure in run_failures:
        print(f"perf-nightly: the cases passed, but {failure}", file=sys.stderr)
    return status or (1 if run_failures else 0)


def report_night(args, cfg, bucket, previous, records):
    """Puts the records where they go and compares a night with the one before: 0, or UNFILED if
    a regression couldn't be filed."""
    if args.dry_run:
        for record in records:
            print(json.dumps(record, indent=2))
            if previous is not None:
                print(profiles.format_comparison_md(profiles.compare_runs(previous, record)))
        return 0
    if args.noise:
        for record in records:
            bucket.put(f"noise/{record['id']}.json", json.dumps(record, indent=2) + "\n")
            print(f"perf-nightly: noise/{record['id']}.json")
        return 0
    record = records[0]
    # The report links to this record even if publication fails afterwards.
    bucket.put(f"candidates/{record['id']}.json", json.dumps(record, indent=2) + "\n")
    return publish_night(cfg, bucket, previous, record)


def resume_report(cfg, bucket, previous):
    """Finish an interrupted report with its original board idempotency key."""
    candidate = bucket.latest("candidates/")
    if candidate is None or (previous and candidate["id"] <= previous["id"]):
        return previous, 0
    status = publish_night(cfg, bucket, previous, candidate)
    return candidate, status


def publish_night(cfg, bucket, previous, record):
    # runs/ is the completion record used both for retries and as the next
    # baseline. Publish it last so an interrupted report remains retryable.
    status = compare_night(cfg, bucket, previous, record)
    # A missing board client is the documented manual filing path. Its
    # report is complete and returns UNFILED once. A failed filing raises
    # before this point and is retried with the same candidate.
    bucket.put(f"runs/{record['id']}.json", json.dumps(record, indent=2) + "\n")
    return status


def compare_night(cfg, bucket, previous, record):
    progress("comparing with the night before", 97)
    if previous is None:
        print(f"perf-nightly: {record['id']} is the first night: nothing to compare with")
        return 0
    bucket.put(f"compare/{record['id']}.md", profiles.format_comparison_md(profiles.compare_runs(previous, record)))
    why_not = comparable(previous, record)
    if why_not:
        print(f"perf-nightly: {record['id']} starts a new baseline: {why_not}")
        return 0
    found = regressions(previous, record, cfg["gates"])
    if not found:
        print(f"perf-nightly: {record['id']}: no metric worse past its gate than {previous['id']}")
        return 0
    text = regressions_md(previous, record, found)
    bucket.put(f"regressions/{record['id']}.md", text)
    print(text)
    if file_task(text, record["id"]):
        return 0
    print("perf-nightly: no hotbed here to file it (board 17503): file it by hand", file=sys.stderr)
    return UNFILED


def load(path_or_id, bucket=None):
    path = Path(path_or_id)
    if path.is_file():
        return json.loads(path.read_text())
    local = ROOT / "profiles" / "runs" / f"{path_or_id}.json"
    if local.is_file():
        return json.loads(local.read_text())
    bucket = bucket or Bucket(config()["bucket"])
    for prefix in ("runs/", "noise/", "candidates/"):
        if f"{prefix}{path_or_id}.json" in bucket.keys(f"{prefix}{path_or_id}"):
            return json.loads(bucket.get(f"{prefix}{path_or_id}.json"))
    raise SystemExit(f"no record {path_or_id}: a file, profiles/runs, or the bucket's runs/, noise/ and candidates/")


def cmd_record(args):
    results = [Path(r) for r in args.results]
    record = make_record(
        args.id, args.commit, results_cases(results), environment(args.host, args.build_config),
        args.command, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), args.notes,
    )
    check_record(record)
    print(json.dumps(record, indent=2))
    return 0


def cmd_compare(args):
    base, cand = load(args.base), load(args.cand)
    why_not = comparable(base, cand)
    if why_not:
        raise SystemExit(f"not comparable: {why_not}")
    found = regressions(base, cand, config()["gates"])
    print(regressions_md(base, cand, found) if found else f"no metric of {cand['id']} worse past its gate")
    return 1 if found else 0


def cmd_gates(args):
    """Gates from the records named, or, with none, from the bucket's noise records of the newest
    commit measured for noise; and the ids they came from, for nightly.json's noise_runs."""
    bucket = None
    if args.records:
        records = []
        for name in args.records:
            bucket = bucket or (None if Path(name).is_file() else Bucket(config()["bucket"]))
            records.append(load(name, bucket))
    else:
        bucket = Bucket(config()["bucket"])
        noise = [json.loads(bucket.get(key)) for key in bucket.keys("noise/") if key.endswith(".json")]
        if not noise:
            raise SystemExit("the bucket holds no noise record: run perf_nightly.py run --noise N first")
        newest = max(noise, key=lambda r: r["id"])["source"]["commit"]
        records = [r for r in noise if r["source"]["commit"] == newest]
    gates, ungated = gates_of(records)
    print(json.dumps({
        "noise_runs": sorted(r["id"] for r in records),
        "gates": gates,
        "ungated": ungated,
    }, indent=2))
    return 0


def cmd_list(args):
    for key in Bucket(config()["bucket"]).keys(args.prefix):
        print(key)
    return 0


def cmd_fetch(args):
    """Puts records from the bucket into profiles/runs: nights each linked to the one before it of
    those fetched (source.baseline_id), as a fix's PR commits a regression's two nights; noise
    records, peers, unlinked (--unlinked), as gates' evidence."""
    bucket = Bucket(config()["bucket"])
    records = sorted((load(name, bucket) for name in args.ids), key=lambda r: r["id"])
    if not args.unlinked:
        for before, after in zip([None] + records[:-1], records):
            after["source"]["baseline_id"] = before["id"] if before else None
    runs = ROOT / "profiles" / "runs"
    for record in records:
        path = runs / f"{record['id']}.json"
        path.write_text(json.dumps(record, indent=2) + "\n")
        print(path)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("run", help="Measure main's newest nightly build (the schedule's command).")
    p.add_argument("--noise", type=int, default=0, metavar="N",
                   help="Measure N noise records into noise/ (gates' input), not a night.")
    p.add_argument("--force", action="store_true", help="Measure even a commit already measured.")
    p.add_argument("--ci-run", default=None, help="This CI nightly run's artifacts, not the newest.")
    p.add_argument("--work", default=str(ROOT.parent), help="Where its scratch goes (the workspace).")
    p.add_argument("--dry-run", action="store_true", help="Print the records; write the bucket nothing.")
    p.add_argument("--keep", default=None, help="Copy the results' logs into this directory.")
    p.add_argument("--only", action="append", metavar="CASE", help="This case alone (with --dry-run).")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("record", help="A record of test-e2e.sh results directories.")
    p.add_argument("results", nargs="+")
    p.add_argument("--id", required=True)
    p.add_argument("--commit", required=True)
    p.add_argument("--host", required=True)
    p.add_argument("--build-config", required=True)
    p.add_argument("--command", required=True)
    p.add_argument("--notes", default="")
    p.set_defaults(func=cmd_record)

    p = sub.add_parser("compare", help="The regressions of CAND past BASE, by profiles/nightly.json's gates.")
    p.add_argument("base")
    p.add_argument("cand")
    p.set_defaults(func=cmd_compare)

    p = sub.add_parser("gates", help="Gates from noise records (one build's; default: the bucket's).")
    p.add_argument("records", nargs="*")
    p.set_defaults(func=cmd_gates)

    p = sub.add_parser("list", help="The bucket's keys.")
    p.add_argument("--prefix", default="runs/")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("fetch", help="Nights from the bucket into profiles/runs, linked.")
    p.add_argument("ids", nargs="+")
    p.add_argument("--unlinked", action="store_true", help="Peers, as noise records are: no links.")
    p.set_defaults(func=cmd_fetch)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
