#!/usr/bin/env python3
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Validate, list, inspect, and compare structured profiling runs under profiles/.

Every profiling run lives at `profiles/runs/<id>.json` and must strictly conform to
`CURRENT_SCHEMA_VERSION`. When the profiling schema evolves, bump `CURRENT_SCHEMA_VERSION`,
update `profiles/schema.json` and `profiles/SCHEMA.md`, and rewrite EVERY existing file under
`profiles/runs/*.json` in the same change so historical runs stay uniformly comparable.
"""

import argparse
import json
import math
import re
import sys
from pathlib import Path

CURRENT_SCHEMA_VERSION = 2

ROOT = Path(__file__).resolve().parent.parent
PROFILES_DIR = ROOT / "profiles"

VALID_KINDS = {"benchmark", "microbench", "profile", "e2e", "simulation"}
VALID_UNITS = {
    "ns",
    "us",
    "ms",
    "s",
    "ops/s",
    "rows/s",
    "MiB/s",
    "GiB/s",
    "B",
    "KiB",
    "MiB",
    "GiB",
    "B/op",
    "allocs/op",
    "ratio",
    "count",
    "%",
}
VALID_DIRECTIONS = {"lower_is_better", "higher_is_better", "informational"}

ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
TS_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
COMMIT_RE = re.compile(r"^[0-9a-f]{7,40}$")

TOP_REQUIRED = {
    "schema_version",
    "id",
    "recorded_at",
    "kind",
    "title",
    "tags",
    "source",
    "environment",
    "command",
    "cases",
}
TOP_ALLOWED = TOP_REQUIRED | {"notes"}

SOURCE_REQUIRED = {"commit", "branch", "dirty"}
SOURCE_ALLOWED = SOURCE_REQUIRED | {"pr", "board_task", "baseline_id"}

ENV_REQUIRED = {
    "host",
    "arch",
    "os",
    "kernel",
    "cpu_model",
    "cpus",
    "filesystem",
    "isolated_bench",
    "build_config",
}
ENV_ALLOWED = ENV_REQUIRED

CASE_REQUIRED = {"suite", "name", "metrics"}
CASE_ALLOWED = CASE_REQUIRED | {"parameters", "breakdown", "hotspots"}

METRIC_REQUIRED = {"name", "value", "unit", "direction"}
METRIC_ALLOWED = METRIC_REQUIRED | {"samples"}

BREAKDOWN_REQUIRED = {"phase", "mean_us"}
BREAKDOWN_ALLOWED = BREAKDOWN_REQUIRED | {"p50_us", "p99_us", "share_pct"}

HOTSPOT_REQUIRED = {"symbol", "self_pct"}
HOTSPOT_ALLOWED = HOTSPOT_REQUIRED | {"inclusive_pct", "samples", "metric"}


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _is_finite_number(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def _is_nonempty_str(v):
    return isinstance(v, str) and len(v) > 0


def _check_keys(obj, required, allowed, ctx, errors):
    if not isinstance(obj, dict):
        errors.append(f"{ctx}: expected object, got {type(obj).__name__}")
        return False
    missing = sorted(required - set(obj.keys()))
    extra = sorted(set(obj.keys()) - allowed)
    if missing:
        errors.append(f"{ctx}: missing required field(s): {', '.join(missing)}")
    if extra:
        errors.append(f"{ctx}: unknown field(s): {', '.join(extra)}")
    return not missing and not extra


def validate_record(data, expected_id=None, ctx="<record>"):
    """Return a list of schema validation errors for a single parsed run record."""
    errors = []
    if not _check_keys(data, TOP_REQUIRED, TOP_ALLOWED, ctx, errors):
        if not isinstance(data, dict):
            return errors

    ver = data.get("schema_version")
    if not _is_int(ver) or ver != CURRENT_SCHEMA_VERSION:
        errors.append(
            f"{ctx}.schema_version: expected {CURRENT_SCHEMA_VERSION}, got {ver!r} "
            f"(rewrite old records when evolving the schema)"
        )

    rid = data.get("id")
    if not isinstance(rid, str) or not ID_RE.match(rid):
        errors.append(f"{ctx}.id: invalid identifier {rid!r}")
    elif expected_id is not None and rid != expected_id:
        errors.append(f"{ctx}.id: {rid!r} does not match filename stem {expected_id!r}")

    recorded_at = data.get("recorded_at")
    if not isinstance(recorded_at, str) or not TS_RE.match(recorded_at):
        errors.append(f"{ctx}.recorded_at: expected UTC ISO-8601 YYYY-MM-DDTHH:MM:SSZ, got {recorded_at!r}")

    kind = data.get("kind")
    if kind not in VALID_KINDS:
        errors.append(f"{ctx}.kind: expected one of {sorted(VALID_KINDS)}, got {kind!r}")

    if not _is_nonempty_str(data.get("title")):
        errors.append(f"{ctx}.title: must be a non-empty string")

    tags = data.get("tags")
    if not isinstance(tags, list) or not all(isinstance(t, str) and ID_RE.match(t) for t in tags):
        errors.append(f"{ctx}.tags: must be a list of kebab-case strings")

    if not _is_nonempty_str(data.get("command")):
        errors.append(f"{ctx}.command: must be a non-empty string")

    if "notes" in data and not isinstance(data["notes"], str):
        errors.append(f"{ctx}.notes: must be a string")

    # source
    src = data.get("source")
    if isinstance(src, dict):
        _check_keys(src, SOURCE_REQUIRED, SOURCE_ALLOWED, f"{ctx}.source", errors)
        commit = src.get("commit")
        if not isinstance(commit, str) or not COMMIT_RE.match(commit):
            errors.append(f"{ctx}.source.commit: expected 7-40 lowercase hex chars, got {commit!r}")
        if not _is_nonempty_str(src.get("branch")):
            errors.append(f"{ctx}.source.branch: must be a non-empty string")
        if not isinstance(src.get("dirty"), bool):
            errors.append(f"{ctx}.source.dirty: must be a boolean")
        for opt_int in ("pr", "board_task"):
            if opt_int in src and src[opt_int] is not None:
                if not _is_int(src[opt_int]) or src[opt_int] < 1:
                    errors.append(f"{ctx}.source.{opt_int}: must be a positive integer or null")
        if "baseline_id" in src and src["baseline_id"] is not None:
            if not isinstance(src["baseline_id"], str) or not ID_RE.match(src["baseline_id"]):
                errors.append(f"{ctx}.source.baseline_id: invalid id {src['baseline_id']!r}")
    else:
        errors.append(f"{ctx}.source: must be an object")

    # environment
    env = data.get("environment")
    if isinstance(env, dict):
        _check_keys(env, ENV_REQUIRED, ENV_ALLOWED, f"{ctx}.environment", errors)
        for sfield in ("host", "arch", "os", "kernel", "cpu_model", "filesystem", "build_config"):
            if not _is_nonempty_str(env.get(sfield)):
                errors.append(f"{ctx}.environment.{sfield}: must be a non-empty string")
        if not _is_int(env.get("cpus")) or env["cpus"] < 1:
            errors.append(f"{ctx}.environment.cpus: must be an integer >= 1")
        if not isinstance(env.get("isolated_bench"), bool):
            errors.append(f"{ctx}.environment.isolated_bench: must be a boolean")
    else:
        errors.append(f"{ctx}.environment: must be an object")

    # cases
    cases = data.get("cases")
    if not isinstance(cases, list) or len(cases) == 0:
        errors.append(f"{ctx}.cases: must be a non-empty list")
        return errors

    seen_cases = set()
    for ci, case in enumerate(cases):
        cctx = f"{ctx}.cases[{ci}]"
        if not isinstance(case, dict):
            errors.append(f"{cctx}: expected object")
            continue
        _check_keys(case, CASE_REQUIRED, CASE_ALLOWED, cctx, errors)
        suite = case.get("suite")
        name = case.get("name")
        if not _is_nonempty_str(suite):
            errors.append(f"{cctx}.suite: must be a non-empty string")
        if not _is_nonempty_str(name):
            errors.append(f"{cctx}.name: must be a non-empty string")
        if _is_nonempty_str(suite) and _is_nonempty_str(name):
            key = (suite, name)
            if key in seen_cases:
                errors.append(f"{cctx}: duplicate case ({suite!r}, {name!r})")
            seen_cases.add(key)

        if "parameters" in case:
            params = case["parameters"]
            if not isinstance(params, dict):
                errors.append(f"{cctx}.parameters: must be an object")
            else:
                for pk, pv in params.items():
                    if not isinstance(pk, str):
                        errors.append(f"{cctx}.parameters: keys must be strings")
                    if pv is not None and not isinstance(pv, (str, bool, int, float)):
                        errors.append(f"{cctx}.parameters.{pk}: value must be scalar or null")
                    elif isinstance(pv, float) and not math.isfinite(pv):
                        errors.append(f"{cctx}.parameters.{pk}: float must be finite")

        metrics = case.get("metrics")
        if not isinstance(metrics, list) or len(metrics) == 0:
            errors.append(f"{cctx}.metrics: must be a non-empty list")
        else:
            seen_metrics = set()
            for mi, metric in enumerate(metrics):
                mctx = f"{cctx}.metrics[{mi}]"
                if not isinstance(metric, dict):
                    errors.append(f"{mctx}: expected object")
                    continue
                _check_keys(metric, METRIC_REQUIRED, METRIC_ALLOWED, mctx, errors)
                mname = metric.get("name")
                if not _is_nonempty_str(mname):
                    errors.append(f"{mctx}.name: must be a non-empty string")
                elif mname in seen_metrics:
                    errors.append(f"{mctx}.name: duplicate metric {mname!r} in case")
                else:
                    seen_metrics.add(mname)
                if not _is_finite_number(metric.get("value")):
                    errors.append(f"{mctx}.value: must be a finite number")
                if metric.get("unit") not in VALID_UNITS:
                    errors.append(
                        f"{mctx}.unit: expected one of {sorted(VALID_UNITS)}, got {metric.get('unit')!r}"
                    )
                if metric.get("direction") not in VALID_DIRECTIONS:
                    errors.append(
                        f"{mctx}.direction: expected one of {sorted(VALID_DIRECTIONS)}, "
                        f"got {metric.get('direction')!r}"
                    )
                if "samples" in metric:
                    samples = metric["samples"]
                    if (
                        not isinstance(samples, list)
                        or len(samples) == 0
                        or not all(_is_finite_number(v) for v in samples)
                    ):
                        errors.append(f"{mctx}.samples: must be a non-empty list of finite numbers")
                    elif _is_finite_number(metric.get("value")) and not (
                        min(samples) <= metric["value"] <= max(samples)
                    ):
                        errors.append(
                            f"{mctx}.value: {metric['value']!r} is outside its samples' range "
                            f"[{min(samples)!r}, {max(samples)!r}]"
                        )

        if "breakdown" in case:
            bd = case["breakdown"]
            if not isinstance(bd, list):
                errors.append(f"{cctx}.breakdown: must be a list")
            else:
                for bi, phase in enumerate(bd):
                    bctx = f"{cctx}.breakdown[{bi}]"
                    if not isinstance(phase, dict):
                        errors.append(f"{bctx}: expected object")
                        continue
                    _check_keys(phase, BREAKDOWN_REQUIRED, BREAKDOWN_ALLOWED, bctx, errors)
                    if not _is_nonempty_str(phase.get("phase")):
                        errors.append(f"{bctx}.phase: must be a non-empty string")
                    for numf in ("mean_us", "p50_us", "p99_us"):
                        if numf in phase and (not _is_finite_number(phase[numf]) or phase[numf] < 0):
                            errors.append(f"{bctx}.{numf}: must be a non-negative finite number")
                    if "share_pct" in phase:
                        sp = phase["share_pct"]
                        if not _is_finite_number(sp) or sp < 0 or sp > 100:
                            errors.append(f"{bctx}.share_pct: must be in [0, 100]")

        if "hotspots" in case:
            hs = case["hotspots"]
            if not isinstance(hs, list):
                errors.append(f"{cctx}.hotspots: must be a list")
            else:
                for hi, spot in enumerate(hs):
                    hctx = f"{cctx}.hotspots[{hi}]"
                    if not isinstance(spot, dict):
                        errors.append(f"{hctx}: expected object")
                        continue
                    _check_keys(spot, HOTSPOT_REQUIRED, HOTSPOT_ALLOWED, hctx, errors)
                    if not _is_nonempty_str(spot.get("symbol")):
                        errors.append(f"{hctx}.symbol: must be a non-empty string")
                    for pctf in ("self_pct", "inclusive_pct"):
                        if pctf in spot:
                            v = spot[pctf]
                            if not _is_finite_number(v) or v < 0 or v > 100:
                                errors.append(f"{hctx}.{pctf}: must be in [0, 100]")
                    if "samples" in spot and (not _is_int(spot["samples"]) or spot["samples"] < 0):
                        errors.append(f"{hctx}.samples: must be a non-negative integer")
                    if "metric" in spot and not _is_nonempty_str(spot["metric"]):
                        errors.append(f"{hctx}.metric: must be a non-empty string")

    return errors


def validate_store(profiles_dir):
    """Validate schema.json and every run record under profiles_dir/runs/."""
    errors = []
    schema_path = profiles_dir / "schema.json"
    if not schema_path.exists():
        errors.append(f"{schema_path}: missing schema.json")
    else:
        try:
            schema = json.loads(schema_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f"{schema_path}: invalid JSON: {exc}")
        else:
            const_ver = (
                schema.get("properties", {}).get("schema_version", {}).get("const")
                if isinstance(schema, dict)
                else None
            )
            if const_ver != CURRENT_SCHEMA_VERSION:
                errors.append(
                    f"{schema_path}: properties.schema_version.const={const_ver!r} "
                    f"!= CURRENT_SCHEMA_VERSION={CURRENT_SCHEMA_VERSION}"
                )

    runs_dir = profiles_dir / "runs"
    records = {}
    if runs_dir.exists():
        for path in sorted(runs_dir.iterdir()):
            if path.name.startswith("."):
                continue
            if path.suffix != ".json":
                errors.append(f"{path}: unexpected non-JSON file in runs/")
                continue
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                errors.append(f"{path}: invalid JSON: {exc}")
                continue
            rec_errors = validate_record(data, expected_id=path.stem, ctx=path.name)
            errors.extend(rec_errors)
            if isinstance(data, dict) and isinstance(data.get("id"), str):
                records[data["id"]] = data

    # Verify cross-run baseline_id links resolve to existing runs.
    for rid, data in sorted(records.items()):
        src = data.get("source")
        if isinstance(src, dict):
            base = src.get("baseline_id")
            if base is not None:
                if base == rid:
                    errors.append(f"{rid}.json: source.baseline_id cannot reference itself")
                elif base not in records:
                    errors.append(
                        f"{rid}.json: source.baseline_id {base!r} does not exist in runs/"
                    )

    return errors, records


def load_run(profiles_dir, run_id_or_path):
    p = Path(run_id_or_path)
    if p.exists() and p.is_file():
        return json.loads(p.read_text(encoding="utf-8"))
    candidate = profiles_dir / "runs" / f"{run_id_or_path}.json"
    if candidate.exists():
        return json.loads(candidate.read_text(encoding="utf-8"))
    raise SystemExit(f"profile run not found: {run_id_or_path}")


def spread_pct(metric):
    """How far a metric's samples spread: their range as a share of its value, in percent; None
    without two samples or with a value of 0."""
    samples = metric.get("samples") or []
    if len(samples) < 2 or metric["value"] == 0:
        return None
    return (max(samples) - min(samples)) / abs(metric["value"]) * 100.0


def compare_runs(left, right, suite_filter=None):
    """Compare two validated runs by (suite, case.name, metric.name)."""
    warnings = []
    for key in ("host", "arch", "os", "build_config", "isolated_bench"):
        lv = left["environment"].get(key)
        rv = right["environment"].get(key)
        if lv != rv:
            warnings.append(f"environment.{key} differs: {lv!r} vs {rv!r}")

    def index(run):
        out = {}
        for case in run["cases"]:
            if suite_filter and case["suite"] != suite_filter:
                continue
            for m in case["metrics"]:
                out[(case["suite"], case["name"], m["name"])] = m
        return out

    lm = index(left)
    rm = index(right)
    rows = []
    for key in sorted(set(lm.keys()) & set(rm.keys())):
        suite, case_name, metric_name = key
        a, b = lm[key], rm[key]
        if a["unit"] != b["unit"]:
            warnings.append(
                f"unit mismatch for {suite}/{case_name}/{metric_name}: {a['unit']} vs {b['unit']}"
            )
            continue
        av, bv = float(a["value"]), float(b["value"])
        direction = a["direction"]
        pct = ((bv - av) / av * 100.0) if av != 0.0 else None
        if direction == "higher_is_better":
            speedup = (bv / av) if av != 0.0 else None
        elif direction == "lower_is_better":
            speedup = (av / bv) if bv != 0.0 else None
        else:
            speedup = None
        rows.append(
            {
                "suite": suite,
                "case": case_name,
                "metric": metric_name,
                "unit": a["unit"],
                "direction": direction,
                "left": av,
                "right": bv,
                "delta_pct": pct,
                "speedup": speedup,
                "left_spread_pct": spread_pct(a),
                "right_spread_pct": spread_pct(b),
            }
        )
    return {"left_id": left["id"], "right_id": right["id"], "warnings": warnings, "rows": rows}


def _fmt_num(v):
    if abs(v) >= 1000:
        return f"{v:,.1f}"
    if abs(v) >= 10:
        return f"{v:.1f}"
    return f"{v:.2f}"


def format_comparison_md(cmp):
    lines = [
        f"## Profile comparison: `{cmp['left_id']}` -> `{cmp['right_id']}`",
        "",
    ]
    for w in cmp["warnings"]:
        lines.append(f"> Warning: {w}")
    if cmp["warnings"]:
        lines.append("")
    # Each side's spread, where its metrics have samples: how much of a delta is noise.
    spreads = any(
        r["left_spread_pct"] is not None or r["right_spread_pct"] is not None for r in cmp["rows"]
    )
    header = "| Suite | Case | Metric | Unit | Baseline | Candidate | Delta | Speedup |"
    rule = "|---|---|---|---|---:|---:|---:|---:|"
    if spreads:
        header += " Spread (base / cand) |"
        rule += "---:|"
    lines.append(header)
    lines.append(rule)

    def spread(v):
        return f"{v:.1f}%" if v is not None else "–"

    for r in cmp["rows"]:
        pct = f"{r['delta_pct']:+.1f}%" if r["delta_pct"] is not None else "n/a"
        spd = f"{r['speedup']:.2f}x" if r["speedup"] is not None else "–"
        line = (
            f"| {r['suite']} | {r['case']} | {r['metric']} | {r['unit']} "
            f"| {_fmt_num(r['left'])} | {_fmt_num(r['right'])} | {pct} | {spd} |"
        )
        if spreads:
            line += f" {spread(r['left_spread_pct'])} / {spread(r['right_spread_pct'])} |"
        lines.append(line)
    return "\n".join(lines) + "\n"


def cmd_validate(args):
    errors, records = validate_store(Path(args.dir))
    if errors:
        for e in errors:
            print(f"ERROR: {e}", file=sys.stderr)
        return 1
    print(f"OK: schema v{CURRENT_SCHEMA_VERSION}, {len(records)} run(s) valid.")
    return 0


def cmd_list(args):
    errors, records = validate_store(Path(args.dir))
    if errors:
        for e in errors:
            print(f"ERROR: {e}", file=sys.stderr)
        return 1
    if not records:
        print("No profiling runs recorded yet.")
        return 0
    rows = sorted(records.values(), key=lambda r: (r["recorded_at"], r["id"]))
    print("| ID | Recorded | Kind | Commit | Host | Cases | Title |")
    print("|---|---|---|---|---|---:|---|")
    for r in rows:
        print(
            f"| {r['id']} | {r['recorded_at']} | {r['kind']} | {r['source']['commit'][:9]} "
            f"| {r['environment']['host']} | {len(r['cases'])} | {r['title']} |"
        )
    return 0


def cmd_show(args):
    run = load_run(Path(args.dir), args.run)
    print(f"# {run['title']} (`{run['id']}`)")
    print(
        f"- Recorded: {run['recorded_at']} | Kind: {run['kind']} | "
        f"Commit: `{run['source']['commit']}` ({run['source']['branch']})"
    )
    env = run["environment"]
    print(
        f"- Host: `{env['host']}` ({env['arch']}, {env['cpus']} CPUs, {env['cpu_model']}, "
        f"{env['filesystem']}, isolated={env['isolated_bench']}, build=`{env['build_config']}`)"
    )
    print(f"- Command: `{run['command']}`\n")
    for case in run["cases"]:
        print(f"### {case['suite']} / {case['name']}")
        for m in case["metrics"]:
            spread = spread_pct(m)
            noise = f", spread {spread:.1f}% of {len(m['samples'])}" if spread is not None else ""
            print(f"  - {m['name']}: {_fmt_num(m['value'])} {m['unit']} ({m['direction']}{noise})")
        if case.get("breakdown"):
            parts = ", ".join(
                f"{p['phase']}={_fmt_num(p['mean_us'])}us"
                + (f" ({p['share_pct']:.1f}%)" if "share_pct" in p else "")
                for p in case["breakdown"]
            )
            print(f"  - breakdown: {parts}")
        if case.get("hotspots"):
            spots = ", ".join(f"{h['symbol']}={h['self_pct']:.1f}%" for h in case["hotspots"][:5])
            print(f"  - hotspots: {spots}")
    if run.get("notes"):
        print(f"\nNotes: {run['notes']}")
    return 0


def cmd_compare(args):
    pdir = Path(args.dir)
    left = load_run(pdir, args.left)
    right = load_run(pdir, args.right)
    cmp = compare_runs(left, right, suite_filter=args.suite)
    if args.format == "json":
        print(json.dumps(cmp, indent=2))
    else:
        print(format_comparison_md(cmp), end="")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="Manage structured profiling runs in profiles/.")
    parser.add_argument("--dir", default=str(PROFILES_DIR), help="Path to profiles directory.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_val = sub.add_parser("validate", help="Validate schema.json and all runs/*.json.")
    p_val.set_defaults(func=cmd_validate)

    p_ls = sub.add_parser("list", help="List all recorded runs.")
    p_ls.set_defaults(func=cmd_list)

    p_show = sub.add_parser("show", help="Inspect one run.")
    p_show.add_argument("run", help="Run id or path to JSON file.")
    p_show.set_defaults(func=cmd_show)

    p_cmp = sub.add_parser("compare", help="Compare two runs side by side.")
    p_cmp.add_argument("left", help="Baseline run id or path.")
    p_cmp.add_argument("right", help="Candidate run id or path.")
    p_cmp.add_argument("--suite", default=None, help="Filter to a single suite.")
    p_cmp.add_argument("--format", choices=["md", "json"], default="md")
    p_cmp.set_defaults(func=cmd_compare)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
