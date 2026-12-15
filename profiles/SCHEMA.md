# Structured Profiling Store (`profiles/`)

`profiles/` is cladefs's structured, machine-comparable repository store for benchmark, latency,
throughput, allocation, and CPU/phase profiling runs. Every run lives in its own JSON file under
`profiles/runs/<id>.json` so branches never collide on one append-only log, while
`scripts/profiles.py` validates every record and compares runs side by side.

## Current Schema Version: `2`

The machine-readable schema lives in [`schema.json`](schema.json) and is enforced in CI by
`scripts/profiles.py validate` (tested via `//scripts/tests:test_profiles`).

### Top-Level Fields

| Field | Type | Required | Description |
|---|---|---:|---|
| `schema_version` | `integer` | yes | Must equal the current schema version (`2`). Older versions are never allowed to remain in `profiles/runs/`. |
| `id` | `string` | yes | Unique kebab-case run identifier matching the filename (`profiles/runs/<id>.json`), e.g. `2026-12-08-wal-baseline-main`. |
| `recorded_at` | `string` | yes | UTC ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SSZ`). |
| `kind` | `string` | yes | One of `benchmark`, `microbench`, `profile`, `e2e`, `simulation`. |
| `title` | `string` | yes | Short human-readable description of what was measured. |
| `tags` | `string[]` | yes | Searchable lowercase kebab-case tags (e.g. `["wal", "fsync", "baseline"]`). |
| `source` | `object` | yes | Provenance: `commit` (full or short hex SHA), `branch`, `dirty` (bool), and optional `pr` (int), `board_task` (int), `baseline_id` (existing run `id` or `null`). |
| `environment` | `object` | yes | Hardware/build context: `host`, `arch`, `os`, `kernel`, `cpu_model`, `cpus` (int), `filesystem`, `isolated_bench` (bool), `build_config` (e.g. `bazel --config=release`). |
| `command` | `string` | yes | Exact reproducible command (or script) used to collect this run. |
| `cases` | `Case[]` | yes | Non-empty list of measured cases. |
| `notes` | `string` | no | Free-form methodology notes, caveats, or takeaways. Never put structured measurements only in `notes`. |

### `Case` Object

| Field | Type | Required | Description |
|---|---|---:|---|
| `suite` | `string` | yes | Benchmark/profiler suite name (e.g. `wal-bench`, `sqlite-bench`, `cladefsd-mapbench`, `fs-bench`). |
| `name` | `string` | yes | Case name unique within `(suite, name)` of the run (e.g. `daemon/commit`, `single-cell-4k-fsync`). |
| `parameters` | `object` | no | Key-value workload configuration (`string`, `number`, `bool`, or `null` values) so A/B runs remain self-describing. |
| `metrics` | `Metric[]` | yes | Non-empty list of typed scalar measurements. |
| `breakdown` | `Phase[]` | no | Optional per-phase latency breakdown: `phase` (str), `mean_us` (number), optional `p50_us`, `p99_us`, `share_pct`. |
| `hotspots` | `Hotspot[]` | no | Optional CPU/alloc/off-CPU profiler hotspots: `symbol` (str), `self_pct` (number), optional `inclusive_pct`, `samples` (int), `metric` (str, e.g. `cpu`, `alloc_bytes`, `offcpu`). |

### `Metric` Object

| Field | Type | Required | Description |
|---|---|---:|---|
| `name` | `string` | yes | Metric name unique within the case (e.g. `throughput`, `latency_mean`, `latency_p50`, `latency_p99`, `latency_max`, `cpu_per_op`, `allocs_per_op`, `bytes_per_op`, `peak_kib`, `disk_bytes`, `write_amp`). |
| `value` | `number` | yes | Finite JSON number. |
| `unit` | `string` | yes | Canonical unit: `ns`, `us`, `ms`, `s`, `ops/s`, `rows/s`, `MiB/s`, `GiB/s`, `B`, `KiB`, `MiB`, `GiB`, `B/op`, `allocs/op`, `ratio`, `count`, `%`. |
| `direction` | `string` | yes | `lower_is_better`, `higher_is_better`, or `informational`. |
| `samples` | `number[]` | no | Each repeat's value, in the order measured, when the case was repeated; `value` summarises them (the median, for the [perf nightly](NIGHTLY.md)) and lies within their range. `compare` shows each side's spread (range over value) beside the delta. |

## Evolution & Full-Rewrite Rule (Mandatory for All Agents)

This schema is **living**, not frozen (unlike `formats/`): it is expected to evolve as cladefs adds
new kinds of profiling (hardware PMU counters, flamegraph trees, multi-node cluster timelines,
memory-growth curves, lock-contention profiles, kernel ftrace/bpftrace histograms, etc.).

Whenever a new profiling need does not fit cleanly into the current schema:

1. **Evolve the schema explicitly** instead of stuffing structured data into `notes` or weakening
   validation:
   - Increment `CURRENT_SCHEMA_VERSION` in `scripts/profiles.py`.
   - Update `profiles/schema.json` and this `profiles/SCHEMA.md` (including the changelog below).
   - Update `scripts/profiles.py` validation and comparison logic to understand the new structure.
2. **Rewrite ALL existing records in `profiles/runs/*.json` in the same commit** to conform to the
   new `schema_version`:
   - Never leave older `schema_version` records behind.
   - Never keep multi-version legacy compatibility branches in `scripts/profiles.py validate`.
   - Preserve every historical measurement losslessly (fill new optional fields as omitted/`null` or
     derive new required fields deterministically).
3. **Validate before committing**:
   - Run `python3 scripts/profiles.py validate` and `bazel test //scripts/tests:test_profiles`.

## CLI Usage

```sh
# Validate schema + every file in profiles/runs/
python3 scripts/profiles.py validate

# List all stored profiling runs
python3 scripts/profiles.py list

# Inspect one run
python3 scripts/profiles.py show <run-id>

# Compare two runs side by side (markdown or json)
python3 scripts/profiles.py compare <baseline-id> <candidate-id>
python3 scripts/profiles.py compare <baseline-id> <candidate-id> --suite wal-bench --format md
```

## Schema Changelog

- **v2 (2026-12-15, board 17470):** `Metric.samples`, the repeats' values behind a summarised
  `value`, so that a comparison can tell a change from noise (the perf nightly's gates); `compare`
  reports each side's spread. Every v1 record became v2 unchanged but for its `schema_version`
  (none had samples).
- **v1 (2026-12-08):** Initial structured profiling format supporting scalar typed `metrics`,
  per-case `parameters`, phase latency `breakdown`, profiler `hotspots`, explicit `source`
  provenance + `baseline_id` lineage, and `environment` metadata for cross-run comparison.
