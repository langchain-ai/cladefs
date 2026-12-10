# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Shared helpers for Bazel Rust test execution (used by scripts/test.sh, .github/workflows/ci.yml,
# .github/workflows/hunt.yml, and scripts/test-{rustfs,azurite,local-kms,openbao}.sh).

# Reject unrecognized extra arguments passed to Linux Bazel test entrypoints instead of silently
# ignoring them (e.g. a cargo-nextest filter flag that would otherwise run the whole suite).
# Accepts `--no-fail-fast` (already the default via `bazel test --keep_going`).
#
# Usage:
#   bazel_check_test_args CALLER [ARGS...]
bazel_check_test_args() {
    local caller="$1"
    shift
    local arg
    for arg in "$@"; do
        case "$arg" in
            --no-fail-fast)
                ;;
            *)
                echo "$caller: unexpected argument '$arg' under Bazel (only --no-fail-fast is accepted; use \`bazel test --test_filter=...\` to filter individual tests)" >&2
                return 2
                ;;
        esac
    done
}

# Build Bazel Rust test targets and run a regex-filtered subset of their tests directly, inheriting
# each target's own Bazel `env` and `args` attributes.
#
# Usage:
#   bazel_run_filtered_tests [OPTIONS] REGEX TARGET...
#
# Options:
#   --config CFG       Pass `--config=CFG` to bazel build / cquery (repeatable)
#   --ignored-only     List and run only `#[ignore]` tests
#   --include-ignored  List and run both normal and `#[ignore]` tests
#   --sudo             Execute matched test binaries under `sudo --preserve-env`
#   --sequential       Run matched tests one at a time (default: parallel)
#   --allow-empty      Do not fail if REGEX matches zero tests
#   --nocapture        Print stdout and stderr of passing tests as well as failures
bazel_run_filtered_tests() {
    local -a bazel_configs=()
    local ignored_mode="normal"
    local use_sudo=0
    local sequential=0
    local allow_empty=0
    local nocapture=0
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --config)
                bazel_configs+=("--config=$2")
                shift 2
                ;;
            --config=*)
                bazel_configs+=("$1")
                shift
                ;;
            --ignored-only)
                ignored_mode="only"
                shift
                ;;
            --include-ignored)
                ignored_mode="all"
                shift
                ;;
            --sudo)
                use_sudo=1
                shift
                ;;
            --sequential)
                sequential=1
                shift
                ;;
            --allow-empty)
                allow_empty=1
                shift
                ;;
            --nocapture)
                nocapture=1
                shift
                ;;
            --)
                shift
                break
                ;;
            -*)
                echo "bazel_run_filtered_tests: unknown option $1" >&2
                return 2
                ;;
            *)
                break
                ;;
        esac
    done
    local regex="$1"
    shift
    local -a targets=("$@")
    if (( ${#targets[@]} == 0 )); then
        echo "bazel_run_filtered_tests: no Bazel targets provided" >&2
        return 2
    fi

    bazel build ${bazel_configs[@]+"${bazel_configs[@]}"} "${targets[@]}"

    local -a specs=()
    local target bin xml
    for target in "${targets[@]}"; do
        bin="$(bazel cquery ${bazel_configs[@]+"${bazel_configs[@]}"} --output=files "$target" 2>/dev/null | head -n 1)"
        if [[ -z $bin || ! -x $bin ]]; then
            echo "bazel_run_filtered_tests: failed to locate executable for $target (got '$bin')" >&2
            return 1
        fi
        xml="$(bazel query --output=xml "$target" 2>/dev/null)" || {
            echo "bazel_run_filtered_tests: bazel query --output=xml $target failed" >&2
            return 1
        }
        specs+=("$bin"$'\x1f'"$xml")
    done

    python3 - "$regex" "$ignored_mode" "$use_sudo" "$sequential" "$allow_empty" "$nocapture" "${specs[@]}" <<'PY'
import os, re, signal, subprocess, sys, threading
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed

regex = re.compile(sys.argv[1])
ignored_mode = sys.argv[2]
use_sudo = sys.argv[3] == "1"
sequential = sys.argv[4] == "1"
allow_empty = sys.argv[5] == "1"
nocapture = sys.argv[6] == "1"
raw_specs = sys.argv[7:]

def parse_target_meta(xml_text):
    root = ET.fromstring(xml_text)
    target_env = {}
    target_args = []
    rule = root.find("rule")
    if rule is not None:
        for child in rule:
            if child.tag == "dict" and child.attrib.get("name") == "env":
                for pair in child.findall("pair"):
                    elems = list(pair)
                    if len(elems) == 2 and "value" in elems[0].attrib and "value" in elems[1].attrib:
                        target_env[elems[0].attrib["value"]] = elems[1].attrib["value"]
            elif child.tag == "list" and child.attrib.get("name") == "args":
                for item in child.findall("string"):
                    if "value" in item.attrib:
                        target_args.append(item.attrib["value"])
    return target_env, target_args

targets = []
for raw in raw_specs:
    b, xml_text = raw.split("\x1f", 1)
    t_env, t_args = parse_target_meta(xml_text)
    targets.append((b, t_env, t_args))

list_flags = ["--list", "--format", "terse"]
run_flags = ["--exact", "--nocapture"]
if ignored_mode == "only":
    list_flags.append("--ignored")
    run_flags.append("--ignored")
elif ignored_mode == "all":
    list_flags.append("--include-ignored")
    run_flags.append("--include-ignored")

matched = []
for b, t_env, t_args in targets:
    listed = subprocess.run([b, *list_flags, *t_args], capture_output=True, text=True, check=False)
    if listed.returncode != 0:
        sys.stderr.write(listed.stdout + listed.stderr)
        sys.exit(listed.returncode)
    for line in listed.stdout.splitlines():
        if line.endswith(": test"):
            name = line[:-len(": test")]
            if regex.search(name):
                matched.append((b, t_env, name))

if not matched:
    if allow_empty:
        print(f"bazel_run_filtered_tests: 0 tests matched /{regex.pattern}/ (allowed)", file=sys.stderr)
        sys.exit(0)
    print(f"bazel_run_filtered_tests: 0 tests matched /{regex.pattern}/ across {[b for b, _, _ in targets]}", file=sys.stderr)
    sys.exit(1)

lock = threading.Lock()
active_pids = set()
stop_signal = []

def kill_pgid(pid):
    try:
        os.killpg(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass

def handle_signal(signum, _frame):
    stop_signal.append(signum)
    for pid in list(active_pids):
        kill_pgid(pid)

signal.signal(signal.SIGINT, handle_signal)
signal.signal(signal.SIGTERM, handle_signal)

def run_one(item):
    b, t_env, name = item
    if stop_signal:
        return b, name, 128 + stop_signal[0], "", "interrupted\n"
    env = dict(os.environ)
    for k, v in t_env.items():
        env.setdefault(k, v)
    abs_bin = os.path.abspath(b)
    runfiles_main = f"{abs_bin}.runfiles/_main"
    cwd = runfiles_main if os.path.isdir(runfiles_main) else os.getcwd()
    cmd = [abs_bin, *run_flags, name]
    if use_sudo and os.geteuid() != 0:
        cmd = ["sudo", "--preserve-env", "env", f"PATH={env.get('PATH', '')}", f"HOME={env.get('HOME', '')}", *cmd]
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    with lock:
        active_pids.add(proc.pid)
    if stop_signal:
        kill_pgid(proc.pid)
    try:
        out, err = proc.communicate()
        return b, name, proc.returncode, out, err
    finally:
        with lock:
            active_pids.discard(proc.pid)

workers = 1 if sequential else max(1, min(len(matched), os.cpu_count() or 4))
failures = []
with ThreadPoolExecutor(max_workers=workers) as pool:
    for fut in as_completed([pool.submit(run_one, item) for item in matched]):
        b, name, rc, out, err = fut.result()
        if rc != 0:
            failures.append((b, name, rc, out, err))
        elif nocapture:
            print(f"PASS {b} {name}", flush=True)
            if out:
                sys.stdout.write(out)
                sys.stdout.flush()
            if err:
                sys.stderr.write(err)
                sys.stderr.flush()

if stop_signal:
    sys.exit(128 + stop_signal[0])

for b, name, rc, out, err in sorted(failures):
    print(f"FAIL {b} {name} (exit {rc}):", file=sys.stderr)
    if out:
        sys.stderr.write(out)
    if err:
        sys.stderr.write(err)

print(f"bazel_run_filtered_tests: {len(matched) - len(failures)}/{len(matched)} passed", file=sys.stderr)
sys.exit(1 if failures else 0)
PY
}
