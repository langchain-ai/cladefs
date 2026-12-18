# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Bzlmod repository extensions providing Cargo manifests and member deps for crate_universe.

1. `cargo_manifests.workspace`: Reads root `Cargo.toml`, every workspace member `Cargo.toml`,
   and `Cargo.lock`, then synthesizes:
   - a single canonical `Cargo.toml` containing only the unified third-party dependencies and
     features needed across the workspace (with `madsim-tokio` un-aliased, `fail/failpoints`
     stripped, and synthetic deps materialized for `//tools/bazel:*_lib` and `@firecracker_crates`),
   - a filtered `Cargo.lock` with all internal workspace packages replaced by the single
     synthetic root package, and
   - `members.json` capturing every workspace member's resolved external dependencies.

   Because `cargo_manifests` returns `mctx.extension_metadata(reproducible = True)`, Bazel
   never records it in `MODULE.bazel.lock`; `crate.from_cargo` only hashes the canonical
   `Cargo.toml` and filtered `Cargo.lock`. Purely internal workspace edits or reusing an
   already-present third-party crate leave both files byte-for-byte identical, producing
   zero `MODULE.bazel.lock` churn.

2. `cargo_member_deps.workspace`: Reproducible companion extension that combines
   `@cladefs_cargo_manifests//:members.json` with proc-macro classification and platform
   conditions from `@crates//:crates.bzl` to generate `@cladefs_crate_deps//:defs.bzl`
   (`all_crate_deps`, `aliases`, `crate_deps`, `crate_edition`) without putting per-member
   dependency tables into `MODULE.bazel.lock`.

3. `cargo_manifests.{firecracker,tlx,sashiko}`: Mirror optional `vendor/*` Cargo workspaces
   inside external repos so isolated `crate_universe` repos never write into git submodules.
"""

# Synthetic external dependencies materialized in `@crates` so
# `//tools/bazel:{fail,madsim,madsim_tokio,madsim_tonic}_lib`, `shuttle`/`loom` targets,
# and `@firecracker_crates`' serde unification can reference them without editing workspace
# `Cargo.toml`. Each entry is `(toml_key, real_pkg, ver_prefix, default_features, features)`.
_SYNTHETIC_EXTRA_DEPS = [
    ("ahash", "ahash", "0.8.", True, []),
    ("async-channel", "async-channel", "2.", True, []),
    ("async-stream", "async-stream", "0.3.", True, []),
    ("cfg-if", "cfg-if", "1.0.", True, []),
    ("chrono", "chrono", "0.4.", False, ["clock"]),
    ("downcast-rs", "downcast-rs", "1.2.", True, []),
    ("errno", "errno", "0.3.", True, []),
    ("futures-util", "futures-util", "0.3.", True, []),
    ("getrandom03", "getrandom", "0.3.", True, []),
    ("getrandom04", "getrandom", "0.4.", True, ["wasm_js"]),
    ("lazy_static", "lazy_static", "1.5.", True, []),
    ("loom", "loom", "0.7.", True, []),
    ("madsim-macros", "madsim-macros", "0.2.", True, []),
    ("naive-timer", "naive-timer", "0.2.", True, []),
    ("once_cell", "once_cell", "1.21.", True, []),
    ("panic-message", "panic-message", "0.3.", True, []),
    ("rand08", "rand", "0.8.", True, []),
    ("rand_xoshiro", "rand_xoshiro", "0.6.", True, []),
    ("real-tonic", "tonic", "0.14.", False, ["tls-aws-lc"]),
    ("rustversion", "rustversion", "1.", True, []),
    ("serde", "serde", "1.0.", True, ["rc"]),
    ("serde_core", "serde_core", "1.0.", True, []),
    ("serde_derive", "serde_derive", "1.0.", True, []),
    ("shuttle", "shuttle", "0.9.", True, []),
    ("spin", "spin", "0.9.", True, []),
    ("tokio-util", "tokio-util", "0.7.", True, ["codec"]),
    ("toml", "toml", "0.9.", True, []),
    ("tracing", "tracing", "0.1.", True, []),
    ("tracing-subscriber", "tracing-subscriber", "0.3.", True, []),
]

_SYNTHETIC_PACKAGE_NAME = "cladefs-workspace-deps"

_SUPPORTED_PLATFORM_METADATA = {
    "aarch64-apple-darwin": {
        "target_arch": "aarch64",
        "target_endian": "little",
        "target_env": "",
        "target_family": "unix",
        "target_os": "macos",
        "target_pointer_width": "64",
        "target_vendor": "apple",
    },
    "aarch64-unknown-linux-gnu": {
        "target_arch": "aarch64",
        "target_endian": "little",
        "target_env": "gnu",
        "target_family": "unix",
        "target_os": "linux",
        "target_pointer_width": "64",
        "target_vendor": "unknown",
    },
    "aarch64-unknown-linux-musl": {
        "target_arch": "aarch64",
        "target_endian": "little",
        "target_env": "musl",
        "target_family": "unix",
        "target_os": "linux",
        "target_pointer_width": "64",
        "target_vendor": "unknown",
    },
    "wasm32-unknown-unknown": {
        "target_arch": "wasm32",
        "target_endian": "little",
        "target_env": "",
        "target_family": "wasm",
        "target_os": "unknown",
        "target_pointer_width": "32",
        "target_vendor": "unknown",
    },
    "x86_64-apple-darwin": {
        "target_arch": "x86_64",
        "target_endian": "little",
        "target_env": "",
        "target_family": "unix",
        "target_os": "macos",
        "target_pointer_width": "64",
        "target_vendor": "apple",
    },
    "x86_64-unknown-linux-gnu": {
        "target_arch": "x86_64",
        "target_endian": "little",
        "target_env": "gnu",
        "target_family": "unix",
        "target_os": "linux",
        "target_pointer_width": "64",
        "target_vendor": "unknown",
    },
    "x86_64-unknown-linux-musl": {
        "target_arch": "x86_64",
        "target_endian": "little",
        "target_env": "musl",
        "target_family": "unix",
        "target_os": "linux",
        "target_pointer_width": "64",
        "target_vendor": "unknown",
    },
}

# Custom workspace cfgs that crate_universe always evaluates to false (never matched by target triples).
_KNOWN_FALSE_CFGS = ("madsim", "fuzz", "fuzzing", "rewind_cov")

# -----------------------------------------------------------------------------
# Pure Starlark iterative TOML parser (no recursion, no while loops)
# -----------------------------------------------------------------------------

def _toml_tokenize(text):
    tokens = []
    n = len(text)
    i = 0
    for _ in range(n + 1):
        if i >= n:
            break
        ch = text[i]
        if ch in (" ", "\t", "\r"):
            i += 1
            continue
        if ch == "\n":
            tokens.append(("NL", "\n"))
            i += 1
            continue
        if ch == "#":
            nl = text.find("\n", i)
            if nl < 0:
                break
            i = nl
            continue
        if ch == "[":
            tokens.append(("LBRACK", "["))
            i += 1
            continue
        if ch == "]":
            tokens.append(("RBRACK", "]"))
            i += 1
            continue
        if ch == "{":
            tokens.append(("LBRACE", "{"))
            i += 1
            continue
        if ch == "}":
            tokens.append(("RBRACE", "}"))
            i += 1
            continue
        if ch == "=":
            tokens.append(("EQ", "="))
            i += 1
            continue
        if ch == ",":
            tokens.append(("COMMA", ","))
            i += 1
            continue
        if ch == ".":
            tokens.append(("DOT", "."))
            i += 1
            continue
        if ch == '"':
            if text[i:i + 3] == '"""':
                i += 3
                if i < n and text[i] == "\n":
                    i += 1
                elif text[i:i + 2] == "\r\n":
                    i += 2
                end = text.find('"""', i)
                if end < 0:
                    fail("cargo_manifests: unterminated multiline basic string in TOML")
                tokens.append(("STR", text[i:end]))
                i = end + 3
                continue
            i += 1
            chars = []
            closed = False
            for _ in range(n - i + 1):
                if i >= n:
                    break
                c = text[i]
                if c == '"':
                    i += 1
                    closed = True
                    break
                if c == "\\" and i + 1 < n:
                    nxt = text[i + 1]
                    if nxt == "n":
                        chars.append("\n")
                    elif nxt == "r":
                        chars.append("\r")
                    elif nxt == "t":
                        chars.append("\t")
                    elif nxt == '"':
                        chars.append('"')
                    elif nxt == "\\":
                        chars.append("\\")
                    else:
                        chars.append(nxt)
                    i += 2
                else:
                    chars.append(c)
                    i += 1
            if not closed:
                fail("cargo_manifests: unterminated basic string in TOML")
            tokens.append(("STR", "".join(chars)))
            continue
        if ch == "'":
            if text[i:i + 3] == "'''":
                i += 3
                if i < n and text[i] == "\n":
                    i += 1
                elif text[i:i + 2] == "\r\n":
                    i += 2
                end = text.find("'''", i)
                if end < 0:
                    fail("cargo_manifests: unterminated multiline literal string in TOML")
                tokens.append(("STR", text[i:end]))
                i = end + 3
                continue
            end = text.find("'", i + 1)
            if end < 0:
                fail("cargo_manifests: unterminated literal string in TOML")
            tokens.append(("STR", text[i + 1:end]))
            i = end + 1
            continue
        # Bare key / number / boolean
        start = i
        for _ in range(n - i + 1):
            if i >= n:
                break
            c = text[i]
            if c in (" ", "\t", "\r", "\n", "#", "[", "]", "{", "}", "=", ",", ".", '"', "'"):
                break
            i += 1
        tokens.append(("BARE", text[start:i]))
    return tokens

def _toml_read_key_path(tokens, pos, stop_kinds):
    keys = []
    n = len(tokens)
    for _ in range(n - pos + 1):
        if pos >= n:
            break
        kind, val = tokens[pos]
        if kind in stop_kinds:
            break
        if kind in ("STR", "BARE"):
            keys.append(val)
            pos += 1
            if pos < n and tokens[pos][0] == "DOT":
                pos += 1
                continue
            break
        fail("cargo_manifests: unexpected token {} while reading TOML key path".format(tokens[pos]))
    return keys, pos

def _toml_set_dotted(table, key_path, value):
    cur = table
    for k in key_path[:-1]:
        if k not in cur or type(cur[k]) != "dict":
            cur[k] = {}
        cur = cur[k]
    cur[key_path[-1]] = value

def _toml_parse_value(tokens, pos):
    n = len(tokens)
    stack = []
    result = None
    has_result = False

    for _ in range(2 * (n - pos) + 64):
        if has_result:
            if not stack:
                return result, pos
            top = stack[-1]
            if top[0] == "array":
                top[1].append(result)
                has_result = False
                # Skip trailing comma / newlines
                for _ in range(n - pos + 1):
                    if pos < n and tokens[pos][0] in ("COMMA", "NL"):
                        pos += 1
                    else:
                        break
            else:
                _toml_set_dotted(top[1], top[2], result)
                top[2] = None
                has_result = False
                for _ in range(n - pos + 1):
                    if pos < n and tokens[pos][0] in ("COMMA", "NL"):
                        pos += 1
                    else:
                        break

        # Skip newlines when inside a container
        if stack:
            for _ in range(n - pos + 1):
                if pos < n and tokens[pos][0] == "NL":
                    pos += 1
                else:
                    break

        if pos >= n:
            fail("cargo_manifests: unexpected EOF while parsing TOML value")

        if stack and stack[-1][0] == "array":
            if tokens[pos][0] == "RBRACK":
                pos += 1
                result = stack.pop()[1]
                has_result = True
                continue
            if tokens[pos][0] == "COMMA":
                pos += 1
                continue

        if stack and stack[-1][0] == "table" and stack[-1][2] == None:
            if tokens[pos][0] == "RBRACE":
                pos += 1
                result = stack.pop()[1]
                has_result = True
                continue
            if tokens[pos][0] == "COMMA":
                pos += 1
                continue
            key_path, pos = _toml_read_key_path(tokens, pos, ("EQ",))
            if pos >= n or tokens[pos][0] != "EQ":
                fail("cargo_manifests: expected '=' in TOML inline table near {}".format(key_path))
            pos += 1
            stack[-1][2] = key_path
            continue

        kind, val = tokens[pos]
        if kind == "LBRACK":
            pos += 1
            stack.append(["array", []])
        elif kind == "LBRACE":
            pos += 1
            stack.append(["table", {}, None])
        elif kind == "STR":
            pos += 1
            result = val
            has_result = True
        elif kind == "BARE":
            pos += 1
            if val == "true":
                result = True
            elif val == "false":
                result = False
            else:
                result = val
            has_result = True
        else:
            fail("cargo_manifests: unexpected token {} in TOML value".format(tokens[pos]))

    fail("cargo_manifests: TOML value parser did not terminate")

def _parse_toml(text):
    tokens = _toml_tokenize(text)
    n = len(tokens)
    root = {}
    cur = root
    pos = 0

    for _ in range(n + 1):
        for _ in range(n - pos + 1):
            if pos < n and tokens[pos][0] == "NL":
                pos += 1
            else:
                break
        if pos >= n:
            break

        if tokens[pos][0] == "LBRACK":
            is_array = pos + 1 < n and tokens[pos + 1][0] == "LBRACK"
            pos += 2 if is_array else 1
            key_path, pos = _toml_read_key_path(tokens, pos, ("RBRACK",))
            if is_array:
                if pos + 1 >= n or tokens[pos][0] != "RBRACK" or tokens[pos + 1][0] != "RBRACK":
                    fail("cargo_manifests: expected ']]' after TOML array table {}".format(key_path))
                pos += 2
            else:
                if pos >= n or tokens[pos][0] != "RBRACK":
                    fail("cargo_manifests: expected ']' after TOML table {}".format(key_path))
                pos += 1

            node = root
            for k in key_path[:-1]:
                if k not in node:
                    node[k] = {}
                existing = node[k]
                if type(existing) == "list":
                    node = existing[-1]
                else:
                    node = existing
            last = key_path[-1]
            if is_array:
                if last not in node:
                    node[last] = []
                new_elem = {}
                node[last].append(new_elem)
                cur = new_elem
            else:
                if last not in node or type(node[last]) != "dict":
                    node[last] = {}
                cur = node[last]
            continue

        key_path, pos = _toml_read_key_path(tokens, pos, ("EQ",))
        if pos >= n or tokens[pos][0] != "EQ":
            fail("cargo_manifests: expected '=' after TOML key {}".format(key_path))
        pos += 1
        val, pos = _toml_parse_value(tokens, pos)
        _toml_set_dotted(cur, key_path, val)

    return root

# -----------------------------------------------------------------------------
# Cargo.lock parsing & canonical filtering
# -----------------------------------------------------------------------------

def _parse_cargo_lock(lock_text):
    parts = lock_text.split("[[package]]\n")
    header = parts[0]
    ext_blocks = []
    ext_versions = {}
    internal_names = {}
    member_lock_deps = {}

    for raw_block in parts[1:]:
        block = raw_block.rstrip("\n")
        pkg_name = None
        pkg_ver = None
        has_source = False
        deps = []
        in_deps = False
        for line in block.splitlines():
            if line.startswith('name = "'):
                pkg_name = line[len('name = "'):-1]
            elif line.startswith('version = "'):
                pkg_ver = line[len('version = "'):-1]
            elif line.startswith("source = "):
                has_source = True
            elif line == "dependencies = [":
                in_deps = True
            elif in_deps:
                if line == "]":
                    in_deps = False
                else:
                    s = line.strip().rstrip(",")
                    if s.startswith('"') and s.endswith('"'):
                        deps.append(s[1:-1])
        if pkg_name == None or pkg_ver == None:
            fail("cargo_manifests: malformed [[package]] block in Cargo.lock")
        if has_source:
            ext_versions.setdefault(pkg_name, []).append(pkg_ver)
            ext_blocks.append((pkg_name, pkg_ver, "[[package]]\n" + block))
        else:
            internal_names[pkg_name] = True
            dmap = {}
            for entry in deps:
                sp = entry.split(" ")
                dname = sp[0]
                dver = sp[1] if len(sp) > 1 else None
                dmap.setdefault(dname, []).append(dver)
            member_lock_deps[pkg_name] = dmap

    return header, ext_blocks, ext_versions, internal_names, member_lock_deps

def _resolve_lock_version(member_name, pkg_name, req_ver, ext_versions, member_lock_deps):
    cands_set = {}
    if member_name and member_name in member_lock_deps:
        for v in member_lock_deps[member_name].get(pkg_name, []):
            if v == None:
                for ev in ext_versions.get(pkg_name, []):
                    cands_set[ev] = True
            else:
                cands_set[v] = True
    if not cands_set:
        for ev in ext_versions.get(pkg_name, []):
            cands_set[ev] = True
    cands = sorted(cands_set.keys())
    if len(cands) == 1:
        return cands[0]
    if not cands:
        fail("cargo_manifests: package '{}' not found in Cargo.lock (referenced by '{}')".format(
            pkg_name,
            member_name,
        ))
    rv = (req_ver or "").lstrip("=^~").strip()
    exact = [v for v in cands if v.split("+")[0] == rv]
    if len(exact) == 1:
        return exact[0]
    parts = rv.split(".")
    if len(parts) >= 2:
        pref = parts[0] + "." + parts[1] + "."
        matches = [v for v in cands if v.startswith(pref)]
        if len(matches) == 1:
            return matches[0]
    if parts and parts[0]:
        pref = parts[0] + "."
        matches = [v for v in cands if v.startswith(pref)]
        if len(matches) == 1:
            return matches[0]
    fail("cargo_manifests: ambiguous version for '{}' (req='{}', candidates={}) from '{}'".format(
        pkg_name,
        req_ver,
        cands,
        member_name,
    ))

def _toml_quote(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'

def _format_dep_spec(toml_key, real_pkg, version, default_features, features, optional):
    exact_ver = "=" + version.split("+")[0]
    needs_table = (
        toml_key != real_pkg or
        not default_features or
        len(features) > 0 or
        optional
    )
    if not needs_table:
        return "{} = {}".format(toml_key, _toml_quote(exact_ver))
    fields = []
    if toml_key != real_pkg:
        fields.append("package = {}".format(_toml_quote(real_pkg)))
    fields.append("version = {}".format(_toml_quote(exact_ver)))
    if not default_features:
        fields.append("default-features = false")
    if features:
        fields.append("features = [{}]".format(", ".join([_toml_quote(f) for f in sorted(features)])))
    if optional:
        fields.append("optional = true")
    return "{} = {{ {} }}".format(toml_key, ", ".join(fields))

def _collect_member_deps(
        member_name,
        parsed_member,
        ws_deps,
        internal_names,
        ext_versions,
        member_lock_deps):
    deps = []
    unaliased_tokio = [False]

    def add_section(sec, target_cfg, dmap):
        if not dmap or type(dmap) != "dict":
            return
        for dep_key in sorted(dmap.keys()):
            raw = dmap[dep_key]
            spec = {"version": raw} if type(raw) == "string" else raw
            out_key = dep_key
            if spec.get("workspace", False):
                if dep_key not in ws_deps:
                    fail("cargo_manifests: member '{}' references unknown workspace dep '{}'".format(
                        member_name,
                        dep_key,
                    ))
                wraw = ws_deps[dep_key]
                wspec = {"version": wraw} if type(wraw) == "string" else wraw
                # Un-alias workspace tokio -> madsim-tokio to avoid rules_rust hub alias
                # collision with extent_keys' direct `tokio = "=1.54.1"`.
                if dep_key == "tokio" and wspec.get("package") == "madsim-tokio":
                    out_key = "madsim-tokio"
                    unaliased_tokio[0] = True
                real_pkg = wspec.get("package", out_key)
                path = wspec.get("path")
                ver = wspec.get("version")
                ws_df = wspec.get("default-features", True)
                mem_df = spec.get("default-features", None)
                df = ws_df if mem_df == None else (ws_df or mem_df)
                feats = list(wspec.get("features", [])) + list(spec.get("features", []))
                opt = bool(spec.get("optional", False))
            else:
                real_pkg = spec.get("package", dep_key)
                path = spec.get("path")
                ver = spec.get("version")
                df = spec.get("default-features", True)
                feats = list(spec.get("features", []))
                opt = bool(spec.get("optional", False))

            is_internal = (path != None) or (real_pkg in internal_names)
            # Keep fail/failpoints out of the unified @crates//:fail target (controlled by
            # //tools/bazel:fail_lib so release/musl builds satisfy !fail::has_failpoints()).
            if real_pkg == "fail" or (is_internal and sec == "dev"):
                feats = [f for f in feats if f != "failpoints"]
            resolved_ver = None if is_internal else _resolve_lock_version(
                member_name,
                real_pkg,
                ver,
                ext_versions,
                member_lock_deps,
            )
            deps.append({
                "dep_key": out_key,
                "default_features": df,
                "features": sorted({f: True for f in feats}.keys()),
                "is_internal": is_internal,
                "optional": opt,
                "real_pkg": real_pkg,
                "sec": sec,
                "target": target_cfg,
                "version": resolved_ver,
            })

    add_section("normal", "", parsed_member.get("dependencies"))
    add_section("dev", "", parsed_member.get("dev-dependencies"))
    add_section("build", "", parsed_member.get("build-dependencies"))
    targets = parsed_member.get("target")
    if targets and type(targets) == "dict":
        for tgt in sorted(targets.keys()):
            tmap = targets[tgt]
            if type(tmap) != "dict":
                continue
            add_section("normal", tgt, tmap.get("dependencies"))
            add_section("dev", tgt, tmap.get("dev-dependencies"))
            add_section("build", tgt, tmap.get("build-dependencies"))

    raw_features = parsed_member.get("features") or {}
    features_table = {}
    for fk, fv in raw_features.items():
        items = list(fv) if type(fv) == "list" else []
        if unaliased_tokio[0]:
            rewritten = []
            for x in items:
                if x == "dep:tokio":
                    rewritten.append("dep:madsim-tokio")
                elif x == "tokio":
                    rewritten.append("madsim-tokio")
                elif x.startswith("tokio/"):
                    rewritten.append("madsim-tokio/" + x[len("tokio/"):])
                elif x.startswith("tokio?/"):
                    rewritten.append("madsim-tokio?/" + x[len("tokio?/"):])
                else:
                    rewritten.append(x)
            items = rewritten
        features_table[fk] = items

    return deps, features_table

def _resolve_workspace_features(members):
    active_feats = {name: {} for name in members}
    active_opt_deps = {name: {} for name in members}
    extra_ext_feats = {name: {} for name in members}

    for name, m in members.items():
        if "default" in m["features"]:
            active_feats[name]["default"] = True
        for d in m["deps"]:
            if not d["optional"] and d["is_internal"] and d["real_pkg"] in members:
                tgt = d["real_pkg"]
                if d["default_features"] and "default" in members[tgt]["features"]:
                    active_feats[tgt]["default"] = True
                for f in d["features"]:
                    if f != "failpoints":
                        active_feats[tgt][f] = True

    max_iters = len(members) * 8 + 16
    converged = False
    for _ in range(max_iters):
        changed = False
        for name, m in members.items():
            dep_by_key = {d["dep_key"]: d for d in m["deps"]}
            for f in list(active_feats[name].keys()):
                if f == "failpoints":
                    continue
                for item in m["features"].get(f, []):
                    if item.startswith("dep:"):
                        dk = item[4:]
                        if dk not in dep_by_key:
                            fail("cargo_manifests: feature '{}' of '{}' references unknown dep '{}'".format(
                                f,
                                name,
                                dk,
                            ))
                        if dk not in active_opt_deps[name]:
                            active_opt_deps[name][dk] = True
                            changed = True
                    elif "/" in item:
                        dp, _, fp = item.partition("/")
                        weak = dp.endswith("?")
                        dk = dp[:-1] if weak else dp
                        d = dep_by_key.get(dk)
                        if not d:
                            fail("cargo_manifests: feature '{}' of '{}' references unknown dep '{}' in '{}'".format(
                                f,
                                name,
                                dk,
                                item,
                            ))
                        if not weak and d["optional"] and dk not in active_opt_deps[name]:
                            active_opt_deps[name][dk] = True
                            changed = True
                        is_active = (not d["optional"]) or (dk in active_opt_deps[name])
                        if is_active:
                            if d["is_internal"] and d["real_pkg"] in members:
                                if fp != "failpoints" and fp not in active_feats[d["real_pkg"]]:
                                    active_feats[d["real_pkg"]][fp] = True
                                    changed = True
                            elif not d["is_internal"]:
                                if not (d["real_pkg"] == "fail" and fp == "failpoints"):
                                    fset = extra_ext_feats[name].setdefault(dk, {})
                                    if fp not in fset:
                                        fset[fp] = True
                                        changed = True
                    else:
                        if item in m["features"] and item != "failpoints" and item not in active_feats[name]:
                            active_feats[name][item] = True
                            changed = True
                        if item in dep_by_key and dep_by_key[item]["optional"] and item not in active_opt_deps[name]:
                            active_opt_deps[name][item] = True
                            changed = True
            for d in m["deps"]:
                if d["optional"] and d["dep_key"] in active_opt_deps[name] and d["is_internal"] and d["real_pkg"] in members:
                    tgt = d["real_pkg"]
                    if d["default_features"] and "default" in members[tgt]["features"] and "default" not in active_feats[tgt]:
                        active_feats[tgt]["default"] = True
                        changed = True
                    for f in d["features"]:
                        if f != "failpoints" and f not in active_feats[tgt]:
                            active_feats[tgt][f] = True
                            changed = True
        if not changed:
            converged = True
            break

    if not converged:
        fail("cargo_manifests: workspace feature resolution did not converge in {} iterations".format(max_iters))

    return active_opt_deps, extra_ext_feats

def _synthesize_canonical_workspace(
        root_text,
        lock_text,
        member_texts):
    parsed_root = _parse_toml(root_text)
    ws = parsed_root.get("workspace") or {}
    ws_deps = ws.get("dependencies") or {}
    ws_edition = (ws.get("package") or {}).get("edition", "2024")

    lock_header, ext_blocks, ext_versions, internal_names, member_lock_deps = _parse_cargo_lock(lock_text)

    # Ensure every member package name is recognized as internal even if absent from lockfile.
    parsed_members = {}
    for rel_dir in sorted(member_texts.keys()):
        pm = _parse_toml(member_texts[rel_dir])
        pkg = pm.get("package") or {}
        pkg_name = pkg.get("name")
        if not pkg_name:
            fail("cargo_manifests: missing [package].name in {}/Cargo.toml".format(rel_dir))
        internal_names[pkg_name] = True
        parsed_members[rel_dir] = (pkg_name, pm)

    members = {}
    for rel_dir in sorted(parsed_members.keys()):
        pkg_name, pm = parsed_members[rel_dir]
        pkg = pm.get("package") or {}
        ed_raw = pkg.get("edition", ws_edition)
        edition = ws_edition if type(ed_raw) == "dict" else str(ed_raw)
        deps, features_table = _collect_member_deps(
            pkg_name,
            pm,
            ws_deps,
            internal_names,
            ext_versions,
            member_lock_deps,
        )
        members[pkg_name] = {
            "deps": deps,
            "edition": edition,
            "features": features_table,
            "rel_dir": rel_dir,
        }

    active_opt_deps, extra_ext_feats = _resolve_workspace_features(members)

    # Build members.json payload for @cladefs_crate_deps//:defs.bzl.
    members_export = {}
    for pkg_name, m in members.items():
        active_ext_deps = []
        for d in m["deps"]:
            if d["is_internal"]:
                continue
            if d["optional"] and d["dep_key"] not in active_opt_deps[pkg_name]:
                continue
            active_ext_deps.append({
                "dep_key": d["dep_key"],
                "real_pkg": d["real_pkg"],
                "sec": d["sec"],
                "target": d["target"],
                "version": d["version"],
            })
        members_export[m["rel_dir"]] = {
            "deps": active_ext_deps,
            "edition": m["edition"],
        }

    # Canonicalize external deps across the workspace into:
    #   merged[(section, target_cfg, real_pkg, version)] = {
    #       "default_features": bool,
    #       "features": {feat: True},
    #       "dep_keys": {key: True},
    #       "pinned_key": str | None,
    #   }
    # Normal and dev dependencies share the `dependencies` section (identical feature unification
    # in Cargo resolver v3), while build dependencies remain in `build-dependencies` so host/exec
    # feature separation is preserved.
    merged = {}
    inactive_optional = {}

    def add_canonical(section, target_cfg, real_pkg, version, dep_key, default_features, features, pinned_key = None):
        key = (section, target_cfg, real_pkg, version)
        if key not in merged:
            merged[key] = {
                "default_features": default_features,
                "dep_keys": {dep_key: True},
                "features": {f: True for f in features},
                "pinned_key": pinned_key,
            }
        else:
            rec = merged[key]
            rec["default_features"] = rec["default_features"] or default_features
            rec["dep_keys"][dep_key] = True
            for f in features:
                rec["features"][f] = True
            if pinned_key != None and rec["pinned_key"] == None:
                rec["pinned_key"] = pinned_key

    # 1. Seed synthetic extra deps (pinned keys match //tools/bazel:BUILD.bazel & MODULE.bazel).
    for toml_key, real_pkg, ver_prefix, df, feats in _SYNTHETIC_EXTRA_DEPS:
        resolved_ver = _resolve_lock_version(
            None,
            real_pkg,
            ver_prefix.rstrip("."),
            ext_versions,
            member_lock_deps,
        )
        add_canonical("dependencies", "", real_pkg, resolved_ver, toml_key, df, feats, pinned_key = toml_key)

    # 2. Merge all workspace member external dependencies.
    for pkg_name in sorted(members.keys()):
        m = members[pkg_name]
        for d in m["deps"]:
            if d["is_internal"]:
                continue
            section = "build-dependencies" if d["sec"] == "build" else "dependencies"
            feats = list(d["features"])
            for ef in extra_ext_feats[pkg_name].get(d["dep_key"], {}).keys():
                feats.append(ef)
            if d["real_pkg"] == "fail":
                feats = [f for f in feats if f != "failpoints"]
            is_active = (not d["optional"]) or (d["dep_key"] in active_opt_deps[pkg_name])
            if is_active:
                pinned = "tonic" if d["real_pkg"] == "madsim-tonic" else None
                add_canonical(
                    section,
                    d["target"],
                    d["real_pkg"],
                    d["version"],
                    d["dep_key"],
                    d["default_features"],
                    feats,
                    pinned_key = pinned,
                )
            else:
                opt_key = (d["real_pkg"], d["version"])
                if opt_key not in inactive_optional:
                    inactive_optional[opt_key] = {
                        "default_features": d["default_features"],
                        "dep_keys": {d["dep_key"]: True},
                        "features": {f: True for f in feats},
                    }
                else:
                    rec = inactive_optional[opt_key]
                    rec["default_features"] = rec["default_features"] or d["default_features"]
                    rec["dep_keys"][d["dep_key"]] = True
                    for f in feats:
                        rec["features"][f] = True

    # 3. Subsumption pass: drop target-specific entries that add nothing beyond an unconditional
    # entry for the exact same (section, real_pkg, version). This ensures adding an already-used
    # third-party crate under a target cfg never churns the canonical Cargo.toml.
    pruned = {}
    for key, rec in merged.items():
        section, target_cfg, real_pkg, version = key
        if target_cfg != "":
            uncond = merged.get((section, "", real_pkg, version))
            if uncond != None:
                df_covered = uncond["default_features"] or (not rec["default_features"])
                feats_covered = True
                for f in rec["features"].keys():
                    if f not in uncond["features"]:
                        feats_covered = False
                        break
                if df_covered and feats_covered:
                    continue
        pruned[key] = rec

    # Track all (real_pkg, version) covered by active deps so inactive optional deps already
    # materialized (e.g. getrandom 0.4.3 via getrandom04, shuttle, loom) are not duplicated.
    covered_pkg_vers = {}
    for _, _, real_pkg, version in pruned.keys():
        covered_pkg_vers[(real_pkg, version)] = True

    # 4. Group entries by table header `(section, target_cfg)` and assign deterministic TOML keys.
    tables = {}
    for key, rec in pruned.items():
        section, target_cfg, real_pkg, version = key
        if rec["pinned_key"] != None:
            toml_key = rec["pinned_key"]
        elif real_pkg in rec["dep_keys"]:
            toml_key = real_pkg
        else:
            toml_key = sorted(rec["dep_keys"].keys())[0]
        tables.setdefault((section, target_cfg), []).append((
            toml_key,
            real_pkg,
            version,
            rec["default_features"],
            sorted(rec["features"].keys()),
            False,
        ))

    for (real_pkg, version), rec in sorted(inactive_optional.items()):
        if (real_pkg, version) in covered_pkg_vers:
            continue
        toml_key = real_pkg if real_pkg in rec["dep_keys"] else sorted(rec["dep_keys"].keys())[0]
        tables.setdefault(("dependencies", ""), []).append((
            toml_key,
            real_pkg,
            version,
            rec["default_features"],
            sorted(rec["features"].keys()),
            True,
        ))
        covered_pkg_vers[(real_pkg, version)] = True

    has_build_deps = False
    for section, _ in tables.keys():
        if section == "build-dependencies":
            has_build_deps = True
            break

    # Render canonical Cargo.toml
    toml_lines = [
        "[package]",
        'name = "{}"'.format(_SYNTHETIC_PACKAGE_NAME),
        'version = "0.0.0"',
        'edition = "{}"'.format(ws_edition),
        "publish = false",
    ]
    if has_build_deps:
        toml_lines.append('build = "build.rs"')

    # Deterministic table order: [dependencies], [build-dependencies], then sorted target tables.
    ordered_tables = []
    if ("dependencies", "") in tables:
        ordered_tables.append(("dependencies", ""))
    if ("build-dependencies", "") in tables:
        ordered_tables.append(("build-dependencies", ""))
    for tkey in sorted(tables.keys()):
        if tkey[1] != "":
            ordered_tables.append(tkey)

    for section, target_cfg in ordered_tables:
        if target_cfg == "":
            header = "[{}]".format(section)
        else:
            header = "[target.'{}'.{}]".format(target_cfg, section)
        toml_lines.append("")
        toml_lines.append(header)
        entries = sorted(tables[(section, target_cfg)], key = lambda e: (e[0], e[1], e[2]))
        used_keys = {}
        for toml_key, real_pkg, version, df, feats, opt in entries:
            final_key = toml_key
            if final_key in used_keys:
                final_key = "{}__{}".format(toml_key, version.replace(".", "_").replace("+", "_").replace("-", "_"))
            used_keys[final_key] = True
            toml_lines.append(_format_dep_spec(final_key, real_pkg, version, df, feats, opt))

    canonical_toml = "\n".join(toml_lines) + "\n"

    # Render canonical filtered Cargo.lock:
    # Drop all internal workspace [[package]] entries and insert the single synthetic root package
    # in alphabetical (name, version) order alongside all external [[package]] blocks.
    root_lock_deps_set = {}
    for real_pkg, version in covered_pkg_vers.keys():
        vers = ext_versions.get(real_pkg, [])
        if len(vers) == 1:
            root_lock_deps_set[real_pkg] = True
        else:
            root_lock_deps_set["{} {}".format(real_pkg, version)] = True
    root_lock_deps = sorted(root_lock_deps_set.keys())

    syn_lines = [
        "[[package]]",
        'name = "{}"'.format(_SYNTHETIC_PACKAGE_NAME),
        'version = "0.0.0"',
    ]
    if root_lock_deps:
        syn_lines.append("dependencies = [")
        for dep in root_lock_deps:
            syn_lines.append(' "{}",'.format(dep))
        syn_lines.append("]")
    syn_block = (_SYNTHETIC_PACKAGE_NAME, "0.0.0", "\n".join(syn_lines))

    # Preserve the original semver order of external [[package]] blocks from Cargo.lock so
    # `--locked` Cargo runs see exact Cargo lockfile ordering, inserting the synthetic root
    # package at its alphabetical position.
    all_blocks = []
    inserted = False
    for b in ext_blocks:
        if not inserted and (b[0] > _SYNTHETIC_PACKAGE_NAME or (b[0] == _SYNTHETIC_PACKAGE_NAME and b[1] > "0.0.0")):
            all_blocks.append(syn_block)
            inserted = True
        all_blocks.append(b)
    if not inserted:
        all_blocks.append(syn_block)
    canonical_lock = lock_header.rstrip("\n") + "\n\n" + "\n\n".join([b[2] for b in all_blocks]) + "\n"

    return canonical_toml, canonical_lock, members_export

def _cargo_manifests_repo_impl(rctx):
    root_toml = rctx.path(rctx.attr.root_manifest)
    lock_file = rctx.path(rctx.attr.cargo_lockfile)

    root_text = rctx.read(root_toml)
    lock_text = rctx.read(lock_file)

    # Read every member manifest so Bazel watches all workspace manifests and re-evaluates
    # this reproducible repository whenever any member Cargo.toml changes.
    member_texts = {}
    for manifest_label in rctx.attr.member_manifests:
        src_toml = rctx.path(manifest_label)
        crate_name = src_toml.dirname.basename
        rel_dir = "crates/" + crate_name
        member_texts[rel_dir] = rctx.read(src_toml)

    canonical_toml, canonical_lock, members_export = _synthesize_canonical_workspace(
        root_text,
        lock_text,
        member_texts,
    )

    rctx.file("Cargo.toml", canonical_toml)
    rctx.file("Cargo.lock", canonical_lock)
    rctx.file("src/lib.rs", "")
    # Dummy build.rs so Cargo emits a custom-build target and crate_universe creates hub
    # aliases for [build-dependencies] (madsim-tonic-build, protox, etc.).
    rctx.file("build.rs", "fn main() {}\n")
    rctx.file("members.json", json.encode_indent(members_export))
    rctx.file(
        "BUILD.bazel",
        'exports_files(["Cargo.toml", "Cargo.lock", "members.json"], visibility = ["//visibility:public"])\n',
    )

_cargo_manifests_repo = repository_rule(
    implementation = _cargo_manifests_repo_impl,
    attrs = {
        "cargo_lockfile": attr.label(mandatory = True, allow_single_file = True),
        "member_manifests": attr.label_list(mandatory = True, allow_files = True),
        "root_manifest": attr.label(mandatory = True, allow_single_file = True),
    },
    doc = "Synthesizes a canonical third-party-only Cargo.toml + Cargo.lock and members.json for crate_universe.",
)

# -----------------------------------------------------------------------------
# Reproducible per-member defs.bzl generator (@cladefs_crate_deps)
# -----------------------------------------------------------------------------

def _eval_cfg_for_triple(cfg_expr, triple_meta):
    # Tokenize cfg(...) expression iteratively.
    tokens = []
    n = len(cfg_expr)
    i = 0
    for _ in range(n + 1):
        if i >= n:
            break
        c = cfg_expr[i]
        if c in (" ", "\t", "\n", "\r"):
            i += 1
            continue
        if c in ("(", ")", ",", "="):
            tokens.append((c, c))
            i += 1
            continue
        if c == '"':
            end = cfg_expr.find('"', i + 1)
            if end < 0:
                fail("cargo_manifests: unterminated string in cfg expression '{}'".format(cfg_expr))
            tokens.append(("STR", cfg_expr[i + 1:end]))
            i = end + 1
            continue
        start = i
        for _ in range(n - i + 1):
            if i >= n:
                break
            ch = cfg_expr[i]
            if ch in (" ", "\t", "\n", "\r", "(", ")", ",", "=", '"'):
                break
            i += 1
        tokens.append(("IDENT", cfg_expr[start:i]))

    if not tokens:
        fail("cargo_manifests: empty cfg expression '{}'".format(cfg_expr))

    # Iterative stack evaluation: each frame is [op, results_list].
    # Fail hard on any unmodeled predicate or malformed expression so a pruned target cfg can
    # never silently drop or mis-gate a dependency.
    stack = []
    pos = 0
    nt = len(tokens)
    for _ in range(nt + 16):
        if pos >= nt:
            break
        kind, val = tokens[pos]
        if kind == ",":
            pos += 1
            continue
        if kind == ")":
            pos += 1
            if not stack:
                fail("cargo_manifests: unmatched ')' in cfg expression '{}'".format(cfg_expr))
            op, vals = stack.pop()
            if op == "cfg":
                if len(vals) != 1:
                    fail("cargo_manifests: expected one argument to cfg(...) in '{}'".format(cfg_expr))
                res = vals[0]
            elif op == "all":
                res = True
                for v in vals:
                    if not v:
                        res = False
                        break
            elif op == "any":
                res = False
                for v in vals:
                    if v:
                        res = True
                        break
            elif op == "not":
                if len(vals) != 1:
                    fail("cargo_manifests: expected one argument to not(...) in '{}'".format(cfg_expr))
                res = not vals[0]
            else:
                fail("cargo_manifests: unsupported cfg operator '{}' in '{}'".format(op, cfg_expr))
            if not stack:
                if pos != nt:
                    fail("cargo_manifests: trailing tokens in cfg expression '{}'".format(cfg_expr))
                return res
            stack[-1][1].append(res)
            continue
        if kind == "IDENT":
            if pos + 1 < nt and tokens[pos + 1][0] == "(":
                stack.append([val, []])
                pos += 2
                continue
            if pos + 2 < nt and tokens[pos + 1][0] == "=" and tokens[pos + 2][0] == "STR":
                rhs = tokens[pos + 2][1]
                if val not in triple_meta:
                    fail("cargo_manifests: unsupported cfg predicate '{} = \"{}\"' in '{}' (add '{}' to _SUPPORTED_PLATFORM_METADATA)".format(
                        val,
                        rhs,
                        cfg_expr,
                        val,
                    ))
                res = triple_meta[val] == rhs
                pos += 3
            else:
                if val == "unix":
                    res = triple_meta["target_family"] == "unix"
                elif val == "windows":
                    res = triple_meta["target_family"] == "windows"
                elif val in _KNOWN_FALSE_CFGS:
                    res = False
                else:
                    fail("cargo_manifests: unsupported cfg flag '{}' in '{}'".format(val, cfg_expr))
                pos += 1
            if not stack:
                if pos != nt:
                    fail("cargo_manifests: trailing tokens in cfg expression '{}'".format(cfg_expr))
                return res
            stack[-1][1].append(res)
            continue
        fail("cargo_manifests: unexpected token {} in cfg expression '{}'".format(tokens[pos], cfg_expr))

    fail("cargo_manifests: malformed or incomplete cfg expression '{}'".format(cfg_expr))

def _eval_cfg_platforms(cfg_expr):
    matched = []
    for triple in sorted(_SUPPORTED_PLATFORM_METADATA.keys()):
        if _eval_cfg_for_triple(cfg_expr, _SUPPORTED_PLATFORM_METADATA[triple]):
            matched.append("@@//tools/platforms:" + triple)
    return matched

def _parse_crates_bzl_metadata(crates_bzl_text):
    # Extract proc-macro crate targets from _PROC_MACRO_DEPENDENCIES / _PROC_MACRO_DEV_DEPENDENCIES /
    # _BUILD_PROC_MACRO_DEPENDENCIES in @crates//:crates.bzl.
    proc_macros = {}
    for map_name in (
        "_PROC_MACRO_DEPENDENCIES = {",
        "_PROC_MACRO_DEV_DEPENDENCIES = {",
        "_BUILD_PROC_MACRO_DEPENDENCIES = {",
    ):
        idx = crates_bzl_text.find(map_name)
        if idx < 0:
            continue
        end = crates_bzl_text.find("\n}\n", idx)
        if end < 0:
            end = len(crates_bzl_text)
        block = crates_bzl_text[idx:end]
        for line in block.splitlines():
            marker = 'Label("'
            p = line.find(marker)
            if p < 0:
                continue
            q = line.find('")', p + len(marker))
            if q < 0:
                continue
            lbl = line[p + len(marker):q]
            slash = lbl.find("//")
            if slash >= 0:
                after = lbl[slash + 2:]
                target = after.split(":")[1] if ":" in after else after
                proc_macros[target] = True

    # Extract _CONDITIONS dict from @crates//:crates.bzl.
    conditions = {}
    cidx = crates_bzl_text.find("_CONDITIONS = {")
    if cidx >= 0:
        cend = crates_bzl_text.find("\n}\n", cidx)
        if cend < 0:
            cend = len(crates_bzl_text)
        cblock = crates_bzl_text[cidx + len("_CONDITIONS = {"):cend]
        for line in cblock.splitlines():
            s = line.strip()
            if not s or not s.startswith('"'):
                continue
            sep = s.find('": [')
            if sep < 0:
                continue
            raw_key = s[1:sep].replace('\\"', '"').replace("\\\\", "\\")
            rhs_start = sep + len('": [')
            rhs_end = s.rfind("]")
            if rhs_end < rhs_start:
                continue
            rhs = s[rhs_start:rhs_end].strip()
            vals = []
            if rhs:
                for item in rhs.split(","):
                    item = item.strip()
                    if item.startswith('"') and item.endswith('"'):
                        vals.append(item[1:-1])
            conditions[raw_key] = vals

    return proc_macros, conditions

def _render_nested_dep_map(name, data, is_alias = False):
    lines = ["{} = {{".format(name)]
    for pkg_dir in sorted(data.keys()):
        cond_map = data[pkg_dir]
        if not cond_map:
            lines.append("    {}: {{}},".format(_toml_quote(pkg_dir)))
            continue
        lines.append("    {}: {{".format(_toml_quote(pkg_dir)))
        for cond in sorted(cond_map.keys()):
            entries = cond_map[cond]
            if not entries:
                continue
            cond_expr = "_COMMON_CONDITION" if cond == "" else _toml_quote(cond)
            lines.append("        {}: {{".format(cond_expr))
            for k in sorted(entries.keys()):
                v = entries[k]
                if is_alias:
                    lines.append("            Label({}): {},".format(_toml_quote(k), _toml_quote(v)))
                else:
                    lines.append("            {}: Label({}),".format(_toml_quote(k), _toml_quote(v)))
            lines.append("        },")
        lines.append("    },")
    lines.append("}")
    return "\n".join(lines)

_DEFS_BZL_HEADER = '''# @generated by //tools/bazel:cargo_manifests.bzl — DO NOT EDIT.
"""Per-member crate dependency and alias macros decoupled from MODULE.bazel.lock."""

load("@bazel_skylib//lib:selects.bzl", "selects")

_COMMON_CONDITION = ""

def _flatten_dependency_maps(all_dependency_maps):
    dependencies = {}
    for workspace_deps_map in all_dependency_maps:
        for pkg_name, conditional_deps_map in workspace_deps_map.items():
            if pkg_name not in dependencies:
                non_frozen_map = dict()
                for key, values in conditional_deps_map.items():
                    non_frozen_map.update({key: dict(values.items())})
                dependencies.setdefault(pkg_name, non_frozen_map)
                continue
            for condition, deps_map in conditional_deps_map.items():
                if condition not in dependencies[pkg_name]:
                    dependencies[pkg_name].setdefault(condition, dict(deps_map.items()))
                    continue
                for crate_name, crate_label in deps_map.items():
                    dependencies[pkg_name][condition].update({crate_name: crate_label})
    return dependencies

def crate_deps(deps, package_name = None):
    if not deps:
        return []
    if package_name == None:
        package_name = native.package_name()
    dependencies = _flatten_dependency_maps([
        _NORMAL_DEPENDENCIES,
        _NORMAL_DEV_DEPENDENCIES,
        _PROC_MACRO_DEPENDENCIES,
        _PROC_MACRO_DEV_DEPENDENCIES,
        _BUILD_DEPENDENCIES,
        _BUILD_PROC_MACRO_DEPENDENCIES,
    ]).pop(package_name, {})
    flat_deps = {}
    for deps_set in dependencies.values():
        for crate_name, crate_label in deps_set.items():
            flat_deps.update({crate_name: crate_label})
    missing_crates = []
    crate_targets = []
    for crate_target in deps:
        if crate_target not in flat_deps:
            missing_crates.append(crate_target)
        else:
            crate_targets.append(flat_deps[crate_target])
    if missing_crates:
        fail("Could not find crates `{}` among dependencies of `{}`. Available dependencies were `{}`".format(
            missing_crates,
            package_name,
            flat_deps,
        ))
    return crate_targets

def all_crate_deps(
        normal = False,
        normal_dev = False,
        proc_macro = False,
        proc_macro_dev = False,
        build = False,
        build_proc_macro = False,
        package_name = None):
    if package_name == None:
        package_name = native.package_name()
    all_dependency_maps = []
    if normal:
        all_dependency_maps.append(_NORMAL_DEPENDENCIES)
    if normal_dev:
        all_dependency_maps.append(_NORMAL_DEV_DEPENDENCIES)
    if proc_macro:
        all_dependency_maps.append(_PROC_MACRO_DEPENDENCIES)
    if proc_macro_dev:
        all_dependency_maps.append(_PROC_MACRO_DEV_DEPENDENCIES)
    if build:
        all_dependency_maps.append(_BUILD_DEPENDENCIES)
    if build_proc_macro:
        all_dependency_maps.append(_BUILD_PROC_MACRO_DEPENDENCIES)
    if not all_dependency_maps:
        all_dependency_maps.append(_NORMAL_DEPENDENCIES)
    dependencies = _flatten_dependency_maps(all_dependency_maps).pop(package_name, None)
    if not dependencies:
        if dependencies == None:
            fail("Tried to get all_crate_deps for package " + package_name + " but that package had no Cargo.toml file")
        else:
            return []
    crate_deps_out = list(dependencies.pop(_COMMON_CONDITION, {}).values())
    for condition, deps in dependencies.items():
        crate_deps_out += selects.with_or({
            tuple(_CONDITIONS[condition]): deps.values(),
            "//conditions:default": [],
        })
    return crate_deps_out

def aliases(
        normal = False,
        normal_dev = False,
        proc_macro = False,
        proc_macro_dev = False,
        build = False,
        build_proc_macro = False,
        package_name = None):
    if package_name == None:
        package_name = native.package_name()
    all_aliases_maps = []
    if normal:
        all_aliases_maps.append(_NORMAL_ALIASES)
    if normal_dev:
        all_aliases_maps.append(_NORMAL_DEV_ALIASES)
    if proc_macro:
        all_aliases_maps.append(_PROC_MACRO_ALIASES)
    if proc_macro_dev:
        all_aliases_maps.append(_PROC_MACRO_DEV_ALIASES)
    if build:
        all_aliases_maps.append(_BUILD_ALIASES)
    if build_proc_macro:
        all_aliases_maps.append(_BUILD_PROC_MACRO_ALIASES)
    if not all_aliases_maps:
        all_aliases_maps.append(_NORMAL_ALIASES)
        all_aliases_maps.append(_PROC_MACRO_ALIASES)
    aliases_map = _flatten_dependency_maps(all_aliases_maps).pop(package_name, None)
    if not aliases_map:
        return dict()
    common_items = aliases_map.pop(_COMMON_CONDITION, {}).items()
    if len(aliases_map) == 0:
        return dict(common_items)
    crate_aliases = {"//conditions:default": dict(common_items)}
    for condition, deps in aliases_map.items():
        condition_triples = _CONDITIONS[condition]
        for triple in condition_triples:
            if triple in crate_aliases:
                crate_aliases[triple].update(deps)
            else:
                crate_aliases.update({triple: dict(deps.items() + common_items)})
    return select(crate_aliases)

def crate_edition(package_name = None):
    if package_name == None:
        package_name = native.package_name()
    return _CRATE_EDITIONS.get(package_name, "2024")
'''

def _cargo_member_deps_repo_impl(rctx):
    crates_bzl_text = rctx.read(rctx.path(rctx.attr.crates_bzl))
    members = json.decode(rctx.read(rctx.path(rctx.attr.members_json)))

    proc_macros, conditions = _parse_crates_bzl_metadata(crates_bzl_text)

    editions = {}
    normal_deps = {}
    normal_dev_deps = {}
    proc_macro_deps = {}
    proc_macro_dev_deps = {}
    build_deps = {}
    build_proc_macro_deps = {}

    normal_aliases = {}
    normal_dev_aliases = {}
    proc_macro_aliases = {}
    proc_macro_dev_aliases = {}
    build_aliases = {}
    build_proc_macro_aliases = {}

    for rel_dir in sorted(members.keys()):
        m = members[rel_dir]
        editions[rel_dir] = m["edition"]
        normal_deps[rel_dir] = {}
        normal_dev_deps[rel_dir] = {}
        proc_macro_deps[rel_dir] = {}
        proc_macro_dev_deps[rel_dir] = {}
        build_deps[rel_dir] = {}
        build_proc_macro_deps[rel_dir] = {}

        normal_aliases[rel_dir] = {}
        normal_dev_aliases[rel_dir] = {}
        proc_macro_aliases[rel_dir] = {}
        proc_macro_dev_aliases[rel_dir] = {}
        build_aliases[rel_dir] = {}
        build_proc_macro_aliases[rel_dir] = {}

        # First pass: normal & build deps (so dev deps can deduplicate against normal deps,
        # matching crate_universe so rust_test(crate = ":lib", deps = all_crate_deps(normal_dev = True))
        # never gets duplicate crate deps).
        normal_present = {}
        proc_macro_present = {}
        for d in m["deps"]:
            if d["sec"] == "dev":
                continue
            target = d["target"]
            if target and target not in conditions:
                conditions[target] = _eval_cfg_platforms(target)
            pkg_ver = "{}-{}".format(d["real_pkg"], d["version"])
            lbl = "@crates//" + pkg_ver
            is_pm = pkg_ver in proc_macros
            dk = d["dep_key"]
            alias_ident = dk.replace("-", "_")
            needs_alias = alias_ident != d["real_pkg"].replace("-", "_")
            if d["sec"] == "normal":
                if is_pm:
                    proc_macro_deps[rel_dir].setdefault(target, {})[dk] = lbl
                    proc_macro_present[(target, dk)] = True
                    if needs_alias:
                        proc_macro_aliases[rel_dir].setdefault(target, {})[lbl] = alias_ident
                else:
                    normal_deps[rel_dir].setdefault(target, {})[dk] = lbl
                    normal_present[(target, dk)] = True
                    if needs_alias:
                        normal_aliases[rel_dir].setdefault(target, {})[lbl] = alias_ident
            elif d["sec"] == "build":
                if is_pm:
                    build_proc_macro_deps[rel_dir].setdefault(target, {})[dk] = lbl
                    if needs_alias:
                        build_proc_macro_aliases[rel_dir].setdefault(target, {})[lbl] = alias_ident
                else:
                    build_deps[rel_dir].setdefault(target, {})[dk] = lbl
                    if needs_alias:
                        build_aliases[rel_dir].setdefault(target, {})[lbl] = alias_ident

        # Second pass: dev deps, skipping deps already provided unconditionally or under the
        # same target condition by normal / proc_macro deps.
        for d in m["deps"]:
            if d["sec"] != "dev":
                continue
            target = d["target"]
            if target and target not in conditions:
                conditions[target] = _eval_cfg_platforms(target)
            pkg_ver = "{}-{}".format(d["real_pkg"], d["version"])
            lbl = "@crates//" + pkg_ver
            is_pm = pkg_ver in proc_macros
            dk = d["dep_key"]
            alias_ident = dk.replace("-", "_")
            needs_alias = alias_ident != d["real_pkg"].replace("-", "_")
            if is_pm:
                if ("", dk) in proc_macro_present or (target, dk) in proc_macro_present:
                    continue
                proc_macro_dev_deps[rel_dir].setdefault(target, {})[dk] = lbl
                if needs_alias:
                    proc_macro_dev_aliases[rel_dir].setdefault(target, {})[lbl] = alias_ident
            else:
                if ("", dk) in normal_present or (target, dk) in normal_present:
                    continue
                normal_dev_deps[rel_dir].setdefault(target, {})[dk] = lbl
                if needs_alias:
                    normal_dev_aliases[rel_dir].setdefault(target, {})[lbl] = alias_ident

    edition_lines = ["_CRATE_EDITIONS = {"]
    for k in sorted(editions.keys()):
        edition_lines.append("    {}: {},".format(_toml_quote(k), _toml_quote(editions[k])))
    edition_lines.append("}")

    cond_lines = ["_CONDITIONS = {"]
    for c in sorted(conditions.keys()):
        vals = ", ".join([_toml_quote(v) for v in conditions[c]])
        cond_lines.append("    {}: [{}],".format(_toml_quote(c), vals))
    cond_lines.append("}")

    parts = [
        _DEFS_BZL_HEADER,
        "\n".join(edition_lines),
        _render_nested_dep_map("_NORMAL_DEPENDENCIES", normal_deps),
        _render_nested_dep_map("_NORMAL_DEV_DEPENDENCIES", normal_dev_deps),
        _render_nested_dep_map("_PROC_MACRO_DEPENDENCIES", proc_macro_deps),
        _render_nested_dep_map("_PROC_MACRO_DEV_DEPENDENCIES", proc_macro_dev_deps),
        _render_nested_dep_map("_BUILD_DEPENDENCIES", build_deps),
        _render_nested_dep_map("_BUILD_PROC_MACRO_DEPENDENCIES", build_proc_macro_deps),
        _render_nested_dep_map("_NORMAL_ALIASES", normal_aliases, is_alias = True),
        _render_nested_dep_map("_NORMAL_DEV_ALIASES", normal_dev_aliases, is_alias = True),
        _render_nested_dep_map("_PROC_MACRO_ALIASES", proc_macro_aliases, is_alias = True),
        _render_nested_dep_map("_PROC_MACRO_DEV_ALIASES", proc_macro_dev_aliases, is_alias = True),
        _render_nested_dep_map("_BUILD_ALIASES", build_aliases, is_alias = True),
        _render_nested_dep_map("_BUILD_PROC_MACRO_ALIASES", build_proc_macro_aliases, is_alias = True),
        "\n".join(cond_lines),
    ]

    rctx.file("defs.bzl", "\n\n".join(parts) + "\n")
    rctx.file(
        "BUILD.bazel",
        'exports_files(["defs.bzl"], visibility = ["//visibility:public"])\n',
    )

_cargo_member_deps_repo = repository_rule(
    implementation = _cargo_member_deps_repo_impl,
    attrs = {
        "crates_bzl": attr.label(mandatory = True, allow_single_file = True),
        "members_json": attr.label(mandatory = True, allow_single_file = True),
    },
    doc = "Generates per-member all_crate_deps/aliases macros decoupled from MODULE.bazel.lock.",
)

def _firecracker_manifests_repo_impl(rctx):
    base_file = rctx.path(rctx.attr.firecracker_base)
    fc_dir = base_file.dirname.get_child("firecracker")
    fc_toml = fc_dir.get_child("Cargo.toml")

    if not fc_toml.exists:
        # Submodule not initialized (e.g. CI jobs with submodules: false): emit a valid local-only
        # stub containing zero-dep path crates for each crate MODULE.bazel's
        # `crate.annotation(..., repositories = ["firecracker_crates"])` entries name, so they
        # match without touching crates.io, letting @crates and other crate_universe repos
        # evaluate cleanly.
        stubs = ["serde", "serde_core", "serde_derive", "serde_json"]
        for stub in stubs:
            rctx.file(
                "stubs/{}/Cargo.toml".format(stub),
                '[package]\nname = "{}"\nversion = "0.0.0"\nedition = "2024"\n'.format(stub),
            )
            rctx.file("stubs/{}/src/lib.rs".format(stub), "")
        rctx.file(
            "Cargo.toml",
            """[package]
name = "firecracker-uninitialized"
version = "0.0.0"
edition = "2024"

[dependencies]
""" + "".join(['{} = {{ path = "stubs/{}" }}\n'.format(stub, stub) for stub in stubs]),
        )
        rctx.file(
            "Cargo.lock",
            """version = 3

[[package]]
name = "firecracker-uninitialized"
version = "0.0.0"
dependencies = [
""" + "".join([' "{}",\n'.format(stub) for stub in stubs]) + "]\n" + "".join([
                '\n[[package]]\nname = "{}"\nversion = "0.0.0"\n'.format(stub)
                for stub in stubs
            ]),
        )
        rctx.file("src/lib.rs", "")
        rctx.file(
            "BUILD.bazel",
            'exports_files(["Cargo.toml", "Cargo.lock"], visibility = ["//visibility:public"])\n',
        )
        return

    rctx.file("Cargo.toml", rctx.read(fc_toml))
    rctx.file("Cargo.lock", rctx.read(fc_dir.get_child("Cargo.lock")))

    exported = ['"Cargo.toml"', '"Cargo.lock"']
    src_root = fc_dir.get_child("src")
    for member_dir in src_root.readdir():
        if not member_dir.is_dir:
            continue
        manifest = member_dir.get_child("Cargo.toml")
        if not manifest.exists:
            continue
        rel_dir = "src/" + member_dir.basename
        text = rctx.read(manifest)
        # Ensure `futures` (optional dep of vmm's `cladefs` feature) is materialized in @firecracker_crates.
        if member_dir.basename == "vmm":
            text = text.replace(
                'futures = { version = "0.3.34", default-features = false, features = ["executor"], optional = true }',
                'futures = { version = "0.3.34", default-features = false, features = ["executor"] }',
            )
            # Strip cladefs feature's dep:futures since futures is now unconditional in the mirrored manifest.
            text = text.replace('cladefs = ["dep:futures"]', 'cladefs = []')
        rctx.file(rel_dir + "/Cargo.toml", text)
        for entry in member_dir.readdir():
            if entry.basename in ("Cargo.toml", "BUILD", "BUILD.bazel"):
                continue
            rctx.symlink(entry, rel_dir + "/" + entry.basename)
        exported.append('"{}/Cargo.toml"'.format(rel_dir))

    rctx.file(
        "BUILD.bazel",
        'exports_files([{}], visibility = ["//visibility:public"])\n'.format(
            ", ".join(exported),
        ),
    )

_firecracker_manifests_repo = repository_rule(
    implementation = _firecracker_manifests_repo_impl,
    attrs = {
        "firecracker_base": attr.label(mandatory = True, allow_single_file = True),
    },
    doc = "Mirrors vendor/firecracker's Cargo manifests into an external repo so crate_universe never writes inside the git submodule.",
)

def _parse_workspace_package_version(cargo_toml_text):
    in_ws_pkg = False
    for line in cargo_toml_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            in_ws_pkg = stripped == "[workspace.package]"
            continue
        if in_ws_pkg and stripped.startswith("version"):
            _, _, rhs = stripped.partition("=")
            val = rhs.strip().strip('"')
            if val:
                return val
    return "0.0.0"

def _tlx_manifests_repo_impl(rctx):
    vendor_build = rctx.path(rctx.attr.vendor_build)
    tlx_dir = vendor_build.dirname.get_child("tlx")
    root_toml = tlx_dir.get_child("Cargo.toml")

    if not root_toml.exists:
        # Submodule not initialized (e.g. CI jobs with submodules: false): emit a valid empty
        # workspace stub so @crates and other crate_universe repos still evaluate cleanly.
        rctx.file(
            "Cargo.toml",
            '[package]\nname = "tlx-uninitialized"\nversion = "0.0.0"\nedition = "2021"\n',
        )
        rctx.file(
            "Cargo.lock",
            'version = 3\n\n[[package]]\nname = "tlx-uninitialized"\nversion = "0.0.0"\n',
        )
        rctx.file("src/lib.rs", "")
        rctx.file("version.bzl", 'TLX_VERSION = "0.0.0"\n')
        rctx.file(
            "BUILD.bazel",
            'exports_files(["Cargo.toml", "Cargo.lock", "version.bzl"], visibility = ["//visibility:public"])\n',
        )
        return

    root_text = rctx.read(root_toml)
    tlx_version = _parse_workspace_package_version(root_text)
    rctx.file("Cargo.toml", root_text)
    rctx.file("Cargo.lock", rctx.read(tlx_dir.get_child("Cargo.lock")))
    rctx.file("version.bzl", 'TLX_VERSION = "{}"\n'.format(tlx_version))

    exported = ['"Cargo.toml"', '"Cargo.lock"', '"version.bzl"']
    crates_root = tlx_dir.get_child("crates")
    for member_dir in crates_root.readdir():
        if not member_dir.is_dir:
            continue
        manifest = member_dir.get_child("Cargo.toml")
        if not manifest.exists:
            continue
        rel_dir = "crates/" + member_dir.basename
        rctx.file(rel_dir + "/Cargo.toml", rctx.read(manifest))
        for entry in member_dir.readdir():
            if entry.basename in ("Cargo.toml", "BUILD", "BUILD.bazel"):
                continue
            rctx.symlink(entry, rel_dir + "/" + entry.basename)
        exported.append('"{}/Cargo.toml"'.format(rel_dir))

    rctx.file(
        "BUILD.bazel",
        'exports_files([{}], visibility = ["//visibility:public"])\n'.format(
            ", ".join(exported),
        ),
    )

_tlx_manifests_repo = repository_rule(
    implementation = _tlx_manifests_repo_impl,
    attrs = {
        "vendor_build": attr.label(mandatory = True, allow_single_file = True),
    },
    doc = "Mirrors vendor/tlx's Cargo manifests into an external repo so crate_universe never writes inside the git submodule.",
)

def _sashiko_manifests_repo_impl(rctx):
    vendor_build = rctx.path(rctx.attr.vendor_build)
    sashiko_dir = vendor_build.dirname.get_child("sashiko")
    root_toml = sashiko_dir.get_child("Cargo.toml")

    if not root_toml.exists:
        # Submodule not initialized (e.g. CI jobs with submodules: false): emit a valid local-only
        # stub containing a zero-dep path crate for `libsql-ffi` so MODULE.bazel's
        # `crate.annotation(..., repositories = ["sashiko_crates"])` matches without touching
        # crates.io, letting @crates and other crate_universe repos evaluate cleanly.
        rctx.file(
            "stubs/libsql-ffi/Cargo.toml",
            '[package]\nname = "libsql-ffi"\nversion = "0.0.0"\nedition = "2024"\n',
        )
        rctx.file("stubs/libsql-ffi/src/lib.rs", "")
        rctx.file(
            "Cargo.toml",
            """[package]
name = "sashiko-uninitialized"
version = "0.0.0"
edition = "2024"

[dependencies]
libsql-ffi = { path = "stubs/libsql-ffi" }
""",
        )
        rctx.file(
            "Cargo.lock",
            """version = 4

[[package]]
name = "sashiko-uninitialized"
version = "0.0.0"
dependencies = [
 "libsql-ffi",
]

[[package]]
name = "libsql-ffi"
version = "0.0.0"
""",
        )
        rctx.file("src/lib.rs", "")
        rctx.file(
            "BUILD.bazel",
            'exports_files(["Cargo.toml", "Cargo.lock"], visibility = ["//visibility:public"])\n',
        )
        return

    # Mirror Cargo.toml with default = ["cache"] so Bazel resolves local-review + response
    # cache dependencies (libsql core) while skipping heavy server-only deps (axum/lettre/aws-lc-rs).
    root_text = rctx.read(root_toml).replace('default = ["server"]', 'default = ["cache"]')
    rctx.file("Cargo.toml", root_text)
    rctx.file("Cargo.lock", rctx.read(sashiko_dir.get_child("Cargo.lock")))

    # Symlink root src/ and build.rs so cargo metadata resolves the root package cleanly.
    for name in ("src", "build.rs"):
        child = sashiko_dir.get_child(name)
        if child.exists:
            rctx.symlink(child, name)

    exported = ['"Cargo.toml"', '"Cargo.lock"']
    for rel_dir in (
        "crates/sashiko-notes-pack",
        "projects/linux/prompts/notes/6.18",
        "projects/linux/prompts/notes/7.3",
    ):
        member_dir = sashiko_dir
        for part in rel_dir.split("/"):
            member_dir = member_dir.get_child(part)
        manifest = member_dir.get_child("Cargo.toml")
        if not manifest.exists:
            continue
        rctx.file(rel_dir + "/Cargo.toml", rctx.read(manifest))
        for entry in member_dir.readdir():
            if entry.basename in ("Cargo.toml", "BUILD", "BUILD.bazel"):
                continue
            rctx.symlink(entry, rel_dir + "/" + entry.basename)
        exported.append('"{}/Cargo.toml"'.format(rel_dir))

    rctx.file(
        "BUILD.bazel",
        'exports_files([{}], visibility = ["//visibility:public"])\n'.format(
            ", ".join(exported),
        ),
    )

_sashiko_manifests_repo = repository_rule(
    implementation = _sashiko_manifests_repo_impl,
    attrs = {
        "vendor_build": attr.label(mandatory = True, allow_single_file = True),
    },
    doc = "Mirrors vendor/sashiko's Cargo manifests into an external repo so crate_universe never writes inside the git submodule.",
)

def _cargo_manifests_ext_impl(mctx):
    for mod in mctx.modules:
        for cfg in mod.tags.workspace:
            _cargo_manifests_repo(
                name = cfg.name,
                cargo_lockfile = cfg.cargo_lockfile,
                root_manifest = cfg.root_manifest,
                member_manifests = cfg.member_manifests,
            )
        for cfg in mod.tags.firecracker:
            _firecracker_manifests_repo(
                name = cfg.name,
                firecracker_base = cfg.firecracker_base,
            )
        for cfg in mod.tags.tlx:
            _tlx_manifests_repo(
                name = cfg.name,
                vendor_build = cfg.vendor_build,
            )
        for cfg in mod.tags.sashiko:
            _sashiko_manifests_repo(
                name = cfg.name,
                vendor_build = cfg.vendor_build,
            )
    return mctx.extension_metadata(reproducible = True)

def _cargo_member_deps_ext_impl(mctx):
    for mod in mctx.modules:
        for cfg in mod.tags.workspace:
            _cargo_member_deps_repo(
                name = cfg.name,
                crates_bzl = cfg.crates_bzl,
                members_json = cfg.members_json,
            )
    return mctx.extension_metadata(reproducible = True)

_workspace_tag = tag_class(
    attrs = {
        "cargo_lockfile": attr.label(mandatory = True, allow_single_file = True),
        "member_manifests": attr.label_list(mandatory = True, allow_files = True),
        "name": attr.string(mandatory = True),
        "root_manifest": attr.label(mandatory = True, allow_single_file = True),
    },
)

_member_deps_workspace_tag = tag_class(
    attrs = {
        "crates_bzl": attr.label(mandatory = True, allow_single_file = True),
        "members_json": attr.label(mandatory = True, allow_single_file = True),
        "name": attr.string(mandatory = True),
    },
)

_firecracker_tag = tag_class(
    attrs = {
        "firecracker_base": attr.label(mandatory = True, allow_single_file = True),
        "name": attr.string(mandatory = True),
    },
)

_tlx_tag = tag_class(
    attrs = {
        "name": attr.string(mandatory = True),
        "vendor_build": attr.label(mandatory = True, allow_single_file = True),
    },
)

_sashiko_tag = tag_class(
    attrs = {
        "name": attr.string(mandatory = True),
        "vendor_build": attr.label(mandatory = True, allow_single_file = True),
    },
)

cargo_manifests = module_extension(
    implementation = _cargo_manifests_ext_impl,
    tag_classes = {
        "firecracker": _firecracker_tag,
        "sashiko": _sashiko_tag,
        "tlx": _tlx_tag,
        "workspace": _workspace_tag,
    },
)

cargo_member_deps = module_extension(
    implementation = _cargo_member_deps_ext_impl,
    tag_classes = {
        "workspace": _member_deps_workspace_tag,
    },
)
