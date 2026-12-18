# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Tests for tools/bazel/cargo_manifests.bzl canonical manifest & lockfile synthesis."""

import json
import re
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent


def _load_starlark_helpers():
    """Execute the pure helper functions in cargo_manifests.bzl under a minimal Starlark shim."""
    src = (ROOT / "tools" / "bazel" / "cargo_manifests.bzl").read_text()

    class _Attr:
        def __getattr__(self, _name):
            return lambda *a, **kw: None

    def _fail(msg):
        raise RuntimeError(msg)

    def _starlark_type(x):
        return {
            "str": "string",
            "dict": "dict",
            "list": "list",
            "bool": "bool",
            "int": "int",
        }.get(type(x).__name__, type(x).__name__)

    ns = {
        "fail": _fail,
        "type": _starlark_type,
        "repository_rule": lambda *a, **kw: None,
        "module_extension": lambda *a, **kw: None,
        "tag_class": lambda *a, **kw: None,
        "attr": _Attr(),
        "json": json,
    }
    exec(src, ns)
    return ns


def _parse_member_manifests(path, var_name):
    text = path.read_text()
    m = re.search(rf"(?ms)^{var_name}\s*=\s*\[(.*?)^\]", text)
    if not m:
        raise AssertionError(f"cannot find {var_name} in {path}")
    return sorted(re.findall(r'"(//crates/[^":]+:Cargo\.toml)"', m.group(1)))


def _read_workspace():
    root_text = (ROOT / "Cargo.toml").read_text()
    lock_text = (ROOT / "Cargo.lock").read_text()
    labels = _parse_member_manifests(ROOT / "MODULE.bazel", "_MEMBER_MANIFESTS")
    member_texts = {}
    for label in labels:
        rel_dir = label.removeprefix("//").removesuffix(":Cargo.toml")
        member_texts[rel_dir] = (ROOT / rel_dir / "Cargo.toml").read_text()
    return root_text, lock_text, member_texts


class CargoManifestsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bzl = _load_starlark_helpers()
        cls.root_text, cls.lock_text, cls.member_texts = _read_workspace()

    def test_declared_test_data_matches_module_bazel_members(self):
        mod_members = _parse_member_manifests(ROOT / "MODULE.bazel", "_MEMBER_MANIFESTS")
        build_members = _parse_member_manifests(
            ROOT / "scripts" / "tests" / "BUILD.bazel", "_MEMBER_CARGO_MANIFESTS"
        )
        self.assertEqual(mod_members, build_members)

    def test_toml_parser_matches_tomllib_on_all_manifests(self):
        for rel, raw in [("Cargo.toml", self.root_text)] + [
            (f"{k}/Cargo.toml", v) for k, v in sorted(self.member_texts.items())
        ]:
            got = self.bzl["_parse_toml"](raw)
            exp = tomllib.loads(raw)
            for key in (
                "workspace",
                "package",
                "dependencies",
                "dev-dependencies",
                "build-dependencies",
                "target",
                "features",
            ):
                if key in exp:
                    self.assertEqual(got.get(key), exp[key], f"{rel} [{key}]")

    def test_canonical_manifest_strips_failpoints_and_internal_packages(self):
        canon_toml, canon_lock, _ = self.bzl["_synthesize_canonical_workspace"](
            self.root_text, self.lock_text, self.member_texts
        )
        parsed_toml = tomllib.loads(canon_toml)
        parsed_lock = tomllib.loads(canon_lock)

        # failpoints must never be enabled in unified @crates//:fail.
        fail_dep = parsed_toml["dependencies"]["fail"]
        if isinstance(fail_dep, dict):
            self.assertNotIn("failpoints", fail_dep.get("features", []))
        self.assertEqual(parsed_toml["package"]["build"], "build.rs")

        # Internal workspace packages must be stripped from canonical Cargo.lock, leaving only
        # the synthetic root package + external crates.
        no_source = [p["name"] for p in parsed_lock["package"] if "source" not in p]
        self.assertEqual(no_source, ["cladefs-workspace-deps"])

        # External packages preserve Cargo's semver ordering (e.g. rand 0.8.8 before 0.10.3).
        rand_versions = [p["version"] for p in parsed_lock["package"] if p["name"] == "rand"]
        self.assertEqual(rand_versions, ["0.8.8", "0.9.5", "0.10.3"])

    def test_internal_and_reused_external_dep_produce_zero_churn(self):
        base_toml, base_lock, base_members = self.bzl["_synthesize_canonical_workspace"](
            self.root_text, self.lock_text, self.member_texts
        )

        # Simulate adding an internal workspace dep + reusing an already-present external dep
        # (both un-aliased `madsim-tonic` and a target-scoped already-unconditional dep).
        edited_members = dict(self.member_texts)
        edited_members["crates/sqlite_cladefs"] = (
            edited_members["crates/sqlite_cladefs"].replace(
                "[dependencies]\n",
                '[dependencies]\nlibcladefs.workspace = true\nmadsim-tonic = "=0.6.0"\n',
                1,
            )
            + '\n[target.\'cfg(target_os = "macos")\'.dependencies]\nserde_json = "1.0"\n'
        )
        marker = '[[package]]\nname = "sqlite_cladefs"\n'
        idx = self.lock_text.index(marker)
        didx = self.lock_text.index("dependencies = [\n", idx) + len("dependencies = [\n")
        edited_lock = (
            self.lock_text[:didx]
            + ' "libcladefs",\n "madsim-tonic",\n "serde_json",\n'
            + self.lock_text[didx:]
        )

        new_toml, new_lock, new_members = self.bzl["_synthesize_canonical_workspace"](
            self.root_text, edited_lock, edited_members
        )
        self.assertEqual(base_toml, new_toml)
        self.assertEqual(base_lock, new_lock)

        # Meanwhile members.json DOES pick up the newly added external deps for sqlite_cladefs.
        new_pkgs = {d["real_pkg"] for d in new_members["crates/sqlite_cladefs"]["deps"]}
        old_pkgs = {d["real_pkg"] for d in base_members["crates/sqlite_cladefs"]["deps"]}
        self.assertNotIn("madsim-tonic", old_pkgs)
        self.assertIn("madsim-tonic", new_pkgs)
        self.assertIn("serde_json", new_pkgs)

    def test_new_external_feature_changes_canonical_manifest(self):
        base_toml, _, _ = self.bzl["_synthesize_canonical_workspace"](
            self.root_text, self.lock_text, self.member_texts
        )
        edited_members = dict(self.member_texts)
        edited_members["crates/sqlite_cladefs"] = edited_members["crates/sqlite_cladefs"].replace(
            "[dependencies]\n",
            '[dependencies]\nserde_json = { version = "1.0.157", features = ["raw_value"] }\n',
            1,
        )
        new_toml, _, _ = self.bzl["_synthesize_canonical_workspace"](
            self.root_text, self.lock_text, edited_members
        )
        self.assertNotEqual(base_toml, new_toml)
        self.assertIn("raw_value", tomllib.loads(new_toml)["dependencies"]["serde_json"]["features"])

        # Feature entries using `tokio/<feat>` on a workspace-tokio crate must rewrite to madsim-tokio.
        edited_tokio = dict(self.member_texts)
        edited_tokio["crates/cladefs_core"] = edited_tokio["crates/cladefs_core"].replace(
            "[features]\n",
            '[features]\ndefault = ["tokio/full"]\n',
            1,
        )
        tokio_toml, _, _ = self.bzl["_synthesize_canonical_workspace"](
            self.root_text, self.lock_text, edited_tokio
        )
        self.assertIn("full", tomllib.loads(tokio_toml)["dependencies"]["madsim-tokio"]["features"])

    def test_module_bazel_lock_records_only_canonical_inputs(self):
        lock = json.loads((ROOT / "MODULE.bazel.lock").read_text())
        exts = lock["moduleExtensions"]
        for k in exts:
            self.assertNotIn("cargo_manifests", k)
            self.assertNotIn("cargo_member_deps", k)

        crate_ext = exts["@@rules_rust+//crate_universe:extensions.bzl%crate"]["general"]
        file_inputs = [
            x.split(" ", 1)[0]
            for x in crate_ext["recordedInputs"]
            if x.startswith("FILE:")
        ]
        self.assertEqual(
            sorted(file_inputs),
            [
                "FILE:@@+cargo_manifests+cladefs_cargo_manifests//Cargo.lock",
                "FILE:@@+cargo_manifests+cladefs_cargo_manifests//Cargo.toml",
            ],
        )

    def test_cfg_evaluator_matches_workspace_cfgs(self):
        eval_cfg = self.bzl["_eval_cfg_platforms"]
        self.assertEqual(
            eval_cfg('cfg(all(target_os = "macos", target_arch = "aarch64"))'),
            ["@@//tools/platforms:aarch64-apple-darwin"],
        )
        self.assertEqual(
            eval_cfg('cfg(target_arch = "wasm32")'),
            ["@@//tools/platforms:wasm32-unknown-unknown"],
        )
        self.assertEqual(
            eval_cfg('cfg(target_env = "musl")'),
            [
                "@@//tools/platforms:aarch64-unknown-linux-musl",
                "@@//tools/platforms:x86_64-unknown-linux-musl",
            ],
        )
        self.assertEqual(
            eval_cfg('cfg(all(unix, target_pointer_width = "64"))'),
            [
                "@@//tools/platforms:aarch64-apple-darwin",
                "@@//tools/platforms:aarch64-unknown-linux-gnu",
                "@@//tools/platforms:aarch64-unknown-linux-musl",
                "@@//tools/platforms:x86_64-apple-darwin",
                "@@//tools/platforms:x86_64-unknown-linux-gnu",
                "@@//tools/platforms:x86_64-unknown-linux-musl",
            ],
        )
        self.assertEqual(eval_cfg("cfg(madsim)"), [])

        with self.assertRaises(RuntimeError):
            eval_cfg('cfg(target_feature = "avx2")')
        with self.assertRaises(RuntimeError):
            eval_cfg("cfg(some_unknown_flag)")


if __name__ == "__main__":
    unittest.main()
