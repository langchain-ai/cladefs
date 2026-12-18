# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Tests for scripts/run-proptests.py discovery, target resolution, and execution checks."""

from pathlib import Path
import stat
import sys
import tempfile
import unittest

import script

RUNNER = script.load("run-proptests")


class Discovery(unittest.TestCase):

    def test_extracts_block_and_inline_proptests_while_ignoring_comments_and_strings(self):
        src = r'''
// proptest! { #[test] fn commented_out() {} }
/*
proptest! {
    /* nested */
    #[test]
    fn block_commented() {}
}
*/
const EXAMPLE: &str = "proptest! { #[test] fn in_string() {} }";
const RAW: &str = r##"proptest! { #[test] fn in_raw_string() {} }"##;

proptest! {
    #![proptest_config(ProptestConfig::default())]

    /// Doc comment with a brace `{` and `proptest!`.
    #[test]
    fn roundtrip_block(x in any::<u64>()) {
        let brace = '{';
        let _ = (x, brace);
    }

    #[test]
    #[should_panic]
    fn panics_on_bad(x in any::<u8>()) {
        panic!("{x}");
    }
}

#[test]
fn inline_proptest_wrapper() {
    proptest!(|(x in any::<u32>())| {
        prop_assert_eq!(x, x);
    });
}

#[test]
fn ordinary_unit_test() {
    assert_eq!(1 + 1, 2);
}
'''
        self.assertEqual(
            RUNNER.extract_proptest_fns(src),
            ["inline_proptest_wrapper", "panics_on_bad", "roundtrip_block"],
        )

    def test_excludes_separately_hunted_hostile_test(self):
        src = """
#[test]
fn a_compromised_vm_process_harms_no_tenant_beside_it() {
    proptest!(|(x in any::<u8>())| { let _ = x; });
}
"""
        self.assertEqual(RUNNER.extract_proptest_fns(src), [])

    def test_resolves_standard_isolated_raw_and_integration_targets(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # Standard cladefs_rust_test with a commented-out `isolated = True` inside the rule.
            alpha = root / "crates" / "alpha"
            (alpha / "src").mkdir(parents=True)
            (alpha / "BUILD.bazel").write_text(
                """
# cladefs_rust_test(name = "commented_out_test", isolated = True)
cladefs_rust_test(
    name = "alpha_test",
    crate = ":alpha",
    # isolated = True
    isolated = False,
)
""",
                encoding="utf-8",
            )
            (alpha / "src" / "lib.rs").write_text(
                "proptest! { #[test] fn alpha_prop(x in any::<u64>()) { let _ = x; } }\n",
                encoding="utf-8",
            )

            # Isolated cladefs_rust_test + integration test using glob in srcs.
            beta = root / "crates" / "beta"
            (beta / "src").mkdir(parents=True)
            (beta / "tests" / "nested").mkdir(parents=True)
            (beta / "BUILD.bazel").write_text(
                """
cladefs_rust_test(
    name = "beta_test",
    crate = ":beta",
    isolated = True,
)
cladefs_rust_test(
    name = "beta_extra_test",
    srcs = ["tests/extra.rs"] + glob(["tests/nested/**/*.rs"]),
    isolated = False,
)
""",
                encoding="utf-8",
            )
            (beta / "src" / "mod.rs").write_text(
                "proptest! { #[test] fn beta_unit_prop(x in any::<u8>()) { let _ = x; } }\n",
                encoding="utf-8",
            )
            (beta / "tests" / "extra.rs").write_text(
                "proptest! { #[test] fn beta_integ_prop(x in any::<u8>()) { let _ = x; } }\n",
                encoding="utf-8",
            )
            (beta / "tests" / "nested" / "sub.rs").write_text(
                "proptest! { #[test] fn beta_nested_prop(x in any::<u8>()) { let _ = x; } }\n",
                encoding="utf-8",
            )

            # Raw rust_test crate (like unkernel_host).
            gamma = root / "crates" / "gamma"
            (gamma / "src").mkdir(parents=True)
            (gamma / "BUILD.bazel").write_text(
                """
rust_test(
    name = "gamma_test",
    srcs = glob(["src/**/*.rs"]),
)
""",
                encoding="utf-8",
            )
            (gamma / "src" / "cpio.rs").write_text(
                "proptest! { #[test] fn gamma_prop(x in any::<u8>()) { let _ = x; } }\n",
                encoding="utf-8",
            )

            discovered, unresolved = RUNNER.discover(root)
            self.assertEqual(unresolved, [])
            self.assertEqual(
                discovered,
                {
                    "//crates/alpha:alpha_test": ["alpha_prop"],
                    "//crates/beta:beta_extra_test": ["beta_integ_prop", "beta_nested_prop"],
                    "//crates/beta:beta_test_bin": ["beta_unit_prop"],
                    "//crates/gamma:gamma_test": ["gamma_prop"],
                },
            )

    def test_surfaces_unresolved_proptest_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            crate = root / "crates" / "orphan"
            (crate / "tests").mkdir(parents=True)
            (crate / "BUILD.bazel").write_text(
                'cladefs_rust_test(name = "orphan_test", crate = ":orphan")\n',
                encoding="utf-8",
            )
            (crate / "tests" / "unwired.rs").write_text(
                "proptest! { #[test] fn lost_prop(x in any::<u8>()) { let _ = x; } }\n",
                encoding="utf-8",
            )
            discovered, unresolved = RUNNER.discover(root)
            self.assertEqual(discovered, {})
            self.assertEqual(unresolved, [("crates/orphan/tests/unwired.rs", ["lost_prop"])])
            self.assertEqual(
                RUNNER.run_proptests(
                    discovered=discovered,
                    unresolved=unresolved,
                    cases=16,
                    seed=1,
                    replay_path=None,
                    sequential=True,
                    filter_re=None,
                ),
                1,
            )

    def test_match_compiled_tests_checks_exact_leaf_name(self):
        compiled = [
            "codec::tests::told_and_made_decode_as_encoded",
            "codec::tests::told_and_made_decode_as_encoded_extra",
            "top_level_prop",
        ]
        matched, missing = RUNNER.match_compiled_tests(
            compiled, ["told_and_made_decode_as_encoded", "top_level_prop", "dropped_by_cfg"]
        )
        self.assertEqual(
            matched,
            ["codec::tests::told_and_made_decode_as_encoded", "top_level_prop"],
        )
        self.assertEqual(missing, ["dropped_by_cfg"])

    def test_rejects_unexpanded_bazel_make_vars_in_env(self):
        self.assertEqual(
            RUNNER.validate_target_env("//crates/a:a_test", {"RUST_BACKTRACE": "1"}),
            [],
        )
        errors = RUNNER.validate_target_env(
            "//crates/u:u_test",
            {"HELPER": "$(rootpath //gpl:helper)"},
        )
        self.assertEqual(len(errors), 1)
        self.assertIn("$(rootpath //gpl:helper)", errors[0])

    def test_execute_matched_tests_fails_on_ignored_or_zero_executed_libtest(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_bin = Path(tmp) / "fake_libtest"
            fake_bin.write_text(
                f"""#!{sys.executable}
import os, sys
name = sys.argv[-1]
assert os.environ["PROPTEST_CASES"] == "64"
assert os.environ["PROPTEST_RNG_SEED"] == "7"
assert os.environ["PROPTEST_DISABLE_FAILURE_PERSISTENCE"] == "1"
if name == "ok_prop":
    print("running 1 test")
    print("test ok_prop ... ok")
    print("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out")
elif name == "ignored_prop":
    print("running 1 test")
    print("test ignored_prop ... ignored")
    print("test result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out")
else:
    print("running 0 tests")
    print("test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out")
""",
                encoding="utf-8",
            )
            fake_bin.chmod(fake_bin.stat().st_mode | stat.S_IXUSR)

            passed, failures = RUNNER.execute_matched_tests(
                [
                    ("//crates/t:t_test", str(fake_bin), {}, "ok_prop"),
                    ("//crates/t:t_test", str(fake_bin), {}, "ignored_prop"),
                    ("//crates/t:t_test", str(fake_bin), {}, "zero_prop"),
                ],
                cases=64,
                seed=7,
                sequential=True,
            )
            self.assertEqual(passed, 1)
            failed_names = {name: reason for _, name, reason, _, _ in failures}
            self.assertEqual(set(failed_names), {"ignored_prop", "zero_prop"})
            self.assertIn("ignored=1", failed_names["ignored_prop"])
            self.assertIn("passed=0", failed_names["zero_prop"])

    def test_glob_exclusions_route_to_explicit_target_and_duplicates_are_counted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            crate = root / "crates" / "delta"
            (crate / "src").mkdir(parents=True)
            (crate / "tests").mkdir(parents=True)
            (crate / "BUILD.bazel").write_text(
                """
cladefs_rust_test(
    name = "delta_test",
    crate = ":delta",
)
cladefs_rust_test(
    name = "delta_glob_test",
    srcs = glob(["tests/**/*.rs"], exclude = ["tests/special.rs"]),
)
cladefs_rust_test(
    name = "delta_special_test",
    srcs = ["tests/special.rs"],
)
""",
                encoding="utf-8",
            )
            (crate / "src" / "a.rs").write_text(
                "proptest! { #[test] fn roundtrip(x in any::<u8>()) { let _ = x; } }\n",
                encoding="utf-8",
            )
            (crate / "src" / "b.rs").write_text(
                "proptest! { #[test] fn roundtrip(x in any::<u8>()) { let _ = x; } }\n",
                encoding="utf-8",
            )
            (crate / "tests" / "special.rs").write_text(
                "proptest! { #[test] fn special_prop(x in any::<u8>()) { let _ = x; } }\n",
                encoding="utf-8",
            )

            discovered, unresolved = RUNNER.discover(root)
            self.assertEqual(unresolved, [])
            self.assertEqual(
                discovered,
                {
                    "//crates/delta:delta_special_test": ["special_prop"],
                    "//crates/delta:delta_test": ["roundtrip", "roundtrip"],
                },
            )
            matched, missing = RUNNER.match_compiled_tests(
                ["a::roundtrip"], discovered["//crates/delta:delta_test"]
            )
            self.assertEqual(matched, ["a::roundtrip"])
            self.assertEqual(missing, ["roundtrip (expected 2, found 1)"])


if __name__ == "__main__":
    unittest.main()
