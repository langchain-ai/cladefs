# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Tests of scripts/test-weakening.py, which flags commits weakening a check unless their message
says why, and of scripts/hooks/commit-msg, which runs it on what is staged (TASK-444.9): in a
repository of their own, a commit before and one after."""

import os
import subprocess
import unittest

from script import SCRIPTS
from pylib.git_repo_case import GitRepoCase

CHECKER = SCRIPTS / "test-weakening.py"
HOOK = SCRIPTS / "hooks" / "commit-msg"

TESTS = """\
#[test]
fn appends() {
    let log = Log::new();
    log.append(b"a");
    assert_eq!(log.len(), 1);
    assert!(log.bytes() < 4096);
}

#[test]
fn truncates() {
    let log = Log::new();
    log.truncate(0);
    assert!(log.is_empty());
}
"""

CONFIG = """\
SPECIFICATION Spec
CONSTANTS
    Hosts = {h1, h2}
    MaxTakes = 2
INVARIANTS
    NoAckedLost
    KeysWrittenOnce
CHECK_DEADLOCK FALSE
"""


class TestWeakeningTest(GitRepoCase):
    def setUp(self):
        super().setUp()
        self.init_repo()
        self.write("crates/log/src/tests.rs", TESTS)
        self.write("specs/bucket/Bucket.cfg", CONFIG)
        self.write("specs/bucket/mutations/NoFences.cfg", CONFIG)
        self.write("guest/sim/known-failures", "# task, then failure\n")
        self.write("scripts/zloop.sh", 'seeds=3000\n')
        self.base = self.commit("base")

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", message)
        return self.git("rev-parse", "HEAD")

    def check(self):
        """The checker over what came after the base: its status and what it said."""
        ran = subprocess.run([CHECKER, f"{self.base}..HEAD"], cwd=self.repo, capture_output=True,
                             text=True)
        return ran.returncode, ran.stdout

    def assert_flags(self, rule, line):
        status, said = self.check()
        self.assertEqual(status, 1, said)
        self.assertIn(f": {rule}", said)
        self.assertIn(line, said)
        self.assertIn("its message doesn't say why", said)

    def test_a_removed_assertion_is_flagged(self):
        self.edit("crates/log/src/tests.rs", "    assert!(log.is_empty());\n", "")
        self.commit("truncates: no check")
        self.assert_flags("assertion-removed (1 removed, 0 added)",
                          "crates/log/src/tests.rs:13: assertion-removed")

    def test_an_assertion_restated_is_not(self):
        self.edit("crates/log/src/tests.rs", "    assert!(log.is_empty());\n",
                  "    assert_eq!(log.len(), 0);\n")
        self.commit("truncates: the length")
        self.assertEqual(self.check(), (0, ""))

    def test_an_assertion_moved_to_another_file_is_not(self):
        self.edit("crates/log/src/tests.rs", "    assert!(log.is_empty());\n", "")
        self.write("crates/log/tests/truncate.rs", "fn check(log: &Log) {\n"
                   "    assert!(log.is_empty());\n}\n")
        self.commit("truncate's check in a file of its own")
        self.assertEqual(self.check(), (0, ""))

    def test_a_bound_loosened_is_flagged(self):
        self.edit("crates/log/src/tests.rs", "log.bytes() < 4096", "log.bytes() < 8192")
        self.commit("bigger logs")
        self.assert_flags("bound-loosened", "crates/log/src/tests.rs:6")

    def test_a_bound_tightened_or_an_expected_value_changed_is_not(self):
        self.edit("crates/log/src/tests.rs", "log.bytes() < 4096", "log.bytes() < 1024")
        self.edit("crates/log/src/tests.rs", "assert_eq!(log.len(), 1)", "assert_eq!(log.len(), 2)")
        self.commit("smaller logs, two entries")
        self.assertEqual(self.check(), (0, ""))

    def test_an_ignored_test_is_flagged(self):
        self.edit("crates/log/src/tests.rs", "#[test]\nfn truncates",
                  '#[test]\n#[ignore = "flaky"]\nfn truncates')
        self.commit("truncates ignored")
        self.assert_flags("test-ignored", '#[ignore = "flaky"]')

    def test_a_test_added_ignored_or_expecting_a_panic_is_not(self):
        # A benchmark run by hand, and a test of a panic: nothing checked before is checked less
        # (TASK-468: 669ed6892, c563138a6, 880a20f59).
        self.edit("crates/log/src/tests.rs", "#[test]\nfn truncates",
                  '#[test]\n#[ignore = "a benchmark: --run-ignored only"]\nfn bench_appends() {\n'
                  '    Log::new().append(b"a");\n}\n\n'
                  '#[should_panic(expected = "closed")]\n#[test]\nfn appends_closed() {\n'
                  '    Log::closed().append(b"a");\n}\n\n#[test]\nfn truncates')
        self.write("scripts/tests/test_zloop.py", "import unittest\n\n\n"
                   "class TestZloop(unittest.TestCase):\n    def test_soak(self):\n"
                   '        self.skipTest("an hour: by hand")\n')
        self.commit("a benchmark, a panic's test and a soak")
        self.assertEqual(self.check(), (0, ""))

    def test_an_existing_test_ignored_beside_one_added_is_flagged(self):
        self.edit("crates/log/src/tests.rs", "#[test]\nfn truncates",
                  '#[test]\nfn appends_twice() {\n    Log::new().append(b"ab");\n}\n\n'
                  '#[test]\n#[ignore = "flaky"]\nfn truncates')
        self.commit("appends twice; truncates ignored")
        self.assert_flags("test-ignored", '#[ignore = "flaky"]')

    def test_a_test_renamed_or_moved_and_ignored_is_flagged(self):
        self.edit("crates/log/src/tests.rs", "#[test]\nfn truncates",
                  '#[test]\n#[ignore = "flaky"]\nfn truncates_to_nothing')
        self.commit("truncates renamed, ignored")
        self.assert_flags("test-ignored", '#[ignore = "flaky"]')
        self.base = self.commit("past it")
        text = (self.repo / "crates/log/src/tests.rs").read_text()
        cut = text.index("\n#[test]\n#[ignore") + 1
        self.write("crates/log/src/tests.rs", text[:cut])
        self.write("crates/log/tests/truncate.rs",
                   text[cut:].replace('#[ignore = "flaky"]', '#[ignore = "slow"]'))
        self.commit("truncates in a file of its own, ignored for another reason")
        self.assert_flags("test-ignored", '#[ignore = "slow"]')

    def test_an_ignored_test_moved_as_it_is_is_not(self):
        self.edit("crates/log/src/tests.rs", "#[test]\nfn truncates",
                  '#[test]\n#[ignore = "flaky"]\nfn truncates')
        self.base = self.commit("truncates ignored")
        text = (self.repo / "crates/log/src/tests.rs").read_text()
        cut = text.index("\n#[test]\n#[ignore") + 1
        self.write("crates/log/src/tests.rs", text[:cut])
        self.write("crates/log/tests/truncate.rs", text[cut:])
        self.commit("truncates in a file of its own")
        self.assertEqual(self.check(), (0, ""))

    def test_a_removed_test_is_flagged(self):
        text = (self.repo / "crates/log/src/tests.rs").read_text()
        self.write("crates/log/src/tests.rs", text[:text.index("\n#[test]\nfn truncates") + 1])
        self.commit("truncates gone")
        self.assert_flags("test-removed (1 #[test] more removed than added)",
                          "crates/log/src/tests.rs:9: test-removed")

    def test_a_lowered_count_is_flagged(self):
        self.edit("scripts/zloop.sh", "seeds=3000", "seeds=300")
        self.commit("fewer seeds")
        self.assert_flags("count-lowered", "scripts/zloop.sh:1: count-lowered: seeds=300")

    def test_a_raised_count_is_not(self):
        self.edit("scripts/zloop.sh", "seeds=3000", "seeds=30000")
        self.commit("more seeds")
        self.assertEqual(self.check(), (0, ""))

    def test_a_narrowed_generator_is_flagged(self):
        self.write("crates/log/src/model_tests.rs", "proptest! {\n"
                   "    fn appends(n in 0..1000usize) {\n        run(n);\n    }\n}\n")
        self.commit("model test")
        self.base = self.git("rev-parse", "HEAD")
        self.edit("crates/log/src/model_tests.rs", "0..1000usize", "0..10usize")
        self.edit("crates/log/src/model_tests.rs", "        run(n);\n",
                  "        prop_assume!(n != 7);\n        run(n);\n")
        self.commit("smaller")
        status, said = self.check()
        self.assertEqual(status, 1, said)
        self.assertIn("model_tests.rs:2: generator-narrowed: fn appends(n in 0..10usize) {", said)
        self.assertIn("model_tests.rs:3: generator-narrowed: prop_assume!(n != 7);", said)

    def test_a_known_failure_added_is_flagged(self):
        self.edit("guest/sim/known-failures", "\n", "\nTASK-9 interleave seed 12\n")
        self.commit("known failure")
        self.assert_flags("known-failure-added", "TASK-9 interleave seed 12")

    def test_an_invariant_removed_is_flagged(self):
        self.edit("specs/bucket/Bucket.cfg", "    KeysWrittenOnce\n", "")
        self.commit("Bucket: one invariant less")
        self.assert_flags("invariant-removed", "specs/bucket/Bucket.cfg:7: invariant-removed")

    def test_a_constant_lowered_is_flagged_and_one_reordered_is_not(self):
        self.edit("specs/bucket/Bucket.cfg", "MaxTakes = 2", "MaxTakes = 1")
        self.edit("specs/bucket/Bucket.cfg", "    Hosts = {h1, h2}\n", "")
        self.edit("specs/bucket/Bucket.cfg", "CONSTANTS\n", "CONSTANTS\n    Hosts = {h1, h2}\n")
        self.commit("Bucket: one take")
        status, said = self.check()
        self.assertEqual(status, 1, said)
        self.assertIn("spec-config-narrowed: MaxTakes = 1", said)
        self.assertNotIn("Hosts", said)

    def test_scope_swap_loses_a_module_even_with_the_same_count(self):
        path = "scripts/subsystem-verification"
        self.write(path, "crate log production\n  append.rs recover.rs\n")
        self.base = self.commit("register log")
        self.edit(path, "recover.rs", "other.rs")
        self.commit("swap")
        self.assert_flags("scope-reduced", "crates/log/src/recover.rs")

    def test_a_module_keeps_its_test_kind_target_and_case(self):
        path = "scripts/subsystem-verification"
        self.write(path, "crate log production\nshuttle //crates/log:race log/src/lib.rs drains\n  lib.rs\n")
        self.base = self.commit("schedule log drain")
        for old, new in [("shuttle", "transient"), (":race", ":other"), ("drains", "another")]:
            self.edit(path, old, new)
            head = self.commit("change verification")
            self.assert_flags("scope-reduced", "crates/log/src/lib.rs")
            self.base = head

    def test_filter_or_feature_cannot_silently_disable_a_shuttle_target(self):
        path = "crates/server/BUILD.bazel"
        self.write(path, 'crate_features = ["shuttle"]\nargs = ["shuttle_tests::"]\n')
        self.base = self.commit("schedule all")
        self.edit(path, '["shuttle"]', '[]')
        head = self.commit("disable")
        self.assert_flags("scope-reduced", "crate_features")
        self.base = head
        self.edit(path, 'shuttle_tests::', 'drain::shuttle_tests::')
        self.commit("narrow")
        self.assert_flags("scope-reduced", "args")

    def test_narrower_lint_glob_needs_an_explanation(self):
        self.write("scripts/rust-rules.py", 'files = root.rglob("*.rs")\n')
        self.base = self.commit("scan all")
        self.edit("scripts/rust-rules.py", "*.rs", "lib.rs")
        self.commit("only the crate root")
        self.assert_flags("scope-reduced", 'root.rglob("*.rs")')

    def test_dropping_a_crate_from_a_multiline_selector_needs_an_explanation(self):
        path = "scripts/rust-rules.py"
        self.write(path, 'CHECKED = (\n    "daemon",\n    "wire",\n)\n')
        self.base = self.commit("check both")
        self.edit(path, '    "wire",\n', '')
        self.commit("skip wire")
        self.assert_flags("scope-reduced", '"wire"')

    def test_growing_a_shrink_only_exemption_list_is_flagged_and_shrinking_passes(self):
        path = "scripts/rust-rules.py"
        self.write(path, 'SYNC_HOST_FS_LEGACY_FILES = (\n    "/local_cell/src/host.rs",\n)\n')
        self.base = self.commit("initial legacy list")
        self.edit(
            path,
            '    "/local_cell/src/host.rs",\n',
            '    "/local_cell/src/host.rs",\n    "/cladefsd/src/new_sync.rs",\n',
        )
        head = self.commit("add legacy exemption")
        self.assert_flags("scope-reduced", '"/cladefsd/src/new_sync.rs"')
        self.base = head
        self.edit(path, '    "/cladefsd/src/new_sync.rs",\n', '')
        self.commit("remove legacy exemption")
        status, said = self.check()
        self.assertEqual(status, 0, said)

    def test_a_mutant_removed_is_flagged(self):
        (self.repo / "specs/bucket/mutations/NoFences.cfg").unlink()
        self.commit("NoFences gone")
        self.assert_flags("mutant-removed", "specs/bucket/mutations/NoFences.cfg:0")

    def test_a_message_saying_why_lets_it_be(self):
        self.edit("crates/log/src/tests.rs", "    assert!(log.is_empty());\n", "")
        self.commit("truncates: no check\n\nWeakens-tests: TASK-12, truncate keeps its head")
        status, said = self.check()
        self.assertEqual(status, 0, said)
        self.assertIn("weakens checks, as its message says why:", said)

    def test_every_commit_of_the_range_is_checked_for_itself(self):
        self.edit("crates/log/src/tests.rs", "    assert!(log.is_empty());\n", "")
        first = self.commit("truncates: no check")
        self.edit("crates/log/src/tests.rs", "fn truncates() {\n",
                  "fn truncates() {\n    assert!(Log::new().is_empty());\n")
        self.commit("a check back, elsewhere")
        status, said = self.check()
        self.assertEqual(status, 1, said)
        self.assertIn(f"{first[:12]}: weakens checks", said)

    def squash(self, message, base=None, head="HEAD"):
        """The checker over what `head` brings since it left `base` (the base commit, by
        default), as the one commit a squash merge lands with `message`: its status and what it
        said."""
        file = self.repo / ".git" / "SQUASH_MESSAGE"
        file.write_text(message)
        revisions = f"{base or self.base}...{head}"
        ran = subprocess.run([CHECKER, "--squash", revisions, "--message", file], cwd=self.repo,
                             capture_output=True, text=True)
        return ran.returncode, ran.stdout + ran.stderr

    def test_a_squash_says_why_in_its_own_message_not_its_commits(self):
        """Board 19010: a pull request's commit said why, its description didn't, and its squash
        landed on main saying nothing."""
        self.edit("crates/log/src/tests.rs", "    assert!(log.is_empty());\n", "")
        self.commit("truncates: no check\n\nWeakens-tests: TASK-12, truncate keeps its head")
        self.assertEqual(self.check()[0], 0)
        status, said = self.squash("Truncate keeps its head (#1)\n\n## Summary\n")
        self.assertEqual(status, 1, said)
        self.assertIn("squash: weakens checks, and its message doesn't say why", said)
        self.assertIn("crates/log/src/tests.rs:", said)
        status, said = self.squash("Truncate keeps its head (#1)\n\nWeakens-tests: TASK-12\n")
        self.assertEqual(status, 0, said)
        self.assertIn("squash: weakens checks, as its message says why:", said)

    def test_a_squash_is_checked_as_the_one_change_it_lands(self):
        self.edit("crates/log/src/tests.rs", "    assert!(log.is_empty());\n", "")
        self.commit("truncates: no check")
        self.edit("crates/log/src/tests.rs", "fn truncates() {\n",
                  "fn truncates() {\n    assert!(Log::new().is_empty());\n")
        self.commit("a check back, elsewhere")
        self.assertEqual(self.squash("Truncate's check moved (#1)\n"), (0, ""))

    def test_a_squash_brings_only_its_change_since_it_left_its_base(self):
        """What its base gained since, a check of main's, is no part of it: the request takes
        nothing away by not having it."""
        self.git("switch", "-q", "-c", "request")
        self.edit("scripts/zloop.sh", "seeds=3000\n", "seeds=4000\n")
        self.commit("more seeds")
        self.git("switch", "-q", "main")
        self.edit("crates/log/src/tests.rs", "fn truncates() {\n",
                  "fn truncates() {\n    assert!(Log::new().is_empty());\n")
        main = self.commit("truncates: a check more")
        self.assertEqual(self.squash("More seeds (#1)\n", base=main, head="request"), (0, ""))

    def test_a_squash_needs_its_message(self):
        ran = subprocess.run([CHECKER, "--squash", f"{self.base}...HEAD"], cwd=self.repo,
                             capture_output=True, text=True)
        self.assertEqual(ran.returncode, 2, ran.stderr)
        self.assertIn("--squash needs --message", ran.stderr)

    def test_the_hook_refuses_a_staged_weakening_and_takes_a_reason(self):
        self.git("config", "core.hooksPath", str(HOOK.parent))
        self.edit("crates/log/src/tests.rs", "    assert!(log.is_empty());\n", "")
        self.git("add", "-A")
        refused = subprocess.run(["git", "-C", self.repo, "commit", "-q", "-m", "no check"],
                                 capture_output=True, text=True,
                                 env={**os.environ, "GIT_DIR": str(self.repo / ".git")})
        self.assertEqual(refused.returncode, 1, refused.stdout + refused.stderr)
        self.assertIn("staged: weakens checks, and its message doesn't say why", refused.stderr)
        self.git("commit", "-q", "-m", "no check\n\nWeakens-tests: TASK-12")
        self.assertEqual(self.git("log", "-1", "--format=%s"), "no check")

    def test_stateright_spec_model_weakening_is_flagged(self):
        model = (
            "pub const DEFAULT: M = M { max_takes: 2 };\n"
            "fn properties() {\n"
            '    vec![Property::always("NoAckedLost", |_, _| true)];\n'
            "}\n"
            "fn run_all(t: usize) {\n"
            "    for m in [\n"
            "        BucketModel::BUCKET,\n"
            "        BucketModel::BUCKET_WAL,\n"
            "    ] {\n"
            "        check_intact_sym(m, t);\n"
            "    }\n"
            "    check_intact(HandoffModel::BUCKET_HANDOFF, t);\n"
            '    check_mutation("bucket/NoFences", DEFAULT, "NoAckedLost", |_, _| true, t);\n'
            '    let table = &[(Rule::AbortIsolation, "DurableRetained")];\n'
            '    let witnesses = &[("ReachesWpUnpopulated", |_, _| true)];\n'
            "}\n"
        )
        self.write("crates/spec_models/src/bucket.rs", model)
        self.base = self.commit("add stateright model")

        self.edit("crates/spec_models/src/bucket.rs", "max_takes: 2", "max_takes: 1")
        self.commit("lower bound")
        self.assert_flags("spec-config-narrowed", "max_takes: 1")

        self.write("crates/spec_models/src/bucket.rs", model)
        self.base = self.commit("restore")
        self.edit("crates/spec_models/src/bucket.rs",
                  '    vec![Property::always("NoAckedLost", |_, _| true)];\n',
                  "    vec![];\n")
        self.commit("drop invariant")
        self.assert_flags("invariant-removed", 'Property::always("NoAckedLost"')

        self.write("crates/spec_models/src/bucket.rs", model)
        self.base = self.commit("restore")
        self.edit("crates/spec_models/src/bucket.rs", "        BucketModel::BUCKET_WAL,\n", "")
        self.commit("drop intact config from table")
        self.assert_flags("invariant-removed", "BucketModel::BUCKET_WAL")

        self.write("crates/spec_models/src/bucket.rs", model)
        self.base = self.commit("restore")
        self.edit("crates/spec_models/src/bucket.rs",
                  "    check_intact(HandoffModel::BUCKET_HANDOFF, t);\n", "")
        self.commit("drop check_intact call")
        self.assert_flags("invariant-removed", "check_intact(HandoffModel::BUCKET_HANDOFF")

        self.write("crates/spec_models/src/bucket.rs", model)
        self.base = self.commit("restore")
        self.edit("crates/spec_models/src/bucket.rs",
                  '    check_mutation("bucket/NoFences", DEFAULT, "NoAckedLost", |_, _| true, t);\n',
                  '    check_mutation("bucket/NoOther", DEFAULT, "NoAckedLost", |_, _| true, t);\n')
        self.commit("swap mutation for unrelated one")
        self.assert_flags("mutant-removed", 'check_mutation("bucket/NoFences"')

        self.write("crates/spec_models/src/bucket.rs", model)
        self.base = self.commit("restore")
        self.edit("crates/spec_models/src/bucket.rs",
                  '    let table = &[(Rule::AbortIsolation, "DurableRetained")];\n',
                  "    let table = &[];\n")
        self.commit("drop Rule table row")
        self.assert_flags("mutant-removed", "Rule::AbortIsolation")

        self.write("crates/spec_models/src/bucket.rs", model)
        self.base = self.commit("restore")
        self.edit("crates/spec_models/src/bucket.rs",
                  '    let witnesses = &[("ReachesWpUnpopulated", |_, _| true)];\n',
                  "    let witnesses = &[];\n")
        self.commit("drop bare Reaches witness")
        self.assert_flags("mutant-removed", "ReachesWpUnpopulated")


if __name__ == "__main__":
    unittest.main()
