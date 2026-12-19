# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""A split, removed dependency or empty test target must break the perimeter."""

import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import patch

import script

check = script.load("check-subsystem-verification")
TARGET = "//crates/server:wire_test"
CASE = "server/tests/hostile.rs"


class Verification(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.crate = self.root / "crates/server"
        (self.crate / "src").mkdir(parents=True)
        (self.crate / "tests").mkdir()
        (self.crate / "Cargo.toml").touch()
        (self.crate / "src/lib.rs").touch()
        (self.root / "MODULE.bazel").write_text('_MEMBER_MANIFESTS = [\n"//crates/server:Cargo.toml",\n]')
        registry = f"crate server production\nhostile {TARGET} {CASE} rejects\n  lib.rs\n"
        (self.root / check.MAP).parent.mkdir()
        (self.root / check.MAP).write_text(registry)
        _, self.files = check.registry(registry)
        self.rules = {
            TARGET: ("py_test", {"//crates/server:runner"}, []),
            "//crates/server:runner": ("rust_test", {"//crates/server:tests/hostile.rs",
                                                     "//crates/server:src/lib.rs"}, []),
        }
        self.source = self.root / "crates" / CASE
        self.source.write_text("#[tokio::test]\nasync fn rejects() {}")

    def test_new_file_and_unclassified_split_are_rejected(self):
        with patch.object(check, "ROOT", self.root), patch.object(check, "graph") as graph:
            check.main(["--inventory-only"])
            (self.crate / "src/new.rs").touch()
            with self.assertRaisesRegex(ValueError, "new.rs"):
                check.main(["--inventory-only"])
            split = self.crate.parent / "split"
            split.mkdir()
            (split / "Cargo.toml").touch()
            with self.assertRaisesRegex(ValueError, "split"):
                check.main(["--inventory-only"])
            graph.assert_not_called()

    def test_default_checks_the_graph(self):
        self.rules[TARGET][1].clear()
        with patch.object(check, "ROOT", self.root), patch.object(check, "graph", return_value=self.rules):
            with self.assertRaisesRegex(ValueError, "is not built by"):
                check.main([])

    def test_only_a_shuttle_schedule_names_the_os_it_alone_is_built_on(self):
        shuttle = "//crates/server:server_shuttle_test"
        line = f"crate server production\nshuttle {shuttle} {CASE} rejects linux\n  lib.rs\n"
        _, files = check.registry(line)
        self.assertEqual(files, {"server/src/lib.rs": ("shuttle", shuttle, CASE, "rejects")})
        for bad in [line.replace("linux", "darwin"), line.replace("linux", "linux macos"),
                    f"crate server production\nhostile {TARGET} {CASE} rejects linux\n  lib.rs\n"]:
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "names its OS"):
                check.registry(bad)

    def test_schedule_feature_and_filter_are_both_required(self):
        xml = f"""<query>
          <rule name="{TARGET}"><list name="args">
            <string value="bin"/><string value="shuttle_tests::"/>
          </list></rule>
          <rule name="{TARGET}_bin"><list name="crate_features">
            <string value="shuttle"/>
          </list></rule>
        </query>"""
        check.check_schedules(ET.fromstring(xml), {TARGET})
        for mutation in [xml.replace('value="shuttle"', 'value="testing"'),
                         xml.replace("shuttle_tests::", "drain::shuttle_tests::")]:
            with self.assertRaisesRegex(ValueError, "must enable"):
                check.check_schedules(ET.fromstring(mutation), {TARGET})

    def test_dedicated_guest_target_must_run_the_exact_ignored_case(self):
        name = "tests::hostile::rejects"
        self.source.write_text('#[test]\n#[ignore = "needs a guest"]\nfn rejects() {}')
        files = {"server/src/lib.rs": ("e2e", TARGET, CASE, name)}
        inputs = self.rules["//crates/server:runner"][1]
        self.rules[TARGET] = ("rust_test", inputs, ["--ignored", "--exact", name, "--nocapture"])
        check.verify(self.root, files, self.rules)
        for args in [[], ["--exact", name], ["--ignored", "--exact", "other::rejects"]]:
            self.rules[TARGET] = ("rust_test", inputs, args)
            with self.subTest(args=args), self.assertRaisesRegex(ValueError, "must select"):
                check.verify(self.root, files, self.rules)

    def test_registered_target_must_still_build_the_module_and_a_real_case(self):
        check.verify(self.root, self.files, self.rules)
        for rule in [None, ("rust_library", self.rules[TARGET][1]),
                     ("rust_test", {"//crates/server:tests/hostile.rs"}),
                     ("rust_test", {"//crates/server:src/lib.rs"})]:
            with self.subTest(rule=rule), self.assertRaises(ValueError):
                graph = self.rules.copy()
                if rule:
                    graph[TARGET] = rule
                else:
                    del graph[TARGET]
                check.verify(self.root, self.files, graph)
        for body in ["fn rejects() {}", "#[test]\nfn rejects_sometimes() {}",
                     "#[ignore]\n#[test]\nfn rejects() {}"]:
            self.source.write_text(body)
            with self.subTest(body=body), self.assertRaisesRegex(ValueError, "missing"):
                check.verify(self.root, self.files, self.rules)


if __name__ == "__main__":
    unittest.main()
