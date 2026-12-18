# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""The reference files of docs/operating.md (board 8609) against the daemon they are for:
each metric the alerting rules name is one cladefsd serves, as a rule on a metric renamed or gone
never fires and says nothing (promtool, scripts/check-alerts.sh, checks only that the rules load
and fire on series their tests make up); and the unit's stop waits past the drain it configures,
as systemd's SIGKILL at TimeoutStopSec would cut a drain short, its cells left unuploaded."""

import re
import unittest
from pathlib import Path

from script import SCRIPTS

ROOT = SCRIPTS.parent
EXAMPLES = ROOT / "docs" / "examples"
DAEMON = ROOT / "crates" / "cladefsd" / "src"


def served():
    """The names of the metrics cladefsd serves, as its sources spell them: whole
    (`"cladefsd_host_disk_free_bytes"`), or without the prefix that metrics.rs's gauge tables and
    series add (`"memory_exhausted_arenas",`)."""
    names = set()
    for path in DAEMON.rglob("*.rs"):
        text = path.read_text()
        names.update(re.findall(r'"(cladefsd_[a-z_]+)[ "{]', text))
        if path.name == "metrics.rs":
            names.update("cladefsd_" + name for name in re.findall(r'^\s+"([a-z_]+)",$', text,
                                                                   re.MULTILINE))
    return names


class Examples(unittest.TestCase):
    def test_every_metric_the_alerts_name_is_served(self):
        rules = (EXAMPLES / "cladefsd-alerts.yml").read_text()
        named = set(re.findall(r"\b(cladefsd_[a-z_]+)\b", rules))
        self.assertGreater(len(named), 10, named)
        self.assertEqual(sorted(named - served()), [])

    def test_the_unit_gives_what_jailed_tenants_need_and_no_more(self):
        """Codex's review (hotbed review 69): run as a user of its own with no capability, the
        daemon refused every grant (chown of the tenant's socket to its jails' user: EPERM) and
        every jailed VM process (not its own to signal, Peer::connected)."""
        unit = (EXAMPLES / "cladefsd.service").read_text()
        caps = {"CAP_CHOWN", "CAP_FOWNER", "CAP_KILL", "CAP_DAC_OVERRIDE"}
        for key in ["AmbientCapabilities", "CapabilityBoundingSet"]:
            line = re.search(rf"^{key}=(.*)$", unit, re.MULTILINE).group(1)
            self.assertEqual(set(line.split()), caps, key)
        self.assertRegex(unit, r"(?m)^User=cladefsd$")
        # What needs them: the grant's chown, mode and link, the check of a VM process, and
        # proactive cgroup memory.reclaim on connected VMs.
        grants = (DAEMON / "lib.rs").read_text()
        self.assertIn("std::os::unix::fs::chown(&bound, uid, gid)?;", grants)
        self.assertIn("std::fs::hard_link(&bound, socket)?;", grants)
        self.assertIn("process.signal(0)", (DAEMON / "server" / "vm_process.rs").read_text())
        self.assertIn('dir.join("memory.reclaim")', (DAEMON / "governor.rs").read_text())

    def test_the_docs_open_files_are_the_daemons(self):
        """board 12889: the docs restated a cell's open files (136), the floor (35,840) and the
        connections at a limit after board 12555, then board 12887, had raised them in the daemon. Derive each from
        the sources the daemon computes them from (`cell_open_files`, `open_files_floor`,
        `server::most_connections`) and require every doc that states them to say these."""
        lib = (DAEMON / "lib.rs").read_text()

        def const(name, text=lib):
            value = re.search(rf"const {name}: u64 = (?:if [^{{]+\{{ \d+ \}} else \{{ )?(\d+)",
                              text)
            return int(value.group(1))

        cell = (ROOT / "crates" / "local_cell" / "src" / "cell.rs").read_text()
        open_files = int(re.search(r"^\s+open_files: (\d+),$", cell, re.MULTILINE).group(1))
        per_cell = 3 * open_files + const("CELL_OPEN_FILES_BESIDE")
        floor = const("OWN_OPEN_FILES") + const("FLOOR_CELLS") * per_cell
        unit = (EXAMPLES / "cladefsd.service").read_text()
        limit = int(re.search(r"^LimitNOFILE=(\d+)$", unit, re.MULTILINE).group(1))

        def connections(files):
            return (files - files // 4) // per_cell

        said = {
            "docs/operating.md": [per_cell, floor, connections(limit), connections(floor)],
            "docs/architecture.md": [per_cell, floor],
            "docs/examples/cladefsd.service": [per_cell, floor, connections(limit)],
        }
        for path, numbers in said.items():
            text = (ROOT / path).read_text()
            stated = {int(n.replace(",", "")) for n in re.findall(r"\b\d{1,3}(?:,\d{3})*\b", text)}
            for number in numbers:
                self.assertIn(number, stated, f"{path} doesn't state {number:,}")
            # Before board 12555 (136 a cell), and before board 12887 (200 a cell).
            for stale in [136, 35840, 5782, 197, 52224, 3932]:
                self.assertNotIn(stale, stated, f"{path} still states {stale:,}")

    def test_the_units_stop_outlasts_its_drain(self):
        unit = (EXAMPLES / "cladefsd.service").read_text()
        example = (ROOT / "docs" / "cladefs.example.toml").read_text()
        drain = int(re.search(r"^drain_secs\s*=\s*(\d+)$", example, re.MULTILINE).group(1))
        stop = int(re.search(r"^TimeoutStopSec=(\d+)$", unit, re.MULTILINE).group(1))
        self.assertGreater(stop, drain)


if __name__ == "__main__":
    unittest.main()
