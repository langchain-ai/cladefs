# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Exhaustiveness check for the unified MadSim simulator (`crates/cladefs/tests/sim/`).

Every `rpc` declared in `cladefsd.proto` and `peer.proto` must be explicitly classified in
`crates/cladefs/tests/sim/rpc_inventory.rs` as either `Simulated { op }` (pointing to a real
variant of `Op` in `crates/cladefs/tests/sim/ops.rs`) or `OutOfScope { reason }` (with a non-empty
justification). Adding a new RPC without wiring it into the unified simulator fails CI here.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
CLADEFSD_PROTO = ROOT / "crates/cladefs_proto/proto/cladefs/cladefsd/v1/cladefsd.proto"
PEER_PROTO = ROOT / "crates/cladefs_proto/proto/cladefs/peer/v1/peer.proto"
RPC_INVENTORY = ROOT / "crates/cladefs/tests/sim/rpc_inventory.rs"
OPS_RS = ROOT / "crates/cladefs/tests/sim/ops.rs"

RPC_DEF_RE = re.compile(r"^\s*rpc\s+([A-Za-z0-9_]+)\s*\(", re.MULTILINE)
INVENTORY_ENTRY_RE = re.compile(
    r'\(\s*"([A-Za-z0-9_]+)"\s*,\s*RpcCoverage::(Simulated|OutOfScope)\s*\{([^}]*)\}\s*\)'
)
OP_FIELD_RE = re.compile(r'op\s*:\s*"([A-Za-z0-9_]+)"')
REASON_FIELD_RE = re.compile(r'reason\s*:\s*"([^"]+)"')
OP_ENUM_BLOCK_RE = re.compile(r"pub enum Op\s*\{(.*?)^\}", re.MULTILINE | re.DOTALL)
OP_VARIANT_RE = re.compile(r"^\s{4}([A-Z][A-Za-z0-9_]*)\s*(?:\{|,)", re.MULTILINE)
VARIANT_COUNT_RE = re.compile(r"pub const VARIANT_COUNT:\s*usize\s*=\s*(\d+);")


def extract_proto_rpcs(path: Path) -> list[str]:
    return RPC_DEF_RE.findall(path.read_text())


def extract_inventory_table(text: str, table_name: str) -> list[tuple[str, str, str]]:
    m = re.search(
        rf"pub const {table_name}\b.*?=\s*&\[(.*?)\];",
        text,
        re.DOTALL,
    )
    if not m:
        raise AssertionError(f"missing `{table_name}` table in {RPC_INVENTORY}")
    body = m.group(1)
    entries = []
    for rpc_name, status, fields in INVENTORY_ENTRY_RE.findall(body):
        if status == "Simulated":
            op_m = OP_FIELD_RE.search(fields)
            if not op_m:
                raise AssertionError(f"{table_name}: `{rpc_name}` Simulated entry missing `op`")
            entries.append((rpc_name, status, op_m.group(1)))
        else:
            r_m = REASON_FIELD_RE.search(fields)
            if not r_m or not r_m.group(1).strip():
                raise AssertionError(f"{table_name}: `{rpc_name}` OutOfScope missing `reason`")
            entries.append((rpc_name, status, r_m.group(1).strip()))
    return entries


def extract_op_variants() -> tuple[list[str], int]:
    text = OPS_RS.read_text()
    block = OP_ENUM_BLOCK_RE.search(text)
    if not block:
        raise AssertionError(f"could not locate `pub enum Op` in {OPS_RS}")
    variants = OP_VARIANT_RE.findall(block.group(1))
    count_m = VARIANT_COUNT_RE.search(text)
    if not count_m:
        raise AssertionError(f"could not locate `Op::VARIANT_COUNT` in {OPS_RS}")
    return variants, int(count_m.group(1))


class SimExhaustiveness(unittest.TestCase):
    def test_op_variant_count_matches_enum(self):
        variants, declared_count = extract_op_variants()
        self.assertEqual(
            len(variants),
            declared_count,
            f"Op::VARIANT_COUNT={declared_count} does not match {len(variants)} variants in {OPS_RS}",
        )
        self.assertEqual(len(variants), len(set(variants)), "duplicate Op variants")

    def test_cladefsd_proto_rpcs_are_exhaustively_inventoried(self):
        self._check_proto(CLADEFSD_PROTO, "CLADEFSD_RPCS")

    def test_peer_proto_rpcs_are_exhaustively_inventoried(self):
        self._check_proto(PEER_PROTO, "PEER_RPCS")

    def _check_proto(self, proto_path: Path, table_name: str):
        proto_rpcs = extract_proto_rpcs(proto_path)
        self.assertGreater(len(proto_rpcs), 0, f"no RPCs parsed from {proto_path}")
        inv_entries = extract_inventory_table(RPC_INVENTORY.read_text(), table_name)
        inv_names = [name for name, _, _ in inv_entries]
        self.assertEqual(
            len(inv_names),
            len(set(inv_names)),
            f"duplicate RPC names in {table_name}",
        )
        proto_set = set(proto_rpcs)
        inv_set = set(inv_names)
        missing = sorted(proto_set - inv_set)
        extra = sorted(inv_set - proto_set)
        self.assertEqual(
            missing,
            [],
            f"{proto_path.name} defines RPCs missing from {table_name} in rpc_inventory.rs: {missing}",
        )
        self.assertEqual(
            extra,
            [],
            f"{table_name} in rpc_inventory.rs lists RPCs absent from {proto_path.name}: {extra}",
        )
        variants, _ = extract_op_variants()
        variant_set = set(variants)
        bad_ops = [
            (rpc, op)
            for rpc, status, op in inv_entries
            if status == "Simulated" and op not in variant_set
        ]
        self.assertEqual(
            bad_ops,
            [],
            f"{table_name} maps Simulated RPCs to non-existent Op variants: {bad_ops}",
        )


if __name__ == "__main__":
    unittest.main()
