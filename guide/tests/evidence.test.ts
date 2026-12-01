// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import { describe, expect, test } from "vitest";
import { parseDeadEnd, parseMutant, parseMutation, readEvidence } from "../tools/lib/evidence.ts";

describe("the repo's evidence", () => {
  const evidence = readEvidence();

  test("every mutant names its kernel and killer, and changes a file", () => {
    for (const m of evidence.mutants) {
      expect(["sim", "model", "release", "debug", "kasan"]).toContain(m.kernel);
      expect(m.killer).not.toBe("");
      expect(m.touches.length).toBeGreaterThanOrEqual(1);
    }
  });

  test("a mutant's header parses into its kernel, killer and story", () => {
    const m = parseMutant(
      "x.patch",
      "# SPDX-License-Identifier: GPL-2.0\n# Copyright 2026 The cladefs Authors.\n#\n# Kernel: sim\n# Killer: scenarios cow_swap_during_write\n#\n# TASK-1: a swap\n# under the semaphore shared.\n\n--- a/guest/linux/fs/cladefs/dax.c\n+++ b/guest/linux/fs/cladefs/dax.c\n@@ -1 +1 @@\n-a\n+b\n",
    );
    expect(m).toEqual({
      file: "x.patch",
      kernel: "sim",
      killer: "scenarios cow_swap_during_write",
      story: "TASK-1: a swap under the semaphore shared.",
      touches: ["guest/linux/fs/cladefs/dax.c"],
      patch: "--- a/guest/linux/fs/cladefs/dax.c\n+++ b/guest/linux/fs/cladefs/dax.c\n@@ -1 +1 @@\n-a\n+b\n",
    });
  });

  test("bucket's mutations parse with expected violations", () => {
    const bucket = evidence.mutations.filter((m) => m.spec === "bucket");
    expect(bucket.length).toBeGreaterThan(10);
    expect(bucket.some((m) => m.name === "NoHeadSwap")).toBe(true);
  });

  test("a mutation's comment, expectation and removed rules parse", () => {
    const m = parseMutation("s", "NoX", '\\* Without x: it breaks.\n\\* expect: Safe\nSPECIFICATION Spec\nCONSTANTS\n    Rules = {"y"}\n', ["x", "y"]);
    expect(m).toEqual({ spec: "s", name: "NoX", story: "Without x: it breaks.", expect: "Safe", removed: ["x"] });
  });

  test("bucket's spec gives invariants", () => {
    const spec = evidence.specs.find((s) => s.spec === "bucket");
    expect(spec).toBeDefined();
    expect(Object.keys(spec?.invariants ?? {}).length).toBeGreaterThan(0);
  });

  test("a dead end's fields parse", () => {
    const d = parseDeadEnd("theory-x.md", "# Wrong theory: x\n\n**Tried:** today.\n**Idea:** y\nwrapped.\n**Result:** Dropped.\n**Why it's dead:** z.\n");
    expect(d).toEqual({ file: "theory-x.md", title: "Wrong theory: x", theory: true, tried: "today.", idea: "y wrapped.", result: "Dropped.", why: "z." });
  });

  test("docs carry their titles unquoted", () => {
    expect(evidence.docs.find((d) => d.id === "doc-3")?.title).toBe("TASK-26.1 spike: porting Fxfs into the guest's Linux kernel");
  });
});
