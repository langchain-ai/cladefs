// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, test } from "vitest";
import { crateOrigins, fileOrigin, originOf, REPO, standIns } from "../tools/lib/repo.ts";
import { firstSentence, indexRepo, isTestPath } from "../tools/lib/symbols.ts";

describe("where code comes from", () => {
  const crates = crateOrigins();

  test("the stand-ins are docs/code.md's table's", () => {
    expect([...standIns()].sort()).toEqual([]);
  });

  test.each([
    ["crates/extent_device/src/lib.rs", "cladefs"],
    ["crates/extent_device/src/extent.rs", "cladefs"],
    ["crates/cladefs_core/src/open_cell.rs", "cladefs"],
    ["crates/bucket_cell/src/writer.rs", "cladefs"],
    ["guest/linux/drivers/virtio_extent/disk.c", "cladefs"],
  ])("%s is %s", (path, origin) => {
    expect(originOf(path, crates)).toBe(origin);
  });

  test("no copied Fuchsia crates remain under crates/", () => {
    expect(crates.get("extent_device")).toBe("cladefs");
    expect(crates.get("cladefs")).toBe("cladefs");
    expect(crates.get("local_cell")).toBe("cladefs");
    expect([...crates.entries()].filter(([, o]) => o !== "cladefs")).toEqual([]);
  });

  test("in cladefs's own crates, a file citing a Fuchsia source is ported", () => {
    expect(fileOrigin("cladefs", "// Ported from `zircon/kernel/vm/page_queues.cc`.\nfn x() {}\n")).toBe("ported");
    expect(fileOrigin("cladefs", "// cladefs's own.\nfn x() {}\n")).toBe("cladefs");
  });
});

describe("the symbol index", () => {
  test("first sentences end at a sentence's full stop, not an abbreviation's or a path's", () => {
    expect(firstSentence("Reads `a.b`, e.g. the root. Then more.")).toBe("Reads `a.b`, e.g. the root.");
    expect(firstSentence("Maps it: read-only.\nNext.")).toBe("Maps it: read-only.");
  });

  test("test code is left out", () => {
    expect(isTestPath("crates/cladefsd/src/tests/open.rs")).toBe(true);
    expect(isTestPath("crates/cladefs_core/src/cache_tests.rs")).toBe(true);
    expect(isTestPath("crates/cladefs_core/src/cache.rs")).toBe(false);
  });

  test("it finds cladefs's and Fuchsia's symbols, with their docs and anchors", async () => {
    const symbols = await indexRepo();
    const openCell = symbols.find((s) => s.path === "crates/cladefs_core/src/open_cell.rs" && s.name === "OpenCell" && s.kind === "struct");
    expect(openCell).toEqual({
      path: "crates/cladefs_core/src/open_cell.rs",
      kind: "struct",
      name: "OpenCell",
      container: "",
      signature: "pub struct OpenCell",
      unique: true,
      doc: "An open cell: the extent store a guest's filesystem lives on.",
      origin: "cladefs",
    });
    const diskAdd = symbols.find((s) => s.path === "guest/linux/drivers/virtio_extent/disk.c" && s.name === "vext_disk_add");
    expect(diskAdd?.kind).toBe("fn");
    for (const sym of symbols.filter((s) => s.unique).slice(0, 500)) {
      const text = readFileSync(join(REPO, sym.path), "utf8");
      expect(text.indexOf(sym.signature)).toBe(text.lastIndexOf(sym.signature));
    }
  }, 30_000);
});
