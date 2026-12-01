// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

import { anchors } from "../../content/anchors.ts";
import type { Sym } from "../../data/load.ts";

// The diagram-free check at the end of Page Pilot: from the idea to the code, timed.

export interface TransferTask {
  id: string;
  question: string;
  accepts: (sym: Sym) => boolean;
  /** Said after a wrong pick. */
  hint: string;
  answer: { path: string; snippet: string; note: string };
}

const answer = (id: keyof typeof anchors) => anchors[id];

export const transferTasks: TransferTask[] = [
  {
    id: "private-before-dirty",
    question: "Where does the guest disk driver record written pages as dirty before flush?",
    accepts: (s) => s.path === "guest/linux/drivers/virtio_extent/disk.c" && s.name === "vext_disk_mark_dirty",
    hint: "It is in guest/linux/drivers/virtio_extent/disk.c.",
    answer: answer("vext_disk_mark_dirty"),
  },
  {
    id: "host-copy",
    question: "Where does the host copy a page into the VM's private memory when the guest asks for it?",
    accepts: (s) => s.path === "crates/cladefs_core/src/dax/uffd.rs" && s.name === "make_private",
    hint: "It is the VM process's second stage, in crates/cladefs_core: what serves PRIVATE.",
    answer: answer("window_make_private"),
  },
  {
    id: "rebind",
    question: "Where does the guest disk driver flush dirty runs and commit them on the extent device?",
    accepts: (s) => s.path === "guest/linux/drivers/virtio_extent/disk.c" && s.name === "vext_disk_flush",
    hint: "Look for the flush function in guest/linux/drivers/virtio_extent/disk.c.",
    answer: answer("vext_disk_flush"),
  },
];
