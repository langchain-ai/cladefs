// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// Runs after the job's Bazel steps finish and before actions/cache's post-job save tars the
// cache directories, keeping saved disk and repository caches bounded within GitHub's 10 GiB cap.
const { execFileSync } = require("node:child_process");
const os = require("node:os");
const path = require("node:path");

const pruner = path.resolve(__dirname, "..", "bazel", "prune-disk-cache.py");

function runPruner(args) {
  execFileSync("python3", [pruner, ...args], { stdio: "inherit" });
}

const diskCache =
  process.env.INPUT_DISK_CACHE || path.join(os.homedir(), ".cache", "cladefs-bazel", "disk");
const diskArgs = [diskCache];
if (process.env.INPUT_DISK_MAX_BYTES) {
  diskArgs.push("--max-bytes", process.env.INPUT_DISK_MAX_BYTES);
}
if (process.env.INPUT_DISK_TARGET_BYTES) {
  diskArgs.push("--target-bytes", process.env.INPUT_DISK_TARGET_BYTES);
}
runPruner(diskArgs);

const repoCache =
  process.env.INPUT_REPO_CACHE || path.join(os.homedir(), ".cache", "cladefs-bazel", "repo");
const repoArgs = [repoCache, "--repo-cache"];
if (process.env.INPUT_REPO_MAX_BYTES) {
  repoArgs.push("--max-bytes", process.env.INPUT_REPO_MAX_BYTES);
}
if (process.env.INPUT_REPO_TARGET_BYTES) {
  repoArgs.push("--target-bytes", process.env.INPUT_REPO_TARGET_BYTES);
}
runPruner(repoArgs);
