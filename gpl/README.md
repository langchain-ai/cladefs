# GPL-2.0 Guest Kernel & Subprocess Corresponding Source

This directory is the single home in this repository for the **GNU General Public License v2 (GPL-2.0)** source and build rules used to produce the standalone `unkernel` AOT `wasm2c` subprocess binaries (`cladefs-unkernel-dax` and `unkernel-fs-hardened`) spawned by `cladefsd` (`Serve9p`, `ServeNfs`), `cladefs-gofer`, and `cladefs_fskit`.

> **License boundary:** Nothing under `gpl/` is compiled or linked into `cladefsd`, `cladefs-gofer`, `libcladefs_fskit.dylib`, or any other BSD-3-Clause host binary. All host Rust crates (`crates/cladefsd`, `crates/cladefs_gofer`, `crates/cladefs_fskit`, `crates/unkernel_host`, `crates/cladefs_9p_guest`, `crates/cladefs_nfs_guest`, `crates/cladefs_lisafs_guest`, etc.) are licensed under the root **BSD-3-Clause** [LICENSE](../LICENSE). The GPL-2.0 AOT `wasm2c` kernels run strictly as standalone subprocesses communicating with host processes over `AF_UNIX` (`--vm-socket`, `--vsock-fd`, `--blk-fd`, `--dax-read-fd`) with zero Node.js and zero V8.

The full text of the GNU General Public License version 2 is included in [LICENSE](LICENSE).

---

## What Is Included in Distributed Subprocess Binaries

Whenever `cladefs-unkernel-dax` or `unkernel-fs-hardened` is distributed to third parties, GPL-2.0 requires providing (or making a written offer for) the complete **Corresponding Source** for every GPL-2.0 component inside those binaries:

| Artifact | Component | License | Source Location / Upstream Pin |
| --- | --- | --- | --- |
| `cladefs-unkernel-dax` & `unkernel-fs-hardened` | **Linux 7.3.8** kernel base | GPL-2.0 | Upstream commit `5c986616994475d0e5f56f22dfddd2fadcd2c07b` on `https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git` (pinned in `gpl/unkernel/kernel/build.sh` as `LINUX_BASE`) |
| `cladefs-unkernel-dax` & `unkernel-fs-hardened` | **unkernel** `arch/wasm` (SMP unikernel), `kwdax`, `kwblk`, `kwvsock`, XFS-DAX, `knfsd`, its wasm64 musl, + cladefs patches; cladefs's host (`host/`) | GPL-2.0-or-later | `gpl/unkernel/`, `gpl/patches/`, `gpl/host/`, `gpl/cladefs_unkernel_dax/` |
| `cladefs-unkernel-dax` & `unkernel-fs-hardened` | **`cladefs-guest`** (fused into the kernel) and Rust's std for wasm64 | BSD-3-Clause; MIT OR Apache-2.0 | `crates/cladefs_guest/`, `crates/cladefs_*_guest/`, `tools/rust_wasm64/`, Rust 1.100.0's rust-src |
| `cladefs-unkernel-dax` & `unkernel-fs-hardened` | **wabt (`wasm2c` runtime with `WASM_RT_DAX`)** | Apache-2.0 | `gpl/wabt/` |

No guest has an initrd: its program, `cladefs-guest` (`lisafsd`, `9pd` or `nfsd`), is linked into the kernel, and starts with the arguments after the kernel command line's `--`.

> **Note on Firecracker / HVF guest kernel:** `cladefs`'s separate x86-64/aarch64 Firecracker/HVF guest kernel patches and drivers (`GPL-2.0` / `GPL-2.0 OR BSD-3-Clause`) live in [`guest/linux/`](../guest/linux/) and are built via [`scripts/guest-kernel.sh`](../scripts/guest-kernel.sh).

---

## Submodule Checkout

Initialize both submodules at the commits pinned by cladefs. The helpers use WABT’s DAX-enabled `wasm2c` runtime. Their guest program, `cladefs-guest`, is compiled to Wasm64 and fused into the kernel (AGENTS.md; nothing runs on unkernel’s ARM64 emulator), and cladefs’s host (`host/`) runs the result, each CPU a thread. cladefs patches wabt (`patches/wabt/`), unkernel’s musl (`patches/unkernel/`) and the kernel (`patches/`).

```sh
git submodule update --init gpl/unkernel gpl/wabt
```

---

## Rebuilding from Source

The file barrier test needs only `gpl/unkernel`. Run `bazel test //gpl:fd_disk_test` on Linux or macOS to check interrupted barriers, writeback failures and the host’s sync syscall.

From the repository root on Linux (canonical pinned, Bazel-cached targets — downloads and caches pinned Linux 7.3.8, LLVM 22.1.8, Zig 0.16.0, CMake 3.31.6, Ninja 1.12.1, and patched `wasm-ld` inside Bazel's cache; zero Node.js and zero V8):

```sh
# 1. Standalone GPL-2.0 zero-copy kwdax AOT wasm2c subprocess for cladefsd (Serve9p / ServeNfs)
#    and cladefs-gofer (includes 1 TiB wasm64 linear-memory max and gpl/patches/*.patch):
bazel build //gpl:cladefs-unkernel-dax
# Output: bazel-bin/gpl/cladefs-unkernel-dax

# 2. Standalone hardened ext4 + XFS wasm2c subprocess for FSKit / kwblk mounts:
bazel build //gpl:unkernel-fs-hardened
# Output: bazel-bin/gpl/out/unkernel-fs-hardened
```

### Verify a named version through both export protocols

On Linux with XFS tools installed, the following test imports a file into XFS, boots both `Serve9p` and `ServeNfs` exports via `//gpl:cladefs-unkernel-dax`, and verifies reads over TCP, pinned-version isolation across deletion/GC, `EBUSY` on stop with active clients, and release on disconnect:

```sh
(
    set -eu
    guests=$(mktemp -d "$PWD/.export-guests.XXXXXXXX")
    trap 'rm -rf "$guests"' EXIT
    bazel build --config=musl-aarch64 \
        //crates/cladefs_9p_guest:cladefs-9pd //crates/cladefs_nfs_guest:cladefs-nfsd
    cp -L bazel-bin/crates/cladefs_9p_guest/cladefs-9pd "$guests/"
    cp -L bazel-bin/crates/cladefs_nfs_guest/cladefs-nfsd "$guests/"
    bazel test --config=sim \
        --test_env=CLADEFS_9PD_BIN="$guests/cladefs-9pd" \
        --test_env=CLADEFS_NFSD_BIN="$guests/cladefs-nfsd" \
        //crates/cladefsd:version_exports_test
)
```

---

## Bundling Complete Corresponding Source for Distribution

Run the bundler from the cladefs commit used for the binaries, with both submodules at
their pinned commits. Choose a new or empty directory so archives from earlier releases
cannot get mixed into the bundle.

```sh
./gpl/bundle-source.sh ./dist/gpl-corresponding-source
```

Ship or host the bundle alongside the distributed helper binaries. It contains the
cladefs source tree (including Bazel rules, Rust crates and
overlay patches), both helper dependencies, the pinned Linux source, the license and
a SHA-256 manifest. The patches and DAX helper source also ship as separate archives.

To restore the source layout from inside the bundle directory, run

```sh
tar -xzf cladefs-src.tar.gz
tar -xzf unkernel-src.tar.gz -C cladefs/gpl
tar -xzf wabt-src.tar.gz -C cladefs/gpl
```

Run the Bazel commands above from `cladefs/` on Linux. Bazel still fetches its pinned
toolchains and external sources.
