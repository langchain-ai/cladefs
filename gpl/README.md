# GPL-2.0 Guest Kernel & Initramfs Corresponding Source

This directory is the single home in this repository for the **GNU General Public License v2 (GPL-2.0)** source and build scripts used to produce the standalone `unkernel` guest artifacts (`vmlinux` and `base.cpio`) loaded at runtime by `cladefsd` exports (`Serve9p`, `ServeNfs`).

> **License boundary:** Nothing under `gpl/` is compiled or linked into `cladefsd` or any other host binary. All host Rust and C++ crates (`crates/cladefsd`, `crates/unkernel_host`, `crates/v8_wasm`, patched V8 14.3, `crates/cladefs_9p_guest`, `crates/cladefs_nfs_guest`, etc.) are licensed under the root **BSD-3-Clause** [LICENSE](../LICENSE). The GPL-2.0 guest artifacts (`vmlinux`, `base.cpio`) are standalone VM images loaded from disk at runtime into an isolated Wasm64 sandbox.

The full text of the GNU General Public License version 2 is included in [LICENSE](LICENSE).

---

## What Is Included in Distributed Guest Artifacts

Whenever `vmlinux` or `base.cpio` is distributed to third parties, GPL-2.0 requires providing (or making a written offer for) the complete **Corresponding Source** for every GPL-2.0 component inside those artifacts:

| Artifact | Component | License | Source Location / Upstream Pin |
| --- | --- | --- | --- |
| `vmlinux` | **Linux 7.3.4** kernel base | GPL-2.0 | Upstream commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` on `https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git` (pinned in `gpl/unkernel/kernel/build.sh` as `LINUX_BASE`) |
| `vmlinux` | **unkernel** `arch/wasm`, `kwemu`, `kwdax`, XFS-DAX & `knfsd` kernel patches + cladefs overlay patches | GPL-2.0 | `gpl/unkernel/kernel/patches/linux/` + `gpl/patches/` + `gpl/unkernel/src/` (`kwemu`) + `gpl/unkernel/kernel/build.sh` |
| `base.cpio` | **BusyBox 1.37.0** (Alpine `busybox-static-1.37.0-r31.apk`) | GPL-2.0 | Pinned in `gpl/unkernel/guest/base/pins.sh` (upstream tarball `https://busybox.net/downloads/busybox-1.37.0.tar.bz2`, Alpine `aports` `3.24-stable` `main/busybox`) |
| `base.cpio` | **`kwbox`**, **`kwtty`**, guest init & base scripts | GPL-2.0-or-later | `gpl/unkernel/guest/src/` and `gpl/unkernel/guest/base/` |

See also `gpl/unkernel/THIRD-PARTY.md` for full third-party notices carried by `unkernel` outputs.

> **Note on Firecracker / HVF guest kernel:** `cladefs`'s separate x86-64/aarch64 Firecracker/HVF guest kernel patches and drivers (`GPL-2.0` / `GPL-2.0 OR BSD-3-Clause`) live in [`guest/linux/`](../guest/linux/) and are built via [`scripts/guest-kernel.sh`](../scripts/guest-kernel.sh).

---

## Submodule Checkout

Initialize or update the `gpl/unkernel` submodule (pinned to the exact commit recorded in git):

```sh
git submodule update --init gpl/unkernel
```

---

## Rebuilding `vmlinux` and `base.cpio` from Source

From the repository root on Linux (canonical pinned, Bazel-cached target — downloads and caches pinned Linux 7.3.4, LLVM 22.1.8, Zig 0.16.0, CMake 3.31.6, Ninja 1.12.1, and patched `wasm-ld` inside Bazel's cache; requires standard host kbuild utilities `make`, `gcc`, `patch`, `flex`, `bison`, `bc`, `perl`, `awk`, `tar`, `python3`, and `git`; board 17009):

```sh
# Pinned, Bazel-cached build of the Wasm64 Linux 7.3.4 DAX kernel (includes gpl/patches/ and
# 1 TiB wasm64 linear-memory max for cells up to cladefs_core::protocol::MAX_WINDOW = 512 GiB):
bazel build //gpl:unkernel-vmlinux-dax
# Output: bazel-bin/gpl/out/vmlinux-dax/vmlinux

# Guest shell, static BusyBox and kwtty for the 9P and NFS workers.
bazel build //gpl:unkernel-base
# Output: bazel-bin/gpl/out/base.cpio
```

The base image uses the upstream release builder without the desktop graphics drivers.
Alpine removed the BusyBox r31 package pinned in the submodule. The Bazel target
fetches r32 by checksum and stages it in a temporary copy of the guest sources.

### Verify a named version through both export protocols

On Linux with XFS tools installed, the following test imports a file into XFS,
boots the two export guests, and reads over TCP. The same clients read previously
untouched blocks after deletion and collection. A normal stop with an active
client must return `EBUSY`. The last forced disconnect must release the reference.

```sh
(
    set -eu
    # The Linux test sandbox has a private /tmp. Use an absolute path outside it.
    guests=$(mktemp -d "$PWD/.export-guests.XXXXXXXX")
    trap 'rm -rf "$guests"' EXIT
    bazel build --config=musl-aarch64 \
        //crates/cladefs_9p_guest:cladefs-9pd //crates/cladefs_nfs_guest:cladefs-nfsd
    cp -L bazel-bin/crates/cladefs_9p_guest/cladefs-9pd "$guests/"
    cp -L bazel-bin/crates/cladefs_nfs_guest/cladefs-nfsd "$guests/"
    bazel test --config=v8 --config=sim \
        --test_env=CLADEFS_9PD_BIN="$guests/cladefs-9pd" \
        --test_env=CLADEFS_NFSD_BIN="$guests/cladefs-nfsd" \
        //crates/cladefsd:version_exports_test
)
```

The `sim` build profile keeps debug assertions enabled for the daemon test
dependencies. Both guests run on V8 with the real Wasm64 kernel.

### Upstream build

Upstream `unkernel` manual scripts (note: `./gpl/unkernel/kernel/build.sh dax` builds upstream `gpl/unkernel` *without* cladefs's `gpl/patches/*.patch` overlay and caps Wasm64 linear memory at 16 GiB / ~12 GiB max cell size; prefer `bazel build //gpl:unkernel-vmlinux-dax` for `cladefs-gofer`):

```sh
# 1. Build the Wasm64 Linux 7.3.4 kernel with kwdax, XFS-DAX, and knfsd:
./gpl/unkernel/kernel/build.sh dax
# Output: gpl/unkernel/vendor/build/kernel-dax/vmlinux

# 2. Build the base initramfs (BusyBox + kwbox + kwtty):
./gpl/unkernel/guest/build.sh base
# Output: gpl/unkernel/vendor/build/initramfs/base.cpio
```

---

## Bundling Complete Corresponding Source for Distribution

To materialize a single self-contained GPL-2.0 Corresponding Source directory (including the exact pinned upstream Linux 7.3.4 source tree, all `gpl/unkernel` patches & `kwbox` sources, the exact upstream BusyBox 1.37.0 source tarball, Alpine `aports` `main/busybox` build/patch files, `LICENSE`, and a SHA-256 `MANIFEST.txt`):

```sh
./gpl/bundle-source.sh ./dist/gpl-corresponding-source
```

Ship or host the resulting archive alongside any distributed `vmlinux` / `base.cpio` binaries to satisfy GPL-2.0 Section 3 source obligations.
