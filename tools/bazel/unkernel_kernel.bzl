# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Native Bazel rules for building unkernel's Wasm64 DAX kernel with pinned toolchains (board 17009).

Splits the build into three independently cached Bazel actions:
1. `unkernel_wasm_ld`: builds patched LLVM 22.1.8 `wasm-ld` (`lld`) from `@unkernel_llvm_src` using
   pinned `@unkernel_llvm_toolchain`, `@unkernel_cmake`, and `@unkernel_ninja`.
2. `unkernel_kwemu`: builds `libkwemu.a` (`-Dkwemu-jit=true`) using pinned `@unkernel_zig`.
3. `unkernel_dax_kernel`: builds the Wasm64 `vmlinux` (`kw_defconfig` + `kw_dax.config`) from
   pinned `@unkernel_linux`, `gpl/unkernel/kernel/patches/linux/`, and `gpl/patches/`.

Standard Linux kbuild host utilities (`make`, `gcc`, `patch`, `flex`, `bison`, `bc`, `perl`,
`awk`, `tar`) are still taken from the host environment and verified up front before compiling.
"""

_KERNEL_BUILD_DATE = "2026-04-08T00:00:00Z"

def _unkernel_wasm_ld_impl(ctx):
    out_lld = ctx.actions.declare_file("out/wasm-ld")
    clang_bin = ctx.file.clang_bin
    cmake_bin = ctx.file.cmake_bin
    ninja_bin = ctx.file.ninja_bin
    tc_root = clang_bin.dirname[:-len("/bin")]
    patch_paths = sorted([f.path for f in ctx.files.patches])
    patch_list = " ".join(['"$root/{}"'.format(p) for p in patch_paths])

    cmd = """set -euo pipefail
for tool in patch tar; do
    command -v "$tool" >/dev/null 2>&1 || {{ echo "missing required host build tool: $tool" >&2; exit 1; }}
done

root="$PWD"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

src="$work/llvm-src"
bld="$work/llvm-build"
mkdir -p "$src"
tar -xf "$root/{llvm_tar}" -C "$src"

for p in {patch_list}; do
    patch -d "$src" -p1 -s < "$p"
done

tc="$root/{tc_root}"
cmake_bin="$root/{cmake_bin}"
ninja_bin="$root/{ninja_bin}"
export LD_LIBRARY_PATH="$tc/lib:${{LD_LIBRARY_PATH:-}}"
export PATH="$tc/bin:$(dirname "$cmake_bin"):$(dirname "$ninja_bin"):$PATH"
jobs="${{CLADEFS_UNKERNEL_JOBS:-$(nproc)}}"

"$cmake_bin" -G Ninja -S "$src/llvm" -B "$bld" \\
    -DCMAKE_MAKE_PROGRAM="$ninja_bin" \\
    -DCMAKE_BUILD_TYPE=Release \\
    -DLLVM_ENABLE_PROJECTS=lld \\
    -DLLVM_TARGETS_TO_BUILD=WebAssembly \\
    -DLLVM_ENABLE_ASSERTIONS=ON \\
    -DCMAKE_C_COMPILER="$tc/bin/clang" \\
    -DCMAKE_CXX_COMPILER="$tc/bin/clang++" \\
    -DLLVM_USE_LINKER="$tc/bin/ld.lld" \\
    -DLLVM_INCLUDE_TESTS=OFF \\
    -DLLVM_INCLUDE_BENCHMARKS=OFF \\
    -DLLVM_INCLUDE_EXAMPLES=OFF \\
    -DLLVM_ENABLE_ZSTD=OFF \\
    -DLLVM_ENABLE_LIBXML2=OFF

"$ninja_bin" -C "$bld" -j"$jobs" lld
cp "$bld/bin/lld" "$root/{out_lld}"
chmod 755 "$root/{out_lld}"
""".format(
        llvm_tar = ctx.file.llvm_archive.path,
        patch_list = patch_list,
        tc_root = tc_root,
        cmake_bin = cmake_bin.path,
        ninja_bin = ninja_bin.path,
        out_lld = out_lld.path,
    )

    ctx.actions.run_shell(
        inputs = ctx.files.patches + ctx.files.llvm_toolchain + ctx.files.cmake_files + [
            ctx.file.llvm_archive,
            clang_bin,
            cmake_bin,
            ninja_bin,
        ],
        outputs = [out_lld],
        command = cmd,
        use_default_shell_env = True,
        mnemonic = "UnkernelWasmLd",
        progress_message = "Building patched unkernel wasm-ld (LLVM 22.1.8)",
    )

    return [DefaultInfo(files = depset([out_lld]), executable = out_lld)]

unkernel_wasm_ld = rule(
    implementation = _unkernel_wasm_ld_impl,
    attrs = {
        "patches": attr.label_list(mandatory = True, allow_files = True),
        "llvm_archive": attr.label(
            default = "@unkernel_llvm_src//:llvm.tar",
            allow_single_file = [".tar"],
        ),
        "llvm_toolchain": attr.label(
            default = "@unkernel_llvm_toolchain//:all",
            allow_files = True,
        ),
        "clang_bin": attr.label(
            default = "@unkernel_llvm_toolchain//:bin/clang",
            allow_single_file = True,
        ),
        "cmake_files": attr.label(
            default = "@unkernel_cmake//:all",
            allow_files = True,
        ),
        "cmake_bin": attr.label(
            default = "@unkernel_cmake//:bin/cmake",
            allow_single_file = True,
        ),
        "ninja_bin": attr.label(
            default = "@unkernel_ninja//:ninja",
            allow_single_file = True,
        ),
    },
    doc = "Builds unkernel's patched LLVM 22.1.8 wasm-ld linker using pinned LLVM, CMake, and Ninja.",
)

def _unkernel_kwemu_impl(ctx):
    out_lib = ctx.actions.declare_file("out/libkwemu.a")
    zig_bin = ctx.file.zig_bin

    cmd = """set -euo pipefail
root="$PWD"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

src="$work/unkernel"
mkdir -p "$src"
cp -R "$root/gpl/unkernel/build.zig" "$root/gpl/unkernel/build.zig.zon" \\
    "$root/gpl/unkernel/include" "$root/gpl/unkernel/src" "$src/"
mkdir -p "$src/test"
cp -R "$root/gpl/unkernel/test/guest" "$src/test/"

export ZIG_GLOBAL_CACHE_DIR="$work/zig-global"
export ZIG_LOCAL_CACHE_DIR="$work/zig-local"
export HOME="$work/home"
mkdir -p "$ZIG_GLOBAL_CACHE_DIR" "$ZIG_LOCAL_CACHE_DIR" "$HOME"

(cd "$src" && "$root/{zig_bin}" build -Dkwemu-jit=true --prefix "$work/out")
cp "$work/out/lib/libkwemu.a" "$root/{out_lib}"
""".format(
        zig_bin = zig_bin.path,
        out_lib = out_lib.path,
    )

    ctx.actions.run_shell(
        inputs = ctx.files.srcs + ctx.files.zig_toolchain + [zig_bin],
        outputs = [out_lib],
        command = cmd,
        use_default_shell_env = True,
        mnemonic = "UnkernelKwemu",
        progress_message = "Building unkernel libkwemu.a (Zig 0.16.0)",
    )

    return [DefaultInfo(files = depset([out_lib]))]

unkernel_kwemu = rule(
    implementation = _unkernel_kwemu_impl,
    attrs = {
        "srcs": attr.label_list(mandatory = True, allow_files = True),
        "zig_toolchain": attr.label(
            default = "@unkernel_zig//:all",
            allow_files = True,
        ),
        "zig_bin": attr.label(
            default = "@unkernel_zig//:zig",
            allow_single_file = True,
        ),
    },
    doc = "Builds unkernel's wasm64 libkwemu.a static archive with JIT enabled using pinned Zig 0.16.0.",
)

def _unkernel_dax_kernel_impl(ctx):
    out_vmlinux = ctx.actions.declare_file("out/vmlinux-dax/vmlinux")
    out_config = ctx.actions.declare_file("out/vmlinux-dax/config")
    clang_bin = ctx.file.clang_bin
    tc_root = clang_bin.dirname[:-len("/bin")]
    extra_patch_paths = sorted([f.path for f in ctx.files.extra_patches])
    extra_patch_list = " ".join(['"$root/{}"'.format(p) for p in extra_patch_paths])

    cmd = """set -euo pipefail
for tool in make gcc patch flex bison bc perl awk tar python3; do
    command -v "$tool" >/dev/null 2>&1 || {{ echo "missing required host build tool: $tool" >&2; exit 1; }}
done

root="$PWD"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

src="$work/linux"
out="$work/kout"
real_llvm="$work/real-llvm"
fake_llvm="$work/fake-llvm"
mkdir -p "$src" "$out" "$real_llvm" "$fake_llvm"

tar -xf "$root/{kernel_tar}" -C "$src"

# Apply unkernel's Linux patch series in exact series order.
while IFS= read -r p; do
    [[ -z "$p" || "$p" == "#"* ]] && continue
    patch -d "$src" -p1 -s < "$root/gpl/unkernel/kernel/patches/linux/$p"
done < "$root/gpl/unkernel/kernel/patches/linux/series"

# Apply cladefs overlay patches (e.g. kwdax atomic commit coalescing, board 17008).
for p in {extra_patch_list}; do
    patch -d "$src" -p1 -s < "$p"
done

# Keep arch/wasm/include/asm/kw_emu.h synchronized with include/kw_emu.h (matches build.sh).
cp -L "$root/{kw_emu_h}" "$src/arch/wasm/include/asm/kw_emu.h"

# Assemble REAL_LLVM directory (pinned LLVM 22.1.8 prebuilt tools + patched wasm-ld).
tc="$root/{tc_root}"
export LD_LIBRARY_PATH="$tc/lib:${{LD_LIBRARY_PATH:-}}"
for t in clang llvm-ar llvm-nm llvm-objcopy llvm-objdump llvm-ranlib llvm-readelf llvm-strip; do
    ln -sf "$tc/bin/$t" "$real_llvm/$t"
done
ln -sf "$root/{wasm_ld}" "$real_llvm/wasm-ld"

cp -RL "$root/gpl/unkernel/kernel/tools/fake-llvm/." "$fake_llvm/"
chmod 755 "$fake_llvm"/*

# Raise wasm64 max linear memory from upstream's 16 GiB (1 << 34) to 1 TiB (1 << 40), matching
# arch/wasm MAX_PHYSMEM_BITS=40 and V8's !V8_ENABLE_SANDBOX kSpecMaxMemory64Pages=16,777,216 so
# cladefs-gofer can map cells up to cladefs_core::protocol::MAX_WINDOW (512 GiB; board 17016).
python3 - "$fake_llvm" <<'PY'
import pathlib, sys

fake_dir = pathlib.Path(sys.argv[1])
old = "MAX_MEMORY_WASM64 = 1 << 34"
new = "MAX_MEMORY_WASM64 = 1 << 40"
patched = 0
for name in ("clang", "ld.lld", "llvm-wrapper.py"):
    p = fake_dir / name
    if not p.exists():
        continue
    text = p.read_text()
    if old not in text:
        raise SystemExit(f"expected {{old!r}} in {{p}}")
    p.write_text(text.replace(old, new, 1))
    patched += 1
if patched == 0:
    raise SystemExit(f"no fake-llvm wrapper files found in {{fake_dir}}")
PY

commit="$(awk '$1 == "STABLE_CLADEFS_BUILD_COMMIT" {{ print substr($2, 1, 12); exit }}' "$root/{status_file}")"
export KBUILD_BUILD_USER=unkernel
export KBUILD_BUILD_HOST=unkernel
export KBUILD_BUILD_VERSION="${{commit:-bazel}}"
export KBUILD_BUILD_TIMESTAMP="{build_date}"

jobs="${{CLADEFS_UNKERNEL_JOBS:-$(nproc)}}"
make_cmd=(make -C "$src" O="$out" ARCH=wasm
    LLVM="$fake_llvm/" REAL_LLVM="$real_llvm/"
    CROSS_COMPILE=wasm64-unknown-unknown- HOSTCC=gcc
    KWEMU="$root/{kwemu}")

"${{make_cmd[@]}}" kw_defconfig kw_dax.config

# Verify every option set by kw_defconfig + kw_dax.config survived Kconfig (matches build.sh).
bad="$(cd "$src/arch/wasm/configs" && awk -v cfg="$out/.config" '
    function key(l) {{
        if (l ~ /^CONFIG_[A-Za-z0-9_]+=/) {{ sub(/=.*/, "", l); return l }}
        if (l ~ /^# CONFIG_[A-Za-z0-9_]+ is not set$/) {{ l = substr(l, 3); sub(/ is not set$/, "", l); return l }}
        return ""
    }}
    {{ k = key($0) }}
    k == "" {{ next }}
    FILENAME != cfg {{ want[k] = $0; next }}
    {{ have[k] = $0 }}
    END {{
        for (k in want) {{
            w = want[k]; h = (k in have) ? have[k] : "# " k " is not set"
            if (w ~ /^#/ ? h !~ /^#/ : w != h) print "  " w " (.config: " h ")"
        }}
    }}' kw_defconfig kw_dax.config "$out/.config")"
if [[ -n "$bad" ]]; then
    echo "unkernel dax .config lacks required options:" >&2
    echo "$bad" >&2
    exit 1
fi

"${{make_cmd[@]}}" -j"$jobs" vmlinux

# Verify the linked vmlinux declares a 1 TiB (16,777,216-page) memory64 import so a future
# fake-llvm or linker change can never silently regress the 12 GiB ceiling (board 17016).
python3 - "$out/vmlinux" <<'PY'
import pathlib, sys

data = pathlib.Path(sys.argv[1]).read_bytes()
if data[:4] != bytes([0, 97, 115, 109]):
    raise SystemExit("vmlinux is not a WebAssembly binary")

def read_uleb(buf, pos):
    val = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7

pos = 8
want_pages = (1 << 40) // 65536
found = None
while pos < len(data):
    sec_id = data[pos]
    pos += 1
    sec_len, pos = read_uleb(data, pos)
    sec_end = pos + sec_len
    if sec_id == 2:
        p = pos
        count, p = read_uleb(data, p)
        for _ in range(count):
            mlen, p = read_uleb(data, p)
            mod = data[p : p + mlen].decode("utf-8", "replace")
            p += mlen
            nlen, p = read_uleb(data, p)
            name = data[p : p + nlen].decode("utf-8", "replace")
            p += nlen
            kind = data[p]
            p += 1
            if kind == 0:
                _, p = read_uleb(data, p)
            elif kind == 1:
                p += 1
                flags = data[p]
                p += 1
                _, p = read_uleb(data, p)
                if flags & 0x01:
                    _, p = read_uleb(data, p)
            elif kind == 2:
                flags = data[p]
                p += 1
                min_p, p = read_uleb(data, p)
                max_p = None
                if flags & 0x01:
                    max_p, p = read_uleb(data, p)
                if mod == "env" and name == "memory":
                    found = (flags, min_p, max_p)
            elif kind == 3:
                p += 2
            elif kind == 4:
                p += 1
                _, p = read_uleb(data, p)
            else:
                raise SystemExit(f"unknown wasm import kind {{kind}}")
        break
    pos = sec_end

if found is None:
    raise SystemExit("vmlinux missing env.memory import")
flags, _min_p, max_p = found
if (flags & 0x04) == 0:
    raise SystemExit(f"vmlinux env.memory import is not memory64 (flags={{flags:#x}})")
if max_p != want_pages:
    raise SystemExit(f"vmlinux env.memory max={{max_p}} pages, want {{want_pages}} (1 TiB)")
PY

cp "$out/vmlinux" "$root/{out_vmlinux}"
cp "$out/.config" "$root/{out_config}"
""".format(
        kernel_tar = ctx.file.kernel_archive.path,
        extra_patch_list = extra_patch_list,
        kw_emu_h = ctx.file.kw_emu_h.path,
        tc_root = tc_root,
        wasm_ld = ctx.file.wasm_ld.path,
        status_file = ctx.info_file.path,
        build_date = _KERNEL_BUILD_DATE,
        kwemu = ctx.file.kwemu.path,
        out_vmlinux = out_vmlinux.path,
        out_config = out_config.path,
    )

    ctx.actions.run_shell(
        inputs = (
            ctx.files.linux_patches +
            ctx.files.extra_patches +
            ctx.files.fake_llvm +
            ctx.files.llvm_toolchain +
            [
                ctx.file.kernel_archive,
                ctx.file.kw_emu_h,
                ctx.file.wasm_ld,
                ctx.file.kwemu,
                clang_bin,
                ctx.info_file,
            ]
        ),
        outputs = [out_vmlinux, out_config],
        command = cmd,
        use_default_shell_env = True,
        mnemonic = "UnkernelDaxKernel",
        progress_message = "Building unkernel Wasm64 DAX kernel (vmlinux)",
    )

    return [
        DefaultInfo(files = depset([out_vmlinux, out_config])),
        OutputGroupInfo(
            vmlinux = depset([out_vmlinux]),
            config = depset([out_config]),
        ),
    ]

unkernel_dax_kernel = rule(
    implementation = _unkernel_dax_kernel_impl,
    attrs = {
        "linux_patches": attr.label_list(mandatory = True, allow_files = True),
        "extra_patches": attr.label_list(default = [], allow_files = True),
        "fake_llvm": attr.label_list(mandatory = True, allow_files = True),
        "kw_emu_h": attr.label(mandatory = True, allow_single_file = True),
        "wasm_ld": attr.label(mandatory = True, allow_single_file = True),
        "kwemu": attr.label(mandatory = True, allow_single_file = True),
        "kernel_archive": attr.label(
            default = "@unkernel_linux//:kernel.tar",
            allow_single_file = [".tar"],
        ),
        "llvm_toolchain": attr.label(
            default = "@unkernel_llvm_toolchain//:all",
            allow_files = True,
        ),
        "clang_bin": attr.label(
            default = "@unkernel_llvm_toolchain//:bin/clang",
            allow_single_file = True,
        ),
    },
    doc = "Builds unkernel's Wasm64 DAX Linux kernel (vmlinux) with pinned LLVM/Zig toolchains (board 17009).",
)
