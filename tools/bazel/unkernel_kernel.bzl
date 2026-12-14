# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Native Bazel rules for building unkernel's Wasm64 DAX kernel with pinned toolchains (board 17009).

Splits the build into three independently cached Bazel actions:
1. `unkernel_wasm_ld`: builds patched LLVM 22.1.8 `wasm-ld` (`lld`) from `@unkernel_llvm_src` using
   pinned `@unkernel_llvm_toolchain`, `@unkernel_cmake`, and `@unkernel_ninja`.
2. `unkernel_kwemu`: builds `libkwemu.a` (`-Dkwemu-jit=true`) using pinned `@unkernel_zig`.
3. `unkernel_dax_kernel`: builds the Wasm64 `vmlinux` (`kw_defconfig` + `kw_dax.config`) from
   pinned `@unkernel_linux`, `gpl/rekernel/unkernel/kernel/patches/linux/`, and `gpl/patches/`.

Standard Linux kbuild host utilities (`make`, `gcc`, `patch`, `flex`, `bison`, `bc`, `perl`,
`awk`, `tar`) are still taken from the host environment and verified up front before compiling.
"""

_KERNEL_BUILD_DATE = "2026-04-08T00:00:00Z"

def _rust_lld(ctx):
    """Returns (@rules_rust hermetic gcc-ld/ld.lld, rust_tc.all_files).

    Upstream prebuilt LLVM 22.1.8's bin/ld.lld dynamically links host libxml2.so.2, which newer
    distros (e.g. Ubuntu 26.04, libxml2.so.16 only) do not ship (board 17334). Using @rules_rust's
    hermetic ld.lld keeps unkernel host links independent of host distro shared libraries.
    """
    rust_tc = ctx.toolchains["@rules_rust//rust:toolchain_type"]
    ld_lld = [
        f
        for f in rust_tc.all_files.to_list()
        if f.path.endswith("/gcc-ld/ld.lld")
    ]
    if not ld_lld:
        fail("rules_rust toolchain ({}) does not provide bin/gcc-ld/ld.lld".format(rust_tc.exec_triple))
    return ld_lld[0], rust_tc.all_files

def _unkernel_wasm_ld_impl(ctx):
    out_lld = ctx.actions.declare_file("out/wasm-ld")
    clang_bin = ctx.file.clang_bin
    cmake_bin = ctx.file.cmake_bin
    ninja_bin = ctx.file.ninja_bin
    tc_root = clang_bin.dirname[:-len("/bin")]
    rust_lld, rust_files = _rust_lld(ctx)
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
rust_lld="$root/{rust_lld}"
cmake_bin="$root/{cmake_bin}"
ninja_bin="$root/{ninja_bin}"
export LD_LIBRARY_PATH="$tc/lib:${{LD_LIBRARY_PATH:-}}"
export PATH="$(dirname "$rust_lld"):$tc/bin:$(dirname "$cmake_bin"):$(dirname "$ninja_bin"):$PATH"
jobs="${{CLADEFS_UNKERNEL_JOBS:-$(nproc)}}"

# Link patched wasm-ld with @rules_rust's hermetic gcc-ld/ld.lld rather than
# @unkernel_llvm_toolchain's bin/ld.lld: upstream's prebuilt LLVM 22.1.8 lld dynamically links
# host libxml2.so.2, which newer distros (e.g. Ubuntu 26.04, libxml2.so.16 only) do not ship
# (board 17334). The built wasm-ld itself disables libxml2 (-DLLVM_ENABLE_LIBXML2=OFF).
"$cmake_bin" -G Ninja -S "$src/llvm" -B "$bld" \\
    -DCMAKE_MAKE_PROGRAM="$ninja_bin" \\
    -DCMAKE_BUILD_TYPE=Release \\
    -DLLVM_ENABLE_PROJECTS=lld \\
    -DLLVM_TARGETS_TO_BUILD=WebAssembly \\
    -DLLVM_ENABLE_ASSERTIONS=ON \\
    -DCMAKE_C_COMPILER="$tc/bin/clang" \\
    -DCMAKE_CXX_COMPILER="$tc/bin/clang++" \\
    -DLLVM_USE_LINKER="$rust_lld" \\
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
        rust_lld = rust_lld.path,
        cmake_bin = cmake_bin.path,
        ninja_bin = ninja_bin.path,
        out_lld = out_lld.path,
    )

    ctx.actions.run_shell(
        inputs = depset(
            direct = ctx.files.patches + ctx.files.llvm_toolchain + ctx.files.cmake_files + [
                ctx.file.llvm_archive,
                clang_bin,
                cmake_bin,
                ninja_bin,
            ],
            transitive = [rust_files],
        ),
        outputs = [out_lld],
        command = cmd,
        use_default_shell_env = True,
        mnemonic = "UnkernelWasmLd",
        progress_message = "Building patched unkernel wasm-ld (LLVM 22.1.8)",
    )

    return [DefaultInfo(files = depset([out_lld]), executable = out_lld)]

unkernel_wasm_ld = rule(
    implementation = _unkernel_wasm_ld_impl,
    toolchains = ["@rules_rust//rust:toolchain_type"],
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
    doc = "Builds unkernel's patched LLVM 22.1.8 wasm-ld linker using pinned LLVM clang, CMake, Ninja, and @rules_rust's hermetic ld.lld (no host libxml2.so.2 dependency; board 17334).",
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
cp -R "$root/gpl/rekernel/unkernel/build.zig" "$root/gpl/rekernel/unkernel/build.zig.zon" \\
    "$root/gpl/rekernel/unkernel/include" "$root/gpl/rekernel/unkernel/src" "$src/"
mkdir -p "$src/test"
cp -R "$root/gpl/rekernel/unkernel/test/guest" "$src/test/"

export ZIG_GLOBAL_CACHE_DIR="$work/zig-global"
export ZIG_LOCAL_CACHE_DIR="$work/zig-local"
export HOME="$work/home"
mkdir -p "$ZIG_GLOBAL_CACHE_DIR" "$ZIG_LOCAL_CACHE_DIR" "$HOME"

(cd "$src" && "$root/{zig_bin}" build -Dkwemu-jit={jit_flag} --prefix "$work/out")
cp "$work/out/lib/libkwemu.a" "$root/{out_lib}"
""".format(
        zig_bin = zig_bin.path,
        jit_flag = "true" if ctx.attr.jit else "false",
        out_lib = out_lib.path,
    )

    ctx.actions.run_shell(
        inputs = ctx.files.srcs + ctx.files.zig_toolchain + [zig_bin],
        outputs = [out_lib],
        command = cmd,
        use_default_shell_env = True,
        mnemonic = "UnkernelKwemu",
        progress_message = "Building unkernel libkwemu.a (Zig 0.16.0, jit={})".format(ctx.attr.jit),
    )

    return [DefaultInfo(files = depset([out_lib]))]

unkernel_kwemu = rule(
    implementation = _unkernel_kwemu_impl,
    attrs = {
        "srcs": attr.label_list(mandatory = True, allow_files = True),
        "jit": attr.bool(default = False),
        "zig_toolchain": attr.label(
            default = "@unkernel_zig//:all",
            allow_files = True,
        ),
        "zig_bin": attr.label(
            default = "@unkernel_zig//:zig",
            allow_single_file = True,
        ),
    },
    doc = "Builds unkernel's wasm64 libkwemu.a static archive using pinned Zig 0.16.0.",
)

def _unkernel_dax_kernel_impl(ctx):
    out_dir = ctx.attr.out_name
    out_vmlinux = ctx.actions.declare_file("out/{}/vmlinux".format(out_dir))
    out_config = ctx.actions.declare_file("out/{}/config".format(out_dir))
    clang_bin = ctx.file.clang_bin
    tc_root = clang_bin.dirname[:-len("/bin")]
    extra_patch_paths = sorted([f.path for f in ctx.files.extra_patches])
    extra_patch_list = " ".join(['"$root/{}"'.format(p) for p in extra_patch_paths])
    defconfigs_str = " ".join(ctx.attr.defconfigs)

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
    patch -d "$src" -p1 -s < "$root/gpl/rekernel/unkernel/kernel/patches/linux/$p"
done < "$root/gpl/rekernel/unkernel/kernel/patches/linux/series"

# Apply cladefs overlay patches (e.g. kwdax atomic commit coalescing, board 17008).
# Validate unified diff hunk line counts first: GNU patch stops reading a patch file without
# failing if a hunk header undercounts its lines, which would silently drop subsequent hunks.
for p in {extra_patch_list}; do
    python3 - "$p" <<'PY'
import re, sys
path = sys.argv[1]
lines = open(path, "r", encoding="utf-8").read().splitlines()
i = 0
hunks = 0
while i < len(lines):
    m = re.match(r"^@@ -(\\d+)(?:,(\\d+))? \\+(\\d+)(?:,(\\d+))? @@", lines[i])
    if not m:
        i += 1
        continue
    hunks += 1
    want_old = int(m.group(2)) if m.group(2) is not None else 1
    want_new = int(m.group(4)) if m.group(4) is not None else 1
    got_old = got_new = 0
    i += 1
    while i < len(lines) and not lines[i].startswith(("@@ ", "diff --git ", "--- ")):
        line = lines[i]
        if line.startswith("+"):
            got_new += 1
        elif line.startswith("-"):
            got_old += 1
        elif line.startswith(" ") or line == "":
            got_old += 1
            got_new += 1
        elif line.startswith("\\\\ No newline"):
            pass
        else:
            raise SystemExit(f"{{path}}:{{i+1}}: unexpected hunk line: {{line!r}}")
        i += 1
    if (got_old, got_new) != (want_old, want_new):
        raise SystemExit(
            f"{{path}}: hunk #{{hunks}} line count mismatch: header (-{{want_old}}, +{{want_new}}) != body (-{{got_old}}, +{{got_new}})"
        )
if hunks == 0:
    raise SystemExit(f"{{path}}: no unified diff hunks found")
PY
    patch -d "$src" -p1 -s --fuzz=0 < "$p"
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

cp -RL "$root/gpl/rekernel/unkernel/kernel/tools/fake-llvm/." "$fake_llvm/"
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

"${{make_cmd[@]}}" {defconfigs}

# Verify every option set by {defconfigs} survived Kconfig (matches build.sh).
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
    }}' {defconfigs} "$out/.config")"
if [[ -n "$bad" ]]; then
    echo "unkernel .config lacks required options:" >&2
    echo "$bad" >&2
    exit 1
fi

"${{make_cmd[@]}}" -j"$jobs" vmlinux

# Verify the linked vmlinux declares a 1 TiB (16,777,216-page) memory64 import when check_1tib=1.
if [[ "{check_1tib}" == "1" ]]; then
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
fi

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
        defconfigs = defconfigs_str,
        check_1tib = "1" if ctx.attr.check_1tib else "0",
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
        mnemonic = "UnkernelKernel",
        progress_message = "Building unkernel Wasm64 kernel ({})".format(out_dir),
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
        "defconfigs": attr.string_list(default = ["kw_defconfig", "kw_dax.config"]),
        "out_name": attr.string(default = "vmlinux-dax"),
        "check_1tib": attr.bool(default = True),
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
    doc = "Builds an unkernel Wasm64 Linux kernel (vmlinux) with pinned LLVM/Zig toolchains.",
)

def _unkernel_wasm2c_impl(ctx):
    out_bin = ctx.actions.declare_file("out/wasm2c")
    clang_bin = ctx.file.clang_bin
    cmake_bin = ctx.file.cmake_bin
    ninja_bin = ctx.file.ninja_bin
    tc_root = clang_bin.dirname[:-len("/bin")]

    cmd = """set -euo pipefail
root="$PWD"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

tc="$root/{tc_root}"
cmake_bin="$root/{cmake_bin}"
ninja_bin="$root/{ninja_bin}"
export LD_LIBRARY_PATH="$tc/lib:${{LD_LIBRARY_PATH:-}}"
export PATH="$tc/bin:$(dirname "$cmake_bin"):$(dirname "$ninja_bin"):$PATH"
jobs="${{CLADEFS_UNKERNEL_JOBS:-$(nproc)}}"

cp -RL "$root/gpl/rekernel/wabt" "$work/wabt"
chmod -R u+w "$work/wabt"

"$cmake_bin" -G Ninja -S "$work/wabt" -B "$work/bld" \\
    -DCMAKE_MAKE_PROGRAM="$ninja_bin" \\
    -DCMAKE_BUILD_TYPE=Release \\
    -DCMAKE_C_COMPILER="$tc/bin/clang" \\
    -DCMAKE_CXX_COMPILER="$tc/bin/clang++" \\
    -DBUILD_TESTS=OFF \\
    -DBUILD_LIBWASM=OFF \\
    -DUSE_INTERNAL_SHA256=ON

"$ninja_bin" -C "$work/bld" -j"$jobs" wasm2c
cp "$work/bld/wasm2c" "$root/{out_bin}"
chmod 755 "$root/{out_bin}"
""".format(
        tc_root = tc_root,
        cmake_bin = cmake_bin.path,
        ninja_bin = ninja_bin.path,
        out_bin = out_bin.path,
    )

    ctx.actions.run_shell(
        inputs = ctx.files.wabt_srcs + ctx.files.llvm_toolchain + ctx.files.cmake_files + [
            clang_bin,
            cmake_bin,
            ninja_bin,
        ],
        outputs = [out_bin],
        command = cmd,
        use_default_shell_env = True,
        mnemonic = "UnkernelWasm2c",
        progress_message = "Building unkernel wasm2c (wabt, zero Node.js)",
    )
    return [DefaultInfo(files = depset([out_bin]), executable = out_bin)]

unkernel_wasm2c = rule(
    implementation = _unkernel_wasm2c_impl,
    attrs = {
        "wabt_srcs": attr.label_list(mandatory = True, allow_files = True),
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
    doc = "Builds unkernel's patched wasm2c transpiler (with WASM_RT_DAX support) without Node.js.",
)

def _unkernel_w2c_archive_impl(ctx):
    out_lib = ctx.actions.declare_file("out/lib{}.a".format(ctx.attr.lib_name))
    clang_bin = ctx.file.clang_bin
    tc_root = clang_bin.dirname[:-len("/bin")]
    dax_flag = "-DWASM_RT_DAX=1" if ctx.attr.dax else ""
    mem_mib = ctx.attr.default_mem_mib

    cmd = """set -euo pipefail
root="$PWD"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

tc="$root/{tc_root}"
export LD_LIBRARY_PATH="$tc/lib:${{LD_LIBRARY_PATH:-}}"
cc="$tc/bin/clang"
ar="$tc/bin/llvm-ar"
jobs="${{CLADEFS_UNKERNEL_JOBS:-$(nproc)}}"

"$root/{wasm2c}" "$root/{vmlinux}" \\
    --no-debug-names \\
    --module-name=uk \\
    --num-outputs={shards} \\
    -o "$work/uk.c"

cat > "$work/uk_embedded_meta.c" <<'EOF'
#include <stddef.h>
const unsigned char uk_embedded_initrd[1] = {{0}};
const size_t uk_embedded_initrd_len = 0ULL;
const char uk_embedded_cmdline[] = "console=hvc0 quiet";
const size_t uk_embedded_mem_mib = {mem_mib}ULL;
EOF

rt_dir="$root/gpl/rekernel/wabt/wasm2c"
inc_dir="$root/gpl/rekernel/unkernel/unikernel/include"
simde_dir="$root/gpl/rekernel/wabt/third_party/simde"
cp "$root/gpl/rekernel/unkernel/unikernel/tools/wasm2c-host.c" "$work/wasm2c-host.c"
# Expose full DAX linear-memory pages via `memory.size` (so Linux `arch/wasm` sets
# `wasm_linear_end = dax_total_bytes` for `kwdax` windows at >= 4 GiB) while keeping
# `mem.size = ram_bytes` so RAM accesses stay on the fast path and DAX accesses fault through
# `wasm_rt_dax_slow_check`.
python3 - "$work/wasm2c-host.c" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
old = "\\t\\tvm->env.mem.pages = pages;\\n\\t\\tvm->env.mem.max_pages = pages;\\n\\t\\tvm->env.mem.size = ram_bytes;"
new = "\\t\\tu64 total_pages = vm->dax_total_bytes / 65536ULL;\\n\\t\\tvm->env.mem.pages = total_pages;\\n\\t\\tvm->env.mem.max_pages = total_pages;\\n\\t\\tvm->env.mem.size = ram_bytes;"
text = p.read_text()
if old not in text:
    raise SystemExit("expected DAX mem.pages initialization in wasm2c-host.c")
p.write_text(text.replace(old, new, 1))
PY
host_c="$work/wasm2c-host.c"

base_flags=(
    -O3
    -fstack-protector-strong
    -ftrivial-auto-var-init=zero
    -DKW_W2C_LIB=1
    -DWASM_RT_SKIP_SIGNAL_RECOVERY=1
    -DWASM_RT_FIXED_MEMORY_SIZE=1
    -DWASM_RT_SINGLE_THREAD_UNWIND=1
    {dax_flag}
    "-I$rt_dir"
    "-I$inc_dir"
    "-I$work"
)
if [[ -d "$simde_dir" ]]; then
    base_flags+=("-I$simde_dir")
fi

# Compile runtime, host, meta, and sharded generated C files in parallel.
srcs=(
    "$rt_dir/wasm-rt-impl.c"
    "$rt_dir/wasm-rt-mem-impl.c"
    "$rt_dir/wasm-rt-exceptions-impl.c"
    "$host_c"
    "$work/uk_embedded_meta.c"
)
for f in "$work"/uk.c "$work"/uk_*.c; do
    [[ -f "$f" ]] || continue
    [[ "$f" == "$work/uk_embedded_meta.c" ]] && continue
    srcs+=("$f")
done

pids=()
objs=()
idx=0
for src in "${{srcs[@]}}"; do
    obj="$work/obj_${{idx}}.o"
    objs+=("$obj")
    idx=$((idx + 1))
    extra=()
    if [[ "$src" == "$work/uk"* && "$src" != "$work/uk_embedded_meta.c" ]]; then
        extra+=(-Wno-unused-function -Wno-unused-variable -Wno-unused-but-set-variable -Wno-parentheses-equality)
    fi
    "$cc" "${{base_flags[@]}}" ${{extra[@]+"${{extra[@]}}"}} -c "$src" -o "$obj" &
    pids+=($!)
    if [[ ${{#pids[@]}} -ge $jobs ]]; then
        wait "${{pids[0]}}"
        pids=("${{pids[@]:1}}")
    fi
done
for pid in "${{pids[@]}}"; do
    wait "$pid"
done

"$ar" rcs "$root/{out_lib}" "${{objs[@]}}"
""".format(
        tc_root = tc_root,
        wasm2c = ctx.file.wasm2c.path,
        vmlinux = ctx.file.vmlinux.path,
        shards = ctx.attr.shards,
        mem_mib = mem_mib,
        dax_flag = dax_flag,
        out_lib = out_lib.path,
    )

    ctx.actions.run_shell(
        inputs = ctx.files.runtime_srcs + ctx.files.llvm_toolchain + [
            ctx.file.wasm2c,
            ctx.file.vmlinux,
            clang_bin,
        ],
        outputs = [out_lib],
        command = cmd,
        use_default_shell_env = True,
        mnemonic = "UnkernelW2cLib",
        progress_message = "Transpiling & compiling lib{}.a (wasm2c AOT, dax={})".format(
            ctx.attr.lib_name,
            ctx.attr.dax,
        ),
    )
    return [DefaultInfo(files = depset([out_lib]))]

unkernel_w2c_archive = rule(
    implementation = _unkernel_w2c_archive_impl,
    attrs = {
        "vmlinux": attr.label(mandatory = True, allow_single_file = True),
        "wasm2c": attr.label(mandatory = True, allow_single_file = True),
        "runtime_srcs": attr.label_list(mandatory = True, allow_files = True),
        "lib_name": attr.string(default = "unkernel_dax_w2c"),
        "dax": attr.bool(default = True),
        "shards": attr.int(default = 32),
        "default_mem_mib": attr.int(default = 256),
        "llvm_toolchain": attr.label(
            default = "@unkernel_llvm_toolchain//:all",
            allow_files = True,
        ),
        "clang_bin": attr.label(
            default = "@unkernel_llvm_toolchain//:bin/clang",
            allow_single_file = True,
        ),
    },
    doc = "Transpiles a wasm64 vmlinux via wasm2c and compiles a static library archive (zero Node.js).",
)

def _unkernel_w2c_bin_impl(ctx):
    out_bin = ctx.actions.declare_file("out/{}".format(ctx.attr.bin_name))
    clang_bin = ctx.file.clang_bin
    tc_root = clang_bin.dirname[:-len("/bin")]
    rust_lld, rust_files = _rust_lld(ctx)

    cmd = """set -euo pipefail
root="$PWD"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

tc="$root/{tc_root}"
export LD_LIBRARY_PATH="$tc/lib:${{LD_LIBRARY_PATH:-}}"
cc="$tc/bin/clang"
jobs="${{CLADEFS_UNKERNEL_JOBS:-$(nproc)}}"

"$root/{wasm2c}" "$root/{vmlinux}" \\
    --no-debug-names \\
    --module-name=uk \\
    --num-outputs={shards} \\
    -o "$work/uk.c"

cat > "$work/uk_embedded_meta.c" <<'EOF'
#include <stddef.h>
const unsigned char uk_embedded_initrd[1] = {{0}};
const size_t uk_embedded_initrd_len = 0ULL;
const char uk_embedded_cmdline[] = "console=hvc0 quiet";
const size_t uk_embedded_mem_mib = 128ULL;
EOF

rt_dir="$root/gpl/rekernel/wabt/wasm2c"
inc_dir="$root/gpl/rekernel/unkernel/unikernel/include"
simde_dir="$root/gpl/rekernel/wabt/third_party/simde"
cp "$root/gpl/rekernel/unkernel/unikernel/tools/wasm2c-host.c" "$work/wasm2c-host.c"
# Expose full DAX linear-memory pages via `memory.size` (so Linux `arch/wasm` sets
# `wasm_linear_end = dax_total_bytes` for `kwdax` windows at >= 4 GiB) while keeping
# `mem.size = ram_bytes` so RAM accesses stay on the fast path and DAX accesses fault through
# `wasm_rt_dax_slow_check`.
python3 - "$work/wasm2c-host.c" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
old = "\\t\\tvm->env.mem.pages = pages;\\n\\t\\tvm->env.mem.max_pages = pages;\\n\\t\\tvm->env.mem.size = ram_bytes;"
new = "\\t\\tu64 total_pages = vm->dax_total_bytes / 65536ULL;\\n\\t\\tvm->env.mem.pages = total_pages;\\n\\t\\tvm->env.mem.max_pages = total_pages;\\n\\t\\tvm->env.mem.size = ram_bytes;"
text = p.read_text()
if old not in text:
    raise SystemExit("expected DAX mem.pages initialization in wasm2c-host.c")
p.write_text(text.replace(old, new, 1))
PY
host_c="$work/wasm2c-host.c"

base_flags=(
    -O3
    -fstack-protector-strong
    -ftrivial-auto-var-init=zero
    -DWASM_RT_FIXED_MEMORY_SIZE=1
    -DWASM_RT_SINGLE_THREAD_UNWIND=1
    "-I$rt_dir"
    "-I$inc_dir"
    "-I$work"
)
if [[ -d "$simde_dir" ]]; then
    base_flags+=("-I$simde_dir")
fi

srcs=(
    "$rt_dir/wasm-rt-impl.c"
    "$rt_dir/wasm-rt-mem-impl.c"
    "$rt_dir/wasm-rt-exceptions-impl.c"
    "$host_c"
    "$work/uk_embedded_meta.c"
)
for f in "$work"/uk.c "$work"/uk_*.c; do
    [[ -f "$f" ]] || continue
    [[ "$f" == "$work/uk_embedded_meta.c" ]] && continue
    srcs+=("$f")
done

pids=()
objs=()
idx=0
for src in "${{srcs[@]}}"; do
    obj="$work/obj_${{idx}}.o"
    objs+=("$obj")
    idx=$((idx + 1))
    extra=()
    if [[ "$src" == "$work/uk"* && "$src" != "$work/uk_embedded_meta.c" ]]; then
        extra+=(-Wno-unused-function -Wno-unused-variable -Wno-unused-but-set-variable -Wno-parentheses-equality)
    fi
    "$cc" "${{base_flags[@]}}" ${{extra[@]+"${{extra[@]}}"}} -c "$src" -o "$obj" &
    pids+=($!)
    if [[ ${{#pids[@]}} -ge $jobs ]]; then
        wait "${{pids[0]}}"
        pids=("${{pids[@]:1}}")
    fi
done
for pid in "${{pids[@]}}"; do
    wait "$pid"
done

"$cc" -O3 --ld-path="$root/{rust_lld}" "${{objs[@]}}" -lpthread -lm -o "$root/{out_bin}"
chmod 755 "$root/{out_bin}"
""".format(
        tc_root = tc_root,
        rust_lld = rust_lld.path,
        wasm2c = ctx.file.wasm2c.path,
        vmlinux = ctx.file.vmlinux.path,
        shards = ctx.attr.shards,
        out_bin = out_bin.path,
    )

    ctx.actions.run_shell(
        inputs = depset(
            direct = ctx.files.runtime_srcs + ctx.files.llvm_toolchain + [
                ctx.file.wasm2c,
                ctx.file.vmlinux,
                clang_bin,
            ],
            transitive = [rust_files],
        ),
        outputs = [out_bin],
        command = cmd,
        use_default_shell_env = True,
        mnemonic = "UnkernelW2cBin",
        progress_message = "Transpiling & linking {} (wasm2c AOT, zero Node.js)".format(
            ctx.attr.bin_name,
        ),
    )
    return [DefaultInfo(files = depset([out_bin]), executable = out_bin)]

unkernel_w2c_bin = rule(
    implementation = _unkernel_w2c_bin_impl,
    toolchains = ["@rules_rust//rust:toolchain_type"],
    attrs = {
        "vmlinux": attr.label(mandatory = True, allow_single_file = True),
        "wasm2c": attr.label(mandatory = True, allow_single_file = True),
        "runtime_srcs": attr.label_list(mandatory = True, allow_files = True),
        "bin_name": attr.string(default = "unkernel-fs-hardened"),
        "shards": attr.int(default = 16),
        "llvm_toolchain": attr.label(
            default = "@unkernel_llvm_toolchain//:all",
            allow_files = True,
        ),
        "clang_bin": attr.label(
            default = "@unkernel_llvm_toolchain//:bin/clang",
            allow_single_file = True,
        ),
    },
    doc = "Transpiles a wasm64 vmlinux via wasm2c and links a standalone executable (zero Node.js).",
)
