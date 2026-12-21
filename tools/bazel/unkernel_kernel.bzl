# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Native Bazel rules for building unkernel's Wasm64 DAX kernel with pinned toolchains (board 17009).

The rules, each its own cached Bazel action:
1. `unkernel_wasm_ld`: builds patched LLVM 22.1.8 `wasm-ld` (`lld`) from `@unkernel_llvm_src` using
   pinned `@unkernel_llvm_toolchain`, `@unkernel_cmake`, and `@unkernel_ninja`.
2. `unkernel_dax_kernel`: builds the Wasm64 SMP unikernel and its link kit (`vmlinux.o`, its
   linker script, the UAPI headers) from pinned `@unkernel_linux`,
   `gpl/unkernel/kernel/patches/linux/`, and `gpl/patches/`.
3. `unkernel_musl_sysroot`, `unkernel_fused_guest`: unkernel's wasm64 musl, and a guest program
   linked into the kernel with it (a fused guest; AGENTS.md: unkernel guests are fused Wasm64).
4. `unkernel_wabt`, `unkernel_wasm2c`, `unkernel_fused_w2c`: wasm2c, and the fused guest compiled
   by it with cladefs's host (gpl/host), one thread per CPU.

Standard Linux kbuild host utilities (`make`, `gcc`, `patch`, `flex`, `bison`, `bc`, `perl`,
`awk`, `tar`) are still taken from the host environment and verified up front before compiling.
"""

_KERNEL_BUILD_DATE = "2026-04-08T00:00:00Z"

def _sh_words(words):
    """Each word single-quoted for the shell, so that no path or option is split or expanded."""
    return " ".join(["'" + w.replace("'", "'\\''") + "'" for w in words])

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

def _unkernel_dax_kernel_impl(ctx):
    out_dir = ctx.attr.out_name
    out_vmlinux = ctx.actions.declare_file("out/{}/vmlinux".format(out_dir))
    out_config = ctx.actions.declare_file("out/{}/config".format(out_dir))
    out_kit = ctx.actions.declare_directory("out/{}/kit".format(out_dir))
    clang_bin = ctx.file.clang_bin
    tc_root = clang_bin.dirname[:-len("/bin")]
    extra_patch_paths = sorted([f.path for f in ctx.files.extra_patches])
    extra_patch_list = " ".join(['"$root/{}"'.format(p) for p in extra_patch_paths])
    extra_kconfig_paths = sorted([f.path for f in ctx.files.extra_kconfigs])
    extra_kconfig_cmd = ""
    if extra_kconfig_paths:
        extra_kconfig_cmd = "\n".join([
            'cp "$root/{}" "$src/arch/wasm/configs/{}"'.format(f.path, f.basename)
            for f in ctx.files.extra_kconfigs
        ]) + "\n"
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
    patch -d "$src" -p1 -s < "$root/gpl/unkernel/kernel/patches/linux/$p"
done < "$root/gpl/unkernel/kernel/patches/linux/series"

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

# Keep KBUILD_BUILD_VERSION constant (never depend on ctx.info_file / STABLE_CLADEFS_BUILD_COMMIT):
# every `hotbed sync` or unrelated commit otherwise invalidates the entire kernel + sysroot + wasm2c
# build cache (board 16820).
export KBUILD_BUILD_USER=unkernel
export KBUILD_BUILD_HOST=unkernel
export KBUILD_BUILD_VERSION=cladefs
export KBUILD_BUILD_TIMESTAMP="{build_date}"

jobs="${{CLADEFS_UNKERNEL_JOBS:-$(nproc)}}"
make_cmd=(make -C "$src" O="$out" ARCH=wasm
    LLVM="$fake_llvm/" REAL_LLVM="$real_llvm/"
    CROSS_COMPILE=wasm64-unknown-unknown- HOSTCC=gcc
    KWEMU=)

{extra_kconfig_cmd}"${{make_cmd[@]}}" {defconfigs}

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

# A unikernel kit: the kernel as one relocatable object, its linker script with room for a fused
# guest's data before `_end`, and the kernel's UAPI headers for the guest's libc (unkernel's
# `kernel/build.sh unikernel-base`).
kit="$root/{out_kit}"
mkdir -p "$kit"
python3 "$root/{kit_lds}" "$out/arch/wasm/kernel/vmlinux.lds" "$kit/vmlinux.lds"
cp "$out/vmlinux.o" "$kit/vmlinux.o"
cp "$out/init/version-timestamp.o" "$kit/version-timestamp.o"
if [[ -f "$out/.vmlinux.export.o" ]]; then
    cp "$out/.vmlinux.export.o" "$kit/vmlinux.export.o"
fi
if grep -q '^CONFIG_KW_UNIKERNEL=y$' "$out/.config"; then
    for f in arch/wasm/kernel/uk_dyn_syscall.o arch/wasm/kernel/syscall_table.o; do
        [[ -s "$out/$f" ]] || {{ echo "unkernel kit lacks $f for libuk_dynsys.a" >&2; exit 1; }}
    done
    "$real_llvm/llvm-ar" rcs "$kit/libuk_dynsys.a" \\
        "$out/arch/wasm/kernel/uk_dyn_syscall.o" \\
        "$out/arch/wasm/kernel/syscall_table.o"
fi
"${{make_cmd[@]}}" headers_install INSTALL_HDR_PATH="$work/uapi" >/dev/null
cp -R "$work/uapi/include" "$kit/include"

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
        build_date = _KERNEL_BUILD_DATE,
        out_kit = out_kit.path,
        kit_lds = ctx.file.kit_lds.path,
        defconfigs = defconfigs_str,
        extra_kconfig_cmd = extra_kconfig_cmd,
        check_1tib = "1" if ctx.attr.check_1tib else "0",
        out_vmlinux = out_vmlinux.path,
        out_config = out_config.path,
    )

    ctx.actions.run_shell(
        inputs = (
            ctx.files.linux_patches +
            ctx.files.extra_patches +
            ctx.files.extra_kconfigs +
            ctx.files.fake_llvm +
            ctx.files.llvm_toolchain +
            [
                ctx.file.kernel_archive,
                ctx.file.kw_emu_h,
                ctx.file.wasm_ld,
                ctx.file.kit_lds,
                clang_bin,
            ]
        ),
        outputs = [out_vmlinux, out_config, out_kit],
        command = cmd,
        use_default_shell_env = True,
        mnemonic = "UnkernelKernel",
        progress_message = "Building unkernel Wasm64 kernel ({})".format(out_dir),
    )

    return [
        DefaultInfo(files = depset([out_vmlinux, out_config, out_kit])),
        OutputGroupInfo(
            vmlinux = depset([out_vmlinux]),
            config = depset([out_config]),
            kit = depset([out_kit]),
        ),
    ]

unkernel_dax_kernel = rule(
    implementation = _unkernel_dax_kernel_impl,
    attrs = {
        "linux_patches": attr.label_list(mandatory = True, allow_files = True),
        "extra_patches": attr.label_list(default = [], allow_files = True),
        "extra_kconfigs": attr.label_list(default = [], allow_files = [".config"]),
        "fake_llvm": attr.label_list(mandatory = True, allow_files = True),
        "kw_emu_h": attr.label(mandatory = True, allow_single_file = True),
        "wasm_ld": attr.label(mandatory = True, allow_single_file = True),
        "kit_lds": attr.label(
            default = "//tools/bazel:unkernel_kit_lds.py",
            allow_single_file = True,
        ),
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
    doc = "Builds the unkernel Wasm64 SMP unikernel (vmlinux) with pinned LLVM toolchains, and its link kit (the `kit` output group), which fused guests link against.",
)

def _unkernel_musl_sysroot_impl(ctx):
    out = ctx.actions.declare_directory("out/{}".format(ctx.attr.name))
    kit = ctx.files.kit
    if len(kit) != 1 or not kit[0].is_directory:
        fail("{}: kit must be one unikernel kit directory (an unkernel_dax_kernel's `kit` output group)".format(ctx.label))
    clang_bin = ctx.file.clang_bin
    tc_root = clang_bin.dirname[:-len("/bin")]

    cmd = """set -euo pipefail
root="$PWD"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# build-musl.sh runs inside an unkernel tree: give it the parts it reads, and musl's pinned
# tarball where its fetch_verified finds it (so it downloads nothing).
uk="$work/unkernel"
mkdir -p "$uk/kernel/tools" "$uk/vendor/downloads"
cp -L "$root/gpl/unkernel/kernel/tools/env.sh" "$uk/kernel/tools/env.sh"
cp -RL "$root/gpl/unkernel/unikernel" "$uk/unikernel"
chmod -R u+w "$uk/unikernel"
# cladefs's patches to unkernel's own files (gpl/patches/unkernel), each applying exactly.
for p in {patches}; do
    patch -d "$uk" -p1 --fuzz=0 -s < "$root/$p"
done
cp -L "$root/{musl_tar}" "$uk/vendor/downloads/musl-{musl_version}.tar.gz"

# The kernel's UAPI headers go in first, so that musl's own POSIX headers win where both exist.
mkdir -p "$work/out/sysroot/include"
cp -R "$root/{kit}/include/." "$work/out/sysroot/include/"

export ZIG_GLOBAL_CACHE_DIR="$work/zig-global"
export ZIG_LOCAL_CACHE_DIR="$work/zig-local"
export HOME="$work/home"
mkdir -p "$HOME"
tc="$root/{tc_root}"
export LD_LIBRARY_PATH="$tc/lib:${{LD_LIBRARY_PATH:-}}"
CLANG="$tc/bin/clang" LLVM_AR="$tc/bin/llvm-ar" LLVM_RANLIB="$tc/bin/llvm-ranlib" \
    ZIG="$root/{zig_bin}" KW_UNIKERNEL_OUT="$work/out" JOBS="${{CLADEFS_UNKERNEL_JOBS:-$(nproc)}}" \
    bash "$uk/unikernel/musl/build-musl.sh"

# A sysroot missing either piece links programs that fail only once fused.
for f in lib/libc.a lib/crt0.o lib/libcompiler_rt.a include/kw_unikernel.h include/linux/types.h; do
    [[ -s "$work/out/sysroot/$f" ]] || {{ echo "wasm64 musl sysroot lacks $f" >&2; exit 1; }}
done
cp -R "$work/out/sysroot/." "$root/{out}/"
""".format(
        musl_tar = ctx.file.musl_archive.path,
        musl_version = ctx.attr.musl_version,
        patches = _sh_words([f.path for f in ctx.files.patches]),
        kit = kit[0].path,
        tc_root = tc_root,
        zig_bin = ctx.file.zig_bin.path,
        out = out.path,
    )

    ctx.actions.run_shell(
        inputs = (
            ctx.files.srcs +
            ctx.files.patches +
            ctx.files.llvm_toolchain +
            ctx.files.zig_toolchain +
            kit +
            [ctx.file.musl_archive, clang_bin, ctx.file.zig_bin]
        ),
        outputs = [out],
        command = cmd,
        use_default_shell_env = True,
        mnemonic = "UnkernelMusl",
        progress_message = "Building unkernel's wasm64 musl sysroot ({})".format(ctx.attr.name),
    )

    return [DefaultInfo(files = depset([out]))]

unkernel_musl_sysroot = rule(
    implementation = _unkernel_musl_sysroot_impl,
    attrs = {
        "srcs": attr.label_list(
            mandatory = True,
            allow_files = True,
            doc = "gpl/unkernel's unikernel/ tree and kernel/tools/env.sh.",
        ),
        "kit": attr.label(
            mandatory = True,
            doc = "The unikernel kit whose UAPI headers the sysroot takes.",
        ),
        "patches": attr.label_list(
            default = [],
            allow_files = [".patch"],
            doc = "cladefs's patches to unkernel's own files (gpl/patches/unkernel), -p1 from its root.",
        ),
        "musl_archive": attr.label(
            default = "@unkernel_musl//:musl.tar.gz",
            allow_single_file = True,
        ),
        # Must match MUSL_VERSION in gpl/unkernel/unikernel/musl/build-musl.sh, which checks the
        # tarball against its own SHA-256.
        "musl_version": attr.string(default = "1.2.5"),
        "llvm_toolchain": attr.label(
            default = "@unkernel_llvm_toolchain//:all",
            allow_files = True,
        ),
        "clang_bin": attr.label(
            default = "@unkernel_llvm_toolchain//:bin/clang",
            allow_single_file = True,
        ),
        "zig_toolchain": attr.label(
            default = "@unkernel_zig//:all",
            allow_files = True,
        ),
        "zig_bin": attr.label(
            default = "@unkernel_zig//:zig",
            allow_single_file = True,
        ),
    },
    doc = "Builds unkernel's wasm64 musl sysroot (libc.a, crt0.o, compiler-rt, headers) that fused guest programs link against.",
)

# Compile flags of unkernel's wasm64 musl (build-musl.sh's WASM_FEATURES), which a guest program
# must share: Wasm exception handling carries its setjmp/longjmp.
_WASM64_GUEST_CFLAGS = [
    "--target=wasm64-unknown-unknown",
    "-mbulk-memory",
    "-msimd128",
    "-mrelaxed-simd",
    "-mtail-call",
    "-mextended-const",
    "-mexception-handling",
    "-mllvm",
    "-wasm-enable-sjlj",
    "-mllvm",
    "-wasm-use-legacy-eh=false",
    # The kernel is SMP and links against a shared memory.
    "-matomics",
]

# The kernel's own final link (fake-llvm's ld.lld wrapper and arch/wasm's LDFLAGS_vmlinux), with
# the 1 TiB memory cladefs's kernels take (MAX_MEMORY_WASM64, board 17016).
# `-no-gc-sections` is required because `wasm-ld` does not honor linker-script `KEEP()` on Linux's
# `.initcall*` / `.con_initcall*` / `.init.setup` sections; `libuk_dynsys.a` is still linked lazily
# as an archive after `program_local.o`, so `kw_uk_syscall` and `sys_call_table` stay excluded
# whenever the guest uses only direct `kw_sys_*` syscalls.
# `--export-table` is intentionally omitted: `gpl/host` never accesses an exported indirect table,
# letting `wasm2c` prove the table is statically immutable and emit a compact direct table.
_FUSED_LINK_FLAGS = [
    "-mwasm64",
    "-no-gc-sections",
    "--no-merge-data-segments",
    "--no-entry",
    "--import-memory",
    "--shared-memory",
    "--max-memory=1099511627776",
    "--import-undefined",
    "--error-limit=0",
    "--export=_start",
    "--export=ret_from_fork",
    "--export=kw_resume",
    "--export=wasm_host_irqs",
    "--export=linux_banner",
    "--export=_end",
    "--export=kw_prof",
    "--export-if-defined=kw_secondary_entry",
    "--export-if-defined=kw_secondary_resume",
    "--export-if-defined=__wasm_init_memory_flag",
    "--export-if-defined=kw_abi_version",
]

def _unkernel_fused_guest_impl(ctx):
    out = ctx.actions.declare_file("out/{}.wasm".format(ctx.attr.name))
    # The link's map: where each symbol of the kernel and the program went.
    out_map = ctx.actions.declare_file("out/{}.map".format(ctx.attr.name))
    kit = ctx.files.kit
    sysroot = ctx.files.sysroot
    if len(kit) != 1 or not kit[0].is_directory:
        fail("{}: kit must be one unikernel kit directory".format(ctx.label))
    if len(sysroot) != 1 or not sysroot[0].is_directory:
        fail("{}: sysroot must be one wasm64 musl sysroot directory".format(ctx.label))
    clang_bin = ctx.file.clang_bin
    tc_root = clang_bin.dirname[:-len("/bin")]

    cmd = """set -euo pipefail
root="$PWD"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
tc="$root/{tc_root}"
export LD_LIBRARY_PATH="$tc/lib:${{LD_LIBRARY_PATH:-}}"
clang="$tc/bin/clang"
wasm_ld="$root/{wasm_ld}"
kit="$root/{kit}"
sysroot="$root/{sysroot}"

# 1. The program, compiled against the wasm64 musl.
objs=()
i=0
cflags=({cflags})
copts=({copts})
for src in {srcs}; do
    "$clang" "${{cflags[@]}}" ${{copts[@]+"${{copts[@]}}"}} -O2 -pthread -D__linux__ -D__unix__ \\
        -nostdinc -isystem "$sysroot/include" -c "$root/$src" -o "$work/prog_$i.o"
    objs+=("$work/prog_$i.o")
    i=$((i + 1))
done
for o in {objects}; do
    objs+=("$root/$o")
done

# 2. The program with its runtime as one relocatable object: crt0 (kw_unikernel_entry), musl,
#    compiler-rt. What it leaves undefined (kw_sys_*, kw_uk_tls, and lazily kw_uk_syscall if
#    dynamic syscall() is referenced) the kernel defines. crt0 comes
#    first: its entry calls main, which a program given as an archive (a Rust one's) defines, and
#    an archive gives only what is already wanted when the link reaches it.
#    A weak reference (Rust's std makes them to libc functions it can do without: gettid) to what
#    musl defines is resolved by linking the member that defines it as an object: a relocatable
#    link pulls no archive member for a weak reference (and takes no --undefined), and wasm-ld
#    then writes the symbol as a defined function 0, which nothing reads.
mkdir -p "$work/pulled"
pulled=()
"$tc/bin/llvm-nm" "${{objs[@]}}" >"$work/program.nm" 2>/dev/null || true
for lib in libc libcompiler_rt; do
    "$tc/bin/llvm-nm" -A --defined-only "$sysroot/lib/$lib.a" >"$work/$lib.nm" 2>/dev/null || true
done
for sym in $(awk '$1 == "w" {{ print $2 }}' "$work/program.nm" | sort -u); do
    for lib in libc libcompiler_rt; do
        # "libc.a:member.o: T sym"
        member=$(awk -v s="$sym" '$NF == s && $(NF-1) ~ /^[TDBRW]$/ {{ sub(/:$/, "", $1); n = split($1, p, ":"); print p[n]; exit }}' \\
            "$work/$lib.nm")
        [[ -n "$member" ]] || continue
        (cd "$work/pulled" && "$tc/bin/llvm-ar" x "$sysroot/lib/$lib.a" "$member")
        pulled+=("$work/pulled/$member")
        break
    done
done
"$wasm_ld" -mwasm64 -r "$sysroot/lib/crt0.o" "${{objs[@]}}" ${{pulled[@]+"${{pulled[@]}}"}} \\
    "$sysroot/lib/libc.a" "$sysroot/lib/libcompiler_rt.a" -o "$work/program.o"

# 3. Every symbol it defines made local but the entry, its constructors deferred to the runner
#    crt0 calls once the kernel runs it.
"$root/{localize}" --keep kw_unikernel_entry --runner __uk_run_user_ctors \\
    "$work/program.o" "$work/program_local.o" "$work/ctors.S"
"$clang" "${{cflags[@]}}" -c "$work/ctors.S" -o "$work/ctors.o"

# 4. Fused with the kernel. Place `libuk_dynsys.a` AFTER `program_local.o` so programs that use
#    only direct `kw_sys_*` entrypoints never pull `kw_uk_syscall` or `sys_call_table`. Require
#    the archive up front: under `--import-undefined`, omitting it would turn a dynamic
#    `kw_uk_syscall` reference into an unsatisfied Wasm import instead of failing the link.
[[ -s "$kit/libuk_dynsys.a" ]] || {{ echo "{out}: unikernel kit lacks libuk_dynsys.a" >&2; exit 1; }}
export_o=()
[[ -f "$kit/vmlinux.export.o" ]] && export_o=("$kit/vmlinux.export.o")
"$wasm_ld" --script="$kit/vmlinux.lds" -Map="$root/{out_map}" {link_flags} \\
    "$kit/vmlinux.o" ${{export_o[@]+"${{export_o[@]}}"}} "$kit/version-timestamp.o" \\
    "$work/program_local.o" "$work/ctors.o" "$kit/libuk_dynsys.a" -o "$root/{out}"

# 5. Nothing left that the kit's linker script doesn't place: wasm-ld puts such sections behind
#    _end (.data.bonus, .bss.bonus), in memory the kernel neither reserves nor knows is taken, so
#    that its page allocator gives it out. (They are the memory's last sections: their input
#    sections run to the custom sections, whose addresses are "-".)
if awk '$4 ~ /^\\.(data|bss)\\.bonus$/ && $3 != "0" {{ found = 1 }} END {{ exit !found }}' "$root/{out_map}"; then
    echo "{out}: sections the kit's linker script doesn't place, which would land behind _end:" >&2
    awk '$4 ~ /^\\.(data|bss)\\.bonus$/ {{ on = $3 != "0"; next }} $1 == "-" {{ on = 0 }} on && $4 ~ /:\\(/ {{ print "  " $4 }}' \\
        "$root/{out_map}" >&2
    exit 1
fi

# 6. When forbid_dynsys=1, fail hard if anything pulled `libuk_dynsys.a` (`kw_uk_syscall` /
#    `sys_call_table`), keeping every guest syscall on direct `kw_sys_*` entrypoints.
if [[ "{forbid_dynsys}" == "1" ]] && grep -Eq '\\b(kw_uk_syscall|sys_call_table|uk_dyn_syscall)\\b' "$root/{out_map}"; then
    echo "{out}: unexpectedly pulled libuk_dynsys.a (kw_uk_syscall / sys_call_table):" >&2
    grep -En '\\b(kw_uk_syscall|sys_call_table|uk_dyn_syscall)\\b' "$root/{out_map}" | head -n 20 >&2
    exit 1
fi
""".format(
        tc_root = tc_root,
        wasm_ld = ctx.file.wasm_ld.path,
        kit = kit[0].path,
        sysroot = sysroot[0].path,
        srcs = _sh_words([f.path for f in ctx.files.srcs]),
        objects = _sh_words([f.path for f in ctx.files.objects]),
        cflags = _sh_words(_WASM64_GUEST_CFLAGS),
        copts = _sh_words(ctx.attr.copts),
        localize = ctx.executable._localize.path,
        link_flags = " ".join(_FUSED_LINK_FLAGS),
        forbid_dynsys = "1" if ctx.attr.forbid_dynsys else "0",
        out = out.path,
        out_map = out_map.path,
    )

    ctx.actions.run_shell(
        inputs = (
            ctx.files.srcs + ctx.files.objects + kit + sysroot + ctx.files.llvm_toolchain +
            [ctx.file.wasm_ld, clang_bin]
        ),
        tools = [ctx.executable._localize],
        outputs = [out, out_map],
        command = cmd,
        use_default_shell_env = True,
        mnemonic = "UnkernelFuse",
        progress_message = "Fusing {} into the unkernel kernel".format(ctx.label.name),
    )
    return [
        DefaultInfo(files = depset([out])),
        OutputGroupInfo(map = depset([out_map])),
    ]

unkernel_fused_guest = rule(
    implementation = _unkernel_fused_guest_impl,
    attrs = {
        "srcs": attr.label_list(allow_files = [".c"], doc = "The program's C sources."),
        "objects": attr.label_list(
            allow_files = [".o", ".a"],
            doc = "The program's wasm64 objects or archives, built elsewhere (a Rust program's).",
        ),
        "copts": attr.string_list(),
        "forbid_dynsys": attr.bool(
            default = False,
            doc = "Fail the link if anything pulls libuk_dynsys.a (kw_uk_syscall / sys_call_table).",
        ),
        "kit": attr.label(mandatory = True, doc = "The unikernel kit (an unkernel_dax_kernel's `kit` group)."),
        "sysroot": attr.label(mandatory = True, doc = "The wasm64 musl sysroot (unkernel_musl_sysroot)."),
        "wasm_ld": attr.label(mandatory = True, allow_single_file = True),
        "llvm_toolchain": attr.label(
            default = "@unkernel_llvm_toolchain//:all",
            allow_files = True,
        ),
        "clang_bin": attr.label(
            default = "@unkernel_llvm_toolchain//:bin/clang",
            allow_single_file = True,
        ),
        "_localize": attr.label(
            default = "//crates/fused_guest:fused-guest-localize",
            executable = True,
            cfg = "exec",
        ),
    },
    doc = "Links a guest program into the unkernel kernel as one Wasm module (a fused guest; AGENTS.md: unkernel guests are fused Wasm64).",
)

def _unkernel_wabt_impl(ctx):
    out = ctx.actions.declare_directory("{}/wabt".format(ctx.label.name))
    ctx.actions.run_shell(
        inputs = ctx.files.srcs + ctx.files.patches,
        outputs = [out],
        command = """set -euo pipefail
root="$PWD"
for f in {srcs}; do
    rel="${{f#{strip}/}}"
    mkdir -p "{out}/$(dirname "$rel")"
    cp -L "$f" "{out}/$rel"
done
chmod -R u+w "{out}"
for p in {patches}; do
    patch -d "{out}" -p1 --fuzz=0 -s < "$root/$p"
done
""".format(
            srcs = _sh_words([f.path for f in ctx.files.srcs]),
            strip = ctx.attr.strip_prefix,
            out = out.path,
            patches = _sh_words([f.path for f in ctx.files.patches]),
        ),
        mnemonic = "UnkernelWabt",
        progress_message = "Patching wabt ({} patches)".format(len(ctx.files.patches)),
    )
    return [DefaultInfo(files = depset([out]))]

unkernel_wabt = rule(
    implementation = _unkernel_wabt_impl,
    attrs = {
        "srcs": attr.label_list(mandatory = True, allow_files = True),
        "strip_prefix": attr.string(
            mandatory = True,
            doc = "The sources' path to wabt's root (gpl/wabt).",
        ),
        "patches": attr.label_list(
            default = [],
            allow_files = [".patch"],
            doc = "cladefs's patches (gpl/patches/wabt), applied in order, each exactly.",
        ),
    },
    doc = "wabt's source with cladefs's patches, as a directory: wasm2c's and its runtime's.",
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

cp -RL "$root/{wabt}/." "$work/wabt"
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
        wabt = ctx.file.wabt.path,
    )

    ctx.actions.run_shell(
        inputs = ctx.files.llvm_toolchain + ctx.files.cmake_files + [
            ctx.file.wabt,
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
        "wabt": attr.label(
            mandatory = True,
            allow_single_file = True,
            doc = "wabt's source with cladefs's patches (unkernel_wabt).",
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
    doc = "Builds unkernel's patched wasm2c transpiler (with WASM_RT_DAX support) without Node.js.",
)

_FUSED_W2C_CFLAGS = [
    "-fstack-protector-strong",
    "-ftrivial-auto-var-init=zero",
    # memory64's accesses are checked in code; no signal handler to catch them.
    "-DWASM_RT_SKIP_SIGNAL_RECOVERY=1",
    "-DWASM_RT_FIXED_MEMORY_SIZE=1",
    # Route every Wasm trap through gpl/host/diag.c so traps print a live symbolized backtrace
    # before unwinding.
    "-DWASM_RT_TRAP_HANDLER=uk_on_wasm_trap",
    # No count of the call depth: one per thread can't follow the task switches between fibers on
    # it (each switch would leave the count at the depth of the fiber left), so that it drifts
    # until it traps. A guard page under every fiber's stack and every CPU thread's stops an
    # overflow instead, killing the helper, which is its guest's alone.
    "-DWASM_RT_NONCONFORMING_UNCHECKED_STACK_EXHAUSTION=1",
    # Each CPU's instance runs on a thread of its own: a shared memory's plain accesses as plain
    # loads and stores (as wasm's relaxed semantics allow), its atomics as atomics.
    "-DWASM_RT_FAST_SHARED_MEM=1",
]

# What a shipped build is optimized with. ThinLTO: wasm2c splits the module into shards, and the
# kernel's hot paths cross them.
_FUSED_W2C_RELEASE_CFLAGS = ["-O3", "-flto=thin"]

# A test/dev build (`release = False`): quick to compile, with frame pointers and line tables for
# live stack traces and symbolization.
_FUSED_W2C_TEST_CFLAGS = ["-O1", "-g1", "-fno-omit-frame-pointer"]

def _unkernel_fused_w2c_impl(ctx):
    lib = ctx.attr.kind == "lib"
    out = ctx.actions.declare_file("out/{}".format(
        "lib{}.a".format(ctx.attr.out_name) if lib else ctx.attr.out_name,
    ))
    clang_bin = ctx.file.clang_bin
    tc_root = clang_bin.dirname[:-len("/bin")]
    host_srcs = [
        f
        for f in ctx.files.host
        if f.extension == "c" and (not lib or f.basename not in ("main.c", "fd_disk.c"))
    ]
    cflags = _FUSED_W2C_CFLAGS + (
        _FUSED_W2C_RELEASE_CFLAGS if ctx.attr.release else _FUSED_W2C_TEST_CFLAGS
    )
    if not ctx.attr.release and (ctx.attr.instrument or ctx.file.profile):
        fail("{}: profile-guided builds are release builds".format(ctx.label))
    if ctx.attr.sanitizer and ctx.attr.release:
        fail("{}: sanitizer builds require release = False".format(ctx.label))
    lto = "1" if ctx.attr.release else "0"
    if ctx.attr.dax:
        cflags.append("-DWASM_RT_DAX=1")
    if ctx.attr.instrument and ctx.file.profile:
        fail("{}: instrument (to train a profile) or profile (to use one), not both".format(ctx.label))
    if ctx.attr.instrument and lib:
        fail("{}: an instrumented build trains as an executable (kind = \"bin\")".format(ctx.label))
    link_flags = []
    if not ctx.attr.release and not lib:
        # Export global text symbols (including all w2c_uk_* shard functions) to .dynsym so
        # dladdr() symbolizes guest+kernel stack traces in-process with zero external tools.
        link_flags.append("-Wl,--export-dynamic")
    if ctx.attr.instrument:
        # Every CPU's thread counts at once.
        cflags += ["-fprofile-generate", "-fprofile-update=atomic"]
        link_flags.append("-fprofile-generate")
    if ctx.file.profile:
        # A profile from another build of the same module: its functions are these, but what
        # changed since is optimized without it, which is no error.
        cflags += [
            "-fprofile-use=$root/" + ctx.file.profile.path,
            "-Wno-profile-instr-unprofiled",
            "-Wno-profile-instr-out-of-date",
            "-Wno-backend-plugin",
        ]

    module_cflags = list(cflags)
    rt_cflags = list(cflags)
    host_cflags = list(cflags)
    if ctx.attr.sanitizer == "asan":
        san = ["-fsanitize=address,undefined", "-fno-sanitize-recover=undefined"]
        rt_cflags += san
        host_cflags += san
        link_flags += ["-fsanitize=address,undefined"]
    elif ctx.attr.sanitizer == "tsan":
        # Instrument gpl/host and the wasm2c runtime, not uk*.c's plain loads/stores (Linux's
        # READ_ONCE/WRITE_ONCE compile to non-atomic Wasm loads/stores under
        # WASM_RT_FAST_SHARED_MEM=1). Pass -DWASM_RT_TSAN=1 to uk*.c so Wasm/DAX atomic loads,
        # stores, RMWs, and CAS flow through TSan's __tsan_atomic* ABI (establishing happens-before
        # edges across Linux spinlocks, mutexes, allocator locks, and RCU node locks; note that
        # compiler-rt's __tsan_atomic_thread_fence does not model standalone fence-only handoffs)
        # while bulk memory ops avoid TSan's libc interceptors. Override -ftrivial-auto-var-init
        # on uk*.c (wasm2c already zero-initializes every Wasm local) so Clang does not emit libc
        # memset calls for wasm_rt_jmp_buf stack locals and we can forbid all libc mem* calls in
        # uk*.c.o below.
        san = ["-fsanitize=thread"]
        module_cflags += ["-DWASM_RT_TSAN=1", "-ftrivial-auto-var-init=uninitialized"]
        rt_cflags += san
        host_cflags += san
        link_flags += san

    # Two actions, so that a change to the host recompiles the host alone: the module (wasm2c's
    # output and its runtime, compiled: the bulk of the work, which depends on the module and the
    # flags alone), then the host and the link. Every source is compiled by the same relative path,
    # whichever sandbox and temporary directory this is: a static function's profile name has its
    # file's path in it, so that a profile trained on one build finds its functions in another.
    module = ctx.actions.declare_directory("out/{}.module".format(ctx.label.name))
    prelude = """set -euo pipefail
root="$PWD"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
tc="$root/{tc_root}"
export LD_LIBRARY_PATH="$tc/lib:${{LD_LIBRARY_PATH:-}}"
cc="$tc/bin/clang"
jobs="${{CLADEFS_UNKERNEL_JOBS:-$(nproc)}}"

# Compiles "$@" (paths relative to $work) to $work/<name>.o, $jobs at once.
compile_all() {{
    local pids=() src
    for src in "$@"; do
        "$cc" "${{flags[@]}}" ${{extra[@]+"${{extra[@]}}"}} -c "$src" -o "$(tr / _ <<<"$src").o" &
        pids+=($!)
        if [[ ${{#pids[@]}} -ge $jobs ]]; then
            wait "${{pids[0]}}"
            pids=("${{pids[@]:1}}")
        fi
    done
    local pid
    for pid in "${{pids[@]}}"; do wait "$pid"; done
}}
""".format(tc_root = tc_root)

    module_cmd = prelude + """
module="$root/{vmlinux}"
if [[ -z "{debug_names}" ]]; then
    # A test's build names its functions after the module's: its function names alone, counted
    # anew (wasm_function_names.py says why).
    python3 "$root/{function_names}" "$module" "$work/named.wasm"
    module="$work/named.wasm"
fi
"$root/{wasm2c}" "$module" --enable-threads {debug_names} --module-name=uk \\
    --num-outputs={shards} -o "$work/uk.c"
mkdir -p "$work/rt"
cp -R "$root/{wabt}/wasm2c/." "$work/rt/"
cd "$work"
flags=({module_cflags} -Irt "-I$root/{wabt}/third_party/simde" -I.)
# wasm2c's output: what it leaves unused is no warning of ours.
extra=(-Wno-unused-function -Wno-unused-variable -Wno-unused-but-set-variable -Wno-parentheses-equality -Wno-c23-extensions)
compile_all uk*.c
if [[ "{tsan_check}" == "1" ]]; then
    # Verify the TSan boundary for uninstrumented uk*.c:
    # 1. Wasm atomic RMWs flow through __tsan_atomic* so TSan observes Linux's locks, and Wasm
    #    fences are routed through __tsan_atomic_thread_fence (routing check; compiler-rt's TSan
    #    fence itself does not establish standalone fence-only happens-before).
    # 2. No Wasm bulk memory op or Clang loop-idiom pass emits libc memcpy/memmove/memset/bzero
    #    calls in uk*.c.o (which would hit TSan's global libc interceptors).
    syms="$("$tc/bin/llvm-nm" -u uk*.c.o)"
    for req in __tsan_atomic32_compare_exchange_strong __tsan_atomic_thread_fence; do
        grep -qE "[[:space:]]U[[:space:]]${{req}}$" <<< "$syms" || {{
            echo "unkernel-tsan: uk*.c.o missing required TSan atomic symbol: $req" >&2
            exit 1
        }}
    done
    if grep -qE "[[:space:]]U[[:space:]](memcpy|memmove|memset|bzero)$" <<< "$syms"; then
        echo "unkernel-tsan: uk*.c.o unexpectedly references TSan-intercepted memcpy/memmove/memset/bzero" >&2
        exit 1
    fi
fi
flags=({rt_cflags} -Irt "-I$root/{wabt}/third_party/simde" -I.)
extra=()
compile_all rt/wasm-rt-impl.c rt/wasm-rt-mem-impl.c rt/wasm-rt-exceptions-impl.c
out="$root/{module}"
mkdir -p "$out/rt"
cp uk.h *.o "$out/"
cp rt/*.h "$out/rt/"
""".format(
        wasm2c = ctx.file.wasm2c.path,
        vmlinux = ctx.file.vmlinux.path,
        shards = ctx.attr.shards,
        wabt = ctx.file.wabt.path,
        module_cflags = " ".join(['"{}"'.format(f) for f in module_cflags]),
        rt_cflags = " ".join(['"{}"'.format(f) for f in rt_cflags]),
        module = module.path,
        # A test's build keeps the module's function names, for its backtraces; a shipped one
        # (and a PGO training build, whose profile a shipped one reads) doesn't.
        debug_names = "--no-debug-names" if ctx.attr.release else "",
        function_names = ctx.file._function_names.path,
        tsan_check = "1" if ctx.attr.sanitizer == "tsan" else "0",
    )
    ctx.actions.run_shell(
        inputs = ctx.files.llvm_toolchain + ctx.files.profile + [
            ctx.file.wasm2c,
            ctx.file.vmlinux,
            ctx.file.wabt,
            ctx.file._function_names,
            clang_bin,
        ],
        outputs = [module],
        command = module_cmd,
        use_default_shell_env = True,
        mnemonic = "UnkernelFusedModule",
        progress_message = "wasm2c and compiling the fused module: {}".format(ctx.attr.out_name),
    )

    link_cmd = prelude + """
mkdir -p "$work/host"
for f in {host_files}; do cp "$root/$f" "$work/host/"; done
cd "$work"
flags=({cflags} -I"$root/{module}/rt" "-I$root/{wabt}/third_party/simde" -Ihost -I"$root/{module}")
extra=(-Wall -Wextra -Werror)
srcs=()
for f in {host_srcs}; do srcs+=("host/$(basename "$f")"); done
compile_all "${{srcs[@]}}"
objs=("$root/{module}"/*.o "$work"/host_*.o)

# The link optimizes across the shards (ThinLTO) on release builds, with LLVM's own lld, whose
# LLVM wrote the bitcode. A library is one relocatable object of native code, which any linker takes.
if [[ {lib} == 1 ]]; then
    if [[ {lto} == 1 ]]; then
        "$tc/bin/ld.lld" -r --lto-O3 --thinlto-jobs="$jobs" -o "$work/uk-lto.o" "${{objs[@]}}"
    else
        "$tc/bin/ld.lld" -r -o "$work/uk-lto.o" "${{objs[@]}}"
    fi
    "$tc/bin/llvm-ar" rcs "$root/{out}" "$work/uk-lto.o"
else
    lto_flags=()
    [[ {lto} == 1 ]] && lto_flags=(-O3 -flto=thin -Wl,--thinlto-jobs="$jobs")
    "$cc" ${{lto_flags[@]+"${{lto_flags[@]}}"}} -fuse-ld=lld --ld-path="$tc/bin/ld.lld" \\
        {link_flags} "${{objs[@]}}" -lpthread -lm -ldl -o "$root/{out}"
    chmod 755 "$root/{out}"
fi
""".format(
        wabt = ctx.file.wabt.path,
        cflags = " ".join(['"{}"'.format(f) for f in host_cflags]),
        module = module.path,
        link_flags = _sh_words(link_flags),
        host_srcs = _sh_words([f.path for f in host_srcs]),
        host_files = _sh_words([f.path for f in ctx.files.host]),
        lib = 1 if lib else 0,
        lto = lto,
        out = out.path,
    )
    ctx.actions.run_shell(
        inputs = ctx.files.host + ctx.files.llvm_toolchain + ctx.files.profile + [
            module,
            ctx.file.wabt,
            clang_bin,
        ],
        outputs = [out],
        command = link_cmd,
        use_default_shell_env = True,
        mnemonic = "UnkernelFusedW2c",
        progress_message = "The host and the link: {} ({})".format(ctx.attr.out_name, ctx.attr.kind),
    )
    if lib:
        return [DefaultInfo(files = depset([out]))]
    return [DefaultInfo(files = depset([out]), executable = out)]

unkernel_fused_w2c = rule(
    implementation = _unkernel_fused_w2c_impl,
    attrs = {
        "vmlinux": attr.label(
            mandatory = True,
            allow_single_file = True,
            doc = "The fused guest's module (unkernel_fused_guest).",
        ),
        "wasm2c": attr.label(mandatory = True, allow_single_file = True),
        "wabt": attr.label(
            mandatory = True,
            allow_single_file = True,
            doc = "Patched wabt (unkernel_wabt): wasm2c's runtime.",
        ),
        "host": attr.label(
            default = "//gpl/host:srcs",
            allow_files = True,
            doc = "The host (gpl/host): one thread per CPU.",
        ),
        "kind": attr.string(
            default = "bin",
            values = ["bin", "lib"],
            doc = "bin: an executable (gpl/host/main.c); lib: a static library, lib<out_name>.a.",
        ),
        "out_name": attr.string(mandatory = True),
        "dax": attr.bool(default = False, doc = "kwdax's windows (-DWASM_RT_DAX)."),
        "_function_names": attr.label(
            default = "//tools/bazel:wasm_function_names.py",
            allow_single_file = True,
        ),
        "release": attr.bool(
            default = True,
            doc = "Optimized as shipped (-O3, ThinLTO); False: a test's, quick to build (-O1).",
        ),
        "sanitizer": attr.string(
            default = "",
            values = ["", "asan", "tsan"],
            doc = "Optional sanitizer for non-release builds: asan (ASan+UBSan on host/rt) or tsan (TSan on host/rt/module).",
        ),
        "instrument": attr.bool(
            default = False,
            doc = "Count what runs (-fprofile-generate), for unkernel_pgo_profile to train on.",
        ),
        "profile": attr.label(
            allow_single_file = [".profdata"],
            doc = "Optimize with this profile (-fprofile-use): unkernel_pgo_profile's.",
        ),
        # One count for every build a profile passes between: a shard's file name is in its static
        # functions' profile names.
        "shards": attr.int(default = 32),
        "llvm_toolchain": attr.label(
            default = "@unkernel_llvm_toolchain//:all",
            allow_files = True,
        ),
        "clang_bin": attr.label(
            default = "@unkernel_llvm_toolchain//:bin/clang",
            allow_single_file = True,
        ),
    },
    doc = "A fused guest compiled by wasm2c with cladefs's host: an executable or a library.",
)

def _unkernel_pgo_profile_impl(ctx):
    out = ctx.actions.declare_file("{}.profdata".format(ctx.label.name))
    clang_bin = ctx.file.clang_bin
    tc_root = clang_bin.dirname[:-len("/bin")]
    cmd = """set -euo pipefail
root="$PWD"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
tc="$root/{tc_root}"
export LD_LIBRARY_PATH="$tc/lib:${{LD_LIBRARY_PATH:-}}"

# The training disk: a fresh XFS (mkfs.xfs from the build host's xfsprogs, scripts/host-packages.txt,
# as the kernel's other host tools are), which the workload mounts and fills. It is in sbin, which
# an action's PATH may leave out.
mkfs_xfs="$(command -v mkfs.xfs || true)"
for d in /usr/sbin /sbin; do [[ -n "$mkfs_xfs" ]] || {{ [[ -x "$d/mkfs.xfs" ]] && mkfs_xfs="$d/mkfs.xfs"; }}; done
[[ -n "$mkfs_xfs" ]] || {{ echo "PGO training needs mkfs.xfs (xfsprogs) on the build host" >&2; exit 1; }}
truncate -s {disk_mib}M "$work/train.img"
"$mkfs_xfs" -q -f "$work/train.img"

LLVM_PROFILE_FILE="$work/train-%p-%m.profraw" timeout {timeout} \\
    "$root/{bin}" --mem {mem_mib} --cpus {cpus} --disk "$work/train.img" -- {workload} \\
    >"$work/console" 2>&1 || {{ tail -40 "$work/console" >&2; exit 1; }}
grep -q "TRAIN-OK" "$work/console" || {{ tail -40 "$work/console" >&2; exit 1; }}
"$tc/bin/llvm-profdata" merge -o "$root/{out}" "$work"/train-*.profraw
""".format(
        tc_root = tc_root,
        disk_mib = ctx.attr.disk_mib,
        timeout = ctx.attr.timeout_seconds,
        bin = ctx.executable.instrumented.path,
        mem_mib = ctx.attr.mem_mib,
        cpus = ctx.attr.cpus,
        workload = _sh_words(ctx.attr.workload),
        out = out.path,
    )
    ctx.actions.run_shell(
        inputs = ctx.files.llvm_toolchain + [ctx.executable.instrumented, clang_bin],
        outputs = [out],
        command = cmd,
        use_default_shell_env = True,
        mnemonic = "UnkernelPgoProfile",
        progress_message = "Training a profile on {}".format(ctx.attr.instrumented.label),
    )
    return [DefaultInfo(files = depset([out]))]

unkernel_pgo_profile = rule(
    implementation = _unkernel_pgo_profile_impl,
    attrs = {
        "instrumented": attr.label(
            mandatory = True,
            executable = True,
            cfg = "exec",
            doc = "An instrumented fused guest (unkernel_fused_w2c, instrument = True).",
        ),
        "workload": attr.string_list(
            mandatory = True,
            doc = "The guest program's arguments (after the kernel command line's `--`); the disk is /dev/wda.",
        ),
        "mem_mib": attr.int(default = 512),
        "cpus": attr.int(default = 4),
        "disk_mib": attr.int(default = 1024),
        "timeout_seconds": attr.int(default = 600),
        "llvm_toolchain": attr.label(
            default = "@unkernel_llvm_toolchain//:all",
            allow_files = True,
        ),
        "clang_bin": attr.label(
            default = "@unkernel_llvm_toolchain//:bin/clang",
            allow_single_file = True,
        ),
    },
    doc = "Trains a PGO profile: runs an instrumented fused guest on a workload, merges what it counted.",
)
