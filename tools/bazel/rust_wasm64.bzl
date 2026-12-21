# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Rust for fused guests: wasm64 Linux with unkernel's musl (AGENTS.md: unkernel guests are fused
Wasm64).

A fused guest is a program linked into the unikernel kernel and compiled with it by wasm2c
(unkernel_fused_guest, unkernel_fused_w2c). For a Rust program that takes three steps here:

- `rust_wasm64_std`: Rust's std for the target `wasm64-unknown-linux-musl`
  (//tools/rust_wasm64), built from the pinned toolchain's own rust-src (`@rust_src`), with
  cladefs's patches (wasm64 takes aarch64's musl ABI, as unkernel's musl does). Rust has no such
  target of its own, so std is built from source; the one tool that knows std's crate graph,
  features and build scripts is cargo's `-Zbuild-std`, which this rule runs on Rust's library
  alone, offline, on its vendored crates. cladefs's own crates never build with cargo.
- `rust_wasm64_library`: one crate, compiled by rustc against that std, to an rlib.
- `rust_wasm64_program`: the program's binary crate, compiled by rustc, as an archive of its
  objects and of every crate's it uses, from which unkernel_fused_guest's one link (with musl)
  takes what the program needs into the kernel.
"""

Wasm64CrateInfo = provider(
    doc = "A crate compiled for wasm64-unknown-linux-musl.",
    fields = {
        "crate_name": "The crate's name, as `--extern` gives it.",
        "rlib": "The crate's rlib.",
        "transitive_rlibs": "depset of every rlib it needs, its own included.",
    },
)

_TARGET = "wasm64-unknown-linux-musl"

def _rustc_attrs():
    return {
        "_target_json": attr.label(
            default = "//tools/rust_wasm64:target_json",
            allow_single_file = True,
        ),
        "_rustc": attr.label(
            default = "@rules_rust//rust/toolchain:current_rustc_files",
            cfg = "exec",
            allow_files = True,
        ),
        "_host_std": attr.label(
            default = "@rules_rust//rust/toolchain:current_rust_stdlib_files",
            cfg = "exec",
            allow_files = True,
        ),
    }

def _rustc_path(ctx):
    for f in ctx.files._rustc:
        if f.basename == "rustc" and f.dirname.endswith("/bin"):
            return f
    fail("{}: no rustc in the Rust toolchain".format(ctx.label))

def _rust_wasm64_std_impl(ctx):
    out = ctx.actions.declare_directory("{}/sysroot".format(ctx.label.name))
    libc_out = ctx.actions.declare_directory("{}/libc".format(ctx.label.name))
    rustc = _rustc_path(ctx)
    cargo = None
    for f in ctx.files._cargo:
        if f.basename == "cargo":
            cargo = f
    if not cargo:
        fail("{}: no cargo in the Rust toolchain".format(ctx.label))
    library = [f for f in ctx.files.library]
    lib_root = library[0].path.split("/library/")[0] + "/library"

    cmd = """set -euo pipefail
root="$PWD"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Rust's library, with cladefs's patches.
cp -RL "$root/{lib_root}" "$work/library"
chmod -R u+w "$work/library"
for p in {patches}; do
    patch -d "$work/library" -p1 --fuzz=0 -s < "$root/$p"
done
# Vendored crates carry checksums of their files: a patched one's no longer match.
python3 - "$work/library/vendor" <<'PY'
import json, pathlib, sys
for f in pathlib.Path(sys.argv[1]).glob("*/.cargo-checksum.json"):
    data = json.loads(f.read_text())
    data["files"] = {{}}
    f.write_text(json.dumps(data))
PY

# A crate that uses std, for cargo to build std for.
mkdir -p "$work/stub/src"
cat > "$work/stub/Cargo.toml" <<'EOF'
[package]
name = "stub"
version = "0.0.0"
edition = "2024"

[lib]
path = "src/lib.rs"
EOF
echo 'pub fn stub() {{}}' > "$work/stub/src/lib.rs"

export CARGO_HOME="$work/cargo-home"
mkdir -p "$CARGO_HOME"
cat > "$CARGO_HOME/config.toml" <<EOF
[source.crates-io]
replace-with = "vendored"

[source.vendored]
directory = "$work/library/vendor"
EOF

# libc_unstable_musl_v1_2_3: unkernel's musl is 1.2.5.
export RUSTFLAGS="--cfg libc_unstable_musl_v1_2_3"
export RUSTC_BOOTSTRAP=1
# std keeps its bitcode, for the program's link (rust_wasm64_program, -Clto=fat) to optimize with
# its own.
export CARGO_PROFILE_RELEASE_LTO=fat
export RUSTC="$root/{rustc}"
export __CARGO_TESTS_ONLY_SRC_ROOT="$work/library"
cp "$root/{target_json}" "$work/{target}.json"
cd "$work/stub"
# No panic-unwind (the sysroot's default feature): guests abort on a panic. The one feature
# named, which only sets a cfg std doesn't read without its backtraces, replaces the defaults.
"$root/{cargo}" build --offline --release --quiet \\
    -Zjson-target-spec \\
    -Zbuild-std=std,panic_abort \\
    -Zbuild-std-features=backtrace-trace-only \\
    --target "$work/{target}.json" \\
    --target-dir "$work/target"

dest="$root/{out}/lib/rustlib/{target}/lib"
mkdir -p "$dest"
# std's crates: the target's (not the host's build scripts'), wherever this cargo's layout puts
# them: release/deps/, or release/build/<crate>/<hash>/out/.
python3 - "$work/target/{target}" "$dest" <<'PY'
import pathlib, shutil, sys
target, dest = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
for p in target.rglob("*.rlib"):
    if p.parent.name in ("deps", "out") and not p.name.startswith("libstub"):
        shutil.copy(p, dest)
if not any(dest.glob("libstd-*.rlib")):
    sys.exit("no std rlib among: " + " ".join(str(p) for p in target.rglob("*.rlib")))
PY

# The libc std was built with, patched, for the guests' own use of it (rust_wasm64_library).
cp -R "$work/library/vendor/libc-{libc_version}/." "$root/{libc_out}/"
""".format(
        lib_root = lib_root,
        patches = " ".join(["'{}'".format(p.path) for p in ctx.files.patches]),
        rustc = rustc.path,
        cargo = cargo.path,
        target_json = ctx.file._target_json.path,
        target = _TARGET,
        out = out.path,
        libc_out = libc_out.path,
        libc_version = ctx.attr.libc_version,
    )
    ctx.actions.run_shell(
        inputs = depset(
            ctx.files.library + ctx.files.patches + ctx.files._rustc + ctx.files._cargo +
            ctx.files._host_std + [ctx.file._target_json],
        ),
        outputs = [out, libc_out],
        command = cmd,
        use_default_shell_env = True,
        mnemonic = "RustWasm64Std",
        progress_message = "Building Rust's std for {}".format(_TARGET),
    )
    return [
        DefaultInfo(files = depset([out])),
        OutputGroupInfo(libc_src = depset([libc_out])),
    ]

rust_wasm64_std = rule(
    implementation = _rust_wasm64_std_impl,
    attrs = dict(_rustc_attrs(), **{
        "library": attr.label(
            default = "@rust_src//:library",
            allow_files = True,
            doc = "Rust's library/ (rust-src), whose version is the toolchain's.",
        ),
        "patches": attr.label_list(
            default = [],
            allow_files = [".patch"],
            doc = "cladefs's patches to library/, -p1 from it, each applying exactly.",
        ),
        "libc_version": attr.string(
            default = "0.2.189",
            doc = "The libc library/vendor holds (library/std/Cargo.toml's).",
        ),
        "_cargo": attr.label(
            default = "@rules_rust//rust/toolchain:current_cargo_files",
            cfg = "exec",
            allow_files = True,
        ),
    }),
    doc = "Rust's std for wasm64-unknown-linux-musl, as a sysroot directory.",
)

_COMMON_RUSTC_FLAGS = [
    # A target of its own (wasm64-unknown-linux-musl.json) is an unstable feature of rustc's.
    "-Zunstable-options",
    "-Copt-level=3",
    "-Cpanic=abort",
    "-Ccodegen-units=1",
    "-Cdebuginfo=0",
    "--cap-lints=warn",
    # libc's view of unkernel's musl (1.2.5).
    "--cfg=libc_unstable_musl_v1_2_3",
]

def _rustc_args(ctx, args, std, crate_name, crate_type, crate_root, deps, out):
    args.add_all(["--crate-name", crate_name, "--crate-type", crate_type])
    args.add("--edition={}".format(ctx.attr.edition))
    args.add_all(["--target", ctx.file._target_json.path])
    args.add("--sysroot")
    args.add(std.path)
    args.add_all(_COMMON_RUSTC_FLAGS)
    for feature in getattr(ctx.attr, "crate_features", []):
        args.add("--cfg=feature=\"{}\"".format(feature))
    for cfg in getattr(ctx.attr, "rustc_cfgs", []):
        args.add("--cfg={}".format(cfg))
    for d in deps:
        info = d[Wasm64CrateInfo]
        args.add("--extern={}={}".format(info.crate_name, info.rlib.path))
        for rlib in info.transitive_rlibs.to_list():
            args.add("-Ldependency={}".format(rlib.dirname))
    args.add("-o")
    args.add(out.path)
    args.add(crate_root)

def _crate_root(ctx):
    """The crate root's path: crate_root, a path in src_tree, or srcs' lib.rs or main.rs."""
    if ctx.file.crate_root:
        return ctx.file.crate_root.path
    if ctx.file.src_tree:
        return "{}/{}".format(ctx.file.src_tree.path, ctx.attr.crate_root_path)
    for f in ctx.files.srcs:
        if f.basename in ("lib.rs", "main.rs"):
            return f.path
    fail("{}: no crate_root, and no lib.rs or main.rs in srcs".format(ctx.label))

def _run_rustc(ctx, args, inputs, out, extra_env = {}):
    rustc = _rustc_path(ctx)
    # rustc runs its linker (partial_link.sh) with this environment: the system's tools.
    env = {"RUSTC_BOOTSTRAP": "1", "PATH": "/usr/bin:/bin"}
    env.update(extra_env)
    ctx.actions.run(
        executable = rustc,
        arguments = [args],
        inputs = inputs,
        outputs = [out],
        env = env,
        mnemonic = "RustcWasm64",
        progress_message = "Compiling {} for {}".format(ctx.label, _TARGET),
        tools = ctx.files._rustc + ctx.files._host_std,
    )

def _rust_wasm64_library_impl(ctx):
    crate_name = ctx.attr.crate_name or ctx.label.name.replace("-", "_")
    out = ctx.actions.declare_file("{}/lib{}.rlib".format(ctx.label.name, crate_name))
    std = ctx.file.std
    args = ctx.actions.args()
    _rustc_args(ctx, args, std, crate_name, "rlib", _crate_root(ctx), ctx.attr.deps, out)
    transitive = depset([out], transitive = [d[Wasm64CrateInfo].transitive_rlibs for d in ctx.attr.deps])
    _run_rustc(
        ctx,
        args,
        depset(ctx.files.srcs + ctx.files.src_tree + ctx.files.compile_data + [std, ctx.file._target_json], transitive = [
            d[Wasm64CrateInfo].transitive_rlibs
            for d in ctx.attr.deps
        ]),
        out,
        ctx.attr.rustc_env,
    )
    return [
        DefaultInfo(files = depset([out])),
        Wasm64CrateInfo(crate_name = crate_name, rlib = out, transitive_rlibs = transitive),
    ]

_CRATE_ATTRS = {
    "srcs": attr.label_list(allow_files = [".rs"]),
    "crate_root": attr.label(allow_single_file = [".rs"]),
    "src_tree": attr.label(
        allow_single_file = True,
        doc = "A directory holding the crate's sources (with crate_root_path), instead of srcs.",
    ),
    "crate_root_path": attr.string(doc = "The crate root's path in src_tree."),
    "compile_data": attr.label_list(allow_files = True),
    "deps": attr.label_list(providers = [Wasm64CrateInfo]),
    "edition": attr.string(default = "2024"),
    "crate_features": attr.string_list(),
    "rustc_cfgs": attr.string_list(),
    "rustc_env": attr.string_dict(),
    "std": attr.label(
        default = "//tools/rust_wasm64:std",
        allow_single_file = True,
    ),
}

rust_wasm64_library = rule(
    implementation = _rust_wasm64_library_impl,
    attrs = dict(_rustc_attrs(), **dict(_CRATE_ATTRS, **{
        "crate_name": attr.string(),
    })),
    doc = "A Rust crate compiled for wasm64-unknown-linux-musl, to an rlib.",
)

def _llvm_ar(ctx):
    for f in ctx.files._llvm_toolchain:
        if f.basename == "llvm-ar" and f.dirname.endswith("/bin"):
            return f
    fail("{}: no llvm-ar in the LLVM toolchain".format(ctx.label))

def _rust_wasm64_program_impl(ctx):
    crate_name = ctx.attr.crate_name or ctx.label.name.replace("-", "_")
    out = ctx.actions.declare_file("{}/lib{}.a".format(ctx.label.name, crate_name))
    std = ctx.file.std
    args = ctx.actions.args()
    _rustc_args(ctx, args, std, crate_name, "bin", _crate_root(ctx), ctx.attr.deps, out)
    # The whole program, std and every crate, optimized together (fat LTO) into one object: one
    # crate's copy of an inline or generic function and another's are one function, rather than
    # COMDAT groups for the fuse step's link to merge, which wasm-ld's relocatable output gets
    # wrong (a weak symbol of a discarded group left pointing at function 0).
    args.add("-Clto=fat")
    # The "link": an archive of every object the binary would be linked from (partial_link.sh).
    args.add("-Clinker={}".format(ctx.executable._partial_link.path))
    _run_rustc(
        ctx,
        args,
        depset(
            ctx.files.srcs + ctx.files.src_tree + ctx.files.compile_data + ctx.files._llvm_toolchain + [std, ctx.file._target_json],
            transitive = [d[Wasm64CrateInfo].transitive_rlibs for d in ctx.attr.deps] +
                         [ctx.attr._partial_link[DefaultInfo].default_runfiles.files],
        ),
        out,
        dict(ctx.attr.rustc_env, CLADEFS_LLVM_AR = _llvm_ar(ctx).path),
    )
    return [DefaultInfo(files = depset([out]))]

rust_wasm64_program = rule(
    implementation = _rust_wasm64_program_impl,
    attrs = dict(_rustc_attrs(), **dict(_CRATE_ATTRS, **{
        "crate_name": attr.string(),
        "_llvm_toolchain": attr.label(
            default = "@unkernel_llvm_toolchain//:all",
            allow_files = True,
        ),

        "_partial_link": attr.label(
            default = "//tools/rust_wasm64:partial_link",
            executable = True,
            cfg = "exec",
        ),
    })),
    doc = "A Rust binary for wasm64-unknown-linux-musl, as an archive of what it is made of, to fuse.",
)
