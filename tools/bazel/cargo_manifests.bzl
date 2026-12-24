# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Bzlmod repository extension providing Cargo manifests for crate_universe.

1. `workspace`: Mirrors the main cladefs Cargo workspace manifests with `madsim-tokio`
   un-aliased (working around rules_rust 0.75.0 duplicate hub alias collision with direct
   `tokio = "=1.53.1"`), keeps `Cargo.lock` 100% locked and untouched, materializes
   optional/cfg(madsim) deps in `@crates`, and mirrors out-of-workspace path
   dependencies inside the external repo so `cargo-bazel` never writes BUILD files into
   `vendor/firecracker`.

2. `firecracker`: Mirrors `vendor/firecracker`'s Cargo workspace inside an external repo
   so `@firecracker_crates` can resolve `vendor/firecracker/Cargo.lock` without writing
   a single file inside the `vendor/firecracker` git submodule.
"""

def _rewrite_root_manifest(text):
    return text.replace(
        'tokio = { package = "madsim-tokio",',
        'madsim-tokio = {',
    )

def _rewrite_member_manifest(text, crate_name):
    text = text.replace("tokio.workspace = true", "madsim-tokio.workspace = true")
    text = text.replace("tokio = { workspace = true", "madsim-tokio = { workspace = true")
    if crate_name == "local_cell":
        text = text.replace(
            'fail = { version = "0.5.1", features = ["failpoints"] }',
            'fail = "0.5.1"',
        )
        text = text.replace("[dev-dependencies]\n", "[dev-dependencies]\nshuttle.workspace = true\n", 1)
    elif crate_name == "virtio_extent":
        text = text.replace("[dev-dependencies]\n", "[dev-dependencies]\nloom.workspace = true\n", 1)
    elif crate_name == "bucket_cell":
        # bucket_cell's `tokio = { workspace = true, optional = true }` is rewritten above
        # to `madsim-tokio`, so its feature entry `"dep:tokio"` must follow.
        text = text.replace('"dep:tokio"', '"dep:madsim-tokio"')
    elif crate_name == "node_local":
        # Materialize locked deps of fail, madsim, madsim-tokio, madsim-tonic, serde_core,
        # serde_derive, aws-lc-rs (untrusted 0.7) and aws-sigv4 in @crates so //tools/bazel:{fail,madsim,madsim_tokio,madsim_tonic}_lib and
        # @firecracker_crates' serde unification can reference them without touching Cargo.toml.
        text = text + """
[dev-dependencies]
ahash = "0.8"
async-channel = "2"
async-stream = "0.3"
# aws-sigv4, a dependency of the AWS SDK's alone, for //tools/fips:tls_and_sigv4_test, which checks
# that --config=fips signs on aws-lc-rs.
aws-sigv4 = "=1.6.5"
cfg-if = "1.0.5"
chrono = { version = "0.4", default-features = false, features = ["clock"] }
downcast-rs = "1.2"
errno = "0.3"
futures-util = "0.3.34"
getrandom03 = { package = "getrandom", version = "0.3.4" }
getrandom04 = { package = "getrandom", version = "0.4.3", features = ["wasm_js"] }
lazy_static = "1.5.1"
madsim-macros = "0.2.12"
naive-timer = "0.2"
once_cell = "1.21.4"
panic-message = "0.3"
rand08 = { package = "rand", version = "0.8.8" }
rand_xoshiro = "0.6"
real-tonic = { package = "tonic", version = "0.14.6", default-features = false, features = ["tls-aws-lc"] }
rustversion = "1"
serde = { version = "1.0.230", features = ["rc"] }
serde_core = "=1.0.230"
serde_derive = "=1.0.230"
spin = "0.9.8"
tokio-util = { version = "0.7.20", features = ["codec"] }
toml = "0.9"
tracing = "0.1.44"
tracing-subscriber = "0.3.23"
# aws-lc-rs's, for //tools/bazel:aws_lc_rs_default.
untrusted07 = { package = "untrusted", version = "0.7.1" }
"""
    elif crate_name in ("cladefs_core", "cladefs_fs", "cladefs_wire", "cladefsd"):
        text = text.replace('features = ["failpoints", "testing", "tests-kms"]', 'features = ["testing", "tests-kms"]')
    elif crate_name == "cladefs":
        # Keep fail/failpoints out of the unified @crates//:fail target (controlled by //tools/bazel:fail_lib
        # so release/musl builds satisfy TASK-320's !fail::has_failpoints() assertion).
        text = text.replace(
            'cladefs = { path = ".", features = ["failpoints", "testing", "tests-kms"] }',
            'cladefs = { path = ".", features = ["testing", "tests-kms"] }',
        )
        text = text.replace('features = ["failpoints", "testing", "tests-kms"]', 'features = ["testing", "tests-kms"]')
    return text

# Synthetic dev-dependencies added to `node_local` in `_rewrite_member_manifest` so
# `//tools/bazel:{fail,madsim,madsim_tokio,madsim_tonic}_lib` and `@firecracker_crates`' serde
# unification can reference them without touching workspace `Cargo.toml`. Kept alongside
# `_rewrite_cargo_lock` so the mirrored `Cargo.lock` stays 100% consistent with the mirrored
# `Cargo.toml` under `skip_cargo_lockfile_overwrite = True` (never mutating external repo files).
_NODE_LOCAL_EXTRA_LOCK_DEPS = [
    ("ahash", "0.8."),
    ("async-channel", "2."),
    ("async-stream", "0.3."),
    ("aws-sigv4", "1.6."),
    ("cfg-if", "1.0."),
    ("chrono", "0.4."),
    ("downcast-rs", "1.2."),
    ("errno", "0.3."),
    ("futures-util", "0.3."),
    ("getrandom", "0.3."),
    ("getrandom", "0.4."),
    ("lazy_static", "1.5."),
    ("madsim-macros", "0.2."),
    ("naive-timer", "0.2."),
    ("once_cell", "1.21."),
    ("panic-message", "0.3."),
    ("rand", "0.8."),
    ("rand_xoshiro", "0.6."),
    ("rustversion", "1."),
    ("serde", "1.0."),
    ("serde_core", "1.0."),
    ("serde_derive", "1.0."),
    ("spin", "0.9."),
    ("tokio-util", "0.7."),
    ("toml", "0.9."),
    ("tonic", "0.14."),
    ("tracing", "0.1."),
    ("tracing-subscriber", "0.3."),
    ("untrusted", "0.7."),
]

def _rewrite_cargo_lock(lock_text):
    versions_by_name = {}
    for block in lock_text.split("[[package]]\n")[1:]:
        pkg_name = None
        pkg_ver = None
        for line in block.splitlines():
            if line.startswith('name = "'):
                pkg_name = line[len('name = "'):-1]
            elif line.startswith('version = "'):
                pkg_ver = line[len('version = "'):-1]
            if pkg_name != None and pkg_ver != None:
                break
        if pkg_name != None and pkg_ver != None:
            versions_by_name.setdefault(pkg_name, []).append(pkg_ver)

    extra_entries = []
    for dep_name, ver_prefix in _NODE_LOCAL_EXTRA_LOCK_DEPS:
        vers = versions_by_name.get(dep_name, [])
        if not vers:
            fail("cargo_manifests: expected '{}' in Cargo.lock for synthetic node_local dep".format(dep_name))
        if len(vers) == 1:
            extra_entries.append(dep_name)
        else:
            matches = [v for v in vers if v.startswith(ver_prefix)]
            if len(matches) != 1:
                fail("cargo_manifests: expected one '{} {}*' version in Cargo.lock, found {}".format(
                    dep_name,
                    ver_prefix,
                    vers,
                ))
            extra_entries.append("{} {}".format(dep_name, matches[0]))

    marker = '[[package]]\nname = "node_local"\n'
    idx = lock_text.find(marker)
    if idx < 0:
        fail("cargo_manifests: missing node_local package entry in Cargo.lock")
    deps_start = lock_text.find("dependencies = [\n", idx)
    block_end = lock_text.find("\n\n", idx)
    if block_end < 0:
        block_end = len(lock_text)
    if deps_start < 0 or deps_start > block_end:
        fail("cargo_manifests: missing dependencies list in node_local Cargo.lock entry")
    deps_end = lock_text.find("]\n", deps_start)
    if deps_end < 0 or deps_end > block_end:
        fail("cargo_manifests: malformed dependencies list in node_local Cargo.lock entry")

    existing = []
    body_start = deps_start + len("dependencies = [\n")
    for line in lock_text[body_start:deps_end].splitlines():
        stripped = line.strip().rstrip(",")
        if stripped.startswith('"') and stripped.endswith('"'):
            existing.append(stripped[1:-1])

    merged = sorted({entry: True for entry in (existing + extra_entries)}.keys())
    rendered = "".join([' "{}",\n'.format(entry) for entry in merged])
    return lock_text[:body_start] + rendered + lock_text[deps_end:]

def _cargo_manifests_repo_impl(rctx):
    root_toml = rctx.path(rctx.attr.root_manifest)
    lock_file = rctx.path(rctx.attr.cargo_lockfile)

    # Mirror root Cargo.toml with madsim-tokio un-aliased, and mirror Cargo.lock (with
    # node_local's synthetic dev-deps synced) into this external repo so crate_universe can
    # splice with `skip_cargo_lockfile_overwrite = True` without mutating any file in place.
    rctx.file("Cargo.toml", _rewrite_root_manifest(rctx.read(root_toml)))
    rctx.file("Cargo.lock", _rewrite_cargo_lock(rctx.read(lock_file)))

    # Mirror each workspace crate directory, rewriting only Cargo.toml.
    member_labels = ['"Cargo.toml"', '"Cargo.lock"']
    for manifest_label in rctx.attr.member_manifests:
        src_toml = rctx.path(manifest_label)
        crate_dir = src_toml.dirname
        crate_name = crate_dir.basename
        rel_dir = "crates/" + crate_name
        rctx.file(rel_dir + "/Cargo.toml", _rewrite_member_manifest(rctx.read(src_toml), crate_name))
        for entry in crate_dir.readdir():
            if entry.basename == "Cargo.toml":
                continue
            rctx.symlink(entry, rel_dir + "/" + entry.basename)
        member_labels.append('"{}/Cargo.toml"'.format(rel_dir))

    rctx.file(
        "BUILD.bazel",
        'exports_files([{}], visibility = ["//visibility:public"])\n'.format(
            ", ".join(member_labels),
        ),
    )

_cargo_manifests_repo = repository_rule(
    implementation = _cargo_manifests_repo_impl,
    attrs = {
        "cargo_lockfile": attr.label(mandatory = True, allow_single_file = True),
        "root_manifest": attr.label(mandatory = True, allow_single_file = True),
        "member_manifests": attr.label_list(mandatory = True, allow_files = True),
    },
    doc = "Mirrors Cargo workspace manifests with madsim-tokio un-aliased for crate_universe.",
)

def _firecracker_manifests_repo_impl(rctx):
    base_file = rctx.path(rctx.attr.firecracker_base)
    fc_dir = base_file.dirname.get_child("firecracker")
    fc_toml = fc_dir.get_child("Cargo.toml")

    if not fc_toml.exists:
        # Submodule not initialized (e.g. CI jobs with submodules: false): emit a valid local-only
        # stub containing zero-dep path crates for each crate MODULE.bazel's
        # `crate.annotation(..., repositories = ["firecracker_crates"])` entries name, so they
        # match without touching crates.io, letting @crates and other crate_universe repos
        # evaluate cleanly.
        stubs = ["serde", "serde_core", "serde_derive", "serde_json"]
        for stub in stubs:
            rctx.file(
                "stubs/{}/Cargo.toml".format(stub),
                '[package]\nname = "{}"\nversion = "0.0.0"\nedition = "2024"\n'.format(stub),
            )
            rctx.file("stubs/{}/src/lib.rs".format(stub), "")
        rctx.file(
            "Cargo.toml",
            """[package]
name = "firecracker-uninitialized"
version = "0.0.0"
edition = "2024"

[dependencies]
""" + "".join(['{} = {{ path = "stubs/{}" }}\n'.format(stub, stub) for stub in stubs]),
        )
        rctx.file(
            "Cargo.lock",
            """version = 3

[[package]]
name = "firecracker-uninitialized"
version = "0.0.0"
dependencies = [
""" + "".join([' "{}",\n'.format(stub) for stub in stubs]) + "]\n" + "".join([
                '\n[[package]]\nname = "{}"\nversion = "0.0.0"\n'.format(stub)
                for stub in stubs
            ]),
        )
        rctx.file("src/lib.rs", "")
        rctx.file(
            "BUILD.bazel",
            'exports_files(["Cargo.toml", "Cargo.lock"], visibility = ["//visibility:public"])\n',
        )
        return

    rctx.file("Cargo.toml", rctx.read(fc_toml))
    rctx.file("Cargo.lock", rctx.read(fc_dir.get_child("Cargo.lock")))

    exported = ['"Cargo.toml"', '"Cargo.lock"']
    src_root = fc_dir.get_child("src")
    for member_dir in src_root.readdir():
        if not member_dir.is_dir:
            continue
        manifest = member_dir.get_child("Cargo.toml")
        if not manifest.exists:
            continue
        rel_dir = "src/" + member_dir.basename
        text = rctx.read(manifest)
        # Ensure `futures` (optional dep of vmm's `cladefs` feature) is materialized in @firecracker_crates.
        if member_dir.basename == "vmm":
            text = text.replace(
                'futures = { version = "0.3.34", default-features = false, features = ["executor"], optional = true }',
                'futures = { version = "0.3.34", default-features = false, features = ["executor"] }',
            )
            # Strip cladefs feature's dep:futures since futures is now unconditional in the mirrored manifest.
            text = text.replace('cladefs = ["dep:futures"]', 'cladefs = []')
        rctx.file(rel_dir + "/Cargo.toml", text)
        for entry in member_dir.readdir():
            if entry.basename in ("Cargo.toml", "BUILD", "BUILD.bazel"):
                continue
            rctx.symlink(entry, rel_dir + "/" + entry.basename)
        exported.append('"{}/Cargo.toml"'.format(rel_dir))

    rctx.file(
        "BUILD.bazel",
        'exports_files([{}], visibility = ["//visibility:public"])\n'.format(
            ", ".join(exported),
        ),
    )

_firecracker_manifests_repo = repository_rule(
    implementation = _firecracker_manifests_repo_impl,
    attrs = {
        "firecracker_base": attr.label(mandatory = True, allow_single_file = True),
    },
    doc = "Mirrors vendor/firecracker's Cargo manifests into an external repo so crate_universe never writes inside the git submodule.",
)

def _parse_workspace_package_version(cargo_toml_text):
    in_ws_pkg = False
    for line in cargo_toml_text.splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            in_ws_pkg = stripped == "[workspace.package]"
            continue
        if in_ws_pkg and stripped.startswith("version"):
            _, _, rhs = stripped.partition("=")
            val = rhs.strip().strip('"')
            if val:
                return val
    return "0.0.0"

def _tlx_manifests_repo_impl(rctx):
    vendor_build = rctx.path(rctx.attr.vendor_build)
    tlx_dir = vendor_build.dirname.get_child("tlx")
    root_toml = tlx_dir.get_child("Cargo.toml")

    if not root_toml.exists:
        # Submodule not initialized (e.g. CI jobs with submodules: false): emit a valid empty
        # workspace stub so @crates and other crate_universe repos still evaluate cleanly.
        rctx.file(
            "Cargo.toml",
            '[package]\nname = "tlx-uninitialized"\nversion = "0.0.0"\nedition = "2021"\n',
        )
        rctx.file(
            "Cargo.lock",
            'version = 3\n\n[[package]]\nname = "tlx-uninitialized"\nversion = "0.0.0"\n',
        )
        rctx.file("src/lib.rs", "")
        rctx.file("version.bzl", 'TLX_VERSION = "0.0.0"\n')
        rctx.file(
            "BUILD.bazel",
            'exports_files(["Cargo.toml", "Cargo.lock", "version.bzl"], visibility = ["//visibility:public"])\n',
        )
        return

    root_text = rctx.read(root_toml)
    tlx_version = _parse_workspace_package_version(root_text)
    rctx.file("Cargo.toml", root_text)
    rctx.file("Cargo.lock", rctx.read(tlx_dir.get_child("Cargo.lock")))
    rctx.file("version.bzl", 'TLX_VERSION = "{}"\n'.format(tlx_version))

    exported = ['"Cargo.toml"', '"Cargo.lock"', '"version.bzl"']
    crates_root = tlx_dir.get_child("crates")
    for member_dir in crates_root.readdir():
        if not member_dir.is_dir:
            continue
        manifest = member_dir.get_child("Cargo.toml")
        if not manifest.exists:
            continue
        rel_dir = "crates/" + member_dir.basename
        rctx.file(rel_dir + "/Cargo.toml", rctx.read(manifest))
        for entry in member_dir.readdir():
            if entry.basename in ("Cargo.toml", "BUILD", "BUILD.bazel"):
                continue
            rctx.symlink(entry, rel_dir + "/" + entry.basename)
        exported.append('"{}/Cargo.toml"'.format(rel_dir))

    rctx.file(
        "BUILD.bazel",
        'exports_files([{}], visibility = ["//visibility:public"])\n'.format(
            ", ".join(exported),
        ),
    )

_tlx_manifests_repo = repository_rule(
    implementation = _tlx_manifests_repo_impl,
    attrs = {
        "vendor_build": attr.label(mandatory = True, allow_single_file = True),
    },
    doc = "Mirrors vendor/tlx's Cargo manifests into an external repo so crate_universe never writes inside the git submodule.",
)

def _sashiko_manifests_repo_impl(rctx):
    vendor_build = rctx.path(rctx.attr.vendor_build)
    sashiko_dir = vendor_build.dirname.get_child("sashiko")
    root_toml = sashiko_dir.get_child("Cargo.toml")

    if not root_toml.exists:
        # Submodule not initialized (e.g. CI jobs with submodules: false): emit a valid local-only
        # stub containing a zero-dep path crate for `libsql-ffi` so MODULE.bazel's
        # `crate.annotation(..., repositories = ["sashiko_crates"])` matches without touching
        # crates.io, letting @crates and other crate_universe repos evaluate cleanly.
        rctx.file(
            "stubs/libsql-ffi/Cargo.toml",
            '[package]\nname = "libsql-ffi"\nversion = "0.0.0"\nedition = "2024"\n',
        )
        rctx.file("stubs/libsql-ffi/src/lib.rs", "")
        rctx.file(
            "Cargo.toml",
            """[package]
name = "sashiko-uninitialized"
version = "0.0.0"
edition = "2024"

[dependencies]
libsql-ffi = { path = "stubs/libsql-ffi" }
""",
        )
        rctx.file(
            "Cargo.lock",
            """version = 4

[[package]]
name = "sashiko-uninitialized"
version = "0.0.0"
dependencies = [
 "libsql-ffi",
]

[[package]]
name = "libsql-ffi"
version = "0.0.0"
""",
        )
        rctx.file("src/lib.rs", "")
        rctx.file(
            "BUILD.bazel",
            'exports_files(["Cargo.toml", "Cargo.lock"], visibility = ["//visibility:public"])\n',
        )
        return

    # Mirror Cargo.toml with default = ["cache"] so Bazel resolves local-review + response
    # cache dependencies (libsql core) while skipping heavy server-only deps (axum/lettre/aws-lc-rs).
    root_text = rctx.read(root_toml).replace('default = ["server"]', 'default = ["cache"]')
    rctx.file("Cargo.toml", root_text)
    rctx.file("Cargo.lock", rctx.read(sashiko_dir.get_child("Cargo.lock")))

    # Symlink root src/ and build.rs so cargo metadata resolves the root package cleanly.
    for name in ("src", "build.rs"):
        child = sashiko_dir.get_child(name)
        if child.exists:
            rctx.symlink(child, name)

    exported = ['"Cargo.toml"', '"Cargo.lock"']
    for rel_dir in (
        "crates/sashiko-notes-pack",
        "projects/linux/prompts/notes/6.18",
        "projects/linux/prompts/notes/7.3",
    ):
        member_dir = sashiko_dir
        for part in rel_dir.split("/"):
            member_dir = member_dir.get_child(part)
        manifest = member_dir.get_child("Cargo.toml")
        if not manifest.exists:
            continue
        rctx.file(rel_dir + "/Cargo.toml", rctx.read(manifest))
        for entry in member_dir.readdir():
            if entry.basename in ("Cargo.toml", "BUILD", "BUILD.bazel"):
                continue
            rctx.symlink(entry, rel_dir + "/" + entry.basename)
        exported.append('"{}/Cargo.toml"'.format(rel_dir))

    rctx.file(
        "BUILD.bazel",
        'exports_files([{}], visibility = ["//visibility:public"])\n'.format(
            ", ".join(exported),
        ),
    )

_sashiko_manifests_repo = repository_rule(
    implementation = _sashiko_manifests_repo_impl,
    attrs = {
        "vendor_build": attr.label(mandatory = True, allow_single_file = True),
    },
    doc = "Mirrors vendor/sashiko's Cargo manifests into an external repo so crate_universe never writes inside the git submodule.",
)

def _cargo_manifests_ext_impl(mctx):
    for mod in mctx.modules:
        for cfg in mod.tags.workspace:
            _cargo_manifests_repo(
                name = cfg.name,
                cargo_lockfile = cfg.cargo_lockfile,
                root_manifest = cfg.root_manifest,
                member_manifests = cfg.member_manifests,
            )
        for cfg in mod.tags.firecracker:
            _firecracker_manifests_repo(
                name = cfg.name,
                firecracker_base = cfg.firecracker_base,
            )
        for cfg in mod.tags.tlx:
            _tlx_manifests_repo(
                name = cfg.name,
                vendor_build = cfg.vendor_build,
            )
        for cfg in mod.tags.sashiko:
            _sashiko_manifests_repo(
                name = cfg.name,
                vendor_build = cfg.vendor_build,
            )
    return mctx.extension_metadata(reproducible = True)

_workspace_tag = tag_class(
    attrs = {
        "name": attr.string(mandatory = True),
        "cargo_lockfile": attr.label(mandatory = True, allow_single_file = True),
        "root_manifest": attr.label(mandatory = True, allow_single_file = True),
        "member_manifests": attr.label_list(mandatory = True, allow_files = True),
    },
)

_firecracker_tag = tag_class(
    attrs = {
        "name": attr.string(mandatory = True),
        "firecracker_base": attr.label(mandatory = True, allow_single_file = True),
    },
)

_tlx_tag = tag_class(
    attrs = {
        "name": attr.string(mandatory = True),
        "vendor_build": attr.label(mandatory = True, allow_single_file = True),
    },
)

_sashiko_tag = tag_class(
    attrs = {
        "name": attr.string(mandatory = True),
        "vendor_build": attr.label(mandatory = True, allow_single_file = True),
    },
)

cargo_manifests = module_extension(
    implementation = _cargo_manifests_ext_impl,
    tag_classes = {
        "firecracker": _firecracker_tag,
        "sashiko": _sashiko_tag,
        "tlx": _tlx_tag,
        "workspace": _workspace_tag,
    },
)
