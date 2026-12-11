# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Ad-hoc macOS codesigning rule for Hypervisor.framework entitlement binaries/tests."""

def _macos_entitled_binary_impl(ctx):
    src = ctx.executable.binary
    entitlements = ctx.file.entitlements
    out = ctx.actions.declare_file(ctx.attr.out_path)

    ctx.actions.run_shell(
        inputs = [src, entitlements],
        outputs = [out],
        command = (
            'cp "$1" "$2" && chmod +w "$2" && ' +
            'codesign --force --sign - --entitlements "$3" "$2" >/dev/null 2>&1 || ' +
            '{ codesign --force --sign - --entitlements "$3" "$2"; exit 1; }'
        ),
        arguments = [src.path, out.path, entitlements.path],
        mnemonic = "MacosCodesign",
        progress_message = "Signing macOS executable {} with hypervisor entitlement".format(out.basename),
    )

    runfiles = ctx.runfiles(files = [out]).merge(ctx.attr.binary[DefaultInfo].default_runfiles)
    return [
        DefaultInfo(
            executable = out,
            files = depset([out]),
            runfiles = runfiles,
        ),
    ]

macos_entitled_binary = rule(
    implementation = _macos_entitled_binary_impl,
    executable = True,
    attrs = {
        "binary": attr.label(
            cfg = "target",
            executable = True,
            mandatory = True,
            doc = "Unsigned macOS executable target.",
        ),
        "entitlements": attr.label(
            allow_single_file = [".entitlements", ".plist"],
            mandatory = True,
            doc = "Entitlements plist passed to `codesign --entitlements`.",
        ),
        "out_path": attr.string(
            mandatory = True,
            doc = "Package-relative output path for the signed binary (preserving basename).",
        ),
    },
    doc = "Copies a macOS executable and ad-hoc signs it with the given entitlements plist.",
)
