#!/usr/bin/env python3
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
"""Build, Developer ID sign, notarize, and verify an arm64 CladeFS.app distribution."""

import argparse
import hashlib
import json
import os
import pathlib
import plistlib
import shutil
import subprocess
import sys


REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
APP_DIR = REPO_ROOT / "macos" / "CladeFS"
BUILD_DIR = APP_DIR / "build"
RELEASE_DIR = BUILD_DIR / "release"


def run(*args, capture=False, env=None):
    return subprocess.run(
        [str(arg) for arg in args],
        cwd=REPO_ROOT,
        check=True,
        capture_output=capture,
        text=capture,
        env=env,
    )


def signing_identity():
    identities = run(
        "security", "find-identity", "-v", "-p", "codesigning", capture=True
    ).stdout
    matches = [
        line.split('"')[1]
        for line in identities.splitlines()
        if '"Developer ID Application:' in line
    ]
    if len(matches) != 1:
        raise RuntimeError(
            f"expected exactly one Developer ID Application identity, found {matches}"
        )
    return matches[0]


def check_profile(bundle, identifier, entitlement):
    path = bundle / "Contents" / "embedded.provisionprofile"
    if not path.is_file():
        raise RuntimeError(f"missing embedded provisioning profile: {path}")
    decoded = subprocess.run(
        ["security", "cms", "-D", "-i", str(path)],
        check=True,
        capture_output=True,
    )
    profile = plistlib.loads(decoded.stdout)
    claims = profile["Entitlements"]
    actual = claims.get(
        "com.apple.application-identifier", claims.get("application-identifier")
    )
    if (
        not profile.get("ProvisionsAllDevices")
        or actual != identifier
        or claims.get(entitlement) is not True
    ):
        raise RuntimeError(
            f"missing Developer ID profile authorizing {identifier} and {entitlement}"
        )


def check_signature(path, identity, require_runtime=True, check_arm64_binary=None):
    run("codesign", "--verify", "--strict", "--verbose=2", path)
    details = run("codesign", "-dvv", path, capture=True).stderr
    if f"Authority={identity}" not in details or "Timestamp=" not in details:
        raise RuntimeError(
            f"missing timestamped Developer ID signature: {path}\n{details}"
        )
    if require_runtime and "flags=0x10000(runtime)" not in details:
        raise RuntimeError(f"missing hardened runtime flag: {path}\n{details}")
    if check_arm64_binary is not None:
        archs = run(
            "xcrun", "lipo", "-archs", check_arm64_binary, capture=True
        ).stdout.strip()
        if archs != "arm64":
            raise RuntimeError(f"expected arm64 only, found {archs}: {check_arm64_binary}")


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--team", default="D9G32AG3E5", help="Apple Developer team identifier"
    )
    parser.add_argument(
        "--notary-profile",
        default="pablo-notary",
        help="existing notarytool Keychain profile",
    )
    parser.add_argument(
        "--skip-stage",
        action="store_true",
        help="reuse already-staged cladefs-setup, libcladefs_fskit.dylib, cladefs-lisafsd, and unkernel.wasm",
    )
    args = parser.parse_args()

    if sys.platform != "darwin" or os.uname().machine != "arm64":
        raise RuntimeError("release builds require Apple Silicon macOS")

    identity = signing_identity()
    # Validate local Keychain notarization profile before spending time building.
    run(
        "xcrun",
        "notarytool",
        "history",
        "--keychain-profile",
        args.notary_profile,
        "--output-format",
        "json",
        capture=True,
    )

    if not args.skip_stage:
        env = os.environ.copy()
        env["SIGN"] = "0"
        run(APP_DIR / "scripts" / "build-app.sh", env=env)

    info = plistlib.loads((APP_DIR / "App" / "Info.plist").read_bytes())
    version = info["CFBundleShortVersionString"]

    archive = RELEASE_DIR / "CladeFS.xcarchive"
    exported = RELEASE_DIR / "exported"
    stage = RELEASE_DIR / "stage"
    dist = RELEASE_DIR / "dist"
    for path in (archive, exported, stage, dist):
        if path.exists():
            shutil.rmtree(path)
    RELEASE_DIR.mkdir(parents=True, exist_ok=True)

    export_options = RELEASE_DIR / "ExportOptions.plist"
    export_options.write_bytes(
        plistlib.dumps(
            {
                "method": "developer-id",
                "signingStyle": "automatic",
                "teamID": args.team,
                "destination": "export",
                "signingCertificate": "Developer ID Application",
            }
        )
    )

    print("==> [1/5] Archiving CladeFS.app")
    run(
        "xcodebuild",
        "-project",
        APP_DIR / "CladeFS.xcodeproj",
        "-scheme",
        "CladeFS",
        "-configuration",
        "Release",
        "-destination",
        "generic/platform=macOS",
        "-archivePath",
        archive,
        f"DEVELOPMENT_TEAM={args.team}",
        "-allowProvisioningUpdates",
        "archive",
    )

    print("==> [2/5] Exporting Developer ID signed CladeFS.app")
    run(
        "xcodebuild",
        "-exportArchive",
        "-archivePath",
        archive,
        "-exportPath",
        exported,
        "-exportOptionsPlist",
        export_options,
        "-allowProvisioningUpdates",
    )

    app = exported / "CladeFS.app"
    extension = app / "Contents" / "Extensions" / "CladeFSExtension.appex"
    dylib = app / "Contents" / "Frameworks" / "libcladefs_fskit.dylib"

    if not app.is_dir() or not extension.is_dir() or not dylib.is_file():
        raise RuntimeError(f"exported app bundle is incomplete: {exported}")

    check_profile(app, f"{args.team}.com.semistrict.cladefs", "com.apple.developer.fskit.mount")
    check_profile(
        extension,
        f"{args.team}.com.semistrict.cladefs.filesystem",
        "com.apple.developer.fskit.fsmodule",
    )
    helper = app / "Contents" / "MacOS" / "cladefs-setup"
    check_signature(helper, identity, check_arm64_binary=helper)
    check_signature(dylib, identity, require_runtime=False, check_arm64_binary=dylib)
    check_signature(
        extension,
        identity,
        check_arm64_binary=extension / "Contents" / "MacOS" / "CladeFSExtension",
    )
    check_signature(
        app,
        identity,
        check_arm64_binary=app / "Contents" / "MacOS" / "CladeFS",
    )
    run("codesign", "--verify", "--deep", "--strict", app)

    print("==> [3/5] Packaging DMG")
    stage.mkdir()
    shutil.copytree(app, stage / "CladeFS.app", symlinks=True)
    (stage / "Applications").symlink_to("/Applications")
    dist.mkdir()
    dmg = dist / f"CladeFS-{version}-macOS-arm64.dmg"
    run(
        "hdiutil",
        "create",
        "-ov",
        "-volname",
        "CladeFS",
        "-srcfolder",
        stage,
        "-format",
        "UDZO",
        dmg,
    )
    run("codesign", "--force", "--timestamp", "--sign", identity, dmg)

    print("==> [4/5] Submitting DMG to Apple notarization service")
    result = run(
        "xcrun",
        "notarytool",
        "submit",
        dmg,
        "--keychain-profile",
        args.notary_profile,
        "--wait",
        "--timeout",
        "30m",
        "--output-format",
        "json",
        capture=True,
    )
    receipt = json.loads(result.stdout)
    (RELEASE_DIR / "notary.json").write_text(json.dumps(receipt, indent=2) + "\n")
    if receipt.get("status") != "Accepted":
        run(
            "xcrun",
            "notarytool",
            "log",
            receipt["id"],
            RELEASE_DIR / "notary-log.json",
            "--keychain-profile",
            args.notary_profile,
        )
        raise RuntimeError(
            f'Apple notarization failed ({receipt.get("status")}); see {RELEASE_DIR / "notary-log.json"}'
        )

    run(
        "xcrun",
        "notarytool",
        "log",
        receipt["id"],
        RELEASE_DIR / "notary-log.json",
        "--keychain-profile",
        args.notary_profile,
    )

    print("==> [5/5] Stapling and verifying Gatekeeper assessment")
    run("xcrun", "stapler", "staple", dmg)
    run("xcrun", "stapler", "validate", dmg)
    run("xcrun", "stapler", "staple", app)
    run("xcrun", "stapler", "validate", app)
    run("codesign", "--verify", "--deep", "--strict", app)
    run("spctl", "--assess", "--type", "execute", "--verbose=2", app)
    run(
        "spctl",
        "--assess",
        "--type",
        "open",
        "--context",
        "context:primary-signature",
        "--verbose=2",
        dmg,
    )

    # Also emit a stapled zip archive for direct CLI/Homebrew/unzip installs.
    zip_path = dist / f"CladeFS-{version}-macOS-arm64.zip"
    run("ditto", "-c", "-k", "--keepParent", "--sequesterRsrc", app, zip_path)

    (dist / "SHA256SUMS").write_text(
        "".join(f"{sha256_file(p)}  {p.name}\n" for p in (dmg, zip_path))
    )
    print(f"==> Verified notarized distribution in {dist}:")
    print((dist / "SHA256SUMS").read_text(), end="")


if __name__ == "__main__":
    main()
