#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Installs Ubuntu's packages, the arguments, on a GitHub runner, past an outage of ubuntu.com's
# names: .github/actions/apt-install, whose action.yml says why (TASK-360). Its files are the
# runner's unless the tests name others (CLADEFS_APT_MIRRORS, CLADEFS_APT_SOURCES).
set -euo pipefail

# Firecracker's userfaultfd-sys runs bindgen, which loads the C API at runtime.
# Hotbed's Ubuntu 24.04 preset ships this clang-sys search path with libclang1-18.
# Keep the dev package for other consumers and for any unverified installation.
bindgen_ready() {
    [[ ${HOTBED_CI:-} == true && ${CLADEFS_LIBCLANG_FOR_BINDGEN:-} == true ]] || return 1
    clang -fsyntax-only -x c -include linux/userfaultfd.h /dev/null || return 1
    python3 -c 'import ctypes
lib = ctypes.CDLL("/usr/lib/llvm-18/lib/libclang.so.1")
lib.clang_createIndex
lib.clang_parseTranslationUnit2'
}

# The guest rules use spatch without OCaml scripts. On Noble, following
# recommendations pulls in the OCaml compiler and development libraries.
# Decide before filtering installed packages so mixed requests keep apt's defaults.
install_args=(-y)
if [[ $# == 1 && $1 == coccinelle ]]; then
    install_args+=(--no-install-recommends)
fi

# Skip mirror probing and `apt-get update` when every requested package is already installed
# (common on warm Hotbed CI images). Test harnesses overriding CLADEFS_APT_MIRRORS/SOURCES
# can opt in with CLADEFS_APT_CHECK_INSTALLED=1.
if { [[ -z ${CLADEFS_APT_MIRRORS:-} && -z ${CLADEFS_APT_SOURCES:-} ]] || [[ ${CLADEFS_APT_CHECK_INSTALLED:-0} == 1 ]]; } \
    && command -v dpkg-query > /dev/null 2>&1; then
    missing=()
    for pkg in "$@"; do
        if ! dpkg-query -W -f='${Status}' "$pkg" 2> /dev/null | grep -q 'install ok installed'; then
            if [[ $pkg == libclang-dev ]] && bindgen_ready; then
                echo "Using the installed libclang runtime for bindgen"
                continue
            fi
            missing+=("$pkg")
        fi
    done
    if [[ ${#missing[@]} -eq 0 ]]; then
        echo "All required tools are already installed"
        exit 0
    fi
    set -- "${missing[@]}"
fi

mirrors=${CLADEFS_APT_MIRRORS:-/etc/apt/apt-mirrors.txt}
sources=${CLADEFS_APT_SOURCES:-/etc/apt/sources.list.d/ubuntu.sources}

# The image changed how apt finds its archive: mirrors listed where apt never looks protect nothing.
if grep -q "mirror+file:$mirrors" "$sources"; then
    # The image's mirrors and the fallbacks, those whose names resolve, each tried in its priority's
    # order: apt's mirror method tries each mirror for every file, lookups of a name that doesn't
    # resolve timing out after 20 s each.
    fallbacks=$(printf '%s\tpriority:%s\n' \
        https://mirrors.edge.kernel.org/ubuntu/ 10 \
        https://mirrors.mit.edu/ubuntu/ 11)
    resolved=
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        host=${line#*://}
        host=${host%%/*}
        if getent ahosts "$host" > /dev/null; then
            resolved+="$line"$'\n'
        else
            echo "::warning::$host doesn't resolve: apt won't try it"
        fi
    done < <(sort -u "$mirrors" <(echo "$fallbacks"))
    if [ -z "$resolved" ]; then
        echo "::error::none of the Ubuntu mirrors' names resolve"
        exit 1
    fi
    printf '%s' "$resolved" | sudo tee "$mirrors"
elif grep -q 'ports\.ubuntu\.com' "$sources"; then
    # GitHub's ubuntu-24.04-arm runner fetches Ubuntu Ports directly from ports.ubuntu.com instead
    # of mirror+file:/etc/apt/apt-mirrors.txt. Fall back to non-ubuntu.com Ports mirrors if
    # ports.ubuntu.com doesn't resolve.
    if ! getent ahosts ports.ubuntu.com > /dev/null; then
        echo "::warning::ports.ubuntu.com doesn't resolve: falling back to Ubuntu Ports mirror"
        fallback_uri=
        for cand in \
            https://mirrors.edge.kernel.org/ubuntu-ports/ \
            https://mirrors.mit.edu/ubuntu-ports/; do
            host=${cand#*://}
            host=${host%%/*}
            if getent ahosts "$host" > /dev/null; then
                fallback_uri=$cand
                break
            fi
        done
        if [ -z "$fallback_uri" ]; then
            echo "::error::none of the Ubuntu Ports mirrors' names resolve"
            exit 1
        fi
        updated=$(sed -E "s|https?://ports\.ubuntu\.com/ubuntu-ports/?|$fallback_uri|g" "$sources")
        printf '%s\n' "$updated" | sudo tee "$sources" > /dev/null
    fi
else
    echo "::error::the runner's apt doesn't fetch through $mirrors; .github/actions/apt-install's fallback mirrors don't apply"
    exit 1
fi

# Ubuntu's archive alone, $sources: never the image's third-party sources in sources.list.d
# (packages.microsoft.com and the like), whose outage is none of ours: Microsoft's answering 403
# failed every Nightly's sim-coverage at its update (board 17457), and a package of theirs could
# shadow Ubuntu's. List-Cleanup=0 leaves their indices alone for whoever wants them.
ubuntu=(-o "Dir::Etc::SourceList=$sources" -o Dir::Etc::SourceParts=- -o APT::Get::List-Cleanup=0)
# An index no mirror serves fails the update, not an install from indices stale or absent after it.
sudo apt-get "${ubuntu[@]}" update -o APT::Update::Error-Mode=any
sudo apt-get "${ubuntu[@]}" install "${install_args[@]}" "$@"
