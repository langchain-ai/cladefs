# shellcheck shell=bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# user_cache [NAME] prints the scripts' cache of downloads (XDG_CACHE_HOME's, or ~/.cache's,
# cladefs), or its directory NAME, made if it isn't. A root run under sudo with the invoking user's
# HOME or XDG_CACHE_HOME kept (as test-host and Hotbed jobs run) drops back to SUDO_UID:SUDO_GID
# to run `mkdir -p`, rather than making directories as root and chowning them afterwards: that
# covers both ~/.cache/cladefs and external XDG_CACHE_HOME (e.g. /work/.hotbed/cache/cladefs,
# which otherwise broke non-root runs like .hotbed/steps/190-tlx.sh), avoids privileged symlink
# traversal, and works on both Linux and macOS (board 2720). Fails naming the directory it couldn't
# make.
_user_cache_uid() {
    stat -c %u "$1" 2> /dev/null || stat -f %u "$1" 2> /dev/null
}

_user_cache_as_sudo_user() {
    local dir=$1 base=$2 uid=$3 home=${HOME%/} probe
    if [[ -n $home && $dir == "$home"/* && $(_user_cache_uid "$home") == "$uid" ]]; then
        return 0
    fi
    if [[ -n $base && $dir == "$base"/* ]]; then
        probe=$base
        while [[ $probe == */* && ! -e $probe ]]; do
            probe=${probe%/*}
        done
        if [[ -n $probe && $(_user_cache_uid "$probe") == "$uid" ]]; then
            return 0
        fi
    fi
    return 1
}

user_cache() {
    local base=${XDG_CACHE_HOME:-$HOME/.cache}
    base=${base%/}
    local dir=$base/cladefs${1:+/$1}
    if (( EUID == 0 )) && [[ -n ${SUDO_UID:-} ]] && _user_cache_as_sudo_user "$dir" "$base" "$SUDO_UID"; then
        sudo -n -u "#$SUDO_UID" -g "#${SUDO_GID:-$SUDO_UID}" -- mkdir -p "$dir" 2> /dev/null ||
            { echo "user_cache: couldn't make $dir" >&2; return 1; }
    else
        mkdir -p "$dir" 2> /dev/null || { echo "user_cache: couldn't make $dir" >&2; return 1; }
    fi
    echo "$dir"
}
