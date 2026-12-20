# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Shared static ELF verification helper for cladefs's Linux musl binaries (cladefsd, cladefsctl,
# cladefs-gc, machined, firecracker). Sourced by scripts/build-musl.sh, scripts/release-musl.sh,
# scripts/test-e2e.sh, and scripts/gc-sweep.sh.

# musl_verify_static [--require-debug-line] BIN...
# Fails unless every BIN is a statically linked ELF (static or static-PIE: no PT_INTERP and no
# DT_NEEDED shared libraries), and with --require-debug-line also verifies .debug_line is present.
musl_verify_static() {
    local require_debug_line=0
    if [[ ${1:-} == --require-debug-line ]]; then
        require_debug_line=1
        shift
    fi
    local bin
    for bin in "$@"; do
        [[ -x $bin ]] || { echo "musl: missing binary $bin" >&2; return 1; }
        if command -v readelf >/dev/null 2>&1; then
            if readelf -l "$bin" | grep -qE '\bINTERP\b'; then
                echo "musl: $bin has a PT_INTERP dynamic linker (expected static musl binary)" >&2
                readelf -l "$bin" | grep -E '\bINTERP\b' >&2 || true
                return 1
            fi
            if readelf -d "$bin" 2>/dev/null | grep -q '(NEEDED)'; then
                echo "musl: $bin has DT_NEEDED shared libraries (expected static musl binary)" >&2
                readelf -d "$bin" | grep '(NEEDED)' >&2 || true
                return 1
            fi
            if (( require_debug_line )) && ! readelf -S "$bin" | grep -q '\.debug_line'; then
                echo "musl: $bin is missing .debug_line (needed by /z/pprof)" >&2
                return 1
            fi
        elif command -v ldd >/dev/null 2>&1; then
            local ldd_out
            ldd_out="$(ldd "$bin" 2>&1 || true)"
            if ! grep -qE 'not a dynamic executable|statically linked' <<< "$ldd_out"; then
                echo "musl: $bin is dynamically linked: $ldd_out" >&2
                return 1
            fi
        else
            echo "musl: neither readelf nor ldd found to verify static linking" >&2
            return 1
        fi
    done
}
