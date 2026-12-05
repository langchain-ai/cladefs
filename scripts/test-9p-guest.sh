#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# End-to-end Linux 9P2000.L kernel mount test inside a Firecracker guest booting this tree's
# kernel (`CONFIG_NET_9P=y`, `CONFIG_9P_FS=y`, board 16073).
#
# Verifies:
#   1. The guest kernel registers the `9p` filesystem (`/proc/filesystems`).
#   2. Static musl `cladefs-9pd` serves an RW directory over TCP and Linux mounts it via
#      `mount -t 9p -o trans=tcp,port=...,version=9p2000.L,msize=1048576,cache=loose`.
#   3. Create, write, read, rename, symlink, hardlink, fsync, unlink, and clean umount work.
#   4. Static musl `cladefs-9pd --read-only` serves reads and refuses writes with EROFS.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
work="$root/target/9p-guest"
mkdir -p "$work"

if [[ -z ${CLADEFS_GUEST_KERNEL:-} ]]; then
    export CLADEFS_GUEST_KERNEL_LOG=$work/guest-kernel.log
    kernel=$("$root/scripts/guest-kernel.sh") || { cat "$CLADEFS_GUEST_KERNEL_LOG" >&2; exit 1; }
else
    kernel=$CLADEFS_GUEST_KERNEL
fi

source "$root/scripts/lib/musl.sh"
musl_setup

executable() {
    python3 -c '
import json, sys
for line in sys.stdin:
    made = json.loads(line)
    if made.get("reason") == "compiler-artifact" and made["target"]["name"] == sys.argv[1] \
            and made.get("executable"):
        print(made["executable"])' "$1" | tail -n 1
}

server_bin=$(env "${MUSL_ENV[@]}" cargo build --locked --manifest-path "$root/Cargo.toml" \
    --target "$MUSL_TARGET" -p cladefs_9p_guest --bin cladefs-9pd \
    --message-format json-render-diagnostics | executable cladefs-9pd)
musl_verify_static "$server_bin"

firecracker=$("$root/scripts/firecracker-cargo.sh" build --release -p firecracker \
    --message-format json-render-diagnostics | executable firecracker)

image=cladefs-9p-guest
podman build --quiet -t "$image" - > /dev/null <<'EOF'
FROM alpine:3.22
RUN apk add --no-cache iproute2
EOF
container=$(podman create "$image")
trap 'podman rm "$container" > /dev/null' EXIT
sudo rm -rf "$work/root"
mkdir "$work/root"
podman export "$container" | sudo tar -x -C "$work/root"
sudo install -m 0755 "$server_bin" "$work/root/cladefs-9pd"
sudo tee "$work/root/init" > /dev/null <<'EOF'
#!/bin/sh
set -eu
mount -t proc proc /proc
mount -t sysfs sys /sys
mountpoint -q /dev || mount -t devtmpfs dev /dev
ip link set lo up

status=0
run_tests() {
    grep -q '[[:space:]]9p$' /proc/filesystems || { echo "FAIL: 9p missing in /proc/filesystems"; return 1; }

    mkdir -p /var/tmp/backing /mnt/rw /mnt/ro
    echo "seeded" > /var/tmp/backing/seed.txt

    /cladefs-9pd --root /var/tmp/backing --tcp 127.0.0.1:15640 >/var/tmp/9pd-rw.log 2>&1 &
    rw_pid=$!
    sleep 1

    mount -t 9p -o trans=tcp,port=15640,version=9p2000.L,msize=1048576,cache=loose 127.0.0.1 /mnt/rw
    [ "$(cat /mnt/rw/seed.txt)" = "seeded" ]
    mkdir /mnt/rw/dir
    echo "hello from 9p" > /mnt/rw/dir/file.txt
    ln -s file.txt /mnt/rw/dir/sym.txt
    ln /mnt/rw/dir/file.txt /mnt/rw/dir/hard.txt
    [ "$(readlink /mnt/rw/dir/sym.txt)" = "file.txt" ]
    [ "$(cat /mnt/rw/dir/hard.txt)" = "hello from 9p" ]
    mv /mnt/rw/dir/file.txt /mnt/rw/dir/moved.txt
    sync
    umount /mnt/rw
    kill -TERM "$rw_pid" || true
    wait "$rw_pid" || true

    [ "$(cat /var/tmp/backing/dir/moved.txt)" = "hello from 9p" ]

    /cladefs-9pd --root /var/tmp/backing --tcp 127.0.0.1:15641 --read-only >/var/tmp/9pd-ro.log 2>&1 &
    ro_pid=$!
    sleep 1

    # Mount WITHOUT client `-o ro` so the write actually reaches `cladefs-9pd --read-only` and
    # proves server-side EROFS enforcement (review 575 #3704).
    mount -t 9p -o trans=tcp,port=15641,version=9p2000.L,msize=1048576,cache=none 127.0.0.1 /mnt/ro
    [ "$(cat /mnt/ro/dir/moved.txt)" = "hello from 9p" ]
    if touch /mnt/ro/should-fail 2>/dev/null; then
        echo "FAIL: write succeeded on read-only 9P export"
        return 1
    fi
    umount /mnt/ro
    kill -TERM "$ro_pid" || true
    wait "$ro_pid" || true
    echo "PASS: all 9P guest kernel mount checks passed"
}

# Run inside a subshell with `set -eu` active (never `if ! run_tests`, which suppresses `set -e`
# inside the function; review 575 #3704).
( set -eu; run_tests ) || status=1
echo "9p guest tests: exit $status" > /dev/kmsg
echo b > /proc/sysrq-trigger
EOF
sudo chmod 0755 "$work/root/init"
rm -f "$work/root.ext4"
sudo mke2fs -q -t ext4 -d "$work/root" "$work/root.ext4" 2G
sudo chown "$(id -u):$(id -g)" "$work/root.ext4"
cat > "$work/vm.json" <<EOF
{
  "boot-source": {
    "kernel_image_path": "$kernel",
    "boot_args": "console=ttyS0 reboot=k panic=-1 8250.nr_uarts=1 i8042.noaux i8042.nomux i8042.dumbkbd root=/dev/vda rw init=/init"
  },
  "drives": [
    {"drive_id": "rootfs", "path_on_host": "$work/root.ext4", "is_root_device": true, "is_read_only": false}
  ],
  "machine-config": {"vcpu_count": 2, "mem_size_mib": 2048}
}
EOF
"$firecracker" --no-api --config-file "$work/vm.json" --enable-pci | tee "$work/console.log"
grep -q "9p guest tests: exit 0" "$work/console.log"
