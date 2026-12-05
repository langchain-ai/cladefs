#!/usr/bin/env bash
# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# Run the mounted disks' tests (scripts/test-mounted-disks.sh, board 15893) in a Firecracker guest
# of this tree's kernel, as root there: for a host whose own kernel has no ublk or no EROFS, as
# hotbed's workspaces until they boot a kernel built since guest/linux/configs/cladefs.config gained
# them. The tests, static (musl), go into an Alpine root with erofs-utils, whose init runs them and
# resets the VM; what they print is the console's, kept in target/mounted-disks-guest/console.log.
# Needs /dev/kvm, podman, and sudo (the root's files). CLADEFS_GUEST_KERNEL names the kernel
# (default: this tree's, scripts/guest-kernel.sh's).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
work="$root/target/mounted-disks-guest"
mkdir -p "$work"
# The kernel's build's log in a file of the run's, printed if it fails.
if [[ -z ${CLADEFS_GUEST_KERNEL:-} ]]; then
    export CLADEFS_GUEST_KERNEL_LOG=$work/guest-kernel.log
    kernel=$("$root/scripts/guest-kernel.sh") || { cat "$CLADEFS_GUEST_KERNEL_LOG" >&2; exit 1; }
else
    kernel=$CLADEFS_GUEST_KERNEL
fi
source "$root/scripts/lib/musl.sh"
musl_setup

# The path of the executable named $1 that the cargo build on standard input made.
executable() {
    python3 -c '
import json, sys
for line in sys.stdin:
    made = json.loads(line)
    if made.get("reason") == "compiler-artifact" and made["target"]["name"] == sys.argv[1] \
            and made.get("executable"):
        print(made["executable"])' "$1" | tail -n 1
}

tests=$(env "${MUSL_ENV[@]}" cargo test --locked --manifest-path "$root/Cargo.toml" \
    --target "$MUSL_TARGET" -p cladefs --test mounted --no-run \
    --message-format json-render-diagnostics | executable mounted)
musl_verify_static "$tests"
firecracker=$("$root/scripts/firecracker-cargo.sh" build --release -p firecracker \
    --message-format json-render-diagnostics | executable firecracker)

image=cladefs-mounted-disks-guest
podman build --quiet -t "$image" - > /dev/null <<'EOF'
FROM alpine:3.22
RUN apk add --no-cache erofs-utils
EOF
container=$(podman create "$image")
trap 'podman rm "$container" > /dev/null' EXIT
sudo rm -rf "$work/root"
mkdir "$work/root"
podman export "$container" | sudo tar -x -C "$work/root"
sudo install -m 0755 "$tests" "$work/root/mounted"
sudo tee "$work/root/init" > /dev/null <<'EOF'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sys /sys
mountpoint -q /dev || mount -t devtmpfs dev /dev
export TMPDIR=/var/tmp HOME=/root RUST_BACKTRACE=1
# Each test in a process of its own, as nextest runs them: a test sets the process's environment
# for the daemons it starts, which another test's daemon, its threads alive still, would read
# (hotbed review 500 #3142).
status=0
tests=$(/mounted --list --ignored | sed -n 's/: test$//p')
[ -n "$tests" ] || status=1
for test in $tests; do
    /mounted --ignored --exact "$test" || status=1
done
# Through the kernel's log, as the console prints it in order with the reset's own line, which
# otherwise may cut a line written to the console just before.
echo "mounted disks' tests: exit $status" > /dev/kmsg
echo b > /proc/sysrq-trigger
EOF
sudo chmod 0755 "$work/root/init"
rm -f "$work/root.ext4"
sudo mke2fs -q -t ext4 -d "$work/root" "$work/root.ext4" 4G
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
  "machine-config": {"vcpu_count": 4, "mem_size_mib": 4096}
}
EOF
"$firecracker" --no-api --config-file "$work/vm.json" --enable-pci | tee "$work/console.log"
grep -q "mounted disks' tests: exit 0" "$work/console.log"
