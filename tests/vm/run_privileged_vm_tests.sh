#!/usr/bin/env bash
# SPDX-License-Identifier: 0BSD
set -euo pipefail

export PATH="/usr/sbin:/sbin:$PATH"

PRIV_BIN="${1:-tests/bin/privileged_test_runner}"
if [ ! -x "$PRIV_BIN" ]; then
  echo "ERROR: Executable not found or not executable: $PRIV_BIN" >&2
  exit 1
fi

for tool in qemu-system-x86_64 qemu-img xorriso mke2fs curl; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "ERROR: Required tool not found in PATH: $tool" >&2
    exit 1
  fi
done

BASE_IMG="${VM_IMAGE_CACHE:-/tmp/posix-utils-vm-cache/noble-server-cloudimg-amd64.img}"
IMG_URL="${VM_IMAGE_URL:-https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img}"

if [ ! -f "$BASE_IMG" ]; then
  mkdir -p "$(dirname "$BASE_IMG")"
  echo "Downloading Ubuntu 24.04 cloud image to $BASE_IMG ..."
  rm -f "${BASE_IMG}.tmp"
  curl -fsSL -o "${BASE_IMG}.tmp" "$IMG_URL"
  mv "${BASE_IMG}.tmp" "$BASE_IMG"
fi

WORK_DIR=$(mktemp -d)
trap 'rm -rf "$WORK_DIR"' EXIT

BASE_IMG_ABS=$(cd "$(dirname "$BASE_IMG")" && pwd)/$(basename "$BASE_IMG")
qemu-img create -q -f qcow2 -F qcow2 -b "$BASE_IMG_ABS" "$WORK_DIR/root.qcow2"

mkdir -p "$WORK_DIR/stage"
cp "$PRIV_BIN" "$WORK_DIR/stage/privileged_test_runner"
chmod 0755 "$WORK_DIR/stage/privileged_test_runner"
mke2fs -q -t ext4 -L TESTDATA -d "$WORK_DIR/stage" "$WORK_DIR/payload.ext4" 32M

mkdir -p "$WORK_DIR/seed"
cat > "$WORK_DIR/seed/meta-data" <<'EOF'
instance-id: posix-utils-ci
local-hostname: posix-utils-ci-init
EOF

cat > "$WORK_DIR/seed/network-config" <<'EOF'
version: 2
ethernets: {}
EOF

cat > "$WORK_DIR/seed/user-data" <<'EOF'
#cloud-config
runcmd:
  - |
    set -u
    exec >/dev/ttyS0 2>&1
    echo "=== POSIX_UTILS_VM_BEGIN ==="
    mkdir -p /mnt/testdata
    mount -o ro LABEL=TESTDATA /mnt/testdata
    cp /mnt/testdata/privileged_test_runner /tmp/privileged_test_runner
    chmod 0755 /tmp/privileged_test_runner
    umount /mnt/testdata
    set +e
    /tmp/privileged_test_runner
    RC=$?
    set -e
    echo "POSIX_UTILS_VM_EXIT_CODE=${RC}"
    echo "=== POSIX_UTILS_VM_END ==="
    sync
    sleep 1
    poweroff -f
EOF

xorriso -as mkisofs -quiet -output "$WORK_DIR/cidata.iso" -volid cidata -joliet -rock "$WORK_DIR/seed"

if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
  KVM_ARGS=(-enable-kvm -cpu host)
else
  echo "WARNING: /dev/kvm not accessible; falling back to TCG emulation" >&2
  KVM_ARGS=(-accel tcg -cpu max)
fi

SERIAL_LOG="$WORK_DIR/serial.log"
set +e
timeout "${VM_TIMEOUT:-240}" qemu-system-x86_64 \
  "${KVM_ARGS[@]}" \
  -m 1024 \
  -smp 2 \
  -no-reboot \
  -display none \
  -monitor none \
  -serial stdio \
  -nic none \
  -device virtio-rng-pci \
  -drive "file=$WORK_DIR/root.qcow2,format=qcow2,if=virtio" \
  -drive "file=$WORK_DIR/cidata.iso,format=raw,media=cdrom,readonly=on" \
  -drive "file=$WORK_DIR/payload.ext4,format=raw,if=virtio,readonly=on" \
  2>&1 | tee "$SERIAL_LOG"
QEMU_RC=${PIPESTATUS[0]}
set -e

CLEAN_LOG=$(tr -d '\r' < "$SERIAL_LOG")
if printf '%s\n' "$CLEAN_LOG" | grep -q '^POSIX_UTILS_VM_EXIT_CODE=0$'; then
  echo "QEMU privileged test suite passed."
  exit 0
fi

MATCH=$(printf '%s\n' "$CLEAN_LOG" | grep -E '^POSIX_UTILS_VM_EXIT_CODE=' | tail -n 1 || true)
if [ -n "$MATCH" ]; then
  echo "ERROR: Privileged test suite failed inside VM ($MATCH, qemu_rc=$QEMU_RC)" >&2
elif [ "$QEMU_RC" -eq 124 ]; then
  echo "ERROR: QEMU VM timed out after ${VM_TIMEOUT:-240}s before POSIX_UTILS_VM_EXIT_CODE was emitted" >&2
else
  echo "ERROR: POSIX_UTILS_VM_EXIT_CODE marker not found in QEMU serial output (qemu_rc=$QEMU_RC)" >&2
fi
exit 1
