#!/bin/bash
# True-Positive Test Runner for Root Sentry (rkdetect)
# Deploys test_hide.ko onto rk-dev, waits for rkdetect's 2-scan hysteresis cycle,
# and verifies confirmed detection in dmesg.

set -euo pipefail

VM_NAME="${1:-rk-dev}"
VM_USER="${VM_USER:-ryder}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"

VM_IP=$(virsh domifaddr "$VM_NAME" | awk '/ipv4/ {print $4}' | cut -d/ -f1)
if [[ -z "$VM_IP" ]]; then
    echo "[-] Error: VM '$VM_NAME' has no active IP." >&2
    exit 1
fi

echo "==> [1/4] Syncing repository to ${VM_USER}@${VM_IP}:~/rkdetect/..."
rsync -av --delete --exclude .git --exclude '*.ko' --exclude '*.o' \
    "$REPO_DIR/rkdetect/" "${VM_USER}@${VM_IP}:~/rkdetect/"

echo "==> [2/4] Ensuring rkdetect.ko is built and running on ${VM_NAME}..."
ssh "${VM_USER}@${VM_IP}" bash -s <<'REMOTE'
set -euo pipefail
cd ~/rkdetect/kmod
make
if ! lsmod | grep -q '^rkdetect'; then
    sudo insmod rkdetect.ko
fi
sudo dmesg -c > /dev/null || true
REMOTE

echo "==> [3/4] Building and inserting test_hide.ko..."
ssh "${VM_USER}@${VM_IP}" bash -s <<'REMOTE'
set -euo pipefail
cd ~/rkdetect/tests/test_hide
make clean
make
if lsmod | grep -q '^test_hide'; then
    sudo rmmod test_hide
fi
sudo insmod test_hide.ko
echo "test_hide.ko loaded successfully!"
REMOTE

echo "==> [4/4] Waiting 22 seconds for 2 periodic scan cycles (10s each)..."
sleep 22

echo "==> Checking dmesg output for CONFIRMED detection..."
ssh "${VM_USER}@${VM_IP}" bash -s <<'REMOTE'
set -euo pipefail
echo "---- Recent rkdetect dmesg lines ----"
sudo dmesg | grep 'rkdetect:' || true

echo "---- Verifying True Positive ----"
if sudo dmesg | grep -q 'CONFIRMED hidden process.*comm=rkd_test_hide'; then
    echo "=============================================="
    echo "[+] SUCCESS: True Positive Confirmed by rkdetect!"
    echo "=============================================="
else
    echo "[-] FAILED: Did not find confirmed detection for rkd_test_hide."
    exit 1
fi

echo "==> Cleaning up test_hide.ko..."
sudo rmmod test_hide
echo "[+] Cleanup complete."
REMOTE
