#!/bin/bash
# End-to-End Test for Syscall Table Integrity Scanner
# Tests detection of out-of-tree syscall hijacking (pointer outside kernel text).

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

echo "==> [2/4] Rebuilding and loading rkdetect.ko on ${VM_NAME}..."
ssh "${VM_USER}@${VM_IP}" bash -s <<'REMOTE'
set -euo pipefail
cd ~/rkdetect/kmod
make clean
make
if lsmod | grep -q '^rkdetect'; then
    sudo rmmod rkdetect
fi
sudo insmod rkdetect.ko
sudo dmesg -c > /dev/null || true
REMOTE

echo "==> [3/4] Injecting simulated hijacked syscall 449 via sysfs..."
ssh "${VM_USER}@${VM_IP}" bash -s <<'REMOTE'
set -euo pipefail
echo 449 | sudo tee /sys/module/rkdetect/parameters/test_tamper_nr > /dev/null
echo "[+] Injected tamper test on syscall 449"
REMOTE

echo "==> [4/4] Waiting 12 seconds for syscall periodic scan cycle..."
sleep 12

echo "==> Checking dmesg for CRITICAL syscall tampering alert..."
ssh "${VM_USER}@${VM_IP}" bash -s <<'REMOTE'
set -euo pipefail
echo "---- Recent rkdetect dmesg lines ----"
sudo dmesg | grep 'rkdetect:' || true

echo "---- Verifying Syscall Hijack Detection ----"
if sudo dmesg | grep -q 'CRITICAL: syscall 449 hijacked!.*OUTSIDE kernel text'; then
    echo "=========================================================="
    echo "[+] SUCCESS: Syscall Hijack Caught by rkdetect Scanner!"
    echo "=========================================================="
else
    echo "[-] FAILED: Did not find expected CRITICAL alert for syscall 449."
    echo -1 | sudo tee /sys/module/rkdetect/parameters/test_tamper_nr > /dev/null
    exit 1
fi

echo "==> Resetting test parameter..."
echo -1 | sudo tee /sys/module/rkdetect/parameters/test_tamper_nr > /dev/null
echo "[+] Cleanup complete. Syscall scanner in clean state."
REMOTE
