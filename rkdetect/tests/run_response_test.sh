#!/bin/bash
# End-to-End Test for Root Sentry Response Engine (Phase 3)
# Tests weighted confidence scoring and tiered defensive responses:
#   - Tier 1: CPU Throttling (nice +19)
#   - Tier 2: Process Freeze (SIGSTOP)
#   - Tier 0: Passive Alert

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

echo "==> [2/4] Ensuring rkdetect.ko is built and running with FREEZE policy (Tier 2)..."
ssh "${VM_USER}@${VM_IP}" bash -s <<'REMOTE'
set -euo pipefail
cd ~/rkdetect/kmod
make clean
make
if lsmod | grep -q '^rkdetect'; then
    sudo rmmod rkdetect
fi
sudo insmod rkdetect.ko
echo 2 | sudo tee /sys/module/rkdetect/parameters/process_policy > /dev/null
sudo dmesg -c > /dev/null || true
REMOTE

echo "==> [3/4] Inserting test_hide.ko to spawn unlinked hidden thread..."
ssh "${VM_USER}@${VM_IP}" bash -s <<'REMOTE'
set -euo pipefail
cd ~/rkdetect/tests/test_hide
make clean
make
if lsmod | grep -q '^test_hide'; then
    sudo rmmod test_hide
fi
sudo insmod test_hide.ko
echo "[+] test_hide.ko loaded"
REMOTE

echo "==> [4/4] Waiting 22 seconds for 2 periodic scans + response dispatch..."
sleep 22

echo "==> Checking dmesg for confidence scoring and FREEZE response action..."
ssh "${VM_USER}@${VM_IP}" bash -s <<'REMOTE'
set -euo pipefail
echo "---- Recent rkdetect dmesg lines ----"
sudo dmesg | grep 'rkdetect:' || true

echo "---- Verifying Response Engine Dispatch ----"
if sudo dmesg | grep -q 'THREAT DETECTED.*rkd_test_hide.*Confidence: 85%' && \
   sudo dmesg | grep -q 'RESPONSE \[FREEZE\]: Dispatched SIGSTOP to freeze pid=.*comm=rkd_test_hide'; then
    echo "=========================================================="
    echo "[+] SUCCESS: Response Engine Confirmed Threat & Dispatched Freeze!"
    echo "=========================================================="
else
    echo "[-] FAILED: Did not find expected confidence score and freeze action."
    sudo rmmod test_hide || true
    exit 1
fi

echo "==> Cleaning up test_hide.ko..."
sudo rmmod test_hide
echo "[+] Cleanup complete."
REMOTE
