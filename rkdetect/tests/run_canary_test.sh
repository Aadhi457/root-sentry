#!/bin/bash
# Canary Tripwire Test Runner
# Verifies that unlinking the canary task trips the CANARY TRIPWIRE sensor in rkdetect.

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

echo "==> [2/4] Ensuring rkdetect.ko is built and running..."
ssh "${VM_USER}@${VM_IP}" bash -s <<'REMOTE'
set -euo pipefail
cd ~/rkdetect/kmod
make
if ! lsmod | grep -q '^rkdetect'; then
    sudo insmod rkdetect.ko
fi
sudo dmesg -c > /dev/null || true
REMOTE

echo "==> [3/4] Building and loading test_canary.ko (tripping canary tripwire)..."
ssh "${VM_USER}@${VM_IP}" bash -s <<'REMOTE'
set -euo pipefail
cd ~/rkdetect/tests/test_canary
make clean
make
if lsmod | grep -q '^test_canary'; then
    sudo rmmod test_canary
fi
sudo insmod test_canary.ko
echo "test_canary.ko loaded successfully!"
REMOTE

echo "==> [4/4] Waiting 12 seconds for next scan cycle..."
sleep 12

echo "==> Checking dmesg output for CANARY TRIPWIRE alert..."
ssh "${VM_USER}@${VM_IP}" bash -s <<'REMOTE'
set -euo pipefail
echo "---- Recent rkdetect dmesg lines ----"
sudo dmesg | grep 'rkdetect:' || true

echo "---- Verifying Tripwire Detection ----"
if sudo dmesg | grep -q 'CANARY TRIPWIRE: canary PID.*MISSING from tasklist'; then
    echo "=========================================================="
    echo "[+] SUCCESS: Canary Tripwire Successfully Triggered!"
    echo "=========================================================="
else
    echo "[-] FAILED: Did not find expected CANARY TRIPWIRE alert."
    sudo rmmod test_canary || true
    exit 1
fi

echo "==> Restoring clean state..."
sudo rmmod test_canary
echo "[+] Cleanup complete."
REMOTE
