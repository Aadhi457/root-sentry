#!/bin/bash
# Sync the repo to the rk-dev VM, rebuild the module, reload it, and
# tail the relevant dmesg lines. Run from the Arch host.
#
# Usage: ./deploy/deploy.sh [vm-name]   (default: rk-dev)

set -euo pipefail

VM_NAME="${1:-rk-dev}"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

VM_IP=$(virsh domifaddr "$VM_NAME" | awk '/ipv4/ {print $4}' | cut -d/ -f1)
if [[ -z "$VM_IP" ]]; then
	echo "Could not find an IP for VM '$VM_NAME'. Is it running?" >&2
	exit 1
fi

echo "==> Syncing to ubuntu@${VM_IP}:~/rkdetect/"
rsync -av --delete --exclude .git --exclude '*.ko' --exclude '*.o' \
	"$REPO_DIR/" "ubuntu@${VM_IP}:~/rkdetect/"

echo "==> Building and reloading on ${VM_NAME}"
ssh "ubuntu@${VM_IP}" bash -s <<'REMOTE'
set -euo pipefail
cd ~/rkdetect/kmod
make clean
make
if lsmod | grep -q '^rkdetect'; then
	sudo rmmod rkdetect
fi
sudo insmod rkdetect.ko
sleep 1
echo "---- recent dmesg ----"
sudo dmesg | tail -30
REMOTE
