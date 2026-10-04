#!/usr/bin/env bash
# deploy/deploy.sh — rsync + remote build/reload script
#
# Usage (run from the repo root on the dev host):
#   ./deploy/deploy.sh [VM_HOST]
#
# VM_HOST defaults to "rk-dev" (the SSH alias in ~/.ssh/config).
# If you are running directly ON the target machine, pass "localhost".
#
# What it does:
#   1. rsync the kmod/ directory to the VM
#   2. SSH into the VM and run: make reload
#   3. Print the last 20 rkdetect kernel log lines
#
# Requires:
#   - Key-based SSH auth to VM_HOST (no passphrase)
#   - linux-headers for the target kernel installed on VM_HOST
#   - sudo rights for insmod/rmmod on VM_HOST

set -euo pipefail

VM_HOST="${1:-rk-dev}"
REMOTE_DIR="$HOME/root-sentry"   # mirrored path on the VM

echo "[deploy] syncing kmod/ to ${VM_HOST}:${REMOTE_DIR}/kmod/ …"
rsync -av --delete "$(dirname "$0")/../kmod/" "${VM_HOST}:${REMOTE_DIR}/kmod/"

echo "[deploy] remote build + reload …"
ssh "${VM_HOST}" "cd ${REMOTE_DIR}/kmod && make reload"

echo "[deploy] kernel log (last 20 rkdetect lines):"
ssh "${VM_HOST}" "sudo dmesg | grep rkdetect | tail -20"
